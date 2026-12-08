//! The guard: catches any program that opens a bait.
//!
//! On a catch it freezes the program at once, cuts it off the internet, saves
//! the catch and tells every front end. Nothing is deleted on its own: the
//! user then removes the program (closed, its file put in quarantine) or lets
//! it run (unfrozen, trusted, file put back). Both can be undone by the other.

mod quarantine;
mod store;
mod trust;
mod watch;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::Context;
use carbon_proto::{CatchAction, CatchInfo, CatchState, Event, ModuleState, Outcome, ProtoError, Request, Response};
use ferrisetw::trace::UserTrace;
use sha2::{Digest, Sha256};

use super::{Module, ModuleContext, Reply};
use crate::logging;
use crate::system::process::{self, ProcessRef};
use crate::system::firewall;
use store::{CatchStore, Record, Trusted};
use trust::{Rules, Verdict};

pub use watch::Touch;

#[derive(Default)]
pub struct Guard {
    shared: Arc<Shared>,
}

#[derive(Default)]
struct Shared {
    state: Mutex<Option<State>>,
    /// Kept alive while the service runs; dropping it stops the session.
    trace: Mutex<Option<UserTrace>>,
    health: Mutex<Option<ModuleState>>,
}

struct State {
    store: CatchStore,
    rules: Rules,
    context: ModuleContext,
    /// Each run of a program is caught once, however many baits it opens.
    caught: HashMap<ProcessRef, u64>,
}

fn store_path() -> PathBuf {
    logging::data_dir().join("catches.json")
}

fn quarantine_dir() -> PathBuf {
    logging::data_dir().join("quarantine")
}

impl Module for Guard {
    fn id(&self) -> &'static str {
        "guard"
    }

    fn name(&self) -> &'static str {
        "Thief catcher"
    }

    fn start(&self, context: ModuleContext) -> anyhow::Result<()> {
        let store = CatchStore::load(&store_path())?;
        let (sink, mut touches) = tokio::sync::mpsc::unbounded_channel::<Touch>();
        let trace = watch::start(context.bait_index.clone(), sink, None);
        *self.shared.state.lock().expect("guard lock") =
            Some(State { store, rules: Rules::from_env(), context, caught: HashMap::new() });

        let health = match trace {
            Ok(trace) => {
                *self.shared.trace.lock().expect("guard lock") = Some(trace);
                ModuleState::Running
            }
            Err(e) => {
                tracing::error!("{e:#}");
                ModuleState::Failed { reason: "Cannot watch files. Carbon needs to run as a Windows service.".into() }
            }
        };
        *self.shared.health.lock().expect("guard lock") = Some(health);

        let shared = self.shared.clone();
        tokio::spawn(async move {
            while let Some(touch) = touches.recv().await {
                let shared = shared.clone();
                // Freezing and firewall calls block briefly; keep them off the runtime.
                let _ = tokio::task::spawn_blocking(move || shared.on_touch(touch)).await;
            }
        });
        Ok(())
    }

    fn health(&self) -> ModuleState {
        self.shared.health.lock().expect("guard lock").clone().unwrap_or(ModuleState::Stopped)
    }

    fn summary(&self) -> Option<String> {
        let state = self.shared.state.lock().expect("guard lock");
        let state = state.as_ref()?;
        let waiting = state.store.records.iter().filter(|r| r.info.state == CatchState::Waiting).count();
        Some(match waiting {
            0 => format!("Watching {} bait files", state.context.bait_index.len()),
            1 => "1 program stopped".to_owned(),
            n => format!("{n} programs stopped"),
        })
    }

    fn handle(&self, request: &Request) -> Option<Reply> {
        let shared = self.shared.clone();
        let reply: Reply = match request.clone() {
            Request::ListCatches => Box::pin(async move {
                let state = shared.state.lock().expect("guard lock");
                let catches = state.as_ref().map(|s| s.store.infos()).unwrap_or_default();
                Outcome::Ok(Response::Catches { catches })
            }),
            Request::ResolveCatch { id, action } => Box::pin(async move {
                tokio::task::spawn_blocking(move || shared.resolve(id, action))
                    .await
                    .unwrap_or_else(|e| Outcome::Error(ProtoError::Internal(e.to_string())))
            }),
            _ => return None,
        };
        Some(reply)
    }
}

impl Shared {
    fn on_touch(&self, touch: Touch) {
        let mut guard = self.state.lock().expect("guard lock");
        let Some(state) = guard.as_mut() else { return };

        let Some(process) = process::identify(touch.pid) else {
            tracing::warn!(pid = touch.pid, bait = touch.hit.bait_id, "a process opened a bait and was gone before it could be checked");
            return;
        };
        if let Some(id) = state.caught.get(&process) {
            tracing::debug!(pid = touch.pid, catch = id, "already caught");
            return;
        }

        let path = process::image_path(touch.pid);
        let sha256 = path.as_deref().and_then(file_sha256);
        let trusted = path.as_deref().is_some_and(|p| state.store.is_trusted(p, sha256.as_deref()));
        let windows_host = match state.rules.judge(touch.pid, path.as_deref(), trusted) {
            Verdict::Ignore(reason) => {
                tracing::info!(pid = touch.pid, path = ?path, bait = touch.hit.bait_id, "bait opened, ignored: {reason}");
                return;
            }
            Verdict::Act { windows_host } => windows_host,
        };

        // Freeze first: every millisecond counts against a stealer.
        let mut notes = Vec::new();
        let frozen = match process::freeze(process) {
            Ok(true) => true,
            Ok(false) => {
                notes.push("It closed before Carbon could freeze it.".to_owned());
                false
            }
            Err(e) => {
                notes.push(format!("Carbon could not freeze it: {e:#}."));
                false
            }
        };
        let mut filter_ids = Vec::new();
        if let (Some(path), false) = (&path, windows_host) {
            match firewall::block(path, "Carbon: caught program") {
                Ok(ids) => filter_ids = ids,
                Err(e) => notes.push(format!("Carbon could not cut its internet: {e:#}.")),
            }
        }

        let id = state.store.next_id;
        state.store.next_id += 1;
        let process_name = path
            .as_deref()
            .and_then(Path::file_name)
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("Process {}", touch.pid));
        let info = CatchInfo {
            id,
            at: unix_now(),
            process: process_name,
            path: path.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            pid: touch.pid,
            bait: touch.hit.title.clone(),
            file: touch.hit.path.display().to_string(),
            state: CatchState::Waiting,
            frozen,
            offline: !filter_ids.is_empty(),
            note: (!notes.is_empty()).then(|| notes.join(" ")),
        };
        tracing::warn!(catch = id, pid = touch.pid, path = ?path, bait = touch.hit.bait_id, frozen, "caught a program opening a bait");
        state.caught.insert(process, id);
        state.store.records.push(Record { info, started: process.started, windows_host, filter_ids, quarantined: None, sha256 });
        state.publish();
        let status = state.context.status.clone();
        drop(guard);
        status.publish_if_changed();
    }

    fn resolve(&self, id: u64, action: CatchAction) -> Outcome {
        let mut guard = self.state.lock().expect("guard lock");
        let Some(state) = guard.as_mut() else {
            return Outcome::Error(ProtoError::Internal("the guard is not running".into()));
        };
        let Some(record) = state.store.find_mut(id) else {
            return Outcome::Error(ProtoError::NotFound(format!("no catch with id {id}")));
        };
        let result = match action {
            CatchAction::Remove => remove(record),
            CatchAction::Allow => allow(record),
        };
        if let Err(e) = &result {
            tracing::error!(catch = id, "{action:?} failed: {e:#}");
            record.info.note = Some(format!("{e:#}."));
        } else if action == CatchAction::Allow && !record.info.path.is_empty() {
            let path = record.info.path.clone();
            let trusted = Trusted { path: PathBuf::from(&path), sha256: record.sha256.clone() };
            if !state.store.is_trusted(&trusted.path, trusted.sha256.as_deref()) {
                state.store.trusted.push(trusted);
            }
            lift_earlier_blocks(&mut state.store.records, &path);
        }
        state.publish();
        let outcome = match result {
            Ok(()) => Outcome::Ok(Response::Catches { catches: state.store.infos() }),
            Err(e) => Outcome::Error(ProtoError::Internal(format!("{e:#}"))),
        };
        let status = state.context.status.clone();
        drop(guard);
        status.publish_if_changed();
        outcome
    }
}

impl State {
    /// Saves the history and tells every front end. The caller then
    /// refreshes the service status, after releasing the state lock: the
    /// status asks this module for its summary, which takes the same lock.
    fn publish(&self) {
        if let Err(e) = self.store.save(&store_path()) {
            tracing::error!("cannot save the catch history: {e:#}");
        }
        let _ = self.context.events.send(Event::CatchesChanged { catches: self.store.infos() });
    }
}

/// Closes the program and moves its file to quarantine. Windows' own
/// programs are only closed: Windows needs their file.
fn remove(record: &mut Record) -> anyhow::Result<()> {
    if record.info.state == CatchState::Removed {
        return Ok(());
    }
    let process = ProcessRef { pid: record.info.pid, started: record.started };
    process::kill(process).context("Carbon could not close it")?;
    record.info.frozen = false;
    if !record.windows_host && !record.info.path.is_empty() {
        let stored = quarantine::put_away(Path::new(&record.info.path), &quarantine_dir(), &record.info.id.to_string())
            .context("It is closed, but its file could not be moved to quarantine")?;
        record.quarantined = Some(stored);
    }
    record.info.state = CatchState::Removed;
    record.info.note = None;
    Ok(())
}

/// Puts the file back if it was removed, gives the internet back and
/// unfreezes the program.
fn allow(record: &mut Record) -> anyhow::Result<()> {
    if let Some(stored) = &record.quarantined {
        quarantine::restore(stored, Path::new(&record.info.path)).context("Its file could not be put back")?;
        record.quarantined = None;
    }
    firewall::unblock(&record.filter_ids).context("Its internet could not be given back")?;
    record.filter_ids.clear();
    record.info.offline = false;
    if record.info.frozen {
        let process = ProcessRef { pid: record.info.pid, started: record.started };
        process::resume(process).context("It could not be unfrozen")?;
        record.info.frozen = false;
    }
    record.info.state = CatchState::Allowed;
    record.info.note = None;
    Ok(())
}

/// An earlier catch of the same program, even one the user removed, keeps
/// its firewall block. Once the user lets the program run, lift them all:
/// otherwise it would run but stay offline.
fn lift_earlier_blocks(records: &mut [Record], path: &str) {
    let same_program = |r: &&mut Record| !r.filter_ids.is_empty() && r.info.path.eq_ignore_ascii_case(path);
    for record in records.iter_mut().filter(same_program) {
        match firewall::unblock(&record.filter_ids) {
            Ok(()) => {
                record.filter_ids.clear();
                record.info.offline = false;
            }
            Err(e) => {
                tracing::error!(catch = record.info.id, "cannot lift an earlier block: {e:#}");
                record.info.note = Some(format!("Its internet could not be given back: {e:#}."));
            }
        }
    }
}

fn file_sha256(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(hex::encode(Sha256::digest(&bytes)))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// For uninstalling: lifts every firewall block Carbon added. Quarantined
/// files stay in quarantine.
pub fn remove_all_blocks() -> anyhow::Result<usize> {
    let mut store = CatchStore::load(&store_path())?;
    let mut lifted = 0;
    for record in &mut store.records {
        firewall::unblock(&record.filter_ids)?;
        lifted += usize::from(!record.filter_ids.is_empty());
        record.filter_ids.clear();
        record.info.offline = false;
    }
    store.save(&store_path())?;
    Ok(lifted)
}

/// For `carbon-svc watch`: reports bait opens without acting on them.
/// `show` prints raw file events whose path contains it; `seconds` stops
/// the watch after that long (0 runs until Ctrl+C).
pub fn watch_only(
    index: Arc<crate::modules::baits::index::BaitIndex>,
    show: Option<String>,
    seconds: u64,
) -> anyhow::Result<()> {
    use std::sync::atomic::Ordering;
    let (sink, mut touches) = tokio::sync::mpsc::unbounded_channel::<Touch>();
    let _trace = watch::start(index, sink, show.map(|s| s.to_lowercase()))?;
    let rules = Rules::from_env();
    println!("Watching. Open a bait file to see it here.");
    std::thread::spawn(move || {
        let started = std::time::Instant::now();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(5));
            println!(
                "{} events, {} unreadable",
                watch::EVENTS_SEEN.load(Ordering::Relaxed),
                watch::EVENTS_UNREADABLE.load(Ordering::Relaxed)
            );
            if seconds > 0 && started.elapsed().as_secs() >= seconds {
                std::process::exit(0);
            }
        }
    });
    while let Some(touch) = touches.blocking_recv() {
        let path = process::image_path(touch.pid);
        let verdict = rules.judge(touch.pid, path.as_deref(), false);
        println!("{} opened by pid {} ({}): {verdict:?}", touch.hit.path.display(), touch.pid, path.map(|p| p.display().to_string()).unwrap_or_else(|| "unknown".into()));
    }
    Ok(())
}
