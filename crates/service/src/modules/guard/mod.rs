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

use super::{Module, ModuleContext, Reply};
use crate::logging;
use crate::system::firewall;
use crate::system::process::{self, ProcessRef};
use store::{CatchStore, Record, Trusted};
use trust::{Rules, Verdict};

pub use watch::Touch;

#[derive(Default)]
pub struct Guard {
    shared: Arc<Shared>,
}

#[derive(Default)]
struct Shared {
    // Only the serialized blocking writer touches State. Reads use the
    // last committed view, never waiting on a filesystem or firewall call.
    state: Mutex<Option<State>>,
    // One expensive decision operation at a time; it does not block the
    // capture writer or the read-only view. Stop drains this gate first.
    decisions: Mutex<()>,
    view: Mutex<Vec<CatchInfo>>,
    stopping: std::sync::atomic::AtomicBool,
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
        let mut store = CatchStore::load(&store_path())?;
        let recovery = release_owned(&mut store, process::resume);
        for record in &mut store.records {
            if let Some(action) = record.decision_pending {
                record.info.note = Some(format!(
                    "Interrupted {action:?} operation. Retry that decision to finish."
                ));
            }
        }
        store.save(&store_path())?;
        *self.shared.view.lock().expect("guard view") = store.infos();
        let (sink, mut touches) = tokio::sync::mpsc::unbounded_channel::<Touch>();
        let trace = watch::start(context.bait_index.clone(), sink, None);
        *self.shared.state.lock().expect("guard lock") = Some(State {
            store,
            rules: Rules::from_env(),
            context,
            caught: HashMap::new(),
        });

        let health = match trace {
            Ok(trace) => {
                *self.shared.trace.lock().expect("guard lock") = Some(trace);
                match recovery {
                    Ok(()) => ModuleState::Running,
                    Err(e) => ModuleState::Degraded {
                        reason: format!("Recovery pending: {e:#}"),
                    },
                }
            }
            Err(e) => {
                tracing::error!("{e:#}");
                ModuleState::Failed {
                    reason: "Cannot watch files. Carbon needs to run as a Windows service.".into(),
                }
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
        self.shared
            .health
            .lock()
            .expect("guard lock")
            .clone()
            .unwrap_or(ModuleState::Stopped)
    }

    fn stop(&self) {
        self.shared.stopping.store(true, std::sync::atomic::Ordering::Release);
        drop(self.shared.trace.lock().expect("guard trace").take());
        let _decision = self.shared.decisions.lock().expect("decision gate");
        let mut slot = self.shared.state.lock().expect("guard writer");
        if let Some(mut state) = slot.take() {
            if let Err(e) = release_owned(&mut state.store, process::resume) {
                tracing::error!("Guard recovery still pending: {e:#}");
            }
            if let Err(e) = state.store.save(&store_path()) {
                tracing::error!("Cannot commit Guard cleanup: {e:#}");
            }
        }
        *self.shared.health.lock().expect("guard health") = Some(ModuleState::Stopped);
    }

    fn review_needed(&self) -> bool {
        self.shared
            .view
            .lock()
            .expect("guard view")
            .iter()
            .any(|r| r.state == CatchState::Waiting)
    }

    fn summary(&self) -> Option<String> {
        let view = self.shared.view.lock().expect("guard view");
        let waiting = view.iter().filter(|r| r.state == CatchState::Waiting).count();
        Some(match waiting {
            0 => "No pending decisions".into(),
            1 => "1 program needs a decision".into(),
            n => format!("{n} programs need a decision"),
        })
    }

    fn handle(&self, request: &Request) -> Option<Reply> {
        let shared = self.shared.clone();
        let reply: Reply = match request.clone() {
            Request::ListCatches => Box::pin(async move {
                let catches = shared.view.lock().expect("guard view").clone();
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
        if self.stopping.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }

        let Some(process) = process::identify(touch.pid) else {
            tracing::warn!(
                pid = touch.pid,
                bait = touch.hit.bait_id,
                "a process opened a bait and was gone before it could be checked"
            );
            return;
        };
        if self
            .state
            .lock()
            .expect("guard writer")
            .as_ref()
            .is_none_or(|s| s.caught.contains_key(&process))
        {
            return;
        }
        let path = process::image_path(touch.pid);
        let sha256 = path.as_deref().and_then(file_sha256);
        let mut guard = self.state.lock().expect("guard writer");
        let Some(state) = guard.as_mut() else { return };
        if self.stopping.load(std::sync::atomic::Ordering::Acquire) || process::identify(touch.pid) != Some(process) {
            return;
        }
        if let Some(id) = state.caught.get(&process) {
            tracing::debug!(pid = touch.pid, catch = id, "already caught");
            return;
        }

        let trusted = path
            .as_deref()
            .is_some_and(|p| state.store.is_trusted(p, sha256.as_deref()));
        let windows_host = match state.rules.judge(touch.pid, path.as_deref(), trusted) {
            Verdict::Ignore(reason) => {
                tracing::info!(pid = touch.pid, path = ?path, bait = touch.hit.bait_id, "bait opened, ignored: {reason}");
                return;
            }
            Verdict::Act { windows_host } => windows_host,
        };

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
            frozen: false,
            offline: false,
            note: None,
        };
        state.store.records.push(Record {
            info,
            started: process.started,
            suspension_pending: true,
            decision_pending: None,
            windows_host,
            filter_ids: vec![],
            quarantined: None,
            sha256,
        });
        let mut notes = Vec::new();
        // Never acquire a hold without a durable identity and intent.
        let checkpoint = state.store.save(&store_path());
        let record = state.store.records.last_mut().expect("new catch");
        match checkpoint {
            Err(e) => notes.push(format!("Cannot checkpoint the hold: {e:#}.")),
            Ok(()) => match process::freeze(process) {
                Ok(true) => record.info.frozen = true,
                Ok(false) => notes.push("Program closed before Carbon could pause it.".into()),
                Err(e) => notes.push(format!("Cannot pause the program: {e:#}.")),
            },
        }
        record.suspension_pending = false;
        if let Err(e) = state.store.save(&store_path()) {
            let record = state.store.records.last_mut().expect("new catch");
            if record.info.frozen {
                match process::resume(process) {
                    Ok(_) => record.info.frozen = false,
                    Err(err) => notes.push(format!("Hold cleanup pending: {err:#}.")),
                }
            }
            notes.push(format!("Cannot confirm hold on disk: {e:#}."));
        }
        let record = state.store.records.last_mut().expect("new catch");
        if let (Some(path), false) = (&path, windows_host) {
            match firewall::block(path, "Carbon: caught program") {
                Ok(ids) => record.filter_ids = ids,
                Err(e) => notes.push(format!("Cannot isolate network access: {e:#}.")),
            }
        }
        record.info.offline = !record.filter_ids.is_empty();
        record.info.note = (!notes.is_empty()).then(|| notes.join(" "));
        tracing::warn!(catch = id, frozen = record.info.frozen, "program opened a bait");
        state.caught.insert(process, id);
        let _ = self.publish(state);
        let status = state.context.status.clone();
        drop(guard);
        status.publish_if_changed();
    }

    fn resolve(&self, id: u64, action: CatchAction) -> Outcome {
        let Ok(_decision) = self.decisions.try_lock() else {
            return Outcome::Error(ProtoError::Internal(
                "Another decision is in progress. Please retry.".into(),
            ));
        };
        let mut guard = self.state.lock().expect("guard lock");
        let Some(state) = guard.as_mut() else {
            return Outcome::Error(ProtoError::Internal("the guard is not running".into()));
        };
        let Some(record) = state.store.find_mut(id) else {
            return Outcome::Error(ProtoError::NotFound(format!("no catch with id {id}")));
        };
        if self.stopping.load(std::sync::atomic::Ordering::Acquire) {
            return Outcome::Error(ProtoError::Internal("Guard is shutting down".into()));
        }
        if record.decision_pending.is_some_and(|pending| pending != action) {
            return Outcome::Error(ProtoError::Invalid(
                "Finish the pending decision before switching actions".into(),
            ));
        }
        let previous = record.decision_pending.replace(action);
        if let Err(e) = state.store.save(&store_path()) {
            state.store.find_mut(id).expect("existing catch").decision_pending = previous;
            return Outcome::Error(ProtoError::Internal(format!("Cannot checkpoint decision: {e:#}")));
        }
        let mut working = state.store.find_mut(id).expect("existing catch").clone();
        drop(guard);
        let result = match action {
            CatchAction::Remove => remove(&mut working),
            CatchAction::Allow => allow(&mut working),
        };
        let mut guard = self.state.lock().expect("guard writer");
        let state = guard.as_mut().expect("stop drains in-flight decisions");
        let record = state.store.find_mut(id).expect("existing catch");
        *record = working;
        if result.is_ok() {
            record.decision_pending = None;
            record.suspension_pending = false;
        }
        if let Err(e) = &result {
            if action == CatchAction::Remove && !quarantine_dir().join(format!("{id}.quarantined")).exists() {
                record.decision_pending = None;
            }
            tracing::error!(catch = id, "{action:?} failed: {e:#}");
            record.info.note = Some(format!("{e:#}."));
        } else if action == CatchAction::Allow && record.sha256.is_some() && !record.info.path.is_empty() {
            let path = record.info.path.clone();
            let trusted = Trusted {
                path: PathBuf::from(&path),
                sha256: record.sha256.clone(),
            };
            if !state.store.is_trusted(&trusted.path, trusted.sha256.as_deref()) {
                state.store.trusted.push(trusted);
            }
            lift_earlier_blocks(&mut state.store.records, &path, id);
        }
        let persisted = self.publish(state);
        let outcome = match result.and(persisted) {
            Ok(()) => Outcome::Ok(Response::Catches {
                catches: state.store.infos(),
            }),
            Err(e) => Outcome::Error(ProtoError::Internal(format!("{e:#}"))),
        };
        let status = state.context.status.clone();
        drop(guard);
        status.publish_if_changed();
        outcome
    }
}

impl Shared {
    fn publish(&self, state: &State) -> anyhow::Result<()> {
        let result = state.store.save(&store_path());
        if let Err(e) = &result {
            tracing::error!("cannot save the catch history: {e:#}");
            *self.health.lock().expect("guard health") = Some(ModuleState::Degraded {
                reason: "Catch history could not be saved. Check storage and retry.".into(),
            });
        }
        let catches = state.store.infos();
        *self.view.lock().expect("guard view") = catches.clone();
        let _ = state.context.events.send(Event::CatchesChanged { catches });
        result
    }
}

fn release_owned(
    store: &mut CatchStore,
    mut resume: impl FnMut(ProcessRef) -> anyhow::Result<bool>,
) -> anyhow::Result<()> {
    let mut errors = Vec::new();
    for record in &mut store.records {
        let process = ProcessRef {
            pid: record.info.pid,
            started: record.started,
        };
        if record.suspension_pending {
            if process::identify(process.pid) == Some(process) {
                record.info.note = Some("Interrupted hold: verify the program manually.".into());
                errors.push(format!("catch {} has uncertain ownership", record.info.id));
            } else {
                record.suspension_pending = false;
            }
        } else if record.info.frozen {
            match resume(process) {
                Ok(_) => record.info.frozen = false,
                Err(e) => errors.push(format!("catch {}: {e:#}", record.info.id)),
            }
        }
    }
    anyhow::ensure!(errors.is_empty(), "{}", errors.join("; "));
    Ok(())
}

pub fn release_holds() -> anyhow::Result<()> {
    let mut store = CatchStore::load(&store_path())?;
    let result = release_owned(&mut store, process::resume);
    store.save(&store_path())?;
    result
}

/// Closes the program and moves its file to quarantine. Windows' own
/// programs are only closed: Windows needs their file.
fn remove(record: &mut Record) -> anyhow::Result<()> {
    if record.info.state == CatchState::Removed {
        return Ok(());
    }
    let process = ProcessRef {
        pid: record.info.pid,
        started: record.started,
    };
    process::kill(process).context("Carbon could not close it")?;
    record.info.frozen = false;
    if !record.windows_host && !record.info.path.is_empty() {
        anyhow::ensure!(
            record.sha256.is_some(),
            "Cannot confirm this file still belongs to the catch"
        );
        let stored = quarantine::put_away(
            Path::new(&record.info.path),
            &quarantine_dir(),
            &record.info.id.to_string(),
            record.sha256.as_deref(),
        )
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
        quarantine::restore(stored, Path::new(&record.info.path), record.sha256.as_deref())
            .context("Its file could not be put back")?;
        record.quarantined = None;
    }
    firewall::unblock(&record.filter_ids).context("Its internet could not be given back")?;
    record.filter_ids.clear();
    record.info.offline = false;
    if record.info.frozen {
        let process = ProcessRef {
            pid: record.info.pid,
            started: record.started,
        };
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
fn lift_earlier_blocks(records: &mut [Record], path: &str, before: u64) {
    let same_program =
        |r: &&mut Record| r.info.id < before && !r.filter_ids.is_empty() && r.info.path.eq_ignore_ascii_case(path);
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
    quarantine::digest(path).ok()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
        println!(
            "{} opened by pid {} ({}): {verdict:?}",
            touch.hit.path.display(),
            touch.pid,
            path.map(|p| p.display().to_string())
                .unwrap_or_else(|| "unknown".into())
        );
    }
    Ok(())
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    #[test]
    fn release_attempts_every_owned_hold_and_keeps_failures_retryable() {
        let mut store = CatchStore::default();
        for id in 1..=3 {
            store.records.push(Record {
                info: CatchInfo {
                    id,
                    pid: id as u32,
                    at: 0,
                    process: "fixture".into(),
                    path: "".into(),
                    bait: "".into(),
                    file: "".into(),
                    state: CatchState::Waiting,
                    frozen: id != 3,
                    offline: false,
                    note: None,
                },
                started: id + 10,
                suspension_pending: false,
                decision_pending: None,
                windows_host: false,
                filter_ids: vec![],
                quarantined: None,
                sha256: None,
            });
        }
        let mut calls = vec![];
        assert!(
            release_owned(&mut store, |p| {
                calls.push(p.started);
                anyhow::ensure!(p.pid != 1, "busy");
                Ok(false) // gone or replaced
            })
            .is_err()
        );
        assert_eq!(calls, [11, 12]);
        release_owned(&mut store, |p| {
            calls.push(p.started);
            Ok(true)
        })
        .unwrap();
        assert_eq!(calls, [11, 12, 11]);
        assert!(store.records.iter().all(|r| !r.info.frozen));
    }
}
