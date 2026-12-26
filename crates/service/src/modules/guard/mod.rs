//! The guard: catches any program that opens a bait.
//!
//! On a catch it freezes the program at once, cuts it off the internet, saves
//! the catch and tells every front end. Nothing is deleted on its own: the
//! user then removes the program (closed, its file put in quarantine), only
//! closes it, lets it run once, or trusts it (unfrozen, file put back).
//! Windows' own programs cannot be trusted for good, only run once.
//!
//! The program that started a caught one is frozen too until the user
//! decides, and coding agents may read some baits (see [`agents`]).

mod agents;
mod cache;
pub mod correlation;
mod loss;
pub mod metrics;
mod provenance;
pub(crate) mod quarantine;
pub mod queue;
pub(crate) mod store;
mod trust;
pub(crate) mod watch;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::Context;
use carbon_proto::{
    AgentBypassEvent, CatchAction, CatchInfo, CatchState, Event, IsolationState, ModuleState, Outcome, ProtoError,
    Request, Response, TrustScope,
};
use ferrisetw::trace::UserTrace;

use super::{Module, ModuleContext, Reply};
use crate::logging;
use crate::modules::baits::system;
use crate::system::firewall;
use crate::system::process::{self, ProcessRef};
use agents::{Agents, Bypass};
use provenance::{Ancestor, ProcessFacts};
use store::{CatchStore, HoldWalEntry, Record, Trusted};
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
    /// Kept apart from `health`, so that its end clears no other problem.
    loss: Mutex<loss::Loss>,
    metrics: metrics::MetricsBook,
    queue: queue::TouchQueue,
    hash_cache: cache::HashCache,
    correlation: correlation::CorrelationEngine,
    in_flight: Mutex<HashSet<u32>>,
}

struct State {
    store: CatchStore,
    rules: Rules,
    context: ModuleContext,
    /// Each run of a program is caught once, however many baits it opens.
    caught: HashMap<ProcessRef, u64>,
    agents: Agents,
    /// Reads already let through, so each is checked and recorded once.
    bypassed: HashSet<(ProcessRef, PathBuf)>,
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
        drop_tests(&mut store);
        let recovery = release_owned(&mut store, process::resume);
        settle_interrupted(&mut store, &quarantine_dir());
        store.save(&store_path())?;
        *self.shared.view.lock().expect("guard view") = store.infos();
        let queue_for_etw = self.shared.queue.clone();
        let (behavior_tx, mut behavior_rx) = tokio::sync::mpsc::channel::<watch::BehaviorTouch>(1024);
        let behavior_tx_recovery = behavior_tx.clone();
        let behavior_sink: Arc<dyn Fn(watch::BehaviorTouch) + Send + Sync> = Arc::new(move |bt| {
            let _ = behavior_tx.try_send(bt);
        });
        let trace = watch::start(
            context.bait_index.clone(),
            move |touch| {
                let _ = queue_for_etw.push(touch);
            },
            Some(behavior_sink),
            None,
        );
        let bait_index = context.bait_index.clone();
        let status_hub = context.status.clone();
        *self.shared.state.lock().expect("guard lock") = Some(State {
            store,
            rules: Rules::from_env(),
            context,
            caught: HashMap::new(),
            agents: Agents::load(logging::data_dir().join("agents.json")),
            bypassed: HashSet::new(),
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
        tokio::task::spawn_blocking(move || shared.detect_agents());

        // Bounded concurrent workers (up to 4 independent PIDs) draining the priority queue.
        let shared = self.shared.clone();
        tokio::spawn(async move {
            let permits = Arc::new(tokio::sync::Semaphore::new(4));
            while let Some(touch) = shared.queue.pop().await {
                if shared.stopping.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let Ok(permit) = permits.clone().acquire_owned().await else {
                    break;
                };
                let shared_worker = shared.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let pid = touch.pid;
                    // Serialize same-PID touches while letting distinct PIDs run concurrently.
                    let claimed = shared_worker.in_flight.lock().expect("in_flight lock").insert(pid);
                    if !claimed {
                        let _ = shared_worker.queue.push(touch);
                        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                        return;
                    }
                    let shared_blocking = shared_worker.clone();
                    let result = tokio::task::spawn_blocking(move || shared_blocking.on_touch(touch)).await;
                    shared_worker.in_flight.lock().expect("in_flight lock").remove(&pid);
                    if let Err(e) = result {
                        tracing::error!(pid, "guard worker failed: {e}");
                    }
                });
            }
        });

        // Live behavioral sensor consumer: correlates non-bait sensitive accesses
        // (browsers, wallets, password managers, dev secrets, staging, persistence)
        // and escalates to reversible containment on HighConfidence.
        let shared_behavior = self.shared.clone();
        tokio::spawn(async move {
            let mut seen_signals: HashSet<(u32, correlation::SignalCategory)> = HashSet::new();
            while let Some(bt) = behavior_rx.recv().await {
                if shared_behavior.stopping.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                if seen_signals.len() >= 4096 {
                    seen_signals.clear();
                }
                if !seen_signals.insert((bt.pid, bt.category)) {
                    continue;
                }
                let sb = shared_behavior.clone();
                let _ = tokio::task::spawn_blocking(move || sb.on_behavior_touch(bt)).await;
            }
        });

        let shared = self.shared.clone();
        std::thread::Builder::new().name("carbon-flush".into()).stack_size(128 * 1024).spawn(move || {
            while !shared.stopping.load(std::sync::atomic::Ordering::Acquire) {
                std::thread::sleep(watch::FLUSH_INTERVAL);
                watch::flush();
            }
        })?;

        // Continuous ETW and queue health surveillance with automatic recovery.
        let shared = self.shared.clone();
        tokio::spawn(async move {
            let mut last_etw_lost: u64 = 0;
            let mut last_queue_dropped: u64 = 0;
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
            interval.tick().await;
            while !shared.stopping.load(std::sync::atomic::Ordering::Acquire) {
                interval.tick().await;
                if shared.stopping.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let etw = watch::query_session_stats();
                let q = shared.queue.stats();
                let total_etw_lost = u64::from(etw.events_lost)
                    + u64::from(etw.real_time_buffers_lost)
                    + u64::from(etw.log_buffers_lost);
                let delta_etw = total_etw_lost.saturating_sub(last_etw_lost);
                let delta_q = q.dropped.saturating_sub(last_queue_dropped);
                last_etw_lost = total_etw_lost;
                last_queue_dropped = q.dropped;
                shared.metrics.add_events_lost(delta_etw + delta_q);
                let loss_change = shared.loss.lock().expect("guard loss").update(delta_etw + delta_q, std::time::Instant::now());
                match loss_change {
                    Some(loss::Change::Started) => tracing::warn!(
                        windows = delta_etw,
                        queue = delta_q,
                        "file events are being lost under load"
                    ),
                    Some(loss::Change::Ended { missed }) => tracing::info!(missed, "file events are no longer being lost"),
                    Some(loss::Change::Grew) | None => {}
                }

                let has_trace = shared.trace.lock().expect("guard trace").is_some();
                let next_health = if has_trace && !etw.active {
                    tracing::warn!("ETW file watch session became inactive; attempting automatic recovery");
                    let queue_retry = shared.queue.clone();
                    let btx_retry = behavior_tx_recovery.clone();
                    let bsink_retry: Arc<dyn Fn(watch::BehaviorTouch) + Send + Sync> = Arc::new(move |bt| {
                        let _ = btx_retry.try_send(bt);
                    });
                    let idx = bait_index.clone();
                    match watch::start(idx, move |touch| { let _ = queue_retry.push(touch); }, Some(bsink_retry), None) {
                        Ok(new_trace) => {
                            *shared.trace.lock().expect("guard trace") = Some(new_trace);
                            tracing::info!("ETW file watch session recovered automatically");
                            Some(ModuleState::Running)
                        }
                        Err(e) => {
                            tracing::error!("ETW automatic recovery failed: {e:#}");
                            Some(ModuleState::Failed {
                                reason: "File sensor stopped and recovery failed. Restart service.".into(),
                            })
                        }
                    }
                } else {
                    None
                };

                let health_changed = next_health.is_some_and(|new_state| {
                    let mut slot = shared.health.lock().expect("guard health");
                    let changed = slot.as_ref() != Some(&new_state);
                    *slot = Some(new_state);
                    changed
                });
                if health_changed || loss_change.is_some() {
                    status_hub.publish_if_changed();
                }
            }
        });
        Ok(())
    }

    fn health(&self) -> ModuleState {
        let health = self.shared.health.lock().expect("guard lock").clone().unwrap_or(ModuleState::Stopped);
        match self.shared.loss.lock().expect("guard loss").reason() {
            Some(reason) if health == ModuleState::Running => ModuleState::Degraded { reason },
            _ => health,
        }
    }

    fn stop(&self) {
        self.shared.stopping.store(true, std::sync::atomic::Ordering::Release);
        self.shared.queue.close();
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

    fn end_test(&self) {
        let mut guard = self.shared.state.lock().expect("guard writer");
        let Some(state) = guard.as_mut() else { return };
        drop_tests(&mut state.store);
        let records = &state.store.records;
        state.caught.retain(|_, id| records.iter().any(|r| r.info.id == *id));
        if let Err(e) = state.store.save(&store_path()) {
            tracing::error!("cannot save the end of the test: {e:#}");
        }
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
            Request::ForgetCatch { id } => Box::pin(async move { shared.forget(|r| r.info.id == id, true) }),
            Request::ClearHistory => Box::pin(async move { shared.forget(|_| true, false) }),
            Request::DeleteQuarantined { id } => Box::pin(async move {
                tokio::task::spawn_blocking(move || shared.delete_quarantined(id))
                    .await
                    .unwrap_or_else(|e| Outcome::Error(ProtoError::Internal(e.to_string())))
            }),
            Request::ListTrusted => Box::pin(async move {
                let state = shared.state.lock().expect("guard lock");
                let trusted = state.as_ref().map(|s| s.store.trusted_infos()).unwrap_or_default();
                Outcome::Ok(Response::Trusted { trusted })
            }),
            Request::RevokeTrust { path, sha256 } => Box::pin(async move {
                tokio::task::spawn_blocking(move || shared.revoke(&path, sha256.as_deref()))
                    .await
                    .unwrap_or_else(|e| Outcome::Error(ProtoError::Internal(e.to_string())))
            }),
            Request::RevokeAllTrust => Box::pin(async move {
                tokio::task::spawn_blocking(move || shared.revoke_all())
                    .await
                    .unwrap_or_else(|e| Outcome::Error(ProtoError::Internal(e.to_string())))
            }),
            Request::TrustWithScope { id, scope } => Box::pin(async move {
                tokio::task::spawn_blocking(move || shared.resolve_with_scope(id, scope))
                    .await
                    .unwrap_or_else(|e| Outcome::Error(ProtoError::Internal(e.to_string())))
            }),
            Request::GetAgents => Box::pin(async move {
                tokio::task::spawn_blocking(move || {
                    shared.detect_agents();
                    shared.with_state(|state| Outcome::Ok(Response::Agents { agents: state.agents.info() }))
                })
                .await
                .unwrap_or_else(|e| Outcome::Error(ProtoError::Internal(e.to_string())))
            }),
            Request::SetAgentsEnabled { enabled } => Box::pin(async move {
                shared.change_agents(|agents| {
                    agents.config.enabled = enabled;
                    Ok(())
                })
            }),
            Request::SetAgentEnabled { id, enabled } => Box::pin(async move {
                shared.change_agents(|agents| match agents.set_enabled(&id, enabled) {
                    true => Ok(()),
                    false => Err(ProtoError::NotFound(format!("no coding agent called `{id}`"))),
                })
            }),
            Request::SetAgentMode { mode } => Box::pin(async move {
                shared.change_agents(|agents| {
                    agents.config.mode = mode;
                    Ok(())
                })
            }),
            _ => return None,
        };
        Some(reply)
    }
}

impl Shared {
    fn with_state(&self, f: impl FnOnce(&mut State) -> Outcome) -> Outcome {
        match self.state.lock().expect("guard lock").as_mut() {
            Some(state) => f(state),
            None => Outcome::Error(ProtoError::Internal("the guard is not running".into())),
        }
    }

    fn detect_agents(&self) {
        // Outside the lock: catching must not wait for this.
        let users = system::users().unwrap_or_else(|e| {
            tracing::warn!("cannot list users: {e:#}");
            Vec::new()
        });
        let detected = agents::detect_installed(&users);
        if let Some(state) = self.state.lock().expect("guard lock").as_mut() {
            state.agents.detected = detected;
        }
    }

    fn change_agents(&self, change: impl FnOnce(&mut Agents) -> Result<(), ProtoError>) -> Outcome {
        self.with_state(|state| {
            if let Err(e) = change(&mut state.agents) {
                return Outcome::Error(e);
            }
            // Reads let through so far are checked again under the new settings.
            state.bypassed.clear();
            if let Err(e) = state.agents.save() {
                return Outcome::Error(ProtoError::Internal(format!("cannot save the change: {e:#}")));
            }
            state.publish_agents();
            Outcome::Ok(Response::Agents { agents: state.agents.info() })
        })
    }

    fn on_touch(&self, touch: Touch) {
        if self.stopping.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let mut tracker = metrics::LatencyTracker::from_received(touch.received_at);

        // === Phase 1: Immediate identification, fast decision, WAL checkpoint, and containment ===
        let Some(process) = process::identify(touch.pid) else {
            tracing::warn!(
                pid = touch.pid,
                bait = touch.hit.bait_id,
                "a process opened a bait and was gone before it could be checked"
            );
            return;
        };
        tracker.mark_identified();

        let path = process::image_path(touch.pid);
        let read = (process, touch.hit.path.clone());

        // Fast pre-check: avoid hashing or forensics when already caught, bypassed, or not in trusted list.
        let (needs_hash, agents_enabled) = {
            let guard = self.state.lock().expect("guard writer");
            let Some(state) = guard.as_ref() else { return };
            if state.caught.contains_key(&process) {
                return;
            }
            if !touch.is_write_or_delete && state.bypassed.contains(&read) {
                return;
            }
            let needs_hash = path.as_deref().is_some_and(|p| state.store.has_trusted_path(p));
            (needs_hash, state.agents.config.enabled && !touch.is_write_or_delete)
        };

        // Only hash before containment when this executable path is actually in the trusted list.
        let fast_sha256 = if needs_hash {
            path.as_deref().and_then(|p| self.hash_cache.sha256(p))
        } else {
            None
        };

        // Only collect early provenance when AI coding agent read-only bypass is active.
        let early_facts = if agents_enabled {
            Some(provenance::collect(process, path.clone(), fast_sha256.clone()))
        } else {
            None
        };

        let (id, windows_host, shared_runtime, test, mut notes) = {
            let mut guard = self.state.lock().expect("guard writer");
            let Some(state) = guard.as_mut() else { return };
            if self.stopping.load(std::sync::atomic::Ordering::Acquire) || process::identify(touch.pid) != Some(process) {
                return;
            }
            if let Some(id) = state.caught.get(&process) {
                tracing::debug!(pid = touch.pid, catch = id, "already caught");
                return;
            }
            if !touch.is_write_or_delete && state.bypassed.contains(&read) {
                return;
            }
            let trusted = path.as_deref().is_some_and(|p| {
                let (signed, motw) = early_facts
                    .as_ref()
                    .map(|f| (f.signed, f.motw))
                    .unwrap_or((None, None));
                state.store.is_trusted_contextual(
                    p,
                    fast_sha256.as_deref(),
                    signed,
                    motw,
                    Some(&touch.hit.bait_id),
                    unix_now(),
                )
            });
            let (windows_host, shared_runtime) = match state.rules.judge(touch.pid, path.as_deref(), trusted) {
                Verdict::Ignore(reason) => {
                    tracing::info!(pid = touch.pid, path = ?path, bait = touch.hit.bait_id, "bait opened, ignored: {reason}");
                    return;
                }
                Verdict::Act { windows_host, shared_runtime } => (windows_host, shared_runtime),
            };
            if let Some(facts) = &early_facts
                && let Some(bypass) = state.bypass(facts, &touch)
            {
                if state.bypassed.len() >= 4096 {
                    state.bypassed.clear();
                }
                state.bypassed.insert(read);
                state.record_bypass(bypass, facts, &touch);
                return;
            }

            let id = state.store.next_id;
            state.store.next_id += 1;
            let test = path.as_deref().is_some_and(|p| state.context.test.is_program(p));
            // Reserve caught slot immediately so concurrent touches for this PID short-circuit.
            state.caught.insert(process, id);
            (id, windows_host, shared_runtime, test, Vec::new())
        };
        tracker.mark_decided();

        let at = unix_now();
        let path_str = path.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
        // Minimal durable WAL entry (< 1 ms) before acquiring the suspension hold.
        let wal_ok = CatchStore::append_hold_wal(
            &store_path(),
            &HoldWalEntry {
                id,
                pid: touch.pid,
                started: process.started,
                path: path_str.clone(),
                bait: touch.hit.title.clone(),
                file: touch.hit.path.display().to_string(),
                at,
                windows_host,
                shared_runtime,
                test,
            },
        );
        let mut frozen = false;
        match wal_ok {
            Err(e) => notes.push(format!("Cannot checkpoint the hold: {e:#}.")),
            Ok(()) => match process::freeze(process) {
                Ok(true) => {
                    frozen = true;
                    tracker.mark_frozen();
                }
                Ok(false) => notes.push("Program closed before Carbon could pause it.".into()),
                Err(e) => notes.push(format!("Cannot pause the program: {e:#}.")),
            },
        }

        // Immediate network isolation while the process is already frozen, followed by independent WFP verification.
        let mut filter_ids = Vec::new();
        let mut isolation = IsolationState::NotRequested;
        if let (Some(p), false) = (&path, windows_host || shared_runtime) {
            match firewall::block(p, "Carbon: caught program") {
                Ok(ids) => {
                    filter_ids = ids;
                    isolation = match firewall::verify_filters(&filter_ids) {
                        Ok(v) => v.state(),
                        Err(e) => {
                            notes.push(format!("WFP filter verification failed: {e:#}."));
                            IsolationState::Installed
                        }
                    };
                    if matches!(isolation, IsolationState::Partial | IsolationState::Failed) {
                        notes.push("Network isolation could not be fully verified in Windows Filtering Platform.".into());
                    }
                    tracker.mark_isolated();
                }
                Err(e) => {
                    isolation = IsolationState::Failed;
                    notes.push(format!("Cannot isolate network access: {e:#}."));
                }
            }
        }

        // === Phase 2: Subsequent forensics (off the containment critical path) ===
        let sha256 = fast_sha256.or_else(|| path.as_deref().and_then(|p| self.hash_cache.sha256(p)));
        let facts = early_facts.unwrap_or_else(|| provenance::collect(process, path.clone(), sha256.clone()));
        tracker.mark_forensics();

        // === Phase 3: Commit record, snapshot persistence, launcher freeze, and UI publish ===
        let mut guard = self.state.lock().expect("guard writer");
        let Some(state) = guard.as_mut() else {
            if frozen {
                let _ = process::resume(process);
            }
            let _ = firewall::unblock(&filter_ids);
            return;
        };

        let launcher = state.freeze_launcher(&facts, &mut notes);
        let genuine_shared_runtime =
            shared_runtime && facts.path.as_deref().is_some_and(|p| state.rules.is_genuine_runtime(p, facts.signed));
        if genuine_shared_runtime {
            tracing::warn!(pid = touch.pid, path = ?path, "a shared runtime opened a bait: it is frozen, but its file is never cut off or quarantined");
            if !filter_ids.is_empty() {
                let _ = firewall::unblock(&filter_ids);
                filter_ids.clear();
                isolation = IsolationState::NotRequested;
            }
        }

        let ProcessFacts { path, sha256, signed, motw, cmdline, parent_process, .. } = facts;
        let cmdline = cmdline.map(|c| correlation::redact_cmdline(&c));
        let process_name = path
            .as_deref()
            .and_then(Path::file_name)
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("Process {}", touch.pid));

        let risk_level = self.correlation.record_signal(
            process,
            correlation::BehavioralSignal {
                category: correlation::SignalCategory::BaitAccess,
                detail: touch.hit.title.clone(),
                observed_at: touch.received_at,
                is_write: touch.is_write_or_delete,
            },
        );
        if signed == Some(false) && motw == Some(true) {
            self.correlation.record_signal(
                process,
                correlation::BehavioralSignal {
                    category: correlation::SignalCategory::DownloadProvenance,
                    detail: "unsigned internet download".into(),
                    observed_at: touch.received_at,
                    is_write: false,
                },
            );
        }
        if correlation::is_anomalous_genealogy(parent_process.as_deref(), path.as_deref()) {
            self.correlation.record_signal(
                process,
                correlation::BehavioralSignal {
                    category: correlation::SignalCategory::GenealogyAnomaly,
                    detail: parent_process.clone().unwrap_or_default(),
                    observed_at: touch.received_at,
                    is_write: false,
                },
            );
        }
        let signals = self.correlation.signals_for(process);
        let explanation = correlation::build_explanation(
            &process_name,
            path.as_deref(),
            &touch.hit.title,
            touch.is_write_or_delete,
            frozen,
            isolation,
            signed,
            motw,
            parent_process.as_deref(),
            risk_level,
            &signals,
        );

        let info = CatchInfo {
            id,
            at,
            process: process_name,
            path: path.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            pid: touch.pid,
            bait: touch.hit.title.clone(),
            file: touch.hit.path.display().to_string(),
            state: CatchState::Waiting,
            frozen,
            offline: matches!(isolation, IsolationState::Verified | IsolationState::ExperimentallyVerified | IsolationState::Installed),
            note: None,
            parent_process,
            cmdline,
            sha256: sha256.clone(),
            signed,
            motw,
            is_shared_runtime: genuine_shared_runtime,
            quarantined: false,
            isolation,
            risk_level,
            explanation: Some(explanation),
        };
        state.store.records.push(Record {
            info,
            started: process.started,
            suspension_pending: false,
            decision_pending: None,
            windows_host,
            shared_runtime: genuine_shared_runtime,
            filter_ids,
            quarantined: None,
            sha256,
            test,
            launcher,
        });

        if let Err(e) = state.store.save(&store_path()) {
            let record = state.store.records.last_mut().expect("new catch");
            if record.info.frozen {
                match process::resume(process) {
                    Ok(_) => record.info.frozen = false,
                    Err(err) => notes.push(format!("Hold cleanup pending: {err:#}.")),
                }
            }
            if let Some(launcher) = record.launcher.take() {
                let _ = process::resume(launcher);
            }
            notes.push(format!("Cannot confirm hold on disk: {e:#}."));
        }

        let record = state.store.records.last_mut().expect("new catch");
        record.info.note = (!notes.is_empty()).then(|| notes.join(" "));
        let breakdown = tracker.breakdown();
        self.metrics.record(breakdown.clone());
        tracing::warn!(
            catch = id,
            frozen = record.info.frozen,
            decision_ms = ?breakdown.event_to_decision_ms,
            freeze_ms = ?breakdown.event_to_freeze_ms,
            isolate_ms = ?breakdown.event_to_isolate_ms,
            forensics_ms = ?breakdown.event_to_forensics_ms,
            "program opened a bait"
        );
        if test {
            state.context.test.caught(record.info.clone(), breakdown);
        }
        let catches = state.store.infos();
        *self.view.lock().expect("guard view") = catches.clone();
        let _ = state.context.events.send(Event::CatchesChanged { catches });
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
        if action == CatchAction::UnfreezeOnce && record.info.state != CatchState::Waiting {
            return Outcome::Error(ProtoError::Invalid("This catch was already decided.".into()));
        }
        // Trusting a script host would let every script it runs through.
        if action == CatchAction::Allow && record.windows_host {
            return Outcome::Error(ProtoError::Invalid(
                "Windows programs that run other code cannot be trusted for good. Use Unfreeze once.".into(),
            ));
        }
        record.decision_pending = Some(action);
        if let Err(e) = state.store.save(&store_path()) {
            state.store.find_mut(id).expect("existing catch").decision_pending = None;
            return Outcome::Error(ProtoError::Internal(format!("Cannot checkpoint decision: {e:#}")));
        }
        let mut working = state.store.find_mut(id).expect("existing catch").clone();
        drop(guard);
        let result = match action {
            CatchAction::Remove => remove(&mut working),
            CatchAction::Allow => allow(&mut working),
            CatchAction::Kill => kill(&mut working),
            CatchAction::UnfreezeOnce => unfreeze_once(&mut working),
        };
        let mut guard = self.state.lock().expect("guard writer");
        let state = guard.as_mut().expect("stop drains in-flight decisions");
        let record = state.store.find_mut(id).expect("existing catch");
        *record = working;
        // Done or failed, the record says how far it got: any decision can
        // follow.
        record.decision_pending = None;
        if result.is_ok() {
            record.suspension_pending = false;
        }
        let mut trust_changed = false;
        if let Err(e) = &result {
            find_file(record, &quarantine_dir());
            tracing::error!(catch = id, "{action:?} failed: {e:#}");
            record.info.note = Some(format!("{e:#}."));
        } else if action == CatchAction::Allow && !record.info.path.is_empty() {
            let path = record.info.path.clone();
            let trusted = Trusted {
                path: PathBuf::from(&path),
                sha256: record.sha256.clone(),
                added_at: unix_now(),
                scope: TrustScope::PermanentVersion,
                expires_at: None,
                signed: record.info.signed,
                motw: record.info.motw,
            };
            if trusted.sha256.is_none() {
                record.info.note = Some("Carbon could not read its file, so it is not trusted from now on.".into());
            } else if !state.store.is_trusted(&trusted.path, trusted.sha256.as_deref()) {
                state.store.trusted.push(trusted);
                trust_changed = true;
            }
            lift_earlier_blocks(&mut state.store.records, &path, id);
        }
        let persisted = self.publish(state);
        if trust_changed {
            state.publish_trusted();
        }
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

    /// Takes decided catches off the history. With `must_match`, finding
    /// nothing to take off is an error.
    fn forget(&self, wanted: impl Fn(&Record) -> bool, must_match: bool) -> Outcome {
        let mut guard = self.state.lock().expect("guard lock");
        let Some(state) = guard.as_mut() else {
            return Outcome::Error(ProtoError::Internal("the guard is not running".into()));
        };
        if state.store.forget(wanted) == 0 && must_match {
            return Outcome::Error(ProtoError::Invalid("Carbon still holds this program. Decide what to do with it first.".into()));
        }
        match self.publish(state) {
            Ok(()) => Outcome::Ok(Response::Catches { catches: state.store.infos() }),
            Err(e) => Outcome::Error(ProtoError::Internal(format!("{e:#}"))),
        }
    }

    fn delete_quarantined(&self, id: u64) -> Outcome {
        let _decision = self.decisions.lock().expect("decision gate");
        let mut guard = self.state.lock().expect("guard lock");
        let Some(state) = guard.as_mut() else {
            return Outcome::Error(ProtoError::Internal("the guard is not running".into()));
        };
        let Some(record) = state.store.find_mut(id) else {
            return Outcome::Error(ProtoError::NotFound(format!("no catch with id {id}")));
        };
        let Some(stored) = &record.quarantined else {
            return Outcome::Error(ProtoError::Invalid("This program is not in quarantine.".into()));
        };
        // Also the way out of a restore that could not finish.
        match std::fs::remove_file(stored) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Outcome::Error(ProtoError::Internal(format!("Cannot delete the quarantined file: {e}")));
            }
            _ => record.quarantined = None,
        }
        // The program is gone, so its block would only hit a later program
        // installed at the same place.
        match firewall::unblock(&record.filter_ids) {
            Ok(()) => {
                record.filter_ids.clear();
                record.info.offline = false;
            }
            Err(e) => record.info.note = Some(format!("Its file is deleted, but its internet block is still there: {e:#}.")),
        }
        state.store.forget(|r| r.info.id == id);
        match self.publish(state) {
            Ok(()) => Outcome::Ok(Response::Catches { catches: state.store.infos() }),
            Err(e) => Outcome::Error(ProtoError::Internal(format!("{e:#}"))),
        }
    }

    fn revoke(&self, path: &str, sha256: Option<&str>) -> Outcome {
        let mut guard = self.state.lock().expect("guard lock");
        let Some(state) = guard.as_mut() else {
            return Outcome::Error(ProtoError::Internal("the guard is not running".into()));
        };
        if !state.store.revoke_trust(Path::new(path), sha256) {
            return Outcome::Error(ProtoError::NotFound(format!("`{path}` is not trusted")));
        }
        // A run that was let through is watched again.
        let store = &state.store;
        state.caught.retain(|process, id| match store.records.iter().find(|r| r.info.id == *id) {
            Some(r) => !(r.info.state == CatchState::Allowed && r.info.path.eq_ignore_ascii_case(path)),
            // Taken off the history: only the running program can tell.
            None => !process::image_path(process.pid).is_some_and(|p| p.as_os_str().eq_ignore_ascii_case(path)),
        });
        if let Err(e) = state.store.save(&store_path()) {
            return Outcome::Error(ProtoError::Internal(format!("cannot save the change: {e:#}")));
        }
        state.publish_trusted();
        Outcome::Ok(Response::Trusted { trusted: state.store.trusted_infos() })
    }

    fn revoke_all(&self) -> Outcome {
        let mut guard = self.state.lock().expect("guard lock");
        let Some(state) = guard.as_mut() else {
            return Outcome::Error(ProtoError::Internal("the guard is not running".into()));
        };
        state.store.revoke_all_trust();
        let store = &state.store;
        state.caught.retain(|_, id| store.records.iter().find(|r| r.info.id == *id).is_some_and(|r| r.info.state != CatchState::Allowed));
        if let Err(e) = state.store.save(&store_path()) {
            return Outcome::Error(ProtoError::Internal(format!("cannot save the change: {e:#}")));
        }
        state.publish_trusted();
        Outcome::Ok(Response::Trusted { trusted: state.store.trusted_infos() })
    }

    fn resolve_with_scope(&self, id: u64, scope: TrustScope) -> Outcome {
        let action = match scope {
            TrustScope::Once | TrustScope::ThisRun => CatchAction::UnfreezeOnce,
            TrustScope::Temporary { .. } | TrustScope::Category { .. } | TrustScope::PermanentVersion => CatchAction::Allow,
        };
        let outcome = self.resolve(id, action);
        if matches!(outcome, Outcome::Ok(_))
            && matches!(scope, TrustScope::Temporary { .. } | TrustScope::Category { .. })
        {
            let mut guard = self.state.lock().expect("guard lock");
            if let Some(state) = guard.as_mut() {
                if let Some(last) = state.store.trusted.last_mut() {
                    if let TrustScope::Temporary { expires_at } = &scope {
                        last.expires_at = Some(*expires_at);
                    }
                    last.scope = scope;
                }
                let _ = state.store.save(&store_path());
                state.publish_trusted();
            }
        }
        outcome
    }

    /// Processes a live non-bait sensitive path access from ETW.
    /// Correlates across categories + provenance and triggers reversible
    /// containment when RiskLevel reaches HighConfidence.
    fn on_behavior_touch(&self, bt: watch::BehaviorTouch) {
        if self.stopping.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let Some(process) = process::identify(bt.pid) else { return };
        let path = process::image_path(bt.pid);
        {
            let guard = self.state.lock().expect("guard lock");
            let Some(state) = guard.as_ref() else { return };
            if state.caught.contains_key(&process) {
                return;
            }
            let trusted = path.as_deref().is_some_and(|p| {
                let sha = state.store.has_trusted_path(p).then(|| self.hash_cache.sha256(p)).flatten();
                state.store.is_trusted_contextual(p, sha.as_deref(), None, None, None, unix_now())
            });
            if matches!(state.rules.judge(bt.pid, path.as_deref(), trusted), Verdict::Ignore(_)) {
                return;
            }
        }

        let mut risk = self.correlation.record_signal(
            process,
            correlation::BehavioralSignal {
                category: bt.category,
                detail: bt.path.clone(),
                observed_at: bt.received_at,
                is_write: bt.is_write_or_delete,
            },
        );

        // Enrich with provenance on first sensitive access so unsigned MOTW or
        // anomalous genealogy correlates cleanly with sensitive data reads.
        if risk >= carbon_proto::RiskLevel::Unusual {
            let facts = provenance::collect(process, path.clone(), None);
            if facts.signed == Some(false) && facts.motw == Some(true) {
                risk = self.correlation.record_signal(
                    process,
                    correlation::BehavioralSignal {
                        category: correlation::SignalCategory::DownloadProvenance,
                        detail: "unsigned internet download".into(),
                        observed_at: bt.received_at,
                        is_write: false,
                    },
                );
            }
            if correlation::is_anomalous_genealogy(facts.parent_process.as_deref(), facts.path.as_deref()) {
                risk = self.correlation.record_signal(
                    process,
                    correlation::BehavioralSignal {
                        category: correlation::SignalCategory::GenealogyAnomaly,
                        detail: facts.parent_process.unwrap_or_default(),
                        observed_at: bt.received_at,
                        is_write: false,
                    },
                );
            }
        }

        if risk >= carbon_proto::RiskLevel::HighConfidence {
            let hit = Arc::new(crate::modules::baits::index::BaitHit {
                bait_id: "behavioral".into(),
                title: format!("Behavioral detection: {}", bt.category.label()),
                path: PathBuf::from(&bt.path),
            });
            tracing::warn!(
                pid = bt.pid,
                category = bt.category.label(),
                "behavioral correlation reached HighConfidence; triggering containment"
            );
            self.on_touch(Touch {
                pid: bt.pid,
                hit,
                is_write_or_delete: bt.is_write_or_delete,
                received_at: bt.received_at,
            });
        }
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

impl State {
    fn publish_agents(&self) {
        let _ = self.context.events.send(Event::AgentsChanged { agents: self.agents.info() });
    }

    fn bypass(&mut self, facts: &ProcessFacts, touch: &Touch) -> Option<Bypass> {
        // What Carbon itself starts is its own test: never let through, even
        // when a coding agent started a development run of the service.
        if facts.ancestry.first().is_some_and(|a| a.process.pid == std::process::id()) {
            return None;
        }
        let store = &self.store;
        self.agents.evaluate_bypass(
            facts,
            &touch.hit.bait_id,
            touch.is_write_or_delete,
            &mut agents::inspect,
            &mut |path| is_trusted_program(store, path),
        )
    }

    fn record_bypass(&mut self, bypass: Bypass, facts: &ProcessFacts, touch: &Touch) {
        let child_path = facts.path.as_deref().map(|p| p.display().to_string()).unwrap_or_default();
        let child = facts.path.as_deref().and_then(Path::file_name).map(|n| n.to_string_lossy().into_owned());
        tracing::info!(pid = touch.pid, path = %child_path, bait = touch.hit.bait_id, agent = bypass.agent, "bait read let through: {}", bypass.reason);
        self.agents.record(AgentBypassEvent {
            at: unix_now(),
            agent: bypass.agent.into(),
            child: child.unwrap_or_default(),
            child_path,
            bait: touch.hit.title.clone(),
            file: touch.hit.path.display().to_string(),
            reason: bypass.reason,
        });
        if let Err(e) = self.agents.save() {
            tracing::error!("cannot save the bypass history: {e:#}");
        }
        self.publish_agents();
    }

    /// Freezes the program that started a caught one, so it cannot start
    /// another. Carbon, Windows, Defender, coding agents and trusted programs
    /// keep running.
    fn freeze_launcher(&mut self, facts: &ProcessFacts, notes: &mut Vec<String>) -> Option<ProcessRef> {
        let parent: &Ancestor = facts.ancestry.first()?;
        let path = parent.path.as_deref()?;
        let store = &self.store;
        let verdict = self.rules.judge(parent.process.pid, Some(path), is_trusted_program(store, path));
        if !may_freeze_launcher(parent, &verdict, std::env::current_exe().ok().as_deref())
            || self.agents.is_agent(parent, &mut agents::inspect, &mut |path| is_trusted_program(store, path))
        {
            return None;
        }
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        match process::freeze(parent.process) {
            Ok(true) => {
                notes.push(format!("{name}, which started it, is frozen too until you decide."));
                Some(parent.process)
            }
            Ok(false) => None,
            Err(e) => {
                notes.push(format!("Carbon could not freeze {name}, which started it: {e:#}."));
                None
            }
        }
    }

    fn publish_trusted(&self) {
        let _ = self.context.events.send(Event::TrustedChanged { trusted: self.store.trusted_infos() });
    }
}

/// Closes the program, if this run of it is still there.
fn close(record: &mut Record) -> anyhow::Result<()> {
    let process = ProcessRef { pid: record.info.pid, started: record.started };
    process::kill(process).context("Carbon could not close it")?;
    record.info.frozen = false;
    Ok(())
}

/// Never the service itself or what is installed with it, nor anything of
/// Windows (script hosts included) or Defender.
fn may_freeze_launcher(parent: &Ancestor, verdict: &Verdict, service: Option<&Path>) -> bool {
    let carbon = parent.process.pid == std::process::id()
        || service.and_then(Path::parent).is_some_and(|dir| parent.path.as_deref().and_then(Path::parent) == Some(dir));
    !carbon && matches!(verdict, Verdict::Act { windows_host: false, .. })
}

/// Unfreezes the program that started the caught one, if Carbon froze it.
fn release_launcher(record: &mut Record) -> anyhow::Result<()> {
    if let Some(launcher) = record.launcher {
        process::resume(launcher).context("The program that started it could not be unfrozen")?;
        record.launcher = None;
    }
    Ok(())
}

/// Closes the self test's program, lifts its block and drops its record. Also
/// run at start, in case a test was cut short.
fn drop_tests(store: &mut CatchStore) {
    store.records.retain_mut(|record| {
        if !record.test {
            return true;
        }
        if let Err(e) = close(record) {
            tracing::warn!("the test program is still open: {e:#}");
        }
        match firewall::unblock(&record.filter_ids) {
            Ok(()) => false,
            Err(e) => {
                tracing::error!("the test program's block is still there: {e:#}");
                true
            }
        }
    });
}

/// Makes the record say where the program's file really is, after a move
/// that may have stopped halfway.
fn find_file(record: &mut Record, quarantine: &Path) {
    let stored = quarantine::stored_path(quarantine, &record.info.id.to_string());
    if stored.exists() {
        record.quarantined = Some(stored);
    } else if Path::new(&record.info.path).exists() {
        record.quarantined = None;
    }
}

/// Decisions cut short when the service stopped. What they did so far is
/// kept, and the user is free to choose again.
fn settle_interrupted(store: &mut CatchStore, quarantine: &Path) {
    for record in &mut store.records {
        if record.decision_pending.take().is_none() {
            continue;
        }
        find_file(record, quarantine);
        record.info.note =
            record.is_held().then(|| "Carbon stopped before it finished your last choice. Choose again.".into());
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
            if process::is_running(process) {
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
        if let Some(launcher) = record.launcher {
            match resume(launcher) {
                Ok(_) => record.launcher = None,
                Err(e) => errors.push(format!("catch {} launcher: {e:#}", record.info.id)),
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

/// Closes the program and moves its file to quarantine. Windows' own programs
/// and shared runtimes are only closed: others need their file.
fn remove(record: &mut Record) -> anyhow::Result<()> {
    if record.info.state == CatchState::Removed && record.quarantined.is_some() {
        return Ok(());
    }
    close(record)?;
    release_launcher(record)?;
    let keep_file = record.windows_host || record.shared_runtime;
    if !keep_file && !record.info.path.is_empty() {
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
    record.info.note = keep_file.then(|| "Closed. Its file stays, because other programs need it.".into());
    Ok(())
}

/// Closes the program and leaves its file alone. Its firewall block stays.
fn kill(record: &mut Record) -> anyhow::Result<()> {
    close(record)?;
    release_launcher(record)?;
    record.info.state = CatchState::Removed;
    record.info.note = record.quarantined.is_none().then(|| "Closed without quarantine.".into());
    Ok(())
}

/// Puts the file back if it was removed.
fn put_back(record: &mut Record) -> anyhow::Result<()> {
    if let Some(stored) = &record.quarantined {
        quarantine::restore(stored, Path::new(&record.info.path), record.sha256.as_deref())
            .context("Its file could not be put back")?;
        record.quarantined = None;
    }
    Ok(())
}

/// Puts the file back if it was removed, then lets the program run.
fn allow(record: &mut Record) -> anyhow::Result<()> {
    put_back(record)?;
    release(record)?;
    record.info.state = CatchState::Allowed;
    record.info.note = None;
    Ok(())
}

/// Lets this run go on without trusting the program.
fn unfreeze_once(record: &mut Record) -> anyhow::Result<()> {
    // An interrupted quarantine may have moved it already.
    put_back(record)?;
    let running = process::is_running(ProcessRef { pid: record.info.pid, started: record.started });
    release(record)?;
    record.info.state = CatchState::Allowed;
    record.info.note = Some(
        if running { "Allowed once (not trusted)" } else { "It had already closed on its own (not trusted)" }.into(),
    );
    Ok(())
}

/// Gives the internet back and unfreezes the program.
fn release(record: &mut Record) -> anyhow::Result<()> {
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
    release_launcher(record)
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

fn is_trusted_program(store: &CatchStore, path: &Path) -> bool {
    // Hash only when some version of this program is trusted at all.
    store.trusted.iter().any(|t| t.path.as_os_str().eq_ignore_ascii_case(path.as_os_str()))
        && store.is_trusted(path, file_sha256(path).as_deref())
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
    let _trace = watch::start(index, move |t| { let _ = sink.send(t); }, None, show.map(|s| s.to_lowercase()))?;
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
        let what = if touch.is_write_or_delete { "changed" } else { "opened" };
        println!(
            "{} {what} by pid {} ({}): {verdict:?}",
            touch.hit.path.display(),
            touch.pid,
            path.map(|p| p.display().to_string())
                .unwrap_or_else(|| "unknown".into())
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: u64) -> Record {
        Record {
            info: CatchInfo {
                id,
                pid: id as u32,
                at: 0,
                process: "fixture".into(),
                path: "".into(),
                bait: "".into(),
                file: "".into(),
                state: CatchState::Waiting,
                frozen: true,
                offline: false,
                note: None,
                parent_process: None,
                cmdline: None,
                sha256: None,
                signed: None,
                motw: None,
                is_shared_runtime: false,
                quarantined: false,
                isolation: IsolationState::NotRequested,
                risk_level: carbon_proto::RiskLevel::Normal,
                explanation: None,
            },
            started: id + 10,
            suspension_pending: false,
            decision_pending: None,
            windows_host: false,
            shared_runtime: false,
            filter_ids: vec![],
            quarantined: None,
            sha256: None,
            test: false,
            launcher: None,
        }
    }

    #[test]
    fn every_decision_works_on_a_program_that_already_ended() {
        // `child` keeps its handle, as a frozen launcher does.
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "pause"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let process = process::identify(child.id()).unwrap();
        process::freeze(process).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        for decide in [allow, unfreeze_once, kill, remove] {
            let mut caught = record(1);
            caught.info.pid = process.pid;
            caught.started = process.started;
            caught.shared_runtime = true;
            decide(&mut caught).unwrap();
            assert!(!caught.info.frozen);
            assert_ne!(caught.info.state, CatchState::Waiting);
        }
    }

    #[test]
    fn a_quarantine_cut_short_can_still_be_undone() {
        let dir = std::env::temp_dir().join(format!("carbon-interrupted-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let original = dir.join("app.exe");
        std::fs::write(&original, b"MZ program bytes").unwrap();
        // The file was moved, then the service died before saving that.
        let mut store = CatchStore::default();
        store.records.push(Record { decision_pending: Some(CatchAction::Remove), ..record(1) });
        store.records[0].info.path = original.display().to_string();
        store.records[0].sha256 = file_sha256(&original);
        quarantine::put_away(&original, &dir, "1", None).unwrap();

        settle_interrupted(&mut store, &dir);
        let caught = &mut store.records[0];
        assert!(caught.decision_pending.is_none() && caught.quarantined.is_some());
        put_back(caught).unwrap();
        assert_eq!(std::fs::read(&original).unwrap(), b"MZ program bytes");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_service_and_windows_are_never_frozen_as_launchers() {
        let service = Path::new(r"C:\Carbon\carbon-svc.exe");
        let parent = |pid, path: &str| Ancestor { process: ProcessRef { pid, started: 1 }, path: Some(path.into()) };
        let other = Verdict::Act { windows_host: false, shared_runtime: false };
        let may = |p: Ancestor, v: &Verdict| may_freeze_launcher(&p, v, Some(service));
        assert!(may(parent(9, r"C:\x\fake.exe"), &other));
        assert!(!may(parent(std::process::id(), r"C:\x\fake.exe"), &other));
        assert!(!may(parent(9, r"C:\Carbon\carbon.exe"), &other));
        let host = Verdict::Act { windows_host: true, shared_runtime: false };
        assert!(!may(parent(9, r"C:\Windows\System32\cmd.exe"), &host));
        assert!(!may(parent(9, r"C:\Windows\explorer.exe"), &Verdict::Ignore("part of Windows")));
    }

    #[test]
    fn release_attempts_every_owned_hold_and_keeps_failures_retryable() {
        let mut store = CatchStore::default();
        for id in 1..=3 {
            store.records.push(Record { info: CatchInfo { frozen: id != 3, ..record(id).info }, ..record(id) });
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
