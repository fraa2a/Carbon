//! The baits module: keeps fake credentials planted where thieves look.

pub mod catalog;
mod engine;
mod fake;
pub mod index;
mod store;
pub mod system;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use carbon_proto::{BaitCoverage, BaitInfo, Event, ModuleState, Outcome, PlacementState, ProtoError, Request, Response};

pub use engine::Engine;

use super::{Module, ModuleContext, Reply};
use crate::logging;

/// How often a full bait reconciliation runs when nothing asks sooner.
const CHECK_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// Lightweight incremental check for missing or resized bait files.
const INCREMENTAL_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct Baits {
    shared: Arc<Shared>,
}

#[derive(Default)]
struct Shared {
    engine: Mutex<Option<Engine>>,
    checks: tokio::sync::Mutex<()>,
    view: Mutex<View>,
    context: Mutex<Option<ModuleContext>>,
}

#[derive(Default, Clone)]
struct View {
    baits: Vec<BaitInfo>,
    /// Seconds since the Unix epoch when the last successful check finished.
    checked_at: Option<u64>,
    coverage: BaitCoverage,
    health: Option<ModuleState>,
}

pub fn store_path() -> std::path::PathBuf {
    logging::data_dir().join("baits.json")
}

impl Module for Baits {
    fn id(&self) -> &'static str {
        "baits"
    }

    fn name(&self) -> &'static str {
        "Baits"
    }

    fn start(&self, context: ModuleContext) -> anyhow::Result<()> {
        *self.shared.engine.lock().expect("bait lock") = Some(Engine::load(store_path())?);
        *self.shared.context.lock().expect("bait lock") = Some(context);

        let shared = self.shared.clone();
        tokio::spawn(async move {
            let mut full_tick = tokio::time::interval(CHECK_INTERVAL);
            let mut inc_tick = tokio::time::interval(INCREMENTAL_INTERVAL);
            // Initial full check runs immediately.
            full_tick.tick().await;
            inc_tick.tick().await;
            Shared::check(shared.clone(), None, None).await;
            loop {
                tokio::select! {
                    _ = full_tick.tick() => {
                        Shared::check(shared.clone(), None, None).await;
                    }
                    _ = inc_tick.tick() => {
                        let drift = {
                            let ctx = shared.context.lock().expect("bait lock").clone();
                            ctx.is_some_and(|c| c.bait_index.hits().iter().any(|h| !h.path.is_file()))
                        };
                        if drift {
                            tracing::info!("incremental bait watch detected a missing bait file; reconciling now");
                            Shared::check(shared.clone(), None, None).await;
                        }
                    }
                }
            }
        });
        Ok(())
    }

    fn health(&self) -> ModuleState {
        let view = self.shared.view.lock().expect("bait lock");
        view.health.clone().unwrap_or(ModuleState::Degraded { reason: "First check running".into() })
    }

    fn summary(&self) -> Option<String> {
        let view = self.shared.view.lock().expect("bait lock");
        view.health.as_ref()?;
        let c = &view.coverage;
        if c.changed > 0 || c.unavailable > 0 {
            let mut parts = Vec::new();
            if c.changed > 0 {
                parts.push(format!("{} pending restore", c.changed));
            }
            if c.unavailable > 0 {
                parts.push(format!("{} unavailable", c.unavailable));
            }
            Some(format!("{}/{} verified ({})", c.verified, c.configured, parts.join(", ")))
        } else {
            Some(format!("{} armed and verified ({} indexed)", c.verified, c.indexed))
        }
    }

    fn handle(&self, request: &Request) -> Option<Reply> {
        let shared = self.shared.clone();
        let reply: Reply = match request.clone() {
            Request::ListBaits => Box::pin(async move {
                let view = shared.view.lock().expect("bait lock").clone();
                if view.baits.is_empty() {
                    Shared::check(shared, None, None).await
                } else {
                    Outcome::Ok(Response::Baits { baits: view.baits, checked_at: view.checked_at })
                }
            }),
            Request::CheckBaits => Box::pin(Shared::check(shared, None, None)),
            Request::ReplantBait { id } => Box::pin(async move {
                if catalog::find(&id).is_none() {
                    return unknown(&id);
                }
                Shared::check(shared, Some(id), None).await
            }),
            Request::SetBaitEnabled { id, enabled } => Box::pin(async move {
                if catalog::find(&id).is_none() { return unknown(&id); }
                Shared::check(shared, None, Some((vec![id], enabled))).await
            }),
            Request::SetAllBaitsEnabled { enabled } => Box::pin(async move {
                // Baits with a warning sit next to real data: each is turned
                // on by hand.
                let ids = catalog::all()
                    .iter()
                    .filter(|spec| !enabled || spec.warning.is_none())
                    .map(|spec| spec.id.to_owned())
                    .collect();
                Shared::check(shared, None, Some((ids, enabled))).await
            }),
            _ => return None,
        };
        Some(reply)
    }
}

impl Shared {
    /// Runs a health check on a blocking thread (it reads and writes files),
    /// then tells every front end.
    async fn check(shared: Arc<Shared>, replant: Option<String>, toggle: Option<(Vec<String>, bool)>) -> Outcome {
        let _refresh = shared.checks.lock().await;
        let worker = shared.clone();
        let result = tokio::task::spawn_blocking(move || {
            let users = system::users()?;
            let mut engine = worker.engine.lock().expect("bait lock");
            let engine = engine.as_mut().ok_or_else(|| anyhow::anyhow!("baits are not started"))?;
            if let Some((ids, enabled)) = toggle {
                for id in ids {
                    anyhow::ensure!(engine.set_enabled(&id, enabled), "Unknown bait");
                }
            }
            let check = engine.check(&users, replant.as_deref());
            Ok::<_, anyhow::Error>((check, engine.planted_files()))
        })
        .await;

        let mut save_error = None;
        let mut coverage = BaitCoverage::default();
        let (outcome, health) = match result {
            Ok(Ok((check, files))) => {
                let index_report = if let Some(context) = shared.context.lock().expect("bait lock").as_ref() {
                    context.bait_index.replace(files)
                } else {
                    index::IndexReport::default()
                };
                let now = unix_now();
                let mut configured = 0usize;
                let mut verified = 0usize;
                let mut changed = 0usize;
                let mut unavailable = 0usize;
                for b in &check.baits {
                    if !b.enabled {
                        continue;
                    }
                    for p in &b.placements {
                        configured += 1;
                        match p.state {
                            PlacementState::Armed => verified += 1,
                            PlacementState::Changed => changed += 1,
                            PlacementState::Skipped { .. } => unavailable += 1,
                            PlacementState::Disabled => {}
                        }
                    }
                }
                let etw_active = crate::modules::guard::watch::query_session_stats().active;
                coverage = BaitCoverage {
                    configured,
                    created: index_report.total_input,
                    verified,
                    indexed: index_report.indexed,
                    monitored: if etw_active { index_report.indexed } else { 0 },
                    changed,
                    unavailable,
                    checked_at: Some(now),
                };
                save_error = check.save_error.as_ref().map(|e| format!("Cannot save what was planted: {e}"));
                let health = match &check.save_error {
                    Some(e) => ModuleState::Degraded { reason: format!("Cannot save what was planted: {e}") },
                    None if index_report.unresolvable > 0 => ModuleState::Degraded {
                        reason: format!("{} planted bait files could not be indexed for ETW monitoring.", index_report.unresolvable),
                    },
                    None if changed > 0 =>
                        ModuleState::Degraded { reason: "A bait has changed. Check its location before replanting.".into() },
                    None if verified == 0 =>
                        ModuleState::Stopped,
                    None => ModuleState::Running,
                };
                (Outcome::Ok(Response::Baits { baits: check.baits, checked_at: Some(now) }), health)
            }
            Ok(Err(e)) => {
                tracing::error!("bait check failed: {e:#}");
                (Outcome::Error(ProtoError::Internal(format!("{e:#}"))), ModuleState::Failed { reason: format!("{e:#}") })
            }
            Err(e) => {
                tracing::error!("bait check crashed: {e}");
                (Outcome::Error(ProtoError::Internal(e.to_string())), ModuleState::Failed { reason: "The bait check crashed".into() })
            }
        };

        {
            let mut view = shared.view.lock().expect("bait lock");
            if let Outcome::Ok(Response::Baits { baits, checked_at }) = &outcome {
                view.baits = baits.clone();
                view.checked_at = *checked_at;
                view.coverage = coverage;
            }
            view.health = Some(health);
        }
        if let Some(context) = shared.context.lock().expect("bait lock").clone() {
            if let Outcome::Ok(Response::Baits { baits, checked_at }) = &outcome {
                let _ = context.events.send(Event::BaitsChanged { baits: baits.clone(), checked_at: *checked_at });
            }
            context.status.publish_if_changed();
        }
        if let Some(reason) = save_error {
            return Outcome::Error(ProtoError::Internal(reason));
        }
        outcome
    }
}

fn unknown(id: &str) -> Outcome {
    Outcome::Error(ProtoError::NotFound(format!("no bait called `{id}`")))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
