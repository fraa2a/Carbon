//! Builds the [`ServiceStatus`] snapshot and announces it on the event bus
//! when it changes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use carbon_proto::{Event, ModuleHealth, ModuleState, Protection, ServiceStatus};
use tokio::sync::broadcast;

use crate::modules::Module;
use crate::system::security;

#[derive(Clone)]
pub struct StatusHub {
    inner: Arc<Inner>,
}

struct Inner {
    modules: Vec<Arc<dyn Module>>,
    /// Modules whose `start` failed; their own `health` cannot know it.
    start_failures: Mutex<HashMap<&'static str, String>>,
    started_at: u64,
    last_sent: Mutex<Option<ServiceStatus>>,
    events: broadcast::Sender<Event>,
}

impl StatusHub {
    pub fn new(modules: Vec<Arc<dyn Module>>, events: broadcast::Sender<Event>) -> Self {
        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        StatusHub {
            inner: Arc::new(Inner {
                modules,
                start_failures: Mutex::new(HashMap::new()),
                started_at,
                last_sent: Mutex::new(None),
                events,
            }),
        }
    }

    pub fn snapshot(&self) -> ServiceStatus {
        let failures = self.inner.start_failures.lock().expect("status lock poisoned");
        let modules: Vec<ModuleHealth> = self
            .inner
            .modules
            .iter()
            .map(|module| ModuleHealth {
                id: module.id().into(),
                name: module.name().into(),
                state: match failures.get(module.id()) {
                    Some(reason) => ModuleState::Failed { reason: reason.clone() },
                    None => module.health(),
                },
                summary: module.summary(),
            })
            .collect();
        ServiceStatus {
            service_version: env!("CARGO_PKG_VERSION").into(),
            started_at: self.inner.started_at,
            review_needed: self.inner.modules.iter().any(|m| m.review_needed()),
            protection: Protection::from_modules(&modules),
            modules,
            av_status: {
                let hub = self.clone();
                security::av_status(move || hub.publish_if_changed())
            },
        }
    }

    pub fn mark_start_failed(&self, id: &'static str, reason: String) {
        self.inner
            .start_failures
            .lock()
            .expect("status lock poisoned")
            .insert(id, reason);
        self.publish_if_changed();
    }

    /// Sends the snapshot to every subscriber, but only when it differs from
    /// the last one sent. Modules call this after any change in health.
    pub fn publish_if_changed(&self) {
        let mut last = self.inner.last_sent.lock().expect("status lock poisoned");
        let snapshot = self.snapshot();
        if last.as_ref() != Some(&snapshot) {
            *last = Some(snapshot.clone());
            // No subscribers is normal: no front end is open.
            let _ = self.inner.events.send(Event::StatusChanged { status: snapshot });
        }
    }
}
