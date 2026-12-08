//! Builds the [`ServiceStatus`] snapshot and tells every front end when it
//! changes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use carbon_proto::{ModuleHealth, ModuleState, Protection, ServiceStatus};
use tokio::sync::broadcast;

use crate::modules::Module;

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
    changes: broadcast::Sender<ServiceStatus>,
}

impl StatusHub {
    pub fn new(modules: Vec<Arc<dyn Module>>) -> Self {
        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (changes, _) = broadcast::channel(16);
        StatusHub {
            inner: Arc::new(Inner {
                modules,
                start_failures: Mutex::new(HashMap::new()),
                started_at,
                last_sent: Mutex::new(None),
                changes,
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
            })
            .collect();
        ServiceStatus {
            service_version: env!("CARGO_PKG_VERSION").into(),
            started_at: self.inner.started_at,
            protection: Protection::from_modules(&modules),
            modules,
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
        let snapshot = self.snapshot();
        let mut last = self.inner.last_sent.lock().expect("status lock poisoned");
        if last.as_ref() != Some(&snapshot) {
            *last = Some(snapshot.clone());
            // No subscribers is normal: no front end is open.
            let _ = self.inner.changes.send(snapshot);
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ServiceStatus> {
        self.inner.changes.subscribe()
    }
}
