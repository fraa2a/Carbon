//! The link to front ends: serves the named pipe that every UI connects to.

use std::sync::{Arc, Mutex};

use carbon_proto::ModuleState;

use super::{Module, ModuleContext};
use crate::ipc;

#[derive(Default)]
pub struct FrontEndLink {
    state: Arc<Mutex<Option<ModuleState>>>,
}

impl Module for FrontEndLink {
    fn id(&self) -> &'static str {
        "link"
    }

    fn name(&self) -> &'static str {
        "App link"
    }

    fn start(&self, context: ModuleContext) -> anyhow::Result<()> {
        let admin = ipc::Listener::bind(ipc::Role::Admin)?;
        let health = ipc::Listener::bind(ipc::Role::Health)?;
        *self.state.lock().expect("link state poisoned") = Some(ModuleState::Running);

        let state = self.state.clone();
        tokio::spawn(async move {
            let status = context.status.clone();
            if let Err(e) = tokio::try_join!(admin.serve(context.clone()), health.serve(context)) {
                tracing::error!("front end link stopped: {e:#}");
                *state.lock().expect("link state poisoned") =
                    Some(ModuleState::Failed { reason: format!("{e:#}") });
                status.publish_if_changed();
            }
        });
        Ok(())
    }

    fn health(&self) -> ModuleState {
        self.state
            .lock()
            .expect("link state poisoned")
            .clone()
            .unwrap_or(ModuleState::Stopped)
    }
}
