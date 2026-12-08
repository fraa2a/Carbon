//! Every feature of the service is a [`Module`]: baits, detection, response,
//! NetShield. The app starts them in order, asks each for its health, and a
//! module never reaches into another one directly.

use std::sync::Arc;

use carbon_proto::ModuleState;

use crate::status::StatusHub;

pub mod link;

pub trait Module: Send + Sync {
    /// Stable machine id sent to front ends, e.g. `baits`.
    fn id(&self) -> &'static str;

    /// Short human name, e.g. `Baits`.
    fn name(&self) -> &'static str;

    /// Starts the module's background work on the current tokio runtime.
    /// An error here marks the module as failed; the others keep running.
    fn start(&self, context: ModuleContext) -> anyhow::Result<()>;

    /// Current health. Called often, so it must be cheap.
    fn health(&self) -> ModuleState;
}

/// What a module may use from the rest of the service.
#[derive(Clone)]
pub struct ModuleContext {
    pub status: StatusHub,
}

/// The modules this build ships, in start order.
pub fn all() -> Vec<Arc<dyn Module>> {
    vec![Arc::new(link::FrontEndLink::default())]
}
