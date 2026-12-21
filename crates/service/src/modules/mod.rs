//! Every feature of the service is a [`Module`]: baits, detection, response,
//! NetShield. The app starts them in order, asks each for its health, routes
//! requests to whichever module answers them, and a module never reaches into
//! another one directly.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use carbon_proto::{Event, ModuleState, Outcome, Request};
use tokio::sync::broadcast;

use crate::status::StatusHub;

pub mod apps;
pub mod baits;
pub mod guard;
pub mod integrity;
pub mod link;
pub mod selftest;
pub mod shield;

/// The answer to a request, computed off the pipe's task.
pub type Reply = Pin<Box<dyn Future<Output = Outcome> + Send>>;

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

    /// Only a boolean, never identifiers or private event bodies.
    fn review_needed(&self) -> bool { false }

    /// One short line for the home screen. Called as often as `health`.
    fn summary(&self) -> Option<String> {
        None
    }

    /// Whether a site on a filter list is refused right now. `None` from the
    /// modules that do not filter sites, and while filtering is off.
    fn refuses_listed_site(&self) -> Option<bool> {
        None
    }

    /// Closes the self test's program and forgets its catch.
    fn end_test(&self) {}

    /// Answers the requests this module owns; `None` for the rest.
    fn handle(&self, _request: &Request) -> Option<Reply> {
        None
    }

    /// Undoes what must not outlive the service, such as system settings
    /// the module changed. Called once at shutdown, in reverse start order.
    fn stop(&self) {}
}

/// What a module may use from the rest of the service.
#[derive(Clone)]
pub struct ModuleContext {
    pub status: StatusHub,
    pub stopping: Arc<std::sync::atomic::AtomicBool>,
    /// Everything pushed to front ends goes through here.
    pub events: broadcast::Sender<Event>,
    pub modules: Arc<[Arc<dyn Module>]>,
    /// How many front ends have a window open. With none, modules may put off
    /// work that only feeds a screen.
    pub viewers: Arc<tokio::sync::watch::Sender<usize>>,
    /// Planted bait files: written by the baits module, read by the guard.
    pub bait_index: Arc<baits::index::BaitIndex>,
    /// Site names behind IP addresses: written by NetShield, read by apps.
    pub dns_names: Arc<shield::names::NameBook>,
    /// The self test in progress: set by the self test, answered by the guard.
    pub test: Arc<selftest::TestRun>,
}

/// The modules this build ships, in start order.
pub fn all() -> Vec<Arc<dyn Module>> {
    vec![
        Arc::new(baits::Baits::default()),
        Arc::new(guard::Guard::default()),
        Arc::new(shield::Shield::default()),
        Arc::new(apps::Apps::default()),
        Arc::new(selftest::SelfTest::default()),
        Arc::new(integrity::Integrity::default()),
        Arc::new(link::FrontEndLink::default()),
    ]
}
