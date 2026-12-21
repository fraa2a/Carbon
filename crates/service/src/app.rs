//! Starts every module and keeps the status current until shutdown.

use std::future::Future;
use std::time::Duration;

use crate::modules::{self, ModuleContext};
use crate::status::StatusHub;

/// How often module health is re-read, to catch changes a module did not
/// announce itself.
const HEALTH_INTERVAL: Duration = Duration::from_secs(5);

/// Two threads are plenty: DNS and the file sensor have their own, and slow
/// work runs on blocking threads.
pub fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()
}

pub async fn run(shutdown: impl Future<Output = ()>) -> anyhow::Result<()> {
    tracing::info!("Carbon service {} starting", env!("CARGO_PKG_VERSION"));

    let _writer = crate::logging::claim_writer()?;
    let modules = modules::all();
    let (events, _) = tokio::sync::broadcast::channel(32);
    let status = StatusHub::new(modules.clone(), events.clone());
    let context = ModuleContext {
        status: status.clone(),
        stopping: Default::default(),
        events,
        modules: modules.clone().into(),
        viewers: Default::default(),
        bait_index: Default::default(),
        dns_names: Default::default(),
        test: Default::default(),
    };

    for module in &modules {
        match module.start(context.clone()) {
            Ok(()) => tracing::info!(module = module.id(), "started"),
            Err(e) => {
                tracing::error!(module = module.id(), "failed to start: {e:#}");
                status.mark_start_failed(module.id(), format!("{e:#}"));
            }
        }
    }
    status.publish_if_changed();

    let watcher = status.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(HEALTH_INTERVAL);
        loop {
            tick.tick().await;
            watcher.publish_if_changed();
        }
    });

    shutdown.await;
    context.stopping.store(true, std::sync::atomic::Ordering::Release);
    tracing::info!("Carbon service stopping");
    for module in modules.iter().rev() {
        module.stop();
    }
    Ok(())
}
