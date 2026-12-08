//! carbon-svc: the Carbon Windows service.
//!
//! Usage:
//!   carbon-svc            started by the Service Control Manager
//!   carbon-svc console    runs in this terminal until Ctrl+C (development)
//!   carbon-svc install    registers the service (administrator)
//!   carbon-svc uninstall  stops and removes the service and its baits (administrator)
//!   carbon-svc baits plan|check|watch|remove-all
//!
//! Set CARBON_BAIT_ROOT to a folder to plant there as a pretend user, and
//! CARBON_DATA_DIR to keep a development store apart from the real one.

mod app;
mod cli;
mod ipc;
mod logging;
mod modules;
mod service_host;
mod status;

use anyhow::{Result, bail};

fn main() -> Result<()> {
    let command = std::env::args().nth(1);
    match command.as_deref() {
        None => service_host::run_as_service(),
        Some("console") => {
            logging::to_console();
            run_console()
        }
        Some("install") => service_host::install(),
        Some("uninstall") => service_host::uninstall(),
        Some("baits") => cli::baits(std::env::args().nth(2).as_deref()),
        Some(other) => bail!("unknown command `{other}`; use console, install, uninstall or baits"),
    }
}

fn run_console() -> Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(async {
        let shutdown = async {
            if let Err(e) = tokio::signal::ctrl_c().await {
                tracing::error!("cannot listen for Ctrl+C: {e}");
            }
        };
        app::run(shutdown).await
    })
}
