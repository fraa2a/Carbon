//! carbon-svc: the Carbon Windows service.
//!
//! Usage:
//!   carbon-svc            started by the Service Control Manager
//!   carbon-svc console    runs in this terminal until Ctrl+C (development)
//!   carbon-svc install    registers the service (administrator)
//!   carbon-svc uninstall  stops and removes the service and its baits (administrator)
//!   carbon-svc baits plan|check|watch|remove-all
//!   carbon-svc shield restore   gives every network adapter its own DNS back (administrator)
//!
//! Set CARBON_BAIT_ROOT to a folder to plant there as a pretend user, and
//! CARBON_DATA_DIR to keep a development store apart from the real one.
//! CARBON_SHIELD_ADAPTERS=off serves DNS on 127.0.0.1 without pointing the
//! network adapters at it.

mod app;
mod cli;
mod ipc;
mod logging;
mod modules;
mod service_host;
mod status;
mod system;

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
        // Only the self test starts these, from its own copy of this program.
        Some("test-open") => modules::selftest::open_on_request(std::env::args_os().nth(2)),
        Some("test-online") => std::process::exit(i32::from(!modules::selftest::is_online())),
        Some("test-online-v6") => std::process::exit(i32::from(!modules::selftest::is_online_ipv6())),
        Some("test-online-udp") => std::process::exit(i32::from(!modules::selftest::is_online_udp())),
        Some("selftest-suite") => modules::selftest::run_cli_suite(),
        Some("baits") => cli::baits(std::env::args().nth(2).as_deref()),
        Some("shield") => cli::shield(std::env::args().nth(2).as_deref()),
        Some(other) => bail!("unknown command `{other}`; use console, install, uninstall, baits or shield"),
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
