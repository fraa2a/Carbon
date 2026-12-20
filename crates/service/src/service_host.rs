//! Glue between the Windows Service Control Manager and [`crate::app`].

use std::ffi::OsString;
use std::time::Duration;

use anyhow::{Context, Result};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::{app, logging};

pub const SERVICE_NAME: &str = "Carbon";
const DISPLAY_NAME: &str = "Carbon Protection";
const DESCRIPTION: &str = "Plants bait files, catches programs that steal them, and filters network traffic.";
const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

define_windows_service!(ffi_service_main, service_main);

pub fn run_as_service() -> Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).context(
        "not started by Windows; run `carbon-svc console` to try it in a terminal",
    )
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = logging::to_file() {
        // No log file and no console: nothing else can record this.
        eprintln!("cannot open the service log: {e}");
    }
    if let Err(e) = run_service() {
        tracing::error!("service ended with an error: {e:#}");
    }
}

fn run_service() -> Result<()> {
    let (stop_sender, stop_receiver) = tokio::sync::oneshot::channel::<()>();
    let mut stop_sender = Some(stop_sender);

    let status_handle = service_control_handler::register(SERVICE_NAME, move |control| {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Some(sender) = stop_sender.take() {
                    let _ = sender.send(());
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    })?;

    let report = |state: ServiceState, accepted: ServiceControlAccept, code: u32| ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: state,
        controls_accepted: accepted,
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };

    status_handle.set_service_status(report(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
    ))?;

    let result = tokio::runtime::Runtime::new()
        .context("starting the async runtime")
        .and_then(|runtime| {
            runtime.block_on(app::run(async {
                let _ = stop_receiver.await;
            }))
        });

    let exit_code = if result.is_ok() { 0 } else { 1 };
    status_handle.set_service_status(report(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit_code,
    ))?;
    result
}

pub fn install() -> Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .context("cannot reach the service manager; run as administrator")?;

    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: SERVICE_TYPE,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe()?,
        launch_arguments: vec![],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = manager
        .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
        .context("cannot create the service")?;
    service.set_description(DESCRIPTION)?;
    // While the site blocker is on, the PC's DNS points at this service: if
    // it crashed and stayed down, no site would open. Windows restarts it.
    let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(2) };
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart.clone(), restart.clone(), restart]),
        })
        .context("cannot tell Windows to restart the service after a crash")?;
    service.start::<&str>(&[]).context("service created but did not start")?;
    println!("Carbon service installed and started.");
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("cannot reach the service manager; run as administrator")?;
    let service = match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) {
        Ok(service) => Some(service),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => None,
        Err(e) => return Err(e).context("cannot verify the service status"),
    };
    if let Some(service) = &service {
        let state = service.query_status()?.current_state;
        if !matches!(state, ServiceState::Stopped | ServiceState::StopPending) {
            service.stop()?;
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while service.query_status()?.current_state != ServiceState::Stopped {
            anyhow::ensure!(std::time::Instant::now() < deadline, "Carbon did not stop; recovery files and registration were retained");
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    // Always try independent operations, even when SCM was removed by an
    // earlier version. Preserve the recovery tools on any outstanding error.
    let _writer = logging::claim_writer()?;
    check_cleanup([
        ("pending decisions", crate::modules::guard::release_holds()),
        ("catch rules", crate::modules::guard::remove_all_blocks().map(drop)),
        ("app rules", crate::modules::apps::remove_all_rules().map(drop)),
        ("DNS", crate::cli::restore_dns()),
        ("baits", crate::cli::remove_all()),
    ])?;
    if let Some(service) = service {
        service.delete()?;
    }
    println!("Carbon cleanup completed.");
    Ok(())
}

fn check_cleanup<const N: usize>(steps: [(&str, Result<()>); N]) -> Result<()> {
    let errors: Vec<_> = steps.into_iter().filter_map(|(name, result)| {
        result.err().map(|e| format!("{name}: {e:#}"))
    }).collect();
    anyhow::ensure!(errors.is_empty(), "Cleanup pending, retry uninstall: {}", errors.join("; "));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reports_all_failures_without_losing_completed_steps() {
        let error = check_cleanup([
            ("one", Err(anyhow::anyhow!("first"))),
            ("two", Ok(())),
            ("three", Err(anyhow::anyhow!("third"))),
        ]).unwrap_err().to_string();
        assert!(error.contains("one: first") && error.contains("three: third"));
        assert!(!error.contains("two"));
        assert!(check_cleanup([("retry", Ok(()))]).is_ok());
    }
}
