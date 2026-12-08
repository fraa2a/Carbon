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
    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        )
        .context("the Carbon service is not installed")?;

    if service.query_status()?.current_state != ServiceState::Stopped {
        service.stop()?;
        for _ in 0..50 {
            if service.query_status()?.current_state == ServiceState::Stopped {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    service.delete()?;
    println!("Carbon service removed.");
    // After the service stopped, so nothing replants while we remove.
    let lifted = crate::modules::guard::remove_all_blocks()?;
    let lifted = lifted + crate::modules::apps::remove_all_rules()?;
    println!("Lifted {lifted} firewall blocks.");
    crate::cli::restore_dns()?;
    crate::cli::remove_all()
}
