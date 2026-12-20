//! Starts and stops the Carbon service through Windows.

use std::time::{Duration, Instant};

use windows_service::Error;
use windows_service::service::{Service, ServiceAccess, ServiceExitCode, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

const SERVICE_NAME: &str = "Carbon";
const START_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(60);

const ACCESS_DENIED: i32 = 5;
const ALREADY_RUNNING: i32 = 1056;
const DISABLED: i32 = 1058;
const NOT_INSTALLED: i32 = 1060;

#[derive(Debug, PartialEq)]
pub enum ServiceError {
    /// Only an administrator may do this.
    NeedsAdmin,
    Failed(String),
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NeedsAdmin => write!(f, "Windows only lets an administrator do this."),
            Self::Failed(reason) => write!(f, "{reason}"),
        }
    }
}

impl From<Error> for ServiceError {
    fn from(error: Error) -> Self {
        let Error::Winapi(error) = error else { return Self::Failed(error.to_string()) };
        match error.raw_os_error() {
            Some(ACCESS_DENIED) => Self::NeedsAdmin,
            Some(DISABLED) => Self::Failed("The Carbon service is disabled in Windows Services.".into()),
            Some(NOT_INSTALLED) => Self::Failed("The Carbon service is not installed. Run the Carbon installer again.".into()),
            _ => Self::Failed(format!("Windows refused a change to the Carbon service: {error}")),
        }
    }
}

/// Returns once Windows reports the service as running.
pub fn start() -> Result<(), ServiceError> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)?;
    let deadline = Instant::now() + START_TIMEOUT;
    // It may still be stopping from before, and can only start after that.
    if wait_while(&service, ServiceState::StopPending, deadline)? == ServiceState::Stopped {
        match manager.open_service(SERVICE_NAME, ServiceAccess::START)?.start::<&str>(&[]) {
            Err(Error::Winapi(error)) if error.raw_os_error() == Some(ALREADY_RUNNING) => {}
            other => other?,
        }
    }
    match wait_while(&service, ServiceState::StartPending, deadline)? {
        ServiceState::Running => Ok(()),
        _ => Err(ServiceError::Failed("The Carbon service did not stay on. Its logs may say why.".into())),
    }
}

/// Returns once Windows reports the service as stopped. Never changes how it
/// starts, and never ends it by force.
pub fn stop() -> Result<(), ServiceError> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)?;
    let deadline = Instant::now() + STOP_TIMEOUT;
    if wait_while(&service, ServiceState::StartPending, deadline)? == ServiceState::Running {
        service.stop()?;
    }
    wait_while(&service, ServiceState::Running, deadline)?;
    wait_while(&service, ServiceState::StopPending, deadline)?;
    let status = service.query_status()?;
    if status.current_state == ServiceState::Stopped && status.exit_code == ServiceExitCode::NO_ERROR {
        Ok(())
    } else {
        Err(ServiceError::Failed("The Carbon service did not stop cleanly. Its logs may say why.".into()))
    }
}

fn wait_while(service: &Service, state: ServiceState, deadline: Instant) -> Result<ServiceState, ServiceError> {
    loop {
        let current = service.query_status()?.current_state;
        if current != state {
            return Ok(current);
        }
        if Instant::now() >= deadline {
            return Err(ServiceError::Failed("The Carbon service is taking too long to answer Windows.".into()));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
