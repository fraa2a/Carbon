//! Jobs that take an administrator. Carbon itself runs without those rights:
//! for one job it starts a second copy of itself behind the Windows permission
//! prompt, which does that job and closes.

use std::sync::mpsc;
use std::time::Duration;

use carbon_client::{Connection, Request};
use tauri::{AppHandle, Manager};
use windows::Win32::Foundation::HWND;

use crate::{service, shell};

/// First argument of the elevated copy. The job follows.
const FLAG: &str = "--elevated";

pub enum Job {
    StartService,
    StopService,
    Send(Request),
}

impl Job {
    /// Hex keeps the quotes of the JSON out of the command line.
    fn to_argument(&self) -> Result<String, String> {
        Ok(match self {
            Job::StartService => "start".into(),
            Job::StopService => "stop".into(),
            Job::Send(request) => {
                let json = serde_json::to_vec(request).map_err(|e| e.to_string())?;
                json.iter().map(|byte| format!("{byte:02x}")).collect()
            }
        })
    }

    fn from_argument(argument: &str) -> Option<Self> {
        match argument {
            "start" => Some(Job::StartService),
            "stop" => Some(Job::StopService),
            hex => {
                let pairs = hex.as_bytes().chunks(2).map(|pair| std::str::from_utf8(pair).ok());
                let json: Option<Vec<u8>> = pairs.map(|pair| u8::from_str_radix(pair?, 16).ok()).collect();
                serde_json::from_slice(&json?).ok().map(Job::Send)
            }
        }
    }

    fn run(self) -> Result<(), String> {
        match self {
            Job::StartService => service::start().map_err(|e| e.to_string()),
            Job::StopService => service::stop().map_err(|e| e.to_string()),
            Job::Send(request) => send(request),
        }
    }
}

/// Runs the job behind the permission prompt and waits for it, so never call
/// it on the main thread. The elevated copy shows its own errors: an empty
/// message means the user has already seen why it failed.
pub fn ask(app: &AppHandle, job: &Job) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let arguments = format!("{FLAG} {}", job.to_argument()?);
    let owner = app.get_webview_window("main").and_then(|window| window.hwnd().ok()).map(|hwnd| HWND(hwnd.0));
    match shell::run_elevated(owner, &exe, &arguments) {
        Ok(process) if process.wait() == 0 => Ok(()),
        Ok(_) => Err(String::new()),
        Err(_) => Err("Nothing changed: Windows needs your permission for this.".into()),
    }
}

/// The whole life of the elevated copy: its exit code, or `None` when this is
/// the ordinary app.
pub fn run_if_asked() -> Option<i32> {
    let mut arguments = std::env::args().skip(1);
    if arguments.next()? != FLAG {
        return None;
    }
    let job = arguments.next().as_deref().and_then(Job::from_argument);
    let result = job.ok_or_else(|| "Carbon did not understand what to do.".to_owned()).and_then(Job::run);
    Some(match result {
        Ok(()) => 0,
        Err(reason) => {
            shell::tell(&reason);
            1
        }
    })
}

fn send(request: Request) -> Result<(), String> {
    let (changed, connection) = mpsc::channel();
    let client = carbon_client::start("carbon-elevated", move |state| {
        let _ = changed.send(state.connection.clone());
    })
    .map_err(|e| e.to_string())?;
    loop {
        match connection.recv_timeout(Duration::from_secs(10)) {
            Ok(Connection::Connected) => break,
            Ok(Connection::Connecting) => {}
            Ok(Connection::Unavailable { reason }) => return Err(format!("{reason}.")),
            Err(_) => return Err("The Carbon service does not answer.".into()),
        }
    }
    tauri::async_runtime::block_on(client.request(request)).map(drop).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_survives_the_command_line() {
        let request = Request::SetAppBlocked { path: r#"C:\Città "x"\a b.exe"#.into(), blocked: false };
        let argument = Job::Send(request.clone()).to_argument().unwrap();
        assert!(argument.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(matches!(Job::from_argument(&argument), Some(Job::Send(read)) if read == request));
        assert!(Job::from_argument("zz").is_none());
        assert!(Job::from_argument("é1").is_none());
    }
}
