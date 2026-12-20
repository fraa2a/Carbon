//! Self test: lets the user see that a catch really happens.
//!
//! A copy of this program, kept in Carbon's own folder, opens one bait. The
//! guard treats it like any other program, so it must end up frozen and cut
//! off the internet. The test then closes it and leaves nothing behind.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use carbon_proto::{CatchInfo, ModuleState, Outcome, Request, Response, TestReport};

use super::baits::index::BaitHit;
use super::{Module, ModuleContext, Reply};
use crate::logging;

const COOLDOWN: Duration = Duration::from_secs(10);
/// How long the guard has to report the catch: file events arrive in batches.
const WAIT: Duration = Duration::from_secs(6);
const POLL: Duration = Duration::from_millis(50);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Public DNS servers, reached by address so the test needs no lookup.
const ONLINE_CHECKS: [([u8; 4], u16); 2] = [([1, 1, 1, 1], 443), ([9, 9, 9, 9], 443)];

const NO_INTERNET: &str = "The test program had no internet to begin with, so cutting it could not be checked. Another firewall may be blocking unknown programs.";

/// The test in progress, shared with the guard.
#[derive(Default)]
pub struct TestRun {
    program: Mutex<Option<PathBuf>>,
    caught: Mutex<Option<(Instant, CatchInfo)>>,
}

impl TestRun {
    pub fn is_program(&self, path: &Path) -> bool {
        let program = self.program.lock().expect("test lock");
        program.as_deref().is_some_and(|p| p.as_os_str().eq_ignore_ascii_case(path.as_os_str()))
    }

    /// The guard is done with the test program.
    pub fn caught(&self, info: CatchInfo) {
        *self.caught.lock().expect("test lock") = Some((Instant::now(), info));
    }

    fn set(&self, program: Option<PathBuf>) {
        *self.program.lock().expect("test lock") = program;
        *self.caught.lock().expect("test lock") = None;
    }
}

#[derive(Default)]
pub struct SelfTest {
    shared: Arc<Shared>,
}

#[derive(Default)]
struct Shared {
    context: OnceLock<ModuleContext>,
    last_run: Mutex<Option<Instant>>,
    running: Mutex<()>,
}

impl Module for SelfTest {
    fn id(&self) -> &'static str {
        "selftest"
    }

    fn name(&self) -> &'static str {
        "Self test"
    }

    fn start(&self, context: ModuleContext) -> anyhow::Result<()> {
        let _ = self.shared.context.set(context);
        Ok(())
    }

    fn health(&self) -> ModuleState {
        match self.shared.context.get() {
            Some(_) => ModuleState::Running,
            None => ModuleState::Stopped,
        }
    }

    fn handle(&self, request: &Request) -> Option<Reply> {
        if !matches!(request, Request::RunSafeTest) {
            return None;
        }
        let shared = self.shared.clone();
        Some(Box::pin(async move {
            let report = tokio::task::spawn_blocking(move || shared.run())
                .await
                .unwrap_or_else(|e| failed(format!("The test stopped halfway: {e}.")));
            Outcome::Ok(Response::SafeTest { report })
        }))
    }
}

fn failed(problem: impl Into<String>) -> TestReport {
    TestReport { problem: Some(problem.into()), ..Default::default() }
}

impl Shared {
    fn run(&self) -> TestReport {
        let Some(context) = self.context.get() else { return failed("Carbon is still starting.") };
        let Ok(_running) = self.running.try_lock() else { return failed("A test is already running.") };
        let site_blocked = context.modules.iter().find_map(|module| module.refuses_listed_site());
        let bait = match self.claim(context.bait_index.hits(), Instant::now()) {
            Ok(bait) => bait,
            Err(reason) => return TestReport { site_blocked, ..failed(reason) },
        };

        let program = logging::data_dir().join("selftest").join("carbon-test.exe");
        let report = match copy_self(&program) {
            Ok(()) => {
                context.test.set(Some(program.clone()));
                let report = open_bait(context, &program, &bait);
                for module in context.modules.iter() {
                    module.end_test();
                }
                context.test.set(None);
                report
            }
            Err(e) => failed(format!("The test program could not be prepared: {e}.")),
        };
        remove(&program);
        TestReport { bait: Some(bait.title.clone()), site_blocked, ..report }
    }

    /// Picks the bait to open and starts the cooldown.
    fn claim(&self, hits: Vec<Arc<BaitHit>>, now: Instant) -> Result<Arc<BaitHit>, &'static str> {
        let bait = hits
            .into_iter()
            .find(|hit| hit.path.is_file())
            .ok_or("No baits are in place, so there is nothing to catch a thief with. Turn some on first.")?;
        let mut last = self.last_run.lock().expect("selftest lock");
        if last.is_some_and(|at| now.duration_since(at) < COOLDOWN) {
            return Err("A test just ran. Wait a few seconds before testing again.");
        }
        *last = Some(now);
        Ok(bait)
    }
}

fn open_bait(context: &ModuleContext, program: &Path, bait: &BaitHit) -> TestReport {
    let was_online = reaches_internet(program);
    let mut child = match opener(program, &bait.path) {
        Ok(child) => child,
        Err(e) => return failed(format!("The test program could not start: {e}.")),
    };
    let opened = Instant::now();
    // Its input stays open: the program waits on it until it is closed.
    if let Some(input) = child.stdin.as_mut()
        && let Err(e) = input.write_all(b"g").and_then(|()| input.flush())
    {
        let _ = child.kill();
        return failed(format!("The test program closed too early: {e}."));
    }

    let caught = loop {
        if let Some(caught) = context.test.caught.lock().expect("test lock").take() {
            break Some(caught);
        }
        if opened.elapsed() > WAIT {
            break None;
        }
        std::thread::sleep(POLL);
    };
    let report = match caught {
        Some((at, info)) => TestReport {
            caught_in_ms: Some(at.duration_since(opened).as_millis() as u64),
            frozen: Some(info.frozen),
            // Offline before the catch proves nothing about the block.
            offline: was_online.then(|| info.offline && !reaches_internet(program)),
            problem: info.note.or_else(|| (!was_online).then(|| NO_INTERNET.into())),
            ..Default::default()
        },
        None => failed("Carbon did not notice the test program open a bait. Check the service in Settings."),
    };
    // Frozen or not, this run is over. The guard then forgets it.
    let _ = child.kill();
    let _ = child.wait();
    report
}

fn copy_self(program: &Path) -> io::Result<()> {
    if let Some(dir) = program.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::copy(std::env::current_exe()?, program).map(|_| ())
}

/// Windows can hold a program's file for a moment after it closes.
fn remove(program: &Path) {
    for _ in 0..20 {
        match std::fs::remove_file(program) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => std::thread::sleep(Duration::from_millis(100)),
            _ => return,
        }
    }
    tracing::warn!(path = %program.display(), "cannot delete the test program, the next test replaces it");
}

fn opener(program: &Path, bait: &Path) -> io::Result<Child> {
    Command::new(program)
        .arg("test-open")
        .arg(bait)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
}

/// Runs a second copy of the test program that only tries to connect.
fn reaches_internet(program: &Path) -> bool {
    Command::new(program)
        .arg("test-online")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|status| status.success())
}

/// `carbon-svc test-open <bait>`: waits for a go, reads the bait, then waits
/// for its input to close, so it is still there when the guard acts.
pub fn open_on_request(bait: Option<OsString>) -> anyhow::Result<()> {
    let bait = bait.ok_or_else(|| anyhow::anyhow!("no bait to open"))?;
    let mut input = io::stdin().lock();
    input.read_exact(&mut [0u8; 1])?;
    let _content = std::fs::read(bait)?;
    input.read_to_end(&mut Vec::new())?;
    Ok(())
}

/// `carbon-svc test-online`: whether this program can reach the internet.
pub fn is_online() -> bool {
    ONLINE_CHECKS
        .iter()
        .any(|&address| TcpStream::connect_timeout(&SocketAddr::from(address), Duration::from_secs(3)).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_a_bait_and_waits_between_runs() {
        let shared = Shared::default();
        let start = Instant::now();
        assert!(shared.claim(Vec::new(), start).unwrap_err().starts_with("No baits"));

        let path = std::env::current_exe().unwrap();
        let real = vec![Arc::new(BaitHit { bait_id: "test".into(), title: "Test".into(), path })];
        assert!(shared.claim(real.clone(), start).is_ok());
        assert!(shared.claim(real.clone(), start + Duration::from_secs(9)).is_err());
        assert!(shared.claim(real, start + COOLDOWN).is_ok());
    }
}
