//! Self test: lets the user see that a catch really happens.
//!
//! A `cmd.exe` started by Carbon reads one bait and then waits. The guard
//! treats it like any other program, so it is frozen and shows up as a catch.

use std::io;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use carbon_proto::{ModuleState, Outcome, Request, Response};

use super::baits::index::BaitHit;
use super::{Module, ModuleContext, Reply};

const COOLDOWN: Duration = Duration::from_secs(10);
/// How long the guard has to report the catch: file events arrive in batches.
const WAIT: Duration = Duration::from_secs(6);
const POLL: Duration = Duration::from_millis(200);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Default)]
pub struct SelfTest {
    shared: Arc<Shared>,
}

#[derive(Default)]
struct Shared {
    context: OnceLock<ModuleContext>,
    last_run: Mutex<Option<Instant>>,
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
            let (triggered, detail) = shared.run().await;
            Outcome::Ok(Response::SafeTest { triggered, detail })
        }))
    }
}

impl Shared {
    /// Whether the guard caught the test, and what to tell the user.
    async fn run(&self) -> (bool, String) {
        let Some(context) = self.context.get() else { return (false, "Carbon is still starting.".into()) };
        let bait = match self.claim(context.bait_index.hits(), Instant::now()) {
            Ok(bait) => bait,
            Err(reason) => return (false, reason.into()),
        };
        let since = unix_now();
        let mut child = match reader(&bait.path) {
            Ok(child) => child,
            Err(e) => return (false, format!("The test program could not start: {e}.")),
        };
        let pid = child.id();
        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline {
            tokio::time::sleep(POLL).await;
            if caught(context, pid, since).await {
                // The child is left to the user's decision. Dropping it closes
                // its input, so it ends by itself once unfrozen.
                let detail = format!(
                    "Carbon caught the test: cmd.exe (PID {pid}) opened '{}'. Check Home or History, then unfreeze it once or remove it. Do not trust it.",
                    bait.title
                );
                return (true, detail);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        (false, "Carbon did not catch the test. Check that Thief catcher is running and that cmd.exe is not trusted.".into())
    }

    /// Picks the bait to read and starts the cooldown.
    fn claim(&self, hits: Vec<Arc<BaitHit>>, now: Instant) -> Result<Arc<BaitHit>, &'static str> {
        let bait = hits
            .into_iter()
            .find(|hit| hit.path.is_file())
            .ok_or("No bait files are armed yet. Check Baits first.")?;
        let mut last = self.last_run.lock().expect("selftest lock");
        if last.is_some_and(|at| now.duration_since(at) < COOLDOWN) {
            return Err("A test just ran. Wait a few seconds before testing again.");
        }
        *last = Some(now);
        Ok(bait)
    }
}

/// A `cmd.exe` that reads `bait`, then waits until its input closes, so it is
/// still there when the guard learns of the open.
fn reader(bait: &Path) -> io::Result<Child> {
    let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()));
    Command::new(windows.join(r"System32\cmd.exe"))
        .raw_arg(format!(r#"/d /s /c "type "{}" >nul & set /p done=""#, bait.display()))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
}

/// Asks whichever module keeps the catches, as a front end would.
async fn caught(context: &ModuleContext, pid: u32, since: u64) -> bool {
    let Some(reply) = context.modules.iter().find_map(|module| module.handle(&Request::ListCatches)) else {
        return false;
    };
    matches!(reply.await, Outcome::Ok(Response::Catches { catches }) if catches.iter().any(|c| c.pid == pid && c.at >= since))
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(path: PathBuf) -> Arc<BaitHit> {
        Arc::new(BaitHit { bait_id: "test".into(), title: "Test".into(), path })
    }

    #[test]
    fn needs_a_bait_and_waits_between_runs() {
        let shared = Shared::default();
        let start = Instant::now();
        assert!(shared.claim(Vec::new(), start).unwrap_err().starts_with("No bait files"));

        let real = vec![hit(std::env::current_exe().unwrap())];
        assert!(shared.claim(real.clone(), start).is_ok());
        assert!(shared.claim(real.clone(), start + Duration::from_secs(9)).is_err());
        assert!(shared.claim(real, start + COOLDOWN).is_ok());
    }

    #[test]
    fn reader_stays_until_its_input_closes() {
        // Spaces and `&` must survive cmd's quoting.
        let path = std::env::temp_dir().join(format!("carbon self & test {}.txt", std::process::id()));
        std::fs::write(&path, "x").unwrap();
        let mut child = reader(&path).unwrap();
        std::thread::sleep(Duration::from_millis(500));
        assert!(child.try_wait().unwrap().is_none());
        drop(child.stdin.take());
        child.wait().unwrap();
        std::fs::remove_file(path).unwrap();
    }
}
