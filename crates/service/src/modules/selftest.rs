//! Self test and verification suite: lets the user and CI verify that Carbon's
//! sensors, containment, network isolation, quarantine, restore, and trust
//! revocation actually work.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream, UdpSocket};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use carbon_proto::{
    CatchInfo, CheckOutcome, LatencyBreakdown, ModuleState, Outcome, Request, Response, TestCheck, TestReport,
};

use super::baits::index::{BaitHit, BaitIndex};
use super::guard::metrics::{LatencyTracker, MetricsBook};
use super::guard::quarantine;
use super::guard::store::{CatchStore, Trusted};
use super::guard::watch;
use super::{Module, ModuleContext, Reply};
use crate::logging;

const COOLDOWN: Duration = Duration::from_secs(10);
/// How long the guard has to report the catch: file events arrive in batches.
const WAIT: Duration = Duration::from_secs(6);
const POLL: Duration = Duration::from_millis(50);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Public DNS servers, reached by address so the test needs no lookup.
const ONLINE_CHECKS_V4: [([u8; 4], u16); 2] = [([1, 1, 1, 1], 443), ([9, 9, 9, 9], 443)];
const ONLINE_CHECKS_V6: [(Ipv6Addr, u16); 2] = [
    (Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111), 443),
    (Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe), 443),
];

const NO_INTERNET: &str = "The test program had no internet to begin with, so cutting it could not be checked. Another firewall may be blocking unknown programs.";

/// The test in progress, shared with the guard.
#[derive(Default)]
pub struct TestRun {
    program: Mutex<Option<PathBuf>>,
    caught: Mutex<Option<(Instant, CatchInfo, LatencyBreakdown)>>,
}

impl TestRun {
    pub fn is_program(&self, path: &Path) -> bool {
        let program = self.program.lock().expect("test lock");
        program.as_deref().is_some_and(|p| p.as_os_str().eq_ignore_ascii_case(path.as_os_str()))
    }

    /// The guard is done with the test program.
    pub fn caught(&self, info: CatchInfo, latency: LatencyBreakdown) {
        *self.caught.lock().expect("test lock") = Some((Instant::now(), info, latency));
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
    TestReport { problem: Some(problem.into()), checked_at: Some(unix_now()), ..Default::default() }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Shared {
    fn run(&self) -> TestReport {
        let Some(context) = self.context.get() else { return failed("Carbon is still starting.") };
        let Ok(_running) = self.running.try_lock() else { return failed("A test is already running.") };
        let site_blocked = context.modules.iter().find_map(|module| module.refuses_listed_site());
        let hits = context.bait_index.hits();
        let bait_count = hits.len();
        let bait = match self.claim(hits, Instant::now()) {
            Ok(bait) => bait,
            Err(reason) => return TestReport { site_blocked, ..failed(reason) },
        };

        let unreadable_before = watch::EVENTS_UNREADABLE.load(Ordering::Relaxed);
        let program = logging::data_dir().join("selftest").join("carbon-test.exe");
        let mut report = match copy_self(&program) {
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

        let unreadable_after = watch::EVENTS_UNREADABLE.load(Ordering::Relaxed);
        let events_lost = unreadable_after.saturating_sub(unreadable_before);

        let (quarantine_ok, restore_ok, quarantine_note) = verify_quarantine_roundtrip(&logging::data_dir().join("selftest"));
        let trust_ok = verify_trust_revocation();
        let multiuser_ok = verify_multiuser_isolation();

        let guard_running = context
            .modules
            .iter()
            .find(|m| m.id() == "guard")
            .is_some_and(|m| matches!(m.health(), ModuleState::Running));

        let mut checks = vec![
            TestCheck {
                id: "file_watch".into(),
                label: "File monitoring (ETW)".into(),
                outcome: if guard_running && watch::query_session_stats().active {
                    CheckOutcome::Passed
                } else {
                    CheckOutcome::Failed
                },
                detail: Some(if guard_running && watch::query_session_stats().active {
                    "ETW session active".into()
                } else {
                    "ETW session inactive or Guard degraded".into()
                }),
                duration_ms: None,
            },
            TestCheck {
                id: "bait_integrity".into(),
                label: "Bait file present and indexed".into(),
                outcome: if bait_count > 0 && bait.path.is_file() {
                    CheckOutcome::Passed
                } else {
                    CheckOutcome::Failed
                },
                detail: Some(format!("{bait_count} indexed")),
                duration_ms: None,
            },
            TestCheck {
                id: "detection".into(),
                label: "Detection".into(),
                outcome: if report.caught_in_ms.is_some() {
                    CheckOutcome::Passed
                } else {
                    CheckOutcome::Failed
                },
                detail: report.caught_in_ms.map(|ms| format!("{ms} ms")),
                duration_ms: report.caught_in_ms,
            },
            bool_check("freeze", "Process suspension", report.frozen, None),
            bool_check("isolate_ipv4", "IPv4 isolation", report.offline, None),
            bool_check("isolate_ipv6", "IPv6 isolation", report.offline_ipv6, None),
            bool_check("isolate_udp", "UDP isolation", report.offline_udp, None),
            bool_check("quarantine", "Quarantine encryption (synthetic)", Some(quarantine_ok), quarantine_note.clone()),
            bool_check("restore", "Lossless restore (synthetic)", Some(restore_ok), quarantine_note),
            bool_check("trust_revoke", "Trust store revocation (synthetic)", Some(trust_ok), None),
            bool_check("multiuser", "Multi-user path indexing (synthetic)", Some(multiuser_ok), None),
            bool_check("site_blocker", "Site blocker", site_blocked, None),
        ];

        if events_lost > 0 {
            checks.push(TestCheck {
                id: "events_lost".into(),
                label: "Event integrity".into(),
                outcome: CheckOutcome::Failed,
                detail: Some(format!("{events_lost} unreadable ETW events")),
                duration_ms: None,
            });
        }

        report.bait = Some(bait.title.clone());
        report.site_blocked = site_blocked;
        report.quarantine_verified = Some(quarantine_ok);
        report.restore_verified = Some(restore_ok);
        report.events_lost = Some(events_lost);
        report.checked_at = Some(unix_now());
        report.checks = checks;
        report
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

fn bool_check(id: &str, label: &str, value: Option<bool>, detail: Option<String>) -> TestCheck {
    let outcome = match value {
        Some(true) => CheckOutcome::Passed,
        Some(false) => CheckOutcome::Failed,
        None => CheckOutcome::Skipped,
    };
    TestCheck { id: id.into(), label: label.into(), outcome, detail, duration_ms: None }
}

fn open_bait(context: &ModuleContext, program: &Path, bait: &BaitHit) -> TestReport {
    let was_online_v4 = probe(program, "test-online");
    let was_online_v6 = probe(program, "test-online-v6");
    let was_online_udp = probe(program, "test-online-udp");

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
        Some((at, info, latency)) => TestReport {
            caught_in_ms: Some(at.duration_since(opened).as_millis() as u64),
            frozen: Some(info.frozen),
            // Offline before the catch proves nothing about the block.
            offline: was_online_v4.then(|| info.offline && !probe(program, "test-online")),
            offline_ipv6: was_online_v6.then(|| info.offline && !probe(program, "test-online-v6")),
            offline_udp: was_online_udp.then(|| info.offline && !probe(program, "test-online-udp")),
            problem: info.note.or_else(|| (!was_online_v4).then(|| NO_INTERNET.into())),
            latency: Some(latency),
            ..Default::default()
        },
        None => failed("Carbon did not notice the test program open a bait. Check the service in Settings."),
    };
    // Frozen or not, this run is over. The guard then forgets it.
    let _ = child.kill();
    let _ = child.wait();
    report
}

fn verify_quarantine_roundtrip(base_dir: &Path) -> (bool, bool, Option<String>) {
    let dir = base_dir.join(format!("qcheck-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let run = || -> anyhow::Result<(bool, bool)> {
        std::fs::create_dir_all(&dir)?;
        let original = dir.join("synthetic.bin");
        let payload = b"CARBON_SYNTHETIC_VERIFICATION_PAYLOAD_0123456789";
        std::fs::write(&original, payload)?;
        let expected_sha = quarantine::digest(&original)?;

        let qdir = dir.join("q");
        let stored = quarantine::put_away(&original, &qdir, "selftest", Some(&expected_sha))?;
        let quarantined = !original.exists() && stored.exists() && std::fs::read(&stored)? != payload;

        quarantine::restore(&stored, &original, Some(&expected_sha))?;
        let restored = original.exists()
            && !stored.exists()
            && quarantine::digest(&original)? == expected_sha
            && std::fs::read(&original)? == payload;
        Ok((quarantined, restored))
    };
    let outcome = run();
    let _ = std::fs::remove_dir_all(&dir);
    match outcome {
        Ok((q, r)) => (q, r, None),
        Err(e) => (false, false, Some(format!("{e:#}"))),
    }
}

fn verify_trust_revocation() -> bool {
    let mut store = CatchStore::default();
    let path = PathBuf::from(r"C:\Synthetic\CarbonCheck\tool.exe");
    let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
    store.trusted.push(Trusted {
        path: path.clone(),
        sha256: Some(sha.clone()),
        added_at: unix_now(),
        scope: carbon_proto::TrustScope::PermanentVersion,
        expires_at: None,
        signed: None,
        motw: None,
    });
    let trusted_before = store.is_trusted(&path, Some(&sha));
    let wrong_hash_rejected = !store.is_trusted(&path, Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
    let removed = store.revoke_trust(&path, Some(&sha));
    let trusted_after = store.is_trusted(&path, Some(&sha));
    trusted_before && wrong_hash_rejected && removed && !trusted_after
}

fn verify_multiuser_isolation() -> bool {
    let index = BaitIndex::default();
    let user_a = PathBuf::from(r"C:\Users\Alice\AppData\Local\Synthetic\bait.txt");
    let user_b = PathBuf::from(r"C:\Users\Bob\AppData\Local\Synthetic\bait.txt");
    index.replace(vec![
        (user_a.clone(), "alice".into(), "Alice".into()),
        (user_b.clone(), "bob".into(), "Bob".into()),
    ]);
    let hits = index.hits();
    hits.len() == 2
        && hits.iter().any(|h| h.bait_id == "alice" && h.path == user_a)
        && hits.iter().any(|h| h.bait_id == "bob" && h.path == user_b)
}

/// Runs the offline synthetic verification suite (safe for CI and unprivileged terminals).
pub fn run_synthetic_suite(base_dir: &Path) -> Vec<TestCheck> {
    let mut checks = Vec::new();

    let t0 = Instant::now();
    let (q_ok, r_ok, q_err) = verify_quarantine_roundtrip(base_dir);
    let q_ms = t0.elapsed().as_millis() as u64;
    checks.push(TestCheck {
        id: "quarantine".into(),
        label: "Quarantine encryption and integrity".into(),
        outcome: if q_ok { CheckOutcome::Passed } else { CheckOutcome::Failed },
        detail: q_err.clone(),
        duration_ms: Some(q_ms),
    });
    checks.push(TestCheck {
        id: "restore".into(),
        label: "Lossless restore".into(),
        outcome: if r_ok { CheckOutcome::Passed } else { CheckOutcome::Failed },
        detail: q_err,
        duration_ms: Some(q_ms),
    });

    let t1 = Instant::now();
    let trust_ok = verify_trust_revocation();
    checks.push(TestCheck {
        id: "trust_revoke".into(),
        label: "Trust revocation".into(),
        outcome: if trust_ok { CheckOutcome::Passed } else { CheckOutcome::Failed },
        detail: None,
        duration_ms: Some(t1.elapsed().as_millis() as u64),
    });

    let t2 = Instant::now();
    let multi_ok = verify_multiuser_isolation();
    checks.push(TestCheck {
        id: "multiuser".into(),
        label: "Multi-user bait isolation".into(),
        outcome: if multi_ok { CheckOutcome::Passed } else { CheckOutcome::Failed },
        detail: None,
        duration_ms: Some(t2.elapsed().as_millis() as u64),
    });

    let t3 = Instant::now();
    let book = MetricsBook::default();
    for _ in 0..500 {
        let mut tr = LatencyTracker::from_received(Instant::now());
        tr.mark_identified();
        tr.mark_decided();
        tr.mark_frozen();
        tr.mark_isolated();
        tr.mark_forensics();
        book.record(tr.breakdown());
    }
    let summary = book.summary();
    let metrics_ok = summary.samples == 500 && summary.freeze_p99_ms.is_some() && summary.events_lost == 0;
    checks.push(TestCheck {
        id: "metrics_load".into(),
        label: "Metrics ring under 500-event burst".into(),
        outcome: if metrics_ok { CheckOutcome::Passed } else { CheckOutcome::Failed },
        detail: Some(format!(
            "samples={} p99={}ms lost={}",
            summary.samples,
            summary.freeze_p99_ms.unwrap_or(0),
            summary.events_lost
        )),
        duration_ms: Some(t3.elapsed().as_millis() as u64),
    });

    checks
}

pub fn run_cli_suite() -> anyhow::Result<()> {
    let dir = std::env::temp_dir().join("carbon-selftest-cli");
    let checks = run_synthetic_suite(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    let mut failed_count = 0usize;
    for check in &checks {
        let tag = match check.outcome {
            CheckOutcome::Passed => "PASS",
            CheckOutcome::Failed => {
                failed_count += 1;
                "FAIL"
            }
            CheckOutcome::Skipped => "SKIP",
        };
        let extra = check.detail.as_deref().unwrap_or("");
        println!("[{tag}] {:<36} {extra}", check.label);
    }
    println!("Summary: {}/{} passed", checks.len() - failed_count, checks.len());
    anyhow::ensure!(failed_count == 0, "{failed_count} verification checks failed");
    Ok(())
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

/// Runs a second copy of the test program with a specific network probe subcommand.
fn probe(program: &Path, arg: &str) -> bool {
    Command::new(program)
        .arg(arg)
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

/// `carbon-svc test-online`: whether this program can reach the internet over IPv4 TCP.
pub fn is_online() -> bool {
    ONLINE_CHECKS_V4
        .iter()
        .any(|&address| TcpStream::connect_timeout(&SocketAddr::from(address), Duration::from_secs(3)).is_ok())
}

/// `carbon-svc test-online-v6`: whether this program can reach the internet over IPv6 TCP.
pub fn is_online_ipv6() -> bool {
    ONLINE_CHECKS_V6.iter().any(|&(ip, port)| {
        let addr = SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0));
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok()
    })
}

/// `carbon-svc test-online-udp`: whether this program can complete a UDP DNS query.
pub fn is_online_udp() -> bool {
    // Minimal DNS query for "." (root NS) with RD=1.
    const QUERY: [u8; 17] = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01,
    ];
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else { return false };
    if socket.set_read_timeout(Some(Duration::from_secs(2))).is_err() {
        return false;
    }
    for &(ip, _) in &ONLINE_CHECKS_V4 {
        let target = SocketAddr::from((ip, 53));
        if socket.send_to(&QUERY, target).is_ok() {
            let mut buf = [0u8; 64];
            if socket.recv_from(&mut buf).is_ok() {
                return true;
            }
        }
    }
    false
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

    #[test]
    fn synthetic_verification_suite_passes() {
        let dir = std::env::temp_dir().join(format!("carbon-selftest-suite-{}", std::process::id()));
        let checks = run_synthetic_suite(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(checks.len() >= 5);
        for check in &checks {
            assert_eq!(check.outcome, CheckOutcome::Passed, "failed check: {} ({:?})", check.id, check.detail);
        }
    }
}
