//! Self-protection and integrity surveillance module.
//!
//! Monitors Carbon's own binaries on disk, detects Windows sleep/resume gaps,
//! and keeps a bounded history of protection interruptions.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use carbon_proto::ModuleState;
use serde::{Deserialize, Serialize};

use super::guard::quarantine;
use super::{Module, ModuleContext};
use crate::logging;

const CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Binaries whose size and times have not moved are only read in full this
/// often, in checks.
const FULL_CHECK_EVERY: u32 = 20;
/// Wall-clock jump beyond monotonic elapsed time that indicates OS sleep/resume.
const SLEEP_GAP_SECS: u64 = 15;
const MAX_OUTAGES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutageRecord {
    pub detected_at: u64,
    pub duration_secs: u64,
    pub reason: String,
}

#[derive(Default)]
pub struct Integrity {
    shared: Arc<Shared>,
}

#[derive(Default)]
struct Shared {
    baselines: Mutex<Vec<(PathBuf, String)>>,
    outages: Mutex<VecDeque<OutageRecord>>,
    health: Mutex<Option<ModuleState>>,
}

impl Module for Integrity {
    fn id(&self) -> &'static str {
        "integrity"
    }

    fn name(&self) -> &'static str {
        "Self integrity"
    }

    fn start(&self, context: ModuleContext) -> anyhow::Result<()> {
        let baselines = capture_binary_baselines();
        *self.shared.baselines.lock().expect("integrity lock") = baselines;
        *self.shared.outages.lock().expect("integrity lock") = load_outages(&outages_path());
        *self.shared.health.lock().expect("integrity lock") = Some(ModuleState::Running);

        let shared = self.shared.clone();
        tokio::spawn(async move {
            let mut last_wall = unix_now();
            let mut last_mono = Instant::now();
            let mut interval = tokio::time::interval(CHECK_INTERVAL);
            interval.tick().await;
            let mut checks = 0u32;
            let mut stamps = Vec::new();
            while !context.stopping.load(std::sync::atomic::Ordering::Acquire) {
                interval.tick().await;
                if context.stopping.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let now_wall = unix_now();
                let mono_elapsed = last_mono.elapsed().as_secs();
                let wall_elapsed = now_wall.saturating_sub(last_wall);
                if wall_elapsed > mono_elapsed.saturating_add(SLEEP_GAP_SECS) {
                    let gap = wall_elapsed.saturating_sub(mono_elapsed);
                    tracing::info!(gap_secs = gap, "detected system suspend/resume gap; verifying integrity");
                    shared.record_outage(OutageRecord {
                        detected_at: now_wall,
                        duration_secs: gap,
                        reason: "System suspended or clock jumped".into(),
                    });
                }
                last_wall = now_wall;
                last_mono = Instant::now();

                let mut baselines = shared.baselines.lock().expect("integrity lock").clone();
                let now = baselines.iter().map(|(path, _)| stamp(path)).collect::<Vec<_>>();
                if now == stamps && now.iter().all(Option::is_some) && !checks.is_multiple_of(FULL_CHECK_EVERY) {
                    baselines.clear();
                }
                checks = checks.wrapping_add(1);
                let data_dir = logging::data_dir();
                let issue = tokio::task::spawn_blocking(move || verify_baselines(&baselines, &data_dir))
                    .await
                    .ok()
                    .flatten();
                // A binary that failed is read again until it is right.
                stamps = if issue.is_none() { now } else { Vec::new() };

                let next = match issue {
                    Some(reason) => {
                        tracing::error!("self-integrity alert: {reason}");
                        ModuleState::Degraded { reason }
                    }
                    None => ModuleState::Running,
                };
                let changed = {
                    let mut slot = shared.health.lock().expect("integrity lock");
                    if slot.as_ref() != Some(&next) {
                        *slot = Some(next);
                        true
                    } else {
                        false
                    }
                };
                if changed {
                    context.status.publish_if_changed();
                }
            }
        });
        Ok(())
    }

    fn health(&self) -> ModuleState {
        self.shared
            .health
            .lock()
            .expect("integrity lock")
            .clone()
            .unwrap_or(ModuleState::Stopped)
    }

    fn summary(&self) -> Option<String> {
        let count = self.shared.baselines.lock().expect("integrity lock").len();
        let outages = self.shared.outages.lock().expect("integrity lock").len();
        Some(if outages == 0 {
            format!("{count} binaries verified")
        } else {
            format!("{count} binaries verified ({outages} resume events logged)")
        })
    }
}

impl Shared {
    fn record_outage(&self, record: OutageRecord) {
        let snapshot = {
            let mut guard = self.outages.lock().expect("integrity lock");
            if guard.len() >= MAX_OUTAGES {
                guard.pop_front();
            }
            guard.push_back(record);
            guard.clone()
        };
        save_outages(&outages_path(), &snapshot);
    }
}

fn outages_path() -> PathBuf {
    logging::data_dir().join("outages.json")
}

fn load_outages(path: &Path) -> VecDeque<OutageRecord> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_outages(path: &Path, outages: &VecDeque<OutageRecord>) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(outages) {
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, bytes).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

fn capture_binary_baselines() -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let Ok(exe) = std::env::current_exe() else { return out };
    if let Ok(sha) = quarantine::digest(&exe) {
        out.push((exe.clone(), sha));
    }
    if let Some(dir) = exe.parent() {
        let ui = dir.join("carbon.exe");
        if ui.is_file()
            && let Ok(sha) = quarantine::digest(&ui)
        {
            out.push((ui, sha));
        }
    }
    out
}

/// The size, write time and change time of a file. Ordinary tools can set the
/// write time back, but not the change time.
fn stamp(path: &Path) -> Option<(u64, i64, i64)> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{FILE_BASIC_INFO, FileBasicInfo, GetFileInformationByHandleEx};

    let file = std::fs::File::open(path).ok()?;
    let mut info = FILE_BASIC_INFO::default();
    // SAFETY: the handle is open and `info` is the structure this class fills.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(file.as_raw_handle()),
            FileBasicInfo,
            (&raw mut info).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    }
    .ok()?;
    Some((file.metadata().ok()?.len(), info.LastWriteTime, info.ChangeTime))
}

fn verify_baselines(baselines: &[(PathBuf, String)], data_dir: &Path) -> Option<String> {
    if !data_dir.is_dir() {
        return Some(format!("Carbon data directory is missing ({})", data_dir.display()));
    }
    for cfg in ["catches.json", "baits.json", "shield.json"] {
        let p = data_dir.join(cfg);
        if p.exists()
            && std::fs::read_to_string(&p)
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .is_none()
        {
            return Some(format!("Carbon configuration file `{cfg}` is unreadable or corrupted."));
        }
    }
    for (path, expected_sha) in baselines {
        match quarantine::digest(path) {
            Ok(actual) if actual == *expected_sha => {}
            Ok(_) => {
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                return Some(format!("Carbon binary `{name}` changed on disk while running."));
            }
            Err(_) => {
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                return Some(format!("Carbon binary `{name}` cannot be verified on disk."));
            }
        }
    }
    None
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_binary_modification_and_missing_data_dir() {
        let dir = std::env::temp_dir().join(format!("carbon-integrity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("carbon-svc.exe");
        std::fs::write(&bin, b"original-binary").unwrap();
        let sha = quarantine::digest(&bin).unwrap();

        let baselines = vec![(bin.clone(), sha)];
        assert_eq!(verify_baselines(&baselines, &dir), None);

        std::fs::write(&bin, b"tampered-binary").unwrap();
        let alert = verify_baselines(&baselines, &dir).unwrap();
        assert!(alert.contains("changed on disk"));

        let _ = std::fs::remove_dir_all(&dir);
        assert!(verify_baselines(&baselines, &dir).unwrap().contains("missing"));
    }
}
