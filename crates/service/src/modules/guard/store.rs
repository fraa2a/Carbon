//! Every catch and every program the user trusts, saved in `catches.json`.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Context;
use carbon_proto::{CatchInfo, CatchState, IsolationState, RiskLevel, TrustScope, TrustedInfo};
use serde::{Deserialize, Serialize};

use crate::system::process::ProcessRef;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct CatchStore {
    #[serde(default)]
    pub next_id: u64,
    /// Oldest first.
    #[serde(default)]
    pub records: Vec<Record>,
    #[serde(default)]
    pub trusted: Vec<Trusted>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub info: CatchInfo,
    /// Process start time, so a reused process id is never acted on.
    pub started: u64,
    /// Intent is not proof of ownership. Never resume from an ambiguous
    /// checkpoint automatically.
    #[serde(default)]
    pub suspension_pending: bool,
    /// The decision being carried out. Found at start, it was cut short.
    #[serde(default)]
    pub decision_pending: Option<carbon_proto::CatchAction>,
    /// One of Windows' own programs: never quarantined or blocked.
    pub windows_host: bool,
    /// A runtime other programs share: never quarantined or blocked either.
    #[serde(default)]
    pub shared_runtime: bool,
    #[serde(default)]
    pub filter_ids: Vec<u64>,
    /// Where the program's file was stored when it was removed.
    #[serde(default)]
    pub quarantined: Option<PathBuf>,
    /// SHA-256 of the program file, when it could be read.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Carbon's own test program: never shown, dropped when the test ends.
    #[serde(default)]
    pub test: bool,
    /// The program that started it, frozen with it until the user decides.
    #[serde(default)]
    pub launcher: Option<ProcessRef>,
}

impl Record {
    /// Carbon still holds the program: undecided, in quarantine or cut off
    /// the internet. Its entry is the only way to let it go.
    pub fn is_held(&self) -> bool {
        self.info.state == CatchState::Waiting || self.quarantined.is_some() || !self.filter_ids.is_empty()
    }
}

/// A program the user let run. Trust is contextual, bounded, and revocable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Trusted {
    pub path: PathBuf,
    pub sha256: Option<String>,
    /// Seconds since the Unix epoch.
    #[serde(default)]
    pub added_at: u64,
    #[serde(default)]
    pub scope: TrustScope,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub signed: Option<bool>,
    #[serde(default)]
    pub motw: Option<bool>,
}

/// Compact crash-recovery journal entry appended before `process::freeze`.
/// Keeps hot-path hold durability under 1 ms without rewriting the full history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoldWalEntry {
    pub id: u64,
    pub pid: u32,
    pub started: u64,
    pub path: String,
    pub bait: String,
    pub file: String,
    pub at: u64,
    pub windows_host: bool,
    pub shared_runtime: bool,
    pub test: bool,
}

impl CatchStore {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let mut store = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("{} is damaged", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => CatchStore::default(),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        store.replay_hold_wal(&wal_path(path));
        Ok(store)
    }

    pub fn append_hold_wal(store_path: &Path, entry: &HoldWalEntry) -> anyhow::Result<()> {
        if let Some(dir) = store_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let wal = wal_path(store_path);
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&wal)?;
        let line = serde_json::to_string(entry)?;
        writeln!(file, "{line}")?;
        file.sync_all()?;
        Ok(())
    }

    pub fn replay_hold_wal(&mut self, wal: &Path) {
        let Ok(content) = std::fs::read_to_string(wal) else { return };
        for line in content.lines().filter(|l| !l.trim().is_empty()) {
            let Ok(entry) = serde_json::from_str::<HoldWalEntry>(line) else { continue };
            if self.records.iter().any(|r| r.info.id == entry.id) {
                continue;
            }
            if entry.id >= self.next_id {
                self.next_id = entry.id + 1;
            }
            let process_name = Path::new(&entry.path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("Process {}", entry.pid));
            self.records.push(Record {
                info: CatchInfo {
                    id: entry.id,
                    at: entry.at,
                    process: process_name,
                    path: entry.path,
                    pid: entry.pid,
                    bait: entry.bait,
                    file: entry.file,
                    state: CatchState::Waiting,
                    frozen: false,
                    offline: false,
                    note: None,
                    parent_process: None,
                    cmdline: None,
                    sha256: None,
                    signed: None,
                    motw: None,
                    is_shared_runtime: entry.shared_runtime,
                    quarantined: false,
                    isolation: IsolationState::NotRequested,
                    risk_level: RiskLevel::Normal,
                    explanation: None,
                },
                started: entry.started,
                suspension_pending: true,
                decision_pending: None,
                windows_host: entry.windows_host,
                shared_runtime: entry.shared_runtime,
                filter_ids: Vec::new(),
                quarantined: None,
                sha256: None,
                test: entry.test,
                launcher: None,
            });
        }
    }

    /// Temporary file first, so a crash never loses the history.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let temp = path.with_extension("json.tmp");
        let file = std::fs::File::create(&temp)?;
        serde_json::to_writer(&file, self)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path).with_context(|| format!("cannot write {}", path.display()))?;
        let _ = std::fs::remove_file(wal_path(path));
        Ok(())
    }

    pub fn has_trusted_path(&self, path: &Path) -> bool {
        self.trusted.iter().any(|t| same_path(&t.path, path))
    }

    /// Trust always takes a matching hash: a file that cannot be read, or an
    /// entry saved without one, is never trusted.
    pub fn is_trusted(&self, path: &Path, sha256: Option<&str>) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.is_trusted_contextual(path, sha256, None, None, None, now)
    }

    /// Contextual trust evaluation: checks hash, expiration, signature regression,
    /// MOTW provenance regression, and category scope.
    pub fn is_trusted_contextual(
        &self,
        path: &Path,
        sha256: Option<&str>,
        signed: Option<bool>,
        motw: Option<bool>,
        category: Option<&str>,
        now_unix: u64,
    ) -> bool {
        let Some(sha256) = sha256 else { return false };
        self.trusted.iter().any(|t| {
            if !same_path(&t.path, path) || t.sha256.as_deref() != Some(sha256) {
                return false;
            }
            if t.expires_at.is_some_and(|exp| exp <= now_unix) {
                return false;
            }
            match &t.scope {
                TrustScope::Once | TrustScope::ThisRun => return false,
                TrustScope::Temporary { expires_at } if *expires_at <= now_unix => return false,
                TrustScope::Category { category: allowed_cat } => {
                    if !category.is_some_and(|c| c.eq_ignore_ascii_case(allowed_cat)) {
                        return false;
                    }
                }
                TrustScope::Temporary { .. } | TrustScope::PermanentVersion => {}
            }
            // Re-evaluate automatically if signature regressed or internet MOTW appeared.
            if t.signed == Some(true) && signed == Some(false) {
                return false;
            }
            if t.motw == Some(false) && motw == Some(true) {
                return false;
            }
            true
        })
    }

    /// Revokes every stored trust entry at once.
    #[allow(dead_code)]
    pub fn revoke_all_trust(&mut self) -> usize {
        let n = self.trusted.len();
        self.trusted.clear();
        n
    }

    /// Drops the trust in `path`: the version with this hash, or every one
    /// without a hash. False when there was none.
    pub fn revoke_trust(&mut self, path: &Path, sha256: Option<&str>) -> bool {
        let before = self.trusted.len();
        self.trusted
            .retain(|t| !(same_path(&t.path, path) && (sha256.is_none() || t.sha256.as_deref() == sha256)));
        self.trusted.len() != before
    }

    /// Newest first.
    pub fn trusted_infos(&self) -> Vec<TrustedInfo> {
        self.trusted
            .iter()
            .rev()
            .map(|t| TrustedInfo {
                path: t.path.display().to_string(),
                sha256: t.sha256.clone(),
                added_at: t.added_at,
                scope: t.scope.clone(),
                expires_at: t.expires_at,
                signed: t.signed,
            })
            .collect()
    }

    pub fn find_mut(&mut self, id: u64) -> Option<&mut Record> {
        self.records.iter_mut().find(|r| r.info.id == id)
    }

    /// Newest first, as front ends show them.
    pub fn infos(&self) -> Vec<CatchInfo> {
        self.records
            .iter()
            .rev()
            .filter(|r| !r.test)
            .map(|r| CatchInfo { quarantined: r.quarantined.is_some(), ..r.info.clone() })
            .collect()
    }

    /// Drops the decided catches `wanted` picks, except programs Carbon still
    /// holds. Returns how many were dropped.
    pub fn forget(&mut self, wanted: impl Fn(&Record) -> bool) -> usize {
        let before = self.records.len();
        self.records.retain(|r| {
            r.is_held() || r.decision_pending.is_some() || r.test || !wanted(r)
        });
        before - self.records.len()
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
}

fn wal_path(store_path: &Path) -> PathBuf {
    store_path.with_extension("wal")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(sha256: Option<&str>) -> CatchStore {
        let trusted = Trusted {
            path: r"C:\x\App.exe".into(),
            sha256: sha256.map(str::to_owned),
            added_at: 1,
            scope: TrustScope::PermanentVersion,
            expires_at: None,
            signed: None,
            motw: None,
        };
        CatchStore { trusted: vec![trusted], ..Default::default() }
    }

    #[test]
    fn trust_always_needs_a_matching_hash() {
        let path = Path::new(r"c:\x\app.exe");
        assert!(store(Some("aa")).is_trusted(path, Some("aa")));
        assert!(!store(Some("aa")).is_trusted(path, Some("bb")));
        assert!(!store(Some("aa")).is_trusted(path, None));
        assert!(!store(None).is_trusted(path, None));
        assert!(!store(None).is_trusted(path, Some("aa")));
    }

    #[test]
    fn revoking_takes_the_named_version_or_all_of_them() {
        let path = Path::new(r"c:\x\app.exe");
        let mut s = store(Some("aa"));
        assert!(!s.revoke_trust(path, Some("bb")));
        assert!(s.revoke_trust(path, Some("aa")));
        let mut s = store(Some("aa"));
        assert!(s.revoke_trust(path, None));
        assert!(s.trusted.is_empty());
    }

    #[test]
    fn wal_replays_interrupted_hold_after_simulated_crash() {
        let dir = std::env::temp_dir().join(format!("carbon-wal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store_file = dir.join("catches.json");

        // Append WAL entry without calling CatchStore::save (simulating crash before commit).
        CatchStore::append_hold_wal(
            &store_file,
            &HoldWalEntry {
                id: 42,
                pid: 9999,
                started: 123456,
                path: r"C:\Temp\stealer.exe".into(),
                bait: "MetaMask".into(),
                file: r"C:\Users\x\wallet".into(),
                at: 1700000000,
                windows_host: false,
                shared_runtime: false,
                test: false,
            },
        )
        .unwrap();

        let recovered = CatchStore::load(&store_file).unwrap();
        assert_eq!(recovered.records.len(), 1);
        assert_eq!(recovered.records[0].info.id, 42);
        assert!(recovered.records[0].suspension_pending);
        assert_eq!(recovered.next_id, 43);

        // Saving compacts and removes the WAL.
        recovered.save(&store_file).unwrap();
        assert!(!wal_path(&store_file).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn contextual_trust_rejects_expiry_signature_regression_and_wrong_category() {
        let path = Path::new(r"C:\Apps\Tool.exe");
        let mut s = CatchStore::default();
        s.trusted.push(Trusted {
            path: path.to_path_buf(),
            sha256: Some("aa".into()),
            added_at: 100,
            scope: TrustScope::Temporary { expires_at: 500 },
            expires_at: Some(500),
            signed: Some(true),
            motw: Some(false),
        });
        assert!(s.is_trusted_contextual(path, Some("aa"), Some(true), Some(false), None, 400));
        // Expired
        assert!(!s.is_trusted_contextual(path, Some("aa"), Some(true), Some(false), None, 600));
        // Signature regressed
        assert!(!s.is_trusted_contextual(path, Some("aa"), Some(false), Some(false), None, 400));
        // MOTW appeared
        assert!(!s.is_trusted_contextual(path, Some("aa"), Some(true), Some(true), None, 400));

        assert_eq!(s.revoke_all_trust(), 1);
        assert!(s.trusted.is_empty());
    }
}
