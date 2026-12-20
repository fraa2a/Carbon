//! Every catch and every program the user trusts, saved in `catches.json`.

use std::path::{Path, PathBuf};

use anyhow::Context;
use carbon_proto::{CatchInfo, CatchState, TrustedInfo};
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

/// A program the user let run. Trust ends if the file changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Trusted {
    pub path: PathBuf,
    pub sha256: Option<String>,
    /// Seconds since the Unix epoch.
    #[serde(default)]
    pub added_at: u64,
}

impl CatchStore {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("{} is damaged", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(CatchStore::default()),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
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
        std::fs::rename(&temp, path).with_context(|| format!("cannot write {}", path.display()))
    }

    /// Trust always takes a matching hash: a file that cannot be read, or an
    /// entry saved without one, is never trusted.
    pub fn is_trusted(&self, path: &Path, sha256: Option<&str>) -> bool {
        let Some(sha256) = sha256 else { return false };
        self.trusted.iter().any(|t| same_path(&t.path, path) && t.sha256.as_deref() == Some(sha256))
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
            .map(|t| TrustedInfo { path: t.path.display().to_string(), sha256: t.sha256.clone(), added_at: t.added_at })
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
    /// holds: in quarantine or cut off the internet. Their entry is the only
    /// way to let them go. Returns how many were dropped.
    pub fn forget(&mut self, wanted: impl Fn(&Record) -> bool) -> usize {
        let before = self.records.len();
        self.records.retain(|r| {
            let held = r.info.state == CatchState::Waiting
                || r.decision_pending.is_some()
                || r.quarantined.is_some()
                || !r.filter_ids.is_empty();
            held || r.test || !wanted(r)
        });
        before - self.records.len()
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(sha256: Option<&str>) -> CatchStore {
        let trusted = Trusted { path: r"C:\x\App.exe".into(), sha256: sha256.map(str::to_owned), added_at: 1 };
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
}
