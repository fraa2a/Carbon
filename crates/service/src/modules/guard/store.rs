//! Every catch and every program the user trusts, saved in `catches.json`.

use std::path::{Path, PathBuf};

use anyhow::Context;
use carbon_proto::CatchInfo;
use serde::{Deserialize, Serialize};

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
    /// One of Windows' own programs: never quarantined or blocked.
    pub windows_host: bool,
    #[serde(default)]
    pub filter_ids: Vec<u64>,
    /// Where the program's file was stored when it was removed.
    #[serde(default)]
    pub quarantined: Option<PathBuf>,
    /// SHA-256 of the program file, when it could be read.
    #[serde(default)]
    pub sha256: Option<String>,
}

/// A program the user let run. Trust ends if the file changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Trusted {
    pub path: PathBuf,
    pub sha256: Option<String>,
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
        std::fs::write(&temp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&temp, path).with_context(|| format!("cannot write {}", path.display()))
    }

    pub fn is_trusted(&self, path: &Path, sha256: Option<&str>) -> bool {
        self.trusted.iter().any(|t| {
            t.path.as_os_str().eq_ignore_ascii_case(path.as_os_str()) && t.sha256.as_deref() == sha256
        })
    }

    pub fn find_mut(&mut self, id: u64) -> Option<&mut Record> {
        self.records.iter_mut().find(|r| r.info.id == id)
    }

    /// Newest first, as front ends show them.
    pub fn infos(&self) -> Vec<CatchInfo> {
        self.records.iter().rev().map(|r| r.info.clone()).collect()
    }
}
