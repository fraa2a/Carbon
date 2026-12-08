//! What Carbon planted and what the user chose, saved in `baits.json`.
//! Removal only ever touches files listed here.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::{Deserialize, Serialize};

use super::catalog::BaitSpec;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct BaitStore {
    /// Baits the user turned on or off, overriding the catalog default.
    #[serde(default)]
    pub choices: BTreeMap<String, bool>,
    #[serde(default)]
    pub planted: Vec<Planted>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Planted {
    pub bait: String,
    pub sid: String,
    pub user: String,
    pub files: Vec<PlantedFile>,
    /// Folders Carbon created for these files, deepest last. Removed again
    /// when empty.
    pub created_dirs: Vec<PathBuf>,
    pub planted_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlantedFile {
    pub path: PathBuf,
    /// SHA-256 of what Carbon wrote, so it can tell its file from a changed one.
    pub sha256: String,
}

impl BaitStore {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("{} is damaged", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BaitStore::default()),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    /// Writes to a temporary file first, so a crash never leaves a half
    /// written store that would forget planted files.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let temp = path.with_extension("json.tmp");
        std::fs::write(&temp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&temp, path).with_context(|| format!("cannot write {}", path.display()))
    }

    pub fn is_enabled(&self, spec: &BaitSpec) -> bool {
        self.choices.get(spec.id).copied().unwrap_or(spec.default_on)
    }
}
