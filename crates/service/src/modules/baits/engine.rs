//! Plants, checks and removes baits. Two rules hold everywhere here:
//! never overwrite a file Carbon did not write, and never delete a file
//! whose contents are no longer what Carbon wrote (unless the user asks).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use carbon_proto::{BaitInfo, Placement, PlacementState};
use sha2::{Digest, Sha256};

use super::catalog::{self, BaitSpec, PlannedFile};
use super::store::{BaitStore, Planted, PlantedFile};
use super::system::UserEnv;

pub struct Engine {
    store: BaitStore,
    path: PathBuf,
}

/// What one health check found and did.
pub struct CheckResult {
    pub baits: Vec<BaitInfo>,
    /// Set when the store could not be saved: the baits are in place but a
    /// restart would forget them.
    pub save_error: Option<String>,
}

impl Engine {
    pub fn load(path: PathBuf) -> anyhow::Result<Self> {
        Ok(Engine { store: BaitStore::load(&path)?, path })
    }

    /// Returns false for an unknown bait id.
    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        let Some(spec) = catalog::find(id) else { return false };
        if enabled == spec.default_on {
            self.store.choices.remove(id);
        } else {
            self.store.choices.insert(id.to_owned(), enabled);
        }
        true
    }

    /// Brings every bait in line with the catalog, the user's choices and the
    /// PC: plants what is missing, removes what no longer fits, reports the
    /// rest. `replant` rewrites one bait even if something changed it.
    pub fn check(&mut self, users: &[UserEnv], replant: Option<&str>) -> CheckResult {
        let mut baits = Vec::new();
        for spec in catalog::all() {
            let enabled = self.store.is_enabled(spec);
            let placements = users
                .iter()
                .map(|user| self.check_one(spec, user, enabled, replant == Some(spec.id)))
                .collect();
            baits.push(BaitInfo {
                id: spec.id.into(),
                title: spec.title.into(),
                blurb: spec.blurb.into(),
                category: spec.category,
                enabled,
                warning: spec.warning.map(Into::into),
                placements,
            });
        }
        let save_error = self.store.save(&self.path).err().map(|e| format!("{e:#}"));
        CheckResult { baits, save_error }
    }

    fn check_one(&mut self, spec: &BaitSpec, user: &UserEnv, enabled: bool, replant: bool) -> Placement {
        let index = self.store.planted.iter().position(|p| p.bait == spec.id && p.sid == user.sid);
        let placement = |location: String, state, planted_at| Placement {
            user: user.name.clone(),
            location,
            state,
            planted_at,
        };

        let fits = spec.fits(user);
        match (index, enabled, fits) {
            (Some(i), false, _) => {
                let entry = self.store.planted.remove(i);
                if !remove(&entry, false).failed.is_empty() {
                    self.store.planted.insert(i,entry);
                    return placement(String::new(), PlacementState::Skipped { reason: "File cleanup pending".into() }, None);
                }
                placement(String::new(), PlacementState::Disabled, None)
            }
            (Some(i), true, Err(reason)) => {
                let entry = self.store.planted.remove(i);
                tracing::info!(bait = spec.id, user = %user.name, %reason, "retiring bait");
                if !remove(&entry, false).failed.is_empty() {
                    self.store.planted.insert(i,entry);
                    return placement(String::new(), PlacementState::Skipped { reason: "File cleanup pending".into() }, None);
                }
                placement(String::new(), PlacementState::Skipped { reason }, None)
            }
            (Some(i), true, Ok(())) => {
                let entry = &self.store.planted[i];
                let health = inspect(entry);
                let refresh = (health.missing && !health.changed)
                    || (replant && health.changed)
                    || (!health.changed && in_opera_itself(entry));
                if !refresh {
                    let state = if health.changed { PlacementState::Changed } else { PlacementState::Armed };
                    return placement(location(entry), state, Some(entry.planted_at));
                }
                let entry = self.store.planted.remove(i);
                tracing::info!(bait = spec.id, user = %user.name, "replanting bait");
                if !remove(&entry, replant).failed.is_empty() {
                    self.store.planted.insert(i,entry);
                    return placement(String::new(), PlacementState::Skipped { reason: "File cleanup pending".into() }, None);
                }
                self.plant(spec, user, &placement)
            }
            (None, false, Ok(())) => placement(String::new(), PlacementState::Disabled, None),
            // Said even for a bait turned off: turning it on would do nothing.
            (None, _, Err(reason)) => placement(String::new(), PlacementState::Skipped { reason }, None),
            (None, true, Ok(())) => self.plant(spec, user, &placement),
        }
    }

    fn plant(
        &mut self,
        spec: &BaitSpec,
        user: &UserEnv,
        placement: &dyn Fn(String, PlacementState, Option<u64>) -> Placement,
    ) -> Placement {
        let skipped = |reason: String| placement(String::new(), PlacementState::Skipped { reason }, None);
        let files = match spec.build(user) {
            Ok(files) => files,
            Err(e) => return skipped(format!("Could not prepare it: {e:#}")),
        };
        if let Some(taken) = files.iter().find(|f| f.path.exists()) {
            return skipped(format!("A real file is already at {}", taken.path.display()));
        }
        match write_all(&files) {
            Ok(created_dirs) => {
                let entry = Planted {
                    bait: spec.id.into(),
                    sid: user.sid.clone(),
                    user: user.name.clone(),
                    files: files
                        .iter()
                        .map(|f| PlantedFile { path: f.path.clone(), sha256: sha256(&f.content) })
                        .collect(),
                    created_dirs,
                    planted_at: now(),
                };
                tracing::info!(bait = spec.id, user = %user.name, "planted bait");
                let result = placement(location(&entry), PlacementState::Armed, Some(entry.planted_at));
                self.store.planted.push(entry);
                result
            }
            Err(e) => skipped(format!("Could not write it: {e:#}")),
        }
    }

    /// Removes every planted bait, for uninstalling. Returns how many files
    /// were removed and the ones left because something changed them.
    /// Every file Carbon planted, with its bait id and title, for the guard.
    pub fn planted_files(&self) -> Vec<(PathBuf, String, String)> {
        self.store
            .planted
            .iter()
            .flat_map(|entry| {
                let title = catalog::find(&entry.bait).map_or(entry.bait.as_str(), |spec| spec.title);
                entry.files.iter().map(move |file| (file.path.clone(), entry.bait.clone(), title.to_owned()))
            })
            .collect()
    }

    pub fn remove_all(&mut self) -> anyhow::Result<(usize, Vec<PathBuf>)> {
        let mut removed = 0;
        let mut kept = Vec::new();
        let mut dirs = Vec::new();
        let mut pending = 0;
        for mut entry in std::mem::take(&mut self.store.planted) {
            let outcome = remove(&entry, false);
            removed += outcome.removed;
            kept.extend(outcome.kept);
            dirs.extend(entry.created_dirs.clone());
            if !outcome.failed.is_empty() {
                entry.files.retain(|file| outcome.failed.contains(&file.path));
                pending += entry.files.len();
                self.store.planted.push(entry);
            }
        }
        // A folder made for one bait may have held another's files when that
        // bait was removed; now that all are gone, try again, deepest first.
        dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
        for dir in dirs {
            let _ = std::fs::remove_dir(dir);
        }
        self.store.save(&self.path)?;
        anyhow::ensure!(pending == 0, "Retry cleanup for {pending} unreadable or busy bait files");
        Ok((removed, kept))
    }
}

/// Up to 0.1.1 the Opera bait took the place of Opera's own files, which Opera
/// would open once installed. It now lives in a profile Opera never opens.
fn in_opera_itself(entry: &Planted) -> bool {
    entry.bait == catalog::OPERA
        && entry.files.iter().any(|f| f.path.parent().is_some_and(|dir| dir.ends_with("Opera Stable")))
}

struct Health {
    missing: bool,
    changed: bool,
}

fn inspect(entry: &Planted) -> Health {
    let mut health = Health { missing: false, changed: false };
    for file in &entry.files {
        match std::fs::read(&file.path) {
            Ok(bytes) if sha256(&bytes) == file.sha256 => {}
            Ok(_) => health.changed = true,
            Err(_) => health.missing = true,
        }
    }
    health
}

struct Removal {
    removed: usize,
    kept: Vec<PathBuf>,
    failed: Vec<PathBuf>,
}

/// Deletes a bait's files and the folders Carbon made for them. A file whose
/// contents changed is kept unless `include_changed`: it may now hold
/// something real, e.g. an app installed later wrote over it.
fn remove(entry: &Planted, include_changed: bool) -> Removal {
    let mut removal = Removal { removed: 0, kept: Vec::new(), failed: Vec::new() };
    for file in &entry.files {
        match std::fs::read(&file.path) {
            Ok(bytes) if include_changed || sha256(&bytes) == file.sha256 => {
                match std::fs::remove_file(&file.path) {
                    Ok(()) => removal.removed += 1,
                    Err(e) => {
                        tracing::warn!(path = %file.path.display(), "cannot remove bait file: {e}");
                        removal.failed.push(file.path.clone());
                    }
                }
            }
            Ok(_) => {
                tracing::warn!(path = %file.path.display(), "bait file changed, leaving it in place");
                removal.kept.push(file.path.clone());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => removal.failed.push(file.path.clone()),
        }
    }
    // Deepest first; remove_dir refuses non-empty folders, which is the point.
    for dir in entry.created_dirs.iter().rev() {
        let _ = std::fs::remove_dir(dir);
    }
    removal
}

/// Writes every file, creating missing folders. Never overwrites: files are
/// opened with `create_new`. On failure, undoes what it wrote.
fn write_all(files: &[PlannedFile]) -> anyhow::Result<Vec<PathBuf>> {
    let mut created_dirs = Vec::new();
    let mut written = Vec::new();
    let result = (|| -> anyhow::Result<()> {
        for file in files {
            if let Some(parent) = file.path.parent() {
                create_dirs(parent, &mut created_dirs)?;
            }
            let mut out = OpenOptions::new().write(true).create_new(true).open(&file.path)?;
            written.push(file.path.clone());
            out.write_all(&file.content)?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        for path in &written {
            let _ = std::fs::remove_file(path);
        }
        for dir in created_dirs.iter().rev() {
            let _ = std::fs::remove_dir(dir);
        }
        return Err(e);
    }
    Ok(created_dirs)
}

/// Like `create_dir_all`, but records each folder it actually made, parents first.
fn create_dirs(dir: &Path, created: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let missing: Vec<&Path> = dir.ancestors().take_while(|d| !d.exists()).collect();
    for d in missing.into_iter().rev() {
        std::fs::create_dir(d)?;
        created.push(d.to_path_buf());
    }
    Ok(())
}

/// The file for one-file baits, else the folder that holds them all.
fn location(entry: &Planted) -> String {
    let mut paths = entry.files.iter().map(|f| f.path.as_path());
    let Some(first) = paths.next() else { return String::new() };
    if entry.files.len() == 1 {
        return first.display().to_string();
    }
    let mut common = first.parent().unwrap_or(first).to_path_buf();
    for path in paths {
        while !path.starts_with(&common) {
            if !common.pop() {
                break;
            }
        }
    }
    common.display().to_string()
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("carbon-{tag}-{}", super::super::fake::chars(8, b"abcdef0123")));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn removal_keeps_changed_files_and_non_empty_folders() {
        let root = temp_dir("remove");
        let files = vec![
            PlannedFile { path: root.join(r"a\b\one.txt"), content: b"bait".to_vec() },
            PlannedFile { path: root.join(r"a\two.txt"), content: b"bait".to_vec() },
        ];
        let created_dirs = write_all(&files).unwrap();
        assert_eq!(created_dirs, vec![root.join("a"), root.join(r"a\b")]);
        let entry = Planted {
            bait: "t".into(),
            sid: "s".into(),
            user: "u".into(),
            files: files.iter().map(|f| PlantedFile { path: f.path.clone(), sha256: sha256(&f.content) }).collect(),
            created_dirs,
            planted_at: 0,
        };

        // An app now owns two.txt: it must survive, and so must its folder.
        std::fs::write(root.join(r"a\two.txt"), b"real data").unwrap();
        let outcome = remove(&entry, false);

        assert_eq!(outcome.removed, 1);
        assert_eq!(outcome.kept, vec![root.join(r"a\two.txt")]);
        assert_eq!(std::fs::read(root.join(r"a\two.txt")).unwrap(), b"real data");
        assert!(!root.join(r"a\b").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn failed_cleanup_remains_in_the_store_for_retry() {
        let root = temp_dir("retry");
        let store = root.join("baits.json");
        let path = root.join("file");
        std::fs::create_dir(&path).unwrap(); // fixture: not readable as a regular file
        let mut engine = Engine::load(store.clone()).unwrap();
        engine.store.planted.push(Planted { bait: "t".into(), sid: "s".into(), user: "u".into(),
            files: vec![PlantedFile { path: path.clone(), sha256: sha256(b"data") }],
            created_dirs: vec![], planted_at: 0 });
        assert!(engine.remove_all().is_err());
        let mut retry = Engine::load(store).unwrap();
        assert_eq!(retry.store.planted.len(), 1);
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, b"data").unwrap();
        assert_eq!(retry.remove_all().unwrap().0, 1);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn writing_never_overwrites_and_rolls_back() {
        let root = temp_dir("write");
        std::fs::create_dir_all(root.join("x")).unwrap();
        std::fs::write(root.join(r"x\taken.txt"), b"mine").unwrap();
        let files = vec![
            PlannedFile { path: root.join(r"x\new\first.txt"), content: b"bait".to_vec() },
            PlannedFile { path: root.join(r"x\taken.txt"), content: b"bait".to_vec() },
        ];
        assert!(write_all(&files).is_err());
        assert_eq!(std::fs::read(root.join(r"x\taken.txt")).unwrap(), b"mine");
        assert!(!root.join(r"x\new").exists(), "rolled back");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
