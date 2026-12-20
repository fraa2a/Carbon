//! Verified SHA-256 cache invalidated automatically on file size or mtime changes.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use super::quarantine;

const MAX_ENTRIES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    len: u64,
    modified_nanos: u128,
    sha256: String,
}

#[derive(Default)]
pub struct HashCache {
    entries: Mutex<HashMap<String, Entry>>,
}

impl HashCache {
    pub fn sha256(&self, path: &Path) -> Option<String> {
        let meta = std::fs::metadata(path).ok()?;
        let len = meta.len();
        let modified_nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let key = path.to_string_lossy().to_ascii_lowercase();

        if let Some(hit) = self.entries.lock().expect("hash cache lock").get(&key)
            && hit.len == len
            && hit.modified_nanos == modified_nanos
        {
            return Some(hit.sha256.clone());
        }

        let sha256 = quarantine::digest(path).ok()?;
        let mut map = self.entries.lock().expect("hash cache lock");
        if map.len() >= MAX_ENTRIES {
            map.clear();
        }
        map.insert(key, Entry { len, modified_nanos, sha256: sha256.clone() });
        Some(sha256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caches_and_invalidates_when_file_changes() {
        let dir = std::env::temp_dir().join(format!("carbon-hashcache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.bin");
        std::fs::write(&file, b"version-1").unwrap();

        let cache = HashCache::default();
        let h1 = cache.sha256(&file).unwrap();
        let h1_cached = cache.sha256(&file).unwrap();
        assert_eq!(h1, h1_cached);

        std::fs::write(&file, b"version-2-longer").unwrap();
        let h2 = cache.sha256(&file).unwrap();
        assert_ne!(h1, h2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
