//! Every planted bait file, kept where the guard can check a file name
//! against it on each file open Windows reports.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use foldhash::fast::RandomState;
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::core::HSTRING;

/// The bait a file belongs to.
#[derive(Debug)]
pub struct BaitHit {
    pub bait_id: String,
    pub title: String,
    /// The file as the user knows it, e.g. `C:\Users\Ann\Desktop\Passwords.txt`.
    pub path: PathBuf,
}

/// Keyed by the kernel's own spelling of the path, lowercased
/// (`\device\harddiskvolume3\users\ann\desktop\passwords.txt`), because that
/// is what file events carry. Converting once here keeps the per-event work
/// down to a lowercase and a lookup.
#[derive(Default)]
pub struct BaitIndex {
    files: RwLock<HashMap<String, Arc<BaitHit>, RandomState>>,
}

/// Result of rebuilding the kernel-path lookup index.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IndexReport {
    pub total_input: usize,
    pub indexed: usize,
    pub unresolvable: usize,
}

impl BaitIndex {
    /// Replaces the whole index. `files` pairs each planted file with its
    /// bait id and title. Returns how many files were indexed vs unresolvable.
    pub fn replace(&self, files: Vec<(PathBuf, String, String)>) -> IndexReport {
        let total_input = files.len();
        let mut devices = HashMap::new();
        let mut unresolvable = 0usize;
        let map: HashMap<String, Arc<BaitHit>, RandomState> = files
            .into_iter()
            .filter_map(|(path, bait_id, title)| match kernel_path(&path, &mut devices) {
                Some(key) => Some((key.to_lowercase(), Arc::new(BaitHit { bait_id, title, path }))),
                None => {
                    unresolvable += 1;
                    None
                }
            })
            .collect();
        let indexed = map.len();
        *self.files.write().expect("bait index lock") = map;
        IndexReport { total_input, indexed, unresolvable }
    }

    /// `kernel_path` must already be lowercase.
    pub fn lookup(&self, kernel_path: &str) -> Option<Arc<BaitHit>> {
        self.files.read().expect("bait index lock").get(kernel_path).cloned()
    }

    /// Every indexed file, in path order.
    pub fn hits(&self) -> Vec<Arc<BaitHit>> {
        let mut hits: Vec<_> = self.files.read().expect("bait index lock").values().cloned().collect();
        hits.sort_by(|a, b| a.path.cmp(&b.path));
        hits
    }

    pub fn len(&self) -> usize {
        self.files.read().expect("bait index lock").len()
    }
}

/// `C:\Users\Ann\x.txt` becomes `\Device\HarddiskVolume3\Users\Ann\x.txt`.
/// `None` for paths without a drive letter (network shares), which Carbon
/// never plants on.
fn kernel_path(path: &Path, devices: &mut HashMap<char, Option<String>>) -> Option<String> {
    let text = path.to_str()?;
    let mut chars = text.chars();
    let letter = chars.next()?.to_ascii_uppercase();
    if !letter.is_ascii_alphabetic() || chars.next()? != ':' {
        return None;
    }
    let device = devices.entry(letter).or_insert_with(|| dos_device(letter)).as_ref()?;
    // Windows accepts `/` too, but file events always spell it `\`.
    Some(format!("{device}{}", text[2..].replace('/', "\\")))
}

fn dos_device(letter: char) -> Option<String> {
    let mut buffer = [0u16; 512];
    // SAFETY: the buffer is valid for its whole length and the name is a
    // NUL-terminated wide string owned by HSTRING.
    let len = unsafe { QueryDosDeviceW(&HSTRING::from(format!("{letter}:")), Some(&mut buffer)) };
    if len == 0 {
        tracing::warn!("cannot resolve drive {letter}: to a device");
        return None;
    }
    // The result is a list of NUL-terminated strings; the first one is the target.
    let first = buffer[..len as usize].split(|&c| c == 0).next()?;
    Some(String::from_utf16_lossy(first))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_drive_maps_to_a_device_path() {
        let mut devices = HashMap::new();
        let path = kernel_path(Path::new(r"C:\Users\x\Passwords.txt"), &mut devices).unwrap();
        assert!(path.starts_with(r"\Device\"), "{path}");
        assert!(path.ends_with(r"\Users\x\Passwords.txt"), "{path}");
        assert_eq!(kernel_path(Path::new(r"\\server\share\x"), &mut devices), None);
        let mixed = kernel_path(Path::new(r"C:/Users/x\Passwords.txt"), &mut devices).unwrap();
        assert_eq!(mixed, path);
    }
}
