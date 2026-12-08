//! Moves a caught program's file out of the way, in a form nothing can run,
//! and puts it back if the user changes their mind.

use std::path::{Path, PathBuf};

use anyhow::Context;

/// Every byte is flipped with this key, so the stored copy is not a working
/// program and scanners do not flag Carbon's own folder.
const KEY: u8 = 0xA5;

fn flip(bytes: &mut [u8]) {
    for byte in bytes {
        *byte ^= KEY;
    }
}

/// Moves `original` into `dir` as `<name>.quarantined`. Returns the stored
/// copy's path. Retries the removal for a few seconds, because Windows keeps
/// a program's file locked for a moment after it closes.
pub fn put_away(original: &Path, dir: &Path, name: &str) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let stored = dir.join(format!("{name}.quarantined"));
    let mut bytes = std::fs::read(original).with_context(|| format!("cannot read {}", original.display()))?;
    flip(&mut bytes);
    std::fs::write(&stored, &bytes).with_context(|| format!("cannot write {}", stored.display()))?;

    let mut last_error = None;
    for _ in 0..20 {
        match std::fs::remove_file(original) {
            Ok(()) => return Ok(stored),
            Err(e) => last_error = Some(e),
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    // The original stays; drop the copy so nothing is stored twice.
    let _ = std::fs::remove_file(&stored);
    Err(last_error.expect("loop ran")).with_context(|| format!("cannot remove {}", original.display()))
}

/// Puts the program back where it was. Refuses to overwrite a file that
/// appeared there since.
pub fn restore(stored: &Path, original: &Path) -> anyhow::Result<()> {
    let mut bytes = std::fs::read(stored).with_context(|| format!("cannot read {}", stored.display()))?;
    flip(&mut bytes);
    if let Some(dir) = original.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(original)
        .with_context(|| format!("cannot put back {}", original.display()))?;
    std::io::Write::write_all(&mut file, &bytes)?;
    drop(file);
    std::fs::remove_file(stored).with_context(|| format!("cannot clear {}", stored.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_keeps_the_bytes_and_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("carbon-quarantine-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let original = dir.join("app.exe");
        std::fs::write(&original, b"MZ program bytes").unwrap();

        let stored = put_away(&original, &dir.join("q"), "7").unwrap();
        assert!(!original.exists());
        assert_ne!(std::fs::read(&stored).unwrap(), b"MZ program bytes");

        std::fs::write(&original, b"something new").unwrap();
        assert!(restore(&stored, &original).is_err(), "must not overwrite");
        assert_eq!(std::fs::read(&original).unwrap(), b"something new");

        std::fs::remove_file(&original).unwrap();
        restore(&stored, &original).unwrap();
        assert_eq!(std::fs::read(&original).unwrap(), b"MZ program bytes");
        assert!(!stored.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
