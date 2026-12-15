//! Moves a caught program's file out of the way, in a form nothing can run,
//! and puts it back if the user changes their mind.

use std::path::{Path, PathBuf};

use anyhow::Context;

use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::time::Instant;

// Keep the existing on-disk format for previously quarantined files.
const KEY: u8 = 0xA5;

fn flip(bytes: &mut [u8]) {
    for byte in bytes {
        *byte ^= KEY;
    }
}

const CHUNK: usize = 64 * 1024;
const BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

/// Bound the working set, including while processing old records. Hash
/// plaintext both ways, so we can reconcile an interrupted move by content.
fn stream(path: &Path, encoded: bool, output: Option<&mut File>, start: Instant) -> anyhow::Result<String> {
    let mut source = File::open(path)?;
    let mut bytes = vec![0u8; CHUNK];
    let mut hash = Sha256::new();
    let mut output = output;

    loop {
        anyhow::ensure!(start.elapsed() < BUDGET, "File operation timed out; retry later");
        let n = source.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        let block = &mut bytes[..n];
        if encoded {
            flip(block);
        }
        hash.update(&*block);
        if let Some(writer) = &mut output {
            if !encoded {
                flip(block);
            }
            writer.write_all(block)?;
        }
    }
    Ok(hex::encode(hash.finalize()))
}

pub fn digest(path: &Path) -> anyhow::Result<String> {
    stream(path, false, None, Instant::now())
}

struct Staging(PathBuf);
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Publish complete bytes in the target directory without replacing a new file.
/// A filesystem lacking hard links fails closed, leaving the source untouched.
fn transfer(source: &Path, target: &Path, restoring: bool, expected: Option<&str>) -> anyhow::Result<()> {
    let start = Instant::now();
    let dir = target.parent().context("missing target directory")?;
    std::fs::create_dir_all(dir)?;
    if !source.try_exists()? {
        // Retry after unlink but before the history was saved.
        anyhow::ensure!(
            expected.is_some_and(|sha| stream(target, !restoring, None, start).as_deref().ok() == Some(sha)),
            "Cannot verify the completed move; original is missing"
        );
        return Ok(());
    }
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| anyhow::anyhow!("Cannot allocate a staging name"))?;
    let partial = dir.join(format!(".carbon-{}.part", hex::encode(random)));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&partial)?;
    let staged = Staging(partial);
    let hash = stream(source, restoring, Some(&mut file), start)?;
    anyhow::ensure!(
        expected.is_none_or(|sha| sha == hash),
        "File changed; kept both locations untouched"
    );
    file.sync_all()?;
    drop(file);
    anyhow::ensure!(stream(&staged.0, !restoring, None, start)? == hash, "Incomplete copy");
    match std::fs::hard_link(&staged.0, target) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Complete the cleanup only for an identical, verified copy.
            anyhow::ensure!(
                stream(target, !restoring, None, start)? == hash,
                "Destination already exists with different contents"
            );
        }
        Err(e) => return Err(e).context("Cannot publish file"),
    }
    drop(staged);
    for attempt in 0..=8 {
        if !source.try_exists()? {
            break;
        }
        anyhow::ensure!(
            stream(source, restoring, None, start)? == hash,
            "Source changed; both copies kept"
        );
        match std::fs::remove_file(source) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) if attempt == 8 || restoring => {
                return Err(e).context("Copy committed but source cleanup is pending. Retry to finish");
            }
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(200)),
        }
    }
    Ok(())
}

pub fn put_away(original: &Path, dir: &Path, name: &str, expected: Option<&str>) -> anyhow::Result<PathBuf> {
    let stored = dir.join(format!("{name}.quarantined"));
    transfer(original, &stored, false, expected)?;
    Ok(stored)
}

pub fn restore(stored: &Path, original: &Path, expected: Option<&str>) -> anyhow::Result<()> {
    transfer(stored, original, true, expected)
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

        let stored = put_away(&original, &dir.join("q"), "7", None).unwrap();
        assert!(!original.exists());
        assert_ne!(std::fs::read(&stored).unwrap(), b"MZ program bytes");

        std::fs::write(&original, b"something new").unwrap();
        assert!(restore(&stored, &original, None).is_err(), "must not overwrite");
        assert_eq!(std::fs::read(&original).unwrap(), b"something new");

        std::fs::remove_file(&original).unwrap();
        restore(&stored, &original, None).unwrap();
        assert_eq!(std::fs::read(&original).unwrap(), b"MZ program bytes");
        assert!(!stored.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn retries_completed_steps_and_does_not_publish_changed_input() {
        let dir = std::env::temp_dir().join(format!("carbon-transfer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let original = dir.join("sample.txt");
        std::fs::write(&original, vec![b'a'; CHUNK * 2 + 5]).unwrap();
        let sha = digest(&original).unwrap();
        assert!(put_away(&original, &dir, "3", Some("wrong")).is_err());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let stored = put_away(&original, &dir, "3", Some(&sha)).unwrap();
        assert_eq!(put_away(&original, &dir, "3", Some(&sha)).unwrap(), stored);
        std::fs::write(&original, vec![b'a'; CHUNK * 2 + 5]).unwrap();
        restore(&stored, &original, Some(&sha)).unwrap();
        restore(&stored, &original, Some(&sha)).unwrap();
        assert_eq!(digest(&original).unwrap(), sha);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
