//! Moves a caught program's file out of the way, in a form nothing can run,
//! and puts it back if the user changes their mind.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use sha2::{Digest, Sha256};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};

/// A stored file is this, the SHA-256 of the program, then the program
/// encrypted by Windows (DPAPI) with this PC's key. It cannot run, and only
/// this PC can read it back.
const MAGIC: &[u8] = b"CRBQ1";
const HASH_LEN: usize = 32;
// Keep compatibility for previously quarantined files.
const KEY: u8 = 0xA5;

const CHUNK: usize = 64 * 1024;
const BUDGET: Duration = Duration::from_secs(60);

/// Runs one of the two DPAPI calls over `input`.
fn dpapi(input: &[u8], protect: bool) -> anyhow::Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(input.len()).context("the file is too large")?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let flags = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;
    // SAFETY: `input` is only read and outlives the call; `output` is a valid
    // out pointer, filled with memory we free below.
    unsafe {
        if protect {
            CryptProtectData(&input, windows::core::PCWSTR::null(), None, None, None, flags, &mut output)
        } else {
            CryptUnprotectData(&input, None, None, None, None, flags, &mut output)
        }
    }
    .context("Windows could not process the quarantined file")?;
    // SAFETY: on success `output` points at `cbData` bytes from LocalAlloc.
    unsafe {
        let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(output.pbData.cast())));
        Ok(bytes)
    }
}

fn seal(program: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut stored = MAGIC.to_vec();
    stored.extend_from_slice(&Sha256::digest(program));
    stored.extend(dpapi(program, true)?);
    Ok(stored)
}

fn open(stored: &[u8]) -> anyhow::Result<Vec<u8>> {
    let Some(rest) = stored.strip_prefix(MAGIC) else {
        // Files stored by earlier versions have every byte flipped with 0xA5.
        let program: Vec<u8> = stored.iter().map(|b| b ^ KEY).collect();
        if program.starts_with(b"MZ") {
            return Ok(program);
        }
        bail!("the quarantined file is damaged");
    };
    let (hash, sealed) = rest.split_at_checked(HASH_LEN).context("the quarantined file is damaged")?;
    let program = dpapi(sealed, false)?;
    if Sha256::digest(&program).as_slice() != hash {
        bail!("the quarantined file is damaged");
    }
    Ok(program)
}

fn digest_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn read_plain_hash(path: &Path, encoded: bool, start: Instant) -> anyhow::Result<String> {
    anyhow::ensure!(start.elapsed() < BUDGET, "File operation timed out; retry later");
    if encoded {
        let stored = std::fs::read(path)?;
        Ok(digest_bytes(&open(&stored)?))
    } else {
        let mut source = File::open(path)?;
        let mut bytes = vec![0u8; CHUNK];
        let mut hash = Sha256::new();
        loop {
            anyhow::ensure!(start.elapsed() < BUDGET, "File operation timed out; retry later");
            let n = source.read(&mut bytes)?;
            if n == 0 {
                break;
            }
            hash.update(&bytes[..n]);
        }
        Ok(hex::encode(hash.finalize()))
    }
}

pub fn digest(path: &Path) -> anyhow::Result<String> {
    read_plain_hash(path, false, Instant::now())
}

/// Something else now sits where the file belongs, such as a newer version
/// its maker installed. Trying again cannot help, and nothing was changed.
#[derive(Debug, thiserror::Error)]
#[error("another version is already in its place. Delete this old copy if you do not need it")]
pub struct PlaceTaken;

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
            expected.is_some_and(|sha| read_plain_hash(target, !restoring, start).as_deref().ok() == Some(sha)),
            "Cannot verify the completed move; original is missing"
        );
        return Ok(());
    }
    let raw = std::fs::read(source)?;
    let plain = if restoring { open(&raw)? } else { raw };
    let hash = digest_bytes(&plain);
    anyhow::ensure!(
        expected.is_none_or(|sha| sha == hash),
        "File changed; kept both locations untouched"
    );
    let out_bytes = if restoring { plain } else { seal(&plain)? };
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| anyhow::anyhow!("Cannot allocate a staging name"))?;
    let partial = dir.join(format!(".carbon-{}.part", hex::encode(random)));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&partial)?;
    let staged = Staging(partial);
    anyhow::ensure!(start.elapsed() < BUDGET, "File operation timed out; retry later");
    file.write_all(&out_bytes)?;
    file.sync_all()?;
    drop(file);
    anyhow::ensure!(read_plain_hash(&staged.0, !restoring, start)? == hash, "Incomplete copy");
    match std::fs::hard_link(&staged.0, target) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Complete the cleanup only for an identical, verified copy.
            if read_plain_hash(target, !restoring, start)? != hash {
                bail!(PlaceTaken);
            }
        }
        Err(e) => return Err(e).context("Cannot publish file"),
    }
    drop(staged);
    for attempt in 0..=8 {
        if !source.try_exists()? {
            break;
        }
        anyhow::ensure!(
            read_plain_hash(source, restoring, start)? == hash,
            "Source changed; both copies kept"
        );
        match std::fs::remove_file(source) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) if attempt == 8 || restoring => {
                return Err(e).context("Copy committed but source cleanup is pending. Retry to finish");
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
    Ok(())
}

/// Where `put_away` stores the file called `name`.
pub fn stored_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.quarantined"))
}

pub fn put_away(original: &Path, dir: &Path, name: &str, expected: Option<&str>) -> anyhow::Result<PathBuf> {
    let stored = stored_path(dir, name);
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
        let taken = restore(&stored, &original, None).context("context").unwrap_err();
        assert!(taken.is::<PlaceTaken>(), "must not overwrite");
        assert!(stored.exists());
        assert_eq!(std::fs::read(&original).unwrap(), b"something new");

        std::fs::remove_file(&original).unwrap();
        restore(&stored, &original, None).unwrap();
        assert_eq!(std::fs::read(&original).unwrap(), b"MZ program bytes");
        assert!(!stored.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_damaged_copy_is_not_put_back() {
        let dir = std::env::temp_dir().join(format!("carbon-quarantine-damaged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let original = dir.join("app.exe");
        std::fs::write(&original, b"MZ program bytes").unwrap();
        let stored = put_away(&original, &dir.join("q"), "7", None).unwrap();
        let good = std::fs::read(&stored).unwrap();

        // The magic, the hash, the encrypted body, and a cut off file.
        for at in [0, MAGIC.len(), good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 1;
            std::fs::write(&stored, bad).unwrap();
            assert!(restore(&stored, &original, None).is_err(), "byte {at}");
        }
        std::fs::write(&stored, &good[..MAGIC.len() + 3]).unwrap();
        assert!(restore(&stored, &original, None).is_err());
        assert!(!original.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn files_stored_by_earlier_versions_still_come_back() {
        let old: Vec<u8> = b"MZ old".iter().map(|b| b ^ 0xA5).collect();
        assert_eq!(open(&old).unwrap(), b"MZ old");
    }

    #[test]
    fn retries_completed_steps_and_does_not_publish_changed_input() {
        let dir = std::env::temp_dir().join(format!("carbon-transfer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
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
