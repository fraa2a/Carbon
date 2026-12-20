//! Moves a caught program's file out of the way, in a form nothing can run,
//! and puts it back if the user changes their mind.

use std::path::{Path, PathBuf};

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
        let program: Vec<u8> = stored.iter().map(|b| b ^ 0xA5).collect();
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

/// Moves `original` into `dir` as `<name>.quarantined`. Returns the stored
/// copy's path. Retries the removal for a few seconds, because Windows keeps
/// a program's file locked for a moment after it closes.
pub fn put_away(original: &Path, dir: &Path, name: &str) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let stored = dir.join(format!("{name}.quarantined"));
    let bytes = std::fs::read(original).with_context(|| format!("cannot read {}", original.display()))?;
    std::fs::write(&stored, seal(&bytes)?).with_context(|| format!("cannot write {}", stored.display()))?;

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
    let bytes = open(&std::fs::read(stored).with_context(|| format!("cannot read {}", stored.display()))?)?;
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

    #[test]
    fn a_damaged_copy_is_not_put_back() {
        let dir = std::env::temp_dir().join(format!("carbon-quarantine-damaged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let original = dir.join("app.exe");
        std::fs::write(&original, b"MZ program bytes").unwrap();
        let stored = put_away(&original, &dir.join("q"), "7").unwrap();
        let good = std::fs::read(&stored).unwrap();

        // The magic, the hash, the encrypted body, and a cut off file.
        for at in [0, MAGIC.len(), good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 1;
            std::fs::write(&stored, bad).unwrap();
            assert!(restore(&stored, &original).is_err(), "byte {at}");
        }
        std::fs::write(&stored, &good[..MAGIC.len() + 3]).unwrap();
        assert!(restore(&stored, &original).is_err());
        assert!(!original.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn files_stored_by_earlier_versions_still_come_back() {
        let old: Vec<u8> = b"MZ old".iter().map(|b| b ^ 0xA5).collect();
        assert_eq!(open(&old).unwrap(), b"MZ old");
    }
}
