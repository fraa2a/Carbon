//! Looks for a newer release on GitHub, verifies integrity, anti-rollback
//! metadata, and Authenticode signature, and runs its installer. Nothing is
//! asked or downloaded until the user presses the button.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use windows::Win32::Foundation::HWND;
use windows::Win32::Security::Cryptography::{CERT_NAME_ATTR_TYPE, CertGetNameStringW, szOID_ORGANIZATION_NAME};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CHOICE_FILE, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows::core::PCWSTR;

use crate::shell;

const LATEST: &str = "https://api.github.com/repos/fraa2a/Carbon/releases/latest";
const MANIFEST_ASSET: &str = "Carbon-Update-Manifest.json";
const NO_ANSWER: &str = "Cannot reach GitHub. Check the internet connection and the firewall.";
/// Windows WinVerifyTrust error code for a file with no embedded signature.
const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100u32 as i32;

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

/// TUF-inspired release metadata for anti-rollback, expiry, publisher pinning,
/// and key revocation checks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    #[serde(default)]
    pub min_version: Option<String>,
    pub published_at: u64,
    pub expires_at: u64,
    pub installer_name: String,
    pub sha256: String,
    #[serde(default)]
    pub expected_publisher: Option<String>,
    #[serde(default)]
    pub require_signed: bool,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub revoked_keys: Vec<String>,
    #[serde(default)]
    pub git_commit: Option<String>,
}

/// The version of the latest release when it is newer than this one.
pub async fn newer_version() -> Result<Option<String>, String> {
    let release = latest(&client()?).await?;
    let version = release.tag_name.trim_start_matches('v');
    Ok(is_newer(version, env!("CARGO_PKG_VERSION")).then(|| version.to_owned()))
}

/// Downloads the latest installer, checks manifest, checksum, and Authenticode
/// signature, then starts it. The installer asks for permission and closes Carbon itself.
pub async fn install() -> Result<(), String> {
    let client = client()?;
    let release = latest(&client).await?;
    let version = release.tag_name.trim_start_matches('v').to_owned();
    if !is_newer(&version, env!("CARGO_PKG_VERSION")) {
        return Err("This release is not newer than the installed version (rollback blocked).".into());
    }
    let name = format!("Carbon-Setup-{version}-x64.exe");

    let manifest = if release.assets.iter().any(|a| a.name == MANIFEST_ASSET) {
        let raw = download(&client, &release, MANIFEST_ASSET).await?;
        let parsed: UpdateManifest = serde_json::from_slice(&raw)
            .map_err(|_| "The update manifest is malformed, so the update was aborted.".to_owned())?;
        validate_manifest(&parsed, env!("CARGO_PKG_VERSION"), &version, &name, unix_now())?;
        Some(parsed)
    } else {
        None
    };

    let installer = download(&client, &release, &name).await?;
    let checksum = download(&client, &release, &format!("{name}.sha256")).await?;
    tauri::async_runtime::spawn_blocking(move || run(&name, &installer, &checksum, manifest.as_ref()))
        .await
        .map_err(|e| e.to_string())?
}

fn client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(30))
        .user_agent("Carbon")
        .build()
        .map_err(|e| format!("Cannot set up the download: {e}"))
}

async fn latest(client: &reqwest::Client) -> Result<Release, String> {
    let body = fetch(client, LATEST).await?;
    serde_json::from_slice(&body).map_err(|_| "GitHub gave an answer Carbon cannot read.".into())
}

async fn download(client: &reqwest::Client, release: &Release, name: &str) -> Result<Vec<u8>, String> {
    let asset = release.assets.iter().find(|asset| asset.name == name);
    let asset = asset.ok_or_else(|| format!("The latest release is missing {name}."))?;
    fetch(client, &asset.browser_download_url).await
}

async fn fetch(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let response = client.get(url).send().await.map_err(|_| NO_ANSWER)?;
    if !response.status().is_success() {
        return Err(format!("GitHub answered {}. Try again later.", response.status()));
    }
    Ok(response.bytes().await.map_err(|_| "The download stopped halfway. Try again.")?.into())
}

fn run(name: &str, installer: &[u8], checksum: &[u8], manifest: Option<&UpdateManifest>) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("Cannot save the installer: {e}");
    let folder = std::env::temp_dir().join("carbon-update");
    match fs::remove_dir_all(&folder) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(failed(e)),
        _ => fs::create_dir(&folder).map_err(failed)?,
    }
    let path = folder.join(name);
    fs::File::create_new(&path).and_then(|mut file| file.write_all(installer)).map_err(failed)?;

    // While this handle is open no other program can change the file between
    // the check and the launch.
    let mut locked = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ.0).open(&path).map_err(failed)?;
    let mut saved = Vec::new();
    locked.read_to_end(&mut saved).map_err(failed)?;

    let hash: String = Sha256::digest(&saved).iter().map(|byte| format!("{byte:02x}")).collect();
    if !matches_checksum_hash(&hash, checksum) {
        return Err("The installer does not match its checksum, so it was not started.".into());
    }
    if let Some(m) = manifest
        && !m.sha256.eq_ignore_ascii_case(&hash)
    {
        return Err("The installer checksum does not match the release manifest, so it was not started.".into());
    }

    let env_require_signed = std::env::var("CARBON_REQUIRE_SIGNED_UPDATES").is_ok_and(|v| v == "1");
    let expected_publisher = manifest
        .and_then(|m| m.expected_publisher.as_deref())
        .map(str::to_owned)
        .or_else(|| std::env::var("CARBON_UPDATE_PUBLISHER").ok().filter(|s| !s.trim().is_empty()));
    let require_signed = env_require_signed
        || manifest.is_some_and(|m| m.require_signed)
        || expected_publisher.is_some();

    verify_authenticode(&path, require_signed, expected_publisher.as_deref())?;

    shell::run_elevated(None, &path, "")
        .map(drop)
        .map_err(|e| format!("The installer was not started: {}", e.message()))
}

/// Validates TUF-inspired anti-rollback, expiry, installer name, and key revocation rules.
pub fn validate_manifest(
    manifest: &UpdateManifest,
    current_version: &str,
    expected_version: &str,
    expected_installer: &str,
    now_unix: u64,
) -> Result<(), String> {
    if manifest.version != expected_version {
        return Err("The release manifest version does not match the release tag.".into());
    }
    if !is_newer(&manifest.version, current_version) {
        return Err("The release manifest points to an older or identical version (rollback blocked).".into());
    }
    if let Some(min) = &manifest.min_version
        && !is_newer(&manifest.version, min)
        && manifest.version != *min
    {
        return Err("The release manifest violates its minimum version floor.".into());
    }
    if manifest.expires_at <= now_unix {
        return Err("The release manifest has expired, so this update was rejected.".into());
    }
    if !manifest.installer_name.eq_ignore_ascii_case(expected_installer) {
        return Err("The release manifest names a different installer file.".into());
    }
    if let Some(key_id) = &manifest.key_id
        && manifest.revoked_keys.iter().any(|k| k.eq_ignore_ascii_case(key_id))
    {
        return Err(format!("The signing key `{key_id}` has been revoked."));
    }
    Ok(())
}

/// Verifies Windows Authenticode signature on the locked installer file.
/// Always rejects tampered or revoked signatures; rejects unsigned files when
/// `require_signed` is true or when `expected_publisher` is set.
fn verify_authenticode(path: &Path, require_signed: bool, expected_publisher: Option<&str>) -> Result<(), String> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file_info },
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: WinVerifyTrust reads valid stack structs; state is closed unconditionally below.
    let status = unsafe { WinVerifyTrust(HWND::default(), &mut action, (&mut data as *mut WINTRUST_DATA).cast()) };

    let publisher = if status == 0 {
        extract_publisher(data.hWVTStateData)
    } else {
        None
    };

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: releases the state handle allocated by WTD_STATEACTION_VERIFY.
    unsafe {
        WinVerifyTrust(HWND::default(), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
    }

    if status == 0 {
        if let Some(expected) = expected_publisher {
            let matches = publisher.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(expected));
            if !matches {
                return Err(format!(
                    "The installer publisher ({}) does not match expected publisher ({expected}).",
                    publisher.as_deref().unwrap_or("unknown")
                ));
            }
        }
        return Ok(());
    }

    if status == TRUST_E_NOSIGNATURE && !require_signed {
        return Ok(());
    }
    if status == TRUST_E_NOSIGNATURE {
        return Err("The installer is not digitally signed, so Carbon refused to start it.".into());
    }
    Err(format!("The installer digital signature is invalid or revoked (0x{:08x}).", status as u32))
}

fn extract_publisher(state_data: windows::Win32::Foundation::HANDLE) -> Option<String> {
    // SAFETY: state_data is a valid WinVerifyTrust state handle from an active verify call.
    unsafe {
        let prov = WTHelperProvDataFromStateData(state_data);
        if prov.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
        if signer.is_null() || (*signer).pasCertChain.is_null() {
            return None;
        }
        let cert = (*(*signer).pasCertChain).pCert;
        if cert.is_null() {
            return None;
        }
        let mut buf = [0u16; 256];
        let len = CertGetNameStringW(
            cert,
            CERT_NAME_ATTR_TYPE,
            0,
            Some(szOID_ORGANIZATION_NAME.as_ptr().cast()),
            Some(&mut buf),
        );
        (len > 1).then(|| String::from_utf16_lossy(&buf[..(len as usize - 1)]))
    }
}

/// `checksum` is a `<hex>  <file name>` line.
fn matches_checksum(file: &[u8], checksum: &[u8]) -> bool {
    let hash: String = Sha256::digest(file).iter().map(|byte| format!("{byte:02x}")).collect();
    matches_checksum_hash(&hash, checksum)
}

fn matches_checksum_hash(hash: &str, checksum: &[u8]) -> bool {
    let text = String::from_utf8_lossy(checksum);
    text.split_whitespace().next().is_some_and(|expected| expected.eq_ignore_ascii_case(hash))
}

fn is_newer(candidate: &str, current: &str) -> bool {
    let parts = |version: &str| version.split('.').map(|part| part.parse().ok()).collect::<Option<Vec<u32>>>();
    parts(candidate).zip(parts(current)).is_some_and(|(candidate, current)| candidate > current)
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_as_numbers() {
        assert!(is_newer("0.10.0", "0.9.3"));
        assert!(!is_newer("0.2.0", "0.2.0"));
        assert!(!is_newer("0.1.9", "0.2.0"));
        assert!(!is_newer("0.3.0-beta", "0.2.0"));
    }

    #[test]
    fn only_the_right_checksum_passes() {
        let good = b"BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD  setup.exe\r\n";
        assert!(matches_checksum(b"abc", good));
        assert!(!matches_checksum(b"abd", good));
        assert!(!matches_checksum(b"abc", b""));
    }

    #[test]
    fn manifest_enforces_anti_rollback_expiry_and_revocation() {
        let base = UpdateManifest {
            version: "0.3.0".into(),
            min_version: Some("0.3.0".into()),
            published_at: 1000,
            expires_at: 2000,
            installer_name: "Carbon-Setup-0.3.0-x64.exe".into(),
            sha256: "aa".repeat(32),
            expected_publisher: Some("Carbon".into()),
            require_signed: true,
            key_id: Some("key-2026".into()),
            revoked_keys: vec!["key-2025".into()],
            git_commit: Some("8a9b2bf".into()),
        };
        assert!(validate_manifest(&base, "0.2.3", "0.3.0", "Carbon-Setup-0.3.0-x64.exe", 1500).is_ok());
        // Expired manifest rejected.
        assert!(validate_manifest(&base, "0.2.3", "0.3.0", "Carbon-Setup-0.3.0-x64.exe", 2500).is_err());
        // Rollback rejected.
        assert!(validate_manifest(&base, "0.3.0", "0.3.0", "Carbon-Setup-0.3.0-x64.exe", 1500).is_err());
        // Revoked key rejected.
        let mut revoked = base.clone();
        revoked.key_id = Some("key-2025".into());
        assert!(validate_manifest(&revoked, "0.2.3", "0.3.0", "Carbon-Setup-0.3.0-x64.exe", 1500).is_err());
    }
}
