//! Looks for a newer release on GitHub and runs its installer. Nothing is
//! asked or downloaded until the user presses the button.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

use crate::shell;

const LATEST: &str = "https://api.github.com/repos/fraa2a/Carbon/releases/latest";
const NO_ANSWER: &str = "Cannot reach GitHub. Check the internet connection and the firewall.";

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

/// The version of the latest release when it is newer than this one.
pub async fn newer_version() -> Result<Option<String>, String> {
    let release = latest(&client()?).await?;
    let version = release.tag_name.trim_start_matches('v');
    Ok(is_newer(version, env!("CARGO_PKG_VERSION")).then(|| version.to_owned()))
}

/// Downloads the latest installer, checks it and starts it. The installer asks
/// for permission and closes Carbon itself.
pub async fn install() -> Result<(), String> {
    let client = client()?;
    let release = latest(&client).await?;
    let name = format!("Carbon-Setup-{}-x64.exe", release.tag_name.trim_start_matches('v'));
    let installer = download(&client, &release, &name).await?;
    let checksum = download(&client, &release, &format!("{name}.sha256")).await?;
    tauri::async_runtime::spawn_blocking(move || run(&name, &installer, &checksum)).await.map_err(|e| e.to_string())?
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

fn run(name: &str, installer: &[u8], checksum: &[u8]) -> Result<(), String> {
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
    if !matches_checksum(&saved, checksum) {
        return Err("The installer does not match its checksum, so it was not started.".into());
    }
    shell::run_elevated(None, &path, "").map(drop).map_err(|e| format!("The installer was not started: {}", e.message()))
}

/// `checksum` is a `<hex>  <file name>` line.
fn matches_checksum(file: &[u8], checksum: &[u8]) -> bool {
    let text = String::from_utf8_lossy(checksum);
    let hash: String = Sha256::digest(file).iter().map(|byte| format!("{byte:02x}")).collect();
    text.split_whitespace().next().is_some_and(|expected| expected.eq_ignore_ascii_case(&hash))
}

fn is_newer(candidate: &str, current: &str) -> bool {
    let parts = |version: &str| version.split('.').map(|part| part.parse().ok()).collect::<Option<Vec<u32>>>();
    parts(candidate).zip(parts(current)).is_some_and(|(candidate, current)| candidate > current)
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
}
