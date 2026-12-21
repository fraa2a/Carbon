//! The blocklists: which ones exist, and the copies kept on disk. `index.rs`
//! compiles them for searching.
//!
//! The lists are HaGeZi's "wildcard domains" lists: one domain per line, and
//! a domain blocks every name under it too.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};

use crate::logging;

pub struct ListSpec {
    pub id: &'static str,
    pub title: &'static str,
    pub blurb: &'static str,
    /// The list's name in the HaGeZi repository.
    source: &'static str,
    pub default_on: bool,
}

pub const ALL: &[ListSpec] = &[
    ListSpec {
        id: "threats",
        title: "Scams and malware",
        blurb: "Phishing pages, fake shops, malware and other sites known to do harm.",
        source: "tif",
        default_on: true,
    },
    ListSpec {
        id: "ads",
        title: "Ads and trackers",
        blurb: "Ads, trackers and the companies that follow what you do online.",
        source: "pro",
        default_on: true,
    },
    ListSpec {
        id: "windows",
        title: "Windows and Office reports",
        blurb: "What Windows and Office send back to Microsoft. A few Microsoft features may stop working.",
        source: "native.winoffice",
        default_on: false,
    },
    ListSpec {
        id: "adult",
        title: "Adult sites",
        blurb: "Porn and other adult content.",
        source: "nsfw",
        default_on: false,
    },
    ListSpec {
        id: "gambling",
        title: "Gambling",
        blurb: "Betting, casino and lottery sites.",
        source: "gambling.medium",
        default_on: false,
    },
    ListSpec {
        id: "social",
        title: "Social media",
        blurb: "Facebook, Instagram, TikTok, X and other social networks.",
        source: "social",
        default_on: false,
    },
    ListSpec {
        id: "piracy",
        title: "Piracy",
        blurb: "Sites that share films, games and software without permission.",
        source: "anti.piracy",
        default_on: false,
    },
    ListSpec {
        id: "bypass",
        title: "Ways around the blocker",
        blurb: "VPNs, proxies and browser settings that would skip these lists.",
        source: "doh-vpn-proxy-bypass",
        default_on: false,
    },
];

/// A list's place in the catalog, which is also its bit in the index.
pub fn position(spec: &ListSpec) -> usize {
    ALL.iter().position(|other| other.id == spec.id).expect("every list is in the catalog")
}

pub fn folder() -> PathBuf {
    logging::data_dir().join("lists")
}

pub fn find(id: &str) -> Option<&'static ListSpec> {
    ALL.iter().find(|spec| spec.id == id)
}

/// A downloaded list is refreshed when its copy is older than this.
pub const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// A list with fewer entries than this is a broken download, not a list.
pub const MIN_ENTRIES: usize = 50;

impl ListSpec {
    fn url(&self) -> String {
        format!("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/{}-onlydomains.txt", self.source)
    }

    pub fn path(&self) -> PathBuf {
        folder().join(format!("{}.txt", self.id))
    }

    /// When the copy on disk was downloaded.
    pub fn updated_at(&self) -> Option<u64> {
        modified_at(&self.path())
    }

    /// Downloads the list, replacing the old copy only once the new one has
    /// been checked.
    pub async fn download(&'static self, client: &reqwest::Client) -> anyhow::Result<()> {
        let response = client.get(self.url()).send().await.context("cannot reach the list server")?;
        if !response.status().is_success() {
            bail!("the list server answered {}", response.status());
        }
        let text = response.text().await.context("the download stopped halfway")?;
        let path = self.path();
        tokio::task::spawn_blocking(move || {
            let found = sites(&text).take(MIN_ENTRIES).count();
            if found < MIN_ENTRIES {
                bail!("the download holds only {found} sites");
            }
            save(&path, &text)
        })
        .await?
    }
}

/// A list the filter is using.
pub struct LoadedList {
    pub sites: usize,
    /// One site on it, to check with that the list really is applied.
    pub example: Option<String>,
    pub updated_at: Option<u64>,
}

impl LoadedList {
    pub fn is_stale(&self) -> bool {
        self.updated_at.is_none_or(|at| unix_now().saturating_sub(at) > MAX_AGE.as_secs())
    }
}

fn save(path: &Path, text: &str) -> anyhow::Result<()> {
    let dir = path.parent().context("list path has no folder")?;
    std::fs::create_dir_all(dir)?;
    let partial = path.with_extension("part");
    std::fs::write(&partial, text)?;
    std::fs::rename(&partial, path)?;
    Ok(())
}

fn modified_at(path: &Path) -> Option<u64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    modified.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The sites in a list's text, one per line. Comments (`#`), blank lines and
/// anything that is not a plain domain name are skipped.
pub fn sites(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(|line| line.trim().trim_end_matches('.')).filter(|line| is_domain(line))
}

pub fn is_domain(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 253
        && text.contains('.')
        && !text.starts_with('.')
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}
