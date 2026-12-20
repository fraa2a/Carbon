//! The blocklists: which ones exist, a compact in-memory set for each, and
//! the copy kept on disk.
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

pub fn find(id: &str) -> Option<&'static ListSpec> {
    ALL.iter().find(|spec| spec.id == id)
}

/// A downloaded list is refreshed when its copy is older than this.
pub const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// A list with fewer entries than this is a broken download, not a list.
const MIN_ENTRIES: usize = 50;

impl ListSpec {
    fn url(&self) -> String {
        format!("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/{}-onlydomains.txt", self.source)
    }

    fn path(&self) -> PathBuf {
        logging::data_dir().join("lists").join(format!("{}.txt", self.id))
    }

    /// The copy on disk, if there is one, with when it was downloaded.
    pub fn load_cached(&'static self) -> Option<LoadedList> {
        let path = self.path();
        let text = std::fs::read_to_string(&path).ok()?;
        let set = DomainSet::parse(&text);
        if set.len() < MIN_ENTRIES {
            tracing::warn!(list = self.id, "the saved copy looks broken, ignoring it");
            return None;
        }
        Some(LoadedList { spec: self, set, updated_at: modified_at(&path) })
    }

    /// Downloads the list and saves it, replacing the old copy only once the
    /// new one has been checked.
    pub async fn download(&'static self, client: &reqwest::Client) -> anyhow::Result<LoadedList> {
        let response = client.get(self.url()).send().await.context("cannot reach the list server")?;
        if !response.status().is_success() {
            bail!("the list server answered {}", response.status());
        }
        let text = response.text().await.context("the download stopped halfway")?;
        let path = self.path();
        let list = tokio::task::spawn_blocking(move || -> anyhow::Result<(DomainSet, u64)> {
            let set = DomainSet::parse(&text);
            if set.len() < MIN_ENTRIES {
                bail!("the download holds only {} sites", set.len());
            }
            save(&path, &text)?;
            Ok((set, modified_at(&path).unwrap_or_else(unix_now)))
        })
        .await??;
        Ok(LoadedList { spec: self, set: list.0, updated_at: Some(list.1) })
    }
}

pub struct LoadedList {
    pub spec: &'static ListSpec,
    pub set: DomainSet,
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

/// Sorted domains packed into one string, so hundreds of thousands of
/// entries cost little more than the text itself.
pub struct DomainSet {
    text: String,
    /// Where each domain starts in `text`; it ends where the next begins.
    starts: Vec<u32>,
}

impl DomainSet {
    /// Reads one domain per line. Comments (`#`), blank lines and anything
    /// that is not a plain domain name are skipped.
    pub fn parse(source: &str) -> DomainSet {
        let lower = source.to_ascii_lowercase();
        let mut domains: Vec<&str> = lower
            .lines()
            .map(str::trim)
            .map(|line| line.trim_end_matches('.'))
            .filter(|line| is_domain(line))
            .collect();
        domains.sort_unstable();
        domains.dedup();

        let mut text = String::with_capacity(domains.iter().map(|d| d.len()).sum());
        let mut starts = Vec::with_capacity(domains.len());
        for domain in domains {
            starts.push(text.len() as u32);
            text.push_str(domain);
        }
        DomainSet { text, starts }
    }

    pub fn len(&self) -> usize {
        self.starts.len()
    }

    pub fn first(&self) -> Option<&str> {
        (!self.starts.is_empty()).then(|| self.entry(0))
    }

    fn entry(&self, index: usize) -> &str {
        let start = self.starts[index] as usize;
        let end = self.starts.get(index + 1).map_or(self.text.len(), |&e| e as usize);
        &self.text[start..end]
    }

    fn contains(&self, domain: &str) -> bool {
        let mut low = 0;
        let mut high = self.starts.len();
        while low < high {
            let middle = (low + high) / 2;
            match self.entry(middle).cmp(domain) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return true,
            }
        }
        false
    }

    /// Whether `name` or any domain above it is listed. `name` must be
    /// lowercase, without the final dot.
    pub fn covers(&self, name: &str) -> bool {
        parents(name).any(|domain| self.contains(domain))
    }
}

/// `a.b.example.com`, `b.example.com`, `example.com`, `com`.
pub fn parents(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |rest| rest.split_once('.').map(|(_, parent)| parent))
}

pub fn is_domain(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 253
        && text.contains('.')
        && !text.starts_with('.')
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listed_domain_covers_everything_under_it() {
        let set = DomainSet::parse("# comment\n\nAds.Example.com\ntracker.net.\nnot a domain\nbad/line.com\n");
        assert_eq!(set.len(), 2);
        assert!(set.covers("ads.example.com"));
        assert!(set.covers("x.y.ads.example.com"));
        assert!(set.covers("tracker.net"));
        assert!(!set.covers("example.com"));
        assert!(!set.covers("myads.example.com"));
        assert!(!set.covers("net"));
    }
}
