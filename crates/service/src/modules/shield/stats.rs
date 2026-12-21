//! Today's counts and the sites blocked most recently.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use carbon_proto::BlockedSite;
use serde::{Deserialize, Serialize};
use windows::Win32::System::SystemInformation::GetLocalTime;

use super::lists::unix_now;

/// How many recently blocked sites are kept.
const RECENT: usize = 60;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Stats {
    /// The local date the counts belong to, `2026-12-08`.
    day: String,
    pub lookups: u64,
    pub blocked: u64,
    recent: VecDeque<BlockedSite>,
}

impl Stats {
    /// Starts a new day's counts when the date has changed.
    fn roll_over(&mut self) {
        let today = local_date();
        if self.day != today {
            self.day = today;
            self.lookups = 0;
            self.blocked = 0;
            for site in &mut self.recent {
                site.count = 0;
            }
        }
    }

    fn blocked(&mut self, domain: &str, list: &str) {
        self.roll_over();
        self.blocked += 1;
        let at = unix_now();
        let mut site = match self.recent.iter().position(|site| site.domain == domain) {
            Some(index) => self.recent.remove(index).expect("index is in range"),
            None => BlockedSite { domain: domain.to_owned(), list: list.to_owned(), at, count: 0 },
        };
        site.list = list.to_owned();
        site.at = at;
        site.count += 1;
        self.recent.push_front(site);
        self.recent.truncate(RECENT);
    }

    /// Forgets a site the user just unblocked.
    fn forget(&mut self, domain: &str) {
        self.recent.retain(|site| site.domain != domain && !site.domain.ends_with(&format!(".{domain}")));
    }

    /// Counts as of now: zero if they belong to an earlier day.
    fn today(&mut self) -> (u64, u64, Vec<BlockedSite>) {
        self.roll_over();
        (self.lookups, self.blocked, self.recent.iter().cloned().collect())
    }
}

/// The counts while the blocker runs. Counting a lookup is one atomic add;
/// it joins today's total when the total is read.
#[derive(Default)]
pub struct Counts {
    new_lookups: AtomicU64,
    stats: Mutex<Stats>,
}

impl Counts {
    pub fn new(stats: Stats) -> Self {
        Counts { new_lookups: AtomicU64::new(0), stats: Mutex::new(stats) }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Stats) -> R) -> R {
        let mut stats = self.stats.lock().expect("stats lock");
        stats.roll_over();
        stats.lookups += self.new_lookups.swap(0, Ordering::Relaxed);
        f(&mut stats)
    }

    pub fn looked_up(&self) {
        self.new_lookups.fetch_add(1, Ordering::Relaxed);
    }

    pub fn blocked(&self, domain: &str, list: &str) {
        self.with(|stats| stats.blocked(domain, list));
    }

    pub fn forget(&self, domain: &str) {
        self.with(|stats| stats.forget(domain));
    }

    pub fn today(&self) -> (u64, u64, Vec<BlockedSite>) {
        self.with(Stats::today)
    }

    pub fn snapshot(&self) -> Stats {
        self.with(|stats| stats.clone())
    }
}

fn local_date() -> String {
    // SAFETY: GetLocalTime only fills in the returned structure.
    let now = unsafe { GetLocalTime() };
    format!("{:04}-{:02}-{:02}", now.wYear, now.wMonth, now.wDay)
}
