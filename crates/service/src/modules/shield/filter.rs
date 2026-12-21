//! Decides, for each name looked up, whether it is blocked.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use super::index::Index;
use super::lists;
use super::wire::{self, PACKET, Packet};

/// What the user's own blocks are called in the counts.
const OWN_LIST: &str = "Your sites";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    /// Refused, with the title of the list that asked for it.
    Block(&'static str),
    /// Firefox asks this name to learn whether the network filters DNS; a
    /// "no such site" answer keeps it from switching to its own DNS and
    /// skipping the lists. Not counted as a blocked site.
    Canary,
}

/// The name Firefox checks before turning on its own encrypted DNS.
const FIREFOX_CANARY: &str = "use-application-dns.net";

/// Everything a verdict depends on. Replaced as a whole, never changed.
struct Rules {
    index: Option<Index>,
    /// The lists of the index in use, one bit each.
    lists: u8,
}

/// The user's own sites as (hash, allowed), sorted.
type Own = Vec<(u64, bool)>;

#[derive(Clone)]
struct State {
    rules: Arc<Rules>,
    own: Arc<Own>,
    canary: u64,
}

pub struct Filter {
    /// Goes up with every change, so a [`Judge`] knows when to look again
    /// without taking a lock for each question.
    version: AtomicU64,
    state: Mutex<State>,
}

impl Default for Filter {
    fn default() -> Self {
        let canary = wire::hash_name(&mut [0; PACKET], FIREFOX_CANARY).expect("a valid name");
        let state = State { rules: Arc::new(Rules { index: None, lists: 0 }), own: Default::default(), canary };
        Filter { version: AtomicU64::new(0), state: Mutex::new(state) }
    }
}

impl Filter {
    fn change(&self, f: impl FnOnce(&mut State)) {
        f(&mut self.state.lock().expect("filter lock"));
        self.version.fetch_add(1, Ordering::Release);
    }

    /// `lists`: the ones in the index to apply, one bit each.
    pub fn set_index(&self, index: Option<Index>, lists: u8) {
        self.change(|state| state.rules = Arc::new(Rules { index, lists }));
    }

    /// The user's own sites, lowercase.
    pub fn set_own(&self, allowed: &[String], blocked: &[String]) {
        let mut packet = [0; PACKET];
        let mut hashes = |sites: &[String], allow| -> Own {
            sites.iter().filter_map(|site| Some((wire::hash_name(&mut packet, site)?, allow))).collect()
        };
        let mut own = hashes(allowed, true);
        own.extend(hashes(blocked, false));
        own.sort_unstable();
        self.change(|state| state.own = Arc::new(own));
    }

    /// `name`: without the final dot.
    pub fn judge(self: &Arc<Self>, name: &str) -> Verdict {
        let mut packet = [0; PACKET];
        let Some(end) = wire::write_name(&mut packet, name) else { return Verdict::Pass };
        Judge::new(self.clone()).judge(&packet, end).map_or(Verdict::Pass, |(verdict, _)| verdict)
    }
}

/// One thread's view of the filter.
pub struct Judge {
    filter: Arc<Filter>,
    version: u64,
    state: State,
}

impl Judge {
    pub fn new(filter: Arc<Filter>) -> Self {
        let version = filter.version.load(Ordering::Acquire);
        let state = filter.state.lock().expect("filter lock").clone();
        Judge { filter, version, state }
    }

    /// Judges the name in a question, and says where the name ends. `None`
    /// when the name cannot be read.
    #[inline]
    pub fn judge(&mut self, packet: &Packet, len: usize) -> Option<(Verdict, usize)> {
        if self.filter.version.load(Ordering::Acquire) != self.version {
            *self = Judge::new(self.filter.clone());
        }
        // Nearly every name has few labels, and a short table is quicker.
        match wire::labels::<16>(packet, len) {
            Some(labels) => Some((self.verdict(packet, &labels), labels.end)),
            None => self.judge_long(packet, len),
        }
    }

    #[cold]
    fn judge_long(&self, packet: &Packet, len: usize) -> Option<(Verdict, usize)> {
        let labels = wire::labels::<128>(packet, len)?;
        Some((self.verdict(packet, &labels), labels.end))
    }

    #[inline(always)]
    fn verdict<const N: usize>(&self, packet: &Packet, labels: &wire::Labels<N>) -> Verdict {
        let State { rules, own, canary } = &self.state;
        let mut lists = 0;
        // The closest of the user's own sites comes last and wins: blocking
        // `example.com` can still leave `mail.example.com` open.
        let mut own_rule = None;
        let name = labels.hash_parents(packet, |hash| {
            if let Some(index) = &rules.index {
                lists |= index.find(hash);
            }
            if !own.is_empty()
                && let Ok(at) = own.binary_search_by_key(&hash, |&(site, _)| site)
            {
                own_rule = Some(own[at].1);
            }
        });
        if name == *canary {
            return Verdict::Canary;
        }
        match own_rule {
            Some(true) => Verdict::Pass,
            Some(false) => Verdict::Block(OWN_LIST),
            None => match lists & rules.lists {
                0 => Verdict::Pass,
                // A site on several lists is blamed on the first.
                found => Verdict::Block(lists::ALL[found.trailing_zeros() as usize].title),
            },
        }
    }
}

/// Names only the local network can answer: single words (`printer`),
/// home-network endings, reverse lookups of private addresses, and the
/// domains the connected networks call their own.
pub fn is_local(name: &str, network_suffixes: &[String]) -> bool {
    const ENDINGS: &[&str] = &[
        "local",
        "lan",
        "home",
        "internal",
        "localdomain",
        "home.arpa",
        "10.in-addr.arpa",
        "168.192.in-addr.arpa",
        "254.169.in-addr.arpa",
        "d.f.ip6.arpa",
        "c.f.ip6.arpa",
        "8.e.f.ip6.arpa",
        "9.e.f.ip6.arpa",
        "a.e.f.ip6.arpa",
        "b.e.f.ip6.arpa",
    ];
    if !name.contains('.') {
        return true;
    }
    let under = |ending: &str| name == ending || name.strip_suffix(ending).is_some_and(|rest| rest.ends_with('.'));
    if ENDINGS.iter().any(|ending| under(ending)) || network_suffixes.iter().any(|suffix| under(suffix)) {
        return true;
    }
    // 172.16.0.0 to 172.31.255.255.
    if let Some(rest) = name.strip_suffix(".172.in-addr.arpa") {
        let second = rest.rsplit('.').next().and_then(|octet| octet.parse::<u8>().ok());
        return second.is_some_and(|octet| (16..=31).contains(&octet));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_names_stay_on_the_network() {
        let suffixes = vec!["corp.example.com".to_owned()];
        assert!(is_local("printer", &suffixes));
        assert!(is_local("nas.lan", &suffixes));
        assert!(is_local("router.home.arpa", &suffixes));
        assert!(is_local("1.1.168.192.in-addr.arpa", &suffixes));
        assert!(is_local("5.4.20.172.in-addr.arpa", &suffixes));
        assert!(!is_local("5.4.40.172.in-addr.arpa", &suffixes));
        assert!(is_local("intranet.corp.example.com", &suffixes));
        assert!(!is_local("example.com", &suffixes));
        assert!(!is_local("notlocal.com", &suffixes));
    }

    #[test]
    fn the_closest_of_the_users_sites_wins() {
        let filter = Arc::new(Filter::default());
        let sites = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        filter.set_own(&sites(&["mail.example.com", "open.net"]), &sites(&["example.com", "ads.open.net"]));
        assert_eq!(filter.judge("www.example.com"), Verdict::Block(OWN_LIST));
        assert_eq!(filter.judge("WWW.Example.com"), Verdict::Block(OWN_LIST));
        assert_eq!(filter.judge("in.mail.example.com"), Verdict::Pass);
        assert_eq!(filter.judge("x.ads.open.net"), Verdict::Block(OWN_LIST));
        assert_eq!(filter.judge("notexample.com"), Verdict::Pass);
        assert_eq!(filter.judge("use-application-dns.net"), Verdict::Canary);
        // More labels than the quick path takes.
        assert_eq!(filter.judge(&format!("{}example.com", "a.".repeat(60))), Verdict::Block(OWN_LIST));
    }
}
