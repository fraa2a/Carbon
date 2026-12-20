//! Decides, for each name looked up, whether it is blocked.

use std::sync::{Arc, RwLock};

use super::lists::{self, LoadedList};

/// What the user's own blocks are called in the counts.
const OWN_LIST: &str = "Your sites";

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

#[derive(Default)]
pub struct Filter {
    /// The lists that are turned on and loaded.
    lists: RwLock<Vec<Arc<LoadedList>>>,
    /// Sites the user unblocked, lowercase.
    allowed: RwLock<Vec<String>>,
    /// Sites the user blocked, lowercase.
    blocked: RwLock<Vec<String>>,
}

impl Filter {
    pub fn set_lists(&self, lists: Vec<Arc<LoadedList>>) {
        *self.lists.write().expect("filter lock") = lists;
    }

    pub fn set_allowed(&self, allowed: Vec<String>) {
        *self.allowed.write().expect("filter lock") = allowed;
    }

    pub fn set_blocked(&self, blocked: Vec<String>) {
        *self.blocked.write().expect("filter lock") = blocked;
    }

    /// `name` must be lowercase, without the final dot.
    pub fn judge(&self, name: &str) -> Verdict {
        if name == FIREFOX_CANARY {
            return Verdict::Canary;
        }
        // The user's own sites win over the lists, and the closest one wins:
        // blocking `example.com` can still leave `mail.example.com` open.
        {
            let allowed = self.allowed.read().expect("filter lock");
            let blocked = self.blocked.read().expect("filter lock");
            for parent in lists::parents(name) {
                if allowed.iter().any(|site| site == parent) {
                    return Verdict::Pass;
                }
                if blocked.iter().any(|site| site == parent) {
                    return Verdict::Block(OWN_LIST);
                }
            }
        }
        let lists = self.lists.read().expect("filter lock");
        match lists.iter().find(|list| list.set.covers(name)) {
            Some(list) => Verdict::Block(list.spec.title),
            None => Verdict::Pass,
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
    fn allowed_sites_win_over_lists() {
        let filter = Filter::default();
        let set = lists::DomainSet::parse(&(0..60).map(|i| format!("ads{i}.example.com\n")).collect::<String>());
        let spec = &lists::ALL[1];
        filter.set_lists(vec![Arc::new(LoadedList { spec, set, updated_at: None })]);
        assert!(matches!(filter.judge("x.ads1.example.com"), Verdict::Block(_)));
        filter.set_allowed(vec!["ads1.example.com".into()]);
        assert!(matches!(filter.judge("x.ads1.example.com"), Verdict::Pass));
        assert!(matches!(filter.judge("ads2.example.com"), Verdict::Block(_)));
        assert!(matches!(filter.judge("use-application-dns.net"), Verdict::Canary));
    }

    #[test]
    fn the_closest_of_the_users_sites_wins() {
        let filter = Filter::default();
        filter.set_blocked(vec!["example.com".into(), "ads.open.net".into()]);
        filter.set_allowed(vec!["mail.example.com".into(), "open.net".into()]);
        assert!(matches!(filter.judge("www.example.com"), Verdict::Block(_)));
        assert!(matches!(filter.judge("in.mail.example.com"), Verdict::Pass));
        assert!(matches!(filter.judge("x.ads.open.net"), Verdict::Block(_)));
        assert!(matches!(filter.judge("notexample.com"), Verdict::Pass));
    }
}
