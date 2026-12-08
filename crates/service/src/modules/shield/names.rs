//! Remembers which site name each IP address was looked up for, so the apps
//! page can say "talking to github.com" instead of showing a bare address.
//! Filled by the DNS server, read by the apps module.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use hickory_proto::op::Message;
use hickory_proto::rr::RData;

/// Addresses kept. When full, the older half is forgotten.
const CAPACITY: usize = 8192;

#[derive(Default)]
pub struct NameBook {
    /// Address to (site name, order it was last seen in).
    entries: Mutex<HashMap<IpAddr, (String, u64)>>,
    clock: std::sync::atomic::AtomicU64,
}

impl NameBook {
    /// Records the addresses in a DNS reply under the name that was asked,
    /// not the alias it may have led to: that is the name the person knows.
    pub fn learn(&self, asked: &str, reply: &[u8]) {
        let Ok(message) = Message::from_vec(reply) else { return };
        let addresses: Vec<IpAddr> = message
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(a) => Some(IpAddr::V4(a.0)),
                RData::AAAA(a) => Some(IpAddr::V6(a.0)),
                _ => None,
            })
            .collect();
        if addresses.is_empty() {
            return;
        }
        let now = self.clock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut entries = self.entries.lock().expect("names lock");
        if entries.len() + addresses.len() > CAPACITY {
            forget_older_half(&mut entries);
        }
        for address in addresses {
            entries.insert(address, (asked.to_owned(), now));
        }
    }

    pub fn name_of(&self, address: &IpAddr) -> Option<String> {
        self.entries.lock().expect("names lock").get(address).map(|(name, _)| name.clone())
    }
}

fn forget_older_half(entries: &mut HashMap<IpAddr, (String, u64)>) {
    let mut ages: Vec<u64> = entries.values().map(|(_, seen)| *seen).collect();
    ages.sort_unstable();
    let cut = ages[ages.len() / 2];
    entries.retain(|_, (_, seen)| *seen >= cut);
}
