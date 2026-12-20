use serde::{Deserialize, Serialize};

/// Controls how NetShield behaves when encrypted DNS over HTTPS is unavailable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    /// Prefers connectivity: falls back to network DNS without warning.
    Compatible,
    /// Falls back to network DNS with a visible warning (default).
    #[default]
    Balanced,
    /// Requires encrypted transport for all public queries (no plaintext fallback).
    Strict,
}

/// The site blocker: Carbon answers the PC's DNS lookups itself, refuses the
/// sites on the lists the user turned on, and sends the rest on encrypted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShieldInfo {
    /// The user wants it on.
    pub enabled: bool,
    pub state: ShieldState,
    pub lists: Vec<ShieldList>,
    /// Id of the chosen way to look up allowed sites, one of `resolvers`.
    pub resolver: String,
    pub resolvers: Vec<ShieldResolver>,
    /// Lookups answered today, local time.
    pub lookups_today: u64,
    pub blocked_today: u64,
    /// The sites blocked most recently, newest first.
    pub recent: Vec<BlockedSite>,
    /// Sites the user unblocked, with everything under them.
    pub allowed: Vec<String>,
    /// Sites the user blocked, with everything under them.
    #[serde(default)]
    pub blocked: Vec<String>,
    /// Active encrypted DNS fallback policy.
    #[serde(default)]
    pub dns_mode: DnsMode,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum ShieldState {
    /// The user turned it off; Windows looks up sites as it did before.
    Off,
    /// Turned on and working.
    On,
    /// Working, but with a problem worth showing, in plain words.
    Limited(String),
    /// Turned on but not working, in plain words. Windows looks up sites as
    /// it did before.
    Failed(String),
}

/// One blocklist the user can turn on or off.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShieldList {
    pub id: String,
    pub title: String,
    /// One plain sentence about what it blocks.
    pub blurb: String,
    pub enabled: bool,
    /// How many sites it holds, `None` until it was downloaded.
    pub sites: Option<u32>,
    /// Seconds since the Unix epoch, when the copy in use was downloaded.
    pub updated_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShieldResolver {
    pub id: String,
    pub title: String,
    pub blurb: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockedSite {
    pub domain: String,
    /// Title of the list that blocked it.
    pub list: String,
    /// Seconds since the Unix epoch, the last time it was blocked.
    pub at: u64,
    /// Times it was blocked today.
    pub count: u32,
}
