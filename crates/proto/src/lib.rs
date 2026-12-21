//! The contract between the Carbon service and any user interface.
//!
//! Every front end (the Tauri app today, a CLI or another toolkit tomorrow) talks to
//! the service only through these types, sent as one JSON object per line over
//! the named pipe [`PIPE_NAME`]. Nothing here depends on a UI toolkit or on
//! tokio, so a front end written in another language only needs to speak the
//! same JSON.
//!
//! Wire format:
//! - client to service: [`ClientMessage`], e.g. `{"id":1,"request":{"type":"get_status"}}`
//! - service to client: [`ServerMessage`], either a reply to a request id or an event.

mod agents;
mod apps;
mod baits;
mod catches;
mod framing;
#[cfg(feature = "io")]
pub mod io;
mod selftest;
mod shield;
mod status;

pub use agents::{AgentBypassEvent, AgentInfo, AgentMode, AgentsInfo};
pub use apps::AppInfo;
pub use baits::{BaitCategory, BaitCoverage, BaitInfo, Placement, PlacementState};
pub use catches::{
    CatchAction, CatchInfo, CatchState, IncidentExplanation, IsolationState, RiskLevel, TrustScope, TrustedInfo,
};
pub use shield::{BlockedSite, DnsMode, ShieldInfo, ShieldList, ShieldResolver, ShieldState};
pub use framing::{FrameError, MAX_FRAME_BYTES, decode_frame, encode_frame};
pub use selftest::{CheckOutcome, LatencyBreakdown, LatencySummary, TestCheck, TestReport};
pub use status::{AvStatus, ModuleHealth, ModuleState, Protection, ServiceStatus};

use serde::{Deserialize, Serialize};

/// The pipe every front end connects to.
pub const PIPE_NAME: &str = r"\\.\pipe\carbon";

/// Bumped whenever a change would break an older front end.
pub const PROTOCOL_VERSION: u32 = 5;

/// Open to interactive, local sessions. The Carbon app installed next to the
/// service sees everything here and may do what does not weaken protection.
/// Any other program gets redacted health and no private data.
pub const STATUS_PIPE: &str = r"\\.\pipe\carbon-status";

/// A request from a front end, tagged with an id the reply will carry back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientMessage {
    pub id: u64,
    pub request: Request,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// First message on every connection.
    Hello { client: String, protocol_version: u32 },
    GetStatus,
    /// Says whether this front end has a window open, as it is taken to have
    /// at first. Without one it is only sent what a tray icon needs: changes
    /// in health, baits and catches. Answered with the status.
    Watch { live: bool },
    ListBaits,
    /// Turns one catalog bait on (plant it) or off (remove what was planted).
    SetBaitEnabled { id: String, enabled: bool },
    /// The same for every bait in the catalog at once.
    SetAllBaitsEnabled { enabled: bool },
    /// Rewrites a bait's files, including ones something changed.
    ReplantBait { id: String },
    /// Runs the bait health check now instead of waiting for the next one.
    CheckBaits,
    /// Every program Carbon caught, newest first.
    ListCatches,
    /// The user's decision about one catch.
    ResolveCatch { id: u64, action: CatchAction },
    /// Takes a decided catch off the history. A file in quarantine stays there.
    ForgetCatch { id: u64 },
    /// Takes every decided catch off the history, except files in quarantine.
    ClearHistory,
    /// Deletes a quarantined file for good, with its history entry.
    DeleteQuarantined { id: u64 },
    GetShield,
    SetShieldEnabled { enabled: bool },
    /// Turns one blocklist on or off.
    SetShieldList { id: String, enabled: bool },
    /// Chooses how allowed sites are looked up, by resolver id.
    SetShieldResolver { id: String },
    /// Sets NetShield's encrypted DNS fallback policy (Compatible, Balanced, Strict).
    SetShieldDnsMode { mode: DnsMode },
    /// Unblocks a site and everything under it (`allowed: true`), or takes
    /// it off the user's list again.
    SetSiteAllowed { domain: String, allowed: bool },
    /// Blocks a site and everything under it (`blocked: true`), or takes it
    /// off the user's list again.
    SetSiteBlocked { domain: String, blocked: bool },
    /// Programs that used the network, busiest first.
    ListApps,
    /// Cuts a program off the internet (`blocked: true`) or gives it back.
    SetAppBlocked { path: String, blocked: bool },
    /// Programs the user let run.
    ListTrusted,
    /// Stops trusting a program. Without `sha256`, every version of the file
    /// at `path` loses trust.
    RevokeTrust {
        path: String,
        #[serde(default)]
        sha256: Option<String>,
    },
    /// Revokes every stored trust entry at once.
    RevokeAllTrust,
    /// Resolves a waiting catch by trusting it with an explicit scope
    /// (temporary, category-only, or permanent version).
    TrustWithScope {
        id: u64,
        scope: TrustScope,
    },
    /// The AI coding agents Carbon knows and what they may read.
    GetAgents,
    SetAgentsEnabled { enabled: bool },
    SetAgentEnabled { id: String, enabled: bool },
    SetAgentMode { mode: AgentMode },
    /// Starts a harmless program that opens a bait, and reports what Carbon
    /// did to it. Cleans up after itself.
    RunSafeTest,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerMessage {
    Reply { id: u64, outcome: Outcome },
    Event { event: Event },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", content = "value", rename_all = "snake_case")]
pub enum Outcome {
    Ok(Response),
    Error(ProtoError),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Hello {
        service_version: String,
        protocol_version: u32,
        /// False when this front end only gets redacted health.
        full_view: bool,
    },
    Status { status: ServiceStatus },
    /// `checked_at`: seconds since the Unix epoch when the last bait check
    /// finished. `None` until the first one has run.
    Baits {
        baits: Vec<BaitInfo>,
        #[serde(default)]
        checked_at: Option<u64>,
    },
    Catches { catches: Vec<CatchInfo> },
    Shield { shield: ShieldInfo },
    Apps { apps: Vec<AppInfo> },
    Trusted { trusted: Vec<TrustedInfo> },
    Agents { agents: AgentsInfo },
    SafeTest { report: TestReport },
}

/// Pushed by the service without being asked, to every connected front end.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    StatusChanged { status: ServiceStatus },
    BaitsChanged {
        baits: Vec<BaitInfo>,
        #[serde(default)]
        checked_at: Option<u64>,
    },
    /// Sent when a program is caught and after every decision.
    CatchesChanged { catches: Vec<CatchInfo> },
    /// Sent after every change, and at most every few seconds while sites
    /// are being blocked.
    ShieldChanged { shield: ShieldInfo },
    /// Sent when the programs using the network change, at most every few
    /// seconds, and after every rule change.
    AppsChanged { apps: Vec<AppInfo> },
    /// Sent when a program gains or loses the user's trust.
    TrustedChanged { trusted: Vec<TrustedInfo> },
    /// Sent after every agent setting change and every recorded bypass.
    AgentsChanged { agents: AgentsInfo },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "code", content = "message", rename_all = "snake_case")]
pub enum ProtoError {
    /// The front end speaks an older or newer protocol.
    VersionMismatch(String),
    /// The request was sent before `hello`.
    NotIntroduced(String),
    /// The request names something that does not exist, e.g. an unknown bait id.
    NotFound(String),
    /// The request carries a value that makes no sense, e.g. a site name
    /// with spaces in it.
    Invalid(String),
    /// Only an administrator may do this.
    NeedsAdmin(String),
    Internal(String),
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtoError::VersionMismatch(m) => write!(f, "protocol version mismatch: {m}"),
            ProtoError::NotIntroduced(m) => write!(f, "hello expected first: {m}"),
            ProtoError::NotFound(m) => write!(f, "not found: {m}"),
            ProtoError::Invalid(m) => write!(f, "{m}"),
            ProtoError::NeedsAdmin(m) => write!(f, "{m}"),
            ProtoError::Internal(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for ProtoError {}
