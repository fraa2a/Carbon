use serde::{Deserialize, Serialize};

/// Verified state of WFP network isolation for a caught program.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationState {
    #[default]
    NotRequested,
    Requested,
    Installed,
    Verified,
    ExperimentallyVerified,
    Partial,
    Failed,
}

/// Behavioral risk classification from the local correlation engine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    #[default]
    Normal,
    Unusual,
    Suspicious,
    HighConfidence,
}

/// Structured 5-question incident explanation for the UI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentExplanation {
    pub what_happened: String,
    pub program: String,
    pub data_at_risk: String,
    pub actions_taken: String,
    pub recommended_next: String,
    #[serde(default)]
    pub observed_facts: Vec<String>,
    #[serde(default)]
    pub deductions: Vec<String>,
    #[serde(default)]
    pub timeline: Vec<String>,
}

/// Scope of a user-granted trust entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrustScope {
    Once,
    ThisRun,
    Temporary { expires_at: u64 },
    Category { category: String },
    #[default]
    PermanentVersion,
}

/// A program Carbon caught opening a bait, and what was done about it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CatchInfo {
    /// Stable id within this PC's history.
    pub id: u64,
    /// Seconds since the Unix epoch, when the bait was opened.
    pub at: u64,
    /// The program's file name, e.g. `stealer.exe`.
    pub process: String,
    /// Full path of the program, empty when Windows would not say.
    pub path: String,
    pub pid: u32,
    /// Title of the bait it opened, e.g. `MetaMask wallet`.
    pub bait: String,
    /// The bait file it opened.
    pub file: String,
    pub state: CatchState,
    /// Carbon froze the program when it caught it.
    pub frozen: bool,
    /// The firewall blocks this program from the internet.
    pub offline: bool,
    /// Anything that did not go as planned, in plain words.
    pub note: Option<String>,
    /// Name or path of the program that started it.
    #[serde(default)]
    pub parent_process: Option<String>,
    #[serde(default)]
    pub cmdline: Option<String>,
    /// SHA-256 of the program file, in lowercase hex.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Carries a valid Authenticode signature.
    #[serde(default)]
    pub signed: Option<bool>,
    /// Marked by Windows as downloaded from the internet.
    #[serde(default)]
    pub motw: Option<bool>,
    /// A runtime other programs share, such as Python or Node: its file is
    /// never quarantined or cut off the internet.
    #[serde(default)]
    pub is_shared_runtime: bool,
    /// Its file is in Carbon's quarantine and can be put back.
    #[serde(default)]
    pub quarantined: bool,
    /// Independently verified WFP network isolation state.
    #[serde(default)]
    pub isolation: IsolationState,
    /// Risk level assigned by the local correlation engine.
    #[serde(default)]
    pub risk_level: RiskLevel,
    /// Structured 5-question explanation and timeline for the user.
    #[serde(default)]
    pub explanation: Option<IncidentExplanation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatchState {
    /// Stopped and waiting for the user to decide.
    Waiting,
    /// The program was closed, and its file moved to quarantine unless the
    /// catch says otherwise.
    Removed,
    /// The user let it run, either once or trusted from now on.
    Allowed,
}

/// What the user decided about a catch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatchAction {
    /// Close the program and move its file to quarantine.
    Remove,
    /// Trust the program: unfreeze it, give its internet back, and put its
    /// file back if it was removed.
    Allow,
    /// Close the program and leave its file where it is.
    Kill,
    /// Unfreeze it and give its internet back, without trusting it.
    UnfreezeOnce,
}

/// A program the user let run. Trust ends if the file, signature, or context changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedInfo {
    pub path: String,
    #[serde(default)]
    pub sha256: Option<String>,
    /// Seconds since the Unix epoch; 0 when not recorded.
    #[serde(default)]
    pub added_at: u64,
    #[serde(default)]
    pub scope: TrustScope,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub signed: Option<bool>,
}
