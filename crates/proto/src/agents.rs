use serde::{Deserialize, Serialize};

/// How much an allowed coding agent may read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentMode {
    /// Wallet, browser and password database baits stay off limits.
    #[default]
    Strict,
    /// Every bait may be read.
    Permissive,
}

/// One coding agent Carbon knows about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    /// Stable id, the one [`crate::Request::SetAgentEnabled`] takes.
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// Found on this PC.
    pub detected: bool,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub signed: Option<bool>,
}

/// One bait read that was let through for a coding agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentBypassEvent {
    /// Seconds since the Unix epoch.
    pub at: u64,
    pub agent: String,
    /// File name of the process that read the bait, started by the agent.
    pub child: String,
    pub child_path: String,
    pub bait: String,
    pub file: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentsInfo {
    /// The global switch: off means no agent is let through.
    pub enabled: bool,
    pub mode: AgentMode,
    pub agents: Vec<AgentInfo>,
    /// Newest first.
    pub recent_bypasses: Vec<AgentBypassEvent>,
}
