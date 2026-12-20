use serde::{Deserialize, Serialize};

/// A snapshot of the whole service, enough to draw the home screen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub service_version: String,
    /// Seconds since the Unix epoch.
    pub started_at: u64,
    #[serde(default)]
    pub review_needed: bool,
    pub protection: Protection,
    pub modules: Vec<ModuleHealth>,
    /// The antivirus on this PC; `None` until the service has looked.
    #[serde(default)]
    pub av_status: Option<AvStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvStatus {
    pub present: bool,
    pub name: String,
    #[serde(default)]
    pub note: Option<String>,
}

/// The one word the UI shows in its title bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    /// Every module is running.
    Protected,
    /// At least one module is degraded or stopped, none failed.
    Partial,
    /// At least one module failed, or neither baits nor the site blocker is on.
    AtRisk,
}

impl Protection {
    /// Derives the overall state from the modules, so the service and every
    /// front end agree on it.
    pub fn from_modules(modules: &[ModuleHealth]) -> Self {
        let off = |id: &str| modules.iter().any(|m| m.id == id && m.state == ModuleState::Stopped);
        if modules.iter().any(|m| matches!(m.state, ModuleState::Failed { .. })) || (off("baits") && off("shield")) {
            Protection::AtRisk
        } else if modules.iter().all(|m| matches!(m.state, ModuleState::Running)) {
            Protection::Protected
        } else {
            Protection::Partial
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleHealth {
    /// Stable machine id, e.g. `baits`.
    pub id: String,
    /// Short human name, e.g. `Baits`.
    pub name: String,
    pub state: ModuleState,
    /// One short line about what the module is doing, e.g. `19 baits armed`.
    pub summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ModuleState {
    Running,
    Degraded { reason: String },
    Stopped,
    Failed { reason: String },
}
