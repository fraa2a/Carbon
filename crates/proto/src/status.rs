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
}

/// The one word the UI shows in its title bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    /// Every module is running.
    Protected,
    /// At least one module is degraded or stopped, none failed.
    Partial,
    /// At least one module failed.
    AtRisk,
}

impl Protection {
    /// Derives the overall state from the modules, so the service and every
    /// front end agree on it.
    pub fn from_modules(modules: &[ModuleHealth]) -> Self {
        if modules.iter().any(|m| matches!(m.state, ModuleState::Failed { .. })) {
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
