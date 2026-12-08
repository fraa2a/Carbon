//! Turns [`AppState`] into what the screen says. Plain data, no Slint types,
//! so the wording can be checked without opening a window.

use carbon_client::{AppState, Connection, ModuleState, Protection};

/// Matches the `tone` values in `ui/app.slint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral = 0,
    Good = 1,
    Warn = 2,
    Bad = 3,
}

pub struct Screen {
    pub headline: String,
    pub detail: String,
    pub tone: Tone,
    pub modules: Vec<ModuleLine>,
}

pub struct ModuleLine {
    pub name: String,
    pub state: String,
    pub tone: Tone,
}

impl Screen {
    pub fn from_state(state: &AppState) -> Self {
        match (&state.connection, &state.status) {
            (Connection::Unavailable { reason }, _) => Screen {
                headline: "Not protected".into(),
                detail: format!("{}. Trying again every second.", capitalize(reason)),
                tone: Tone::Bad,
                modules: vec![],
            },
            (Connection::Connected, Some(status)) => {
                let (headline, tone) = match status.protection {
                    Protection::Protected => ("Protected", Tone::Good),
                    Protection::Partial => ("Partly protected", Tone::Warn),
                    Protection::AtRisk => ("At risk", Tone::Bad),
                };
                Screen {
                    headline: headline.into(),
                    detail: format!("Carbon service {}", status.service_version),
                    tone,
                    modules: status.modules.iter().map(module_line).collect(),
                }
            }
            _ => Screen {
                headline: "Connecting".into(),
                detail: "Reaching the Carbon service.".into(),
                tone: Tone::Neutral,
                modules: vec![],
            },
        }
    }
}

fn module_line(module: &carbon_client::ModuleHealth) -> ModuleLine {
    let (state, tone) = match &module.state {
        ModuleState::Running => ("Running".to_owned(), Tone::Good),
        ModuleState::Degraded { reason } => (capitalize(reason), Tone::Warn),
        ModuleState::Stopped => ("Stopped".to_owned(), Tone::Warn),
        ModuleState::Failed { reason } => (capitalize(reason), Tone::Bad),
    };
    ModuleLine { name: module.name.clone(), state, tone }
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}
