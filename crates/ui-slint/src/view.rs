//! Turns [`AppState`] into what the screen says. Plain data, no Slint types,
//! so the wording can be checked without opening a window.

use carbon_client::{AppState, BaitInfo, Connection, ModuleState, PlacementState, Protection};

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

pub struct BaitLine {
    pub id: String,
    pub title: String,
    pub state: String,
    pub location: String,
    pub tone: Tone,
    pub enabled: bool,
    pub changed: bool,
}

/// The bait list and its heading, e.g. `Baits · 14 armed`.
pub fn baits(state: &AppState) -> (String, Vec<BaitLine>) {
    let Some(baits) = &state.baits else { return ("Baits".into(), vec![]) };
    let lines: Vec<BaitLine> = baits.iter().map(bait_line).collect();
    let armed: usize = baits
        .iter()
        .flat_map(|b| &b.placements)
        .filter(|p| p.state.is_armed())
        .count();
    (format!("Baits \u{00b7} {armed} armed"), lines)
}

fn bait_line(bait: &BaitInfo) -> BaitLine {
    let armed = bait.placements.iter().find(|p| p.state.is_armed());
    let changed = bait.placements.iter().any(|p| p.state == PlacementState::Changed);
    let (state, tone) = if changed {
        ("Something changed it".to_owned(), Tone::Bad)
    } else if armed.is_some() {
        ("Armed".to_owned(), Tone::Good)
    } else if !bait.enabled {
        ("Off".to_owned(), Tone::Neutral)
    } else {
        let reason = bait.placements.iter().find_map(|p| match &p.state {
            PlacementState::Skipped { reason } => Some(reason.clone()),
            _ => None,
        });
        (reason.unwrap_or_else(|| "Not planted".into()), Tone::Neutral)
    };
    BaitLine {
        id: bait.id.clone(),
        title: bait.title.clone(),
        location: armed.map(|p| p.location.clone()).unwrap_or_default(),
        state,
        tone,
        enabled: bait.enabled,
        changed,
    }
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
        ModuleState::Running => (module.summary.clone().unwrap_or_else(|| "Running".into()), Tone::Good),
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
