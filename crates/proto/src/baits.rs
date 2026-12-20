use serde::{Deserialize, Serialize};

/// One kind of bait from the catalog, with where it is planted for each user.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaitInfo {
    /// Stable catalog id, e.g. `discord`.
    pub id: String,
    pub title: String,
    /// Why a thief goes for it, in one sentence.
    pub blurb: String,
    pub category: BaitCategory,
    /// Off means the user removed it; the service plants nothing for it.
    pub enabled: bool,
    /// Shown before enabling a bait that lives next to real data.
    pub warning: Option<String>,
    /// One entry per user profile on this PC.
    pub placements: Vec<Placement>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaitCategory {
    Files,
    Browsers,
    Wallets,
    Apps,
    Credentials,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Placement {
    /// The Windows user name the bait was planted for.
    pub user: String,
    /// The main file or folder, as the user would recognise it.
    pub location: String,
    pub state: PlacementState,
    /// Seconds since the Unix epoch, when the files were written.
    pub planted_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PlacementState {
    /// In place and unchanged.
    Armed,
    /// Something rewrote a bait file. Left as found until the user replants.
    Changed,
    /// Not planted here, and why (the app is installed, a real file is there...).
    Skipped { reason: String },
    /// Turned off by the user.
    Disabled,
}

impl PlacementState {
    pub fn is_armed(&self) -> bool {
        matches!(self, PlacementState::Armed)
    }
}

/// Exact breakdown of bait coverage so partial protection is always visible.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaitCoverage {
    pub configured: usize,
    pub created: usize,
    pub verified: usize,
    pub indexed: usize,
    pub monitored: usize,
    pub changed: usize,
    pub unavailable: usize,
    pub checked_at: Option<u64>,
}
