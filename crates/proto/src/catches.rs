use serde::{Deserialize, Serialize};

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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatchState {
    /// Stopped and waiting for the user to decide.
    Waiting,
    /// The program was closed and its file moved to quarantine.
    Removed,
    /// The user let it run: it is trusted from now on.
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
}
