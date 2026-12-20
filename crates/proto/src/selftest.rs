use serde::{Deserialize, Serialize};

/// What Carbon did to its own harmless test program. `None` means a step was
/// not checked, with the reason in `problem`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestReport {
    /// Title of the bait the test program opened.
    pub bait: Option<String>,
    /// From the open to the catch. `None` when it was never caught.
    pub caught_in_ms: Option<u64>,
    pub frozen: Option<bool>,
    /// The test program could reach the internet before the catch and could
    /// not after it.
    pub offline: Option<bool>,
    /// A site on a filter list was refused. `None` while the blocker is off.
    pub site_blocked: Option<bool>,
    /// Why the test could not run or did not pass.
    pub problem: Option<String>,
}
