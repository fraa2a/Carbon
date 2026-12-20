use serde::{Deserialize, Serialize};

/// Per-stage latency in milliseconds measured from ETW event receipt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyBreakdown {
    pub event_to_identify_ms: Option<u64>,
    pub event_to_decision_ms: Option<u64>,
    pub event_to_freeze_ms: Option<u64>,
    pub event_to_isolate_ms: Option<u64>,
    pub event_to_forensics_ms: Option<u64>,
}

/// Aggregated latency percentiles over recent Guard containment events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencySummary {
    pub samples: u64,
    pub decision_p50_ms: Option<u64>,
    pub freeze_p50_ms: Option<u64>,
    pub freeze_p95_ms: Option<u64>,
    pub freeze_p99_ms: Option<u64>,
    pub isolate_p95_ms: Option<u64>,
    pub forensics_p95_ms: Option<u64>,
    pub events_lost: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    Passed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestCheck {
    pub id: String,
    pub label: String,
    pub outcome: CheckOutcome,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
}

/// What Carbon did to its own harmless test program. `None` means a step was
/// not checked, with the reason in `problem`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestReport {
    /// Title of the bait the test program opened.
    pub bait: Option<String>,
    /// From the open to the catch. `None` when it was never caught.
    pub caught_in_ms: Option<u64>,
    pub frozen: Option<bool>,
    /// The test program could reach the internet over IPv4 TCP before the catch
    /// and could not after it.
    pub offline: Option<bool>,
    /// A site on a filter list was refused. `None` while the blocker is off.
    pub site_blocked: Option<bool>,
    /// Why the test could not run or did not pass.
    pub problem: Option<String>,
    /// IPv6 TCP isolation check (`None` when host has no IPv6 before catch).
    #[serde(default)]
    pub offline_ipv6: Option<bool>,
    /// UDP isolation check (`None` when UDP probe did not succeed before catch).
    #[serde(default)]
    pub offline_udp: Option<bool>,
    /// Synthetic quarantine encryption and integrity check.
    #[serde(default)]
    pub quarantine_verified: Option<bool>,
    /// Synthetic lossless restore check.
    #[serde(default)]
    pub restore_verified: Option<bool>,
    /// ETW / pipeline events lost during the verification window.
    #[serde(default)]
    pub events_lost: Option<u64>,
    /// Unix timestamp (seconds) when the verification completed.
    #[serde(default)]
    pub checked_at: Option<u64>,
    /// Per-stage latency measured during the self-test catch.
    #[serde(default)]
    pub latency: Option<LatencyBreakdown>,
    /// Detailed ordered checks for UI and CLI reporting.
    #[serde(default)]
    pub checks: Vec<TestCheck>,
}
