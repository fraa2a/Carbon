//! Deterministic, explainable local behavioral correlation engine and sensors.
//!
//! Correlates per-process signals across files, provenance, genealogy, and
//! network context without machine learning or cloud dependencies. Every
//! decision produces a 5-question incident explanation separating observed
//! facts from deductions.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use carbon_proto::{IncidentExplanation, IsolationState, RiskLevel};

use crate::system::process::ProcessRef;

const MAX_CONTEXTS: usize = 1024;
const CONTEXT_TTL: Duration = Duration::from_secs(15 * 60);

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalCategory {
    BaitAccess,
    CredentialHarvesting,
    BrowserSession,
    WalletAccess,
    PasswordManager,
    DeveloperSecrets,
    MassDocumentHarvest,
    DataStaging,
    AnomalousNetwork,
    ProcessTampering,
    MemoryAccess,
    Persistence,
    DefenseTampering,
    DnsManipulation,
    RansomwareBehavior,
    ClipboardHijacking,
    SuspiciousExtension,
    DownloadProvenance,
    PermissionChange,
    GenealogyAnomaly,
}

impl SignalCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::BaitAccess => "decoy credential access",
            Self::CredentialHarvesting => "credential store access",
            Self::BrowserSession => "browser session data",
            Self::WalletAccess => "crypto wallet data",
            Self::PasswordManager => "password manager vault",
            Self::DeveloperSecrets => "developer secrets and keys",
            Self::MassDocumentHarvest => "bulk personal document access",
            Self::DataStaging => "archive staging in temporary folder",
            Self::AnomalousNetwork => "anomalous outbound connection",
            Self::ProcessTampering => "cross-process manipulation",
            Self::MemoryAccess => "sensitive process memory access",
            Self::Persistence => "startup persistence modification",
            Self::DefenseTampering => "security defense tampering",
            Self::DnsManipulation => "DNS configuration tampering",
            Self::RansomwareBehavior => "mass destructive file modification",
            Self::ClipboardHijacking => "clipboard replacement",
            Self::SuspiciousExtension => "browser extension modification",
            Self::DownloadProvenance => "unsigned internet download",
            Self::PermissionChange => "sensitive permission change",
            Self::GenealogyAnomaly => "unusual parent-child execution chain",
        }
    }

    pub fn is_sensitive_data(self) -> bool {
        matches!(
            self,
            Self::CredentialHarvesting
                | Self::BrowserSession
                | Self::WalletAccess
                | Self::PasswordManager
                | Self::DeveloperSecrets
                | Self::MassDocumentHarvest
        )
    }
}

#[derive(Debug, Clone)]
pub struct BehavioralSignal {
    pub category: SignalCategory,
    pub detail: String,
    pub observed_at: Instant,
    pub is_write: bool,
}

#[derive(Debug)]
struct ProcessContext {
    last_seen: Instant,
    signals: Vec<BehavioralSignal>,
    categories: HashSet<SignalCategory>,
    doc_reads: u32,
    rapid_writes: u32,
}

impl ProcessContext {
    fn new(now: Instant) -> Self {
        Self {
            last_seen: now,
            signals: Vec::new(),
            categories: HashSet::new(),
            doc_reads: 0,
            rapid_writes: 0,
        }
    }
}

#[derive(Default)]
pub struct CorrelationEngine {
    contexts: Mutex<HashMap<ProcessRef, ProcessContext>>,
}

impl CorrelationEngine {
    pub fn record_signal(&self, process: ProcessRef, signal: BehavioralSignal) -> RiskLevel {
        let now = signal.observed_at;
        let mut map = self.contexts.lock().expect("correlation lock");
        if map.len() >= MAX_CONTEXTS {
            map.retain(|_, ctx| now.saturating_duration_since(ctx.last_seen) < CONTEXT_TTL);
            if map.len() >= MAX_CONTEXTS {
                map.clear();
            }
        }
        let ctx = map.entry(process).or_insert_with(|| ProcessContext::new(now));
        ctx.last_seen = now;
        if signal.category == SignalCategory::MassDocumentHarvest {
            ctx.doc_reads = ctx.doc_reads.saturating_add(1);
        }
        if signal.is_write {
            ctx.rapid_writes = ctx.rapid_writes.saturating_add(1);
        }
        ctx.categories.insert(signal.category);
        if ctx.signals.len() < 64 {
            ctx.signals.push(signal);
        }
        evaluate_context(ctx)
    }

    #[allow(dead_code)]
    pub fn evaluate(&self, process: ProcessRef) -> RiskLevel {
        let map = self.contexts.lock().expect("correlation lock");
        map.get(&process).map(evaluate_context).unwrap_or(RiskLevel::Normal)
    }

    pub fn signals_for(&self, process: ProcessRef) -> Vec<String> {
        let map = self.contexts.lock().expect("correlation lock");
        map.get(&process)
            .map(|ctx| ctx.signals.iter().map(|s| format!("{}: {}", s.category.label(), s.detail)).collect())
            .unwrap_or_default()
    }
}

fn evaluate_context(ctx: &ProcessContext) -> RiskLevel {
    if ctx.categories.contains(&SignalCategory::BaitAccess)
        || ctx.categories.contains(&SignalCategory::RansomwareBehavior)
        || ctx.categories.contains(&SignalCategory::DefenseTampering)
    {
        return RiskLevel::HighConfidence;
    }

    let sensitive_cats = ctx.categories.iter().filter(|c| c.is_sensitive_data()).count();
    let has_staging = ctx.categories.contains(&SignalCategory::DataStaging);
    let has_network = ctx.categories.contains(&SignalCategory::AnomalousNetwork);
    let has_untrusted_origin = ctx.categories.contains(&SignalCategory::DownloadProvenance)
        || ctx.categories.contains(&SignalCategory::GenealogyAnomaly);

    // Cross-app harvesting (2+ distinct sensitive categories) or sensitive data + staging/exfil.
    if sensitive_cats >= 2 && (has_untrusted_origin || has_staging || has_network) {
        return RiskLevel::HighConfidence;
    }
    if sensitive_cats >= 1 && (has_staging || (has_network && has_untrusted_origin)) {
        return RiskLevel::HighConfidence;
    }
    if sensitive_cats >= 2 || (sensitive_cats >= 1 && has_untrusted_origin) || ctx.rapid_writes >= 25 {
        return RiskLevel::Suspicious;
    }
    if !ctx.categories.is_empty() {
        return RiskLevel::Unusual;
    }
    RiskLevel::Normal
}

/// Classifies a lowercased Windows path into a behavioral sensor category.
pub fn classify_sensitive_path(lower_path: &str, is_write: bool) -> Option<SignalCategory> {
    // Nearly every open on the PC ends here.
    if !is_write && !may_be_sensitive(lower_path.as_bytes()) {
        return None;
    }
    if lower_path.contains(r"\login data")
        || lower_path.contains(r"\local state")
        || lower_path.contains(r"\network\cookies")
        || lower_path.contains(r"\logins.json")
        || lower_path.contains(r"\key4.db")
    {
        return Some(SignalCategory::BrowserSession);
    }
    if lower_path.contains(r"\exodus\exodus.wallet")
        || lower_path.contains(r"\electrum\wallets")
        || lower_path.contains(r"\atomic\local storage")
        || lower_path.contains(r"\nkbihfbeogaeaoehlefnkodbefgpgknn")
        || lower_path.ends_with(r"\wallet.dat")
    {
        return Some(SignalCategory::WalletAccess);
    }
    if lower_path.ends_with(".kdbx")
        || lower_path.contains(r"\bitwarden\data.json")
        || lower_path.contains(r"\1password\data")
    {
        return Some(SignalCategory::PasswordManager);
    }
    if lower_path.contains(r"\.aws\credentials")
        || lower_path.contains(r"\.ssh\id_")
        || lower_path.contains(r"\.kube\config")
        || lower_path.ends_with(r"\.npmrc")
        || lower_path.ends_with(r"\.git-credentials")
        || lower_path.ends_with(r"\.pypirc")
    {
        return Some(SignalCategory::DeveloperSecrets);
    }
    if lower_path.contains(r"\microsoft\credentials\")
        || lower_path.contains(r"\microsoft\vault\")
        || lower_path.contains(r"\microsoft\protect\")
    {
        return Some(SignalCategory::CredentialHarvesting);
    }
    if is_write
        && (lower_path.contains(r"\appdata\local\temp\") || lower_path.contains(r"\windows\temp\"))
        && (lower_path.ends_with(".zip")
            || lower_path.ends_with(".7z")
            || lower_path.ends_with(".rar")
            || lower_path.ends_with(".tar"))
    {
        return Some(SignalCategory::DataStaging);
    }
    if is_write
        && (lower_path.contains(r"\start menu\programs\startup\")
            || lower_path.contains(r"\windows\system32\tasks\"))
    {
        return Some(SignalCategory::Persistence);
    }
    if is_write && lower_path.contains(r"\extensions\") && (lower_path.contains(r"\chrome\") || lower_path.contains(r"\edge\")) {
        return Some(SignalCategory::SuspiciousExtension);
    }
    None
}

/// A quick look for the start of any path [`classify_sensitive_path`] knows
/// for reads. Keep the two in step.
fn may_be_sensitive(path: &[u8]) -> bool {
    path.ends_with(b".kdbx")
        || path.iter().enumerate().filter(|&(_, &byte)| byte == b'\\').any(|(at, _)| {
            matches!(
                &path[at + 1..],
                [b'l', b'o', b'g', b'i', b'n', b' ' | b's', ..]
                    | [b'l', b'o', b'c', b'a', b'l', b' ', ..]
                    | [b'n', b'e', b't', b'w', b'o', b'r', b'k', b'\\', b'c', ..]
                    | [b'k', b'e', b'y', b'4', ..]
                    | [b'e', b'x', b'o', b'd', ..]
                    | [b'e', b'l', b'e', b'c', b't', b'r', b'u', b'm', ..]
                    | [b'a', b't', b'o', b'm', ..]
                    | [b'n', b'k', b'b', b'i', ..]
                    | [b'w', b'a', b'l', b'l', ..]
                    | [b'b', b'i', b't', b'w', ..]
                    | [b'1', b'p', b'a', b's', ..]
                    | [b'.', b'a' | b's' | b'k' | b'n' | b'g' | b'p', ..]
                    | [b'm', b'i', b'c', b'r', b'o', b's', b'o', b'f', b't', b'\\', b'c' | b'v' | b'p', ..]
            )
        })
}

/// Detects unusual parent-child execution chains (e.g., Office or browser spawning a script host).
pub fn is_anomalous_genealogy(parent_path: Option<&str>, child_path: Option<&Path>) -> bool {
    let Some(parent) = parent_path.map(|s| s.to_ascii_lowercase()) else { return false };
    let Some(child) = child_path.and_then(Path::file_name).and_then(|n| n.to_str()).map(|s| s.to_ascii_lowercase()) else {
        return false;
    };
    let risky_parent = [
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "acrobat.exe",
        "acrord32.exe",
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
    ]
    .iter()
    .any(|p| parent.ends_with(p));
    let risky_child = matches!(
        child.as_str(),
        "powershell.exe" | "pwsh.exe" | "cmd.exe" | "mshta.exe" | "wscript.exe" | "cscript.exe" | "rundll32.exe" | "certutil.exe"
    );
    risky_parent && risky_child
}

/// Builds a plain-language 5-question incident explanation separating observed facts from deductions.
#[allow(clippy::too_many_arguments)]
pub fn build_explanation(
    process_name: &str,
    path: Option<&Path>,
    bait_title: &str,
    is_write: bool,
    frozen: bool,
    isolation: IsolationState,
    signed: Option<bool>,
    motw: Option<bool>,
    parent_process: Option<&str>,
    risk_level: RiskLevel,
    signals: &[String],
) -> IncidentExplanation {
    let verb = if is_write { "modified or attempted to delete" } else { "opened" };
    let program = path
        .map(|p| format!("{process_name} ({})", p.display()))
        .unwrap_or_else(|| process_name.to_owned());

    let mut observed = vec![format!("{process_name} {verb} decoy \"{bait_title}\".")];
    if let Some(parent) = parent_process {
        observed.push(format!("Started by {parent}."));
    }
    if signed == Some(false) {
        observed.push("Binary has no valid Authenticode digital signature.".into());
    } else if signed == Some(true) {
        observed.push("Binary carries a valid Authenticode signature.".into());
    }
    if motw == Some(true) {
        observed.push("File carries Mark of the Web (downloaded from the internet).".into());
    }
    observed.extend(signals.iter().cloned());

    let mut deductions = Vec::new();
    if risk_level >= RiskLevel::HighConfidence {
        deductions.push("High-confidence credential theft or decoy access pattern.".into());
    } else if risk_level == RiskLevel::Suspicious {
        deductions.push("Multiple correlated suspicious signals observed.".into());
    }
    if is_anomalous_genealogy(parent_process, path) {
        deductions.push("Unusual parent-child execution chain detected.".into());
    }

    let mut actions = Vec::new();
    if frozen {
        actions.push("Process suspended");
    }
    match isolation {
        IsolationState::Verified | IsolationState::ExperimentallyVerified => {
            actions.push("network access blocked and verified in WFP");
        }
        IsolationState::Partial => actions.push("network isolation partially applied"),
        IsolationState::Failed => actions.push("network isolation failed"),
        _ => {}
    }
    let actions_taken = if actions.is_empty() {
        "Recorded for review without automatic containment.".into()
    } else {
        format!("{}.", actions.join("; "))
    };

    let recommended_next = if signed == Some(false) || motw == Some(true) {
        "If you did not explicitly run this program to inspect credentials, remove and quarantine it.".into()
    } else {
        "Verify whether you expected this program to access credentials before allowing it once or trusting it.".into()
    };

    let mut timeline = vec![format!("Sensor observed decoy access on {bait_title}")];
    if frozen {
        timeline.push("Guard suspended the process".into());
    }
    if matches!(isolation, IsolationState::Verified | IsolationState::ExperimentallyVerified) {
        timeline.push("WFP network isolation verified".into());
    }

    IncidentExplanation {
        what_happened: format!("{process_name} {verb} protected decoy \"{bait_title}\"."),
        program,
        data_at_risk: format!("{bait_title} (synthetic decoy; no real user secrets exposed by this trigger)."),
        actions_taken,
        recommended_next,
        observed_facts: observed,
        deductions,
        timeline,
    }
}

/// Redacts common secrets, tokens, and password flags from command lines before
/// persisting or displaying them in UI/logs.
pub fn redact_cmdline(raw: &str) -> String {
    let mut out = Vec::new();
    let mut mask_next = false;
    for token in raw.split_whitespace() {
        if mask_next {
            out.push("[REDACTED]".to_owned());
            mask_next = false;
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "--password" | "--pass" | "-p" | "--token" | "--api-key" | "--apikey" | "--secret" | "--auth" | "bearer"
        ) {
            out.push(token.to_owned());
            mask_next = true;
            continue;
        }
        if let Some((k, _)) = token.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if kl.contains("pass")
                || kl.contains("token")
                || kl.contains("secret")
                || kl.contains("apikey")
                || kl.contains("api_key")
                || kl.contains("key")
            {
                out.push(format!("{k}=[REDACTED]"));
                continue;
            }
        }
        if token.starts_with("ghp_")
            || token.starts_with("github_pat_")
            || token.starts_with("sk-")
            || token.starts_with("AKIA")
            || token.starts_with("xoxb-")
        {
            out.push("[REDACTED]".to_owned());
            continue;
        }
        out.push(token.to_owned());
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_cross_app_harvesting_to_high_confidence() {
        let engine = CorrelationEngine::default();
        let proc = ProcessRef { pid: 4242, started: 100 };
        let r1 = engine.record_signal(
            proc,
            BehavioralSignal {
                category: SignalCategory::DownloadProvenance,
                detail: "MOTW unsigned".into(),
                observed_at: Instant::now(),
                is_write: false,
            },
        );
        assert_eq!(r1, RiskLevel::Unusual);

        let r2 = engine.record_signal(
            proc,
            BehavioralSignal {
                category: SignalCategory::BrowserSession,
                detail: "Login Data".into(),
                observed_at: Instant::now(),
                is_write: false,
            },
        );
        assert_eq!(r2, RiskLevel::Suspicious);

        let r3 = engine.record_signal(
            proc,
            BehavioralSignal {
                category: SignalCategory::WalletAccess,
                detail: "wallet.dat".into(),
                observed_at: Instant::now(),
                is_write: false,
            },
        );
        assert_eq!(r3, RiskLevel::HighConfidence);
    }

    #[test]
    fn classifies_sensitive_paths_and_genealogy() {
        assert_eq!(
            classify_sensitive_path(r"c:\users\a\appdata\local\google\chrome\user data\default\login data", false),
            Some(SignalCategory::BrowserSession)
        );
        assert_eq!(
            classify_sensitive_path(r"c:\users\a\.aws\credentials", false),
            Some(SignalCategory::DeveloperSecrets)
        );
        assert_eq!(
            classify_sensitive_path(r"c:\users\a\appdata\local\temp\loot.zip", true),
            Some(SignalCategory::DataStaging)
        );
        // The quick look must let through every path known for reads.
        for path in [
            r"x\login data", r"x\local state", r"x\network\cookies", r"x\logins.json", r"x\key4.db",
            r"x\exodus\exodus.wallet", r"x\electrum\wallets", r"x\atomic\local storage",
            r"x\nkbihfbeogaeaoehlefnkodbefgpgknn", r"x\wallet.dat", r"x\my.kdbx", r"x\bitwarden\data.json",
            r"x\1password\data", r"x\.aws\credentials", r"x\.ssh\id_rsa", r"x\.kube\config", r"x\.npmrc",
            r"x\.git-credentials", r"x\.pypirc", r"x\microsoft\credentials\1", r"x\microsoft\vault\1",
            r"x\microsoft\protect\1",
        ] {
            assert!(classify_sensitive_path(path, false).is_some(), "{path}");
        }
        assert!(is_anomalous_genealogy(
            Some(r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"),
            Some(Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"))
        ));
    }

    #[test]
    fn redacts_secrets_in_command_lines() {
        let raw = r#"tool.exe --token ghp_1234567890abcdef --password supersecret api_key=xyz123 --file report.txt"#;
        let redacted = redact_cmdline(raw);
        assert!(!redacted.contains("ghp_1234567890abcdef"));
        assert!(!redacted.contains("supersecret"));
        assert!(!redacted.contains("xyz123"));
        assert!(redacted.contains("--file report.txt"));
    }
}
