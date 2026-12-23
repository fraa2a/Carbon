//! Turns [`AppState`] into what the screen says. Plain data, serialized as
//! JSON for the webview, so the wording lives in one place and can be checked
//! without opening a window.

use serde::Serialize;

use carbon_client::{
    AgentMode, AgentsInfo, AppInfo, AppState, AvStatus, BaitCategory, BaitInfo, CatchInfo, CatchState, Connection,
    DnsMode, IncidentExplanation, IsolationState, ModuleState, PlacementState, RiskLevel, ServiceStatus, ShieldInfo,
    ShieldList, ShieldState, TrustedInfo,
};

/// Sent as `"neutral"`, `"good"`, `"warn"` or `"bad"`; the web page
/// colours by these names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Tone {
    Neutral = 0,
    Good = 1,
    Warn = 2,
    Bad = 3,
}

#[derive(Debug, Clone, Serialize)]
pub struct Screen {
    pub revision: u64,
    pub read_only: bool,
    pub review_needed: bool,
    pub headline: String,
    pub detail: String,
    pub tone: Tone,
    /// Service version in Settings, e.g. `Service 0.1.0`.
    pub service: String,
    pub service_tone: Tone,
    pub modules: Vec<ModuleLine>,
    /// What needs the user's attention, worst first. Never empty while the
    /// headline says the PC is not fully protected.
    pub problems: Vec<Problem>,
    pub av_line: String,
    pub av_on: bool,
    pub agents: Option<AgentsView>,
    pub trusted: Option<Vec<TrustedLine>>,
    /// The thief catcher is running, so every bait open is caught the
    /// moment it happens. Never shown as on when it is not.
    pub watching: bool,
    /// `Checked 3 minutes ago`.
    pub baits_checked: String,
    pub baits: Option<Vec<BaitLine>>,
    /// The newest program waiting for the user's decision.
    pub catch_alert: Option<CatchLine>,
    pub waiting: usize,
    pub history: Option<Vec<CatchLine>>,
    pub shield: Option<ShieldView>,
    pub apps: Option<Vec<AppLine>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Problem {
    pub title: String,
    pub detail: String,
    pub tone: Tone,
    /// The page that fixes it.
    pub page: &'static str,
}

/// One program on the apps page.
#[derive(Debug, Clone, Serialize)]
pub struct AppLine {
    pub path: String,
    pub name: String,
    /// `Online now`, `Online 3 minutes ago`, `Blocked`.
    pub status: String,
    /// Open connections right now.
    pub connections: u32,
    /// The sites it talked to lately, newest first.
    pub hosts: Vec<String>,
    pub online: bool,
    pub listening: bool,
    pub windows: bool,
    pub blocked: bool,
    pub can_block: bool,
    pub note: String,
}

/// The site blocker page.
#[derive(Debug, Clone, Serialize)]
pub struct ShieldView {
    pub on: bool,
    /// One sentence on what it is doing, or what is wrong.
    pub state: String,
    pub tone: Tone,
    /// `1,234`.
    pub blocked_today: String,
    pub lookups_today: String,
    pub lists: Vec<ListLine>,
    /// The user's own sites.
    pub blocked: Vec<String>,
    pub allowed: Vec<String>,
    pub resolvers: Vec<ResolverLine>,
    pub dns_mode: DnsMode,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListLine {
    pub id: String,
    pub title: String,
    pub blurb: String,
    /// `230,861 sites · updated 3 hours ago`.
    pub meta: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolverLine {
    pub id: String,
    pub title: String,
    pub blurb: String,
    pub chosen: bool,
}

/// What became of a caught program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Fate {
    Waiting,
    Quarantined,
    Closed,
    Trusted,
    Allowed,
}

#[derive(Debug, Clone, Serialize)]
pub struct CatchLine {
    pub id: u64,
    /// Seconds since the Unix epoch, to group by day.
    pub at: u64,
    pub process: String,
    /// `Opened the MetaMask wallet bait`.
    pub what: String,
    pub ago: String,
    pub path: String,
    pub fate: Fate,
    /// In quarantine or cut off the internet: stays until the user lets go.
    pub held: bool,
    /// What Carbon did at once, e.g. `Frozen and cut off the internet`.
    pub done: String,
    pub note: String,
    pub parent: String,
    pub cmdline: String,
    pub hash: String,
    /// `None` when the signature was not checked.
    pub signed: Option<bool>,
    pub downloaded: bool,
    /// Other programs need its file, so it is closed and never moved.
    pub shared: bool,
    pub isolation: IsolationState,
    pub risk_level: RiskLevel,
    pub explanation: Option<IncidentExplanation>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentsView {
    pub on: bool,
    pub strict: bool,
    pub agents: Vec<AgentLine>,
    pub bypasses: Vec<BypassLine>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentLine {
    pub id: String,
    pub name: String,
    pub status: &'static str,
    pub path: String,
    pub tone: Tone,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BypassLine {
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrustedLine {
    pub path: String,
    /// Full hash, sent back to revoke exactly this entry.
    pub sha256: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BaitLine {
    pub id: String,
    pub kind: BaitCategory,
    pub title: String,
    pub blurb: String,
    pub location: String,
    pub enabled: bool,
    pub changed: bool,
    /// Has files on disk.
    pub planted: bool,
    /// Why it cannot be placed on this PC, empty when it can.
    pub reason: String,
    pub warning: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleLine {
    pub id: String,
    pub name: String,
    pub state: String,
    pub tone: Tone,
}

impl Screen {
    /// `now` is seconds since the Unix epoch, passed in so the wording can be
    /// tested and the window can refresh "3 minutes ago" on a timer.
    pub fn from_state(state: &AppState, now: u64) -> Self {
        let connected = state.connection == Connection::Connected;
        let trusted = state.trusted.as_deref().unwrap_or_default();
        let history: Option<Vec<CatchLine>> =
            state.catches.as_ref().map(|c| c.iter().map(|c| catch_line(c, trusted, now)).collect());
        let waiting = |line: &&CatchLine| line.fate == Fate::Waiting;
        let catch_alert = history.iter().flatten().find(waiting).cloned();
        let status = state.status.as_ref().filter(|_| connected);
        let watching = status.is_some_and(|status| working(status, "guard"));
        let problems = status.map(|status| problems(state, status, watching)).unwrap_or_default();
        let verdict = verdict(state, status, watching, catch_alert.is_some(), &problems);
        let (service, service_tone) = match (&state.connection, status) {
            (Connection::Unavailable { .. }, _) => ("Service offline".to_owned(), Tone::Bad),
            (_, Some(status)) => (format!("Service {}", status.service_version), Tone::Good),
            _ => ("Connecting".to_owned(), Tone::Neutral),
        };
        let av = status.and_then(|s| s.av_status.as_ref());

        Screen {
            revision: 0,
            read_only: state.read_only && connected,
            review_needed: state.status.as_ref().is_some_and(|s| s.review_needed),
            headline: verdict.0.to_owned(),
            detail: verdict.1,
            tone: verdict.2,
            service,
            service_tone,
            modules: status.map(|s| s.modules.iter().filter(|m| m.id != "selftest").map(module_line).collect()).unwrap_or_default(),
            problems,
            av_line: av_line(av),
            av_on: av.is_some_and(|av| av.present),
            agents: state.agents.as_ref().map(|agents| agents_view(agents, now)),
            trusted: state.trusted.as_ref().map(|trusted| trusted.iter().map(|t| trusted_line(t, now)).collect()),
            watching,
            baits_checked: match state.baits_checked_at {
                Some(at) => format!("Checked {}", ago_text(now.saturating_sub(at))),
                None => "First check running".to_owned(),
            },
            baits: state.baits.as_ref().map(|baits| baits.iter().map(bait_line).collect()),
            waiting: history.iter().flatten().filter(waiting).count(),
            catch_alert,
            history,
            shield: state.shield.as_ref().map(|shield| shield_view(shield, now)),
            apps: state.apps.as_ref().map(|apps| apps.iter().map(|app| app_line(app, now)).collect()),
        }
    }
}

/// Doing its job, maybe with a problem worth showing.
fn working(status: &ServiceStatus, id: &str) -> bool {
    status.modules.iter().any(|m| m.id == id && matches!(m.state, ModuleState::Running | ModuleState::Degraded { .. }))
}

/// The headline, one sentence under it, and their tone. Says what is really
/// on: with no baits and no site blocker nothing protects the PC.
fn verdict(
    state: &AppState,
    status: Option<&ServiceStatus>,
    watching: bool,
    caught: bool,
    problems: &[Problem],
) -> (&'static str, String, Tone) {
    if let Connection::Unavailable { reason } = &state.connection {
        let detail = format!("{}.", capitalize(reason));
        return ("Not protected", detail, Tone::Bad);
    }
    let Some(status) = status else {
        return ("Connecting", "Reaching the Carbon service.".into(), Tone::Neutral);
    };
    if caught || status.review_needed {
        let detail = if state.read_only {
            "A program opened a bait. Open the installed Carbon to decide."
        } else {
            "A program opened a bait. Decide what to do with it."
        };
        return ("Review needed", detail.into(), Tone::Bad);
    }
    if !state.read_only && state.baits.is_none() {
        return ("Checking protection", "Getting the baits ready.".into(), Tone::Neutral);
    }
    let baits = has_baits(state, status);
    let sites = working(status, "shield");
    let (headline, detail, tone) = match (baits, watching, sites) {
        (true, true, true) if problems.iter().any(|p| p.page != "Settings") => {
            ("Needs a look", "Protection is on, but something below needs your attention.", Tone::Warn)
        }
        (true, true, true) => ("Protected", "Baits are in place and harmful sites are blocked.", Tone::Good),
        (true, true, false) => ("Partly protected", "Baits are in place, but the site blocker is off.", Tone::Warn),
        (false, _, true) => {
            ("Partly protected", "Harmful sites are blocked, but there are no baits to catch a thief.", Tone::Warn)
        }
        (true, false, true) => {
            ("Partly protected", "Harmful sites are blocked, but nothing is watching your baits.", Tone::Warn)
        }
        (true, false, false) => {
            ("Not protected", "Nothing is watching your baits and the site blocker is off.", Tone::Bad)
        }
        (false, _, false) => ("Not protected", "Baits and the site blocker are both off.", Tone::Bad),
    };
    (headline, detail.to_owned(), tone)
}

fn has_baits(state: &AppState, status: &ServiceStatus) -> bool {
    match &state.baits {
        Some(baits) => baits.iter().any(is_armed),
        None => working(status, "baits"),
    }
}

fn problems(state: &AppState, status: &ServiceStatus, watching: bool) -> Vec<Problem> {
    let mut found = Vec::new();
    let mut add = |title: String, detail: String, tone, page| found.push(Problem { title, detail, tone, page });
    if !watching {
        let why = status.modules.iter().find(|m| m.id == "guard").map(|m| match &m.state {
            ModuleState::Failed { reason } => capitalize(reason),
            _ => "The thief catcher is not running.".to_owned(),
        });
        add("Baits are not being watched".into(), why.unwrap_or_default(), Tone::Bad, "Settings");
    }
    for bait in state.baits.iter().flatten().filter(|b| is_changed(b)) {
        let detail = "A program rewrote this fake file. Place it again to set the trap.".to_owned();
        add(format!("The {} bait was changed", bait.title), detail, Tone::Bad, "Baits");
    }
    for (id, title, page) in [
        ("baits", "Baits have a problem", "Baits"),
        ("guard", "The thief catcher has a problem", "Baits"),
        ("shield", "The site blocker has a problem", "Sites"),
        ("apps", "Apps cannot be listed", "Apps"),
    ] {
        match status.modules.iter().find(|m| m.id == id).map(|m| &m.state) {
            // Said above, as baits not being watched.
            Some(ModuleState::Failed { .. }) if id == "guard" => {}
            Some(ModuleState::Failed { reason }) => add(title.into(), capitalize(reason), Tone::Bad, page),
            // Changed baits are listed one by one above.
            Some(ModuleState::Degraded { reason }) if id != "baits" => add(title.into(), capitalize(reason), Tone::Warn, page),
            _ => {}
        }
    }
    let stopped = |id: &str| status.modules.iter().any(|m| m.id == id && m.state == ModuleState::Stopped);
    if stopped("baits") || (state.baits.is_some() && !has_baits(state, status)) {
        add("No baits are in place".into(), "A thief would go unnoticed.".into(), Tone::Warn, "Baits");
    }
    if stopped("shield") {
        add("The site blocker is off".into(), "Harmful sites can open in every app.".into(), Tone::Warn, "Sites");
    }
    if let Some(av) = status.av_status.as_ref().filter(|av| !av.present) {
        let detail = av.note.clone().unwrap_or_else(|| "Carbon works next to an antivirus, it does not replace one.".into());
        add("No antivirus is turned on".into(), detail, Tone::Warn, "Settings");
    }
    found.sort_by_key(|p| p.tone != Tone::Bad);
    found
}

fn av_line(av: Option<&AvStatus>) -> String {
    let Some(av) = av else { return "Not checked yet.".to_owned() };
    let mut line = if av.present { format!("{} is on.", av.name) } else { "None is turned on.".to_owned() };
    if let Some(note) = &av.note {
        line.push(' ');
        line.push_str(note);
    }
    line
}

fn agents_view(info: &AgentsInfo, now: u64) -> AgentsView {
    AgentsView {
        on: info.enabled,
        strict: info.mode == AgentMode::Strict,
        agents: info
            .agents
            .iter()
            .map(|a| {
                let (status, tone) = match (a.detected, a.signed) {
                    (false, _) => ("Not found on this PC", Tone::Neutral),
                    (true, Some(true)) => ("Found, signed", Tone::Good),
                    (true, Some(false)) => ("Found, not signed", Tone::Warn),
                    (true, None) => ("Found on this PC", Tone::Neutral),
                };
                AgentLine {
                    id: a.id.clone(),
                    name: a.name.clone(),
                    status,
                    path: a.path.clone().unwrap_or_default(),
                    tone,
                    enabled: a.enabled,
                }
            })
            .collect(),
        // The feed is for a glance; the service keeps the longer record.
        bypasses: info
            .recent_bypasses
            .iter()
            .take(10)
            .map(|b| {
                let agent = info.agents.iter().find(|a| a.id == b.agent).map_or(b.agent.as_str(), |a| a.name.as_str());
                BypassLine {
                    title: format!("{agent} read the {} bait", b.bait),
                    detail: format!("Through {} \u{00b7} {} \u{00b7} {}", b.child, ago_text(now.saturating_sub(b.at)), b.reason),
                }
            })
            .collect(),
    }
}

fn trusted_line(trusted: &TrustedInfo, now: u64) -> TrustedLine {
    let mut detail = match &trusted.sha256 {
        Some(hash) => format!("SHA-256 {}", short_hash(hash)),
        None => "No fingerprint, so Carbon still watches it".to_owned(),
    };
    if trusted.added_at > 0 {
        detail.push_str(&format!(" \u{00b7} added {}", ago_text(now.saturating_sub(trusted.added_at))));
    }
    TrustedLine { path: trusted.path.clone(), sha256: trusted.sha256.clone().unwrap_or_default(), detail }
}

/// First and last eight characters: enough to compare by eye.
fn short_hash(hash: &str) -> String {
    match (hash.get(..8), hash.len().checked_sub(8).and_then(|at| hash.get(at..))) {
        (Some(head), Some(tail)) if hash.len() > 16 => format!("{head}\u{2026}{tail}"),
        _ => hash.to_owned(),
    }
}

/// A command line can run to thousands of characters.
fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}\u{2026}", &text[..end]),
        None => text.to_owned(),
    }
}

fn shield_view(shield: &ShieldInfo, now: u64) -> ShieldView {
    let (state, tone) = match &shield.state {
        ShieldState::On => ("Every app on this PC is filtered with the lists you turned on.".to_owned(), Tone::Good),
        ShieldState::Off => ("Off. No site is blocked.".to_owned(), Tone::Neutral),
        ShieldState::Limited(reason) => (reason.clone(), Tone::Warn),
        ShieldState::Failed(reason) => (reason.clone(), Tone::Bad),
    };
    ShieldView {
        on: shield.enabled,
        state,
        tone,
        blocked_today: group_digits(shield.blocked_today),
        lookups_today: group_digits(shield.lookups_today),
        lists: shield.lists.iter().map(|list| list_line(list, now)).collect(),
        blocked: shield.blocked.clone(),
        allowed: shield.allowed.clone(),
        resolvers: shield
            .resolvers
            .iter()
            .map(|r| ResolverLine {
                id: r.id.clone(),
                title: r.title.clone(),
                blurb: r.blurb.clone(),
                chosen: r.id == shield.resolver,
            })
            .collect(),
        dns_mode: shield.dns_mode,
    }
}

fn list_line(list: &ShieldList, now: u64) -> ListLine {
    let meta = match (list.enabled, list.sites, list.updated_at) {
        (false, _, _) => String::new(),
        (true, None, _) => "Downloading".to_owned(),
        (true, Some(sites), Some(at)) => {
            format!("{} sites \u{00b7} updated {}", group_digits(sites.into()), ago_text(now.saturating_sub(at)))
        }
        (true, Some(sites), None) => format!("{} sites", group_digits(sites.into())),
    };
    ListLine { id: list.id.clone(), title: list.title.clone(), blurb: list.blurb.clone(), meta, enabled: list.enabled }
}

fn app_line(app: &AppInfo, now: u64) -> AppLine {
    let status = match (app.blocked, app.connections) {
        (true, _) => "Blocked".to_owned(),
        (false, 0) if app.last_seen > 0 => format!("Online {}", ago_text(now.saturating_sub(app.last_seen))),
        (false, 0) => "Offline".to_owned(),
        (false, _) => "Online now".to_owned(),
    };
    AppLine {
        path: app.path.clone(),
        name: app.name.clone(),
        status,
        connections: if app.blocked { 0 } else { app.connections },
        hosts: app.hosts.clone(),
        online: app.connections > 0 && !app.blocked,
        listening: app.listening,
        windows: app.windows,
        blocked: app.blocked,
        can_block: app.can_block,
        note: app.note.clone().unwrap_or_default(),
    }
}

/// `12345` becomes `12,345`.
fn group_digits(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn is_armed(bait: &BaitInfo) -> bool {
    bait.placements.iter().any(|p| p.state.is_armed())
}

fn is_changed(bait: &BaitInfo) -> bool {
    bait.placements.iter().any(|p| p.state == PlacementState::Changed)
}

fn catch_line(c: &CatchInfo, trusted: &[TrustedInfo], now: u64) -> CatchLine {
    let is_trusted = trusted.iter().any(|t| t.sha256.is_some() && t.sha256 == c.sha256 && t.path.eq_ignore_ascii_case(&c.path));
    let fate = match c.state {
        CatchState::Waiting => Fate::Waiting,
        CatchState::Removed if c.quarantined => Fate::Quarantined,
        CatchState::Removed => Fate::Closed,
        CatchState::Allowed if is_trusted => Fate::Trusted,
        CatchState::Allowed => Fate::Allowed,
    };
    let done = match (c.frozen, c.offline, c.isolation) {
        (true, true, IsolationState::Verified | IsolationState::ExperimentallyVerified) => {
            "Frozen and network isolation verified"
        }
        (true, _, IsolationState::Partial) => "Frozen (network isolation partial)",
        (true, true, _) => "Frozen and cut off the internet",
        (true, false, _) => "Frozen",
        (false, true, _) => "Cut off the internet",
        (false, false, _) if fate == Fate::Waiting => "Carbon could not freeze it or cut its internet",
        (false, false, _) => "",
    };
    CatchLine {
        id: c.id,
        at: c.at,
        process: c.process.clone(),
        what: if c.bait.starts_with("Behavioral detection:") {
            c.bait.clone()
        } else {
            format!("Opened the {} bait", c.bait)
        },
        ago: ago_text(now.saturating_sub(c.at)),
        path: c.path.clone(),
        fate,
        held: fate != Fate::Waiting && (c.quarantined || c.offline),
        done: done.to_owned(),
        note: c.note.clone().unwrap_or_default(),
        parent: c.parent_process.clone().unwrap_or_default(),
        cmdline: clip(c.cmdline.as_deref().unwrap_or_default(), 400),
        hash: c.sha256.as_deref().map(short_hash).unwrap_or_default(),
        signed: c.signed,
        downloaded: c.motw == Some(true),
        shared: c.is_shared_runtime,
        isolation: c.isolation,
        risk_level: c.risk_level,
        explanation: c.explanation.clone(),
    }
}

fn ago_text(secs: u64) -> String {
    match secs {
        0..60 => "just now".to_owned(),
        60..120 => "1 minute ago".to_owned(),
        120..3600 => format!("{} minutes ago", secs / 60),
        3600..7200 => "1 hour ago".to_owned(),
        7200..86_400 => format!("{} hours ago", secs / 3600),
        86_400..172_800 => "yesterday".to_owned(),
        _ => format!("{} days ago", secs / 86_400),
    }
}

fn bait_line(bait: &BaitInfo) -> BaitLine {
    let planted = bait.placements.iter().find(|p| p.state == PlacementState::Changed || p.state.is_armed());
    let reason = bait.placements.iter().find_map(|p| match &p.state {
        PlacementState::Skipped { reason } if planted.is_none() => Some(capitalize(reason)),
        _ => None,
    });
    BaitLine {
        id: bait.id.clone(),
        kind: bait.category,
        title: bait.title.clone(),
        blurb: bait.blurb.clone(),
        location: planted.map(|p| p.location.clone()).unwrap_or_default(),
        enabled: bait.enabled,
        changed: is_changed(bait),
        planted: planted.is_some(),
        reason: reason.unwrap_or_default(),
        warning: bait.warning.clone().unwrap_or_default(),
    }
}

fn module_line(module: &carbon_client::ModuleHealth) -> ModuleLine {
    let (state, tone) = match &module.state {
        ModuleState::Running => (module.summary.clone().unwrap_or_else(|| "Running".into()), Tone::Good),
        ModuleState::Degraded { reason } => (capitalize(reason), Tone::Warn),
        ModuleState::Stopped => ("Stopped".to_owned(), Tone::Warn),
        ModuleState::Failed { reason } => (capitalize(reason), Tone::Bad),
    };
    ModuleLine { id: module.id.clone(), name: module.name.clone(), state, tone }
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carbon_client::{ModuleHealth, Placement, Protection};

    #[test]
    fn hash_and_command_line_are_shortened() {
        assert_eq!(short_hash("0123456789abcdef0123456789abcdef"), "01234567\u{2026}89abcdef");
        assert_eq!(short_hash("abc"), "abc");
        // Cut on a character boundary, not a byte.
        assert_eq!(clip("\u{e8}\u{e8}\u{e8}", 2), "\u{e8}\u{e8}\u{2026}");
    }

    #[test]
    fn missing_antivirus_is_said() {
        let off = AvStatus { present: false, name: "Windows Defender".into(), note: None };
        assert_eq!(av_line(Some(&off)), "None is turned on.");
        assert_eq!(av_line(None), "Not checked yet.");
    }

    fn state(modules: &[(&str, ModuleState)], baits: Vec<BaitInfo>) -> AppState {
        let modules: Vec<ModuleHealth> = modules
            .iter()
            .map(|(id, state)| ModuleHealth { id: (*id).into(), name: (*id).into(), state: state.clone(), summary: None })
            .collect();
        AppState {
            read_only: false,
            connection: Connection::Connected,
            status: Some(ServiceStatus {
                service_version: "test".into(),
                started_at: 1,
                review_needed: false,
                protection: Protection::from_modules(&modules),
                modules,
                av_status: None,
            }),
            baits: Some(baits),
            baits_checked_at: None,
            catches: None,
            shield: None,
            apps: None,
            trusted: None,
            agents: None,
        }
    }

    fn armed() -> BaitInfo {
        BaitInfo {
            id: "t".into(),
            title: "Test".into(),
            blurb: String::new(),
            category: BaitCategory::Files,
            enabled: true,
            warning: None,
            placements: vec![Placement { user: "u".into(), location: "x".into(), state: PlacementState::Armed, planted_at: None }],
        }
    }

    #[test]
    fn the_headline_never_claims_more_than_what_is_on() {
        use ModuleState::{Degraded, Failed, Running, Stopped};
        let headline = |baits: bool, guard: ModuleState, shield: ModuleState| {
            let module = if baits { Running } else { Stopped };
            let planted = if baits { vec![armed()] } else { vec![] };
            let screen =
                Screen::from_state(&state(&[("baits", module), ("guard", guard), ("shield", shield)], planted), 0);
            assert_eq!(screen.problems.is_empty(), screen.headline == "Protected");
            screen.headline
        };
        assert_eq!(headline(true, Running, Running), "Protected");
        assert_eq!(headline(true, Running, Stopped), "Partly protected");
        assert_eq!(headline(false, Running, Running), "Partly protected");
        assert_eq!(headline(false, Running, Stopped), "Not protected");
        assert_eq!(headline(true, Stopped, Stopped), "Not protected");
        assert_eq!(headline(true, Stopped, Running), "Partly protected");
        assert_eq!(headline(true, Failed { reason: "x".into() }, Running), "Partly protected");
        // Still watching, with something to say about it.
        assert_eq!(headline(true, Degraded { reason: "x".into() }, Running), "Needs a look");
    }
}
