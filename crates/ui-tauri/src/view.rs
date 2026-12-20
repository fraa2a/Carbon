//! Turns [`AppState`] into what the screen says. Plain data, serialized as
//! JSON for the webview, so the wording lives in one place and can be checked
//! without opening a window.

use serde::Serialize;

use carbon_client::{
    AgentMode, AgentsInfo, AppInfo, AppState, AvStatus, BaitCategory, BaitInfo, BlockedSite, CatchInfo, CatchState, Connection,
    ModuleState, PlacementState, Protection, ServiceStatus, ShieldInfo, ShieldList, ShieldState, TrustedInfo,
};

/// How often the service checks the baits on its own. Mirrors the service's
/// `CHECK_INTERVAL`; only used to draw the round to scale.
const CHECK_INTERVAL_SECS: u64 = 10 * 60;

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

/// How a bait is drawn on the bait check, sent in lowercase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mark {
    /// Filled square.
    Armed = 0,
    /// Hollow square: wanted, but nothing could be planted.
    Idle = 1,
    /// Struck square: something rewrote the bait.
    Changed = 2,
    /// Faint hollow square: the user removed it.
    Off = 3,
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
    /// Only the modules that are not running: the pillars cover the rest.
    pub modules: Vec<ModuleLine>,
    /// Empty until the service answered.
    pub pillars: Vec<Pillar>,
    /// Empty unless there is no working antivirus.
    pub av_warning: String,
    pub av_line: String,
    pub agents: Option<AgentsView>,
    pub trusted: Option<Vec<TrustedLine>>,
    pub round: Option<Round>,
    pub alert: Option<Alert>,
    /// The thief catcher is running, so every bait open is caught the
    /// moment it happens. Never shown as on when it is not.
    pub watching: bool,
    pub armed: usize,
    pub baits: Option<Vec<BaitLine>>,
    /// The newest program waiting for the user's decision.
    pub catch_alert: Option<CatchAlert>,
    pub waiting: usize,
    pub history: Option<Vec<CatchLine>>,
    pub shield: Option<ShieldView>,
    pub apps: Option<Vec<AppLine>>,
}

/// One program on the apps page.
#[derive(Debug, Clone, Serialize)]
pub struct AppLine {
    pub path: String,
    pub name: String,
    /// What else is worth knowing, e.g. `Part of Windows`.
    pub detail: String,
    /// `4 TCP · 2 UDP`, empty when it has nothing open.
    pub ports: String,
    /// The sites it talked to lately, e.g. `github.com, 140.82.112.4`.
    pub hosts: String,
    pub online: bool,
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
    pub blocked: String,
    pub lookups: String,
    /// Blocked lookups as a share of all of today's, 0 to 1.
    pub share: f32,
    pub lists: Vec<ListLine>,
    pub recent: Vec<BlockedLine>,
    pub allowed: Vec<String>,
    pub resolvers: Vec<ResolverLine>,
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
pub struct BlockedLine {
    pub domain: String,
    /// `Ads and trackers · 12 times today · 2 minutes ago`.
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolverLine {
    pub id: String,
    pub title: String,
    pub blurb: String,
    pub chosen: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CatchAlert {
    pub id: u64,
    pub title: String,
    pub detail: String,
    pub line: CatchLine,
}

#[derive(Debug, Clone, Serialize)]
pub struct CatchLine {
    pub id: u64,
    pub process: String,
    /// `Opened MetaMask wallet · 3 minutes ago`.
    pub what: String,
    pub path: String,
    pub state: String,
    pub tone: Tone,
    pub waiting: bool,
    /// Offer "Put it back" rather than "Remove".
    pub removed: bool,
    pub note: String,
    pub parent: String,
    pub cmdline: String,
    pub hash: String,
    /// `None` when the signature was not checked.
    pub signed: Option<bool>,
    pub downloaded: bool,
    pub shared: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Pillar {
    pub name: &'static str,
    pub status: String,
    pub metric: String,
    pub tone: Tone,
    /// The page it opens, as `AppWindow.page` numbers them.
    pub page: i32,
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

/// The bait check drawn as a watchman's round.
#[derive(Debug, Clone, Serialize)]
pub struct Round {
    pub stations: Vec<StationGroup>,
    /// `Checked 3 minutes ago` or `First check running`.
    pub when: String,
    /// Time since the last check as a share of the check interval, 0 to 1.
    pub elapsed: f32,
}

#[derive(Debug, Clone, Serialize)]
pub struct StationGroup {
    pub label: String,
    /// `3 of 4`.
    pub count: String,
    pub marks: Vec<Mark>,
}

/// A bait something rewrote. Stays on screen until the user replants it.
#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub bait_id: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BaitLine {
    pub id: String,
    /// The kind heading, set only on the first bait of each kind.
    pub section: String,
    pub title: String,
    pub blurb: String,
    pub location: String,
    pub state: String,
    pub mark: Mark,
    pub tone: Tone,
    pub enabled: bool,
    pub changed: bool,
    /// Has files on disk that can be rewritten.
    pub planted: bool,
    pub warning: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleLine {
    pub id: String,
    pub name: String,
    pub state: String,
    pub tone: Tone,
}

const KINDS: [BaitCategory; 5] = [
    BaitCategory::Files,
    BaitCategory::Browsers,
    BaitCategory::Wallets,
    BaitCategory::Apps,
    BaitCategory::Credentials,
];

fn kind_label(kind: BaitCategory) -> &'static str {
    match kind {
        BaitCategory::Files => "Files",
        BaitCategory::Browsers => "Browsers",
        BaitCategory::Wallets => "Crypto wallets",
        BaitCategory::Apps => "Apps",
        BaitCategory::Credentials => "Keys and logins",
    }
}

impl Screen {
    /// `now` is seconds since the Unix epoch, passed in so the wording can be
    /// tested and the window can refresh "3 minutes ago" on a timer.
    pub fn from_state(state: &AppState, now: u64) -> Self {
        let baits = state.baits.as_deref();
        let armed = baits.map_or(0, |b| b.iter().filter(|b| is_armed(b)).count());
        let alert = baits.and_then(|b| b.iter().find(|b| is_changed(b))).map(|bait| Alert {
            bait_id: bait.id.clone(),
            title: format!("Something changed the {} bait", bait.title),
            detail: "A program rewrote this fake file. Carbon left it as it was found. \
                     Replant it to set the trap again."
                .into(),
        });
        let lines = baits.map(bait_lines);
        let catches = state.catches.as_deref();
        let waiting = catches.map_or(0, |c| c.iter().filter(|c| c.state == CatchState::Waiting).count());
        let catch_alert = catches.and_then(|c| c.iter().find(|c| c.state == CatchState::Waiting)).map(|c| catch_alert(c, now));
        let history = catches.map(|c| c.iter().map(|c| catch_line(c, now)).collect());
        let round = baits.map(|b| round(b, state.baits_checked_at, now));
        let watching = state.connection == Connection::Connected
            && state.status.as_ref().is_some_and(|status| {
                status.modules.iter().any(|m| m.id == "guard" && m.state == ModuleState::Running)
            });

        let (headline, detail, tone, service, service_tone, modules) = match (&state.connection, &state.status) {
            (Connection::Unavailable { reason }, _) => (
                "Not protected".to_owned(),
                format!("{}. Carbon keeps trying to reach it every second.", capitalize(reason)),
                Tone::Bad,
                "Service offline".to_owned(),
                Tone::Bad,
                vec![],
            ),
            (Connection::Connected, Some(status)) => {
                let (headline, tone) = match status.protection {
                    _ if waiting > 0 || status.review_needed => ("Review needed", Tone::Bad),
                    Protection::Protected if !watching => ("Partly protected", Tone::Warn),
                    Protection::Protected if !state.read_only && baits.is_none() => ("Checking protection", Tone::Neutral),
                    Protection::Protected if !state.read_only && armed == 0 => ("No active baits", Tone::Warn),
                    // A rewritten bait may be a thief at work: never call
                    // that "Protected" in green.
                    Protection::Protected if alert.is_some() => ("Needs a look", Tone::Warn),
                    Protection::Protected => ("Protected", Tone::Good),
                    Protection::Partial => ("Partly protected", Tone::Warn),
                    Protection::AtRisk => ("At risk", Tone::Bad),
                };
                let detail = match baits {
                    _ if !watching => "Live file monitoring is not running. Check the service in Settings.".to_owned(),
                    _ if state.read_only && status.review_needed => "A program needs review. Quit the tray app and open Carbon as administrator to decide.".into(),
                    _ if state.read_only => "Health overview only. Open Carbon as an administrator to review activity and make changes.".to_owned(),
                    None => "Getting the baits ready.".to_owned(),
                    Some(_) if armed == 0 => "No baits are in place yet.".to_owned(),
                    Some(_) if waiting > 0 || status.review_needed => "Check the flagged program before deciding what to do.".to_owned(),
                    Some(_) if alert.is_some() => "A monitored file has changed.".to_owned(),
                    Some(_) if status.protection != Protection::Protected => "Some protection features are unavailable. Check Settings for details.".to_owned(),
                    Some(_) => "Live monitoring is on.".to_owned(),
                };
                (
                    headline.to_owned(),
                    detail,
                    tone,
                    format!("Service {}", status.service_version),
                    Tone::Good,
                    status.modules.iter().filter(|m| m.state != ModuleState::Running && m.id != "selftest").map(module_line).collect(),
                )
            }
            _ => (
                "Connecting".to_owned(),
                "Reaching the Carbon service.".to_owned(),
                Tone::Neutral,
                "Connecting".to_owned(),
                Tone::Neutral,
                vec![],
            ),
        };

        let status = state.status.as_ref().filter(|_| state.connection == Connection::Connected);
        let av = status.and_then(|s| s.av_status.as_ref());

        Screen {
            revision: 0,
            review_needed: state.status.as_ref().is_some_and(|s| s.review_needed),
            read_only: state.read_only && state.connection == Connection::Connected,
            pillars: status.map_or_else(Vec::new, |status| pillars(state, status)),
            av_warning: av.filter(|av| !av.present).map(av_warning).unwrap_or_default(),
            av_line: av_line(av),
            agents: state.agents.as_ref().map(|agents| agents_view(agents, now)),
            trusted: state.trusted.as_ref().map(|trusted| trusted.iter().map(|t| trusted_line(t, now)).collect()),
            headline,
            detail,
            tone,
            service,
            service_tone,
            modules,
            round,
            alert,
            watching,
            armed,
            baits: lines,
            catch_alert,
            waiting,
            history,
            shield: state.shield.as_ref().map(|shield| shield_view(shield, now)),
            apps: state.apps.as_ref().map(|apps| apps.iter().map(|app| app_line(app, now)).collect()),
        }
    }
}

fn pillars(state: &AppState, status: &ServiceStatus) -> Vec<Pillar> {
    let pillar = |name, status: &str, metric: String, tone, page| Pillar { name, status: status.to_owned(), metric, tone, page };
    // A module in trouble says so, whatever its own numbers claim.
    let trouble = |id: &str| {
        status.modules.iter().find(|m| m.id == id).and_then(|m| match &m.state {
            ModuleState::Running => None,
            ModuleState::Degraded { reason } => Some(("Limited", capitalize(reason), Tone::Warn)),
            ModuleState::Stopped => Some(("Stopped", "Not running".to_owned(), Tone::Warn)),
            ModuleState::Failed { reason } => Some(("Failed", capitalize(reason), Tone::Bad)),
        })
    };

    let baits = match (trouble("baits"), state.baits.as_deref()) {
        (Some((word, why, tone)), _) => pillar("Baits", word, why, tone, 1),
        (None, None) => pillar("Baits", "Loading", String::new(), Tone::Neutral, 1),
        (None, Some(baits)) => {
            let armed = baits.iter().filter(|b| is_armed(b)).count();
            match baits.iter().filter(|b| is_changed(b)).count() {
                0 if armed == 0 => pillar("Baits", "None set", "No baits in place".into(), Tone::Warn, 1),
                0 => pillar("Baits", "Armed", format!("{armed} in place"), Tone::Good, 1),
                changed => pillar("Baits", "Changed", format!("{changed} to replant"), Tone::Bad, 1),
            }
        }
    };

    let caught = state.catches.as_deref().unwrap_or_default();
    let waiting = caught.iter().filter(|c| c.state == CatchState::Waiting).count();
    let guard = match trouble("guard") {
        _ if waiting > 0 => pillar("Thief Catcher", "Caught one", format!("{waiting} waiting for you"), Tone::Bad, 2),
        Some((word, why, tone)) => pillar("Thief Catcher", word, why, tone, 2),
        None if !status.modules.iter().any(|m| m.id == "guard") => {
            pillar("Thief Catcher", "Not running", String::new(), Tone::Neutral, 2)
        }
        None => {
            let metric = match caught.len() {
                0 => "Nothing caught".to_owned(),
                n => format!("{n} caught so far"),
            };
            pillar("Thief Catcher", "Watching", metric, Tone::Good, 2)
        }
    };

    let shield = match (trouble("shield"), state.shield.as_ref()) {
        (Some((word, why, tone)), _) => pillar("NetShield", word, why, tone, 3),
        (None, None) => pillar("NetShield", "Loading", String::new(), Tone::Neutral, 3),
        (None, Some(shield)) => {
            let blocked = format!("{} blocked today", group_digits(shield.blocked_today));
            match &shield.state {
                ShieldState::On => pillar("NetShield", "On", blocked, Tone::Good, 3),
                ShieldState::Off => pillar("NetShield", "Off", "Not blocking sites".into(), Tone::Neutral, 3),
                ShieldState::Limited(reason) => pillar("NetShield", "Limited", reason.clone(), Tone::Warn, 3),
                ShieldState::Failed(reason) => pillar("NetShield", "Failed", reason.clone(), Tone::Bad, 3),
            }
        }
    };

    let agents = match state.agents.as_ref() {
        None => pillar("Coding Agents", "Unavailable", "No settings yet".into(), Tone::Neutral, 5),
        Some(agents) if !agents.enabled => pillar("Coding Agents", "Off", "None let through".into(), Tone::Neutral, 5),
        Some(agents) => {
            let allowed = agents.agents.iter().filter(|a| a.enabled && a.detected).count();
            let mode = match agents.mode {
                AgentMode::Strict => "Strict",
                AgentMode::Permissive => "Permissive",
            };
            pillar("Coding Agents", "Allowed", format!("{mode} \u{00b7} {allowed} found"), Tone::Good, 5)
        }
    };

    vec![baits, guard, shield, agents]
}

fn av_warning(av: &AvStatus) -> String {
    match &av.note {
        Some(note) => format!("No antivirus is turned on. {note}"),
        None => "No antivirus is turned on".to_owned(),
    }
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
        ShieldState::On => ("Filtering system DNS using your selected lists.".to_owned(), Tone::Good),
        ShieldState::Off => ("Off. Windows looks up sites the usual way.".to_owned(), Tone::Neutral),
        ShieldState::Limited(reason) => (reason.clone(), Tone::Warn),
        ShieldState::Failed(reason) => (reason.clone(), Tone::Bad),
    };
    let share = match shield.lookups_today {
        0 => 0.0,
        lookups => (shield.blocked_today as f32 / lookups as f32).min(1.0),
    };
    ShieldView {
        on: shield.enabled,
        state,
        tone,
        blocked: group_digits(shield.blocked_today),
        lookups: group_digits(shield.lookups_today),
        share,
        lists: shield.lists.iter().map(|list| list_line(list, now)).collect(),
        recent: shield.recent.iter().map(|site| blocked_line(site, now)).collect(),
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

fn blocked_line(site: &BlockedSite, now: u64) -> BlockedLine {
    let times = match site.count {
        0 => String::new(),
        1 => " \u{00b7} once today".to_owned(),
        n => format!(" \u{00b7} {n} times today"),
    };
    BlockedLine {
        domain: site.domain.clone(),
        detail: format!("{}{times} \u{00b7} {}", site.list, ago_text(now.saturating_sub(site.at))),
    }
}

fn app_line(app: &AppInfo, now: u64) -> AppLine {
    let mut parts = Vec::new();
    match (app.blocked, app.connections) {
        (true, _) => parts.push("cut off the internet".to_owned()),
        (false, 0) if app.last_seen > 0 => parts.push(format!("online {}", ago_text(now.saturating_sub(app.last_seen)))),
        (false, _) => {}
    }
    if app.listening && !app.blocked {
        parts.push("accepts connections from other computers".to_owned());
    }
    if app.windows {
        parts.push("part of Windows".to_owned());
    }
    AppLine {
        path: app.path.clone(),
        name: app.name.clone(),
        detail: capitalize(&parts.join(" \u{00b7} ")),
        ports: if !app.blocked && (app.connections > 0 || app.udp_ports > 0) {
            format!("{} TCP \u{00b7} {} UDP", app.connections, app.udp_ports)
        } else {
            String::new()
        },
        hosts: app.hosts.iter().take(4).cloned().collect::<Vec<_>>().join(", "),
        online: app.connections > 0 && !app.blocked,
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

fn mark(bait: &BaitInfo) -> Mark {
    if is_changed(bait) {
        Mark::Changed
    } else if is_armed(bait) {
        Mark::Armed
    } else if !bait.enabled {
        Mark::Off
    } else {
        Mark::Idle
    }
}

fn round(baits: &[BaitInfo], checked_at: Option<u64>, now: u64) -> Round {
    let stations = KINDS
        .iter()
        .filter_map(|&kind| {
            // Only planted baits are on the round. One left out on purpose
            // (its app is installed, a removed bait) is not a gap, and showing
            // it as one would worry people for nothing.
            let planted: Vec<Mark> = baits
                .iter()
                .filter(|b| b.category == kind)
                .map(mark)
                .filter(|m| matches!(m, Mark::Armed | Mark::Changed))
                .collect();
            if planted.is_empty() {
                return None;
            }
            let changed = planted.iter().filter(|&&m| m == Mark::Changed).count();
            let count = match changed {
                0 => format!("{} in place", planted.len()),
                n => format!("{n} changed"),
            };
            Some(StationGroup { label: kind_label(kind).to_owned(), count, marks: planted })
        })
        .collect();
    let (when, elapsed) = match checked_at {
        Some(at) => {
            let ago = now.saturating_sub(at);
            (format!("Checked {}", ago_text(ago)), (ago as f32 / CHECK_INTERVAL_SECS as f32).min(1.0))
        }
        None => ("First check running".to_owned(), 0.0),
    };
    Round { stations, when, elapsed }
}

fn catch_alert(c: &CatchInfo, now: u64) -> CatchAlert {
    let done = match (c.frozen, c.offline) {
        (true, true) => "Carbon froze it and cut it off from the internet.",
        (true, false) => "Carbon froze it.",
        (false, true) => "Carbon cut it off from the internet.",
        (false, false) => "Carbon has not confirmed a pause or network block.",
    };
    let decide = if c.is_shared_runtime { "Close it" } else { "Quarantine it" };
    let mut detail = format!(
        "It opened the {} bait. {done} {decide}, or review the program and its location before deciding.",
        c.bait
    );
    if let Some(note) = &c.note {
        detail.push(' ');
        detail.push_str(note);
    }
    CatchAlert { id: c.id, title: format!("Review {}", c.process), detail, line: catch_line(c, now) }
}

fn catch_line(c: &CatchInfo, now: u64) -> CatchLine {
    let (state, tone) = match c.state {
        CatchState::Waiting => ("Waiting for you", Tone::Bad),
        CatchState::Removed => ("Removed", Tone::Neutral),
        CatchState::Allowed => ("Allowed to run", Tone::Neutral),
    };
    CatchLine {
        id: c.id,
        process: c.process.clone(),
        what: format!("Opened {} \u{00b7} {}", c.bait, ago_text(now.saturating_sub(c.at))),
        path: c.path.clone(),
        state: state.to_owned(),
        tone,
        waiting: c.state == CatchState::Waiting,
        removed: c.state == CatchState::Removed,
        note: c.note.clone().unwrap_or_default(),
        parent: c.parent_process.clone().unwrap_or_default(),
        cmdline: clip(c.cmdline.as_deref().unwrap_or_default(), 400),
        hash: c.sha256.as_deref().map(short_hash).unwrap_or_default(),
        signed: c.signed,
        downloaded: c.motw == Some(true),
        shared: c.is_shared_runtime,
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

fn bait_lines(baits: &[BaitInfo]) -> Vec<BaitLine> {
    let mut lines = Vec::with_capacity(baits.len());
    for kind in KINDS {
        let mut first = true;
        for bait in baits.iter().filter(|b| b.category == kind) {
            let mut line = bait_line(bait);
            if first {
                line.section = kind_label(kind).to_owned();
                first = false;
            }
            lines.push(line);
        }
    }
    lines
}

fn bait_line(bait: &BaitInfo) -> BaitLine {
    let mark = mark(bait);
    let planted = bait.placements.iter().find(|p| p.state == PlacementState::Changed || p.state.is_armed());
    let (state, tone) = match mark {
        Mark::Changed => ("Changed".to_owned(), Tone::Bad),
        Mark::Armed => ("In place".to_owned(), Tone::Good),
        Mark::Off => ("Removed".to_owned(), Tone::Neutral),
        Mark::Idle => {
            let reason = bait.placements.iter().find_map(|p| match &p.state {
                PlacementState::Skipped { reason } => Some(reason.clone()),
                _ => None,
            });
            (reason.unwrap_or_else(|| "Not planted yet".into()), Tone::Neutral)
        }
    };
    BaitLine {
        id: bait.id.clone(),
        section: String::new(),
        title: bait.title.clone(),
        blurb: bait.blurb.clone(),
        location: planted.map(|p| p.location.clone()).unwrap_or_default(),
        state,
        mark,
        tone,
        enabled: bait.enabled,
        changed: mark == Mark::Changed,
        planted: matches!(mark, Mark::Armed | Mark::Changed),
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
    use carbon_client::{ModuleHealth, ServiceStatus};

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

    #[test]
    fn stopped_monitor_never_gets_a_healthy_headline() {
        let state = AppState {
            read_only: false,
            connection: Connection::Connected,
            status: Some(ServiceStatus {
                service_version: "test".into(),
                started_at: 1,
                review_needed: false,
                protection: Protection::Protected,
                modules: vec![ModuleHealth {
                    id: "guard".into(),
                    name: "Guard".into(),
                    state: ModuleState::Stopped,
                    summary: None,
                }],
                av_status: None,
            }),
            baits: Some(vec![]),
            baits_checked_at: None,
            catches: None,
            shield: None,
            apps: None,
            trusted: None,
            agents: None,
        };
        let screen = Screen::from_state(&state, 0);
        assert!(!screen.watching);
        assert_ne!(screen.tone, Tone::Good);
        assert!(screen.detail.contains("not running"));
    }
}
