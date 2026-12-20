//! NetShield, the site blocker. Carbon becomes the PC's DNS server: every
//! site Windows looks up is checked against the blocklists the user turned
//! on, and the rest is looked up encrypted.
//!
//! The adapters' own DNS settings are written down before they are changed
//! and put back when the user turns the blocker off, when the service stops,
//! and on uninstall.

mod adapters;
mod filter;
mod gate;
pub mod lists;
pub mod names;
mod server;
mod stats;
mod upstream;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use carbon_proto::{
    DnsMode, Event, ModuleState, Outcome, ProtoError, Request, Response, ShieldInfo, ShieldList, ShieldResolver,
    ShieldState,
};
use serde::{Deserialize, Serialize};

use self::filter::Filter;
use self::lists::LoadedList;
use self::stats::Stats;
use self::upstream::Upstream;
use super::{Module, ModuleContext, Reply};
use crate::logging;

pub use adapters::give_back as restore_dns;

/// How often new or reconnected adapters are pointed at Carbon.
const ADAPTER_INTERVAL: Duration = Duration::from_secs(30);
/// How often the lists are checked for being out of date.
const LIST_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// How often a list that is turned on but could not be downloaded is tried
/// again, e.g. after the PC started without a network.
const MISSING_LIST_INTERVAL: Duration = Duration::from_secs(60);
/// Blocked sites are reported to the front ends at most this often.
const PUBLISH_INTERVAL: Duration = Duration::from_secs(2);
/// Today's counts are saved this often.
const SAVE_INTERVAL: Duration = Duration::from_secs(60);

/// Development aid: `CARBON_SHIELD_ADAPTERS=off` serves DNS on 127.0.0.1
/// without touching the network adapters, to try it with `nslookup`.
fn adapters_allowed() -> bool {
    std::env::var("CARBON_SHIELD_ADAPTERS").map_or(true, |value| value != "off")
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct Settings {
    enabled: bool,
    /// Lists the user turned on or off; the rest keep their default.
    lists: BTreeMap<String, bool>,
    resolver: String,
    dns_mode: DnsMode,
    allowed: Vec<String>,
    blocked: Vec<String>,
    stats: Stats,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: true,
            lists: BTreeMap::new(),
            resolver: upstream::DEFAULT.to_owned(),
            dns_mode: DnsMode::Balanced,
            allowed: Vec::new(),
            blocked: Vec::new(),
            stats: Stats::default(),
        }
    }
}

impl Settings {
    fn list_enabled(&self, spec: &lists::ListSpec) -> bool {
        self.lists.get(spec.id).copied().unwrap_or(spec.default_on)
    }

    fn path() -> PathBuf {
        logging::data_dir().join("shield.json")
    }

    fn load() -> anyhow::Result<Settings> {
        match std::fs::read_to_string(Self::path()) {
            Ok(text) => serde_json::from_str(&text).context("shield.json is damaged"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(e) => Err(e).context("cannot read shield.json"),
        }
    }

    fn save(&self) -> anyhow::Result<()> {
        let path = Self::path();
        std::fs::create_dir_all(path.parent().context("no data folder")?)?;
        let partial = path.with_extension("part");
        std::fs::write(&partial, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&partial, &path)?;
        Ok(())
    }
}

#[derive(Default)]
pub struct Shield {
    shared: Arc<Shared>,
}

#[derive(Default)]
struct Shared {
    inner: Mutex<Option<Inner>>,
    adapters: gate::AdapterGate,
    writes: Mutex<()>,
    lists: tokio::sync::Mutex<()>,
}

struct Inner {
    /// Its `stats` are stale while running; the live ones are in `stats`.
    settings: Settings,
    stats: Arc<Mutex<Stats>>,
    filter: Arc<Filter>,
    upstream: Arc<Upstream>,
    downloads: reqwest::Client,
    loaded: BTreeMap<&'static str, Arc<LoadedList>>,
    list_errors: BTreeMap<&'static str, String>,
    /// `Ok(v6)` once port 53 is open, with whether IPv6 is served too.
    serving: Result<bool, String>,
    adapters_error: Option<String>,
    adapters_ready: bool,
    starting: bool,
    context: ModuleContext,
    changed: Arc<AtomicBool>,
}

impl Module for Shield {
    fn id(&self) -> &'static str {
        "shield"
    }

    fn name(&self) -> &'static str {
        "Site blocker"
    }

    fn start(&self, context: ModuleContext) -> anyhow::Result<()> {
        let mut settings = Settings::load()?;
        let resolver = upstream::find(&settings.resolver).unwrap_or_else(|| {
            settings.resolver = upstream::DEFAULT.to_owned();
            upstream::find(upstream::DEFAULT).expect("the default resolver exists")
        });
        let stats = Arc::new(Mutex::new(std::mem::take(&mut settings.stats)));
        let filter = Arc::new(Filter::default());
        filter.set_allowed(settings.allowed.clone());
        filter.set_blocked(settings.blocked.clone());
        let upstream = Arc::new(Upstream::new(resolver)?);
        upstream.set_mode(settings.dns_mode);
        let changed = Arc::new(AtomicBool::new(false));
        let downloads = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("Carbon/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("cannot set up downloads")?;

        let serving = server::bind().and_then(|sockets| {
            let v6 = sockets.v6;
            let answerer = server::Answerer {
                filter: filter.clone(),
                upstream: upstream.clone(),
                stats: stats.clone(),
                changed: changed.clone(),
                names: context.dns_names.clone(),
            };
            server::serve(sockets, Arc::new(answerer))?;
            Ok(v6)
        });
        if let Err(e) = &serving {
            tracing::error!("the site blocker cannot serve DNS: {e:#}");
        }

        *self.shared.inner.lock().expect("shield lock") = Some(Inner {
            settings,
            stats,
            filter,
            upstream,
            downloads,
            loaded: BTreeMap::new(),
            list_errors: BTreeMap::new(),
            serving: serving.map_err(|e| format!("{e:#}")),
            adapters_error: None,
            adapters_ready: false,
            starting: true,
            context,
            changed,
        });

        let shared = self.shared.clone();
        tokio::spawn(async move {
            // Restore an earlier run's settings promptly, even if downloads stall.
            if shared.with(|i| !i.settings.enabled || i.serving.is_err()) == Some(true) {
                let _ = shared.sync_adapters(None).await;
            }
            shared.sync_lists().await;
            let _ = shared.sync_adapters(None).await;
            shared.with(|inner| inner.starting = false);
            shared.publish();
            let mut adapters_tick = tokio::time::interval(ADAPTER_INTERVAL);
            let mut lists_tick = tokio::time::interval(LIST_INTERVAL);
            let mut missing_tick = tokio::time::interval(MISSING_LIST_INTERVAL);
            // They all fire at once the first time; that work was just done.
            adapters_tick.tick().await;
            lists_tick.tick().await;
            missing_tick.tick().await;
            loop {
                tokio::select! {
                    _ = adapters_tick.tick() => { let _ = shared.sync_adapters(None).await; },
                    _ = lists_tick.tick() => shared.sync_lists().await,
                    _ = missing_tick.tick() => {
                        if shared.with(|inner| !missing_lists(inner).is_empty()) == Some(true) {
                            shared.sync_lists().await;
                            shared.publish();
                        }
                    }
                }
            }
        });

        let shared = self.shared.clone();
        tokio::spawn(async move {
            let mut publish_tick = tokio::time::interval(PUBLISH_INTERVAL);
            let mut save_tick = tokio::time::interval(SAVE_INTERVAL);
            loop {
                tokio::select! {
                    _ = publish_tick.tick() => {
                        let changed = shared.with(|inner| inner.changed.swap(false, Ordering::Relaxed));
                        if changed == Some(true) {
                            shared.publish();
                        }
                    }
                    _ = save_tick.tick() => shared.save(),
                }
            }
        });
        Ok(())
    }

    fn stop(&self) {
        self.shared.adapters.close(|| {
            if adapters_allowed() {
                match adapters::give_back() {
                    Ok(count) => tracing::info!("gave the DNS back to {count} adapters"),
                    Err(e) => tracing::error!("DNS recovery pending: {e:#}"),
                }
                adapters::forget_cached_answers();
            }
        });
        self.shared.save();
    }

    fn health(&self) -> ModuleState {
        let state = self.shared.with(|inner| (inner.starting, state(inner)));
        match state {
            None => ModuleState::Stopped,
            Some((true, ShieldState::On | ShieldState::Limited(_))) => ModuleState::Degraded {
                reason: "Getting the lists ready".into(),
            },
            Some((_, ShieldState::Off)) => ModuleState::Stopped,
            Some((_, ShieldState::On)) => ModuleState::Running,
            Some((_, ShieldState::Limited(reason))) => ModuleState::Degraded { reason },
            Some((_, ShieldState::Failed(reason))) => ModuleState::Failed { reason },
        }
    }

    fn summary(&self) -> Option<String> {
        self.shared.with(|inner| {
            if !inner.settings.enabled {
                return "Off".to_owned();
            }
            let blocked = inner.stats.lock().expect("stats lock").today().1;
            format!("{} blocked today", group_digits(blocked))
        })
    }

    /// Asks Carbon's own DNS server for a site on a loaded list. `None` while
    /// the blocker is off or has no list to check with.
    fn refuses_listed_site(&self) -> Option<bool> {
        let site = self.shared.with(|inner| {
            if !inner.settings.enabled {
                return None;
            }
            let mut sites = inner.loaded.values().filter_map(|list| list.set.first());
            sites.find(|site| matches!(inner.filter.judge(site), filter::Verdict::Block(_))).map(str::to_owned)
        })??;
        Some(server::refuses(&site).unwrap_or(false))
    }

    fn handle(&self, request: &Request) -> Option<Reply> {
        let shared = self.shared.clone();
        let reply: Reply = match request.clone() {
            Request::GetShield => Box::pin(async move { shared.info_outcome() }),
            Request::SetShieldEnabled { enabled } => Box::pin(async move {
                if let Err(e) = shared.sync_adapters(Some(enabled)).await {
                    return Outcome::Error(ProtoError::Internal(format!("DNS change incomplete: {e:#}")));
                }
                shared.publish();
                shared.info_outcome()
            }),
            Request::SetShieldList { id, enabled } => Box::pin(async move {
                let Some(spec) = lists::find(&id) else {
                    return Outcome::Error(ProtoError::NotFound(format!("no list called `{id}`")));
                };
                if let Err(e) = shared.change(|settings| {
                    settings.lists.insert(spec.id.to_owned(), enabled);
                }) {
                    return Outcome::Error(ProtoError::Internal(e.to_string()));
                }
                shared.sync_lists().await;
                shared.publish();
                shared.info_outcome()
            }),
            Request::SetShieldResolver { id } => Box::pin(async move {
                let Some(spec) = upstream::find(&id) else {
                    return Outcome::Error(ProtoError::NotFound(format!("no resolver called `{id}`")));
                };
                if let Err(e) = shared.change(|settings| settings.resolver = spec.id.to_owned()) {
                    return Outcome::Error(ProtoError::Internal(e.to_string()));
                }
                shared.with(|inner| inner.upstream.choose(spec));
                forget_cached_answers().await;
                shared.publish();
                shared.info_outcome()
            }),
            Request::SetShieldDnsMode { mode } => Box::pin(async move {
                if let Err(e) = shared.change(|settings| settings.dns_mode = mode) {
                    return Outcome::Error(ProtoError::Internal(e.to_string()));
                }
                shared.with(|inner| inner.upstream.set_mode(mode));
                forget_cached_answers().await;
                shared.publish();
                shared.info_outcome()
            }),
            Request::SetSiteAllowed { domain, allowed } => {
                Box::pin(async move { shared.set_site(&domain, allowed.then_some(OwnRule::Allow)).await })
            }
            Request::SetSiteBlocked { domain, blocked } => {
                Box::pin(async move { shared.set_site(&domain, blocked.then_some(OwnRule::Block)).await })
            }
            _ => return None,
        };
        Some(reply)
    }
}

/// What the user wants for a site of their own list.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnRule {
    Allow,
    Block,
}

impl Shared {
    /// Puts a site on one of the user's two lists, never on both; `None`
    /// takes it off.
    async fn set_site(&self, domain: &str, rule: Option<OwnRule>) -> Outcome {
        let Some(domain) = clean_domain(domain) else {
            return Outcome::Error(ProtoError::Invalid(format!("`{domain}` is not a site name")));
        };
        if let Err(e) = self.change(|settings| {
            for (list, kind) in [(&mut settings.allowed, OwnRule::Allow), (&mut settings.blocked, OwnRule::Block)] {
                list.retain(|site| *site != domain);
                if rule == Some(kind) {
                    list.push(domain.clone());
                    list.sort();
                }
            }
        }) {
            return Outcome::Error(ProtoError::Internal(e.to_string()));
        }
        self.with(|inner| {
            inner.filter.set_allowed(inner.settings.allowed.clone());
            inner.filter.set_blocked(inner.settings.blocked.clone());
            if rule == Some(OwnRule::Allow) {
                inner.stats.lock().expect("stats lock").forget(&domain);
            }
        });
        forget_cached_answers().await;
        self.publish();
        self.info_outcome()
    }

    /// Runs `f` on the running state; `None` before the module started.
    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> Option<R> {
        self.inner.lock().expect("shield lock").as_mut().map(f)
    }

    /// Changes the settings and saves them.
    fn change(&self, f: impl FnOnce(&mut Settings)) -> anyhow::Result<()> {
        let _writer = self.writes.lock().expect("settings writer");
        let mut next = self
            .with(|inner| Settings {
                stats: inner.stats.lock().expect("stats lock").clone(),
                ..inner.settings.clone()
            })
            .context("Site blocker not running")?;
        f(&mut next);
        next.save()?;
        self.with(|inner| {
            if inner.settings.enabled != next.enabled {
                inner.adapters_ready = false;
                inner.adapters_error = None;
            }
            inner.settings = next;
        });
        Ok(())
    }

    /// Saves the settings with today's live counts.
    fn save(&self) {
        let _writer = self.writes.lock().expect("settings writer");
        let snapshot = self.with(|inner| Settings {
            stats: inner.stats.lock().expect("stats lock").clone(),
            ..inner.settings.clone()
        });
        if let Some(settings) = snapshot {
            if let Err(e) = settings.save() {
                tracing::error!("Cannot save Shield: {e:#}");
            }
        }
    }

    fn info_outcome(&self) -> Outcome {
        match self.with(|inner| info(inner)) {
            Some(shield) => Outcome::Ok(Response::Shield { shield }),
            None => Outcome::Error(ProtoError::Internal("the site blocker is not running".into())),
        }
    }

    /// Tells every front end, then refreshes the service status. The status
    /// asks this module for its summary, so the lock must be free by then.
    fn publish(&self) {
        let Some((shield, context)) = self.with(|inner| (info(inner), inner.context.clone())) else {
            return;
        };
        let _ = context.events.send(Event::ShieldChanged { shield });
        context.status.publish_if_changed();
    }

    /// Points the adapters at Carbon while the blocker is on and serving,
    /// and gives them back otherwise.
    async fn sync_adapters(self: &Arc<Self>, desired: Option<bool>) -> anyhow::Result<()> {
        let worker = self.clone();
        tokio::task::spawn_blocking(move || {
            worker
                .adapters
                .run(|| {
                    if let Some(enabled) = desired {
                        worker.change(|settings| settings.enabled = enabled)?;
                    }
                    let (enabled, serving) = worker
                        .with(|i| (i.settings.enabled, i.serving.clone()))
                        .context("Site blocker not running")?;
                    let result = (|| {
                        if !adapters_allowed() {
                            anyhow::ensure!(!enabled, "Adapter management is disabled");
                            return Ok(());
                        }
                        if let (true, Ok(v6)) = (enabled, &serving) {
                            adapters::take_over(*v6)?;
                        } else {
                            adapters::give_back()?;
                            if enabled {
                                anyhow::bail!("DNS listener unavailable");
                            }
                        }
                        Ok::<_, anyhow::Error>(())
                    })();
                    if desired.is_some() || result.is_err() {
                        adapters::forget_cached_answers();
                    }
                    let error = result.as_ref().err().map(|e| format!("{e:#}"));
                    let changed = worker.with(|inner| {
                        let changed = !inner.adapters_ready || inner.adapters_error != error;
                        inner.adapters_ready = result.is_ok();
                        inner.adapters_error = error;
                        changed
                    });
                    if changed == Some(true) || desired.is_some() {
                        worker.publish();
                    }
                    result
                })
                .context("Service is stopping")?
        })
        .await?
    }

    /// Loads or downloads every list that is turned on and missing or out of
    /// date, and drops the ones turned off.
    async fn sync_lists(&self) {
        let _refresh = self.lists.lock().await;
        let Some((wanted, client)) = self.with(|inner| {
            let settings = &inner.settings;
            inner
                .loaded
                .retain(|id, _| lists::find(id).is_some_and(|spec| settings.list_enabled(spec)));
            inner
                .list_errors
                .retain(|id, _| lists::find(id).is_some_and(|spec| settings.list_enabled(spec)));
            let wanted: Vec<&'static lists::ListSpec> = lists::ALL
                .iter()
                .filter(|spec| settings.list_enabled(spec))
                .filter(|spec| inner.loaded.get(spec.id).is_none_or(|list| list.is_stale()))
                .collect();
            (wanted, inner.downloads.clone())
        }) else {
            return;
        };

        for spec in wanted {
            let loaded = self.with(|inner| inner.loaded.contains_key(spec.id)).unwrap_or(false);
            if !loaded && let Ok(Some(list)) = tokio::task::spawn_blocking(move || spec.load_cached()).await {
                let fresh = !list.is_stale();
                self.with(|inner| inner.loaded.insert(spec.id, Arc::new(list)));
                self.rebuild_filter();
                if fresh {
                    continue;
                }
            }
            match spec.download(&client).await {
                Ok(list) => {
                    tracing::info!(list = spec.id, sites = list.set.len(), "list updated");
                    self.with(|inner| {
                        inner.loaded.insert(spec.id, Arc::new(list));
                        inner.list_errors.remove(spec.id);
                    });
                }
                Err(e) => {
                    tracing::warn!(list = spec.id, "cannot update the list: {e:#}");
                    self.with(|inner| inner.list_errors.insert(spec.id, format!("{e:#}")));
                }
            }
        }
        self.rebuild_filter();
        forget_cached_answers().await;
    }

    /// Hands the filter every loaded list that is turned on, in catalog
    /// order, so a site on several lists is blamed on the first.
    fn rebuild_filter(&self) {
        self.with(|inner| {
            let lists = lists::ALL
                .iter()
                .filter(|spec| inner.settings.list_enabled(spec))
                .filter_map(|spec| inner.loaded.get(spec.id).cloned())
                .collect();
            inner.filter.set_lists(lists);
        });
    }
}

async fn forget_cached_answers() {
    let _ = tokio::task::spawn_blocking(adapters::forget_cached_answers).await;
}

fn state(inner: &Inner) -> ShieldState {
    if let Some(e) = &inner.adapters_error {
        return ShieldState::Failed(format!("DNS change incomplete: {e}."));
    }
    if !inner.adapters_ready {
        return ShieldState::Limited("Waiting for Windows to confirm network settings.".into());
    }
    if !inner.settings.enabled {
        return ShieldState::Off;
    }
    if let Err(e) = &inner.serving {
        return ShieldState::Failed(format!("Carbon cannot filter sites: {e}."));
    }
    if inner.starting {
        return ShieldState::Limited("Preparing filter lists.".into());
    }
    if inner.settings.blocked.is_empty() && !lists::ALL.iter().any(|spec| inner.settings.list_enabled(spec)) {
        return ShieldState::Limited("No filter lists selected.".into());
    }
    let missing = missing_lists(inner);
    if !inner.starting && !missing.is_empty() {
        return ShieldState::Limited(format!(
            "Could not download {}. Carbon tries again every minute.",
            missing.join(", ")
        ));
    }
    if inner.upstream.is_falling_back() {
        return ShieldState::Limited(
            "Encrypted lookups cannot get through on this network, so its own DNS is used for now.".into(),
        );
    }
    ShieldState::On
}

/// Titles of the lists that are turned on but not loaded.
fn missing_lists(inner: &Inner) -> Vec<&'static str> {
    lists::ALL
        .iter()
        .filter(|spec| inner.settings.list_enabled(spec) && !inner.loaded.contains_key(spec.id))
        .map(|spec| spec.title)
        .collect()
}

fn info(inner: &Inner) -> ShieldInfo {
    let (lookups_today, blocked_today, recent) = inner.stats.lock().expect("stats lock").today();
    ShieldInfo {
        enabled: inner.settings.enabled,
        state: state(inner),
        lists: lists::ALL
            .iter()
            .map(|spec| {
                let loaded = inner.loaded.get(spec.id);
                ShieldList {
                    id: spec.id.to_owned(),
                    title: spec.title.to_owned(),
                    blurb: spec.blurb.to_owned(),
                    enabled: inner.settings.list_enabled(spec),
                    sites: loaded.map(|list| list.set.len() as u32),
                    updated_at: loaded.and_then(|list| list.updated_at),
                }
            })
            .collect(),
        resolver: inner.upstream.chosen().id.to_owned(),
        resolvers: upstream::ALL
            .iter()
            .map(|spec| ShieldResolver {
                id: spec.id.to_owned(),
                title: spec.title.to_owned(),
                blurb: spec.blurb.to_owned(),
            })
            .collect(),
        lookups_today,
        blocked_today,
        recent,
        allowed: inner.settings.allowed.clone(),
        blocked: inner.settings.blocked.clone(),
        dns_mode: inner.settings.dns_mode,
    }
}

/// Accepts what a user might paste: `https://Ads.Example.com/page` becomes
/// `ads.example.com`.
fn clean_domain(text: &str) -> Option<String> {
    let lower = text.trim().to_ascii_lowercase();
    let without_scheme = lower.rsplit("://").next()?;
    let host = without_scheme.split(['/', '?', '#', ':']).next()?;
    let host = host.trim_start_matches("*.").trim_end_matches('.');
    lists::is_domain(host).then(|| host.to_owned())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pasted_addresses_become_site_names() {
        assert_eq!(
            clean_domain(" https://Ads.Example.com/page?x=1 ").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(clean_domain("example.com:443").as_deref(), Some("example.com"));
        assert_eq!(clean_domain("*.example.com.").as_deref(), Some("example.com"));
        assert_eq!(clean_domain("not a site"), None);
        assert_eq!(clean_domain("localhost"), None);
    }

    #[test]
    fn digits_are_grouped() {
        assert_eq!(group_digits(0), "0");
        assert_eq!(group_digits(999), "999");
        assert_eq!(group_digits(12345), "12,345");
        assert_eq!(group_digits(1234567), "1,234,567");
    }
}
