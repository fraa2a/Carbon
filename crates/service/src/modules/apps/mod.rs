//! Apps: which programs use the network, and the ones the user cut off.
//!
//! Every few seconds it reads Windows' connection and UDP port tables, names each remote
//! address from the sites NetShield looked up, and tells the front ends when
//! the picture changed. A block is a persistent firewall filter on the
//! program's file, like the guard's, so it holds across reboots.

mod table;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use carbon_proto::{AppInfo, Event, ModuleState, Outcome, ProtoError, Request, Response};
use serde::{Deserialize, Serialize};

use super::{Module, ModuleContext, Reply};
use crate::logging;
use crate::system::{firewall, process};
use table::Kind;

const POLL: Duration = Duration::from_secs(3);
/// The same while no window is open to show it.
const HIDDEN_POLL: Duration = Duration::from_secs(60);
/// Hosts remembered per program.
const HOSTS_KEPT: usize = 8;
/// Programs sent to the front ends. The busiest and most recent come first.
const APPS_SENT: usize = 150;
const FILTER_LABEL: &str = "Carbon: cut off by you";

#[derive(Default)]
pub struct Apps {
    shared: Arc<Shared>,
}

#[derive(Default)]
struct Shared {
    inner: Mutex<Option<Inner>>,
    rule_writer: Mutex<()>,
}

struct Inner {
    context: ModuleContext,
    /// Keyed by the lowercased path ("" for Windows' kernel).
    seen: HashMap<String, Seen>,
    rules: Rules,
    /// Why a rule could not be applied, by lowercased path.
    notes: HashMap<String, String>,
    /// The last list sent, so an unchanged one is not sent again.
    sent: Vec<AppInfo>,
    error: Option<String>,
}

struct Seen {
    path: String,
    connections: u32,
    listening: bool,
    /// A set, so a port open on both IPv4 and IPv6 counts once.
    udp_ports: BTreeSet<u16>,
    hosts: VecDeque<String>,
    last_seen: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Rules {
    blocked: BTreeMap<String, Rule>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Rule {
    path: String,
    filter_ids: Vec<u64>,
}

fn rules_path() -> PathBuf {
    logging::data_dir().join("apps.json")
}

impl Rules {
    fn load() -> anyhow::Result<Self> {
        match std::fs::read_to_string(rules_path()) {
            Ok(text) => serde_json::from_str(&text).context("apps.json is damaged"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Rules::default()),
            Err(e) => Err(e).context("cannot read apps.json"),
        }
    }

    fn save(&self) -> anyhow::Result<()> {
        let path = rules_path();
        std::fs::create_dir_all(path.parent().context("no data folder")?)?;
        let staging = path.with_extension("part");
        let file = std::fs::File::create(&staging)?;
        serde_json::to_writer(&file, self)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(staging, path).context("cannot save apps.json")
    }
}

impl Module for Apps {
    fn id(&self) -> &'static str {
        "apps"
    }

    fn name(&self) -> &'static str {
        "App rules"
    }

    fn start(&self, context: ModuleContext) -> anyhow::Result<()> {
        let rules = Rules::load()?;
        let mut viewers = context.viewers.subscribe();
        *self.shared.inner.lock().expect("apps lock") = Some(Inner {
            context,
            seen: HashMap::new(),
            rules,
            notes: HashMap::new(),
            sent: Vec::new(),
            error: None,
        });
        let shared = self.shared.clone();
        tokio::spawn(async move {
            loop {
                let snapshot = tokio::task::spawn_blocking(look).await.unwrap_or_else(|e| Err(anyhow::anyhow!("{e}")));
                shared.update(snapshot);
                let wait = if *viewers.borrow_and_update() > 0 { POLL } else { HIDDEN_POLL };
                // A window that opens gets a fresh look at once.
                let _ = tokio::time::timeout(wait, viewers.changed()).await;
            }
        });
        Ok(())
    }

    fn health(&self) -> ModuleState {
        let inner = self.shared.inner.lock().expect("apps lock");
        match inner.as_ref() {
            None => ModuleState::Stopped,
            Some(Inner { error: Some(e), .. }) => ModuleState::Failed { reason: e.clone() },
            Some(_) => ModuleState::Running,
        }
    }

    fn summary(&self) -> Option<String> {
        let inner = self.shared.inner.lock().expect("apps lock");
        let inner = inner.as_ref()?;
        let online = inner.seen.values().filter(|s| s.connections > 0).count();
        let blocked = inner.rules.blocked.len();
        let online = match online {
            1 => "1 app online".to_owned(),
            n => format!("{n} apps online"),
        };
        Some(match blocked {
            0 => online,
            n => format!("{online}, {n} cut off"),
        })
    }

    fn handle(&self, request: &Request) -> Option<Reply> {
        let shared = self.shared.clone();
        let reply: Reply = match request.clone() {
            Request::ListApps => Box::pin(async move {
                let apps = shared.with(list).unwrap_or_default();
                Outcome::Ok(Response::Apps { apps })
            }),
            Request::SetAppBlocked { path, blocked } => Box::pin(async move {
                tokio::task::spawn_blocking(move || shared.set_blocked(&path, blocked))
                    .await
                    .unwrap_or_else(|e| Outcome::Error(ProtoError::Internal(e.to_string())))
            }),
            _ => return None,
        };
        Some(reply)
    }
}

/// One look at the connection table: (program path, socket kind).
type Snapshot = anyhow::Result<Vec<(Option<PathBuf>, Kind)>>;

fn look() -> Snapshot {
    let sockets = table::sockets()?;
    let mut paths: HashMap<u32, Option<PathBuf>> = HashMap::new();
    Ok(sockets
        .into_iter()
        .map(|socket| {
            let path = paths.entry(socket.pid).or_insert_with(|| process::image_path(socket.pid)).clone();
            (path, socket.kind)
        })
        .collect())
}

impl Shared {
    fn with<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> Option<T> {
        self.inner.lock().expect("apps lock").as_mut().map(f)
    }

    fn update(&self, snapshot: Snapshot) {
        let changed = self.with(|inner| {
            let had_error = inner.error.is_some();
            match snapshot {
                Ok(sockets) => {
                    inner.error = None;
                    inner.take_in(sockets);
                }
                Err(e) => {
                    tracing::error!("cannot read the connections: {e:#}");
                    inner.error = Some("Carbon cannot see which apps use the network.".into());
                }
            }
            let apps = list(inner);
            let changed = apps != inner.sent || had_error != inner.error.is_some();
            if changed {
                inner.sent = apps.clone();
                let _ = inner.context.events.send(Event::AppsChanged { apps });
            }
            changed.then(|| inner.context.status.clone())
        });
        // After the lock is released: the status asks this module for its summary.
        if let Some(Some(status)) = changed {
            status.publish_if_changed();
        }
    }

    fn set_blocked(&self, path: &str, blocked: bool) -> Outcome {
        let _writer = self.rule_writer.lock().expect("rule writer");
        let key = path.to_lowercase();
        if self.with(|_| ()).is_none() {
            return Outcome::Error(ProtoError::Internal("App rules are not running".into()));
        }
        if path.is_empty() || !Path::new(path).is_absolute() {
            return Outcome::Error(ProtoError::Invalid(format!("`{path}` is not a program path")));
        }
        if blocked && is_carbon(path) {
            return Outcome::Error(ProtoError::Invalid("Carbon looks up sites for every app, so it cannot be cut off".into()));
        }
        let existing = self.with(|inner| inner.rules.blocked.get(&key).map(|r| r.filter_ids.clone())).flatten();

        // Firewall calls run without the lock: they can take a moment.
        let creating = blocked && existing.is_none();
        let result = match (blocked, existing) {
            (true, Some(_)) | (false, None) => Ok(None),
            (true, None) => firewall::block(Path::new(path), FILTER_LABEL).map(Some),
            (false, Some(ids)) => firewall::unblock(&ids).map(|()| None),
        };

        let outcome = self.with(|inner| {
            let mut error = result.as_ref().err().map(|e| format!("Could not change rule: {e:#}"));
            inner.notes.remove(&key);
            match result {
                Ok(Some(filter_ids)) => {
                    inner.rules.blocked.insert(key.clone(), Rule { path: path.to_owned(), filter_ids });
                    inner.notes.remove(&key);
                }
                Ok(None) if !blocked => {
                    inner.rules.blocked.remove(&key);
                    inner.notes.remove(&key);
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::error!(path, "cannot change the app rule: {e:#}");
                    inner.notes.insert(key.clone(), format!("Carbon could not change its internet: {e:#}."));
                }
            }
            if error.is_none() && let Err(e) = inner.rules.save() {
                // Undo an unrecorded new filter, but never invent unlocked
                // access when the rollback itself could not be verified.
                if creating && let Some(rule) = inner.rules.blocked.get(&key)
                    && firewall::unblock(&rule.filter_ids).is_ok() {
                    inner.rules.blocked.remove(&key);
                }
                let message = format!("Could not save this app rule. Verify it and retry: {e:#}");
                inner.notes.insert(key.clone(), message.clone());
                error = Some(message);
            }
            let apps = list(inner);
            inner.sent = apps.clone();
            let _ = inner.context.events.send(Event::AppsChanged { apps: apps.clone() });
            let reply = match error {
                Some(e) => Outcome::Error(ProtoError::Internal(e)),
                None => Outcome::Ok(Response::Apps { apps }),
            };
            (reply, inner.context.status.clone())
        });
        match outcome {
            Some((outcome, status)) => {
                status.publish_if_changed();
                outcome
            }
            None => Outcome::Error(ProtoError::Internal("the apps module is not running".into())),
        }
    }
}

impl Inner {
    fn take_in(&mut self, sockets: Vec<(Option<PathBuf>, Kind)>) {
        let names = &self.context.dns_names;
        let name_of = |remote: IpAddr| names.name_of(&remote).unwrap_or_else(|| remote.to_string());
        aggregate(&mut self.seen, sockets, unix_now(), name_of);
    }
}

/// Replaces the live counts in `seen` with what `sockets` shows now.
fn aggregate(
    seen: &mut HashMap<String, Seen>,
    sockets: Vec<(Option<PathBuf>, Kind)>,
    now: u64,
    name_of: impl Fn(IpAddr) -> String,
) {
    for entry in seen.values_mut() {
        entry.connections = 0;
        entry.listening = false;
        entry.udp_ports.clear();
    }
    for (path, kind) in sockets {
        let path = path.map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let entry = seen.entry(path.to_lowercase()).or_insert_with(|| Seen {
            path,
            connections: 0,
            listening: false,
            udp_ports: BTreeSet::new(),
            hosts: VecDeque::new(),
            last_seen: now,
        });
        match kind {
            Kind::Listening => entry.listening = true,
            Kind::Udp { port } => {
                entry.udp_ports.insert(port);
            }
            Kind::Connected { remote } => {
                entry.connections += 1;
                entry.last_seen = now;
                let host = name_of(remote);
                entry.hosts.retain(|h| h != &host);
                entry.hosts.push_front(host);
                entry.hosts.truncate(HOSTS_KEPT);
            }
        }
    }
}

fn list(inner: &mut Inner) -> Vec<AppInfo> {
    let windows_dir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase() + "\\";
    let mut apps: Vec<AppInfo> = inner
        .seen
        .iter()
        .map(|(key, seen)| AppInfo {
            udp_ports: seen.udp_ports.len() as u32,
            path: seen.path.clone(),
            name: display_name(&seen.path),
            connections: seen.connections,
            hosts: seen.hosts.iter().cloned().collect(),
            listening: seen.listening,
            windows: key.is_empty() || key.starts_with(&windows_dir),
            blocked: inner.rules.blocked.contains_key(key),
            can_block: !seen.path.is_empty() && !is_carbon(&seen.path),
            last_seen: seen.last_seen,
            note: inner.notes.get(key).cloned(),
        })
        .collect();
    // Blocked programs that have not tried to connect since the service started.
    for (key, rule) in &inner.rules.blocked {
        if !inner.seen.contains_key(key) {
            apps.push(AppInfo {
                udp_ports: 0,
                path: rule.path.clone(),
                name: display_name(&rule.path),
                connections: 0,
                hosts: Vec::new(),
                listening: false,
                windows: key.starts_with(&windows_dir),
                blocked: true,
                can_block: true,
                last_seen: 0,
                note: inner.notes.get(key).cloned(),
            });
        }
    }
    apps.sort_by(|a, b| {
        b.connections
            .cmp(&a.connections)
            .then(b.last_seen.cmp(&a.last_seen))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    // Rules must always remain available, even on a busy machine.
    let mut remaining = APPS_SENT;
    apps.retain(|app| {
        if app.blocked { return true; }
        if remaining == 0 { return false; }
        remaining -= 1;
        true
    });
    apps
}

fn display_name(path: &str) -> String {
    if path.is_empty() {
        return "Windows system".to_owned();
    }
    Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.to_owned())
}

/// The service itself: cutting it off would take DNS away from every app.
fn is_carbon(path: &str) -> bool {
    std::env::current_exe().is_ok_and(|own| own.to_string_lossy().eq_ignore_ascii_case(path))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// For uninstalling: lifts every block the user set.
pub fn remove_all_rules() -> anyhow::Result<usize> {
    let mut rules = Rules::load()?;
    let lifted = rules.blocked.len();
    for rule in rules.blocked.values() {
        firewall::unblock(&rule.filter_ids)?;
    }
    rules.blocked.clear();
    rules.save()?;
    Ok(lifted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_udp_ports_per_program() {
        let game = Some(PathBuf::from(r"C:\Games\game.exe"));
        let udp = |port| (game.clone(), Kind::Udp { port });
        let remote = IpAddr::from([1, 1, 1, 1]);
        let mut seen = HashMap::new();
        let name = |ip: IpAddr| ip.to_string();

        aggregate(&mut seen, vec![udp(5000), udp(5000), udp(5001), (None, Kind::Connected { remote })], 10, name);
        let entry = &seen[r"c:\games\game.exe"];
        assert_eq!((entry.udp_ports.len(), entry.connections, entry.listening), (2, 0, false));
        assert_eq!((seen[""].udp_ports.len(), seen[""].connections), (0, 1));

        aggregate(&mut seen, Vec::new(), 20, name);
        assert!(seen[r"c:\games\game.exe"].udp_ports.is_empty());
    }
}
