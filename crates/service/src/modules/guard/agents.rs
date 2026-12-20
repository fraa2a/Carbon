//! AI coding agents may read some baits.
//!
//! A coding agent and the commands it runs search the user's files, and would
//! be caught like a thief. A bait open is let through only when all of this
//! holds, and anything unknown means no:
//!
//! - agents are allowed, and so is this one;
//! - the file was only opened or read, never written, deleted or renamed;
//! - the process, or one that started it, is the agent's program: signed by
//!   its publisher and not downloaded without the user's approval, or a
//!   program the user trusts (same path and content);
//! - the mode covers the bait.
//!
//! A bare file name proves nothing: anyone can name a program `claude.exe`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};

use anyhow::Context;
use carbon_proto::{AgentBypassEvent, AgentInfo, AgentMode, AgentsInfo, BaitCategory};
use serde::{Deserialize, Serialize};

use super::provenance::{self, Ancestor, ProcessFacts, Signature};
use crate::modules::baits::{catalog, system::UserEnv};
use crate::system::process::ProcessRef;

const MAX_RECENT: usize = 50;

struct Agent {
    id: &'static str,
    name: &'static str,
    exes: &'static [&'static str],
    /// Organizations whose signature proves the program is this agent. Empty
    /// when the agent ships unsigned: then only the user's trust lets it in.
    publishers: &'static [&'static str],
    /// Usual install places, only to show whether it is on this PC.
    places: &'static [&'static str],
}

const CATALOG: &[Agent] = &[
    Agent {
        id: "claude-code",
        name: "Claude Code",
        exes: &["claude.exe"],
        publishers: &["Anthropic, PBC"],
        places: &[
            r"%USERPROFILE%\.local\bin\claude.exe",
            r"%APPDATA%\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe",
        ],
    },
    Agent {
        id: "codex",
        name: "Codex CLI",
        exes: &["codex.exe"],
        publishers: &["OpenAI OpCo, LLC", "OpenAI, L.L.C."],
        places: &[r"%LOCALAPPDATA%\Programs\OpenAI\Codex\bin\codex.exe", r"%APPDATA%\npm\codex.exe"],
    },
    Agent {
        id: "gemini-cli",
        name: "Gemini CLI",
        exes: &["gemini.exe"],
        publishers: &["Google LLC"],
        places: &[r"%APPDATA%\npm\gemini.exe", r"%LOCALAPPDATA%\Programs\gemini\gemini.exe"],
    },
    Agent {
        id: "cursor",
        name: "Cursor",
        exes: &["cursor.exe"],
        publishers: &["Anysphere, Inc."],
        places: &[r"%LOCALAPPDATA%\Programs\cursor\Cursor.exe", r"%ProgramFiles%\cursor\Cursor.exe"],
    },
    Agent {
        id: "windsurf",
        name: "Windsurf",
        exes: &["windsurf.exe"],
        publishers: &["Exafunction, Inc.", "Cognition AI, Inc."],
        places: &[r"%LOCALAPPDATA%\Programs\Windsurf\Windsurf.exe", r"%ProgramFiles%\Windsurf\Windsurf.exe"],
    },
    Agent {
        id: "opencode",
        name: "OpenCode",
        exes: &["opencode.exe"],
        publishers: &[],
        places: &[r"%USERPROFILE%\.opencode\bin\opencode.exe", r"%APPDATA%\npm\opencode.exe"],
    },
    Agent {
        id: "aider",
        name: "Aider",
        exes: &["aider.exe"],
        publishers: &[],
        places: &[r"%USERPROFILE%\.local\bin\aider.exe"],
    },
    Agent {
        id: "copilot-cli",
        name: "GitHub Copilot CLI",
        exes: &["copilot.exe", "gh.exe"],
        publishers: &["GitHub, Inc."],
        places: &[
            r"%LOCALAPPDATA%\Microsoft\WinGet\Links\copilot.exe",
            r"%APPDATA%\npm\copilot.exe",
            r"%ProgramFiles%\GitHub CLI\gh.exe",
        ],
    },
];

/// What `agents.json` holds.
#[derive(Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Saved under a new name: files from when this was on by default say
    /// `enabled: true` even if the user never chose it.
    #[serde(rename = "allowed")]
    pub enabled: bool,
    pub mode: AgentMode,
    /// Agents not listed are enabled.
    pub agents: BTreeMap<String, bool>,
    /// Newest first.
    pub recent_bypasses: VecDeque<AgentBypassEvent>,
}

impl Default for Config {
    fn default() -> Self {
        Config { enabled: false, mode: AgentMode::Strict, agents: BTreeMap::new(), recent_bypasses: VecDeque::new() }
    }
}

impl Config {
    fn agent_enabled(&self, id: &str) -> bool {
        self.agents.get(id).copied().unwrap_or(true)
    }
}

/// What was read about a process that carries an agent's name.
#[derive(Debug, Clone)]
pub struct Check {
    pub signature: Option<Signature>,
    pub motw: Option<bool>,
    pub cmdline: Option<String>,
}

pub fn inspect(process: &Ancestor) -> Check {
    Check {
        signature: process.path.as_deref().and_then(provenance::signature),
        motw: process.path.as_deref().and_then(provenance::has_motw),
        cmdline: provenance::cmdline(process.process.pid),
    }
}

/// An agent found on this PC.
#[derive(Debug)]
pub struct Detected {
    id: &'static str,
    path: PathBuf,
    signed: Option<bool>,
}

/// Looks for each agent in its usual places. Reads whole programs to check
/// their signatures, so keep it off any lock.
pub fn detect_installed(users: &[UserEnv]) -> Vec<Detected> {
    let program_files = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    CATALOG
        .iter()
        .filter_map(|agent| {
            let path = users.iter().find_map(|user| {
                agent.places.iter().find_map(|place| {
                    let path = PathBuf::from(
                        place
                            .replace("%USERPROFILE%", &user.home.to_string_lossy())
                            .replace("%APPDATA%", &user.roaming.to_string_lossy())
                            .replace("%LOCALAPPDATA%", &user.local.to_string_lossy())
                            .replace("%ProgramFiles%", &program_files),
                    );
                    path.is_file().then_some(path)
                })
            })?;
            let signed = provenance::is_signed(&path);
            Some(Detected { id: agent.id, path, signed })
        })
        .collect()
}

fn named(path: &Path) -> Option<&'static Agent> {
    let name = path.file_name()?.to_str()?;
    CATALOG.iter().find(|a| a.exes.iter().any(|exe| exe.eq_ignore_ascii_case(name)))
}

/// Why this process really is `agent`, or `None` when nothing proves it.
fn verify(agent: &Agent, path: &Path, check: &Check, trusted: &mut dyn FnMut(&Path) -> bool) -> Option<String> {
    // GitHub's `gh` runs aliases and extensions; only its Copilot is an agent.
    let is_gh = path.file_name().is_some_and(|n| n.eq_ignore_ascii_case("gh.exe"));
    if is_gh && !check.cmdline.as_deref().is_some_and(|c| first_argument(c) == Some("copilot")) {
        return None;
    }
    if check.motw != Some(true)
        && let Some(Signature { valid: true, publisher: Some(publisher) }) = &check.signature
        && agent.publishers.contains(&publisher.as_str())
    {
        return Some(format!("signed by {publisher}"));
    }
    trusted(path).then(|| "a program you trust".to_owned())
}

fn first_argument(cmdline: &str) -> Option<&str> {
    let rest = match cmdline.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"')?.1,
        None => cmdline.split_once(' ')?.1,
    };
    rest.split_whitespace().next()
}

/// Whether `bait` may be read in this mode. Strict keeps wallets, browsers,
/// apps and password databases off limits.
fn mode_covers(mode: AgentMode, bait: &str) -> bool {
    match mode {
        AgentMode::Permissive => true,
        AgentMode::Strict => {
            // Filed under Files, but one is a password database and the other a wallet's key.
            !matches!(bait, "keepass" | "recovery-phrase")
                && catalog::find(bait)
                    .is_some_and(|spec| matches!(spec.category, BaitCategory::Files | BaitCategory::Credentials))
        }
    }
}

/// An agent that lets a bait read through.
#[derive(Debug, PartialEq, Eq)]
pub struct Bypass {
    pub agent: &'static str,
    pub reason: String,
}

#[derive(Default)]
pub struct Agents {
    pub config: Config,
    path: PathBuf,
    pub detected: Vec<Detected>,
    /// Checks of running processes: signatures of large programs are slow.
    checks: HashMap<ProcessRef, Check>,
}

impl Agents {
    /// A damaged file turns bypasses off rather than guessing what it said.
    pub fn load(path: PathBuf) -> Self {
        let config = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(anyhow::Error::from),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e.into()),
        };
        let config = config.unwrap_or_else(|e| {
            tracing::error!("cannot read {}, coding agents are not let through: {e:#}", path.display());
            Config::default()
        });
        Agents { config, path, ..Default::default() }
    }

    pub fn save(&self) -> anyhow::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let temp = self.path.with_extension("json.tmp");
        std::fs::write(&temp, serde_json::to_vec_pretty(&self.config)?)?;
        std::fs::rename(&temp, &self.path).with_context(|| format!("cannot write {}", self.path.display()))
    }

    /// False when no agent has this id.
    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        let known = CATALOG.iter().any(|a| a.id == id);
        if known {
            self.config.agents.insert(id.to_owned(), enabled);
        }
        known
    }

    pub fn info(&self) -> AgentsInfo {
        let agents = CATALOG
            .iter()
            .map(|agent| {
                let found = self.detected.iter().find(|d| d.id == agent.id);
                AgentInfo {
                    id: agent.id.into(),
                    name: agent.name.into(),
                    enabled: self.config.agent_enabled(agent.id),
                    detected: found.is_some(),
                    path: found.map(|d| d.path.display().to_string()),
                    signed: found.and_then(|d| d.signed),
                }
            })
            .collect();
        AgentsInfo {
            enabled: self.config.enabled,
            mode: self.config.mode,
            agents,
            recent_bypasses: self.config.recent_bypasses.iter().cloned().collect(),
        }
    }

    fn check(&mut self, process: &Ancestor, inspect: &mut dyn FnMut(&Ancestor) -> Check) -> Check {
        if self.checks.len() > 256 {
            self.checks.clear();
        }
        self.checks.entry(process.process).or_insert_with(|| inspect(process)).clone()
    }

    /// Whether the open of `bait` by this process is let through.
    pub fn evaluate_bypass(
        &mut self,
        facts: &ProcessFacts,
        bait: &str,
        is_write_or_delete: bool,
        inspect: &mut dyn FnMut(&Ancestor) -> Check,
        trusted: &mut dyn FnMut(&Path) -> bool,
    ) -> Option<Bypass> {
        if !self.config.enabled || is_write_or_delete || !mode_covers(self.config.mode, bait) {
            return None;
        }
        let own = Ancestor { process: facts.process, path: facts.path.clone() };
        for process in std::iter::once(&own).chain(&facts.ancestry) {
            let Some(path) = &process.path else { continue };
            let Some(agent) = named(path).filter(|a| self.config.agent_enabled(a.id)) else { continue };
            let check = self.check(process, inspect);
            if let Some(reason) = verify(agent, path, &check, trusted) {
                return Some(Bypass { agent: agent.name, reason });
            }
        }
        None
    }

    /// Whether this process is a coding agent itself, enabled or not.
    pub fn is_agent(
        &mut self,
        process: &Ancestor,
        inspect: &mut dyn FnMut(&Ancestor) -> Check,
        trusted: &mut dyn FnMut(&Path) -> bool,
    ) -> bool {
        let Some(path) = &process.path else { return false };
        let Some(agent) = named(path) else { return false };
        let check = self.check(process, inspect);
        verify(agent, path, &check, trusted).is_some()
    }

    pub fn record(&mut self, event: AgentBypassEvent) {
        self.config.recent_bypasses.push_front(event);
        self.config.recent_bypasses.truncate(MAX_RECENT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLAUDE: &str = r"C:\Users\x\.local\bin\claude.exe";

    fn process(pid: u32, path: &str) -> Ancestor {
        Ancestor { process: ProcessRef { pid, started: 1 }, path: Some(path.into()) }
    }

    /// `cat.exe` started by the program at `root`.
    fn facts(root: &str) -> ProcessFacts {
        let child = process(20, r"C:\Program Files\Git\usr\bin\cat.exe");
        ProcessFacts {
            process: child.process,
            path: child.path,
            sha256: None,
            signed: None,
            motw: None,
            cmdline: None,
            parent_process: Some(root.into()),
            ancestry: vec![process(10, root)],
        }
    }

    fn signed_by(publisher: &str) -> Check {
        let signature = Signature { valid: true, publisher: Some(publisher.into()) };
        Check { signature: Some(signature), motw: Some(false), cmdline: None }
    }

    fn evaluate(agents: &mut Agents, root: &str, bait: &str, write: bool, check: Check, trusted: bool) -> bool {
        agents.checks.clear();
        agents
            .evaluate_bypass(&facts(root), bait, write, &mut |_| check.clone(), &mut |_| trusted)
            .is_some()
    }

    fn reads(agents: &mut Agents, bait: &str) -> bool {
        evaluate(agents, CLAUDE, bait, false, signed_by("Anthropic, PBC"), false)
    }

    fn allowing() -> Agents {
        Agents { config: Config { enabled: true, ..Config::default() }, ..Agents::default() }
    }

    #[test]
    fn a_verified_agent_may_only_read() {
        let mut agents = allowing();
        assert!(reads(&mut agents, "ssh-key"));
        let check = signed_by("Anthropic, PBC");
        assert!(!evaluate(&mut agents, CLAUDE, "ssh-key", true, check, true));
    }

    #[test]
    fn switches_turn_the_bypass_off() {
        let mut agents = allowing();
        assert!(agents.set_enabled("claude-code", false));
        assert!(!reads(&mut agents, "ssh-key"));
        assert!(agents.set_enabled("claude-code", true));
        agents.config.enabled = false;
        assert!(!reads(&mut agents, "ssh-key"));
        assert!(!agents.set_enabled("nope", true));
    }

    #[test]
    fn a_name_alone_proves_nothing() {
        let mut agents = allowing();
        let unsigned = Check { signature: Some(Signature::default()), motw: Some(false), cmdline: None };
        let mut check = |check: Check, trusted| evaluate(&mut agents, CLAUDE, "ssh-key", false, check, trusted);
        assert!(!check(unsigned.clone(), false));
        assert!(check(unsigned, true));
        // Another publisher's signed program renamed to claude.exe.
        assert!(!check(signed_by("OpenJS Foundation"), false));
        assert!(!check(Check { motw: Some(true), ..signed_by("Anthropic, PBC") }, false));
    }

    #[test]
    fn gh_counts_only_while_running_copilot() {
        let mut agents = allowing();
        let mut run = |cmdline: &str| {
            let check = Check { cmdline: Some(cmdline.into()), ..signed_by("GitHub, Inc.") };
            evaluate(&mut agents, r"C:\x\gh.exe", "ssh-key", false, check, false)
        };
        assert!(run(r#""C:\Program Files\GitHub CLI\gh.exe" copilot"#));
        assert!(run("gh copilot suggest"));
        assert!(!run("gh extension exec copilot"));
        assert!(!run("gh"));
    }

    #[test]
    fn strict_keeps_wallets_browsers_and_apps_off_limits() {
        let mut agents = allowing();
        for bait in ["password-list", "aws-keys", "git-credentials", "ssh-key"] {
            assert!(reads(&mut agents, bait), "{bait}");
        }
        let closed = ["metamask", "opera-profile", "discord", "telegram", "keepass", "recovery-phrase", "unknown"];
        for bait in closed {
            assert!(!reads(&mut agents, bait), "{bait}");
        }
        agents.config.mode = AgentMode::Permissive;
        for bait in closed {
            assert!(reads(&mut agents, bait), "{bait}");
        }
    }

    #[test]
    fn nothing_is_let_through_until_the_user_says_so() {
        let path = std::env::temp_dir().join(format!("carbon-agents-test-{}.json", std::process::id()));
        for old in ["{", r#"{"enabled":true}"#] {
            std::fs::write(&path, old).unwrap();
            assert!(!Agents::load(path.clone()).config.enabled, "{old}");
        }
        let mut agents = allowing();
        agents.path = path.clone();
        agents.save().unwrap();
        assert!(Agents::load(path.clone()).config.enabled);
        std::fs::remove_file(&path).unwrap();
        assert!(!Agents::load(path).config.enabled);
    }
}
