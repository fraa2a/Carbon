//! What this PC looks like: its user profiles, their folders, and which apps
//! they have. Baits decide where to go from this alone.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};

const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const SHELL_FOLDERS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";

/// For development: plant into this folder, as a single pretend user,
/// instead of real profiles.
pub const SANDBOX_ENV: &str = "CARBON_BAIT_ROOT";

/// One Windows user profile, as baits see it.
#[derive(Debug, Clone)]
pub struct UserEnv {
    /// Security id, e.g. `S-1-5-21-...-1001`. Stable even if the user is renamed.
    pub sid: String,
    pub name: String,
    pub home: PathBuf,
    pub roaming: PathBuf,
    pub local: PathBuf,
    pub desktop: Folder,
    pub documents: Folder,
    apps: InstalledApps,
}

/// A folder baits may use, or why they may not.
#[derive(Debug, Clone)]
pub enum Folder {
    Usable(PathBuf),
    Unusable(String),
}

impl UserEnv {
    /// True when a program counts as installed for this user: its uninstall
    /// entry contains one of `names` (machine-wide or this user's), or one of
    /// `exes` exists. Exe checks matter because baits create data folders but
    /// never executables, so an exe is proof of a real install.
    pub fn has_app(&self, names: &[&str], exes: &[PathBuf]) -> bool {
        names.iter().any(|n| self.apps.contains(n)) || exes.iter().any(|p| p.is_file())
    }
}

/// Every user profile baits should cover.
pub fn users() -> anyhow::Result<Vec<UserEnv>> {
    if let Some(root) = std::env::var_os(SANDBOX_ENV) {
        return Ok(vec![sandbox_user(PathBuf::from(root))]);
    }
    let machine_apps = InstalledApps::machine();

    // Run as a normal user (development), only that user's profile can be
    // written. As SYSTEM (the real service), cover every profile.
    let current_home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    let running_as_system = current_home
        .as_deref()
        .is_some_and(|h| h.to_string_lossy().to_lowercase().contains("systemprofile"));

    let mut users = Vec::new();
    let list = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(PROFILE_LIST, KEY_READ)?;
    for sid in list.enum_keys().filter_map(Result::ok) {
        // S-1-5-21 are real accounts; the rest are SYSTEM and service accounts.
        if !sid.starts_with("S-1-5-21-") {
            continue;
        }
        let Ok(key) = list.open_subkey_with_flags(&sid, KEY_READ) else { continue };
        let Ok(raw_home) = key.get_value::<String, _>("ProfileImagePath") else { continue };
        let home = PathBuf::from(expand_env(&raw_home, None));
        if !home.is_dir() {
            continue;
        }
        if !running_as_system && Some(&home) != current_home.as_ref() {
            continue;
        }
        users.push(build_user(sid, home, &machine_apps));
    }
    Ok(users)
}

fn build_user(sid: String, home: PathBuf, machine_apps: &InstalledApps) -> UserEnv {
    let name = home
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| sid.clone());
    // The user's own registry is only readable while they are signed in.
    let hive = RegKey::predef(HKEY_USERS).open_subkey_with_flags(&sid, KEY_READ).ok();

    let mut apps = machine_apps.clone();
    if let Some(hive) = &hive {
        apps.add_from(hive, UNINSTALL, 0);
    }
    let shell = hive.as_ref().and_then(|h| h.open_subkey_with_flags(SHELL_FOLDERS, KEY_READ).ok());
    let desktop = known_folder(shell.as_ref(), "Desktop", &home);
    let documents = known_folder(shell.as_ref(), "Personal", &home);

    UserEnv {
        sid,
        name,
        roaming: home.join(r"AppData\Roaming"),
        local: home.join(r"AppData\Local"),
        desktop,
        documents,
        home,
        apps,
    }
}

fn sandbox_user(root: PathBuf) -> UserEnv {
    UserEnv {
        sid: "S-1-5-21-sandbox".into(),
        name: "sandbox".into(),
        roaming: root.join(r"AppData\Roaming"),
        local: root.join(r"AppData\Local"),
        desktop: Folder::Usable(root.join("Desktop")),
        documents: Folder::Usable(root.join("Documents")),
        home: root,
        apps: InstalledApps::machine(),
    }
}

/// Reads a redirected folder (Desktop, Documents). A folder synced to the
/// cloud is refused: baits there would be uploaded, and the sync client
/// reads every file.
fn known_folder(shell: Option<&RegKey>, value: &str, home: &Path) -> Folder {
    let default = home.join(if value == "Personal" { "Documents" } else { value });
    let path = shell
        .and_then(|k| k.get_value::<String, _>(value).ok())
        .map(|raw| PathBuf::from(expand_env(&raw, Some(home))))
        .unwrap_or(default);
    let lowered = path.to_string_lossy().to_lowercase();
    if ["onedrive", "dropbox", "google drive", "icloud"].iter().any(|s| lowered.contains(s)) {
        return Folder::Unusable("This folder syncs to the cloud".into());
    }
    Folder::Usable(path)
}

/// Expands `%USERPROFILE%` (to `home` when given) and `%SystemDrive%`, the
/// only variables these registry values use in practice.
fn expand_env(raw: &str, home: Option<&Path>) -> String {
    let mut out = raw.to_owned();
    if let Some(home) = home {
        out = replace_ignore_case(&out, "%USERPROFILE%", &home.to_string_lossy());
    }
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    replace_ignore_case(&out, "%SystemDrive%", &drive)
}

fn replace_ignore_case(text: &str, pattern: &str, with: &str) -> String {
    match text.to_lowercase().find(&pattern.to_lowercase()) {
        Some(at) => format!("{}{}{}", &text[..at], with, &text[at + pattern.len()..]),
        None => text.to_owned(),
    }
}

/// Lowercased display names from uninstall entries.
#[derive(Debug, Clone, Default)]
struct InstalledApps(HashSet<String>);

impl InstalledApps {
    fn machine() -> Self {
        let mut apps = InstalledApps::default();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        apps.add_from(&hklm, UNINSTALL, KEY_WOW64_64KEY);
        apps.add_from(&hklm, UNINSTALL, KEY_WOW64_32KEY);
        apps
    }

    fn add_from(&mut self, root: &RegKey, path: &str, view: u32) {
        let Ok(list) = root.open_subkey_with_flags(path, KEY_READ | view) else { return };
        for name in list.enum_keys().filter_map(Result::ok) {
            if let Ok(entry) = list.open_subkey_with_flags(&name, KEY_READ | view)
                && let Ok(display) = entry.get_value::<String, _>("DisplayName")
            {
                self.0.insert(display.to_lowercase());
            }
        }
    }

    /// True when any installed program's name contains `needle`.
    fn contains(&self, needle: &str) -> bool {
        let needle = needle.to_lowercase();
        self.0.iter().any(|name| name.contains(&needle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_profile_variables_case_insensitively() {
        let home = Path::new(r"C:\Users\ann");
        assert_eq!(expand_env(r"%userprofile%\Desktop", Some(home)), r"C:\Users\ann\Desktop");
    }
}
