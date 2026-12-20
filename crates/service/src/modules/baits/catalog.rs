//! Every bait Carbon knows: where it goes, when it belongs on a PC, and what
//! goes inside. Adding a bait means adding one entry to [`all`].

use std::path::{Path, PathBuf};

use carbon_proto::BaitCategory;

use super::fake;
use super::system::{Folder, UserEnv};

pub struct BaitSpec {
    pub id: &'static str,
    pub title: &'static str,
    pub blurb: &'static str,
    pub category: BaitCategory,
    /// Planted without asking. Off for baits that sit next to real data.
    pub default_on: bool,
    pub warning: Option<&'static str>,
    pub how: How,
}

/// How a bait decides where it goes and what it writes.
pub enum How {
    Custom {
        /// `Ok` when the bait belongs on this user's PC, otherwise why not.
        fits: fn(&UserEnv) -> Result<(), String>,
        /// The files to write. Only called after `fits` passed.
        build: fn(&UserEnv) -> anyhow::Result<Vec<PlannedFile>>,
    },
    /// A fake, extra profile folder where a Chromium browser keeps its own,
    /// whether the browser is installed or not. The browser only opens
    /// profiles listed in its Local State, so it never opens this one, today
    /// or if it is installed later; stealers walk every folder.
    ChromiumProfile {
        /// Where the browser keeps its profiles.
        profiles: fn(&UserEnv) -> PathBuf,
    },
}

pub struct PlannedFile {
    pub path: PathBuf,
    pub content: Vec<u8>,
}

impl BaitSpec {
    /// `Ok` when the bait belongs on this user's PC, otherwise why not.
    /// Checked on every health check: a bait that stops fitting is removed.
    pub fn fits(&self, user: &UserEnv) -> Result<(), String> {
        match &self.how {
            How::Custom { fits, .. } => fits(user),
            How::ChromiumProfile { .. } => Ok(()),
        }
    }

    /// The files to write. Only called after `fits` passed.
    pub fn build(&self, user: &UserEnv) -> anyhow::Result<Vec<PlannedFile>> {
        match &self.how {
            How::Custom { build, .. } => build(user),
            How::ChromiumProfile { profiles } => {
                let profile = free_profile_dir(&profiles(user));
                let name = profile.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                Ok(vec![
                    file(profile.join("Login Data"), fake::chromium_login_data()?),
                    file(profile.join("Web Data"), fake::chromium_web_data()?),
                    file(profile.join("Preferences"), fake::chromium_preferences(&name)),
                ])
            }
        }
    }
}

pub fn find(id: &str) -> Option<&'static BaitSpec> {
    all().iter().find(|spec| spec.id == id)
}

pub fn all() -> &'static [BaitSpec] {
    use BaitCategory::*;
    static CATALOG: &[BaitSpec] = &[
        // ---- Files a thief greps for ------------------------------------
        BaitSpec {
            id: "password-list",
            title: "Password list",
            blurb: "A password list on the Desktop, the first place thieves look.",
            category: Files,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| usable(&u.desktop).map(|_| ()),
                build: |u| {
                    let name = fake::pick(&["passwords.txt", "password list.txt", "Passwords.txt"]);
                    Ok(vec![file(folder(&u.desktop)?.join(name), fake::password_list())])
                },
            },
        },
        BaitSpec {
            id: "passwords-home",
            title: "Passwords in your folder",
            blurb: "Simple stealers grab every text file in your user folder.",
            category: Files,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |_| Ok(()),
                build: |u| {
                    let name = fake::pick(&["logins.txt", "accounts.txt"]);
                    Ok(vec![file(u.home.join(name), fake::password_list())])
                },
            },
        },
        BaitSpec {
            id: "passwords-documents",
            title: "Passwords in Documents",
            blurb: "Stealers copy any file with \"password\" or \"login\" in its name.",
            category: Files,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| usable(&u.documents).map(|_| ()),
                build: |u| {
                    let name = fake::pick(&["password.txt", "my passwords.txt"]);
                    Ok(vec![file(folder(&u.documents)?.join(name), fake::password_list())])
                },
            },
        },
        BaitSpec {
            id: "recovery-phrase",
            title: "Recovery phrase",
            blurb: "Crypto thieves search your files for wallet recovery words.",
            category: Files,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| usable(&u.documents).map(|_| ()),
                build: |u| {
                    let name = fake::pick(&["seed phrase.txt", "wallet recovery.txt"]);
                    Ok(vec![file(folder(&u.documents)?.join(name), fake::recovery_phrase())])
                },
            },
        },
        BaitSpec {
            id: "backup-codes",
            title: "2FA backup codes",
            blurb: "Backup codes get past two-factor login, so stealers take them.",
            category: Files,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| usable(&u.documents).map(|_| ()),
                build: |u| {
                    Ok(vec![file(folder(&u.documents)?.join("Backup-codes-google.txt"), fake::backup_codes())])
                },
            },
        },
        BaitSpec {
            id: "keepass",
            title: "KeePass database",
            blurb: "Thieves copy password databases and try to crack them later.",
            category: Files,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| {
                    usable(&u.documents)?;
                    absent(u, &["KeePass"], &[], "KeePass")
                },
                build: |u| Ok(vec![file(folder(&u.documents)?.join("Passwords.kdbx"), fake::keepass_database())]),
            },
        },
        // ---- Browsers ----------------------------------------------------
        chromium("chrome-profile", "Chrome profile", |u| CHROME.user_data(u)),
        chromium("edge-profile", "Edge profile", |u| EDGE.user_data(u)),
        chromium("brave-profile", "Brave profile", |u| BRAVE.user_data(u)),
        chromium("vivaldi-profile", "Vivaldi profile", |u| u.local.join(r"Vivaldi\User Data")),
        chromium("yandex-profile", "Yandex profile", |u| u.local.join(r"Yandex\YandexBrowser\User Data")),
        chromium(OPERA, "Opera profile", |u| u.roaming.join(r"Opera Software\Opera Stable")),
        BaitSpec {
            id: "firefox-profile",
            title: "Firefox profile",
            blurb: "An extra profile with fake saved logins. Thieves copy every profile, Firefox never opens this one.",
            category: Browsers,
            default_on: true,
            warning: None,
            how: How::Custom {
                // Without an entry in profiles.ini, Firefox never opens the
                // folder, now or if it is installed later.
                fits: |_| Ok(()),
                build: |u| {
                    let name = format!("{}.default-release-1", fake::chars(8, b"abcdefghijklmnopqrstuvwxyz0123456789"));
                    let dir = u.roaming.join(r"Mozilla\Firefox\Profiles").join(name);
                    Ok(vec![
                        file(dir.join("logins.json"), fake::firefox_logins()),
                        file(dir.join("key4.db"), fake::firefox_key4()?),
                    ])
                },
            },
        },
        BaitSpec {
            id: "metamask",
            title: "MetaMask wallet",
            blurb: "The wallet thieves want most, in a fake browser profile of its own.",
            category: Wallets,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |_| Ok(()),
                build: |u| {
                    let profile = free_profile_dir(&metamask_user_data(u));
                    let store = profile.join(r"Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn");
                    Ok(vec![
                        file(profile.join("Preferences"), fake::chromium_preferences("Crypto")),
                        file(store.join("000003.log"), fake::leveldb_log(&[("data", &fake::metamask_vault())])),
                    ])
                },
            },
        },
        // ---- Wallet apps you do not have ---------------------------------
        BaitSpec {
            id: "exodus",
            title: "Exodus wallet",
            blurb: "Fake wallet files where Exodus keeps its own.",
            category: Wallets,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| absent(u, &["Exodus"], &[u.local.join(r"exodus\Exodus.exe")], "Exodus"),
                build: |u| {
                    let dir = u.roaming.join(r"Exodus\exodus.wallet");
                    Ok(vec![
                        file(dir.join("seed.seco"), fake::exodus_seco()),
                        file(dir.join("info.seco"), fake::exodus_seco()),
                        file(dir.join("passphrase.json"), format!("{{\"passphrase\":\"{}\"}}", fake::b64(24))),
                    ])
                },
            },
        },
        BaitSpec {
            id: "electrum",
            title: "Electrum wallet",
            blurb: "A fake wallet file where Electrum keeps its own.",
            category: Wallets,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| absent(u, &["Electrum"], &[], "Electrum"),
                build: |u| Ok(vec![file(u.roaming.join(r"Electrum\wallets\default_wallet"), fake::electrum_wallet())]),
            },
        },
        BaitSpec {
            id: "atomic",
            title: "Atomic wallet",
            blurb: "Fake wallet files where Atomic Wallet keeps its own.",
            category: Wallets,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| {
                    absent(u, &["Atomic Wallet"], &[u.local.join(r"Programs\atomic\Atomic Wallet.exe")], "Atomic Wallet")
                },
                build: |u| {
                    Ok(vec![file(
                        u.roaming.join(r"atomic\Local Storage\leveldb\000003.log"),
                        fake::leveldb_log(&[("_file://\u{0}\u{1}general_mnemonic", &fake::b64(180))]),
                    )])
                },
            },
        },
        // ---- Apps you do not have ----------------------------------------
        BaitSpec {
            id: "discord",
            title: "Discord login",
            blurb: "Token grabbers steal Discord logins from this folder.",
            category: Apps,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| absent(u, &["Discord"], &[u.local.join(r"Discord\Update.exe")], "Discord"),
                build: |u| {
                    let token = format!("\"{}\"", fake::discord_token());
                    Ok(vec![file(
                        u.roaming.join(r"discord\Local Storage\leveldb\000003.log"),
                        fake::leveldb_log(&[("_https://discord.com\u{0}\u{1}token", &token)]),
                    )])
                },
            },
        },
        BaitSpec {
            id: "telegram",
            title: "Telegram session",
            blurb: "A copied Telegram folder lets a thief into your account.",
            category: Apps,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| {
                    absent(u, &["Telegram Desktop"], &[u.roaming.join(r"Telegram Desktop\Telegram.exe")], "Telegram")
                },
                build: |u| {
                    let tdata = u.roaming.join(r"Telegram Desktop\tdata");
                    let tdf = |len: usize| [b"TDF$".as_slice(), &fake::bytes(len)].concat();
                    Ok(vec![
                        file(tdata.join("key_datas"), tdf(380)),
                        file(tdata.join("D877F783D5D3EF8Cs"), tdf(1024)),
                        file(tdata.join(r"D877F783D5D3EF8C\maps"), tdf(512)),
                    ])
                },
            },
        },
        BaitSpec {
            id: "filezilla",
            title: "FileZilla servers",
            blurb: "FileZilla keeps saved server passwords in plain text.",
            category: Apps,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| absent(u, &["FileZilla"], &[], "FileZilla"),
                build: |u| Ok(vec![file(u.roaming.join(r"FileZilla\recentservers.xml"), fake::filezilla_servers())]),
            },
        },
        // ---- Developer credentials ---------------------------------------
        BaitSpec {
            id: "aws-keys",
            title: "AWS keys",
            blurb: "Cloud keys are worth money, so stealers copy them first.",
            category: Credentials,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| {
                    absent(u, &["AWS Command Line Interface"], &[], "the AWS CLI")?;
                    if u.home.join(".aws").exists() && !u.home.join(r".aws\credentials").exists() {
                        // A real .aws folder without credentials: the CLI would read ours.
                        return Err("you have a real .aws folder".into());
                    }
                    Ok(())
                },
                build: |u| Ok(vec![file(u.home.join(r".aws\credentials"), fake::aws_credentials())]),
            },
        },
        BaitSpec {
            id: "git-credentials",
            title: "Git passwords",
            blurb: "Where git can keep website passwords in plain text.",
            category: Credentials,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| {
                    let config = std::fs::read_to_string(u.home.join(".gitconfig")).unwrap_or_default();
                    if config.replace([' ', '\t'], "").contains("helper=store") {
                        return Err("git is set to read this file".into());
                    }
                    Ok(())
                },
                build: |u| Ok(vec![file(u.home.join(".git-credentials"), fake::git_credentials())]),
            },
        },
        BaitSpec {
            id: "ssh-key",
            title: "SSH key backup",
            blurb: "Stealers copy the keys that log in to servers.",
            category: Credentials,
            default_on: false,
            warning: Some("This goes in your real .ssh folder, next to your real keys. Nothing uses this file, but tools that scan the folder will set it off."),
            how: How::Custom {
                fits: |_| Ok(()),
                build: |u| Ok(vec![file(u.home.join(r".ssh\id_rsa_old.bak"), fake::ssh_private_key())]),
            },
        },
        BaitSpec {
            id: "devops-tokens",
            title: "Cloud and DevOps tokens",
            blurb: "Synthetic CI/CD and cloud API keys in Documents that attract developer-focused stealers.",
            category: Credentials,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| usable(&u.documents).map(|_| ()),
                build: |u| {
                    let name = fake::pick(&["cloud-tokens.txt", "devops-keys.txt"]);
                    Ok(vec![file(folder(&u.documents)?.join(name), fake::aws_credentials())])
                },
            },
        },
        BaitSpec {
            id: "database-credentials",
            title: "Database credentials",
            blurb: "Synthetic database connection strings that stealers harvest for lateral access.",
            category: Credentials,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| usable(&u.documents).map(|_| ()),
                build: |u| {
                    let name = fake::pick(&["db-passwords.txt", "postgres-creds.txt"]);
                    Ok(vec![file(folder(&u.documents)?.join(name), fake::password_list())])
                },
            },
        },
        BaitSpec {
            id: "remote-access-config",
            title: "Remote access list",
            blurb: "Synthetic VPN and remote desktop login notes.",
            category: Credentials,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| usable(&u.documents).map(|_| ()),
                build: |u| {
                    let name = fake::pick(&["vpn-logins.txt", "remote-servers.txt"]);
                    Ok(vec![file(folder(&u.documents)?.join(name), fake::password_list())])
                },
            },
        },
        BaitSpec {
            id: "personal-backup-keys",
            title: "Personal backup codes",
            blurb: "Synthetic 2FA and archive recovery codes stored in Documents.",
            category: Files,
            default_on: true,
            warning: None,
            how: How::Custom {
                fits: |u| usable(&u.documents).map(|_| ()),
                build: |u| {
                    let name = fake::pick(&["backup-codes.txt", "2fa-recovery.txt"]);
                    Ok(vec![file(folder(&u.documents)?.join(name), fake::recovery_phrase())])
                },
            },
        },
    ];
    CATALOG
}

/// The vendor folder and program, e.g. `Google\Chrome` and `chrome.exe`.
struct Browser {
    vendor: &'static str,
    exe: &'static str,
}

const CHROME: Browser = Browser { vendor: r"Google\Chrome", exe: "chrome.exe" };
const EDGE: Browser = Browser { vendor: r"Microsoft\Edge", exe: "msedge.exe" };
const BRAVE: Browser = Browser { vendor: r"BraveSoftware\Brave-Browser", exe: "brave.exe" };

impl Browser {
    /// Profiles live here under `%LOCALAPPDATA%`.
    fn user_data(&self, user: &UserEnv) -> PathBuf {
        user.local.join(self.vendor).join("User Data")
    }

    /// Installed and has run. A `Local State` file alone proves nothing (other
    /// bait tools plant fake ones), so the program itself must be there too,
    /// per user or machine-wide.
    fn in_use(&self, user: &UserEnv) -> bool {
        let program = Path::new(self.vendor).join("Application").join(self.exe);
        self.user_data(user).join("Local State").is_file()
            && [Some(user.local.clone()), env_dir("ProgramFiles"), env_dir("ProgramFiles(x86)")]
                .into_iter()
                .flatten()
                .any(|base| base.join(&program).is_file())
    }
}

pub const OPERA: &str = "opera-profile";

const fn chromium(id: &'static str, title: &'static str, profiles: fn(&UserEnv) -> PathBuf) -> BaitSpec {
    BaitSpec {
        id,
        title,
        blurb: "An extra profile with fake saved logins. Thieves copy every profile, the browser never opens this one.",
        category: BaitCategory::Browsers,
        default_on: true,
        warning: None,
        how: How::ChromiumProfile { profiles },
    }
}

fn file(path: PathBuf, content: impl Into<Vec<u8>>) -> PlannedFile {
    PlannedFile { path, content: content.into() }
}

/// Browsers that can hold the MetaMask profile, in order of preference.
const METAMASK_BROWSERS: &[Browser] = &[EDGE, CHROME, BRAVE];

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from)
}

/// The first of them in use, else Chrome's folder, where thieves look first.
fn metamask_user_data(user: &UserEnv) -> PathBuf {
    METAMASK_BROWSERS.iter().find(|browser| browser.in_use(user)).unwrap_or(&CHROME).user_data(user)
}

/// A `Profile N` folder nothing uses yet. Starts at 7 so it does not take
/// the number the browser would give your next real profile.
fn free_profile_dir(user_data: &Path) -> PathBuf {
    (7..)
        .map(|n| user_data.join(format!("Profile {n}")))
        .find(|dir| !dir.exists())
        .expect("some profile number is free")
}

fn usable(folder: &Folder) -> Result<&Path, String> {
    match folder {
        Folder::Usable(path) => Ok(path),
        Folder::Unusable(reason) => Err(reason.clone()),
    }
}

fn folder(folder: &Folder) -> anyhow::Result<&Path> {
    usable(folder).map_err(anyhow::Error::msg)
}

/// `Ok` when the app is not installed, so it will never read the bait.
fn absent(user: &UserEnv, names: &[&str], exes: &[PathBuf], app: &str) -> Result<(), String> {
    if user.has_app(names, exes) { Err(format!("You have {app} installed")) } else { Ok(()) }
}
