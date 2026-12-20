//! Decides whether a program that opened a bait is acted on.
//!
//! The rule is "anything that opens a bait is a thief", with three kinds of
//! exception: Windows itself (Explorer previews, the search indexer,
//! Defender scanning new files), Carbon, and programs the user let run.
//! Windows' own script hosts are not exceptions: a stealer written as a
//! script runs inside them.

use std::path::{Path, PathBuf};

/// Programs shipped with Windows that run other people's code or that a
/// person uses to open a file. Caught like any other program, but never put
/// in quarantine or blocked from the internet as a whole, since Windows needs
/// them.
const WINDOWS_HOSTS: &[&str] = &[
    "powershell.exe",
    "powershell_ise.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "curl.exe",
    "bitsadmin.exe",
    "msbuild.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
    "forfiles.exe",
    "notepad.exe",
    "wordpad.exe",
    "write.exe",
];

/// Folders under Windows that any program can write to, so being there proves
/// nothing.
const USER_WRITABLE: &[&str] = &["Temp", "Tasks", "Tracing", r"System32\spool\drivers\color"];

/// Runtimes and tools many programs share. The thief is the script they run,
/// so a genuine one (see [`Rules::is_genuine_runtime`]) is never put in
/// quarantine or blocked from the internet.
const SHARED_RUNTIMES: &[&str] = &[
    "python.exe",
    "python3.exe",
    "pythonw.exe",
    "node.exe",
    "java.exe",
    "javaw.exe",
    "ruby.exe",
    "git.exe",
    "rg.exe",
    "deno.exe",
    "bun.exe",
    "php.exe",
    "perl.exe",
    "go.exe",
    "cargo.exe",
    "rustc.exe",
];

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Not a thief. The reason is only logged.
    Ignore(&'static str),
    /// Stop it. `windows_host` means it is one of Windows' own programs,
    /// `shared_runtime` that other programs run on it.
    Act { windows_host: bool, shared_runtime: bool },
}

pub struct Rules {
    windows_dir: PathBuf,
    /// Only administrators write there.
    install_dirs: Vec<PathBuf>,
    defender_dirs: Vec<PathBuf>,
    own_pid: u32,
}

impl Rules {
    pub fn from_env() -> Self {
        let env = |name: &str, default: &str| PathBuf::from(std::env::var(name).unwrap_or_else(|_| default.into()));
        let program_data = env("ProgramData", r"C:\ProgramData");
        let program_files = env("ProgramFiles", r"C:\Program Files");
        Rules {
            windows_dir: env("SystemRoot", r"C:\Windows"),
            install_dirs: vec![
                program_files.clone(),
                env("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                env("ProgramW6432", r"C:\Program Files"),
            ],
            defender_dirs: vec![
                program_data.join(r"Microsoft\Windows Defender"),
                program_files.join("Windows Defender"),
                program_files.join("Windows Defender Advanced Threat Protection"),
            ],
            own_pid: std::process::id(),
        }
    }

    /// A runtime's name proves nothing: a stealer can be called `node.exe`.
    /// It counts as one only when signed or installed for all users.
    pub fn is_genuine_runtime(&self, path: &Path, signed: Option<bool>) -> bool {
        signed == Some(true) || self.install_dirs.iter().any(|dir| starts_with(path, dir))
    }

    /// `trusted` is true when the user let this exact program run before.
    pub fn judge(&self, pid: u32, path: Option<&Path>, trusted: bool) -> Verdict {
        if pid <= 4 {
            return Verdict::Ignore("Windows kernel");
        }
        if pid == self.own_pid {
            return Verdict::Ignore("Carbon itself");
        }
        // Protected system processes do not tell their path. Normal programs,
        // stealers included, always do.
        let Some(path) = path else { return Verdict::Ignore("protected system process") };
        if self.defender_dirs.iter().any(|dir| starts_with(path, dir)) {
            return Verdict::Ignore("Microsoft Defender");
        }
        if trusted {
            return Verdict::Ignore("the user trusts it");
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_ascii_lowercase();
        if starts_with(path, &self.windows_dir) && !USER_WRITABLE.iter().any(|dir| starts_with(path, &self.windows_dir.join(dir))) {
            return if WINDOWS_HOSTS.contains(&name.as_str()) {
                Verdict::Act { windows_host: true, shared_runtime: false }
            } else {
                Verdict::Ignore("part of Windows")
            };
        }
        Verdict::Act { windows_host: false, shared_runtime: SHARED_RUNTIMES.contains(&name.as_str()) }
    }
}

/// Case-insensitive, whole path components only.
fn starts_with(path: &Path, dir: &Path) -> bool {
    let mut path = path.components();
    dir.components().all(|d| {
        path.next()
            .is_some_and(|p| p.as_os_str().to_string_lossy().eq_ignore_ascii_case(&d.as_os_str().to_string_lossy()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Rules {
        Rules {
            windows_dir: PathBuf::from(r"C:\Windows"),
            install_dirs: vec![PathBuf::from(r"C:\Program Files")],
            defender_dirs: vec![PathBuf::from(r"C:\ProgramData\Microsoft\Windows Defender")],
            own_pid: 1000,
        }
    }

    #[test]
    fn windows_and_defender_pass_but_script_hosts_do_not() {
        let r = rules();
        let judge = |path: &str| r.judge(2000, Some(Path::new(path)), false);
        assert_eq!(judge(r"C:\WINDOWS\explorer.exe"), Verdict::Ignore("part of Windows"));
        assert_eq!(judge(r"C:\Windows\System32\SearchProtocolHost.exe"), Verdict::Ignore("part of Windows"));
        assert_eq!(
            judge(r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe"),
            Verdict::Ignore("Microsoft Defender")
        );
        assert_eq!(
            judge(r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe"),
            Verdict::Act { windows_host: true, shared_runtime: false }
        );
        let other = Verdict::Act { windows_host: false, shared_runtime: false };
        assert_eq!(judge(r"C:\Users\x\AppData\Local\Temp\stealer.exe"), other);
        assert_eq!(judge(r"C:\Windows\Temp\svchost.exe"), other);
        // A folder that only looks like the Windows folder is not it.
        assert_eq!(judge(r"C:\WindowsApps\x.exe"), other);
    }

    #[test]
    fn shared_runtimes_are_told_apart_wherever_they_are() {
        let r = rules();
        let shared = |path: &str| {
            matches!(r.judge(2000, Some(Path::new(path)), false), Verdict::Act { shared_runtime: true, .. })
        };
        assert!(shared(r"C:\Program Files\nodejs\NODE.EXE"));
        assert!(shared(r"C:\Users\x\AppData\Local\Temp\python.exe"));
        assert!(!shared(r"C:\x\node.exe.stealer.exe"));
        assert!(!shared(r"C:\Windows\System32\cmd.exe"));
    }

    #[test]
    fn an_unsigned_runtime_outside_install_folders_is_not_exempt() {
        let r = rules();
        let spoof = Path::new(r"C:\Users\x\AppData\Local\Temp\node.exe");
        assert!(!r.is_genuine_runtime(spoof, Some(false)));
        assert!(!r.is_genuine_runtime(spoof, None));
        assert!(r.is_genuine_runtime(spoof, Some(true)));
        assert!(r.is_genuine_runtime(Path::new(r"C:\Program Files\nodejs\node.exe"), Some(false)));
    }

    #[test]
    fn own_process_and_trusted_programs_pass() {
        let r = rules();
        assert_eq!(r.judge(1000, Some(Path::new(r"C:\x\carbon-svc.exe")), false), Verdict::Ignore("Carbon itself"));
        assert_eq!(r.judge(2000, Some(Path::new(r"C:\x\backup.exe")), true), Verdict::Ignore("the user trusts it"));
    }
}
