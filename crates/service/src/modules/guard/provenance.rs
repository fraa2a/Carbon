//! Where a process comes from: who started it, with what command line, who
//! signed its program and whether it was downloaded from the internet.

use std::collections::HashMap;
use std::ffi::{OsString, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, NTSTATUS, UNICODE_STRING};
use windows::Win32::Security::Cryptography::{CERT_NAME_ATTR_TYPE, CertGetNameStringW, szOID_ORGANIZATION_NAME};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
    WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
use windows::core::PCWSTR;

use crate::system::process::{self, ProcessRef};

/// How far up the chain of parents Carbon looks.
const MAX_DEPTH: usize = 12;

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtQueryInformationProcess(process: HANDLE, class: u32, info: *mut c_void, length: u32, returned: *mut u32) -> NTSTATUS;
}
/// `ProcessCommandLineInformation`, available with limited query access.
const COMMAND_LINE_CLASS: u32 = 60;

/// One process of a chain: a run of a program and its file.
#[derive(Debug, Clone)]
pub struct Ancestor {
    pub process: ProcessRef,
    pub path: Option<PathBuf>,
}

/// Everything known about a process that opened a bait.
#[derive(Debug)]
pub struct ProcessFacts {
    pub process: ProcessRef,
    pub path: Option<PathBuf>,
    pub sha256: Option<String>,
    pub signed: Option<bool>,
    pub motw: Option<bool>,
    pub cmdline: Option<String>,
    /// Path of the program that started it, while that one still runs.
    pub parent_process: Option<String>,
    /// Parents, nearest first.
    pub ancestry: Vec<Ancestor>,
}

pub fn collect(process: ProcessRef, path: Option<PathBuf>, sha256: Option<String>) -> ProcessFacts {
    let ancestry: Vec<Ancestor> = chain(process, &parents(), process::identify)
        .into_iter()
        .map(|process| Ancestor { process, path: process::image_path(process.pid) })
        .collect();
    ProcessFacts {
        signed: path.as_deref().and_then(is_signed),
        motw: path.as_deref().and_then(has_motw),
        cmdline: cmdline(process.pid),
        parent_process: ancestry.first().and_then(|a| a.path.as_ref()).map(|p| p.display().to_string()),
        ancestry,
        process,
        path,
        sha256,
    }
}

/// The parent id Windows recorded for every running process.
fn parents() -> HashMap<u32, u32> {
    let mut parents = HashMap::new();
    // SAFETY: plain Win32 call; the handle is closed below.
    let Ok(snapshot) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        tracing::warn!("cannot list processes");
        return parents;
    };
    let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
    // SAFETY: `snapshot` is valid and `entry` has its size set.
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) };
    while more.is_ok() {
        parents.insert(entry.th32ProcessID, entry.th32ParentProcessID);
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot, &mut entry) };
    }
    // SAFETY: closed once.
    let _ = unsafe { CloseHandle(snapshot) };
    parents
}

/// Walks up from `start`. A recorded parent id may since belong to a newer
/// process: one created after its child is not its parent, and ends the chain.
fn chain(
    start: ProcessRef,
    parents: &HashMap<u32, u32>,
    identify: impl Fn(u32) -> Option<ProcessRef>,
) -> Vec<ProcessRef> {
    let mut chain: Vec<ProcessRef> = Vec::new();
    let mut child = start;
    while chain.len() < MAX_DEPTH {
        let Some(&pid) = parents.get(&child.pid) else { break };
        if pid <= 4 || pid == start.pid || chain.iter().any(|p| p.pid == pid) {
            break;
        }
        let Some(parent) = identify(pid).filter(|p| p.started <= child.started) else { break };
        chain.push(parent);
        child = parent;
    }
    chain
}

/// The command line a process was started with, or `None` when Windows will
/// not say.
pub fn cmdline(pid: u32) -> Option<String> {
    // SAFETY: plain Win32 call; the handle is closed below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    // Room for the longest command line Windows allows; u64 for alignment.
    let mut buffer = vec![0u64; 9000];
    let mut returned = 0;
    // SAFETY: the buffer is valid for the length passed.
    let status = unsafe {
        NtQueryInformationProcess(handle, COMMAND_LINE_CLASS, buffer.as_mut_ptr().cast(), (buffer.len() * 8) as u32, &mut returned)
    };
    // SAFETY: closed once.
    let _ = unsafe { CloseHandle(handle) };
    if status.is_err() {
        return None;
    }
    // SAFETY: on success the buffer starts with a UNICODE_STRING whose text
    // lies inside the same buffer.
    let text = unsafe {
        let string = &*buffer.as_ptr().cast::<UNICODE_STRING>();
        if string.Buffer.is_null() {
            return None;
        }
        std::slice::from_raw_parts(string.Buffer.0, usize::from(string.Length / 2))
    };
    Some(String::from_utf16_lossy(text))
}

/// The Authenticode signature embedded in a program file.
#[derive(Debug, Clone, Default)]
pub struct Signature {
    pub valid: bool,
    /// Organization named by the signing certificate, when the signature is valid.
    pub publisher: Option<String>,
}

/// `None` when the file cannot be read. Catalog signatures are not looked up,
/// and revocation is not checked, to never wait on the network.
pub fn signature(path: &Path) -> Option<Signature> {
    std::fs::File::open(path).ok()?;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let no_window = HWND(-1isize as *mut c_void);
    // SAFETY: `data`, `file` and `wide` outlive both calls, and the state the
    // first call opens is closed by the second.
    unsafe {
        let valid = WinVerifyTrust(no_window, &mut action, (&raw mut data).cast()) == 0;
        let publisher = if valid { publisher(data.hWVTStateData) } else { None };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(no_window, &mut action, (&raw mut data).cast());
        Some(Signature { valid, publisher })
    }
}

/// # Safety
/// `state` must be the open state of a successful `WinVerifyTrust` call.
unsafe fn publisher(state: HANDLE) -> Option<String> {
    // SAFETY: each pointer is checked before it is followed; all of them live
    // as long as the state.
    unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        if signer.is_null() || (*signer).csCertChain == 0 || (*signer).pasCertChain.is_null() {
            return None;
        }
        // The first certificate of the chain is the signer's own.
        let cert = (*(*signer).pasCertChain).pCert;
        if cert.is_null() {
            return None;
        }
        let mut name = [0u16; 256];
        let kind = Some(szOID_ORGANIZATION_NAME.0.cast());
        let len = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, kind, Some(&mut name));
        // The length counts the closing NUL; 1 means there is no name.
        (len > 1).then(|| String::from_utf16_lossy(&name[..len as usize - 1]))
    }
}

/// `Some(true)` only for a valid, trusted signature.
pub fn is_signed(path: &Path) -> Option<bool> {
    signature(path).map(|s| s.valid)
}

/// Mark-of-the-Web: Windows' note that a file came from the internet.
pub fn has_motw(path: &Path) -> Option<bool> {
    let mut stream = OsString::from(path);
    stream.push(":Zone.Identifier");
    match std::fs::read(stream) {
        Ok(bytes) => Some(is_internet_zone(&String::from_utf8_lossy(&bytes))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

/// Zones 3 (internet) and 4 (restricted sites).
fn is_internet_zone(identifier: &str) -> bool {
    identifier
        .lines()
        .filter_map(|line| line.trim().split_once('='))
        .any(|(key, value)| key.trim().eq_ignore_ascii_case("ZoneId") && matches!(value.trim(), "3" | "4"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(pid: u32, started: u64) -> ProcessRef {
        ProcessRef { pid, started }
    }

    #[test]
    fn a_reused_parent_id_ends_the_chain() {
        let parents = HashMap::from([(50, 40), (40, 30), (30, 20)]);
        // Process 30 was created after its supposed child: the id was reused.
        let identify = |pid| Some(run(pid, if pid == 30 { 999 } else { u64::from(pid) }));
        assert_eq!(chain(run(50, 50), &parents, identify), vec![run(40, 40)]);
    }

    #[test]
    fn the_chain_is_capped_and_never_loops() {
        let parents: HashMap<u32, u32> = (10..100).map(|pid| (pid, pid + 1)).collect();
        assert_eq!(chain(run(10, 5), &parents, |pid| Some(run(pid, 5))).len(), MAX_DEPTH);
        let cycle = HashMap::from([(10, 11), (11, 12), (12, 11)]);
        assert_eq!(chain(run(10, 5), &cycle, |pid| Some(run(pid, 5))).len(), 2);
    }

    #[test]
    fn this_test_has_a_parent_and_a_command_line() {
        let me = process::identify(std::process::id()).unwrap();
        assert!(!chain(me, &parents(), process::identify).is_empty());
        assert!(cmdline(me.pid).is_some_and(|c| c.contains("carbon")));
    }

    #[test]
    fn downloaded_files_and_unsigned_programs_are_told_apart() {
        let exe = std::env::current_exe().unwrap();
        assert_eq!(is_signed(&exe), Some(false));
        assert_eq!(is_signed(Path::new(r"C:\no\such.exe")), None);

        let file = std::env::temp_dir().join(format!("carbon-motw-test-{}", std::process::id()));
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(has_motw(&file), Some(false));
        let mut stream = OsString::from(&file);
        stream.push(":Zone.Identifier");
        std::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();
        assert_eq!(has_motw(&file), Some(true));
        std::fs::remove_file(&file).unwrap();
        assert!(!is_internet_zone("[ZoneTransfer]\r\nZoneId=1"));
    }
}
