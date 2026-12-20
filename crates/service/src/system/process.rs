//! Looking at, freezing and closing other processes.
//!
//! Every action takes the process start time seen when it was caught, so a
//! process id Windows has since given to another program is never touched.

use std::path::PathBuf;

use anyhow::{Context, bail};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, NTSTATUS};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_ACCESS_RIGHTS, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SUSPEND_RESUME, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess,
    WaitForSingleObject,
};
use windows::core::PWSTR;

// Not in the public Win32 headers, but stable since Windows XP and the only
// way to stop every thread of a process at once.
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtSuspendProcess(process: HANDLE) -> NTSTATUS;
    fn NtResumeProcess(process: HANDLE) -> NTSTATUS;
}

/// One specific run of a program: its id plus when it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct ProcessRef {
    pub pid: u32,
    /// Creation time as a FILETIME value.
    pub started: u64,
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenProcess and is closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn open(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> windows::core::Result<Handle> {
    // SAFETY: plain Win32 call; the handle is owned by the returned guard.
    unsafe { OpenProcess(access, false, pid) }.map(Handle)
}

fn start_time(handle: &Handle) -> Option<u64> {
    let (mut created, mut exited, mut kernel, mut user) =
        (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    // SAFETY: all four out pointers are valid FILETIMEs.
    unsafe { GetProcessTimes(handle.0, &mut created, &mut exited, &mut kernel, &mut user) }.ok()?;
    Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// Identifies a running process, or `None` if it is already gone or Windows
/// refuses to say (protected system processes).
pub fn identify(pid: u32) -> Option<ProcessRef> {
    let handle = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
    Some(ProcessRef { pid, started: start_time(&handle)? })
}

pub fn image_path(pid: u32) -> Option<PathBuf> {
    let handle = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
    let mut buffer = [0u16; 1024];
    let mut len = buffer.len() as u32;
    // SAFETY: `len` holds the buffer's capacity and is updated to the length written.
    unsafe { QueryFullProcessImageNameW(handle.0, PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut len) }.ok()?;
    Some(PathBuf::from(String::from_utf16_lossy(&buffer[..len as usize])))
}

/// Whether the process runs as SYSTEM or an elevated administrator. False
/// when Windows will not say.
pub fn is_elevated(pid: u32) -> bool {
    let Ok(process) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else { return false };
    let mut token = HANDLE::default();
    // SAFETY: `process` is open and `token` is a valid out pointer.
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let token = Handle(token);
    let mut elevation = TOKEN_ELEVATION::default();
    let mut length = 0;
    // SAFETY: the buffer is a TOKEN_ELEVATION of the size passed.
    let read = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut length,
        )
    };
    read.is_ok() && elevation.TokenIsElevated != 0
}

/// Opens the process only if it is still the run that was caught.
fn open_same(process: ProcessRef, access: PROCESS_ACCESS_RIGHTS) -> anyhow::Result<Option<Handle>> {
    let handle = match open(process.pid, access | PROCESS_QUERY_LIMITED_INFORMATION) {
        Ok(handle) => handle,
        // Gone, or the id now belongs to something we may not open.
        Err(e) if e.code() == windows::core::HRESULT::from_components(1, 7, 87) => return Ok(None),
        Err(_) if identify(process.pid).is_some_and(|now| now != process) => return Ok(None),
        Err(e) => return Err(e).context("Windows refused access to the program"),
    };
    if start_time(&handle).context("Cannot confirm process identity")? != process.started {
        return Ok(None);
    }
    Ok(Some(handle))
}

/// Stops every thread of the process. `Ok(false)` if it already exited.
pub fn freeze(process: ProcessRef) -> anyhow::Result<bool> {
    let Some(handle) = open_same(process, PROCESS_SUSPEND_RESUME)? else { return Ok(false) };
    // SAFETY: the handle has PROCESS_SUSPEND_RESUME access.
    let status = unsafe { NtSuspendProcess(handle.0) };
    if status.is_err() {
        bail!("Windows would not freeze it (status 0x{:08X})", status.0);
    }
    Ok(true)
}

pub fn resume(process: ProcessRef) -> anyhow::Result<bool> {
    let Some(handle) = open_same(process, PROCESS_SUSPEND_RESUME)? else { return Ok(false) };
    // SAFETY: the handle has PROCESS_SUSPEND_RESUME access.
    let status = unsafe { NtResumeProcess(handle.0) };
    if status.is_err() {
        bail!("Windows would not unfreeze it (status 0x{:08X})", status.0);
    }
    Ok(true)
}

/// Closes the process and waits up to five seconds for it to be gone, so its
/// file can be moved. `Ok(false)` if it had already exited.
pub fn kill(process: ProcessRef) -> anyhow::Result<bool> {
    let Some(handle) = open_same(process, PROCESS_TERMINATE | PROCESS_SYNCHRONIZE)? else { return Ok(false) };
    // SAFETY: the handle has PROCESS_TERMINATE and SYNCHRONIZE access.
    unsafe {
        TerminateProcess(handle.0, 1).context("Windows would not close it")?;
        if WaitForSingleObject(handle.0, 5_000) != windows::Win32::Foundation::WAIT_OBJECT_0 {
            bail!("Windows did not confirm the program closed; no file was moved");
        }
    }
    Ok(true)
}
