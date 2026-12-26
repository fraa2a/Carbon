//! Looking at, freezing and closing other processes.
//!
//! Every action takes the process start time seen when it was caught, so a
//! process id Windows has since given to another program is never touched.

use std::path::PathBuf;

use anyhow::{Context, bail};
use windows::Win32::Foundation::{
    CloseHandle, FILETIME, HANDLE, NTSTATUS, STATUS_PROCESS_IS_TERMINATING, WAIT_OBJECT_0,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_ACCESS_RIGHTS, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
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

/// Whether the process has ended. It can still be opened after that, for as
/// long as any program (often its frozen parent) keeps a handle to it. Needs
/// PROCESS_SYNCHRONIZE.
fn has_exited(handle: &Handle, wait_ms: u32) -> bool {
    // SAFETY: plain Win32 call on an open handle.
    unsafe { WaitForSingleObject(handle.0, wait_ms) == WAIT_OBJECT_0 }
}

/// Opens the process only if it is the run that was caught and still runs.
fn open_same(process: ProcessRef, access: PROCESS_ACCESS_RIGHTS) -> anyhow::Result<Option<Handle>> {
    let handle = match open(process.pid, access | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE) {
        Ok(handle) => handle,
        // Gone, or the id now belongs to something we may not open.
        Err(e) if e.code() == windows::core::HRESULT::from_components(1, 7, 87) => return Ok(None),
        Err(_) if identify(process.pid).is_some_and(|now| now != process) => return Ok(None),
        Err(e) => return Err(e).context("Windows refused access to the program"),
    };
    if start_time(&handle).context("Cannot confirm process identity")? != process.started || has_exited(&handle, 0) {
        return Ok(None);
    }
    Ok(Some(handle))
}

/// True too when Windows will not say.
pub fn is_running(process: ProcessRef) -> bool {
    !matches!(open_same(process, PROCESS_SYNCHRONIZE), Ok(None))
}

/// Stops every thread of the process. `Ok(false)` if it already exited.
pub fn freeze(process: ProcessRef) -> anyhow::Result<bool> {
    let Some(handle) = open_same(process, PROCESS_SUSPEND_RESUME)? else { return Ok(false) };
    // SAFETY: the handle has PROCESS_SUSPEND_RESUME access.
    let status = unsafe { NtSuspendProcess(handle.0) };
    if status == STATUS_PROCESS_IS_TERMINATING {
        return Ok(false);
    }
    if status.is_err() {
        bail!("Windows would not freeze it (status 0x{:08X})", status.0);
    }
    Ok(true)
}

/// `Ok(false)` if it already exited.
pub fn resume(process: ProcessRef) -> anyhow::Result<bool> {
    let Some(handle) = open_same(process, PROCESS_SUSPEND_RESUME)? else { return Ok(false) };
    // SAFETY: the handle has PROCESS_SUSPEND_RESUME access.
    let status = unsafe { NtResumeProcess(handle.0) };
    if status == STATUS_PROCESS_IS_TERMINATING {
        return Ok(false);
    }
    if status.is_err() {
        bail!("Windows would not unfreeze it (status 0x{:08X})", status.0);
    }
    Ok(true)
}

/// Closes the process and waits up to five seconds for it to be gone, so its
/// file can be moved. `Ok(false)` if it had already exited.
pub fn kill(process: ProcessRef) -> anyhow::Result<bool> {
    let Some(handle) = open_same(process, PROCESS_TERMINATE)? else { return Ok(false) };
    // SAFETY: the handle has PROCESS_TERMINATE access.
    let closed = unsafe { TerminateProcess(handle.0, 1) };
    // Windows refuses to close a program that is already closing.
    if !has_exited(&handle, 5_000) {
        closed.context("Windows would not close it")?;
        bail!("Windows did not confirm the program closed; no file was moved");
    }
    Ok(closed.is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exited_program_someone_still_holds_counts_as_gone() {
        // `child` keeps its handle to the process, as a frozen parent does.
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "pause"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let process = identify(child.id()).unwrap();
        assert!(freeze(process).unwrap());
        assert!(resume(process).unwrap());
        assert!(freeze(process).unwrap());
        child.kill().unwrap();
        assert!(has_exited(&open(process.pid, PROCESS_SYNCHRONIZE).unwrap(), 5_000));

        assert_eq!(identify(process.pid), Some(process));
        assert!(!resume(process).unwrap());
        assert!(!freeze(process).unwrap());
        assert!(!kill(process).unwrap());
    }
}
