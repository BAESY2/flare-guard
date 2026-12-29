//! Windows process lookups (Toolhelp + QueryFullProcessImageName +
//! command line) and process control (suspend / resume / terminate).

use anyhow::{bail, Result};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
};

use super::from_wide;
use crate::process::{ProcessControl, ProcessInfo, ProcessSource};

#[link(name = "ntdll")]
extern "system" {
    fn NtSuspendProcess(process: HANDLE) -> i32;
    fn NtResumeProcess(process: HANDLE) -> i32;
    fn NtQueryInformationProcess(
        process: HANDLE,
        class: u32,
        info: *mut core::ffi::c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
}

const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

/// Closes the handle on drop.
struct Handle(HANDLE);

impl Handle {
    fn open(access: u32, pid: u32) -> Option<Handle> {
        // SAFETY: OpenProcess returns null on failure, which is checked.
        let h = unsafe { OpenProcess(access, 0, pid) };
        if h.is_null() {
            None
        } else {
            Some(Handle(h))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is valid and owned by this wrapper.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Full image path of a running process.
pub fn image_path(pid: u32) -> Option<String> {
    let h = Handle::open(PROCESS_QUERY_LIMITED_INFORMATION, pid)?;
    let mut buf = vec![0u16; 4096];
    let mut len = buf.len() as u32;
    // SAFETY: buffer and length describe a valid writable region.
    let ok = unsafe { QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 || len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

/// Command line of a running process (Windows 8.1+), best effort.
pub fn command_line(pid: u32) -> Option<String> {
    let h = Handle::open(PROCESS_QUERY_LIMITED_INFORMATION, pid)?;
    // The result is a UNICODE_STRING header followed by the characters.
    let mut buf = vec![0u64; 2048]; // u64 for pointer alignment; 16 KiB
    let mut ret = 0u32;
    // SAFETY: the buffer is writable for the stated size.
    let mut status = unsafe {
        NtQueryInformationProcess(
            h.0,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            (buf.len() * 8) as u32,
            &mut ret,
        )
    };
    if status < 0 && ret as usize > buf.len() * 8 && (ret as usize) < 1024 * 1024 {
        buf = vec![0u64; (ret as usize).div_ceil(8) + 1];
        // SAFETY: as above, with the size the kernel asked for.
        status = unsafe {
            NtQueryInformationProcess(
                h.0,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                (buf.len() * 8) as u32,
                &mut ret,
            )
        };
    }
    if status < 0 {
        return None;
    }
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }
    // SAFETY: on success the buffer starts with a UNICODE_STRING whose
    // pointer refers into the same buffer; bounds are verified before use.
    unsafe {
        let us = &*(buf.as_ptr() as *const UnicodeString);
        let start = buf.as_ptr() as usize;
        let end = start + buf.len() * 8;
        let ptr = us.buffer as usize;
        let bytes = us.length as usize;
        if us.buffer.is_null() || ptr < start || ptr + bytes > end {
            return None;
        }
        let chars = std::slice::from_raw_parts(us.buffer, bytes / 2);
        let s = String::from_utf16_lossy(chars);
        if s.trim().is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

/// `pid -> (parent pid, image name)`.
type Snapshot = HashMap<u32, (u32, String)>;

/// Every running process.
fn snapshot() -> Snapshot {
    let mut map = HashMap::new();
    // SAFETY: the snapshot handle is checked and closed; PROCESSENTRY32W is
    // initialised with its size as the API requires.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return map;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                map.insert(
                    entry.th32ProcessID,
                    (entry.th32ParentProcessID, from_wide(&entry.szExeFile)),
                );
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    map
}

pub struct WinProcesses {
    cache: Mutex<(Instant, Snapshot)>,
}

impl WinProcesses {
    pub fn new() -> Self {
        WinProcesses {
            cache: Mutex::new((Instant::now(), snapshot())),
        }
    }
}

impl Default for WinProcesses {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessSource for WinProcesses {
    fn info(&self, pid: u32) -> Option<ProcessInfo> {
        let entry = {
            let mut guard = self.cache.lock().unwrap();
            let age = guard.0.elapsed();
            let known = guard.1.contains_key(&pid);
            if age > Duration::from_secs(2) || (!known && age > Duration::from_millis(100)) {
                *guard = (Instant::now(), snapshot());
            }
            guard.1.get(&pid).cloned()
        };
        let exe = image_path(pid);
        let (ppid, name) = match (entry, &exe) {
            (Some((ppid, name)), _) => (Some(ppid), name),
            (None, Some(path)) => (None, path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()),
            (None, None) => return None,
        };
        Some(ProcessInfo {
            pid,
            ppid,
            name,
            exe,
            cmdline: command_line(pid),
        })
    }
}

pub struct WinControl;

fn nt(status: i32, what: &str, pid: u32) -> Result<()> {
    if status < 0 {
        bail!("{what} pid {pid} failed (NTSTATUS {:#010x})", status as u32)
    }
    Ok(())
}

impl ProcessControl for WinControl {
    fn suspend(&self, pid: u32) -> Result<()> {
        let Some(h) = Handle::open(PROCESS_SUSPEND_RESUME, pid) else {
            bail!("cannot open pid {pid}: {}", std::io::Error::last_os_error())
        };
        // SAFETY: valid process handle with PROCESS_SUSPEND_RESUME access.
        nt(unsafe { NtSuspendProcess(h.0) }, "suspending", pid)
    }

    fn resume(&self, pid: u32) -> Result<()> {
        let Some(h) = Handle::open(PROCESS_SUSPEND_RESUME, pid) else {
            bail!("cannot open pid {pid}: {}", std::io::Error::last_os_error())
        };
        // SAFETY: valid process handle with PROCESS_SUSPEND_RESUME access.
        nt(unsafe { NtResumeProcess(h.0) }, "resuming", pid)
    }

    fn kill(&self, pid: u32) -> Result<()> {
        let Some(h) = Handle::open(PROCESS_TERMINATE, pid) else {
            bail!("cannot open pid {pid}: {}", std::io::Error::last_os_error())
        };
        // SAFETY: valid process handle with PROCESS_TERMINATE access.
        if unsafe { TerminateProcess(h.0, 1) } == 0 {
            bail!("terminating pid {pid} failed: {}", std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::lineage;

    #[test]
    fn own_process_is_described() {
        let src = WinProcesses::new();
        let me = src.info(std::process::id()).expect("own process");
        assert!(me.ppid.is_some());
        assert!(me.name.to_lowercase().ends_with(".exe"));
        let exe = me.exe.expect("own image path");
        assert!(exe.to_lowercase().ends_with(".exe"));
        assert!(me.cmdline.is_some(), "own command line should be readable");
        assert!(!lineage(&src, std::process::id()).is_empty());
        assert!(src.info(0x7fff_fff0).is_none());
    }

    #[test]
    fn suspend_resume_kill_a_child() {
        let mut child = std::process::Command::new("cmd")
            .args(["/C", "ping -n 60 127.0.0.1 > NUL"])
            .spawn()
            .unwrap();
        let pid = child.id();
        let ctl = WinControl;
        ctl.suspend(pid).unwrap();
        ctl.resume(pid).unwrap();
        ctl.kill(pid).unwrap();
        let status = child.wait().unwrap();
        assert!(!status.success());
        assert!(ctl.kill(0x7fff_fff0).is_err());
    }
}
