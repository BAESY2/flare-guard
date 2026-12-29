//! Windows backend: known folders, elevation, ETW file events, process
//! control and the notification-area UI.

use anyhow::{bail, Context, Result};
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::Command;

pub mod etw;
pub mod process;
pub mod tray;

/// UTF-16, NUL-terminated.
pub fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn wide_path(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

/// String from a UTF-16 buffer, stopping at the first NUL.
pub fn from_wide(buf: &[u16]) -> String {
    let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..len]).to_string_lossy().into_owned()
}

pub mod known_folders {
    use super::*;
    use windows_sys::core::GUID;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, SHGetKnownFolderPath,
    };

    fn known(id: &GUID) -> Option<PathBuf> {
        let mut raw: *mut u16 = std::ptr::null_mut();
        // SAFETY: `id` is a valid GUID, `raw` receives a CoTaskMem string that
        // is freed below whether or not the call succeeded.
        unsafe {
            let hr = SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut raw);
            let result = if hr == 0 && !raw.is_null() {
                let mut len = 0usize;
                while *raw.add(len) != 0 {
                    len += 1;
                }
                let s = OsString::from_wide(std::slice::from_raw_parts(raw, len));
                Some(PathBuf::from(s))
            } else {
                None
            };
            CoTaskMemFree(raw as *const core::ffi::c_void);
            result.filter(|p| p.is_absolute())
        }
    }

    /// Documents folder, following OneDrive or other redirection.
    pub fn documents() -> Option<PathBuf> {
        known(&FOLDERID_Documents)
    }
    pub fn desktop() -> Option<PathBuf> {
        known(&FOLDERID_Desktop)
    }
    pub fn downloads() -> Option<PathBuf> {
        known(&FOLDERID_Downloads)
    }
}

/// UI locale such as `ko-KR`.
pub fn user_locale() -> Option<String> {
    use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
    let mut buf = [0u16; 85];
    // SAFETY: buffer and length describe a valid writable region.
    let n = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
    if n <= 1 {
        None
    } else {
        Some(from_wide(&buf))
    }
}

pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: the token handle is checked and closed; the out buffer is a
    // properly sized TOKEN_ELEVATION.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

fn system32(exe: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows"));
    root.join("System32").join(exe)
}

/// Restrict a folder to Administrators and SYSTEM (well-known SIDs, so this
/// works on any display language).
pub fn protect_dir(dir: &Path) -> Result<()> {
    let out = Command::new(system32("icacls.exe"))
        .arg(dir)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "/T",
            "/C",
            "/Q",
        ])
        .output()
        .context("cannot run icacls")?;
    if !out.status.success() {
        bail!("icacls failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

/// Whether NTFS keeps last-access times (needed by the poll backend to see
/// plain reads). The low bit of `NtfsDisableLastAccessUpdate` means "off".
pub fn last_access_enabled() -> Option<bool> {
    let out = Command::new(system32("reg.exe"))
        .args([
            "query",
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\FileSystem",
            "/v",
            "NtfsDisableLastAccessUpdate",
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let hex = text.split_whitespace().find_map(|t| t.strip_prefix("0x"))?;
    let value = u32::from_str_radix(hex, 16).ok()?;
    Some(value & 1 == 0)
}

/// Make the console show UTF-8 (Korean) output even when it is redirected
/// or hosted by a legacy console.
pub fn init_console() {
    use windows_sys::Win32::System::Console::SetConsoleOutputCP;
    // SAFETY: plain Win32 call without pointers.
    unsafe {
        SetConsoleOutputCP(65001);
    }
}
