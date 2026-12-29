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
///
/// Only the folder's own ACL is replaced; files inside pick the new entries
/// up through inheritance. (Applying the inheritable entries to each file
/// with `/T` leaves the files without any usable entry.)
pub fn protect_dir(dir: &Path) -> Result<()> {
    let out = Command::new(system32("icacls.exe"))
        .arg(dir)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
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

/// Undo `protect_dir`: back to the permissions inherited from the parent.
pub fn unprotect_dir(dir: &Path) -> Result<()> {
    let out = Command::new(system32("icacls.exe"))
        .arg(dir)
        .args(["/reset", "/T", "/C", "/Q"])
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_folder_stays_usable_for_an_elevated_process() {
        if !is_elevated() {
            eprintln!("skipping: needs an elevated process");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("before.txt"), b"written before").unwrap();
        protect_dir(&state).unwrap();
        std::fs::write(state.join("after.txt"), b"written after").unwrap();
        assert_eq!(std::fs::read(state.join("before.txt")).unwrap(), b"written before");
        assert_eq!(std::fs::read(state.join("after.txt")).unwrap(), b"written after");
        // the ACL now names only Administrators and SYSTEM
        let out = Command::new(system32("icacls.exe")).arg(&state).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let entries = text.lines().filter(|l| l.contains(":(")).count();
        assert_eq!(entries, 2, "unexpected ACL:\n{text}");
        unprotect_dir(&state).unwrap();
        assert_eq!(std::fs::read(state.join("before.txt")).unwrap(), b"written before");
        std::fs::remove_dir_all(&state).unwrap();
    }

    #[test]
    fn known_folders_and_locale_resolve() {
        assert!(known_folders::documents().map(|p| p.is_absolute()).unwrap_or(true));
        assert!(user_locale().map(|l| !l.is_empty()).unwrap_or(true));
        assert_eq!(from_wide(&wide("미끼 decoy")), "미끼 decoy");
    }
}
