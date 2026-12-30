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

/// True when this process runs with the elevated half of a UAC split
/// token, i.e. there are non-elevated programs of the same user that must
/// not be able to influence it.
pub fn token_is_uac_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevationType, TokenElevationTypeFull, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: the token handle is checked and closed; the out buffer is a
    // properly sized TOKEN_ELEVATION_TYPE (an i32).
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut kind: i32 = 0;
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevationType,
            &mut kind as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<i32>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && kind == TokenElevationTypeFull
    }
}

/// Owner and DACL of a file or folder in SDDL form, e.g.
/// `O:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)`.
pub fn security_sddl(path: &Path) -> Option<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    let wide = wide_path(path);
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    // SAFETY: both allocations come from the system and are released with
    // LocalFree; the string is copied before it is freed.
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc = GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            info,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        if rc != 0 || sd.is_null() {
            return None;
        }
        let mut text: *mut u16 = std::ptr::null_mut();
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            info,
            &mut text,
            std::ptr::null_mut(),
        );
        let result = if ok != 0 && !text.is_null() {
            let mut len = 0usize;
            while *text.add(len) != 0 {
                len += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(text, len)))
        } else {
            None
        };
        if !text.is_null() {
            LocalFree(text as *mut core::ffi::c_void);
        }
        LocalFree(sd);
        result
    }
}

/// Whether only Administrators and SYSTEM own and can access `path`.
pub fn path_is_admin_only(path: &Path, is_root: bool) -> bool {
    security_sddl(path)
        .map(|s| super::sddl_is_admin_only(&s, is_root))
        .unwrap_or(false)
}

/// Make flare's whole folder administrator-only: give ownership of
/// everything in it to the Administrators group (a file owned by the user
/// could otherwise have its permissions changed back by any of the user's
/// programs) and replace the folder's DACL.
pub fn protect_home(dir: &Path) -> Result<()> {
    let out = Command::new(system32("icacls.exe"))
        .arg(dir)
        .args(["/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"])
        .output()
        .context("cannot run icacls")?;
    if !out.status.success() {
        bail!(
            "icacls /setowner failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    protect_dir(dir)
}

fn system32(exe: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows"));
    root.join("System32").join(exe)
}

/// Restrict a folder to Administrators and SYSTEM.
///
/// The folder's DACL is replaced as a whole with a protected one (no
/// inheritance from the parent) holding exactly two inheritable entries, so
/// no entry for the user's own account survives. Files inside, existing and
/// future, receive the entries through inheritance. The SDDL uses well-known
/// SID aliases (BA, SY) and therefore works on any display language.
pub fn protect_dir(dir: &Path) -> Result<()> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR,
    };
    let sddl = wide("D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)");
    let path = wide_path(dir);
    // SAFETY: the security descriptor is allocated by the system, used only
    // while alive and released with LocalFree; all pointers are valid.
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            bail!(
                "cannot build the security descriptor: {}",
                std::io::Error::last_os_error()
            );
        }
        let mut present = 0i32;
        let mut defaulted = 0i32;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let result = if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0
            || present == 0
            || dacl.is_null()
        {
            Err(anyhow::anyhow!("security descriptor has no DACL"))
        } else {
            let rc = SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            );
            if rc == 0 {
                Ok(())
            } else {
                Err(anyhow::anyhow!(
                    "cannot set permissions on {}: {}",
                    dir.display(),
                    std::io::Error::from_raw_os_error(rc as i32)
                ))
            }
        };
        LocalFree(sd);
        result
    }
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
    fn protected_home_is_recognised_as_administrator_only() {
        if !is_elevated() {
            eprintln!("skipping: needs an elevated process");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("flare-home");
        std::fs::create_dir_all(home.join("packs")).unwrap();
        std::fs::write(home.join("config.toml"), b"# user config").unwrap();
        // A folder inside the user's profile is writable by the user: not trusted.
        assert!(!path_is_admin_only(&home, true), "sddl: {:?}", security_sddl(&home));

        protect_home(&home).unwrap();
        let sddl = security_sddl(&home).unwrap();
        assert!(path_is_admin_only(&home, true), "sddl: {sddl}");
        // pre-existing files were taken over and inherit the restricted entries
        let file_sddl = security_sddl(&home.join("config.toml")).unwrap();
        assert!(
            path_is_admin_only(&home.join("config.toml"), false),
            "sddl: {file_sddl}"
        );
        assert!(path_is_admin_only(&home.join("packs"), false));
        assert_eq!(std::fs::read(home.join("config.toml")).unwrap(), b"# user config");
        assert!(crate::platform::folder_is_trusted_for_elevation(&home) || !token_is_uac_elevated());
        unprotect_dir(&home).unwrap();
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn known_folders_and_locale_resolve() {
        assert!(known_folders::documents().map(|p| p.is_absolute()).unwrap_or(true));
        assert!(user_locale().map(|l| !l.is_empty()).unwrap_or(true));
        assert_eq!(from_wide(&wide("미끼 decoy")), "미끼 decoy");
    }
}
