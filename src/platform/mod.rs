//! Operating-system specific pieces behind a small common surface.
//!
//! Windows is the product target. The Unix implementation exists so the
//! whole pipeline can be developed and tested on Linux and macOS with the
//! `poll` backend.

use anyhow::Result;
use std::path::Path;
use std::sync::Arc;

use crate::process::{lineage, ProcessControl, ProcessSource};

#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod windows;

/// Live process lookups for this OS.
pub fn process_source() -> Arc<dyn ProcessSource> {
    #[cfg(windows)]
    {
        Arc::new(windows::process::WinProcesses::new())
    }
    #[cfg(unix)]
    {
        Arc::new(unix::UnixProcesses)
    }
}

pub fn process_control() -> Arc<dyn ProcessControl> {
    #[cfg(windows)]
    {
        Arc::new(windows::process::WinControl)
    }
    #[cfg(unix)]
    {
        Arc::new(unix::UnixControl)
    }
}

/// Administrator (Windows) or root (Unix).
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        windows::is_elevated()
    }
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
}

/// Restrict flare-guard's folder (config, packs, state) so other accounts
/// and, on Windows, non-elevated programs of the same user can neither read
/// the decoy list nor change the configuration an elevated watcher acts on.
pub fn protect_home(dir: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        windows::protect_home(dir)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
}

/// Undo `protect_home`.
pub fn unprotect_home(dir: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        windows::unprotect_dir(dir)
    }
    #[cfg(unix)]
    {
        let _ = dir;
        Ok(())
    }
}

/// Whether flare's folder is currently restricted to administrators.
/// `None` when that cannot be determined (a non-elevated process cannot read
/// the permissions of a protected folder).
pub fn home_is_protected(home: &Path) -> Option<bool> {
    #[cfg(windows)]
    {
        if windows::is_elevated() {
            Some(windows::path_is_admin_only(home, true))
        } else {
            None
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(home).ok().map(|m| m.mode() & 0o077 == 0)
    }
}

/// True when this process is the elevated half of a Windows UAC split
/// token (see `folder_is_trusted_for_elevation`). Always false elsewhere.
pub fn has_split_token() -> bool {
    #[cfg(windows)]
    {
        windows::token_is_uac_elevated()
    }
    #[cfg(unix)]
    {
        false
    }
}

/// Check an SDDL string (`O:..D:..`) for "owned by Administrators or SYSTEM,
/// and every access entry is an allow entry for one of those two". For the
/// root folder the DACL must also be protected from inheritance.
pub fn sddl_is_admin_only(sddl: &str, is_root: bool) -> bool {
    let Some(o) = sddl.find("O:") else { return false };
    let Some(d) = sddl.find("D:") else { return false };
    if d < o {
        return false;
    }
    let owner = &sddl[o + 2..d];
    if owner != "BA" && owner != "SY" {
        return false;
    }
    let dacl = &sddl[d + 2..];
    let flags_end = dacl.find('(').unwrap_or(dacl.len());
    if is_root && !dacl[..flags_end].contains('P') {
        return false;
    }
    let aces: Vec<&str> = dacl[flags_end..].split(')').filter(|a| !a.is_empty()).collect();
    !aces.is_empty()
        && aces.iter().all(|a| {
            let Some(body) = a.strip_prefix('(') else { return false };
            let f: Vec<&str> = body.split(';').collect();
            f.len() == 6 && f[0] == "A" && (f[5] == "BA" || f[5] == "SY")
        })
}

/// May an elevated watcher act on what this folder says (run its hooks and
/// plugins, apply its response settings)?
///
/// Only matters where a privilege boundary exists: an elevated process of a
/// user whose other programs run non-elevated (Windows UAC), or root on
/// Unix. There, everything in the folder must be writable by administrators
/// only, otherwise any program of the user could make the elevated watcher
/// run commands for it.
pub fn folder_is_trusted_for_elevation(home: &Path) -> bool {
    #[cfg(windows)]
    {
        if !windows::is_elevated() || !windows::token_is_uac_elevated() {
            return true;
        }
        if !windows::path_is_admin_only(home, true) {
            return false;
        }
        // Everything inside must be administrator-owned too (bounded walk).
        let mut stack = vec![home.to_path_buf()];
        let mut seen = 0usize;
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else { return false };
            for entry in rd.flatten() {
                seen += 1;
                if seen > 5000 {
                    return false;
                }
                let path = entry.path();
                if !windows::path_is_admin_only(&path, false) {
                    return false;
                }
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    stack.push(path);
                }
            }
        }
        true
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return true;
        }
        std::fs::metadata(home)
            .map(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
            .unwrap_or(false)
    }
}

/// This process and its ancestors (the shell or terminal it was started
/// from). The response engine never acts on these.
pub fn self_lineage_pids() -> Vec<u32> {
    let src = process_source();
    let me = std::process::id();
    let mut pids: Vec<u32> = lineage(src.as_ref(), me).into_iter().map(|p| p.pid).collect();
    if !pids.contains(&me) {
        pids.push(me);
    }
    pids
}

/// Whether the file system keeps last-access times, which the `poll`
/// backend needs in order to notice plain reads. `None` = unknown.
pub fn last_access_updates_enabled() -> Option<bool> {
    #[cfg(windows)]
    {
        windows::last_access_enabled()
    }
    #[cfg(unix)]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl_admin_only_recognition() {
        // what protect_home produces
        assert!(sddl_is_admin_only("O:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)", true));
        assert!(sddl_is_admin_only("O:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true));
        // files inside inherit
        assert!(sddl_is_admin_only("O:BAD:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)", false));
        // the root must not inherit from a user-writable parent
        assert!(!sddl_is_admin_only(
            "O:BAD:AI(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)",
            true
        ));
        // owned by an ordinary account: the owner can always change the permissions
        assert!(!sddl_is_admin_only(
            "O:S-1-5-21-1111111111-222222222-333333333-1001D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
            true
        ));
        // an entry for anyone else
        assert!(!sddl_is_admin_only(
            "O:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)",
            true
        ));
        assert!(!sddl_is_admin_only(
            "O:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)",
            true
        ));
        assert!(!sddl_is_admin_only("O:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;WD)", true));
        // no entries at all, or garbage
        assert!(!sddl_is_admin_only("O:BAD:PAI", true));
        assert!(!sddl_is_admin_only("", true));
        assert!(!sddl_is_admin_only("D:PAI(A;OICI;FA;;;BA)", true));
    }

    #[test]
    fn an_unprivileged_process_needs_no_folder_trust() {
        if !is_elevated() {
            let dir = tempfile::tempdir().unwrap();
            assert!(folder_is_trusted_for_elevation(dir.path()));
        }
    }
}
