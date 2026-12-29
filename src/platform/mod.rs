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

/// Restrict flare-guard's state folder so other accounts (and, on Windows,
/// non-elevated processes of the same user) cannot read the decoy list.
pub fn protect_state_dir(dir: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        windows::protect_dir(dir)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
}

/// Undo `protect_state_dir`.
pub fn unprotect_state_dir(dir: &Path) -> Result<()> {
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
