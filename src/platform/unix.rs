//! Unix process lookups and control (development and test platform).

use anyhow::{bail, Result};

use crate::process::{ProcessControl, ProcessInfo, ProcessSource};

pub struct UnixProcesses;

#[cfg(target_os = "linux")]
fn read_proc(pid: u32) -> Option<ProcessInfo> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // pid (comm) state ppid ...  — comm may contain spaces and parentheses.
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let name = stat.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = stat.get(close + 1..)?.split_whitespace().collect();
    let ppid = rest.get(1).and_then(|s| s.parse::<u32>().ok());
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok().and_then(|b| {
        let s = b
            .split(|c| *c == 0)
            .filter(|p| !p.is_empty())
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    });
    // Prefer the real binary name over the (15-char, renameable) comm.
    let name = exe
        .as_deref()
        .and_then(|e| e.rsplit('/').next())
        .map(|s| s.trim_end_matches(" (deleted)").to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(name);
    Some(ProcessInfo {
        pid,
        ppid,
        name,
        exe,
        cmdline,
    })
}

#[cfg(not(target_os = "linux"))]
fn read_proc(pid: u32) -> Option<ProcessInfo> {
    let out = std::process::Command::new("ps")
        .args(["-o", "ppid=,comm=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next()?.trim();
    let (ppid, comm) = line.split_once(char::is_whitespace)?;
    let comm = comm.trim();
    let name = comm.rsplit('/').next().unwrap_or(comm).to_string();
    let exe = if comm.starts_with('/') {
        Some(comm.to_string())
    } else {
        None
    };
    Some(ProcessInfo {
        pid,
        ppid: ppid.trim().parse().ok(),
        name,
        exe,
        cmdline: None,
    })
}

impl ProcessSource for UnixProcesses {
    fn info(&self, pid: u32) -> Option<ProcessInfo> {
        read_proc(pid)
    }
}

pub struct UnixControl;

fn signal(pid: u32, sig: libc::c_int) -> Result<()> {
    if pid <= 1 {
        bail!("refusing to signal pid {pid}");
    }
    // SAFETY: kill() with a positive pid and a valid signal number.
    let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
    if rc == 0 {
        Ok(())
    } else {
        bail!("{}", std::io::Error::last_os_error())
    }
}

impl ProcessControl for UnixControl {
    fn suspend(&self, pid: u32) -> Result<()> {
        signal(pid, libc::SIGSTOP)
    }
    fn resume(&self, pid: u32) -> Result<()> {
        signal(pid, libc::SIGCONT)
    }
    fn kill(&self, pid: u32) -> Result<()> {
        signal(pid, libc::SIGKILL)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::lineage;

    #[test]
    fn own_process_is_visible_with_a_parent() {
        let me = UnixProcesses.info(std::process::id()).expect("own process");
        assert_eq!(me.pid, std::process::id());
        assert!(me.ppid.is_some());
        assert!(!me.name.is_empty());
        assert!(!lineage(&UnixProcesses, std::process::id()).is_empty());
        assert!(UnixProcesses.info(0x7fff_fff0).is_none());
    }

    #[test]
    fn suspend_resume_kill_a_child() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id();
        UnixControl.suspend(pid).unwrap();
        #[cfg(target_os = "linux")]
        {
            std::thread::sleep(std::time::Duration::from_millis(100));
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
            let state = stat[stat.rfind(')').unwrap() + 2..].chars().next().unwrap();
            assert_eq!(state, 'T', "process should be stopped");
        }
        UnixControl.resume(pid).unwrap();
        UnixControl.kill(pid).unwrap();
        let status = child.wait().unwrap();
        assert!(!status.success());
        assert!(UnixControl.kill(1).is_err());
    }
}
