//! The response engine (module 7).
//!
//! Everything it can do happens on the protected machine: log, notify,
//! suspend or terminate a *local* process, or move that process's program
//! file into a local quarantine folder. There is no network action and
//! nothing is ever sent to, or done to, the attacker's systems.
//!
//! The policy (`decide`) is pure and unit-tested; the side effects go
//! through the `ProcessControl` trait.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{Action, ResponseConfig};
use crate::events::Alert;
use crate::paths::Layout;
use crate::process::{is_protected, Allowlist, ProcessControl, ProcessInfo};
use crate::util;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    /// What the configuration asked for before safety limits were applied.
    pub requested: Action,
    pub reason: String,
}

/// Limits that apply no matter what the configuration says.
pub struct Guard {
    /// flare-guard itself and its ancestors (the terminal it runs in).
    pub self_pids: Vec<u32>,
    pub allow: Allowlist,
}

/// Decide what to do about an alert.
pub fn decide(alert: &Alert, cfg: &ResponseConfig, guard: &Guard) -> Decision {
    let requested = cfg.per_rule.get(&alert.rule).copied().unwrap_or(cfg.mode);
    let limit = |reason: &str| Decision {
        action: Action::Alert,
        requested,
        reason: reason.to_string(),
    };
    if requested == Action::Alert {
        return Decision {
            action: Action::Alert,
            requested,
            reason: "configured response is alert-only".into(),
        };
    }
    let Some(p) = &alert.process else {
        return limit("the process could not be identified, so there is nothing to act on");
    };
    if p.name == "?" {
        return limit("the process had already exited");
    }
    if alert.severity < cfg.min_severity_for_action {
        return limit("severity is below response.min_severity_for_action");
    }
    if guard.self_pids.contains(&p.pid) {
        return limit("the process is flare-guard itself or the shell it runs in");
    }
    if is_protected(p) {
        return limit("the process is a protected operating-system component");
    }
    if guard.allow.allows(p) {
        return limit("the process is on the allowlist");
    }
    let mut action = requested;
    let mut reason = format!("configured response for '{}'", alert.rule);
    if alert.has_tag("ai_agent") && action > cfg.ai_agent_mode {
        action = cfg.ai_agent_mode;
        reason = "an AI coding agent is in the process chain; limited by response.ai_agent_mode".into();
    }
    Decision {
        action,
        requested,
        reason,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspendedProcess {
    pub pid: u32,
    pub name: String,
    #[serde(default)]
    pub exe: Option<String>,
    pub time: i64,
    pub alert_id: String,
}

pub fn suspended_list(layout: &Layout) -> Vec<SuspendedProcess> {
    fs::read_to_string(layout.suspended_path())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_suspended(layout: &Layout, list: &[SuspendedProcess]) -> Result<()> {
    util::atomic_write(&layout.suspended_path(), &serde_json::to_vec_pretty(list)?)?;
    Ok(())
}

/// Remove and return the record for `pid`. `flare resume` / `flare kill`
/// only act on processes flare-guard itself suspended.
pub fn take_suspended(layout: &Layout, pid: u32) -> Result<Option<SuspendedProcess>> {
    let mut list = suspended_list(layout);
    let Some(idx) = list.iter().position(|s| s.pid == pid) else {
        return Ok(None);
    };
    let rec = list.remove(idx);
    save_suspended(layout, &list)?;
    Ok(Some(rec))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub original: String,
    pub stored: String,
    pub sha256: String,
    pub time: i64,
    pub alert_id: String,
}

fn quarantine_index(layout: &Layout) -> PathBuf {
    layout.quarantine_dir().join("index.json")
}

pub fn quarantine_list(layout: &Layout) -> Vec<QuarantineRecord> {
    fs::read_to_string(quarantine_index(layout))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

const NEVER_QUARANTINE: &[&str] = &[
    "node",
    "python",
    "python3",
    "pythonw",
    "py",
    "powershell",
    "pwsh",
    "cmd",
    "bash",
    "sh",
    "zsh",
    "java",
    "javaw",
    "ruby",
    "perl",
    "php",
    "deno",
    "bun",
    "npm",
    "npx",
    "git",
    "code",
    "cursor",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "conhost",
    "windowsterminal",
    "wt",
    "explorer",
    "chrome",
    "msedge",
    "firefox",
    "brave",
    "dotnet",
    "cargo",
    "go",
];

/// Whether moving this program file away is safe. Interpreters, shells,
/// browsers and anything installed system-wide are never moved: they are
/// tools the attack abused, not the attack itself, and removing them would
/// break the user's machine.
pub fn quarantine_eligibility(p: &ProcessInfo, user_home: &Path) -> Result<PathBuf, String> {
    let Some(exe) = &p.exe else {
        return Err("program path unknown".into());
    };
    if NEVER_QUARANTINE.contains(&p.stem().as_str()) {
        return Err(format!("{} is a general-purpose tool, not the malware itself", p.name));
    }
    let path = PathBuf::from(exe);
    if !util::norm_path(&path).starts_with(&util::norm_path(user_home)) {
        return Err("program is installed outside the user profile".into());
    }
    match fs::symlink_metadata(&path) {
        Ok(m) if m.is_file() => Ok(path),
        Ok(_) => Err("program path is not a regular file".into()),
        Err(e) => Err(format!("program file not accessible: {e}")),
    }
}

/// Move a program file into the quarantine folder and record where it came
/// from. The file is renamed so it cannot be launched by accident.
pub fn quarantine_file(layout: &Layout, exe: &Path, alert_id: &str, now: i64) -> Result<QuarantineRecord> {
    let dir = layout.quarantine_dir();
    fs::create_dir_all(&dir)?;
    let data = fs::read(exe).with_context(|| format!("cannot read {}", exe.display()))?;
    let sha = util::sha256_hex(&data);
    let id = format!("q{}-{}", now, &sha[..8]);
    let stored = dir.join(format!("{id}.quarantined"));
    if fs::rename(exe, &stored).is_err() {
        // Different volume: copy, then delete the original.
        fs::write(&stored, &data)?;
        fs::remove_file(exe).with_context(|| format!("cannot remove {}", exe.display()))?;
    }
    let rec = QuarantineRecord {
        id,
        original: exe.to_string_lossy().into_owned(),
        stored: stored.to_string_lossy().into_owned(),
        sha256: sha,
        time: now,
        alert_id: alert_id.to_string(),
    };
    let mut list = quarantine_list(layout);
    list.push(rec.clone());
    util::atomic_write(&quarantine_index(layout), &serde_json::to_vec_pretty(&list)?)?;
    Ok(rec)
}

/// Put a quarantined file back where it was (false-positive recovery).
pub fn quarantine_restore(layout: &Layout, id: &str) -> Result<QuarantineRecord> {
    let mut list = quarantine_list(layout);
    let Some(idx) = list.iter().position(|r| r.id == id) else {
        bail!("no quarantined item with id {id}")
    };
    let rec = list[idx].clone();
    let original = PathBuf::from(&rec.original);
    if original.exists() {
        bail!("{} already exists; move it away first", original.display());
    }
    if let Some(parent) = original.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::rename(&rec.stored, &original).is_err() {
        fs::copy(&rec.stored, &original)?;
        fs::remove_file(&rec.stored)?;
    }
    list.remove(idx);
    util::atomic_write(&quarantine_index(layout), &serde_json::to_vec_pretty(&list)?)?;
    Ok(rec)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub action: Action,
    pub note: String,
}

/// Carry out a decision. Failures degrade to "alert" with an explanation;
/// they never stop the alert itself from being delivered.
pub fn execute(
    decision: &Decision,
    alert: &Alert,
    ctl: &dyn ProcessControl,
    layout: &Layout,
    user_home: &Path,
    now: i64,
) -> Outcome {
    let note_limit = |d: &Decision| {
        if d.requested != d.action {
            format!("{} (configured: {})", d.reason, d.requested.as_str())
        } else {
            String::new()
        }
    };
    let Some(p) = &alert.process else {
        return Outcome {
            action: Action::Alert,
            note: note_limit(decision),
        };
    };
    match decision.action {
        Action::Alert => Outcome {
            action: Action::Alert,
            note: note_limit(decision),
        },
        Action::Suspend => match ctl.suspend(p.pid) {
            Ok(()) => {
                let mut list = suspended_list(layout);
                list.retain(|s| s.pid != p.pid);
                list.push(SuspendedProcess {
                    pid: p.pid,
                    name: p.name.clone(),
                    exe: p.exe.clone(),
                    time: now,
                    alert_id: alert.id.clone(),
                });
                let _ = save_suspended(layout, &list);
                Outcome {
                    action: Action::Suspend,
                    note: format!(
                        "process frozen; decide with `flare resume {0}` or `flare kill {0}`",
                        p.pid
                    ),
                }
            }
            Err(e) => Outcome {
                action: Action::Alert,
                note: format!("could not suspend pid {}: {e}", p.pid),
            },
        },
        Action::Kill => match ctl.kill(p.pid) {
            Ok(()) => Outcome {
                action: Action::Kill,
                note: "process terminated".into(),
            },
            Err(e) => Outcome {
                action: Action::Alert,
                note: format!("could not terminate pid {}: {e}", p.pid),
            },
        },
        Action::Quarantine => {
            if let Err(e) = ctl.kill(p.pid) {
                return Outcome {
                    action: Action::Alert,
                    note: format!("could not terminate pid {}: {e}", p.pid),
                };
            }
            match quarantine_eligibility(p, user_home) {
                Err(why) => Outcome {
                    action: Action::Kill,
                    note: format!("process terminated; program file not quarantined: {why}"),
                },
                Ok(exe) => {
                    // The image may stay locked for a moment after termination.
                    let mut last = String::new();
                    for _ in 0..10 {
                        match quarantine_file(layout, &exe, &alert.id, now) {
                            Ok(rec) => {
                                return Outcome {
                                    action: Action::Quarantine,
                                    note: format!("process terminated; program moved to quarantine (id {})", rec.id),
                                }
                            }
                            Err(e) => last = format!("{e:#}"),
                        }
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                    Outcome {
                        action: Action::Kill,
                        note: format!("process terminated; quarantine failed: {last}"),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Severity;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockCtl {
        calls: Mutex<Vec<String>>,
        fail: bool,
    }
    impl ProcessControl for MockCtl {
        fn suspend(&self, pid: u32) -> Result<()> {
            self.calls.lock().unwrap().push(format!("suspend {pid}"));
            if self.fail {
                bail!("access denied")
            }
            Ok(())
        }
        fn resume(&self, pid: u32) -> Result<()> {
            self.calls.lock().unwrap().push(format!("resume {pid}"));
            Ok(())
        }
        fn kill(&self, pid: u32) -> Result<()> {
            self.calls.lock().unwrap().push(format!("kill {pid}"));
            if self.fail {
                bail!("access denied")
            }
            Ok(())
        }
    }

    fn alert(rule: &str, sev: Severity, proc_: Option<ProcessInfo>, tags: &[&str]) -> Alert {
        Alert {
            id: "a1".into(),
            time: 1,
            rule: rule.into(),
            severity: sev,
            source: "builtin".into(),
            message: String::new(),
            decoy: None,
            paths: vec![],
            count: 1,
            event: None,
            process: proc_,
            chain: vec![],
            tags: tags.iter().map(|s| s.to_string()).collect(),
            action: String::new(),
            action_note: String::new(),
        }
    }

    fn proc_(pid: u32, name: &str, exe: Option<&str>) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: None,
            name: name.into(),
            exe: exe.map(Into::into),
            cmdline: None,
        }
    }

    fn guard() -> Guard {
        Guard {
            self_pids: vec![4242, 4000],
            allow: Allowlist::from_patterns(vec!["MyBackup.exe".into()]),
        }
    }

    fn cfg(mode: Action) -> ResponseConfig {
        ResponseConfig {
            mode,
            ..ResponseConfig::default()
        }
    }

    #[test]
    fn default_is_alert_only() {
        let a = alert(
            "decoy_access",
            Severity::Critical,
            Some(proc_(900, "stealer.exe", None)),
            &[],
        );
        let d = decide(&a, &ResponseConfig::default(), &guard());
        assert_eq!(d.action, Action::Alert);
    }

    #[test]
    fn configured_action_applies_to_ordinary_processes() {
        let a = alert(
            "decoy_access",
            Severity::High,
            Some(proc_(900, "stealer.exe", None)),
            &[],
        );
        assert_eq!(decide(&a, &cfg(Action::Suspend), &guard()).action, Action::Suspend);
        assert_eq!(decide(&a, &cfg(Action::Kill), &guard()).action, Action::Kill);
        assert_eq!(
            decide(&a, &cfg(Action::Quarantine), &guard()).action,
            Action::Quarantine
        );
    }

    #[test]
    fn safety_limits_always_win() {
        let c = cfg(Action::Kill);
        let g = guard();
        let cases: Vec<(Alert, &str)> = vec![
            (
                alert("decoy_access", Severity::High, None, &["unattributed"]),
                "could not be identified",
            ),
            (
                alert("decoy_access", Severity::High, Some(proc_(900, "?", None)), &[]),
                "already exited",
            ),
            (
                alert(
                    "credential_hunt",
                    Severity::Medium,
                    Some(proc_(900, "x.exe", None)),
                    &[],
                ),
                "below",
            ),
            (
                alert(
                    "decoy_access",
                    Severity::High,
                    Some(proc_(4242, "flare.exe", None)),
                    &[],
                ),
                "flare-guard itself",
            ),
            (
                alert("decoy_access", Severity::High, Some(proc_(4000, "pwsh.exe", None)), &[]),
                "flare-guard itself",
            ),
            (
                alert("decoy_access", Severity::High, Some(proc_(700, "lsass.exe", None)), &[]),
                "protected",
            ),
            (
                alert("decoy_access", Severity::High, Some(proc_(4, "System", None)), &[]),
                "protected",
            ),
            (
                alert(
                    "decoy_access",
                    Severity::High,
                    Some(proc_(901, "MyBackup.exe", None)),
                    &[],
                ),
                "allowlist",
            ),
        ];
        for (a, why) in cases {
            let d = decide(&a, &c, &g);
            assert_eq!(d.action, Action::Alert, "{:?}", a.process);
            assert_eq!(d.requested, Action::Kill);
            assert!(d.reason.contains(why), "reason '{}' should mention '{why}'", d.reason);
        }
    }

    #[test]
    fn ai_agents_are_capped_and_per_rule_overrides_apply() {
        let mut c = cfg(Action::Kill);
        let a = alert(
            "decoy_access",
            Severity::High,
            Some(proc_(900, "claude.exe", None)),
            &["ai_agent"],
        );
        assert_eq!(
            decide(&a, &c, &guard()).action,
            Action::Alert,
            "default ai_agent_mode is alert"
        );
        c.ai_agent_mode = Action::Suspend;
        assert_eq!(decide(&a, &c, &guard()).action, Action::Suspend);

        c.per_rule.insert("decoy_sweep".into(), Action::Quarantine);
        c.per_rule.insert("decoy_access".into(), Action::Alert);
        let sweep = alert("decoy_sweep", Severity::Critical, Some(proc_(900, "x.exe", None)), &[]);
        assert_eq!(decide(&sweep, &c, &guard()).action, Action::Quarantine);
        let access = alert("decoy_access", Severity::High, Some(proc_(900, "x.exe", None)), &[]);
        assert_eq!(decide(&access, &c, &guard()).action, Action::Alert);
    }

    #[test]
    fn execute_suspend_records_the_process_for_resume() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout {
            home: dir.path().to_path_buf(),
        };
        let ctl = MockCtl::default();
        let a = alert(
            "decoy_access",
            Severity::High,
            Some(proc_(900, "stealer.exe", None)),
            &[],
        );
        let d = decide(&a, &cfg(Action::Suspend), &guard());
        let o = execute(&d, &a, &ctl, &layout, dir.path(), 50);
        assert_eq!(o.action, Action::Suspend);
        assert_eq!(*ctl.calls.lock().unwrap(), ["suspend 900"]);
        assert_eq!(suspended_list(&layout)[0].pid, 900);
        assert!(
            take_suspended(&layout, 111).unwrap().is_none(),
            "only processes flare suspended can be resumed/killed"
        );
        assert_eq!(take_suspended(&layout, 900).unwrap().unwrap().name, "stealer.exe");
        assert!(suspended_list(&layout).is_empty());
    }

    #[test]
    fn failures_degrade_to_alert() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout {
            home: dir.path().to_path_buf(),
        };
        let ctl = MockCtl {
            fail: true,
            ..Default::default()
        };
        let a = alert(
            "decoy_access",
            Severity::High,
            Some(proc_(900, "stealer.exe", None)),
            &[],
        );
        for mode in [Action::Suspend, Action::Kill, Action::Quarantine] {
            let d = decide(&a, &cfg(mode), &guard());
            let o = execute(&d, &a, &ctl, &layout, dir.path(), 50);
            assert_eq!(o.action, Action::Alert);
            assert!(o.note.contains("access denied"));
        }
        assert!(suspended_list(&layout).is_empty());
    }

    #[test]
    fn quarantine_moves_only_user_profile_programs_and_can_restore() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout {
            home: dir.path().join("flare"),
        };
        let home = dir.path().join("home");
        fs::create_dir_all(home.join("Downloads")).unwrap();
        let exe = home.join("Downloads").join("invoice_viewer.exe");
        fs::write(&exe, b"pretend malware").unwrap();
        let ctl = MockCtl::default();

        let a = alert(
            "decoy_sweep",
            Severity::Critical,
            Some(proc_(900, "invoice_viewer.exe", Some(exe.to_str().unwrap()))),
            &[],
        );
        let d = decide(&a, &cfg(Action::Quarantine), &guard());
        let o = execute(&d, &a, &ctl, &layout, &home, 77);
        assert_eq!(o.action, Action::Quarantine, "{}", o.note);
        assert!(!exe.exists());
        let list = quarantine_list(&layout);
        assert_eq!(list.len(), 1);
        assert!(Path::new(&list[0].stored).exists());
        assert!(list[0].stored.ends_with(".quarantined"));

        let rec = quarantine_restore(&layout, &list[0].id).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"pretend malware");
        assert_eq!(rec.original, exe.to_string_lossy());
        assert!(quarantine_list(&layout).is_empty());
        assert!(quarantine_restore(&layout, "nope").is_err());

        // interpreters and system-wide programs are terminated but never moved
        let node = home.join("node.exe");
        fs::write(&node, b"node").unwrap();
        let a = alert(
            "decoy_sweep",
            Severity::Critical,
            Some(proc_(901, "node.exe", Some(node.to_str().unwrap()))),
            &[],
        );
        let o = execute(
            &decide(&a, &cfg(Action::Quarantine), &guard()),
            &a,
            &ctl,
            &layout,
            &home,
            78,
        );
        assert_eq!(o.action, Action::Kill);
        assert!(node.exists());
        let outside = dir.path().join("elsewhere.exe");
        fs::write(&outside, b"x").unwrap();
        let a = alert(
            "decoy_sweep",
            Severity::Critical,
            Some(proc_(902, "elsewhere.exe", Some(outside.to_str().unwrap()))),
            &[],
        );
        let o = execute(
            &decide(&a, &cfg(Action::Quarantine), &guard()),
            &a,
            &ctl,
            &layout,
            &home,
            79,
        );
        assert_eq!(o.action, Action::Kill);
        assert!(outside.exists());
    }
}
