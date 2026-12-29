//! Optional anonymous threat-intel sharing (module 9).
//!
//! Off by default. When enabled, the only thing that leaves the machine is a
//! coarse description of the *behaviour* behind an alert: which rule fired,
//! what kind of decoy, and the shape of the process chain using only
//! well-known public program names. No paths, file names, user names,
//! command lines, decoy contents, canary ids or device identifiers.
//!
//! `flare intel preview` prints exactly what would be sent.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::time::Duration;

use crate::events::Alert;
use crate::process::{stem_of, DEFAULT_AI_AGENTS, DEFAULT_PACKAGE_MANAGERS, DEFAULT_SCRIPT_HOSTS};
use crate::util;

pub const INTEL_SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternReport {
    pub schema: u32,
    pub client: String,
    pub os: String,
    pub rule: String,
    pub severity: String,
    /// Decoy category (e.g. `ssh_key`), never a path or name.
    pub decoy_kind: Option<String>,
    pub event: Option<String>,
    /// Process chain, child first, reduced to public program names.
    pub chain: Vec<String>,
    pub tags: Vec<String>,
    /// Bucketed count: `1`, `2-4`, `5-19`, `20+`.
    pub count_bucket: String,
    /// SHA-256 over rule, decoy kind, chain and tags: lets the backend count
    /// how many devices saw the same pattern without identifying any of them.
    pub pattern_hash: String,
}

const SYSTEM_NAMES: &[&str] = &[
    "explorer",
    "cmd",
    "powershell",
    "pwsh",
    "conhost",
    "svchost",
    "services",
    "winlogon",
    "taskhostw",
    "sihost",
    "windowsterminal",
    "code",
    "cursor",
    "chrome",
    "msedge",
    "firefox",
    "git",
    "ssh",
    "curl",
    "wget",
    "tar",
    "7z",
    "robocopy",
    "xcopy",
    "findstr",
    "where",
    "whoami",
    "systemd",
    "init",
    "login",
    "sshd",
    "tmux",
    "sudo",
];

/// Map a process name to itself if it is a well-known public program,
/// otherwise to `other`. A home-made tool name could identify a person.
pub fn public_name(name: &str) -> String {
    let stem = stem_of(name);
    let known = DEFAULT_AI_AGENTS.contains(&stem.as_str())
        || DEFAULT_PACKAGE_MANAGERS.contains(&stem.as_str())
        || DEFAULT_SCRIPT_HOSTS.contains(&stem.as_str())
        || SYSTEM_NAMES.contains(&stem.as_str());
    if known {
        stem
    } else {
        "other".to_string()
    }
}

fn bucket(n: u32) -> &'static str {
    match n {
        0 | 1 => "1",
        2..=4 => "2-4",
        5..=19 => "5-19",
        _ => "20+",
    }
}

/// Build the anonymous report for an alert. Custom and plugin rule names are
/// user-chosen and therefore collapsed to `custom`.
pub fn report_for(alert: &Alert) -> PatternReport {
    let rule = if alert.source == "builtin" {
        alert.rule.clone()
    } else {
        "custom".to_string()
    };
    let mut chain: Vec<String> = Vec::new();
    if let Some(p) = &alert.process {
        chain.push(public_name(&p.name));
    }
    chain.extend(alert.chain.iter().take(7).map(|p| public_name(&p.name)));
    let mut tags: Vec<String> = alert.tags.clone();
    tags.sort();
    // Kinds from third-party packs are chosen by their authors: share only
    // the built-in vocabulary.
    let decoy_kind = alert.decoy.as_ref().map(|d| {
        if d.slot.starts_with("builtin/") {
            d.kind.clone()
        } else {
            "custom".to_string()
        }
    });
    let canonical = format!(
        "{rule}|{}|{}|{}",
        decoy_kind.as_deref().unwrap_or(""),
        chain.join(">"),
        tags.join(",")
    );
    PatternReport {
        schema: INTEL_SCHEMA,
        client: format!("flare-guard/{}", crate::VERSION),
        os: std::env::consts::OS.to_string(),
        rule,
        severity: alert.severity.as_str().to_string(),
        decoy_kind,
        event: alert.event.map(|e| e.as_str().to_string()),
        chain,
        tags,
        count_bucket: bucket(alert.count).to_string(),
        pattern_hash: util::sha256_hex(canonical.as_bytes()),
    }
}

/// Send a report to `<endpoint>/v1/patterns`.
pub fn submit(endpoint: &str, report: &PatternReport) -> Result<()> {
    let url = format!("{}/v1/patterns", endpoint.trim_end_matches('/'));
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        .redirects(0)
        .build();
    match agent
        .post(&url)
        .set("Content-Type", "application/json")
        .send_string(&serde_json::to_string(report)?)
    {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(code, _)) => anyhow::bail!("intel endpoint answered HTTP {code}"),
        Err(e) => anyhow::bail!("intel endpoint unreachable: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Severity;
    use crate::events::{DecoyRef, EventKind};
    use crate::process::ProcessInfo;

    fn p(name: &str, exe: &str, cmd: &str) -> ProcessInfo {
        ProcessInfo {
            pid: 1234,
            ppid: Some(1),
            name: name.into(),
            exe: Some(exe.into()),
            cmdline: Some(cmd.into()),
        }
    }

    fn alert() -> Alert {
        Alert {
            id: "a1".into(),
            time: 1,
            rule: "decoy_access".into(),
            severity: Severity::Critical,
            source: "builtin".into(),
            message: "claude.exe (pid 1234) opened the decoy C:\\Users\\hong.gildong\\.ssh\\id_ed25519_work".into(),
            decoy: Some(DecoyRef {
                slot: "builtin/ssh-key/0".into(),
                kind: "ssh_key".into(),
                path: "C:\\Users\\hong.gildong\\.ssh\\id_ed25519_work".into(),
                canary: "deadbeefcafe".into(),
            }),
            paths: vec!["C:\\Users\\hong.gildong\\.ssh\\id_ed25519_work".into()],
            count: 3,
            event: Some(EventKind::Open),
            process: Some(p(
                "claude.exe",
                "C:\\Users\\hong.gildong\\bin\\claude.exe",
                "claude -p secret-task",
            )),
            chain: vec![
                p("node.exe", "C:\\nodejs\\node.exe", "node postinstall.js"),
                p("npm.cmd", "C:\\nodejs\\npm.cmd", "npm install evil"),
                p(
                    "gildong-launcher.exe",
                    "C:\\Users\\hong.gildong\\gildong-launcher.exe",
                    "",
                ),
            ],
            tags: vec!["package_manager".into(), "ai_agent".into()],
            action: "alert".into(),
            action_note: String::new(),
        }
    }

    #[test]
    fn report_contains_behaviour_but_nothing_identifying() {
        let r = report_for(&alert());
        assert_eq!(r.rule, "decoy_access");
        assert_eq!(r.decoy_kind.as_deref(), Some("ssh_key"));
        assert_eq!(r.chain, ["claude", "node", "npm", "other"]);
        assert_eq!(r.tags, ["ai_agent", "package_manager"]);
        assert_eq!(r.count_bucket, "2-4");
        // the backend recomputes this hash from the same canonical string
        // (see backend/src/validate.ts and its test)
        assert_eq!(
            r.pattern_hash,
            util::sha256_hex(b"decoy_access|ssh_key|claude>node>npm>other|ai_agent,package_manager")
        );
        let json = serde_json::to_string(&r).unwrap();
        for secret in [
            "gildong",
            "hong",
            "Users",
            "id_ed25519_work",
            "deadbeefcafe",
            "1234",
            "secret-task",
            "postinstall",
            "evil",
        ] {
            assert!(!json.contains(secret), "report leaks '{secret}': {json}");
        }
    }

    #[test]
    fn same_behaviour_hashes_the_same_across_devices() {
        let a = report_for(&alert());
        let mut other = alert();
        other.process.as_mut().unwrap().pid = 999;
        other.decoy.as_mut().unwrap().path = "D:\\someone-else\\key".into();
        other.decoy.as_mut().unwrap().canary = "ffff".into();
        other.count = 2;
        assert_eq!(report_for(&other).pattern_hash, a.pattern_hash);
        other.tags.push("agent_unattended".into());
        assert_ne!(report_for(&other).pattern_hash, a.pattern_hash);
    }

    #[test]
    fn custom_rule_names_are_not_shared() {
        let mut a = alert();
        a.source = "custom".into();
        a.rule = "gildong-private-rule".into();
        assert_eq!(report_for(&a).rule, "custom");
        a.source = "plugin:mine".into();
        assert_eq!(report_for(&a).rule, "custom");
    }

    #[test]
    fn decoy_kinds_from_custom_packs_are_not_shared() {
        let mut a = alert();
        a.decoy.as_mut().unwrap().slot = "gildong-pack/secret-kind/0".into();
        a.decoy.as_mut().unwrap().kind = "gildong_secret_kind".into();
        assert_eq!(report_for(&a).decoy_kind.as_deref(), Some("custom"));
    }

    #[test]
    fn public_names() {
        assert_eq!(public_name("Node.EXE"), "node");
        assert_eq!(public_name("powershell.exe"), "powershell");
        assert_eq!(public_name("kim-family-backup.exe"), "other");
    }
}
