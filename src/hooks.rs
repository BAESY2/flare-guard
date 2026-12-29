//! Extension points that need no recompiling.
//!
//! * **Responder hooks** run when an alert fires: a command (the alert is
//!   piped to its stdin as JSON and summarised in `FLARE_ALERT_*` variables)
//!   or a webhook (the same JSON is POSTed).
//! * **Detector plugins** are long-running programs that receive file events
//!   as JSON lines on stdin and may print alerts as JSON lines on stdout.
//!
//! Hooks only ever receive alert metadata about the local machine. They are
//! never given decoy contents, the seed, or anything about a remote party,
//! and plugin alerts pass through the same response policy and safety
//! limits as built-in ones.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Sender, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::config::{DetectorHook, HookKind, ResponderHook, Severity};
use crate::detect::BUILTIN_RULES;
use crate::events::{Alert, FileEvent};
use crate::process::ProcessInfo;

pub const ALERT_SCHEMA: &str = "flare-guard.alert.v1";
pub const EVENT_SCHEMA: &str = "flare-guard.events.v1";

/// The JSON document handed to responder hooks.
pub fn alert_payload(alert: &Alert) -> serde_json::Value {
    let mut v = serde_json::to_value(alert).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        obj.insert("schema".into(), json!(ALERT_SCHEMA));
        obj.insert("time_rfc3339".into(), json!(crate::util::rfc3339(alert.time)));
        obj.insert("version".into(), json!(crate::VERSION));
    }
    v
}

pub fn hook_matches(hook: &ResponderHook, alert: &Alert) -> bool {
    alert.severity >= hook.min_severity && (hook.rules.is_empty() || hook.rules.iter().any(|r| r == &alert.rule))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookResult {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

fn hook_label(hook: &ResponderHook, index: usize) -> String {
    if hook.name.is_empty() {
        format!("responder #{}", index + 1)
    } else {
        hook.name.clone()
    }
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Result<Option<std::process::ExitStatus>> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn run_command(hook: &ResponderHook, alert: &Alert, payload: &str) -> Result<String> {
    let program = hook.command.as_deref().unwrap_or("");
    let mut cmd = Command::new(program);
    cmd.args(&hook.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env("FLARE_ALERT_ID", &alert.id)
        .env("FLARE_ALERT_RULE", &alert.rule)
        .env("FLARE_ALERT_SEVERITY", alert.severity.as_str())
        .env("FLARE_ALERT_MESSAGE", &alert.message)
        .env("FLARE_ALERT_ACTION", &alert.action)
        .env("FLARE_ALERT_TIME", alert.time.to_string())
        .env(
            "FLARE_ALERT_PID",
            alert.process.as_ref().map(|p| p.pid.to_string()).unwrap_or_default(),
        )
        .env(
            "FLARE_ALERT_PROCESS",
            alert.process.as_ref().map(|p| p.name.clone()).unwrap_or_default(),
        )
        .env(
            "FLARE_ALERT_DECOY",
            alert.decoy.as_ref().map(|d| d.path.clone()).unwrap_or_default(),
        )
        .env("FLARE_ALERT_TAGS", alert.tags.join(","));
    let mut child = cmd.spawn().with_context(|| format!("cannot start '{program}'"))?;
    if let Some(mut stdin) = child.stdin.take() {
        // A hook that does not read stdin must not block us.
        let _ = stdin.write_all(payload.as_bytes());
        let _ = stdin.write_all(b"\n");
    }
    let stderr = child.stderr.take();
    let err_reader = thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut e) = stderr {
            let _ = e.by_ref().take(4096).read_to_string(&mut s);
        }
        s
    });
    match wait_with_timeout(&mut child, Duration::from_secs(hook.timeout_secs))? {
        Some(status) if status.success() => Ok("exit 0".into()),
        Some(status) => {
            let err = err_reader.join().unwrap_or_default();
            anyhow::bail!("exited with {status}: {}", err.trim())
        }
        None => anyhow::bail!("timed out after {}s and was stopped", hook.timeout_secs),
    }
}

fn run_webhook(hook: &ResponderHook, payload: &str) -> Result<String> {
    let url = hook.url.as_deref().unwrap_or("");
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(hook.timeout_secs))
        .redirects(0)
        .build();
    let mut req = agent
        .post(url)
        .set("Content-Type", "application/json")
        .set("User-Agent", concat!("flare-guard/", env!("CARGO_PKG_VERSION")));
    for (k, v) in &hook.headers {
        req = req.set(k, v);
    }
    match req.send_string(payload) {
        Ok(resp) => Ok(format!("HTTP {}", resp.status())),
        Err(ureq::Error::Status(code, _)) => anyhow::bail!("HTTP {code}"),
        Err(e) => anyhow::bail!("{e}"),
    }
}

/// Run one responder synchronously.
pub fn run_responder(hook: &ResponderHook, index: usize, alert: &Alert) -> HookResult {
    let name = hook_label(hook, index);
    let payload = alert_payload(alert).to_string();
    let result = match hook.kind {
        HookKind::Command => run_command(hook, alert, &payload),
        HookKind::Webhook => run_webhook(hook, &payload),
    };
    match result {
        Ok(detail) => HookResult { name, ok: true, detail },
        Err(e) => HookResult {
            name,
            ok: false,
            detail: format!("{e:#}"),
        },
    }
}

/// Start every matching responder on its own thread so a slow script never
/// delays detection. Join the handles to collect results.
pub fn dispatch(hooks: &[ResponderHook], alert: &Alert) -> Vec<JoinHandle<HookResult>> {
    hooks
        .iter()
        .enumerate()
        .filter(|(_, h)| hook_matches(h, alert))
        .map(|(i, h)| {
            let hook = h.clone();
            let alert = alert.clone();
            thread::spawn(move || run_responder(&hook, i, &alert))
        })
        .collect()
}

/// An alert reported by a detector plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginAlert {
    pub plugin: String,
    pub rule: String,
    pub severity: Severity,
    pub message: String,
    pub pid: Option<u32>,
    pub path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PluginLine {
    #[serde(default, rename = "type")]
    kind: Option<String>,
    rule: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    path: Option<String>,
}

/// Parse one line of plugin output. Anything that is not a well-formed
/// alert object is ignored, so plugins can log freely.
pub fn parse_plugin_line(plugin: &str, line: &str) -> Option<PluginAlert> {
    let line = line.trim();
    if !line.starts_with('{') {
        return None;
    }
    let parsed: PluginLine = serde_json::from_str(line).ok()?;
    if parsed.kind.as_deref().map(|k| k != "alert").unwrap_or(false) {
        return None;
    }
    let raw_rule = parsed.rule?;
    let mut rule: String = raw_rule
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(48)
        .collect();
    if rule.is_empty() {
        return None;
    }
    if BUILTIN_RULES.contains(&rule.as_str()) {
        rule = format!("plugin-{rule}");
    }
    let severity = parsed
        .severity
        .as_deref()
        .and_then(Severity::parse)
        .unwrap_or(Severity::Medium);
    let message: String = parsed.message.unwrap_or_default().chars().take(500).collect();
    Some(PluginAlert {
        plugin: plugin.to_string(),
        rule,
        severity,
        message,
        pid: parsed.pid,
        path: parsed.path,
    })
}

#[derive(Serialize)]
struct EventLine<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    time_ms: i64,
    event: &'static str,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process: Option<&'a ProcessInfo>,
    decoy: bool,
}

pub fn event_line(ev: &FileEvent, process: Option<&ProcessInfo>, is_decoy: bool) -> String {
    serde_json::to_string(&EventLine {
        kind: "event",
        time_ms: ev.time_ms,
        event: ev.kind.as_str(),
        path: ev.path.to_string_lossy().into_owned(),
        pid: ev.pid,
        process,
        decoy: is_decoy,
    })
    .unwrap_or_default()
}

/// A running detector plugin.
pub struct DetectorPlugin {
    pub name: String,
    tx: SyncSender<String>,
    child: Child,
    alive: Arc<AtomicBool>,
    dropped: u64,
}

impl DetectorPlugin {
    pub fn spawn(hook: &DetectorHook, out: Sender<PluginAlert>) -> Result<DetectorPlugin> {
        let mut child = Command::new(&hook.command)
            .args(&hook.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("cannot start detector plugin '{}' ({})", hook.name, hook.command))?;
        let mut stdin = child.stdin.take().context("plugin stdin unavailable")?;
        let stdout = child.stdout.take().context("plugin stdout unavailable")?;
        let alive = Arc::new(AtomicBool::new(true));
        let (tx, rx) = sync_channel::<String>(4096);

        let alive_w = alive.clone();
        thread::spawn(move || {
            let hello = json!({"type": "hello", "schema": EVENT_SCHEMA, "version": crate::VERSION}).to_string();
            if writeln!(stdin, "{hello}").is_err() {
                alive_w.store(false, Ordering::SeqCst);
                return;
            }
            while let Ok(line) = rx.recv() {
                if writeln!(stdin, "{line}").is_err() || stdin.flush().is_err() {
                    break;
                }
            }
            alive_w.store(false, Ordering::SeqCst);
        });

        let alive_r = alive.clone();
        let name = hook.name.clone();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if let Some(alert) = parse_plugin_line(&name, &line) {
                    if out.send(alert).is_err() {
                        break;
                    }
                }
            }
            alive_r.store(false, Ordering::SeqCst);
        });

        Ok(DetectorPlugin {
            name: hook.name.clone(),
            tx,
            child,
            alive,
            dropped: 0,
        })
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    /// Queue an event for the plugin. Never blocks: if the plugin cannot keep
    /// up, events are dropped and counted.
    pub fn send(&mut self, line: &str) {
        if !self.is_alive() {
            return;
        }
        match self.tx.try_send(line.to_string()) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => self.dropped += 1,
            Err(TrySendError::Disconnected(_)) => self.alive.store(false, Ordering::SeqCst),
        }
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.alive.store(false, Ordering::SeqCst);
    }
}

impl Drop for DetectorPlugin {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{DecoyRef, EventKind};
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn alert() -> Alert {
        Alert {
            id: "a1-1".into(),
            time: 1_780_000_000,
            rule: "decoy_access".into(),
            severity: Severity::High,
            source: "builtin".into(),
            message: "stealer.exe (pid 600) opened the decoy".into(),
            decoy: Some(DecoyRef {
                slot: "builtin/env-file/0".into(),
                kind: "env_file".into(),
                path: "C:\\Users\\me\\.env.prod".into(),
                canary: "c0ffee".into(),
            }),
            paths: vec![],
            count: 1,
            event: Some(EventKind::Open),
            process: Some(ProcessInfo {
                pid: 600,
                ppid: Some(100),
                name: "stealer.exe".into(),
                exe: None,
                cmdline: None,
            }),
            chain: vec![],
            tags: vec!["script_host".into()],
            action: "alert".into(),
            action_note: String::new(),
        }
    }

    fn command_hook(script: &str) -> ResponderHook {
        let (command, args) = if cfg!(windows) {
            ("cmd".to_string(), vec!["/C".to_string(), script.to_string()])
        } else {
            ("sh".to_string(), vec!["-c".to_string(), script.to_string()])
        };
        ResponderHook {
            name: "test".into(),
            kind: HookKind::Command,
            command: Some(command),
            args,
            url: None,
            headers: BTreeMap::new(),
            min_severity: Severity::Low,
            rules: vec![],
            timeout_secs: 10,
        }
    }

    #[test]
    fn payload_is_versioned_and_contains_no_decoy_content() {
        let v = alert_payload(&alert());
        assert_eq!(v["schema"], ALERT_SCHEMA);
        assert_eq!(v["rule"], "decoy_access");
        assert_eq!(v["severity"], "high");
        assert_eq!(v["process"]["pid"], 600);
        assert_eq!(v["decoy"]["kind"], "env_file");
        assert_eq!(v["time_rfc3339"], "2026-05-28T20:26:40Z");
        let text = v.to_string();
        assert!(!text.contains("seed") && !text.contains("markers"));
    }

    #[test]
    fn hooks_filter_by_severity_and_rule() {
        let mut h = command_hook("exit 0");
        assert!(hook_matches(&h, &alert()));
        h.min_severity = Severity::Critical;
        assert!(!hook_matches(&h, &alert()));
        h.min_severity = Severity::Low;
        h.rules = vec!["decoy_sweep".into()];
        assert!(!hook_matches(&h, &alert()));
        h.rules.push("decoy_access".into());
        assert!(hook_matches(&h, &alert()));
    }

    #[test]
    fn command_hook_gets_json_on_stdin_and_env_vars() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let hook = if cfg!(windows) {
            // A script file avoids cmd.exe's quoting rules for inline commands.
            let script = dir.path().join("hook.cmd");
            std::fs::write(
                &script,
                "@echo off\r\necho %FLARE_ALERT_RULE% %FLARE_ALERT_PID%> \"%~dp0out.txt\"\r\nfindstr \"^\" >> \"%~dp0out.txt\"\r\n",
            )
            .unwrap();
            let mut h = command_hook("unused");
            h.args = vec!["/C".into(), script.display().to_string()];
            h
        } else {
            command_hook(&format!(
                "(echo \"$FLARE_ALERT_RULE $FLARE_ALERT_PID\"; cat) > '{}'",
                out.display()
            ))
        };
        let r = run_responder(&hook, 0, &alert());
        assert!(r.ok, "{}", r.detail);
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("decoy_access 600"), "{text}");
        assert!(text.contains("\"schema\":\"flare-guard.alert.v1\""), "{text}");
    }

    #[test]
    fn failing_and_hanging_hooks_are_reported_not_fatal() {
        let r = run_responder(&command_hook("exit 3"), 0, &alert());
        assert!(!r.ok);
        let mut missing = command_hook("x");
        missing.command = Some("flare-guard-no-such-program".into());
        assert!(!run_responder(&missing, 0, &alert()).ok);

        let mut slow = command_hook(if cfg!(windows) {
            "ping -n 30 127.0.0.1 > NUL"
        } else {
            "sleep 30"
        });
        slow.timeout_secs = 1;
        let start = Instant::now();
        let r = run_responder(&slow, 0, &alert());
        assert!(!r.ok && r.detail.contains("timed out"), "{}", r.detail);
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn dispatch_runs_only_matching_hooks() {
        let mut skip = command_hook("exit 0");
        skip.rules = vec!["other".into()];
        let handles = dispatch(&[command_hook("exit 0"), skip], &alert());
        assert_eq!(handles.len(), 1);
        assert!(handles.into_iter().all(|h| h.join().unwrap().ok));
    }

    #[test]
    fn webhook_posts_the_alert_json() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = s.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(idx) = text.find("\r\n\r\n") {
                    let len = text
                        .lines()
                        .find_map(|l| {
                            l.to_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if buf.len() >= idx + 4 + len {
                        break;
                    }
                }
            }
            s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
            String::from_utf8_lossy(&buf).to_string()
        });
        let mut headers = BTreeMap::new();
        headers.insert("X-Token".to_string(), "abc".to_string());
        let hook = ResponderHook {
            name: "wh".into(),
            kind: HookKind::Webhook,
            command: None,
            args: vec![],
            url: Some(format!("http://127.0.0.1:{port}/hook")),
            headers,
            min_severity: Severity::Low,
            rules: vec![],
            timeout_secs: 5,
        };
        let r = run_responder(&hook, 0, &alert());
        assert!(r.ok, "{}", r.detail);
        let req = server.join().unwrap();
        assert!(req.starts_with("POST /hook "));
        assert!(req.to_lowercase().contains("x-token: abc"));
        assert!(req.contains("\"rule\":\"decoy_access\""));
    }

    #[test]
    fn plugin_lines_are_parsed_defensively() {
        let a = parse_plugin_line(
            "p",
            r#"{"type":"alert","rule":"odd-hours","severity":"high","message":"3am access","pid":42,"path":"C:\\x"}"#,
        )
        .unwrap();
        assert_eq!(
            (a.rule.as_str(), a.severity, a.pid),
            ("odd-hours", Severity::High, Some(42))
        );
        assert_eq!(
            parse_plugin_line("p", r#"{"rule":"x"}"#).unwrap().severity,
            Severity::Medium
        );
        assert_eq!(
            parse_plugin_line("p", r#"{"rule":"decoy_access"}"#).unwrap().rule,
            "plugin-decoy_access"
        );
        assert_eq!(parse_plugin_line("p", r#"{"rule":"a b;c$(x)"}"#).unwrap().rule, "abcx");
        assert!(parse_plugin_line("p", "just a log line").is_none());
        assert!(parse_plugin_line("p", r#"{"type":"log","rule":"x"}"#).is_none());
        assert!(parse_plugin_line("p", r#"{"severity":"high"}"#).is_none());
        assert!(parse_plugin_line("p", r#"{"rule":"!!!"}"#).is_none());
        assert!(parse_plugin_line("p", "{ not json").is_none());
    }

    #[test]
    fn event_lines_are_json_with_process_details() {
        let ev = FileEvent {
            time_ms: 5,
            path: PathBuf::from("/home/me/.env.prod"),
            kind: EventKind::Open,
            pid: Some(7),
        };
        let p = ProcessInfo {
            pid: 7,
            ppid: Some(1),
            name: "cat".into(),
            exe: Some("/bin/cat".into()),
            cmdline: None,
        };
        let v: serde_json::Value = serde_json::from_str(&event_line(&ev, Some(&p), true)).unwrap();
        assert_eq!(v["type"], "event");
        assert_eq!(v["event"], "open");
        assert_eq!(v["process"]["name"], "cat");
        assert_eq!(v["decoy"], true);
    }

    #[cfg(unix)]
    #[test]
    fn detector_plugin_roundtrip() {
        use std::sync::mpsc::channel;
        // A plugin that raises an alert for every event whose path mentions "kube".
        let script = r#"while IFS= read -r line; do case "$line" in *kube*) echo '{"type":"alert","rule":"kube-seen","severity":"high","message":"kube file touched","pid":7}';; esac; done"#;
        let hook = DetectorHook {
            name: "sh-plugin".into(),
            command: "sh".into(),
            args: vec!["-c".into(), script.into()],
        };
        let (tx, rx) = channel();
        let mut plugin = DetectorPlugin::spawn(&hook, tx).unwrap();
        let ev = |p: &str| FileEvent {
            time_ms: 1,
            path: PathBuf::from(p),
            kind: EventKind::Open,
            pid: Some(7),
        };
        plugin.send(&event_line(&ev("/home/me/notes.txt"), None, false));
        plugin.send(&event_line(&ev("/home/me/.kube/config"), None, false));
        let got = rx.recv_timeout(Duration::from_secs(10)).expect("plugin alert");
        assert_eq!(got.plugin, "sh-plugin");
        assert_eq!(got.rule, "kube-seen");
        assert_eq!(got.severity, Severity::High);
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "only one alert expected"
        );
        plugin.stop();
        assert!(!plugin.is_alive());
    }
}
