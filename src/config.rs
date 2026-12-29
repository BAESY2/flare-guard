//! The human-editable configuration file (`config.toml`).
//!
//! Unknown keys are rejected so that a typo is reported instead of being
//! silently ignored. `config.example.toml` in the repository is the
//! documented template and is kept in sync with the defaults by a test.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::paths::ANCHOR_NAMES;

pub const EXAMPLE_CONFIG: &str = include_str!("../config.example.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
    pub fn parse(s: &str) -> Option<Severity> {
        Some(match s.trim().to_lowercase().as_str() {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => return None,
        })
    }
    pub fn bump(self) -> Severity {
        match self {
            Severity::Info => Severity::Low,
            Severity::Low => Severity::Medium,
            Severity::Medium => Severity::High,
            _ => Severity::Critical,
        }
    }
}

/// Response actions, ordered from mildest to strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Alert,
    Suspend,
    Kill,
    Quarantine,
}

impl Action {
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::Alert => "alert",
            Action::Suspend => "suspend",
            Action::Kill => "kill",
            Action::Quarantine => "quarantine",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Density {
    Low,
    Normal,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    Auto,
    Etw,
    Poll,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneralConfig {
    pub language: String,
    pub protect_state: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        GeneralConfig {
            language: "auto".into(),
            protect_state: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DecoysConfig {
    pub density: Density,
    pub count: u32,
    pub disable_kinds: Vec<String>,
    pub enable_kinds: Vec<String>,
    pub languages: Vec<String>,
    pub anchors: Vec<String>,
    pub exclude_dirs: Vec<String>,
    pub packs: Vec<String>,
    pub builtin_pack: bool,
}

pub const MAX_DECOYS: u32 = 64;

impl Default for DecoysConfig {
    fn default() -> Self {
        DecoysConfig {
            density: Density::Normal,
            count: 0,
            disable_kinds: vec![],
            enable_kinds: vec![],
            languages: vec!["auto".into()],
            anchors: ANCHOR_NAMES.iter().map(|s| s.to_string()).collect(),
            exclude_dirs: vec![],
            packs: vec![],
            builtin_pack: true,
        }
    }
}

impl DecoysConfig {
    pub fn target_count(&self) -> usize {
        if self.count > 0 {
            return self.count.min(MAX_DECOYS) as usize;
        }
        match self.density {
            Density::Low => 8,
            Density::Normal => 14,
            Density::High => 24,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RotationConfig {
    pub interval_hours: u64,
    pub on_touch: bool,
}

impl Default for RotationConfig {
    fn default() -> Self {
        RotationConfig {
            interval_hours: 168,
            on_touch: true,
        }
    }
}

fn default_processes() -> Vec<String> {
    vec!["*".into()]
}
fn default_threshold() -> u32 {
    1
}
fn default_window() -> u64 {
    60
}
fn default_rule_severity() -> Severity {
    Severity::Medium
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRule {
    pub name: String,
    pub paths: Vec<String>,
    #[serde(default = "default_processes")]
    pub processes: Vec<String>,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default = "default_threshold")]
    pub threshold: u32,
    #[serde(default = "default_window")]
    pub window_secs: u64,
    #[serde(default = "default_rule_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub message: String,
}

pub const EVENT_NAMES: &[&str] = &["open", "write", "delete", "rename", "access", "modified", "missing"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectionConfig {
    pub backend: Backend,
    pub poll_interval_ms: u64,
    pub cooldown_secs: u64,
    pub sweep_threshold: u32,
    pub sweep_window_secs: u64,
    pub hunt_threshold: u32,
    pub hunt_min_dirs: u32,
    pub hunt_window_secs: u64,
    pub sensitive_names: Vec<String>,
    pub watch_ai_configs: bool,
    pub ai_config_paths: Vec<String>,
    #[serde(rename = "rule")]
    pub rules: Vec<CustomRule>,
}

impl Default for DetectionConfig {
    fn default() -> Self {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        DetectionConfig {
            backend: Backend::Auto,
            poll_interval_ms: 1000,
            cooldown_secs: 30,
            sweep_threshold: 3,
            sweep_window_secs: 120,
            hunt_threshold: 8,
            hunt_min_dirs: 4,
            hunt_window_secs: 20,
            sensitive_names: s(&[
                "*wallet*",
                ".env",
                ".env.*",
                "*.env",
                "id_rsa*",
                "id_ed25519*",
                "id_ecdsa*",
                "*.pem",
                "*.ppk",
                "*.kdbx",
                "*keystore*",
                "*seed*",
                "*mnemonic*",
                "*password*",
                "*passwd*",
                "*credential*",
                "*secret*",
                "*token*",
                "login data",
                "logins.json",
                "key4.db",
                "cookies",
                "UTC--*",
                "*비밀번호*",
                "*지갑*",
                "*시드*",
            ]),
            watch_ai_configs: true,
            ai_config_paths: s(&[
                ".claude/settings.json",
                ".claude/settings.local.json",
                ".claude.json",
                ".cursor/mcp.json",
                ".cursor/hooks.json",
                ".cursor/cli-config.json",
                ".gemini/settings.json",
                ".codex/config.toml",
                ".config/opencode/opencode.json",
                ".aider.conf.yml",
                ".continue/config.json",
            ]),
            rules: vec![],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseConfig {
    pub mode: Action,
    pub ai_agent_mode: Action,
    pub min_severity_for_action: Severity,
    pub notify: bool,
    pub per_rule: BTreeMap<String, Action>,
}

impl Default for ResponseConfig {
    fn default() -> Self {
        ResponseConfig {
            mode: Action::Alert,
            ai_agent_mode: Action::Alert,
            min_severity_for_action: Severity::High,
            notify: true,
            per_rule: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AllowlistConfig {
    pub use_default: bool,
    pub processes: Vec<String>,
}

impl Default for AllowlistConfig {
    fn default() -> Self {
        AllowlistConfig {
            use_default: true,
            processes: vec![],
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentsConfig {
    pub ai_agents: Vec<String>,
    pub launchers: Vec<String>,
}

fn default_hook_severity() -> Severity {
    Severity::Low
}
fn default_timeout() -> u64 {
    15
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HookKind {
    Command,
    Webhook,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponderHook {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type")]
    pub kind: HookKind,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_hook_severity")]
    pub min_severity: Severity,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectorHook {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HooksConfig {
    pub responder: Vec<ResponderHook>,
    pub detector: Vec<DetectorHook>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IntelConfig {
    pub enabled: bool,
    pub endpoint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub general: GeneralConfig,
    pub decoys: DecoysConfig,
    pub rotation: RotationConfig,
    pub detection: DetectionConfig,
    pub response: ResponseConfig,
    pub allowlist: AllowlistConfig,
    pub agents: AgentsConfig,
    pub hooks: HooksConfig,
    pub intel: IntelConfig,
}

/// Absolute path in either Windows (`C:\dir`, `\\server\share`) or Unix
/// (`/dir`) notation, so a config file can be checked on any platform.
pub fn looks_absolute(p: &str) -> bool {
    let b = p.as_bytes();
    p.starts_with('/')
        || p.starts_with("\\\\")
        || (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
}

/// True for URLs that keep alert data off the clear-text network.
pub fn url_is_acceptable(url: &str) -> bool {
    let u = url.trim().to_lowercase();
    if u.starts_with("https://") && u.len() > 8 {
        return true;
    }
    for local in ["http://localhost", "http://127.0.0.1", "http://[::1]"] {
        if let Some(rest) = u.strip_prefix(local) {
            return rest.is_empty() || rest.starts_with(':') || rest.starts_with('/');
        }
    }
    false
}

impl Config {
    /// Load the config file; a missing file means "all defaults".
    pub fn load(path: &Path) -> Result<Config> {
        if !path.exists() {
            return Ok(Config::default());
        }
        let text = fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        Self::from_toml(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn from_toml(text: &str) -> Result<Config> {
        let cfg: Config = toml::from_str(text).map_err(|e| anyhow::anyhow!("{e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let mut problems: Vec<String> = Vec::new();
        if !["auto", "ko", "en"].contains(&self.general.language.as_str()) {
            problems.push("general.language must be \"auto\", \"ko\" or \"en\"".into());
        }
        if self.decoys.count > MAX_DECOYS {
            problems.push(format!("decoys.count must be at most {MAX_DECOYS}"));
        }
        for l in &self.decoys.languages {
            if !["auto", "ko", "en"].contains(&l.as_str()) {
                problems.push(format!("decoys.languages: unknown language \"{l}\" (use auto, ko, en)"));
            }
        }
        if self.decoys.anchors.is_empty() {
            problems.push("decoys.anchors must list at least one area".into());
        }
        for a in &self.decoys.anchors {
            if !ANCHOR_NAMES.contains(&a.as_str()) {
                problems.push(format!(
                    "decoys.anchors: unknown area \"{a}\" (allowed: {})",
                    ANCHOR_NAMES.join(", ")
                ));
            }
        }
        for d in &self.decoys.exclude_dirs {
            if !looks_absolute(d) {
                problems.push(format!("decoys.exclude_dirs: \"{d}\" must be an absolute path"));
            }
        }
        let d = &self.detection;
        if d.poll_interval_ms < 200 {
            problems.push("detection.poll_interval_ms must be at least 200".into());
        }
        if d.sweep_threshold < 2 {
            problems.push("detection.sweep_threshold must be at least 2".into());
        }
        if d.hunt_threshold < 2 || d.hunt_min_dirs < 1 {
            problems.push("detection.hunt_threshold must be at least 2 and hunt_min_dirs at least 1".into());
        }
        if d.sweep_window_secs == 0 || d.hunt_window_secs == 0 {
            problems.push("detection window lengths must be greater than 0".into());
        }
        for p in &d.ai_config_paths {
            if Path::new(p).is_absolute() || p.contains("..") {
                problems.push(format!(
                    "detection.ai_config_paths: \"{p}\" must be relative to your home folder"
                ));
            }
        }
        let builtin_rules = crate::detect::BUILTIN_RULES;
        let mut names = std::collections::BTreeSet::new();
        for r in &d.rules {
            let ok_name = !r.name.is_empty()
                && r.name.len() <= 48
                && r.name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            if !ok_name {
                problems.push(format!(
                    "detection.rule \"{}\": name must be 1-48 characters of letters, digits, '-' or '_'",
                    r.name
                ));
            }
            if builtin_rules.contains(&r.name.as_str()) {
                problems.push(format!(
                    "detection.rule \"{}\": that name belongs to a built-in rule",
                    r.name
                ));
            }
            if !names.insert(r.name.clone()) {
                problems.push(format!("detection.rule \"{}\": duplicate rule name", r.name));
            }
            if r.paths.is_empty() {
                problems.push(format!(
                    "detection.rule \"{}\": needs at least one path pattern",
                    r.name
                ));
            }
            if r.threshold == 0 || r.window_secs == 0 {
                problems.push(format!(
                    "detection.rule \"{}\": threshold and window_secs must be greater than 0",
                    r.name
                ));
            }
            for e in &r.events {
                if !EVENT_NAMES.contains(&e.as_str()) {
                    problems.push(format!(
                        "detection.rule \"{}\": unknown event \"{e}\" (allowed: {})",
                        r.name,
                        EVENT_NAMES.join(", ")
                    ));
                }
            }
        }
        for (i, h) in self.hooks.responder.iter().enumerate() {
            let label = if h.name.is_empty() {
                format!("#{}", i + 1)
            } else {
                h.name.clone()
            };
            match h.kind {
                HookKind::Command => {
                    if h.command.as_deref().unwrap_or("").trim().is_empty() {
                        problems.push(format!("hooks.responder {label}: type \"command\" needs `command`"));
                    }
                }
                HookKind::Webhook => match h.url.as_deref() {
                    Some(u) if url_is_acceptable(u) => {}
                    Some(u) => problems.push(format!(
                        "hooks.responder {label}: url \"{u}\" must be https:// (plain http is only allowed for localhost)"
                    )),
                    None => problems.push(format!("hooks.responder {label}: type \"webhook\" needs `url`")),
                },
            }
            if h.timeout_secs == 0 || h.timeout_secs > 300 {
                problems.push(format!(
                    "hooks.responder {label}: timeout_secs must be between 1 and 300"
                ));
            }
        }
        for h in &self.hooks.detector {
            if h.name.trim().is_empty() || h.command.trim().is_empty() {
                problems.push("hooks.detector: each plugin needs `name` and `command`".into());
            }
        }
        if self.intel.enabled && !url_is_acceptable(&self.intel.endpoint) {
            problems.push("intel.endpoint must be an https:// URL when intel.enabled = true".into());
        }
        if problems.is_empty() {
            Ok(())
        } else {
            bail!("invalid configuration:\n  - {}", problems.join("\n  - "))
        }
    }

    /// Languages to use for decoy wording, resolved against the UI language.
    pub fn decoy_languages(&self, ui_lang: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for l in &self.decoys.languages {
            let expanded: Vec<&str> = match l.as_str() {
                "auto" => {
                    if ui_lang == "ko" {
                        vec!["ko", "en"]
                    } else {
                        vec!["en"]
                    }
                }
                other => vec![other],
            };
            for e in expanded {
                if !out.iter().any(|x| x == e) {
                    out.push(e.to_string());
                }
            }
        }
        if out.is_empty() {
            out.push("en".into());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_matches_defaults() {
        let parsed = Config::from_toml(EXAMPLE_CONFIG).expect("config.example.toml must parse");
        assert_eq!(
            parsed,
            Config::default(),
            "config.example.toml drifted from the built-in defaults"
        );
    }

    #[test]
    fn empty_and_partial_files_use_defaults() {
        assert_eq!(Config::from_toml("").unwrap(), Config::default());
        let c = Config::from_toml("[decoys]\ndensity = \"high\"\n[response]\nmode = \"suspend\"").unwrap();
        assert_eq!(c.decoys.density, Density::High);
        assert_eq!(c.decoys.target_count(), 24);
        assert_eq!(c.response.mode, Action::Suspend);
        assert_eq!(c.rotation, RotationConfig::default());
    }

    #[test]
    fn typos_and_bad_values_are_reported() {
        assert!(Config::from_toml("[decoys]\ndensty = \"high\"").is_err());
        assert!(Config::from_toml("[nonsense]\nx = 1").is_err());
        assert!(Config::from_toml("[response]\nmode = \"hack-back\"").is_err());
        assert!(Config::from_toml("[decoys]\ncount = 500").is_err());
        assert!(Config::from_toml("[decoys]\nanchors = [\"system32\"]").is_err());
        assert!(Config::from_toml("[general]\nlanguage = \"fr\"").is_err());
        assert!(Config::from_toml("[detection]\npoll_interval_ms = 1").is_err());
        assert!(Config::from_toml("[decoys]\nexclude_dirs = [\"relative/dir\"]").is_err());
    }

    #[test]
    fn full_customisation_parses() {
        let text = r#"
[decoys]
count = 20
disable_kinds = ["mcp_config"]
enable_kinds = ["wallet_app_stub"]
languages = ["ko"]

[rotation]
interval_hours = 24
on_touch = false

[[detection.rule]]
name = "kube-config-read"
paths = ["*/.kube/*"]
events = ["open"]
threshold = 2
severity = "high"

[response]
mode = "suspend"
[response.per_rule]
decoy_sweep = "kill"
kube-config-read = "alert"

[allowlist]
processes = ["MyBackup.exe", "%ProgramFiles%\\Acme\\sync.exe"]

[[hooks.responder]]
name = "script"
type = "command"
command = "powershell"
args = ["-File", "hook.ps1"]
min_severity = "high"

[[hooks.responder]]
type = "webhook"
url = "https://ntfy.example/topic"
headers = { Authorization = "Bearer x" }

[[hooks.detector]]
name = "mine"
command = "python"
args = ["d.py"]
"#;
        let c = Config::from_toml(text).unwrap();
        assert_eq!(c.decoys.target_count(), 20);
        assert_eq!(c.decoy_languages("en"), vec!["ko"]);
        assert_eq!(c.detection.rules[0].window_secs, 60);
        assert_eq!(c.detection.rules[0].processes, vec!["*"]);
        assert_eq!(c.response.per_rule["decoy_sweep"], Action::Kill);
        assert_eq!(c.hooks.responder.len(), 2);
        assert_eq!(c.hooks.responder[1].kind, HookKind::Webhook);
        assert_eq!(c.hooks.detector[0].name, "mine");
    }

    #[test]
    fn hooks_and_rules_are_validated() {
        assert!(Config::from_toml("[[hooks.responder]]\ntype = \"command\"").is_err());
        assert!(Config::from_toml("[[hooks.responder]]\ntype = \"webhook\"\nurl = \"http://example.com/x\"").is_err());
        assert!(
            Config::from_toml("[[hooks.responder]]\ntype = \"webhook\"\nurl = \"http://localhost:8080/x\"").is_ok()
        );
        assert!(Config::from_toml("[[hooks.responder]]\ntype = \"telnet\"\nurl = \"x\"").is_err());
        assert!(Config::from_toml("[[detection.rule]]\nname = \"decoy_access\"\npaths = [\"*\"]").is_err());
        assert!(Config::from_toml("[[detection.rule]]\nname = \"x\"\npaths = []").is_err());
        assert!(
            Config::from_toml("[[detection.rule]]\nname = \"x\"\npaths = [\"*\"]\nevents = [\"explode\"]").is_err()
        );
        assert!(Config::from_toml("[intel]\nenabled = true\nendpoint = \"http://x\"").is_err());
        assert!(Config::from_toml("[intel]\nenabled = true\nendpoint = \"https://intel.example\"").is_ok());
    }

    #[test]
    fn language_resolution() {
        let c = Config::default();
        assert_eq!(c.decoy_languages("ko"), vec!["ko", "en"]);
        assert_eq!(c.decoy_languages("en"), vec!["en"]);
    }

    #[test]
    fn absolute_paths_in_either_notation() {
        for p in ["C:\\src", "d:/work", "\\\\nas\\share", "/home/me/src"] {
            assert!(looks_absolute(p), "{p}");
        }
        for p in ["src", "..\\x", "C:", "C:relative"] {
            assert!(!looks_absolute(p), "{p}");
        }
    }

    #[test]
    fn url_rules() {
        assert!(url_is_acceptable("https://a.example/x"));
        assert!(url_is_acceptable("http://127.0.0.1:9000/hook"));
        assert!(!url_is_acceptable("http://localhost.evil.example/"));
        assert!(!url_is_acceptable("ftp://x"));
        assert!(!url_is_acceptable("https://"));
    }
}
