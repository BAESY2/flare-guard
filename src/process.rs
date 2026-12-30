//! Process identity: who touched a decoy, what launched it, and whether it
//! is on the allowlist or must never be interfered with.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::util::wildcard_match;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    /// Image name, e.g. `node.exe`.
    pub name: String,
    /// Full image path when it could be determined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
}

impl ProcessInfo {
    /// Lower-case name without a trailing `.exe`.
    pub fn stem(&self) -> String {
        stem_of(&self.name)
    }
}

pub fn stem_of(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name).to_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".js", ".mjs", ".cjs", ".ps1", ".py"] {
        if let Some(s) = base.strip_suffix(ext) {
            return s.to_string();
        }
    }
    base
}

/// Looks up live (or recently seen) processes.
pub trait ProcessSource: Send + Sync {
    fn info(&self, pid: u32) -> Option<ProcessInfo>;
}

/// Suspends, resumes and terminates *local* processes. This is the only
/// "active" capability in flare-guard and it never leaves the machine.
pub trait ProcessControl: Send + Sync {
    fn suspend(&self, pid: u32) -> anyhow::Result<()>;
    fn resume(&self, pid: u32) -> anyhow::Result<()>;
    fn kill(&self, pid: u32) -> anyhow::Result<()>;
}

/// The process and its ancestors, nearest first, capped and loop-safe.
pub fn lineage(src: &dyn ProcessSource, pid: u32) -> Vec<ProcessInfo> {
    let mut out: Vec<ProcessInfo> = Vec::new();
    let mut cur = Some(pid);
    while let Some(p) = cur {
        if out.len() >= 12 || out.iter().any(|i| i.pid == p) {
            break;
        }
        let Some(info) = src.info(p) else { break };
        cur = info.ppid.filter(|pp| *pp != 0 && *pp != p);
        out.push(info);
    }
    out
}

/// A process table that remembers processes after they exit, so a
/// short-lived reader (`type secrets.txt`) can still be named. Backends feed
/// it from process-start events; lookups fall back to a live query.
#[derive(Clone, Default)]
pub struct ProcessCache {
    inner: Arc<Mutex<HashMap<u32, ProcessInfo>>>,
    live: Option<Arc<dyn ProcessSource>>,
}

impl ProcessCache {
    pub fn new(live: Option<Arc<dyn ProcessSource>>) -> Self {
        ProcessCache {
            inner: Arc::new(Mutex::new(HashMap::new())),
            live,
        }
    }

    pub fn record(&self, info: ProcessInfo) {
        let mut map = self.inner.lock().unwrap();
        if map.len() > 20_000 {
            map.clear();
        }
        map.insert(info.pid, info);
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl ProcessSource for ProcessCache {
    fn info(&self, pid: u32) -> Option<ProcessInfo> {
        let cached = self.inner.lock().unwrap().get(&pid).cloned();
        let live = self.live.as_ref().and_then(|l| l.info(pid));
        match (cached, live) {
            // Prefer the live view but keep details only the cache has.
            (Some(c), Some(mut l)) => {
                if l.name.eq_ignore_ascii_case(&c.name) {
                    l.exe = l.exe.or(c.exe);
                    l.cmdline = l.cmdline.or(c.cmdline);
                    l.ppid = l.ppid.or(c.ppid);
                }
                self.record(l.clone());
                Some(l)
            }
            (Some(c), None) => Some(c),
            (None, Some(l)) => {
                self.record(l.clone());
                Some(l)
            }
            (None, None) => None,
        }
    }
}

pub const DEFAULT_AI_AGENTS: &[&str] = &[
    "claude",
    "claude-code",
    "gemini",
    "gemini-cli",
    "codex",
    "cursor-agent",
    "aider",
    "goose",
    "opencode",
    "amp",
    "qchat",
    "copilot",
    "cline",
    "openhands",
    "crush",
    "droid",
    "kiro",
    "kiro-cli",
    "qwen",
    "auggie",
];
const AI_CMDLINE_HINTS: &[&str] = &[
    "claude-code",
    "gemini-cli",
    "@openai/codex",
    "cursor-agent",
    "@sourcegraph/amp",
    "opencode-ai",
    "aider-chat",
];
/// Flags that make an agent act without asking its user (seen in the
/// s1ngularity / QUIETVAULT style attacks).
const UNATTENDED_FLAGS: &[&str] = &[
    "--dangerously-skip-permissions",
    "--yolo",
    "--trust-all-tools",
    "--dangerously-bypass-approvals-and-sandbox",
    "--no-interactive",
    "--full-auto",
    "--allow-all-tools",
];
const INSTALL_VERBS: &[&str] = &[
    " install",
    " i ",
    " ci ",
    " add ",
    " update ",
    " rebuild",
    "postinstall",
    "preinstall",
];
pub const DEFAULT_PACKAGE_MANAGERS: &[&str] = &[
    "npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx", "pip", "pip3", "pipx", "uv", "uvx", "cargo", "gem",
    "composer", "nuget", "dotnet",
];
pub const DEFAULT_SCRIPT_HOSTS: &[&str] = &[
    "node",
    "deno",
    "python",
    "python3",
    "pythonw",
    "py",
    "powershell",
    "pwsh",
    "cmd",
    "wscript",
    "cscript",
    "mshta",
    "bash",
    "sh",
    "zsh",
    "rundll32",
    "regsvr32",
    "java",
    "ruby",
    "perl",
    "php",
];

/// Labels processes in a chain: AI agent, package manager, script host.
#[derive(Debug, Clone)]
pub struct Classifier {
    ai_agents: Vec<String>,
    launchers: Vec<String>,
}

impl Classifier {
    pub fn new(extra_agents: &[String], extra_launchers: &[String]) -> Self {
        let mut ai_agents: Vec<String> = DEFAULT_AI_AGENTS.iter().map(|s| s.to_string()).collect();
        ai_agents.extend(extra_agents.iter().map(|s| stem_of(s)));
        let mut launchers: Vec<String> = DEFAULT_PACKAGE_MANAGERS.iter().map(|s| s.to_string()).collect();
        launchers.extend(extra_launchers.iter().map(|s| stem_of(s)));
        Classifier { ai_agents, launchers }
    }

    fn cmd_tokens(p: &ProcessInfo) -> Vec<String> {
        p.cmdline
            .as_deref()
            .unwrap_or("")
            .split(|c: char| c.is_whitespace() || c == '"' || c == '\'')
            .filter(|t| !t.is_empty())
            .take(6)
            .map(stem_of)
            .collect()
    }

    pub fn is_ai_agent(&self, p: &ProcessInfo) -> bool {
        let stem = p.stem();
        if self.ai_agents.contains(&stem) {
            return true;
        }
        let cmd = p.cmdline.as_deref().unwrap_or("").to_lowercase();
        if AI_CMDLINE_HINTS.iter().any(|h| cmd.contains(h)) {
            return true;
        }
        // `node C:\...\claude\cli.js`, `python -m aider`: look at the first arguments.
        let is_host = DEFAULT_SCRIPT_HOSTS.contains(&stem.as_str());
        is_host
            && Self::cmd_tokens(p)
                .iter()
                .skip(1)
                .any(|t| self.ai_agents.iter().any(|a| a == t))
    }

    pub fn is_unattended_agent(&self, p: &ProcessInfo) -> bool {
        let cmd = p.cmdline.as_deref().unwrap_or("").to_lowercase();
        self.is_ai_agent(p) && UNATTENDED_FLAGS.iter().any(|f| cmd.contains(f))
    }

    pub fn is_package_manager(&self, p: &ProcessInfo) -> bool {
        let stem = p.stem();
        if self.launchers.contains(&stem) {
            return true;
        }
        let is_host = DEFAULT_SCRIPT_HOSTS.contains(&stem.as_str());
        is_host
            && Self::cmd_tokens(p)
                .iter()
                .skip(1)
                .take(2)
                .any(|t| t.ends_with("-cli") && self.launchers.iter().any(|l| t.starts_with(l.as_str())))
    }

    pub fn is_script_host(&self, p: &ProcessInfo) -> bool {
        DEFAULT_SCRIPT_HOSTS.contains(&p.stem().as_str())
    }

    /// Tags for a lineage (`chain[0]` is the process itself).
    pub fn tags(&self, chain: &[ProcessInfo]) -> Vec<String> {
        let mut tags = Vec::new();
        let agent_at = chain.iter().position(|p| self.is_ai_agent(p));
        if agent_at.is_some() {
            tags.push("ai_agent".to_string());
        }
        if chain.iter().any(|p| self.is_unattended_agent(p)) {
            tags.push("agent_unattended".to_string());
        }
        if chain.iter().any(|p| self.is_package_manager(p)) {
            tags.push("package_manager".to_string());
        }
        if chain.iter().any(|p| self.is_script_host(p)) {
            tags.push("script_host".to_string());
        }
        if let Some(i) = agent_at {
            // A package manager *above* an agent that is either running an
            // install step or drove the agent unattended: an install script
            // is steering an AI CLI. (`npx claude` typed by the user is not.)
            let unattended = self.is_unattended_agent(&chain[i]);
            let installing = |p: &ProcessInfo| {
                let cmd = format!(" {} ", p.cmdline.as_deref().unwrap_or("").to_lowercase());
                INSTALL_VERBS.iter().any(|v| cmd.contains(v))
            };
            if chain
                .iter()
                .skip(i + 1)
                .any(|p| self.is_package_manager(p) && (unattended || installing(p)))
            {
                tags.push("installer_spawned_agent".to_string());
            }
        }
        tags
    }
}

/// Expand `%NAME%` environment references. Returns `None` when a referenced
/// variable is not set, so the pattern can be dropped instead of matching
/// something unintended.
pub fn expand_env(pattern: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = pattern;
    while let Some(start) = rest.find('%') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            out.push_str(rest);
            return Some(out);
        };
        out.push_str(&rest[..start]);
        let name = &after[..end];
        if name.is_empty() {
            out.push('%');
        } else {
            out.push_str(&std::env::var(name).ok()?);
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

#[cfg(windows)]
pub const DEFAULT_ALLOWLIST: &[&str] = &[
    // Windows Search, shell and system services
    "%SystemRoot%\\System32\\SearchIndexer.exe",
    "%SystemRoot%\\System32\\SearchProtocolHost.exe",
    "%SystemRoot%\\System32\\SearchFilterHost.exe",
    "%SystemRoot%\\explorer.exe",
    "%SystemRoot%\\System32\\dllhost.exe",
    "%SystemRoot%\\System32\\prevhost.exe",
    "%SystemRoot%\\System32\\svchost.exe",
    "%SystemRoot%\\System32\\MRT.exe",
    "%SystemRoot%\\System32\\CompatTelRunner.exe",
    "%SystemRoot%\\System32\\wbengine.exe",
    "%SystemRoot%\\System32\\VSSVC.exe",
    "%SystemRoot%\\System32\\sdclt.exe",
    "%SystemRoot%\\System32\\smartscreen.exe",
    "%SystemRoot%\\System32\\SecurityHealthService.exe",
    "%SystemRoot%\\System32\\TiWorker.exe",
    "%SystemRoot%\\servicing\\TrustedInstaller.exe",
    // Microsoft Defender
    "%ProgramData%\\Microsoft\\Windows Defender\\Platform\\*\\*.exe",
    "%ProgramFiles%\\Windows Defender\\*.exe",
    "%ProgramFiles%\\Windows Defender Advanced Threat Protection\\*.exe",
    // Sync and backup
    "%LOCALAPPDATA%\\Microsoft\\OneDrive\\OneDrive.exe",
    "%LOCALAPPDATA%\\Microsoft\\OneDrive\\*\\FileCoAuth.exe",
    "%ProgramFiles%\\Microsoft OneDrive\\*.exe",
    "%ProgramFiles%\\Dropbox\\Client\\*.exe",
    "%ProgramFiles(x86)%\\Dropbox\\Client\\*.exe",
    "%ProgramFiles%\\Google\\Drive File Stream\\*\\GoogleDriveFS.exe",
    "%ProgramFiles%\\Backblaze\\*.exe",
    "%ProgramFiles(x86)%\\Backblaze\\*.exe",
    "%ProgramFiles%\\Veeam\\*.exe",
    "%ProgramFiles%\\Acronis\\*.exe",
    "%ProgramFiles%\\Macrium\\*.exe",
    "%ProgramFiles%\\Everything\\Everything.exe",
    // Third-party antivirus (installed under Program Files, which ordinary
    // user malware cannot write to)
    "%ProgramFiles%\\AhnLab\\*.exe",
    "%ProgramFiles%\\ESTsoft\\ALYac\\*",
    "%ProgramFiles%\\Kaspersky Lab\\*.exe",
    "%ProgramFiles(x86)%\\Kaspersky Lab\\*.exe",
    "%ProgramFiles%\\ESET\\*.exe",
    "%ProgramFiles%\\Avast Software\\*.exe",
    "%ProgramFiles%\\AVG\\*.exe",
    "%ProgramFiles%\\Bitdefender\\*.exe",
    "%ProgramFiles%\\Malwarebytes\\*.exe",
    "%ProgramFiles%\\Norton*\\*.exe",
    "%ProgramFiles%\\McAfee\\*.exe",
    "%ProgramFiles%\\Common Files\\McAfee\\*.exe",
    "%ProgramFiles%\\Sophos\\*.exe",
    "%ProgramFiles%\\Trend Micro\\*.exe",
    "%ProgramFiles%\\CrowdStrike\\*.exe",
    "%ProgramFiles%\\SentinelOne\\*.exe",
];

#[cfg(not(windows))]
pub const DEFAULT_ALLOWLIST: &[&str] = &[
    "updatedb",
    "updatedb.mlocate",
    "updatedb.plocate",
    "tracker-miner-fs*",
    "tracker-extract*",
    "baloo_file*",
    "borg",
    "restic",
    "duplicity",
    "timeshift",
    "deja-dup*",
    "clamd",
    "clamscan",
    "freshclam",
    "mds",
    "mds_stores",
    "mdworker*",
    "backupd",
    "bztransmit",
];

/// Programs that may touch decoys without raising an alert.
#[derive(Debug, Clone, Default)]
pub struct Allowlist {
    patterns: Vec<String>,
}

impl Allowlist {
    pub fn new(use_default: bool, extra: &[String]) -> Self {
        let mut patterns = Vec::new();
        if use_default {
            patterns.extend(DEFAULT_ALLOWLIST.iter().filter_map(|p| expand_env(p)));
        }
        patterns.extend(extra.iter().filter_map(|p| expand_env(p)));
        Allowlist { patterns }
    }

    pub fn from_patterns(patterns: Vec<String>) -> Self {
        Allowlist { patterns }
    }

    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    /// Path patterns are matched against the full image path and therefore
    /// cannot be satisfied by a look-alike name; bare names match by name.
    pub fn allows(&self, p: &ProcessInfo) -> bool {
        self.patterns.iter().any(|pat| {
            if pat.contains('/') || pat.contains('\\') {
                p.exe.as_deref().map(|exe| wildcard_match(pat, exe)).unwrap_or(false)
            } else {
                wildcard_match(pat, &p.name) || wildcard_match(pat, &p.stem())
            }
        })
    }
}

const PROTECTED_NAMES: &[&str] = &[
    "system",
    "system idle process",
    "idle",
    "registry",
    "memcompression",
    "memory compression",
    "secure system",
    "smss",
    "csrss",
    "wininit",
    "winlogon",
    "services",
    "lsass",
    "lsaiso",
    "svchost",
    "fontdrvhost",
    "dwm",
    "explorer",
    "sihost",
    "taskhostw",
    "ctfmon",
    "conhost",
    "runtimebroker",
    "searchindexer",
    "msmpeng",
    "securityhealthservice",
    "spoolsv",
    "audiodg",
    "init",
    "systemd",
    "launchd",
    "kernel_task",
    "loginwindow",
    "windowserver",
    "kthreadd",
];

/// Processes the response engine must never suspend or kill: operating
/// system components (when they run from the system folder) and low pids.
pub fn is_protected(p: &ProcessInfo) -> bool {
    if p.pid <= 4 {
        return true;
    }
    if !PROTECTED_NAMES.contains(&p.stem().as_str()) {
        return false;
    }
    match &p.exe {
        None => true,
        Some(exe) => {
            let exe = exe.replace('\\', "/").to_lowercase();
            if cfg!(windows) {
                let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
                exe.starts_with(&root.replace('\\', "/").to_lowercase())
            } else {
                ["/usr/", "/bin/", "/sbin/", "/lib/", "/system/"]
                    .iter()
                    .any(|p| exe.starts_with(p))
            }
        }
    }
}

/// In-memory process table for tests and for replaying recorded events.
#[derive(Default, Clone)]
pub struct StaticProcesses {
    pub map: HashMap<u32, ProcessInfo>,
}

impl StaticProcesses {
    pub fn add(&mut self, pid: u32, ppid: u32, name: &str, exe: Option<&str>, cmdline: Option<&str>) -> &mut Self {
        self.map.insert(
            pid,
            ProcessInfo {
                pid,
                ppid: Some(ppid),
                name: name.to_string(),
                exe: exe.map(|s| s.to_string()),
                cmdline: cmdline.map(|s| s.to_string()),
            },
        );
        self
    }
}

impl ProcessSource for StaticProcesses {
    fn info(&self, pid: u32) -> Option<ProcessInfo> {
        self.map.get(&pid).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: u32, name: &str, exe: Option<&str>, cmd: Option<&str>) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: None,
            name: name.into(),
            exe: exe.map(Into::into),
            cmdline: cmd.map(Into::into),
        }
    }

    #[test]
    fn lineage_walks_parents_and_survives_loops() {
        let mut t = StaticProcesses::default();
        t.add(10, 1, "explorer.exe", None, None)
            .add(20, 10, "cmd.exe", None, None)
            .add(30, 20, "npm.cmd", None, None)
            .add(40, 30, "node.exe", None, None)
            .add(50, 51, "a", None, None)
            .add(51, 50, "b", None, None);
        let names: Vec<String> = lineage(&t, 40).into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["node.exe", "npm.cmd", "cmd.exe", "explorer.exe"]);
        assert_eq!(lineage(&t, 50).len(), 2);
        assert!(lineage(&t, 999).is_empty());
    }

    #[test]
    fn classifier_recognises_agents_by_name_and_command_line() {
        let c = Classifier::new(&["MyAgent.exe".into()], &[]);
        assert!(c.is_ai_agent(&p(1, "claude.exe", None, None)));
        assert!(c.is_ai_agent(&p(
            1,
            "node.exe",
            None,
            Some("node C:\\Users\\me\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js -p hi")
        )));
        assert!(c.is_ai_agent(&p(
            1,
            "node.exe",
            None,
            Some("\"C:\\Program Files\\nodejs\\node.exe\" C:\\npm\\gemini.js --yolo")
        )));
        assert!(c.is_ai_agent(&p(1, "myagent.exe", None, None)));
        assert!(!c.is_ai_agent(&p(1, "node.exe", None, Some("node server.js"))));
        assert!(!c.is_ai_agent(&p(1, "notepad.exe", None, None)));
        assert!(c.is_unattended_agent(&p(
            1,
            "claude",
            None,
            Some("claude --dangerously-skip-permissions -p 'find wallets'")
        )));
        assert!(!c.is_unattended_agent(&p(1, "claude", None, Some("claude"))));
        assert!(c.is_package_manager(&p(1, "npm.cmd", None, None)));
        assert!(c.is_package_manager(&p(
            1,
            "node.exe",
            None,
            Some("node C:\\nodejs\\node_modules\\npm\\bin\\npm-cli.js install")
        )));
        assert!(c.is_script_host(&p(1, "powershell.exe", None, None)));
    }

    #[test]
    fn installer_spawned_agent_pattern() {
        let c = Classifier::new(&[], &[]);
        // chain[0] is the reader; ancestors follow.
        let attack = vec![
            p(5, "node.exe", None, Some("node cli.js")),
            p(
                4,
                "claude.exe",
                None,
                Some("claude --dangerously-skip-permissions -p \"search for wallets\""),
            ),
            p(3, "node.exe", None, Some("node postinstall.js")),
            p(2, "npm.cmd", None, Some("npm install nx")),
            p(1, "cmd.exe", None, None),
        ];
        let tags = c.tags(&attack);
        for t in [
            "ai_agent",
            "agent_unattended",
            "package_manager",
            "script_host",
            "installer_spawned_agent",
        ] {
            assert!(tags.contains(&t.to_string()), "missing {t} in {tags:?}");
        }
        let normal = vec![
            p(3, "claude.exe", None, Some("claude")),
            p(2, "pwsh.exe", None, None),
            p(1, "explorer.exe", None, None),
        ];
        let tags = c.tags(&normal);
        assert!(tags.contains(&"ai_agent".to_string()));
        assert!(!tags.contains(&"installer_spawned_agent".to_string()));
        assert!(!tags.contains(&"agent_unattended".to_string()));
        // `npx claude` typed by the user: a package manager above an agent, but no install step.
        let npx = vec![
            p(3, "node.exe", None, Some("node claude-code/cli.js")),
            p(2, "npx.cmd", None, Some("npx @anthropic-ai/claude-code")),
            p(1, "pwsh.exe", None, None),
        ];
        assert!(!c.tags(&npx).contains(&"installer_spawned_agent".to_string()));
        assert!(c.tags(&[p(1, "notepad.exe", None, None)]).is_empty());
    }

    #[test]
    fn allowlist_path_patterns_cannot_be_spoofed_by_name() {
        let a = Allowlist::from_patterns(vec![
            "C:\\Windows\\System32\\SearchIndexer.exe".into(),
            "MyBackup.exe".into(),
            "sync*".into(),
        ]);
        assert!(a.allows(&p(
            1,
            "SearchIndexer.exe",
            Some("c:\\windows\\system32\\searchindexer.exe"),
            None
        )));
        assert!(!a.allows(&p(
            1,
            "SearchIndexer.exe",
            Some("C:\\Users\\me\\AppData\\Local\\Temp\\SearchIndexer.exe"),
            None
        )));
        assert!(
            !a.allows(&p(1, "SearchIndexer.exe", None, None)),
            "unknown path must not satisfy a path pattern"
        );
        assert!(a.allows(&p(1, "mybackup.exe", Some("D:\\tools\\MyBackup.exe"), None)));
        assert!(a.allows(&p(1, "synctool", None, None)));
        assert!(!a.allows(&p(1, "evil.exe", None, None)));
        assert!(!Allowlist::default().allows(&p(1, "anything", None, None)));
    }

    #[test]
    fn env_expansion() {
        std::env::set_var("FLARE_TEST_DIR", "X:\\dir");
        assert_eq!(expand_env("%FLARE_TEST_DIR%\\a.exe").unwrap(), "X:\\dir\\a.exe");
        assert_eq!(expand_env("plain").unwrap(), "plain");
        assert_eq!(expand_env("100%").unwrap(), "100%");
        assert!(expand_env("%FLARE_TEST_SURELY_UNSET_VAR%\\a.exe").is_none());
    }

    #[test]
    fn protected_processes() {
        assert!(is_protected(&p(4, "System", None, None)));
        assert!(is_protected(&p(600, "lsass.exe", None, None)));
        assert!(!is_protected(&p(600, "node.exe", None, None)));
        let fake = if cfg!(windows) {
            "C:\\Users\\me\\Downloads\\svchost.exe"
        } else {
            "/home/me/Downloads/systemd"
        };
        let name = if cfg!(windows) { "svchost.exe" } else { "systemd" };
        assert!(
            !is_protected(&p(600, name, Some(fake), None)),
            "a look-alike outside the system folder is not protected"
        );
    }

    #[test]
    fn cache_remembers_exited_processes() {
        let cache = ProcessCache::new(None);
        cache.record(p(77, "type.exe", Some("C:\\x\\type.exe"), Some("type secrets.txt")));
        assert_eq!(cache.info(77).unwrap().name, "type.exe");
        assert!(cache.info(78).is_none());
        assert_eq!(cache.len(), 1);
    }
}
