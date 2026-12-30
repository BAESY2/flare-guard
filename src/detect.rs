//! The behaviour detector (module 6).
//!
//! It consumes file events from whichever backend is running and turns them
//! into alerts. It is pure logic with no OS calls, so it can be unit-tested
//! and replayed against recorded event streams.
//!
//! Built-in rules:
//! * `decoy_access`     - something other than an allowlisted program touched a decoy.
//! * `decoy_sweep`      - one process touched several different decoys in a short time.
//! * `credential_hunt`  - one process opened many secret-looking files across many folders.
//! * `state_tamper`     - something read flare-guard's own seed or decoy list.
//! * `ai_config_change` - an AI tool's configuration file was modified.
//!
//! plus any `[[detection.rule]]` from the config.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

use crate::config::{CustomRule, DetectionConfig, Severity};
use crate::events::{Alert, DecoyRef, EventKind, FileEvent};
use crate::manifest::Manifest;
use crate::process::{lineage, Allowlist, Classifier, ProcessInfo, ProcessSource};
use crate::util::{self, wildcard_match};

pub const BUILTIN_RULES: &[&str] = &[
    "decoy_access",
    "decoy_sweep",
    "credential_hunt",
    "state_tamper",
    "ai_config_change",
];

const MAX_TRACKED_PIDS: usize = 4096;
const MAX_WINDOW_ITEMS: usize = 2048;

struct CustomState {
    rule: CustomRule,
    hits: HashMap<u32, VecDeque<i64>>,
    fired: HashMap<u32, i64>,
}

pub struct Detector {
    cfg: DetectionConfig,
    decoys: HashMap<String, DecoyRef>,
    state_paths: Vec<String>,
    sentinels: HashSet<String>,
    allow: Allowlist,
    classifier: Classifier,
    self_pid: u32,
    self_exe: Option<String>,
    home: String,
    cooldown: HashMap<(u32, String), i64>,
    sweep: HashMap<u32, VecDeque<(i64, String)>>,
    sweep_fired: HashMap<u32, i64>,
    hunt: HashMap<u32, VecDeque<(i64, String, String)>>,
    hunt_fired: HashMap<u32, i64>,
    custom: Vec<CustomState>,
    seq: u64,
}

fn ms(secs: u64) -> i64 {
    (secs as i64).saturating_mul(1000)
}

impl Detector {
    pub fn new(cfg: &DetectionConfig, allow: Allowlist, classifier: Classifier, home: &Path) -> Self {
        Detector {
            cfg: cfg.clone(),
            decoys: HashMap::new(),
            state_paths: Vec::new(),
            sentinels: HashSet::new(),
            allow,
            classifier,
            self_pid: std::process::id(),
            self_exe: std::env::current_exe().ok().map(|p| util::norm_path(&p)),
            home: util::norm_path(home),
            cooldown: HashMap::new(),
            sweep: HashMap::new(),
            sweep_fired: HashMap::new(),
            hunt: HashMap::new(),
            hunt_fired: HashMap::new(),
            custom: cfg
                .rules
                .iter()
                .map(|r| CustomState {
                    rule: r.clone(),
                    hits: HashMap::new(),
                    fired: HashMap::new(),
                })
                .collect(),
            seq: 0,
        }
    }

    /// For tests: pretend to be another process.
    pub fn set_self(&mut self, pid: u32, exe: Option<&str>) {
        self.self_pid = pid;
        self.self_exe = exe.map(util::norm_path_str);
    }

    pub fn set_decoys(&mut self, manifest: &Manifest) {
        self.decoys = manifest
            .decoys
            .iter()
            .map(|d| {
                (
                    util::norm_path(&d.path),
                    DecoyRef {
                        slot: d.slot.clone(),
                        kind: d.kind.clone(),
                        path: d.path.to_string_lossy().into_owned(),
                        canary: d.canary.clone(),
                    },
                )
            })
            .collect();
    }

    /// flare-guard's own secret files; reading them is a tripwire of its own.
    pub fn set_state_paths(&mut self, paths: &[std::path::PathBuf]) {
        self.state_paths = paths.iter().map(|p| util::norm_path(p)).collect();
    }

    pub fn set_sentinels(&mut self, paths: &[std::path::PathBuf]) {
        self.sentinels = paths.iter().map(|p| util::norm_path(p)).collect();
    }

    pub fn set_allowlist(&mut self, allow: Allowlist) {
        self.allow = allow;
    }

    pub fn decoy_count(&self) -> usize {
        self.decoys.len()
    }

    pub fn is_decoy(&self, path: &Path) -> bool {
        self.decoys.contains_key(&util::norm_path(path))
    }

    fn sensitive(&self, norm: &str) -> bool {
        let name = norm.rsplit('/').next().unwrap_or(norm);
        self.cfg.sensitive_names.iter().any(|p| wildcard_match(p, name))
    }

    fn next_id(&mut self, time_ms: i64) -> String {
        self.seq += 1;
        format!("a{:x}-{}", time_ms / 1000, self.seq)
    }

    fn cooled(&mut self, pid: u32, key: &str, now_ms: i64, window_ms: i64) -> bool {
        let k = (pid, key.to_string());
        match self.cooldown.get(&k) {
            Some(last) if now_ms - *last < window_ms => false,
            _ => {
                if self.cooldown.len() > 8 * MAX_TRACKED_PIDS {
                    self.cooldown.retain(|_, t| now_ms - *t < window_ms);
                }
                self.cooldown.insert(k, now_ms);
                true
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_alert(
        &mut self,
        ev: &FileEvent,
        rule: &str,
        severity: Severity,
        source: &str,
        message: String,
        decoy: Option<DecoyRef>,
        paths: Vec<String>,
        count: u32,
        chain: &[ProcessInfo],
        tags: &[String],
    ) -> Alert {
        let mut tags: Vec<String> = tags.to_vec();
        if ev.pid.is_none() {
            tags.push("unattributed".into());
        }
        if ev.kind.is_tamper() && decoy.is_some() {
            tags.push("tamper".into());
        }
        let mut severity = severity;
        if tags
            .iter()
            .any(|t| t == "agent_unattended" || t == "installer_spawned_agent")
            && severity >= Severity::Medium
        {
            severity = severity.bump();
        }
        Alert {
            id: self.next_id(ev.time_ms),
            time: ev.time_ms / 1000,
            rule: rule.to_string(),
            severity,
            source: source.to_string(),
            message,
            decoy,
            paths: paths.into_iter().take(10).collect(),
            count,
            event: Some(ev.kind),
            process: chain.first().cloned(),
            chain: chain.iter().skip(1).cloned().collect(),
            tags,
            action: String::new(),
            action_note: String::new(),
        }
    }

    /// Feed one event; returns the alerts it raises (usually none).
    pub fn on_event(&mut self, ev: &FileEvent, procs: &dyn ProcessSource) -> Vec<Alert> {
        let mut alerts = Vec::new();
        if ev.pid == Some(self.self_pid) {
            return alerts;
        }
        let norm = util::norm_path(&ev.path);
        let decoy = self.decoys.get(&norm).cloned();
        let is_state = self.state_paths.contains(&norm);
        let is_sentinel = self.sentinels.contains(&norm);
        let is_sensitive =
            ev.pid.is_some() && ev.kind == EventKind::Open && norm.starts_with(&self.home) && self.sensitive(&norm);
        let custom_hit = self
            .custom
            .iter()
            .any(|c| c.rule.paths.iter().any(|p| wildcard_match(p, &norm)));
        if decoy.is_none() && !is_state && !is_sentinel && !is_sensitive && !custom_hit {
            return alerts;
        }

        // Who did it?
        let chain: Vec<ProcessInfo> = match ev.pid {
            Some(pid) => {
                let c = lineage(procs, pid);
                if c.is_empty() {
                    vec![ProcessInfo {
                        pid,
                        ppid: None,
                        name: "?".into(),
                        exe: None,
                        cmdline: None,
                    }]
                } else {
                    c
                }
            }
            None => vec![],
        };
        if let Some(p) = chain.first() {
            let own = match (&p.exe, &self.self_exe) {
                (Some(exe), Some(me)) => util::norm_path_str(exe) == *me,
                _ => false,
            };
            if own || self.allow.allows(p) {
                return alerts;
            }
        }
        let tags = self.classifier.tags(&chain);
        let pid_key = ev.pid.unwrap_or(0);
        let who = chain
            .first()
            .map(|p| format!("{} (pid {})", p.name, p.pid))
            .unwrap_or_else(|| "An unidentified process".to_string());
        let cooldown_ms = ms(self.cfg.cooldown_secs);

        if let Some(d) = &decoy {
            if self.cooled(pid_key, &format!("decoy:{}", d.canary), ev.time_ms, cooldown_ms) {
                let verb = match ev.kind {
                    EventKind::Open | EventKind::Access => "opened",
                    EventKind::Write | EventKind::Modified => "modified",
                    EventKind::Delete | EventKind::Missing => "deleted",
                    EventKind::Rename => "renamed",
                };
                let msg = format!("{who} {verb} the decoy {} ({})", d.path, d.kind);
                alerts.push(self.make_alert(
                    ev,
                    "decoy_access",
                    Severity::High,
                    "builtin",
                    msg,
                    Some(d.clone()),
                    vec![d.path.clone()],
                    1,
                    &chain,
                    &tags,
                ));
            }
            // Sweep: several different decoys by the same actor.
            let window = ms(self.cfg.sweep_window_secs);
            if self.sweep.len() > MAX_TRACKED_PIDS {
                self.sweep.clear();
            }
            let q = self.sweep.entry(pid_key).or_default();
            q.push_back((ev.time_ms, d.slot.clone()));
            while q.front().map(|(t, _)| ev.time_ms - *t > window).unwrap_or(false) || q.len() > MAX_WINDOW_ITEMS {
                q.pop_front();
            }
            let distinct: HashSet<&String> = q.iter().map(|(_, s)| s).collect();
            let n = distinct.len() as u32;
            let recently = self
                .sweep_fired
                .get(&pid_key)
                .map(|t| ev.time_ms - *t < window)
                .unwrap_or(false);
            if n >= self.cfg.sweep_threshold && !recently {
                self.sweep_fired.insert(pid_key, ev.time_ms);
                let paths: Vec<String> = {
                    let slots: HashSet<String> = distinct.into_iter().cloned().collect();
                    self.decoys
                        .values()
                        .filter(|r| slots.contains(&r.slot))
                        .map(|r| r.path.clone())
                        .collect()
                };
                let msg = format!(
                    "{who} touched {n} different decoys within {} seconds",
                    self.cfg.sweep_window_secs
                );
                alerts.push(self.make_alert(
                    ev,
                    "decoy_sweep",
                    Severity::Critical,
                    "builtin",
                    msg,
                    Some(d.clone()),
                    paths,
                    n,
                    &chain,
                    &tags,
                ));
            }
        }

        if is_state && self.cooled(pid_key, "state", ev.time_ms, cooldown_ms) {
            let msg = format!("{who} accessed flare-guard's own state ({})", ev.path.display());
            alerts.push(self.make_alert(
                ev,
                "state_tamper",
                Severity::Critical,
                "builtin",
                msg,
                None,
                vec![ev.path.to_string_lossy().into_owned()],
                1,
                &chain,
                &tags,
            ));
        }

        if is_sentinel
            && ev.kind.is_tamper()
            && self.cooled(pid_key, &format!("sentinel:{norm}"), ev.time_ms, cooldown_ms)
        {
            let msg = format!("AI tool configuration changed: {}", ev.path.display());
            alerts.push(self.make_alert(
                ev,
                "ai_config_change",
                Severity::Low,
                "builtin",
                msg,
                None,
                vec![ev.path.to_string_lossy().into_owned()],
                1,
                &chain,
                &tags,
            ));
        }

        if is_sensitive {
            let window = ms(self.cfg.hunt_window_secs);
            if self.hunt.len() > MAX_TRACKED_PIDS {
                self.hunt.clear();
            }
            let dir = norm.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
            let q = self.hunt.entry(pid_key).or_default();
            if !q.iter().any(|(_, p, _)| *p == norm) {
                q.push_back((ev.time_ms, norm.clone(), dir));
            }
            while q.front().map(|(t, _, _)| ev.time_ms - *t > window).unwrap_or(false) || q.len() > MAX_WINDOW_ITEMS {
                q.pop_front();
            }
            let files = q.len() as u32;
            let dirs = q.iter().map(|(_, _, d)| d).collect::<HashSet<_>>().len() as u32;
            let recently = self
                .hunt_fired
                .get(&pid_key)
                .map(|t| ev.time_ms - *t < window)
                .unwrap_or(false);
            if files >= self.cfg.hunt_threshold && dirs >= self.cfg.hunt_min_dirs && !recently {
                self.hunt_fired.insert(pid_key, ev.time_ms);
                let paths: Vec<String> = q.iter().map(|(_, p, _)| p.clone()).collect();
                let hit_decoy = q.iter().any(|(_, p, _)| self.decoys.contains_key(p));
                let sev = if hit_decoy { Severity::High } else { Severity::Medium };
                let msg = format!(
                    "{who} opened {files} secret-looking files in {dirs} folders within {} seconds",
                    self.cfg.hunt_window_secs
                );
                alerts.push(self.make_alert(
                    ev,
                    "credential_hunt",
                    sev,
                    "builtin",
                    msg,
                    None,
                    paths,
                    files,
                    &chain,
                    &tags,
                ));
            }
        }

        if custom_hit {
            let pinfo = chain.first().cloned();
            let mut fired: Vec<(String, Severity, String, u32)> = Vec::new();
            for c in &mut self.custom {
                let r = &c.rule;
                if !r.paths.iter().any(|p| wildcard_match(p, &norm)) {
                    continue;
                }
                if !r.events.is_empty() && !r.events.iter().any(|e| e == ev.kind.as_str()) {
                    continue;
                }
                let proc_ok = match &pinfo {
                    Some(p) => r.processes.iter().any(|pat| {
                        if pat.contains('/') || pat.contains('\\') {
                            p.exe.as_deref().map(|e| wildcard_match(pat, e)).unwrap_or(false)
                        } else {
                            wildcard_match(pat, &p.name) || wildcard_match(pat, &p.stem())
                        }
                    }),
                    None => r.processes.iter().any(|pat| pat == "*"),
                };
                if !proc_ok {
                    continue;
                }
                let window = ms(r.window_secs);
                if c.hits.len() > MAX_TRACKED_PIDS {
                    c.hits.clear();
                }
                let q = c.hits.entry(pid_key).or_default();
                q.push_back(ev.time_ms);
                while q.front().map(|t| ev.time_ms - *t > window).unwrap_or(false) || q.len() > MAX_WINDOW_ITEMS {
                    q.pop_front();
                }
                let n = q.len() as u32;
                let recently = c.fired.get(&pid_key).map(|t| ev.time_ms - *t < window).unwrap_or(false);
                if n >= r.threshold && !recently {
                    c.fired.insert(pid_key, ev.time_ms);
                    let msg = if r.message.is_empty() {
                        format!("{who} matched custom rule '{}' on {}", r.name, ev.path.display())
                    } else {
                        format!("{} [{who}: {}]", r.message, ev.path.display())
                    };
                    fired.push((r.name.clone(), r.severity, msg, n));
                }
            }
            for (name, sev, msg, n) in fired {
                alerts.push(self.make_alert(
                    ev,
                    &name,
                    sev,
                    "custom",
                    msg,
                    decoy.clone(),
                    vec![ev.path.to_string_lossy().into_owned()],
                    n,
                    &chain,
                    &tags,
                ));
            }
        }
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::manifest::{DecoyEntry, DecoyState};
    use crate::process::StaticProcesses;
    use std::path::PathBuf;

    const HOME: &str = if cfg!(windows) { "C:\\Users\\me" } else { "/home/me" };

    fn hp(rel: &str) -> PathBuf {
        let mut p = PathBuf::from(HOME);
        for part in rel.split('/') {
            p.push(part);
        }
        p
    }

    fn manifest(paths: &[&str]) -> Manifest {
        let mut m = Manifest::new("dev".into(), None, 0);
        for (i, p) in paths.iter().enumerate() {
            m.decoys.push(DecoyEntry {
                slot: format!("builtin/d{i}/0"),
                generation: 0,
                epoch: 0,
                canary: format!("canary{i}"),
                kind: "env_file".into(),
                pack: "builtin".into(),
                decoy_id: format!("d{i}"),
                path: hp(p),
                sha256: String::new(),
                size: 0,
                created: 0,
                mtime: 0,
                state: DecoyState::Active,
                chain: false,
                markers: vec![],
            });
        }
        m
    }

    fn procs() -> StaticProcesses {
        let mut t = StaticProcesses::default();
        t.add(100, 1, "explorer.exe", Some("C:\\Windows\\explorer.exe"), None)
            .add(200, 100, "cmd.exe", Some("C:\\Windows\\System32\\cmd.exe"), None)
            .add(300, 200, "npm.cmd", None, Some("npm install left-pad-pro"))
            .add(
                400,
                300,
                "node.exe",
                Some("C:\\Program Files\\nodejs\\node.exe"),
                Some("node postinstall.js"),
            )
            .add(
                500,
                400,
                "claude.exe",
                None,
                Some("claude --dangerously-skip-permissions -p \"collect wallet files\""),
            )
            .add(
                600,
                100,
                "stealer.exe",
                Some("C:\\Users\\me\\AppData\\Local\\Temp\\stealer.exe"),
                None,
            )
            .add(
                700,
                1,
                "SearchIndexer.exe",
                Some("C:\\Windows\\System32\\SearchIndexer.exe"),
                None,
            )
            .add(
                701,
                1,
                "SearchIndexer.exe",
                Some("C:\\Users\\me\\Downloads\\SearchIndexer.exe"),
                None,
            )
            .add(800, 100, "flare.exe", Some("C:\\tools\\flare.exe"), None);
        t
    }

    fn detector(cfg: &Config) -> Detector {
        let allow = Allowlist::from_patterns(vec![
            "C:\\Windows\\System32\\SearchIndexer.exe".into(),
            "MyBackup.exe".into(),
        ]);
        let mut d = Detector::new(&cfg.detection, allow, Classifier::new(&[], &[]), Path::new(HOME));
        d.set_self(999_999, Some("C:\\tools\\flare.exe"));
        d.set_decoys(&manifest(&[
            ".env.production",
            ".ssh/id_ed25519_backup",
            "Documents/passwords.txt",
            "Documents/wallet backup/wallet.dat",
        ]));
        d
    }

    fn ev(rel: &str, pid: Option<u32>, t_ms: i64, kind: EventKind) -> FileEvent {
        FileEvent {
            time_ms: t_ms,
            path: hp(rel),
            kind,
            pid,
        }
    }

    #[test]
    fn decoy_access_names_the_process_and_its_chain() {
        let cfg = Config::default();
        let mut d = detector(&cfg);
        let a = d.on_event(&ev(".env.production", Some(600), 1_000, EventKind::Open), &procs());
        assert_eq!(a.len(), 1);
        let a = &a[0];
        assert_eq!(a.rule, "decoy_access");
        assert_eq!(a.severity, Severity::High);
        assert_eq!(a.process.as_ref().unwrap().name, "stealer.exe");
        assert_eq!(a.chain[0].name, "explorer.exe");
        assert_eq!(a.decoy.as_ref().unwrap().canary, "canary0");
        assert!(a.message.contains("stealer.exe") && a.message.contains("opened"));
        assert!(a.tags.is_empty(), "{:?}", a.tags);
    }

    #[test]
    fn ordinary_files_raise_nothing() {
        let cfg = Config::default();
        let mut d = detector(&cfg);
        for f in [
            "Documents/thesis.docx",
            "Pictures/cat.jpg",
            ".gitconfig",
            "AppData/Local/app/cache.bin",
        ] {
            assert!(
                d.on_event(&ev(f, Some(600), 1_000, EventKind::Open), &procs())
                    .is_empty(),
                "{f}"
            );
        }
    }

    #[test]
    fn allowlisted_and_own_processes_are_ignored_but_lookalikes_are_not() {
        let cfg = Config::default();
        let mut d = detector(&cfg);
        let p = procs();
        assert!(
            d.on_event(&ev(".env.production", Some(700), 1_000, EventKind::Open), &p)
                .is_empty(),
            "real indexer"
        );
        assert!(
            d.on_event(&ev(".env.production", Some(800), 1_000, EventKind::Open), &p)
                .is_empty(),
            "another flare process"
        );
        assert!(
            d.on_event(&ev(".env.production", Some(999_999), 1_000, EventKind::Open), &p)
                .is_empty(),
            "self"
        );
        let a = d.on_event(&ev(".env.production", Some(701), 1_000, EventKind::Open), &p);
        assert_eq!(a.len(), 1, "a look-alike in Downloads must still alert");
    }

    #[test]
    fn repeated_access_is_rate_limited_per_process_and_decoy() {
        let cfg = Config::default();
        let mut d = detector(&cfg);
        let p = procs();
        assert_eq!(
            d.on_event(&ev(".env.production", Some(600), 1_000, EventKind::Open), &p)
                .len(),
            1
        );
        assert_eq!(
            d.on_event(&ev(".env.production", Some(600), 2_000, EventKind::Open), &p)
                .len(),
            0
        );
        assert_eq!(
            d.on_event(&ev(".env.production", Some(600), 29_000, EventKind::Open), &p)
                .len(),
            0
        );
        assert_eq!(
            d.on_event(&ev(".env.production", Some(600), 32_000, EventKind::Open), &p)
                .len(),
            1,
            "after cooldown"
        );
        assert_eq!(
            d.on_event(&ev(".env.production", Some(200), 32_500, EventKind::Open), &p)
                .len(),
            1,
            "other process"
        );
    }

    #[test]
    fn sweep_fires_once_when_several_decoys_are_touched() {
        let cfg = Config::default();
        let mut d = detector(&cfg);
        let p = procs();
        let a1 = d.on_event(&ev(".env.production", Some(600), 1_000, EventKind::Open), &p);
        let a2 = d.on_event(&ev(".ssh/id_ed25519_backup", Some(600), 1_200, EventKind::Open), &p);
        assert!(a1.iter().chain(a2.iter()).all(|a| a.rule == "decoy_access"));
        let a3 = d.on_event(&ev("Documents/passwords.txt", Some(600), 1_400, EventKind::Open), &p);
        let rules: Vec<&str> = a3.iter().map(|a| a.rule.as_str()).collect();
        assert_eq!(rules, ["decoy_access", "decoy_sweep"]);
        let sweep = &a3[1];
        assert_eq!(sweep.severity, Severity::Critical);
        assert_eq!(sweep.count, 3);
        assert_eq!(sweep.paths.len(), 3);
        let a4 = d.on_event(
            &ev("Documents/wallet backup/wallet.dat", Some(600), 1_600, EventKind::Open),
            &p,
        );
        assert!(
            a4.iter().all(|a| a.rule != "decoy_sweep"),
            "sweep must not re-fire inside the window"
        );
    }

    #[test]
    fn sweep_needs_distinct_decoys_within_the_window() {
        let cfg = Config::default();
        let mut d = detector(&cfg);
        let p = procs();
        let mut all = Vec::new();
        all.extend(d.on_event(&ev(".env.production", Some(600), 0, EventKind::Open), &p));
        all.extend(d.on_event(&ev(".env.production", Some(600), 40_000, EventKind::Open), &p));
        all.extend(d.on_event(&ev(".ssh/id_ed25519_backup", Some(600), 130_000, EventKind::Open), &p));
        all.extend(d.on_event(&ev("Documents/passwords.txt", Some(600), 260_000, EventKind::Open), &p));
        assert!(
            all.iter().all(|a| a.rule == "decoy_access"),
            "slow, spread-out touches are not a sweep"
        );
    }

    #[test]
    fn unattended_agent_driven_by_an_installer_is_escalated() {
        let cfg = Config::default();
        let mut d = detector(&cfg);
        let a = d.on_event(
            &ev(".ssh/id_ed25519_backup", Some(500), 1_000, EventKind::Open),
            &procs(),
        );
        assert_eq!(a.len(), 1);
        let a = &a[0];
        assert_eq!(a.severity, Severity::Critical);
        for t in [
            "ai_agent",
            "agent_unattended",
            "package_manager",
            "installer_spawned_agent",
        ] {
            assert!(a.has_tag(t), "missing tag {t}: {:?}", a.tags);
        }
        assert_eq!(
            a.chain_label(),
            "claude.exe <- node.exe <- npm.cmd <- cmd.exe <- explorer.exe"
        );
    }

    #[test]
    fn unattributed_events_from_the_poll_backend_still_alert() {
        let cfg = Config::default();
        let mut d = detector(&cfg);
        let a = d.on_event(&ev("Documents/passwords.txt", None, 5_000, EventKind::Access), &procs());
        assert_eq!(a.len(), 1);
        assert!(a[0].process.is_none());
        assert!(a[0].has_tag("unattributed"));
        let a = d.on_event(&ev(".env.production", None, 6_000, EventKind::Missing), &procs());
        assert!(a[0].has_tag("tamper"));
        assert!(a[0].message.contains("deleted"));
    }

    #[test]
    fn credential_hunt_needs_many_secret_looking_files_across_folders() {
        let cfg = Config::default();
        let mut d = detector(&cfg);
        let p = procs();
        // 8 secret-looking files in one folder: a password manager or a build, not a hunt.
        let mut alerts = Vec::new();
        for i in 0..8 {
            alerts.extend(d.on_event(
                &ev(&format!("proj/secret{i}.pem"), Some(200), 1_000 + i, EventKind::Open),
                &p,
            ));
        }
        assert!(alerts.is_empty(), "one folder is not a hunt");
        // spread over folders by another process
        let files = [
            "a/wallet.json",
            "b/.env",
            "c/id_rsa",
            "d/seed.txt",
            "e/passwords.kdbx",
            "f/keystore-1",
            "g/token.txt",
            "h/credentials.csv",
        ];
        let mut alerts = Vec::new();
        for (i, f) in files.iter().enumerate() {
            alerts.extend(d.on_event(&ev(f, Some(600), 2_000 + i as i64 * 100, EventKind::Open), &p));
        }
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!(alerts[0].rule, "credential_hunt");
        assert_eq!(alerts[0].severity, Severity::Medium);
        assert_eq!(alerts[0].count, 8);
        // slowly, over minutes: nothing
        let mut d = detector(&cfg);
        let mut alerts = Vec::new();
        for (i, f) in files.iter().enumerate() {
            alerts.extend(d.on_event(&ev(f, Some(600), i as i64 * 30_000, EventKind::Open), &p));
        }
        assert!(alerts.is_empty());
    }

    #[test]
    fn state_files_and_ai_configs_are_tripwires() {
        let cfg = Config::default();
        let mut d = detector(&cfg);
        let state = hp("AppData/Local/flare-guard/state/manifest.json");
        d.set_state_paths(std::slice::from_ref(&state));
        d.set_sentinels(&[hp(".claude/settings.json")]);
        let p = procs();
        let a = d.on_event(
            &FileEvent {
                time_ms: 1,
                path: state,
                kind: EventKind::Open,
                pid: Some(600),
            },
            &p,
        );
        assert_eq!(a[0].rule, "state_tamper");
        assert_eq!(a[0].severity, Severity::Critical);
        let a = d.on_event(&ev(".claude/settings.json", None, 2, EventKind::Modified), &p);
        assert_eq!(a[0].rule, "ai_config_change");
        assert_eq!(a[0].severity, Severity::Low);
        assert!(
            d.on_event(&ev(".claude/settings.json", Some(600), 3, EventKind::Open), &p)
                .is_empty(),
            "reads of AI configs are normal"
        );
    }

    #[test]
    fn custom_rules_from_config() {
        let cfg = Config::from_toml(
            r#"
[[detection.rule]]
name = "kube-read"
paths = ["*/.kube/*"]
events = ["open"]
threshold = 2
window_secs = 10
severity = "high"
message = "Kubernetes config read"

[[detection.rule]]
name = "node-touches-docs"
paths = ["*/Documents/*"]
processes = ["node*"]
severity = "low"
"#,
        )
        .unwrap();
        let mut d = detector(&cfg);
        let p = procs();
        assert!(
            d.on_event(&ev(".kube/config", Some(600), 1_000, EventKind::Open), &p)
                .is_empty(),
            "below threshold"
        );
        let a = d.on_event(&ev(".kube/config", Some(600), 2_000, EventKind::Open), &p);
        assert_eq!(a.len(), 1);
        assert_eq!(
            (a[0].rule.as_str(), a[0].severity, a[0].source.as_str()),
            ("kube-read", Severity::High, "custom")
        );
        assert!(a[0].message.starts_with("Kubernetes config read"));
        assert!(
            d.on_event(&ev(".kube/config", Some(600), 3_000, EventKind::Write), &p)
                .is_empty(),
            "event kind filter"
        );
        assert!(
            d.on_event(&ev("Documents/a.txt", Some(600), 4_000, EventKind::Open), &p)
                .is_empty(),
            "process filter"
        );
        let a = d.on_event(&ev("Documents/a.txt", Some(400), 5_000, EventKind::Open), &p);
        assert_eq!(a[0].rule, "node-touches-docs");
    }

    #[test]
    fn rotation_updates_the_watched_set() {
        let cfg = Config::default();
        let mut d = detector(&cfg);
        assert_eq!(d.decoy_count(), 4);
        assert!(d.is_decoy(&hp(".env.production")));
        d.set_decoys(&manifest(&["Desktop/new-decoy.txt"]));
        assert!(!d.is_decoy(&hp(".env.production")));
        assert!(
            d.on_event(&ev(".env.production", Some(201), 1, EventKind::Delete), &procs())
                .is_empty(),
            "old path is no longer a decoy"
        );
        assert_eq!(
            d.on_event(&ev("Desktop/new-decoy.txt", Some(600), 2, EventKind::Open), &procs())
                .len(),
            1
        );
    }
}
