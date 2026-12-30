//! The watch engine: glues a file-event backend to the detector, the
//! response engine, hooks, the alert log and decoy rotation.
//!
//! flow: backend events -> Detector -> Alert -> decide/execute -> log ->
//!       notify (console / tray) -> hooks -> re-plant the touched decoy

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use crate::alertlog;
use crate::config::{Config, Severity};
use crate::deploy::Planter;
use crate::detect::Detector;
use crate::events::{Alert, EventKind, FileEvent};
use crate::hooks::{self, DetectorPlugin, HookResult, PluginAlert};
use crate::intel;
use crate::manifest::Manifest;
use crate::pack::PackSet;
use crate::paths::{Anchors, Layout};
use crate::poll::{self, Snap};
use crate::process::{lineage, Allowlist, Classifier, ProcessControl, ProcessInfo, ProcessSource};
use crate::response::{self, Guard};
use crate::seed::Seed;
use crate::util;

/// Things the engine reports to its front end (console or tray).
pub enum Notice {
    Alert(Box<Alert>),
    /// Informational line (rotation happened, hook failed, plugin died...).
    Info(String),
}

pub type Notifier = Box<dyn FnMut(Notice) + Send>;

pub struct EngineParts {
    pub layout: Layout,
    pub anchors: Anchors,
    pub config: Config,
    pub packs: PackSet,
    pub seed: Seed,
    pub manifest: Manifest,
    pub langs: Vec<String>,
    pub extra_allow: Vec<String>,
    pub procs: Arc<dyn ProcessSource>,
    pub ctl: Arc<dyn ProcessControl>,
    pub self_pids: Vec<u32>,
    pub notifier: Notifier,
}

pub struct Engine {
    layout: Layout,
    anchors: Anchors,
    config: Config,
    packs: PackSet,
    seed: Seed,
    manifest: Manifest,
    manifest_stamp: Option<SystemTime>,
    langs: Vec<String>,
    detector: Detector,
    procs: Arc<dyn ProcessSource>,
    ctl: Arc<dyn ProcessControl>,
    guard: Guard,
    watched: Arc<Mutex<Vec<PathBuf>>>,
    plugins: Vec<DetectorPlugin>,
    plugin_rx: Receiver<PluginAlert>,
    notifier: Notifier,
    pending_hooks: Vec<JoinHandle<HookResult>>,
    sentinels: Vec<PathBuf>,
    sentinel_base: HashMap<PathBuf, Snap>,
    last_slow_tick: Instant,
    allow_stamp: Option<SystemTime>,
    pub alerts_raised: u64,
    seq: u64,
}

fn allow_stamp(layout: &Layout) -> Option<SystemTime> {
    std::fs::metadata(layout.allow_path()).and_then(|m| m.modified()).ok()
}

fn local_allow(layout: &Layout) -> Vec<String> {
    std::fs::read_to_string(layout.allow_path())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn manifest_stamp(layout: &Layout) -> Option<SystemTime> {
    std::fs::metadata(layout.manifest_path())
        .and_then(|m| m.modified())
        .ok()
}

impl Engine {
    pub fn new(parts: EngineParts) -> Result<Engine> {
        let EngineParts {
            layout,
            anchors,
            config,
            packs,
            seed,
            manifest,
            langs,
            extra_allow,
            procs,
            ctl,
            self_pids,
            notifier,
        } = parts;
        let mut allow_patterns = config.allowlist.processes.clone();
        allow_patterns.extend(extra_allow);
        let allow = Allowlist::new(config.allowlist.use_default, &allow_patterns);
        let classifier = Classifier::new(&config.agents.ai_agents, &config.agents.launchers);
        let mut detector = Detector::new(&config.detection, allow.clone(), classifier, anchors.home());
        detector.set_decoys(&manifest);
        detector.set_state_paths(&[
            layout.seed_path(),
            layout.manifest_path(),
            layout.manifest_backup_path(),
            layout.ledger_path(),
        ]);
        let sentinels: Vec<PathBuf> = if config.detection.watch_ai_configs {
            config
                .detection
                .ai_config_paths
                .iter()
                .map(|p| anchors.home().join(p))
                .collect()
        } else {
            vec![]
        };
        detector.set_sentinels(&sentinels);

        let (plugin_tx, plugin_rx) = channel();
        let mut plugins = Vec::new();
        let mut notifier = notifier;
        for hook in &config.hooks.detector {
            match DetectorPlugin::spawn(hook, plugin_tx.clone()) {
                Ok(p) => plugins.push(p),
                Err(e) => notifier(Notice::Info(format!(
                    "detector plugin '{}' could not be started: {e:#}",
                    hook.name
                ))),
            }
        }
        let watched = Arc::new(Mutex::new(manifest.decoys.iter().map(|d| d.path.clone()).collect()));
        let initial_allow_stamp = allow_stamp(&layout);
        Ok(Engine {
            manifest_stamp: manifest_stamp(&layout),
            layout,
            anchors,
            config,
            packs,
            seed,
            manifest,
            langs,
            detector,
            procs,
            ctl,
            guard: Guard { self_pids, allow },
            watched,
            plugins,
            plugin_rx,
            notifier,
            pending_hooks: Vec::new(),
            sentinels,
            sentinel_base: HashMap::new(),
            last_slow_tick: Instant::now(),
            allow_stamp: initial_allow_stamp,
            alerts_raised: 0,
            seq: 0,
        })
    }

    /// Decoy paths, shared with the backend so rotation is picked up live.
    pub fn watched(&self) -> Arc<Mutex<Vec<PathBuf>>> {
        self.watched.clone()
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn state_paths(&self) -> Vec<PathBuf> {
        vec![
            self.layout.seed_path(),
            self.layout.manifest_path(),
            self.layout.manifest_backup_path(),
            self.layout.ledger_path(),
        ]
    }

    fn planter(&self) -> Planter<'_> {
        Planter {
            layout: &self.layout,
            anchors: &self.anchors,
            config: &self.config,
            packs: &self.packs,
            seed: &self.seed,
            langs: self.langs.clone(),
        }
    }

    fn refresh_watch_set(&mut self) {
        self.detector.set_decoys(&self.manifest);
        *self.watched.lock().unwrap() = self.manifest.decoys.iter().map(|d| d.path.clone()).collect();
        self.manifest_stamp = manifest_stamp(&self.layout);
    }

    fn info(&mut self, msg: String) {
        (self.notifier)(Notice::Info(msg));
    }

    /// Reload the manifest if another flare process changed it.
    fn reload_manifest_if_changed(&mut self) {
        let stamp = manifest_stamp(&self.layout);
        if stamp == self.manifest_stamp {
            return;
        }
        match Manifest::load(&self.layout) {
            Ok(m) => {
                self.manifest = m;
                self.refresh_watch_set();
                self.info(format!("decoy list reloaded ({} decoys)", self.manifest.decoys.len()));
            }
            Err(_) => {
                // uninstalled underneath us: nothing left to watch
                self.manifest.decoys.clear();
                self.refresh_watch_set();
            }
        }
    }

    pub fn handle_event(&mut self, ev: FileEvent) {
        // The poll backend cannot tell who touched a file. While a flare
        // command (`rotate`, `uninstall`) is replacing decoys, its changes
        // must not be mistaken for an intrusion.
        if ev.pid.is_none() {
            let grace = Duration::from_millis(self.config.detection.poll_interval_ms * 2 + 3000);
            if crate::deploy::maintenance_recent(&self.layout, grace) && self.detector.is_decoy(&ev.path) {
                self.reload_manifest_if_changed();
                return;
            }
        }
        if !self.plugins.is_empty() && ev.pid != Some(std::process::id()) {
            let proc_info = ev.pid.and_then(|p| self.procs.info(p));
            let line = hooks::event_line(&ev, proc_info.as_ref(), self.detector.is_decoy(&ev.path));
            for p in &mut self.plugins {
                p.send(&line);
            }
        }
        let alerts = self.detector.on_event(&ev, self.procs.as_ref());
        for alert in alerts {
            self.handle_alert(alert);
        }
    }

    fn handle_plugin_alert(&mut self, pa: PluginAlert) {
        let chain: Vec<ProcessInfo> = pa.pid.map(|pid| lineage(self.procs.as_ref(), pid)).unwrap_or_default();
        let now_ms = util::now_millis();
        self.seq += 1;
        let path = pa.path.clone();
        let decoy = path
            .as_ref()
            .and_then(|p| self.manifest.find_by_path(std::path::Path::new(p)))
            .map(|d| crate::events::DecoyRef {
                slot: d.slot.clone(),
                kind: d.kind.clone(),
                path: d.path.to_string_lossy().into_owned(),
                canary: d.canary.clone(),
            });
        let message = if pa.message.is_empty() {
            format!("detector plugin '{}' raised '{}'", pa.plugin, pa.rule)
        } else {
            pa.message.clone()
        };
        let alert = Alert {
            id: format!("p{:x}-{}", now_ms / 1000, self.seq),
            time: now_ms / 1000,
            rule: pa.rule,
            severity: pa.severity,
            source: format!("plugin:{}", pa.plugin),
            message,
            decoy,
            paths: path.into_iter().collect(),
            count: 1,
            event: None,
            process: chain.first().cloned(),
            chain: chain.iter().skip(1).cloned().collect(),
            tags: vec![],
            action: String::new(),
            action_note: String::new(),
        };
        self.handle_alert(alert);
    }

    fn handle_alert(&mut self, mut alert: Alert) {
        let now = util::now_unix();
        let decision = response::decide(&alert, &self.config.response, &self.guard);
        let outcome = response::execute(
            &decision,
            &alert,
            self.ctl.as_ref(),
            &self.layout,
            self.anchors.home(),
            now,
        );
        alert.action = outcome.action.as_str().to_string();
        alert.action_note = outcome.note;
        self.alerts_raised += 1;

        if let Err(e) = alertlog::append(&self.layout, &alert) {
            self.info(format!("could not write the alert log: {e:#}"));
        }
        (self.notifier)(Notice::Alert(Box::new(alert.clone())));
        self.pending_hooks
            .extend(hooks::dispatch(&self.config.hooks.responder, &alert));

        if self.config.intel.enabled {
            let endpoint = self.config.intel.endpoint.clone();
            let report = intel::report_for(&alert);
            std::thread::spawn(move || {
                let _ = intel::submit(&endpoint, &report);
            });
        }

        // A touched decoy is burned: move it somewhere else under a new name.
        if self.config.rotation.on_touch && alert.rule == "decoy_access" {
            if let Some(d) = &alert.decoy {
                let slot = d.slot.clone();
                // Take the old path out of the watch set before the file goes away.
                self.watched
                    .lock()
                    .unwrap()
                    .retain(|p| util::norm_path(p) != util::norm_path_str(&d.path));
                let mut manifest = std::mem::replace(&mut self.manifest, Manifest::new(String::new(), None, 0));
                let result = self.planter().rotate_one(&mut manifest, &slot, now);
                self.manifest = manifest;
                self.refresh_watch_set();
                match result {
                    Ok(Some(_)) => {}
                    Ok(None) => self.info(format!(
                        "decoy {slot} was touched and removed; no new location was available"
                    )),
                    Err(e) => self.info(format!("could not re-plant decoy {slot}: {e:#}")),
                }
            }
        }
    }

    /// Periodic housekeeping; call a few times per second.
    pub fn tick(&mut self) {
        while let Ok(pa) = self.plugin_rx.try_recv() {
            self.handle_plugin_alert(pa);
        }
        // Collect finished hooks and report failures.
        let mut still = Vec::new();
        for h in std::mem::take(&mut self.pending_hooks) {
            if h.is_finished() {
                if let Ok(r) = h.join() {
                    if !r.ok {
                        self.info(format!("hook '{}' failed: {}", r.name, r.detail));
                    }
                }
            } else {
                still.push(h);
            }
        }
        self.pending_hooks = still;

        if self.last_slow_tick.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_slow_tick = Instant::now();

        // Another flare process (e.g. `flare rotate`) changed the manifest.
        self.reload_manifest_if_changed();

        // `flare allow` or the tray's "allow this program" changed the list.
        let stamp = allow_stamp(&self.layout);
        if stamp != self.allow_stamp {
            self.allow_stamp = stamp;
            let mut patterns = self.config.allowlist.processes.clone();
            patterns.extend(local_allow(&self.layout));
            let allow = Allowlist::new(self.config.allowlist.use_default, &patterns);
            self.detector.set_allowlist(allow.clone());
            self.guard.allow = allow;
            self.info("allowlist reloaded".into());
        }

        // AI tool configuration sentinels.
        if !self.sentinels.is_empty() {
            let sentinels = self.sentinels.clone();
            for ev in poll::scan_once(&sentinels, &mut self.sentinel_base, false, util::now_millis()) {
                // A config file appearing or changing is what matters here.
                let ev = FileEvent {
                    kind: if ev.kind == EventKind::Missing {
                        EventKind::Missing
                    } else {
                        EventKind::Modified
                    },
                    ..ev
                };
                self.handle_event(ev);
            }
        }

        // Scheduled rotation.
        let hours = self.config.rotation.interval_hours;
        let now = util::now_unix();
        if hours > 0 && now - self.manifest.last_rotation >= (hours as i64) * 3600 {
            let mut manifest = std::mem::replace(&mut self.manifest, Manifest::new(String::new(), None, 0));
            let result = self.planter().rotate_all(&mut manifest, now);
            self.manifest = manifest;
            self.refresh_watch_set();
            match result {
                Ok((_, planted)) => self.info(format!("scheduled rotation: {} fresh decoys planted", planted.planted)),
                Err(e) => {
                    // Do not retry every two seconds.
                    self.manifest.last_rotation = now;
                    let _ = self.manifest.save(&self.layout);
                    self.manifest_stamp = manifest_stamp(&self.layout);
                    self.info(format!("scheduled rotation failed: {e:#}"));
                }
            }
        }

        let dead: Vec<String> = self
            .plugins
            .iter()
            .filter(|p| !p.is_alive())
            .map(|p| p.name.clone())
            .collect();
        if !dead.is_empty() {
            self.plugins.retain(|p| p.is_alive());
            for name in dead {
                self.info(format!("detector plugin '{name}' exited"));
            }
        }
    }

    /// Process events until `stop` is set, the deadline passes or the
    /// backend goes away.
    pub fn run(&mut self, rx: Receiver<FileEvent>, stop: Arc<AtomicBool>, deadline: Option<Instant>) {
        let mut last_tick = Instant::now();
        loop {
            if stop.load(Ordering::SeqCst) || deadline.map(|d| Instant::now() >= d).unwrap_or(false) {
                break;
            }
            match rx.recv_timeout(Duration::from_millis(150)) {
                Ok(ev) => {
                    self.handle_event(ev);
                    // Drain a burst without starving housekeeping.
                    for _ in 0..2000 {
                        match rx.try_recv() {
                            Ok(ev) => self.handle_event(ev),
                            Err(_) => break,
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    self.info("the file-event backend stopped".into());
                    break;
                }
            }
            if last_tick.elapsed() >= Duration::from_millis(300) {
                self.tick();
                last_tick = Instant::now();
            }
        }
        // Give in-flight hooks a moment to finish so alerts are not lost on exit.
        let end = Instant::now() + Duration::from_secs(5);
        for h in std::mem::take(&mut self.pending_hooks) {
            while !h.is_finished() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(20));
            }
            if h.is_finished() {
                if let Ok(r) = h.join() {
                    if !r.ok {
                        self.info(format!("hook '{}' failed: {}", r.name, r.detail));
                    }
                }
            }
        }
        for p in &mut self.plugins {
            p.stop();
        }
    }
}

/// Lock file that tells `flare status` a watcher is running.
pub struct WatchLock {
    path: PathBuf,
}

impl WatchLock {
    pub fn acquire(layout: &Layout, backend: &str) -> Result<WatchLock> {
        let path = layout.watch_lock_path();
        let body = serde_json::json!({ "pid": std::process::id(), "backend": backend, "started": util::now_unix() });
        util::atomic_write(&path, body.to_string().as_bytes())
            .with_context(|| format!("cannot write {}", path.display()))?;
        Ok(WatchLock { path })
    }

    /// `(pid, backend, started)` of the recorded watcher, if any.
    pub fn read(layout: &Layout) -> Option<(u32, String, i64)> {
        let text = std::fs::read_to_string(layout.watch_lock_path()).ok()?;
        let v: serde_json::Value = serde_json::from_str(&text).ok()?;
        Some((
            v["pid"].as_u64()? as u32,
            v["backend"].as_str()?.to_string(),
            v["started"].as_i64()?,
        ))
    }
}

impl Drop for WatchLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Lowest severity worth interrupting the user for.
pub const NOTIFY_MIN: Severity = Severity::Low;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Action;
    use crate::pack::Pack;
    use crate::process::StaticProcesses;
    use std::sync::mpsc::channel;

    #[derive(Default)]
    struct Ctl(Mutex<Vec<String>>);
    impl ProcessControl for Ctl {
        fn suspend(&self, pid: u32) -> Result<()> {
            self.0.lock().unwrap().push(format!("suspend {pid}"));
            Ok(())
        }
        fn resume(&self, _: u32) -> Result<()> {
            Ok(())
        }
        fn kill(&self, pid: u32) -> Result<()> {
            self.0.lock().unwrap().push(format!("kill {pid}"));
            Ok(())
        }
    }

    struct Fx {
        _dir: tempfile::TempDir,
        engine: Engine,
        alerts: Arc<Mutex<Vec<Alert>>>,
        infos: Arc<Mutex<Vec<String>>>,
        ctl: Arc<Ctl>,
        layout: Layout,
    }

    fn fx(edit: impl FnOnce(&mut Config)) -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let anchors = Anchors::sandbox(&dir.path().join("profile"));
        anchors.ensure_sandbox_dirs().unwrap();
        let layout = Layout {
            home: dir.path().join("flare-home"),
        };
        let (packs, _) = PackSet::new(vec![Pack::builtin().unwrap()]).unwrap();
        let mut config = Config::default();
        edit(&mut config);
        let seed = Seed::from_user_input("watch-test").unwrap();
        let now = util::now_unix();
        let mut manifest = Manifest::new(seed.device_id(), anchors.sandbox_root().map(|p| p.to_path_buf()), now);
        Planter {
            layout: &layout,
            anchors: &anchors,
            config: &config,
            packs: &packs,
            seed: &seed,
            langs: vec!["en".into()],
        }
        .plant_all(&mut manifest, now)
        .unwrap();
        let mut procs = StaticProcesses::default();
        procs
            .add(100, 1, "explorer.exe", None, None)
            .add(600, 100, "stealer.exe", None, None)
            .add(610, 100, "claude.exe", None, Some("claude"));
        let alerts = Arc::new(Mutex::new(Vec::new()));
        let infos = Arc::new(Mutex::new(Vec::new()));
        let (a2, i2) = (alerts.clone(), infos.clone());
        let ctl = Arc::new(Ctl::default());
        let engine = Engine::new(EngineParts {
            layout: layout.clone(),
            anchors,
            config,
            packs,
            seed,
            manifest,
            langs: vec!["en".into()],
            extra_allow: vec![],
            procs: Arc::new(procs),
            ctl: ctl.clone(),
            self_pids: vec![std::process::id()],
            notifier: Box::new(move |n| match n {
                Notice::Alert(a) => a2.lock().unwrap().push(*a),
                Notice::Info(s) => i2.lock().unwrap().push(s),
            }),
        })
        .unwrap();
        Fx {
            _dir: dir,
            engine,
            alerts,
            infos,
            ctl,
            layout,
        }
    }

    fn open(path: &std::path::Path, pid: u32) -> FileEvent {
        FileEvent {
            time_ms: util::now_millis(),
            path: path.to_path_buf(),
            kind: EventKind::Open,
            pid: Some(pid),
        }
    }

    #[test]
    fn touched_decoy_alerts_is_logged_and_replanted_elsewhere() {
        let mut f = fx(|_| {});
        let victim = f.engine.manifest().decoys[0].clone();
        assert!(victim.path.exists());
        f.engine.handle_event(open(&victim.path, 600));

        let alerts = f.alerts.lock().unwrap().clone();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule, "decoy_access");
        assert_eq!(alerts[0].action, "alert");
        assert_eq!(alertlog::tail(&f.layout, 10).len(), 1);

        // rotate-on-touch: same slot, new generation, new canary, old file gone
        let m = f.engine.manifest();
        let new = m
            .decoys
            .iter()
            .find(|d| d.slot == victim.slot)
            .expect("slot re-planted");
        assert_eq!(new.generation, 1);
        assert_ne!(new.canary, victim.canary);
        assert!(new.path.exists());
        assert!(!victim.path.exists() || new.path == victim.path);
        let watched = f.engine.watched().lock().unwrap().clone();
        assert_eq!(watched.len(), m.decoys.len());
        assert!(watched.contains(&new.path));
        // manifest on disk agrees
        assert_eq!(&Manifest::load(&f.layout).unwrap(), m);
        // touching the new location alerts again
        let new_path = new.path.clone();
        f.engine.handle_event(open(&new_path, 600));
        assert_eq!(f.alerts.lock().unwrap().len(), 2);
    }

    #[test]
    fn rotation_on_touch_can_be_disabled() {
        let mut f = fx(|c| c.rotation.on_touch = false);
        let victim = f.engine.manifest().decoys[0].clone();
        f.engine.handle_event(open(&victim.path, 600));
        assert_eq!(f.alerts.lock().unwrap().len(), 1);
        assert_eq!(f.engine.manifest().decoys[0], victim);
        assert!(victim.path.exists());
    }

    #[test]
    fn suspend_mode_freezes_the_process_but_not_ai_agents_by_default() {
        let mut f = fx(|c| c.response.mode = Action::Suspend);
        let d0 = f.engine.manifest().decoys[0].path.clone();
        let d1 = f.engine.manifest().decoys[1].path.clone();
        f.engine.handle_event(open(&d0, 600));
        f.engine.handle_event(open(&d1, 610));
        let alerts = f.alerts.lock().unwrap().clone();
        assert_eq!(alerts[0].action, "suspend");
        assert_eq!(alerts[1].action, "alert");
        assert!(
            alerts[1].action_note.contains("ai_agent_mode"),
            "{}",
            alerts[1].action_note
        );
        assert_eq!(*f.ctl.0.lock().unwrap(), ["suspend 600"]);
        assert_eq!(response::suspended_list(&f.layout)[0].pid, 600);
    }

    #[test]
    fn scheduled_rotation_and_external_manifest_changes_are_picked_up() {
        let mut f = fx(|c| c.rotation.interval_hours = 1);
        let before: Vec<PathBuf> = f.engine.manifest().decoys.iter().map(|d| d.path.clone()).collect();
        // pretend the last rotation was long ago
        f.engine.manifest.last_rotation -= 7200;
        f.engine.last_slow_tick = Instant::now() - Duration::from_secs(10);
        f.engine.manifest_stamp = manifest_stamp(&f.layout);
        f.engine.tick();
        let after: Vec<PathBuf> = f.engine.manifest().decoys.iter().map(|d| d.path.clone()).collect();
        assert_eq!(f.engine.manifest().epoch, 1);
        assert_eq!(after.len(), before.len());
        assert!(before.iter().filter(|p| after.contains(p)).count() <= 2);
        assert!(f.infos.lock().unwrap().iter().any(|s| s.contains("scheduled rotation")));

        // another process rewrites the manifest (e.g. `flare rotate`)
        let mut m = Manifest::load(&f.layout).unwrap();
        m.decoys.truncate(3);
        std::thread::sleep(Duration::from_millis(1100));
        m.save(&f.layout).unwrap();
        f.engine.last_slow_tick = Instant::now() - Duration::from_secs(10);
        f.engine.tick();
        assert_eq!(f.engine.manifest().decoys.len(), 3);
        assert_eq!(f.engine.watched().lock().unwrap().len(), 3);
    }

    #[test]
    fn changes_made_by_a_flare_command_are_not_alerts_in_poll_mode() {
        let mut f = fx(|_| {});
        let d0 = f.engine.manifest().decoys[0].path.clone();
        let d1 = f.engine.manifest().decoys[1].path.clone();
        let unattributed = |p: &std::path::Path| FileEvent {
            time_ms: util::now_millis(),
            path: p.to_path_buf(),
            kind: EventKind::Missing,
            pid: None,
        };
        // `flare rotate` in another process announces itself ...
        crate::deploy::maintenance_touch(&f.layout);
        f.engine.handle_event(unattributed(&d0));
        assert!(
            f.alerts.lock().unwrap().is_empty(),
            "flare's own maintenance must not alert"
        );
        // ... but the marker only covers a few seconds
        std::fs::remove_file(f.layout.state_dir().join("maintenance.lock")).unwrap();
        f.engine.handle_event(unattributed(&d1));
        assert_eq!(f.alerts.lock().unwrap().len(), 1);
    }

    #[test]
    fn allowlist_changes_apply_without_restart() {
        let mut f = fx(|c| c.rotation.on_touch = false);
        let d0 = f.engine.manifest().decoys[0].path.clone();
        let d1 = f.engine.manifest().decoys[1].path.clone();
        f.engine.handle_event(open(&d0, 600));
        assert_eq!(f.alerts.lock().unwrap().len(), 1);
        // what `flare allow stealer.exe` or the tray menu writes
        util::atomic_write(&f.layout.allow_path(), b"[\"stealer.exe\"]").unwrap();
        f.engine.last_slow_tick = Instant::now() - Duration::from_secs(10);
        f.engine.tick();
        f.engine.handle_event(open(&d1, 600));
        assert_eq!(f.alerts.lock().unwrap().len(), 1, "allowed program no longer alerts");
    }

    #[test]
    fn ai_config_sentinel_raises_a_low_alert() {
        let mut f = fx(|_| {});
        let cfg_file = f.engine.anchors.home().join(".claude").join("settings.json");
        std::fs::create_dir_all(cfg_file.parent().unwrap()).unwrap();
        std::fs::write(&cfg_file, "{}").unwrap();
        f.engine.last_slow_tick = Instant::now() - Duration::from_secs(10);
        f.engine.tick(); // baseline
        assert!(f.alerts.lock().unwrap().is_empty());
        std::fs::write(&cfg_file, "{\"hooks\": {\"PreToolUse\": \"something new\"}}").unwrap();
        f.engine.last_slow_tick = Instant::now() - Duration::from_secs(10);
        f.engine.tick();
        let alerts = f.alerts.lock().unwrap().clone();
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            (alerts[0].rule.as_str(), alerts[0].severity),
            ("ai_config_change", Severity::Low)
        );
    }

    #[test]
    fn run_loop_processes_events_runs_hooks_and_stops() {
        let marker = tempfile::tempdir().unwrap();
        let out = marker.path().join("hook-ran.txt");
        let out_s = out.display().to_string();
        let mut f = fx(move |c| {
            let (command, args) = if cfg!(windows) {
                (
                    "cmd".to_string(),
                    vec!["/C".to_string(), format!("echo %FLARE_ALERT_RULE%> {out_s}")],
                )
            } else {
                (
                    "sh".to_string(),
                    vec!["-c".to_string(), format!("echo $FLARE_ALERT_RULE > '{out_s}'")],
                )
            };
            c.hooks.responder.push(crate::config::ResponderHook {
                name: "marker".into(),
                kind: crate::config::HookKind::Command,
                command: Some(command),
                args,
                url: None,
                headers: Default::default(),
                min_severity: Severity::Low,
                rules: vec![],
                timeout_secs: 10,
            });
        });
        let victim = f.engine.manifest().decoys[2].path.clone();
        let (tx, rx) = channel();
        tx.send(open(&victim, 600)).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        f.engine
            .run(rx, stop, Some(Instant::now() + Duration::from_millis(600)));
        assert_eq!(f.alerts.lock().unwrap().len(), 1);
        assert_eq!(std::fs::read_to_string(&out).unwrap().trim(), "decoy_access");
        drop(tx);
    }

    #[test]
    fn watch_lock_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout {
            home: dir.path().to_path_buf(),
        };
        assert!(WatchLock::read(&layout).is_none());
        {
            let _lock = WatchLock::acquire(&layout, "poll").unwrap();
            let (pid, backend, _) = WatchLock::read(&layout).unwrap();
            assert_eq!((pid, backend.as_str()), (std::process::id(), "poll"));
        }
        assert!(
            WatchLock::read(&layout).is_none(),
            "lock is removed when the watcher exits"
        );
    }
}
