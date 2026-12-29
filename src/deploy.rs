//! Writing decoys to disk and taking them away again.
//!
//! Invariants:
//! * a decoy is only ever created with `create_new`, so an existing file is
//!   never overwritten;
//! * every file and folder is recorded in the manifest before it is created;
//! * a file is only deleted if it is still byte-for-byte the decoy that was
//!   planted (unless the user forces removal), so nothing the user wrote can
//!   be lost;
//! * folders are only removed if flare-guard created them and they are empty.

use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use crate::config::Config;
use crate::generator::{self, PlanEnv, Planned};
use crate::manifest::{ledger_append, DecoyEntry, DecoyState, LedgerRecord, Manifest};
use crate::pack::PackSet;
use crate::paths::{Anchors, Layout};
use crate::seed::Seed;
use crate::util;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileStatus {
    Intact,
    Missing,
    Modified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoveOutcome {
    Removed,
    Missing,
    /// The file no longer matches what was planted and was left in place.
    Modified,
    Failed(String),
}

#[derive(Debug, Default)]
pub struct PlantReport {
    pub planted: usize,
    pub failed: Vec<(PathBuf, String)>,
    pub skipped: Vec<String>,
}

#[derive(Debug, Default)]
pub struct RetireReport {
    pub removed: usize,
    pub missing: usize,
    /// Decoys left on disk because they were modified (or could not be deleted).
    pub kept: Vec<(PathBuf, String)>,
    pub dirs_removed: usize,
    pub dirs_kept: Vec<PathBuf>,
}

fn set_file_times(path: &Path, mtime: i64) -> std::io::Result<()> {
    let t = UNIX_EPOCH + Duration::from_secs(mtime.max(0) as u64);
    let f = fs::OpenOptions::new().write(true).open(path)?;
    let times = fs::FileTimes::new().set_modified(t).set_accessed(t);
    #[cfg(windows)]
    let times = {
        use std::os::windows::fs::FileTimesExt;
        times.set_created(t)
    };
    f.set_times(times)
}

/// Folders that have to be created for `path`, outermost first.
fn missing_dirs(path: &Path) -> Vec<PathBuf> {
    let mut missing = Vec::new();
    let mut cur = path.parent();
    while let Some(d) = cur {
        if d.as_os_str().is_empty() || d.exists() {
            break;
        }
        missing.push(d.to_path_buf());
        cur = d.parent();
    }
    missing.reverse();
    missing
}

fn entry_from(p: &Planned, epoch: u64, now: i64) -> DecoyEntry {
    DecoyEntry {
        slot: p.slot.clone(),
        generation: p.generation,
        epoch,
        canary: p.canary.clone(),
        kind: p.kind.clone(),
        pack: p.pack.clone(),
        decoy_id: p.decoy_id.clone(),
        path: p.path.clone(),
        sha256: util::sha256_hex(&p.content),
        size: p.content.len() as u64,
        created: now,
        mtime: p.mtime,
        state: DecoyState::Planned,
        chain: p.chain,
        markers: p.markers.clone(),
    }
}

/// Write planned decoys to disk, journaling them in the manifest first.
pub fn plant(planned: Vec<Planned>, manifest: &mut Manifest, layout: &Layout, now: i64) -> Result<PlantReport> {
    let mut report = PlantReport::default();
    if planned.is_empty() {
        return Ok(report);
    }
    // 1. Journal: entries and folders go into the manifest before any write.
    let mut known_dirs: HashSet<String> = manifest.created_dirs.iter().map(|d| util::norm_path(d)).collect();
    for p in &planned {
        manifest.decoys.push(entry_from(p, manifest.epoch, now));
        for d in missing_dirs(&p.path) {
            if known_dirs.insert(util::norm_path(&d)) {
                manifest.created_dirs.push(d);
            }
        }
    }
    manifest.save(layout)?;

    // 2. Write.
    let mut ledger = Vec::new();
    for p in &planned {
        let result = (|| -> std::io::Result<()> {
            if let Some(parent) = p.path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&p.path)?;
            f.write_all(&p.content)?;
            f.sync_all().ok();
            drop(f);
            set_file_times(&p.path, p.mtime).ok();
            Ok(())
        })();
        let key = util::norm_path(&p.path);
        match result {
            Ok(()) => {
                if let Some(e) = manifest
                    .decoys
                    .iter_mut()
                    .find(|e| util::norm_path(&e.path) == key && e.state == DecoyState::Planned)
                {
                    e.state = DecoyState::Active;
                    ledger.push(LedgerRecord::from_entry("planted", e, now));
                }
                report.planted += 1;
            }
            Err(e) => {
                // Never written (or someone else owns that path): forget it.
                manifest
                    .decoys
                    .retain(|d| !(util::norm_path(&d.path) == key && d.state == DecoyState::Planned));
                report.failed.push((p.path.clone(), e.to_string()));
            }
        }
    }
    manifest.save(layout)?;
    ledger_append(layout, &ledger)?;
    Ok(report)
}

/// Cheap integrity check from metadata only (existence, size, timestamp).
/// It deliberately does not read the file: reading would move the access
/// time that the poll backend uses as its tripwire.
pub fn status_of(entry: &DecoyEntry) -> FileStatus {
    match fs::symlink_metadata(&entry.path) {
        Err(_) => FileStatus::Missing,
        Ok(m) if !m.is_file() => FileStatus::Modified,
        Ok(m) => {
            let mtime = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            if m.len() == entry.size && mtime == Some(entry.mtime) {
                FileStatus::Intact
            } else {
                FileStatus::Modified
            }
        }
    }
}

/// Full integrity check: the content hash must match what was planted.
pub fn content_status(entry: &DecoyEntry) -> FileStatus {
    match fs::symlink_metadata(&entry.path) {
        Err(_) => FileStatus::Missing,
        Ok(m) if !m.is_file() || m.len() != entry.size => FileStatus::Modified,
        Ok(_) => match fs::read(&entry.path) {
            Ok(data) if util::sha256_hex(&data) == entry.sha256 => FileStatus::Intact,
            _ => FileStatus::Modified,
        },
    }
}

/// Mark that a flare command (rotate, uninstall) is changing decoys right
/// now. A watcher running the poll backend cannot tell who touched a file,
/// so it uses this marker to avoid raising alerts about flare's own work.
pub fn maintenance_touch(layout: &Layout) {
    let path = layout.state_dir().join("maintenance.lock");
    let _ = util::atomic_write(&path, util::now_unix().to_string().as_bytes());
}

/// True if a flare command changed decoys within the last `window`.
pub fn maintenance_recent(layout: &Layout, window: Duration) -> bool {
    fs::metadata(layout.state_dir().join("maintenance.lock"))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|age| age <= window)
        .unwrap_or(false)
}

/// Remove one decoy file if it is still exactly what was planted.
pub fn remove_entry(entry: &DecoyEntry, force: bool) -> RemoveOutcome {
    match content_status(entry) {
        FileStatus::Missing => RemoveOutcome::Missing,
        FileStatus::Modified if !force => RemoveOutcome::Modified,
        FileStatus::Modified | FileStatus::Intact => {
            let is_dir = fs::symlink_metadata(&entry.path).map(|m| m.is_dir()).unwrap_or(false);
            if is_dir {
                // Never recurse into something we did not create as a folder.
                return RemoveOutcome::Failed("path is now a folder".into());
            }
            clear_readonly(&entry.path);
            match fs::remove_file(&entry.path) {
                Ok(()) => RemoveOutcome::Removed,
                Err(e) => RemoveOutcome::Failed(e.to_string()),
            }
        }
    }
}

fn clear_readonly(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

/// Remove the folders flare-guard created, deepest first, if they are empty.
fn prune_dirs(manifest: &mut Manifest, report: &mut RetireReport) {
    let mut dirs = std::mem::take(&mut manifest.created_dirs);
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    let mut kept = Vec::new();
    for d in dirs {
        match fs::symlink_metadata(&d) {
            Err(_) => {}
            Ok(m) if !m.is_dir() => {}
            Ok(_) => match fs::remove_dir(&d) {
                Ok(()) => report.dirs_removed += 1,
                Err(_) => kept.push(d),
            },
        }
    }
    kept.reverse();
    report.dirs_kept = kept.clone();
    manifest.created_dirs = kept;
}

/// Take every decoy off the disk. Modified decoys are kept (and tracked as
/// leftovers) unless `force` is set.
pub fn retire_all(manifest: &mut Manifest, layout: &Layout, force: bool, now: i64) -> Result<RetireReport> {
    let mut report = RetireReport::default();
    let mut ledger = Vec::new();
    let entries: Vec<DecoyEntry> = manifest.decoys.drain(..).chain(manifest.leftovers.drain(..)).collect();
    for e in entries {
        match remove_entry(&e, force) {
            RemoveOutcome::Removed => {
                report.removed += 1;
                ledger.push(LedgerRecord::from_entry("retired", &e, now));
            }
            RemoveOutcome::Missing => {
                report.missing += 1;
                ledger.push(LedgerRecord::from_entry("retired", &e, now));
            }
            RemoveOutcome::Modified => {
                report
                    .kept
                    .push((e.path.clone(), "modified since it was planted".into()));
                manifest.leftovers.push(e);
            }
            RemoveOutcome::Failed(why) => {
                report.kept.push((e.path.clone(), why));
                manifest.leftovers.push(e);
            }
        }
    }
    prune_dirs(manifest, &mut report);
    manifest.save(layout)?;
    ledger_append(layout, &ledger)?;
    Ok(report)
}

/// Shared inputs for operations that need to plan new decoys.
pub struct Planter<'a> {
    pub layout: &'a Layout,
    pub anchors: &'a Anchors,
    pub config: &'a Config,
    pub packs: &'a PackSet,
    pub seed: &'a Seed,
    pub langs: Vec<String>,
}

impl<'a> Planter<'a> {
    fn plan_env(&self, manifest: &Manifest, now: i64) -> PlanEnv<'a> {
        PlanEnv {
            seed: self.seed,
            epoch: manifest.epoch,
            config: self.config,
            packs: self.packs,
            anchors: self.anchors,
            langs: self.langs.clone(),
            now,
            taken: manifest
                .decoys
                .iter()
                .chain(manifest.leftovers.iter())
                .map(|d| util::norm_path(&d.path))
                .collect(),
            owned_dirs: manifest.created_dirs.clone(),
        }
    }

    /// Plant a full set for the manifest's current epoch.
    pub fn plant_all(&self, manifest: &mut Manifest, now: i64) -> Result<PlantReport> {
        let env = self.plan_env(manifest, now);
        let plan = generator::plan_all(&env).context("planning decoys failed")?;
        let mut report = plant(plan.planned, manifest, self.layout, now)?;
        report.skipped = plan.skipped;
        Ok(report)
    }

    /// Replace every decoy: retire the current set, advance the epoch and
    /// plant a freshly generated one.
    pub fn rotate_all(&self, manifest: &mut Manifest, now: i64) -> Result<(RetireReport, PlantReport)> {
        let retired = retire_all(manifest, self.layout, false, now)?;
        manifest.epoch += 1;
        manifest.last_rotation = now;
        let planted = self.plant_all(manifest, now)?;
        Ok((retired, planted))
    }

    /// Re-plant one slot somewhere else (after it was touched). Returns the
    /// new entry, or `None` when the slot could not be re-planted.
    pub fn rotate_one(&self, manifest: &mut Manifest, slot: &str, now: i64) -> Result<Option<DecoyEntry>> {
        let Some(idx) = manifest.decoys.iter().position(|d| d.slot == slot) else {
            return Ok(None);
        };
        let old = manifest.decoys.remove(idx);
        let mut ledger = vec![LedgerRecord::from_entry("touched", &old, now)];
        match remove_entry(&old, false) {
            RemoveOutcome::Removed | RemoveOutcome::Missing => {
                ledger.push(LedgerRecord::from_entry("retired", &old, now))
            }
            RemoveOutcome::Modified | RemoveOutcome::Failed(_) => manifest.leftovers.push(old.clone()),
        }
        manifest.save(self.layout)?;
        ledger_append(self.layout, &ledger)?;

        let env = self.plan_env(manifest, now);
        let next_clue = manifest
            .decoys
            .iter()
            .find(|d| d.chain)
            .map(|d| self.anchors.display_relative(&d.path));
        let Some(planned) = generator::plan_one(&env, slot, old.generation + 1, next_clue)? else {
            return Ok(None);
        };
        let path = planned.path.clone();
        let report = plant(vec![planned], manifest, self.layout, now)?;
        if report.planted == 0 {
            return Ok(None);
        }
        Ok(manifest.find_by_path(&path).cloned())
    }
}

/// Remove everything flare-guard planted. Returns the report; the caller
/// decides what to do with the state folder.
pub fn uninstall(manifest: &mut Manifest, layout: &Layout, force: bool, now: i64) -> Result<RetireReport> {
    retire_all(manifest, layout, force, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::Pack;

    struct Fx {
        _dir: tempfile::TempDir,
        layout: Layout,
        anchors: Anchors,
        packs: PackSet,
        config: Config,
        seed: Seed,
    }

    fn fx() -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let anchors = Anchors::sandbox(&dir.path().join("profile"));
        anchors.ensure_sandbox_dirs().unwrap();
        let layout = Layout {
            home: dir.path().join("flare-home"),
        };
        let (packs, _) = PackSet::new(vec![Pack::builtin().unwrap()]).unwrap();
        Fx {
            _dir: dir,
            layout,
            anchors,
            packs,
            config: Config::default(),
            seed: Seed::from_user_input("deploy").unwrap(),
        }
    }

    fn ctx(f: &Fx) -> Planter<'_> {
        Planter {
            layout: &f.layout,
            anchors: &f.anchors,
            config: &f.config,
            packs: &f.packs,
            seed: &f.seed,
            langs: vec!["en".into(), "ko".into()],
        }
    }

    /// Every file and folder under the sandbox profile, for before/after checks.
    fn snapshot(root: &Path) -> Vec<String> {
        fn walk(dir: &Path, out: &mut Vec<String>) {
            if let Ok(rd) = fs::read_dir(dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    out.push(p.to_string_lossy().into_owned());
                    if p.is_dir() {
                        walk(&p, out);
                    }
                }
            }
        }
        let mut out = Vec::new();
        walk(root, &mut out);
        out.sort();
        out
    }

    #[test]
    fn plant_then_uninstall_restores_the_profile_exactly() {
        let f = fx();
        // some pre-existing user data
        let docs = f.anchors.get("documents").unwrap().to_path_buf();
        fs::write(docs.join("thesis.docx"), b"real work").unwrap();
        fs::create_dir_all(f.anchors.home().join(".ssh")).unwrap();
        fs::write(f.anchors.home().join(".ssh/known_hosts"), b"host key").unwrap();
        let before = snapshot(f.anchors.home());

        let mut m = Manifest::new(
            f.seed.device_id(),
            f.anchors.sandbox_root().map(|p| p.to_path_buf()),
            1_780_000_000,
        );
        let report = ctx(&f).plant_all(&mut m, 1_780_000_000).unwrap();
        assert_eq!(
            report.planted, 14,
            "failed: {:?} skipped: {:?}",
            report.failed, report.skipped
        );
        assert_eq!(m.decoys.len(), 14);
        assert!(m
            .decoys
            .iter()
            .all(|d| d.state == DecoyState::Active && status_of(d) == FileStatus::Intact));
        assert!(snapshot(f.anchors.home()).len() > before.len());
        // decoys carry a plausible past timestamp
        for d in &m.decoys {
            let mt = fs::metadata(&d.path)
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            assert_eq!(mt, d.mtime);
        }

        let mut loaded = Manifest::load(&f.layout).unwrap();
        assert_eq!(loaded, m);
        let r = uninstall(&mut loaded, &f.layout, false, 1_780_000_100).unwrap();
        assert_eq!(r.removed, 14);
        assert!(r.kept.is_empty() && r.dirs_kept.is_empty());
        assert_eq!(snapshot(f.anchors.home()), before, "profile must be exactly as before");
        assert_eq!(fs::read(docs.join("thesis.docx")).unwrap(), b"real work");
        assert!(loaded.decoys.is_empty() && loaded.created_dirs.is_empty());
    }

    #[test]
    fn existing_files_are_never_overwritten() {
        let f = fx();
        let mut m = Manifest::new("d".into(), None, 0);
        let target = f.anchors.get("documents").unwrap().join("passwords.txt");
        fs::write(&target, b"the user's own file").unwrap();
        let planned = Planned {
            slot: "t/x/0".into(),
            generation: 0,
            canary: "c".into(),
            kind: "k".into(),
            pack: "t".into(),
            decoy_id: "x".into(),
            path: target.clone(),
            content: b"decoy".to_vec(),
            markers: vec![],
            mtime: 1000,
            chain: false,
        };
        let r = plant(vec![planned], &mut m, &f.layout, 10).unwrap();
        assert_eq!(r.planted, 0);
        assert_eq!(r.failed.len(), 1);
        assert_eq!(fs::read(&target).unwrap(), b"the user's own file");
        assert!(
            m.decoys.is_empty(),
            "a decoy that was never written must not be tracked"
        );
        // and uninstall must not touch it either
        retire_all(&mut m, &f.layout, true, 20).unwrap();
        assert!(target.exists());
    }

    #[test]
    fn modified_decoys_are_kept_unless_forced() {
        let f = fx();
        let mut m = Manifest::new("d".into(), None, 0);
        ctx(&f).plant_all(&mut m, 1_780_000_000).unwrap();
        let victim = m.decoys[0].path.clone();
        fs::write(&victim, b"user typed real notes into this file").unwrap();

        let r = retire_all(&mut m, &f.layout, false, 1).unwrap();
        assert_eq!(r.kept.len(), 1);
        assert!(victim.exists());
        assert_eq!(m.leftovers.len(), 1);
        assert!(m.decoys.is_empty());

        let r = retire_all(&mut m, &f.layout, true, 2).unwrap();
        assert_eq!(r.removed, 1);
        assert!(!victim.exists());
        assert!(m.leftovers.is_empty() && m.created_dirs.is_empty());
    }

    #[test]
    fn shallow_status_does_not_read_but_deep_status_hashes() {
        let f = fx();
        let mut m = Manifest::new("d".into(), None, 0);
        ctx(&f).plant_all(&mut m, 1_780_000_000).unwrap();
        assert!(m.decoys.iter().all(|d| content_status(d) == FileStatus::Intact));
        let d = m.decoys[0].clone();
        // same size, same timestamp, different bytes: only the deep check notices
        let mut data = fs::read(&d.path).unwrap();
        data[0] ^= 0xff;
        fs::write(&d.path, &data).unwrap();
        set_file_times(&d.path, d.mtime).unwrap();
        assert_eq!(status_of(&d), FileStatus::Intact);
        assert_eq!(content_status(&d), FileStatus::Modified);
        assert_eq!(
            remove_entry(&d, false),
            RemoveOutcome::Modified,
            "removal always uses the deep check"
        );
        // a changed timestamp or size is caught by the shallow check
        fs::write(&d.path, b"short").unwrap();
        assert_eq!(status_of(&d), FileStatus::Modified);
        fs::remove_file(&d.path).unwrap();
        assert_eq!(status_of(&d), FileStatus::Missing);
    }

    #[test]
    fn maintenance_marker_expires() {
        let f = fx();
        assert!(!maintenance_recent(&f.layout, Duration::from_secs(5)));
        maintenance_touch(&f.layout);
        assert!(maintenance_recent(&f.layout, Duration::from_secs(5)));
        assert!(!maintenance_recent(&f.layout, Duration::ZERO));
    }

    #[test]
    fn folders_with_user_files_are_not_removed() {
        let f = fx();
        let mut m = Manifest::new("d".into(), None, 0);
        ctx(&f).plant_all(&mut m, 1_780_000_000).unwrap();
        let created = m.created_dirs.first().cloned().expect("some folder was created");
        fs::write(created.join("my-own-file.txt"), b"keep me").unwrap();
        let r = retire_all(&mut m, &f.layout, false, 1).unwrap();
        assert!(created.join("my-own-file.txt").exists());
        assert!(r.dirs_kept.contains(&created));
        assert!(m.created_dirs.contains(&created), "still tracked for a later uninstall");
    }

    #[test]
    fn rotate_all_replaces_every_decoy() {
        let f = fx();
        let mut m = Manifest::new("d".into(), None, 0);
        ctx(&f).plant_all(&mut m, 1_780_000_000).unwrap();
        let old: Vec<PathBuf> = m.decoys.iter().map(|d| d.path.clone()).collect();
        let old_canaries: HashSet<String> = m.decoys.iter().map(|d| d.canary.clone()).collect();
        let (retired, planted) = ctx(&f).rotate_all(&mut m, 1_780_086_400).unwrap();
        assert_eq!(retired.removed, old.len());
        assert_eq!(planted.planted, 14);
        assert_eq!(m.epoch, 1);
        assert_eq!(m.last_rotation, 1_780_086_400);
        let still: usize = old.iter().filter(|p| p.exists()).count();
        assert!(still <= 2, "{still} old decoy paths were reused");
        assert!(m.decoys.iter().all(|d| !old_canaries.contains(&d.canary)));
        assert!(m.decoys.iter().all(|d| status_of(d) == FileStatus::Intact));
    }

    #[test]
    fn rotate_one_moves_only_the_touched_decoy() {
        let f = fx();
        let mut m = Manifest::new("d".into(), None, 0);
        ctx(&f).plant_all(&mut m, 1_780_000_000).unwrap();
        let touched = m.decoys[3].clone();
        let others: Vec<PathBuf> = m
            .decoys
            .iter()
            .filter(|d| d.slot != touched.slot)
            .map(|d| d.path.clone())
            .collect();
        let new = ctx(&f)
            .rotate_one(&mut m, &touched.slot, 1_780_000_500)
            .unwrap()
            .expect("re-planted");
        assert_eq!(new.slot, touched.slot);
        assert_eq!(new.generation, touched.generation + 1);
        assert_ne!(new.canary, touched.canary);
        assert!(!touched.path.exists() || new.path == touched.path);
        assert!(new.path.exists());
        assert!(others.iter().all(|p| p.exists()));
        assert_eq!(m.decoys.len(), 14);
        // the ledger remembers the touched decoy's markers
        let recs = crate::manifest::ledger_read(&f.layout);
        assert!(recs.iter().any(|r| r.event == "touched" && r.canary == touched.canary));
        assert!(!crate::manifest::trace(&f.layout, &touched.canary).is_empty());
        assert!(ctx(&f).rotate_one(&mut m, "no/such/0", 1).unwrap().is_none());
    }

    #[test]
    fn crash_between_journal_and_write_is_recoverable() {
        let f = fx();
        let mut m = Manifest::new("d".into(), None, 0);
        ctx(&f).plant_all(&mut m, 1_780_000_000).unwrap();
        // Simulate a crash: entries journaled as planned, half the files exist.
        for d in &mut m.decoys {
            d.state = DecoyState::Planned;
        }
        for d in m.decoys.iter().take(5) {
            fs::remove_file(&d.path).unwrap();
        }
        m.save(&f.layout).unwrap();
        let mut again = Manifest::load(&f.layout).unwrap();
        let r = uninstall(&mut again, &f.layout, false, 5).unwrap();
        assert_eq!(r.removed + r.missing, 14);
        assert_eq!(r.missing, 5);
        assert!(r.kept.is_empty());
        assert!(again.created_dirs.is_empty());
    }
}
