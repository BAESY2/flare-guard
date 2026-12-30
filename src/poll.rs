//! The portable fallback backend: watch decoys by polling their metadata.
//!
//! It needs no privileges and works everywhere, but it is weaker than the
//! ETW backend: it cannot tell *which* process touched a decoy, and a plain
//! read is only visible where the file system maintains last-access times
//! (NTFS may have that switched off; see `flare doctor`). Modification,
//! deletion and replacement are always detected.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use crate::events::{EventKind, FileEvent};
use crate::util;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snap {
    pub exists: bool,
    pub size: u64,
    pub mtime: Option<SystemTime>,
    pub atime: Option<SystemTime>,
}

pub fn snap(path: &Path) -> Snap {
    match fs::symlink_metadata(path) {
        Ok(m) => Snap {
            exists: true,
            size: m.len(),
            mtime: m.modified().ok(),
            atime: m.accessed().ok(),
        },
        Err(_) => Snap {
            exists: false,
            size: 0,
            mtime: None,
            atime: None,
        },
    }
}

/// Put the access time back to the modification time so the next read moves
/// it again (file systems with relatime/lazy access-time updates only bump
/// an access time that is not newer than the modification time).
fn rearm(path: &Path, mtime: SystemTime) {
    if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
        let _ = f.set_times(fs::FileTimes::new().set_accessed(mtime).set_modified(mtime));
    }
}

/// Compare the current state of `paths` with `baseline` and report changes.
/// New paths are adopted silently; paths no longer listed are forgotten.
pub fn scan_once(
    paths: &[PathBuf],
    baseline: &mut HashMap<PathBuf, Snap>,
    watch_access: bool,
    now_ms: i64,
) -> Vec<FileEvent> {
    let mut events = Vec::new();
    baseline.retain(|p, _| paths.contains(p));
    for path in paths {
        let mut cur = snap(path);
        let Some(old) = baseline.get(path).copied() else {
            baseline.insert(path.clone(), cur);
            continue;
        };
        let kind = if old.exists && !cur.exists {
            Some(EventKind::Missing)
        } else if cur.exists && (!old.exists || cur.size != old.size || cur.mtime != old.mtime) {
            Some(EventKind::Modified)
        } else if cur.exists && watch_access && cur.atime > old.atime {
            Some(EventKind::Access)
        } else {
            None
        };
        if let Some(kind) = kind {
            events.push(FileEvent {
                time_ms: now_ms,
                path: path.clone(),
                kind,
                pid: None,
            });
            if kind == EventKind::Access {
                if let Some(mt) = cur.mtime {
                    rearm(path, mt);
                    cur = snap(path);
                }
            }
        }
        baseline.insert(path.clone(), cur);
    }
    events
}

/// Background thread that polls a shared list of decoy paths.
pub struct PollWatcher {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl PollWatcher {
    pub fn start(paths: Arc<Mutex<Vec<PathBuf>>>, interval: Duration, tx: Sender<FileEvent>) -> PollWatcher {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = stop.clone();
        let handle = thread::spawn(move || {
            let mut baseline: HashMap<PathBuf, Snap> = HashMap::new();
            while !stop_t.load(Ordering::SeqCst) {
                let list = paths.lock().unwrap().clone();
                for ev in scan_once(&list, &mut baseline, true, util::now_millis()) {
                    if tx.send(ev).is_err() {
                        return;
                    }
                }
                let mut slept = Duration::ZERO;
                while slept < interval && !stop_t.load(Ordering::SeqCst) {
                    let step = Duration::from_millis(50).min(interval - slept);
                    thread::sleep(step);
                    slept += step;
                }
            }
        });
        PollWatcher {
            stop,
            handle: Some(handle),
        }
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for PollWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    fn make(dir: &Path, name: &str) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, b"decoy content").unwrap();
        // Date it in the past, like a planted decoy.
        let t = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let f = fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.set_times(fs::FileTimes::new().set_accessed(t).set_modified(t))
            .unwrap();
        p
    }

    #[test]
    fn modification_deletion_and_recreation_are_detected() {
        let dir = tempfile::tempdir().unwrap();
        let a = make(dir.path(), "a.txt");
        let b = make(dir.path(), "b.txt");
        let paths = vec![a.clone(), b.clone()];
        let mut base = HashMap::new();
        assert!(
            scan_once(&paths, &mut base, true, 1).is_empty(),
            "first scan only records the baseline"
        );
        assert!(scan_once(&paths, &mut base, true, 2).is_empty(), "nothing changed");

        fs::write(&a, b"tampered!").unwrap();
        let ev = scan_once(&paths, &mut base, true, 3);
        assert_eq!(ev.len(), 1);
        assert_eq!(
            (ev[0].kind, ev[0].path.clone(), ev[0].pid),
            (EventKind::Modified, a.clone(), None)
        );
        assert!(scan_once(&paths, &mut base, true, 4).is_empty(), "reported once");

        fs::remove_file(&b).unwrap();
        let ev = scan_once(&paths, &mut base, true, 5);
        assert_eq!((ev.len(), ev[0].kind), (1, EventKind::Missing));
        assert!(scan_once(&paths, &mut base, true, 6).is_empty());

        fs::write(&b, b"someone put a file back").unwrap();
        let ev = scan_once(&paths, &mut base, true, 7);
        assert_eq!((ev.len(), ev[0].kind), (1, EventKind::Modified));
    }

    #[test]
    fn access_time_changes_are_reported_and_rearmed() {
        let dir = tempfile::tempdir().unwrap();
        let a = make(dir.path(), "a.txt");
        let paths = vec![a.clone()];
        let mut base = HashMap::new();
        scan_once(&paths, &mut base, true, 1);

        // Simulate a reader by moving the access time forward explicitly, so
        // the test does not depend on the mount's atime policy.
        let bump = |secs: u64| {
            let f = fs::OpenOptions::new().write(true).open(&a).unwrap();
            let m = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
            f.set_times(
                fs::FileTimes::new()
                    .set_accessed(UNIX_EPOCH + Duration::from_secs(secs))
                    .set_modified(m),
            )
            .unwrap();
        };
        bump(1_750_000_000);
        let ev = scan_once(&paths, &mut base, true, 2);
        assert_eq!((ev.len(), ev[0].kind), (1, EventKind::Access));
        // re-armed: access time is back at the modification time
        let s = snap(&a);
        assert_eq!(s.atime, s.mtime);
        assert!(scan_once(&paths, &mut base, true, 3).is_empty());
        bump(1_750_000_500);
        assert_eq!(
            scan_once(&paths, &mut base, true, 4).len(),
            1,
            "a second read is seen too"
        );

        // sentinel mode ignores reads
        let mut base = HashMap::new();
        scan_once(&paths, &mut base, false, 1);
        bump(1_760_000_000);
        assert!(scan_once(&paths, &mut base, false, 2).is_empty());
    }

    #[test]
    fn rotation_forgets_old_paths_and_adopts_new_ones_silently() {
        let dir = tempfile::tempdir().unwrap();
        let a = make(dir.path(), "a.txt");
        let mut base = HashMap::new();
        scan_once(std::slice::from_ref(&a), &mut base, true, 1);
        fs::remove_file(&a).unwrap();
        let b = make(dir.path(), "b.txt");
        assert!(
            scan_once(std::slice::from_ref(&b), &mut base, true, 2).is_empty(),
            "rotated-away decoy must not alert"
        );
        assert_eq!(base.len(), 1);
    }

    #[test]
    fn watcher_thread_delivers_events_and_stops() {
        use std::sync::mpsc::channel;
        let dir = tempfile::tempdir().unwrap();
        let a = make(dir.path(), "a.txt");
        let paths = Arc::new(Mutex::new(vec![a.clone()]));
        let (tx, rx) = channel();
        let mut w = PollWatcher::start(paths, Duration::from_millis(50), tx);
        thread::sleep(Duration::from_millis(200));
        fs::remove_file(&a).unwrap();
        let ev = rx.recv_timeout(Duration::from_secs(5)).expect("event");
        assert_eq!(ev.kind, EventKind::Missing);
        w.stop();
    }
}
