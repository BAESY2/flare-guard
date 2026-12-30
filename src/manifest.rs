//! The manifest is the single source of truth for what flare-guard has put
//! on disk. Every decoy and every folder is recorded here *before* it is
//! created, so a crash can never leave an untracked file behind and
//! `flare uninstall` can always remove everything.
//!
//! The marker ledger is an append-only history of every canary id and fake
//! secret ever planted, so a string found in a leak can be traced back to
//! this device even after the decoy was rotated away.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use crate::paths::Layout;
use crate::util;

pub const MANIFEST_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecoyState {
    /// Recorded, file not (yet) confirmed written.
    Planned,
    Active,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecoyEntry {
    /// Stable slot id: `<pack>/<decoy id>/<n>`.
    pub slot: String,
    /// Bumped every time this slot is re-planted after being touched.
    pub generation: u32,
    pub epoch: u64,
    pub canary: String,
    pub kind: String,
    pub pack: String,
    pub decoy_id: String,
    pub path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub created: i64,
    /// Timestamp stamped on the file so it blends in with its neighbours.
    pub mtime: i64,
    pub state: DecoyState,
    #[serde(default)]
    pub chain: bool,
    #[serde(default)]
    pub markers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub device_id: String,
    pub created: i64,
    pub epoch: u64,
    pub last_rotation: i64,
    /// Set when the install is confined to a sandbox folder (`init --root`).
    #[serde(default)]
    pub sandbox_root: Option<PathBuf>,
    pub decoys: Vec<DecoyEntry>,
    /// Folders flare-guard created, in creation order.
    #[serde(default)]
    pub created_dirs: Vec<PathBuf>,
    /// Decoys that could not be removed because something changed them.
    #[serde(default)]
    pub leftovers: Vec<DecoyEntry>,
    #[serde(default)]
    pub state_protected: bool,
}

impl Manifest {
    pub fn new(device_id: String, sandbox_root: Option<PathBuf>, now: i64) -> Self {
        Manifest {
            version: MANIFEST_VERSION,
            device_id,
            created: now,
            epoch: 0,
            last_rotation: now,
            sandbox_root,
            decoys: vec![],
            created_dirs: vec![],
            leftovers: vec![],
            state_protected: false,
        }
    }

    pub fn exists(layout: &Layout) -> bool {
        layout.manifest_path().exists() || layout.manifest_backup_path().exists()
    }

    /// Load the manifest, falling back to the backup copy if the primary is
    /// missing or damaged.
    pub fn load(layout: &Layout) -> Result<Manifest> {
        let primary = layout.manifest_path();
        let backup = layout.manifest_backup_path();
        let try_read = |p: &PathBuf| -> Result<Manifest> {
            let text = fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))?;
            let m: Manifest =
                serde_json::from_str(&text).with_context(|| format!("{} is not a valid manifest", p.display()))?;
            if m.version != MANIFEST_VERSION {
                bail!("{} has unsupported manifest version {}", p.display(), m.version);
            }
            Ok(m)
        };
        match try_read(&primary) {
            Ok(m) => Ok(m),
            Err(primary_err) => match try_read(&backup) {
                Ok(m) => Ok(m),
                Err(_) => Err(primary_err),
            },
        }
    }

    pub fn save(&self, layout: &Layout) -> Result<()> {
        let data = serde_json::to_vec_pretty(self)?;
        util::atomic_write(&layout.manifest_path(), &data)
            .with_context(|| format!("cannot write {}", layout.manifest_path().display()))?;
        util::atomic_write(&layout.manifest_backup_path(), &data)
            .with_context(|| format!("cannot write {}", layout.manifest_backup_path().display()))?;
        Ok(())
    }

    pub fn find_by_path(&self, path: &std::path::Path) -> Option<&DecoyEntry> {
        let want = util::norm_path(path);
        self.decoys.iter().find(|d| util::norm_path(&d.path) == want)
    }

    pub fn kinds(&self) -> std::collections::BTreeMap<String, usize> {
        let mut m = std::collections::BTreeMap::new();
        for d in &self.decoys {
            *m.entry(d.kind.clone()).or_insert(0) += 1;
        }
        m
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerRecord {
    pub time: i64,
    /// `planted`, `retired` or `touched`.
    pub event: String,
    pub canary: String,
    pub kind: String,
    pub path: String,
    pub epoch: u64,
    #[serde(default)]
    pub markers: Vec<String>,
}

impl LedgerRecord {
    pub fn from_entry(event: &str, e: &DecoyEntry, now: i64) -> Self {
        LedgerRecord {
            time: now,
            event: event.to_string(),
            canary: e.canary.clone(),
            kind: e.kind.clone(),
            path: e.path.to_string_lossy().into_owned(),
            epoch: e.epoch,
            markers: if event == "planted" { e.markers.clone() } else { vec![] },
        }
    }
}

pub fn ledger_append(layout: &Layout, records: &[LedgerRecord]) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let path = layout.ledger_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    let mut buf = String::new();
    for r in records {
        buf.push_str(&serde_json::to_string(r)?);
        buf.push('\n');
    }
    f.write_all(buf.as_bytes())?;
    Ok(())
}

pub fn ledger_read(layout: &Layout) -> Vec<LedgerRecord> {
    let Ok(text) = fs::read_to_string(layout.ledger_path()) else {
        return vec![];
    };
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

/// Find every planted decoy whose canary id or fake secrets occur in
/// `needle` (or contain it). Use this on a string seen in a leak or breach
/// dump to learn which decoy it came from.
pub fn trace(layout: &Layout, needle: &str) -> Vec<LedgerRecord> {
    let needle = needle.trim();
    if needle.len() < 6 {
        return vec![];
    }
    ledger_read(layout)
        .into_iter()
        .filter(|r| r.event == "planted")
        .filter(|r| {
            needle.contains(&r.canary)
                || r.canary == needle
                || r.markers
                    .iter()
                    .any(|m| needle.contains(m.as_str()) || (needle.len() >= 12 && m.contains(needle)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn entry(path: &str, canary: &str, markers: &[&str]) -> DecoyEntry {
        DecoyEntry {
            slot: "builtin/x/0".into(),
            generation: 0,
            epoch: 1,
            canary: canary.into(),
            kind: "env_file".into(),
            pack: "builtin".into(),
            decoy_id: "x".into(),
            path: PathBuf::from(path),
            sha256: "00".into(),
            size: 1,
            created: 10,
            mtime: 5,
            state: DecoyState::Active,
            chain: false,
            markers: markers.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn save_load_roundtrip_with_backup_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout {
            home: dir.path().to_path_buf(),
        };
        let mut m = Manifest::new("abc".into(), None, 100);
        m.decoys.push(entry("/home/u/.env.prod", "c1", &[]));
        m.save(&layout).unwrap();
        assert_eq!(Manifest::load(&layout).unwrap(), m);

        fs::write(layout.manifest_path(), "{ broken").unwrap();
        assert_eq!(Manifest::load(&layout).unwrap(), m, "backup copy should be used");

        fs::remove_file(layout.manifest_path()).unwrap();
        assert_eq!(Manifest::load(&layout).unwrap(), m);

        fs::remove_file(layout.manifest_backup_path()).unwrap();
        assert!(Manifest::load(&layout).is_err());
        assert!(!Manifest::exists(&layout));
    }

    #[test]
    fn ledger_traces_markers_after_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout {
            home: dir.path().to_path_buf(),
        };
        // assembled at runtime so the source carries no key-shaped literal
        let key = format!("AKIA{}", "FAKEFAKEFAKE0001");
        let e1 = entry(
            "/h/.aws/credentials.bak",
            "canary-one-1",
            &[&key, "secretsecretsecretsecret"],
        );
        let e2 = entry("/h/notes.txt", "canary-two-2", &["ghp_fakefakefakefake"]);
        ledger_append(
            &layout,
            &[
                LedgerRecord::from_entry("planted", &e1, 1),
                LedgerRecord::from_entry("planted", &e2, 1),
            ],
        )
        .unwrap();
        ledger_append(&layout, &[LedgerRecord::from_entry("retired", &e1, 2)]).unwrap();

        let hit = trace(&layout, &format!("found in dump: aws_access_key_id={key} ..."));
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].canary, "canary-one-1");
        assert_eq!(trace(&layout, "canary-two-2").len(), 1);
        assert_eq!(
            trace(&layout, "ghp_fakefakefake").len(),
            1,
            "partial marker of 12+ chars matches"
        );
        assert!(trace(&layout, "unrelated string").is_empty());
        assert!(trace(&layout, "abc").is_empty(), "too short to be meaningful");
        assert_eq!(ledger_read(&layout).len(), 3);
    }

    #[test]
    fn find_by_path_normalises() {
        let mut m = Manifest::new("abc".into(), None, 0);
        m.decoys.push(entry("/home/u/Documents/passwords.txt", "c", &[]));
        assert!(m.find_by_path(Path::new("/home/u/Documents/passwords.txt/")).is_some());
        assert!(m.find_by_path(Path::new("/home/u/other")).is_none());
        assert_eq!(m.kinds()["env_file"], 1);
    }
}
