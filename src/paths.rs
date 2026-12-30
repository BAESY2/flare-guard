//! Where things live: the user-profile anchors decoys may be placed under,
//! and flare-guard's own home directory (config, packs, state).

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Names usable as `{{anchor}}` at the start of a pack location.
pub const ANCHOR_NAMES: &[&str] = &["home", "documents", "desktop", "downloads", "appdata", "localappdata"];

/// Anchors whose sub-folders belong to installed applications. Decoys may
/// only go into sub-folders there that flare-guard itself creates.
pub const APPDATA_ANCHORS: &[&str] = &["appdata", "localappdata"];

#[derive(Debug, Clone)]
pub struct Anchors {
    map: BTreeMap<String, PathBuf>,
    sandbox: Option<PathBuf>,
}

impl Anchors {
    /// Anchors of the real user profile.
    pub fn detect() -> Result<Self> {
        let home = home_dir().context("cannot determine the user's home directory")?;
        let mut map = BTreeMap::new();
        #[cfg(windows)]
        {
            use crate::platform::windows::known_folders as kf;
            let env_dir = |k: &str| std::env::var_os(k).map(PathBuf::from);
            map.insert(
                "documents".into(),
                kf::documents().unwrap_or_else(|| home.join("Documents")),
            );
            map.insert("desktop".into(), kf::desktop().unwrap_or_else(|| home.join("Desktop")));
            map.insert(
                "downloads".into(),
                kf::downloads().unwrap_or_else(|| home.join("Downloads")),
            );
            map.insert(
                "appdata".into(),
                env_dir("APPDATA").unwrap_or_else(|| home.join("AppData").join("Roaming")),
            );
            map.insert(
                "localappdata".into(),
                env_dir("LOCALAPPDATA").unwrap_or_else(|| home.join("AppData").join("Local")),
            );
        }
        #[cfg(not(windows))]
        {
            let xdg = |k: &str, fallback: &str| {
                std::env::var_os(k)
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    .unwrap_or_else(|| home.join(fallback))
            };
            map.insert("documents".into(), home.join("Documents"));
            map.insert("desktop".into(), home.join("Desktop"));
            map.insert("downloads".into(), home.join("Downloads"));
            map.insert("appdata".into(), xdg("XDG_CONFIG_HOME", ".config"));
            map.insert("localappdata".into(), xdg("XDG_DATA_HOME", ".local/share"));
        }
        map.insert("home".into(), home);
        Ok(Anchors { map, sandbox: None })
    }

    /// Anchors remapped under a sandbox directory that plays the role of the
    /// user profile. Nothing outside `root` is ever touched.
    pub fn sandbox(root: &Path) -> Self {
        let mut map = BTreeMap::new();
        map.insert("home".into(), root.to_path_buf());
        map.insert("documents".into(), root.join("Documents"));
        map.insert("desktop".into(), root.join("Desktop"));
        map.insert("downloads".into(), root.join("Downloads"));
        map.insert("appdata".into(), root.join("AppData").join("Roaming"));
        map.insert("localappdata".into(), root.join("AppData").join("Local"));
        Anchors {
            map,
            sandbox: Some(root.to_path_buf()),
        }
    }

    pub fn for_root(root: Option<&Path>) -> Result<Self> {
        match root {
            Some(r) => Ok(Self::sandbox(r)),
            None => Self::detect(),
        }
    }

    pub fn get(&self, name: &str) -> Option<&Path> {
        self.map.get(name).map(|p| p.as_path())
    }

    pub fn home(&self) -> &Path {
        self.map.get("home").expect("home anchor always present")
    }

    pub fn sandbox_root(&self) -> Option<&Path> {
        self.sandbox.as_deref()
    }

    /// Create the anchor folders of a sandbox so it resembles a profile.
    pub fn ensure_sandbox_dirs(&self) -> Result<()> {
        if self.sandbox.is_some() {
            for p in self.map.values() {
                std::fs::create_dir_all(p).with_context(|| format!("cannot create {}", p.display()))?;
            }
        }
        Ok(())
    }

    /// Path shown inside decoys when one note refers to another: relative to
    /// the profile, the way a person would jot it down.
    pub fn display_relative(&self, path: &Path) -> String {
        match path.strip_prefix(self.home()) {
            Ok(rel) => {
                let rel = rel.to_string_lossy();
                if cfg!(windows) {
                    format!("%USERPROFILE%\\{rel}")
                } else {
                    format!("~/{rel}")
                }
            }
            Err(_) => path.to_string_lossy().into_owned(),
        }
    }
}

pub fn home_dir() -> Option<PathBuf> {
    let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(key).map(PathBuf::from).filter(|p| p.is_absolute())
}

/// flare-guard's own directory.
#[derive(Debug, Clone)]
pub struct Layout {
    pub home: PathBuf,
}

impl Layout {
    /// Resolution order: explicit `--home`, `FLARE_GUARD_HOME`, platform default
    /// (`%LOCALAPPDATA%\flare-guard` or `~/.local/share/flare-guard`).
    pub fn resolve(cli_home: Option<&Path>) -> Result<Self> {
        if let Some(h) = cli_home {
            return Ok(Layout { home: absolute(h)? });
        }
        if let Some(h) = std::env::var_os("FLARE_GUARD_HOME").filter(|h| !h.is_empty()) {
            return Ok(Layout {
                home: absolute(Path::new(&h))?,
            });
        }
        let base = if cfg!(windows) {
            std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
        } else {
            std::env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .or_else(|| home_dir().map(|h| h.join(".local").join("share")))
        };
        match base {
            Some(b) => Ok(Layout {
                home: b.join("flare-guard"),
            }),
            None => bail!("cannot determine where to keep flare-guard state; set FLARE_GUARD_HOME"),
        }
    }

    pub fn config_path(&self) -> PathBuf {
        self.home.join("config.toml")
    }
    pub fn packs_dir(&self) -> PathBuf {
        self.home.join("packs")
    }
    pub fn state_dir(&self) -> PathBuf {
        self.home.join("state")
    }
    pub fn seed_path(&self) -> PathBuf {
        self.state_dir().join("seed")
    }
    pub fn manifest_path(&self) -> PathBuf {
        self.state_dir().join("manifest.json")
    }
    pub fn manifest_backup_path(&self) -> PathBuf {
        self.state_dir().join("manifest.bak.json")
    }
    pub fn ledger_path(&self) -> PathBuf {
        self.state_dir().join("markers.jsonl")
    }
    pub fn alerts_path(&self) -> PathBuf {
        self.state_dir().join("alerts.jsonl")
    }
    pub fn allow_path(&self) -> PathBuf {
        self.state_dir().join("allowlist.local.json")
    }
    pub fn suspended_path(&self) -> PathBuf {
        self.state_dir().join("suspended.json")
    }
    pub fn watch_lock_path(&self) -> PathBuf {
        self.state_dir().join("watch.lock")
    }
    pub fn quarantine_dir(&self) -> PathBuf {
        self.home.join("quarantine")
    }
}

/// Drop the Windows verbatim prefix (`\\?\C:\...`) that `canonicalize`
/// adds, so stored paths look the way users and other programs write them.
pub fn simplify(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        let b = rest.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return PathBuf::from(rest.to_string());
        }
    }
    p
}

pub fn absolute(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_anchors_stay_under_root() {
        let root = Path::new(if cfg!(windows) { "C:\\sandbox" } else { "/sandbox" });
        let a = Anchors::sandbox(root);
        for name in ANCHOR_NAMES {
            assert!(a.get(name).unwrap().starts_with(root), "{name}");
        }
        assert_eq!(a.sandbox_root(), Some(root));
        let shown = a.display_relative(&root.join("Documents").join("x.txt"));
        assert!(shown.ends_with("x.txt") && !shown.contains("sandbox"), "{shown}");
    }

    #[test]
    fn verbatim_prefix_is_removed_only_for_drive_paths() {
        assert_eq!(
            simplify(PathBuf::from(r"\\?\C:\Users\me")),
            PathBuf::from(r"C:\Users\me")
        );
        assert_eq!(
            simplify(PathBuf::from(r"\\?\UNC\server\share")),
            PathBuf::from(r"\\?\UNC\server\share")
        );
        assert_eq!(simplify(PathBuf::from("/home/me")), PathBuf::from("/home/me"));
    }

    #[test]
    fn layout_paths_hang_off_home() {
        let l = Layout::resolve(Some(Path::new(if cfg!(windows) { "C:\\fg" } else { "/fg" }))).unwrap();
        assert!(l.seed_path().starts_with(&l.home));
        assert!(l.manifest_path().starts_with(l.state_dir()));
        assert_eq!(l.config_path().file_name().unwrap(), "config.toml");
    }
}
