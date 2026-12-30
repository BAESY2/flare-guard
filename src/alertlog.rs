//! Append-only alert history (`state/alerts.jsonl`), kept as evidence of
//! which decoys were touched, when, and by what.

use anyhow::{Context, Result};
use std::fs;
use std::io::Write;

use crate::events::Alert;
use crate::paths::Layout;

const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

pub fn append(layout: &Layout, alert: &Alert) -> Result<()> {
    let path = layout.alerts_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::metadata(&path).map(|m| m.len() > MAX_LOG_BYTES).unwrap_or(false) {
        let mut old = path.clone().into_os_string();
        old.push(".1");
        let _ = fs::rename(&path, old);
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    let mut line = serde_json::to_string(alert)?;
    line.push('\n');
    f.write_all(line.as_bytes())?;
    Ok(())
}

/// The most recent `n` alerts, oldest first.
pub fn tail(layout: &Layout, n: usize) -> Vec<Alert> {
    let Ok(text) = fs::read_to_string(layout.alerts_path()) else {
        return vec![];
    };
    let all: Vec<Alert> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let skip = all.len().saturating_sub(n);
    all.into_iter().skip(skip).collect()
}

pub fn count_since(layout: &Layout, since: i64) -> usize {
    let Ok(text) = fs::read_to_string(layout.alerts_path()) else {
        return 0;
    };
    text.lines()
        .filter_map(|l| serde_json::from_str::<Alert>(l).ok())
        .filter(|a| a.time >= since)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Severity;

    fn alert(id: &str, time: i64) -> Alert {
        Alert {
            id: id.into(),
            time,
            rule: "decoy_access".into(),
            severity: Severity::High,
            source: "builtin".into(),
            message: "m".into(),
            decoy: None,
            paths: vec![],
            count: 1,
            event: None,
            process: None,
            chain: vec![],
            tags: vec![],
            action: "alert".into(),
            action_note: String::new(),
        }
    }

    #[test]
    fn append_tail_and_count() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout {
            home: dir.path().to_path_buf(),
        };
        assert!(tail(&layout, 5).is_empty());
        for i in 0..5 {
            append(&layout, &alert(&format!("a{i}"), 100 + i)).unwrap();
        }
        let t = tail(&layout, 2);
        assert_eq!(t.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(), ["a3", "a4"]);
        assert_eq!(tail(&layout, 50).len(), 5);
        assert_eq!(count_since(&layout, 103), 2);
    }
}
