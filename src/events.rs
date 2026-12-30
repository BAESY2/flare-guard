//! Event and alert types shared by detection, response, hooks and the UI.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::config::Severity;
use crate::process::ProcessInfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventKind {
    /// A process opened the file (ETW backend).
    Open,
    Write,
    Delete,
    Rename,
    /// The last-access timestamp moved (poll backend).
    Access,
    /// Content, size or modification time changed (poll backend).
    Modified,
    /// The file disappeared (poll backend).
    Missing,
}

impl EventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventKind::Open => "open",
            EventKind::Write => "write",
            EventKind::Delete => "delete",
            EventKind::Rename => "rename",
            EventKind::Access => "access",
            EventKind::Modified => "modified",
            EventKind::Missing => "missing",
        }
    }

    /// True for events that change or destroy the file.
    pub fn is_tamper(&self) -> bool {
        matches!(
            self,
            EventKind::Write | EventKind::Delete | EventKind::Rename | EventKind::Modified | EventKind::Missing
        )
    }
}

/// One observed file-system event. `pid` is `None` when the backend cannot
/// attribute the event to a process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEvent {
    pub time_ms: i64,
    pub path: PathBuf,
    pub kind: EventKind,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyRef {
    pub slot: String,
    pub kind: String,
    pub path: String,
    pub canary: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    /// Unix seconds.
    pub time: i64,
    pub rule: String,
    pub severity: Severity,
    /// `builtin`, `custom` or `plugin:<name>`.
    pub source: String,
    /// Plain English summary; the UI renders a localized one from the fields.
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy: Option<DecoyRef>,
    /// Sample of the paths involved (at most ten).
    #[serde(default)]
    pub paths: Vec<String>,
    pub count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<EventKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessInfo>,
    /// Ancestors of the process, nearest parent first.
    #[serde(default)]
    pub chain: Vec<ProcessInfo>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// What the response engine did: alert, suspend, kill or quarantine.
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub action_note: String,
}

impl Alert {
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }

    pub fn process_label(&self) -> String {
        match &self.process {
            Some(p) => format!("{} (pid {})", p.name, p.pid),
            None => "unknown process".to_string(),
        }
    }

    /// Process chain as `child <- parent <- grandparent`.
    pub fn chain_label(&self) -> String {
        let mut names: Vec<&str> = Vec::new();
        if let Some(p) = &self.process {
            names.push(&p.name);
        }
        names.extend(self.chain.iter().map(|p| p.name.as_str()));
        names.join(" <- ")
    }
}
