//! Korean / English user-facing text.
//!
//! Strings are kept as inline pairs (`lang.t("English", "한국어")`) next to
//! where they are used, which keeps both languages in view when editing.

use crate::config::{Action, Severity};
use crate::events::{Alert, EventKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Ko,
}

impl Lang {
    pub fn code(&self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Ko => "ko",
        }
    }

    /// Pick the string for this language.
    pub fn t<'a>(&self, en: &'a str, ko: &'a str) -> &'a str {
        match self {
            Lang::En => en,
            Lang::Ko => ko,
        }
    }

    /// Resolve the `general.language` setting.
    pub fn resolve(setting: &str) -> Lang {
        match setting {
            "ko" => Lang::Ko,
            "en" => Lang::En,
            _ => Self::detect(),
        }
    }

    /// Language of the operating system / environment.
    pub fn detect() -> Lang {
        if let Ok(v) = std::env::var("FLARE_GUARD_LANG") {
            if v.to_lowercase().starts_with("ko") {
                return Lang::Ko;
            }
            if v.to_lowercase().starts_with("en") {
                return Lang::En;
            }
        }
        #[cfg(windows)]
        {
            if let Some(locale) = crate::platform::windows::user_locale() {
                return if locale.to_lowercase().starts_with("ko") {
                    Lang::Ko
                } else {
                    Lang::En
                };
            }
        }
        for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(v) = std::env::var(key) {
                if !v.is_empty() {
                    return if v.to_lowercase().starts_with("ko") {
                        Lang::Ko
                    } else {
                        Lang::En
                    };
                }
            }
        }
        Lang::En
    }

    pub fn severity(&self, s: Severity) -> &'static str {
        match (self, s) {
            (Lang::En, Severity::Info) => "info",
            (Lang::En, Severity::Low) => "low",
            (Lang::En, Severity::Medium) => "medium",
            (Lang::En, Severity::High) => "HIGH",
            (Lang::En, Severity::Critical) => "CRITICAL",
            (Lang::Ko, Severity::Info) => "정보",
            (Lang::Ko, Severity::Low) => "낮음",
            (Lang::Ko, Severity::Medium) => "보통",
            (Lang::Ko, Severity::High) => "높음",
            (Lang::Ko, Severity::Critical) => "심각",
        }
    }

    pub fn action(&self, a: Action) -> &'static str {
        match (self, a) {
            (Lang::En, Action::Alert) => "alert only",
            (Lang::En, Action::Suspend) => "process suspended",
            (Lang::En, Action::Kill) => "process terminated",
            (Lang::En, Action::Quarantine) => "process terminated and program quarantined",
            (Lang::Ko, Action::Alert) => "경보만",
            (Lang::Ko, Action::Suspend) => "프로세스 일시정지",
            (Lang::Ko, Action::Kill) => "프로세스 종료",
            (Lang::Ko, Action::Quarantine) => "프로세스 종료 및 프로그램 격리",
        }
    }

    fn verb(&self, kind: Option<EventKind>) -> &'static str {
        match (self, kind) {
            (Lang::En, Some(EventKind::Write | EventKind::Modified)) => "modified",
            (Lang::En, Some(EventKind::Delete | EventKind::Missing)) => "deleted",
            (Lang::En, Some(EventKind::Rename)) => "renamed",
            (Lang::En, _) => "opened",
            (Lang::Ko, Some(EventKind::Write | EventKind::Modified)) => "수정했습니다",
            (Lang::Ko, Some(EventKind::Delete | EventKind::Missing)) => "삭제했습니다",
            (Lang::Ko, Some(EventKind::Rename)) => "이름을 바꿨습니다",
            (Lang::Ko, _) => "열었습니다",
        }
    }

    /// One-line, plain-language description of an alert.
    pub fn describe(&self, a: &Alert) -> String {
        let who = match (&a.process, self) {
            (Some(p), _) => format!("{} (pid {})", p.name, p.pid),
            (None, Lang::En) => "An unidentified program".to_string(),
            (None, Lang::Ko) => "확인되지 않은 프로그램".to_string(),
        };
        let decoy = a.decoy.as_ref().map(|d| d.path.as_str()).unwrap_or("");
        match (a.rule.as_str(), self) {
            ("decoy_access", Lang::En) => {
                format!("{who} {} a decoy file: {decoy}", self.verb(a.event))
            }
            ("decoy_access", Lang::Ko) => {
                format!("{who} 이(가) 미끼 파일을 {}: {decoy}", self.verb(a.event))
            }
            ("decoy_sweep", Lang::En) => format!("{who} touched {} different decoy files in a short time", a.count),
            ("decoy_sweep", Lang::Ko) => format!("{who} 이(가) 짧은 시간에 미끼 파일 {}개를 건드렸습니다", a.count),
            ("credential_hunt", Lang::En) => {
                format!(
                    "{who} is opening many secret-looking files ({} so far) across your folders",
                    a.count
                )
            }
            ("credential_hunt", Lang::Ko) => {
                format!(
                    "{who} 이(가) 여러 폴더에서 비밀 정보처럼 보이는 파일을 잇달아 열고 있습니다 ({}개)",
                    a.count
                )
            }
            ("state_tamper", Lang::En) => {
                format!("{who} read flare-guard's own decoy list or seed")
            }
            ("state_tamper", Lang::Ko) => {
                format!("{who} 이(가) 플레어의 미끼 목록 또는 시드를 읽었습니다")
            }
            ("ai_config_change", Lang::En) => {
                format!(
                    "An AI tool's configuration file was changed: {}",
                    a.paths.first().map(String::as_str).unwrap_or("")
                )
            }
            ("ai_config_change", Lang::Ko) => {
                format!(
                    "AI 도구 설정 파일이 변경되었습니다: {}",
                    a.paths.first().map(String::as_str).unwrap_or("")
                )
            }
            _ => a.message.clone(),
        }
    }

    /// Extra sentences explaining the tags on an alert.
    pub fn explain_tags(&self, a: &Alert) -> Vec<String> {
        let mut out = Vec::new();
        if a.has_tag("installer_spawned_agent") {
            out.push(
                self.t(
                    "A package install step launched an AI agent that then went looking for secrets. This matches known supply-chain attacks.",
                    "패키지 설치 과정이 AI 에이전트를 실행했고, 그 에이전트가 비밀 정보를 찾고 있습니다. 알려진 공급망 공격 수법과 일치합니다.",
                )
                .to_string(),
            );
        } else if a.has_tag("ai_agent") {
            out.push(
                self.t(
                    "An AI coding agent is involved. If you asked it to look through these folders this may be harmless; if not, check what told it to.",
                    "AI 코딩 에이전트가 관련되어 있습니다. 직접 이 폴더를 살펴보라고 시킨 것이라면 문제없을 수 있습니다. 아니라면 무엇이 그렇게 시켰는지 확인하세요.",
                )
                .to_string(),
            );
        }
        if a.has_tag("agent_unattended") {
            out.push(
                self.t(
                    "The agent was started with its permission prompts turned off.",
                    "에이전트가 권한 확인을 끈 상태로 실행되었습니다.",
                )
                .to_string(),
            );
        }
        if a.has_tag("unattributed") {
            out.push(
                self.t(
                    "The program could not be identified in this mode. Run `flare watch` as administrator to see which program it was.",
                    "현재 모드에서는 어떤 프로그램인지 알 수 없습니다. 관리자 권한으로 `flare watch` 를 실행하면 프로그램을 확인할 수 있습니다.",
                )
                .to_string(),
            );
        }
        if a.has_tag("tamper") {
            out.push(
                self.t(
                    "The decoy was changed or removed, not just read.",
                    "미끼를 읽기만 한 것이 아니라 변경하거나 삭제했습니다.",
                )
                .to_string(),
            );
        }
        out
    }

    /// What the user should do next.
    pub fn advice(&self, a: &Alert) -> &'static str {
        match a.rule.as_str() {
            "decoy_access" | "decoy_sweep" | "credential_hunt" | "state_tamper" => self.t(
                "Decoys hold no real secrets, but whatever read them was probably after your real ones. If you do not recognise the program, disconnect from the network, then rotate real passwords, API keys and wallet keys from a clean device.",
                "미끼에는 실제 비밀이 없지만, 미끼를 읽은 프로그램은 진짜 비밀을 노렸을 가능성이 큽니다. 모르는 프로그램이라면 네트워크를 끊고, 안전한 다른 기기에서 실제 비밀번호·API 키·지갑 키를 교체하세요.",
            ),
            "ai_config_change" => self.t(
                "If you did not change this yourself, open the file and look for instructions or hooks you did not add.",
                "직접 바꾼 것이 아니라면 파일을 열어 본인이 넣지 않은 지시문이나 훅이 있는지 확인하세요.",
            ),
            _ => "",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::DecoyRef;
    use crate::process::ProcessInfo;

    fn alert(rule: &str) -> Alert {
        Alert {
            id: "a".into(),
            time: 0,
            rule: rule.into(),
            severity: Severity::High,
            source: "builtin".into(),
            message: "custom message".into(),
            decoy: Some(DecoyRef {
                slot: "s".into(),
                kind: "env_file".into(),
                path: "C:\\Users\\me\\.env.prod".into(),
                canary: "c".into(),
            }),
            paths: vec!["C:\\Users\\me\\.claude\\settings.json".into()],
            count: 3,
            event: Some(EventKind::Open),
            process: Some(ProcessInfo {
                pid: 7,
                ppid: None,
                name: "node.exe".into(),
                exe: None,
                cmdline: None,
            }),
            chain: vec![],
            tags: vec!["ai_agent".into(), "unattributed".into()],
            action: String::new(),
            action_note: String::new(),
        }
    }

    #[test]
    fn every_builtin_rule_is_described_in_both_languages() {
        for rule in crate::detect::BUILTIN_RULES {
            let a = alert(rule);
            let en = Lang::En.describe(&a);
            let ko = Lang::Ko.describe(&a);
            assert_ne!(en, "custom message", "{rule} has no English description");
            assert_ne!(ko, "custom message", "{rule} has no Korean description");
            assert_ne!(en, ko);
            assert!(
                ko.chars().any(|c| ('가'..='힣').contains(&c)),
                "{rule}: Korean text expected"
            );
            assert!(!Lang::En.advice(&a).is_empty());
            assert!(Lang::Ko.advice(&a).chars().any(|c| ('가'..='힣').contains(&c)));
        }
        assert_eq!(Lang::Ko.describe(&alert("my-custom-rule")), "custom message");
    }

    #[test]
    fn tags_are_explained() {
        let a = alert("decoy_access");
        assert_eq!(Lang::En.explain_tags(&a).len(), 2);
        assert_eq!(Lang::Ko.explain_tags(&a).len(), 2);
    }

    #[test]
    fn language_setting() {
        assert_eq!(Lang::resolve("ko"), Lang::Ko);
        assert_eq!(Lang::resolve("en"), Lang::En);
        assert_eq!(Lang::Ko.t("a", "b"), "b");
    }
}
