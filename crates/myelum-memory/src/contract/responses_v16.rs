//! Additive v1.6 wire response payloads with deterministic camelCase field ordering.

use serde::{Deserialize, Serialize};

use crate::contract::responses::{BootHandoffHint, SymbolHit};
use crate::contract::responses_impact::{
    ImpactCacheStatus, ImpactCaller, ImpactCoChange, ImpactGate, ImpactLineBudget, ImpactSymbol,
};
use crate::contract::types::MemoryKind;
use crate::contract::types_v16::{SettingKey, Settings};

const fn is_zero(n: &u32) -> bool {
    *n == 0
}

const fn is_false(b: &bool) -> bool {
    !*b
}

/// Response payload for `settings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsData {
    pub settings: Settings,
}

/// Response payload for `settings_set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsSetData {
    pub key: SettingKey,
    pub value: String,
    pub changed: bool,
}

/// One memory candidate surfaced by operator `review`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewItem {
    pub id: String,
    pub kind: MemoryKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub preview: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Response payload for operator `review`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewData {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub drafts: Vec<ReviewItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub nominated: Vec<ReviewItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub expiring: Vec<ReviewItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub expired: Vec<ReviewItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub disputed: Vec<ReviewItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contradicted: Vec<ReviewItem>,
}

/// Response payload for `handoff_resolve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoffResolveData {
    pub id: String,
    pub already_resolved: bool,
}

/// Evaluation verdict for an inert invariant predicate against the live worktree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PredicateStatus {
    Holds,
    Violated,
    Unknown,
}

impl PredicateStatus {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Holds => "holds",
            Self::Violated => "violated",
            Self::Unknown => "unknown",
        }
    }
}

/// Reason a memory matched a target path in `match`; `search`: task-brief text hit only (RT5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MatchReason {
    Scope,
    Anchor,
    DeadEnd,
    Invariant,
    Search,
}

impl MatchReason {
    /// Canonical camelCase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scope => "scope",
            Self::Anchor => "anchor",
            Self::DeadEnd => "deadEnd",
            Self::Invariant => "invariant",
            Self::Search => "search",
        }
    }
}

/// One active memory matched to a file path by `match` or brief assembly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MatchItem {
    pub id: String,
    pub rev: String,
    pub kind: MemoryKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub text: String,
    pub reason: MatchReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<PredicateStatus>,
}

/// Response payload for `match`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MatchData {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<MatchItem>,
    #[serde(skip_serializing_if = "is_zero")]
    pub omitted: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub quirks: Vec<QuirkItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quirks_error: Option<String>,
}

/// Fixed-template test command suggestion (and optional `--blast` radar) for one changed path in `impact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactItem {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub unsafe_name: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_budget: Option<ImpactLineBudget>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_status: Option<ImpactCacheStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbols: Option<Vec<ImpactSymbol>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callers: Option<Vec<ImpactCaller>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub co_changed: Option<Vec<ImpactCoChange>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memories: Option<Vec<MatchItem>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gates: Option<Vec<ImpactGate>>,
}

impl ImpactItem {
    /// Constructs a classic v1.6 `ImpactItem` with all additive `--blast` fields omitted.
    #[must_use]
    pub fn basic(
        path: String,
        manifest: Option<String>,
        ecosystem: Option<String>,
        commands: Vec<String>,
        unsafe_name: bool,
    ) -> Self {
        Self {
            path,
            manifest,
            ecosystem,
            commands,
            unsafe_name,
            line_budget: None,
            cache_status: None,
            symbols: None,
            callers: None,
            co_changed: None,
            memories: None,
            gates: None,
        }
    }
}

/// Response payload for `impact`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactData {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<ImpactItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unknown: Vec<String>,
}

/// Response payload for `capture`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureData {
    pub head: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub created: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub existing: Vec<String>,
}

/// One owner-maintained global machine quirk record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuirkItem {
    pub id: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub added_at: String,
}

/// Response payload for `quirk_list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuirkListData {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<QuirkItem>,
}

/// Bounded summary of one recent first-parent git commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitFactItem {
    pub id: String,
    pub summary: String,
    pub time: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub truncated: bool,
}

/// Evidenced test hint and commands for the top symbol hit in `TaskBriefData`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskBriefTest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
}

impl TaskBriefTest {
    /// Returns `true` when no test hint or command is present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.path.is_none()
            && self.line.is_none()
            && self.commands.is_empty()
    }
}

/// Inventory of sections or items omitted from `TaskBriefData` to fit the budget.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskBriefOmitted {
    #[serde(skip_serializing_if = "is_false")]
    pub bodies: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub graph: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub memories: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub symbols: u32,
}

impl TaskBriefOmitted {
    /// Returns `true` when nothing was omitted from the task brief.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.bodies && !self.graph && self.memories == 0 && self.symbols == 0
    }
}

/// Response payload for task-shaped `brief "<task>"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskBriefData {
    pub task: String,
    /// True when a symbol or a `search` memory shown here comes from a relaxed retry.
    #[serde(skip_serializing_if = "is_false")]
    pub relaxed: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<SymbolHit>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub memories: Vec<MatchItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test: Option<TaskBriefTest>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub commits: Vec<CommitFactItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub quirks: Vec<QuirkItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quirks_error: Option<String>,
    #[serde(skip_serializing_if = "TaskBriefOmitted::is_empty")]
    pub omitted: TaskBriefOmitted,
}

/// Per-file summary inside a zero-arg dirty-branch brief.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirtyFileItem {
    pub path: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub memories: Vec<MatchItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<String>,
}

/// Response payload for zero-arg `brief` summarizing the dirty working tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirtyBriefData {
    pub clean: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub modified: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub deleted: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub untracked: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<DirtyFileItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_handoff: Option<BootHandoffHint>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub quirks: Vec<QuirkItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quirks_error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::types_v16::{AgentWritesPolicy, MachineQuirksPolicy, PinPolicy};

    fn to_json<T: Serialize>(value: &T) -> serde_json::Value {
        serde_json::to_value(value).expect("serialize v1.6 response")
    }

    #[test]
    fn settings_and_handoff_resolve_serialize_camel_case() {
        let settings_data = SettingsData {
            settings: Settings {
                agent_writes: AgentWritesPolicy::Provisional,
                pin_policy: PinPolicy::Owner,
                session_write_cap: 12,
                boot_agent_rows: 5,
                draft_ttl_days: 7,
                machine_quirks: MachineQuirksPolicy::On,
            },
        };
        assert_eq!(
            to_json(&settings_data),
            serde_json::json!({
                "settings": {
                    "agentWrites": "provisional",
                    "pinPolicy": "owner",
                    "sessionWriteCap": 12,
                    "bootAgentRows": 5,
                    "draftTtlDays": 7,
                    "machineQuirks": "on"
                }
            })
        );

        let set_data = SettingsSetData {
            key: SettingKey::PinPolicy,
            value: "owner".to_owned(),
            changed: false,
        };
        assert_eq!(
            to_json(&set_data),
            serde_json::json!({
                "key": "pinPolicy",
                "value": "owner",
                "changed": false
            })
        );

        let resolved = HandoffResolveData {
            id: "42".to_owned(),
            already_resolved: true,
        };
        assert_eq!(
            to_json(&resolved),
            serde_json::json!({
                "id": "42",
                "alreadyResolved": true
            })
        );
    }

    #[test]
    fn review_types_skip_empty_and_none_fields() {
        assert_eq!(to_json(&ReviewData::default()), serde_json::json!({}));

        let minimal_item = ReviewItem {
            id: "M-1".to_owned(),
            kind: MemoryKind::Finding,
            title: None,
            preview: "short preview".to_owned(),
            reason: "draft".to_owned(),
            expires_at: None,
        };
        assert_eq!(
            to_json(&minimal_item),
            serde_json::json!({
                "id": "M-1",
                "kind": "finding",
                "preview": "short preview",
                "reason": "draft"
            })
        );

        let full_item = ReviewItem {
            id: "M-2".to_owned(),
            kind: MemoryKind::DeadEnd,
            title: Some("Dead end".to_owned()),
            preview: "tried X".to_owned(),
            reason: "expiring".to_owned(),
            expires_at: Some("2026-12-01T00:00:00Z".to_owned()),
        };
        let review = ReviewData {
            expiring: vec![full_item],
            ..ReviewData::default()
        };
        assert_eq!(
            to_json(&review),
            serde_json::json!({
                "expiring": [{
                    "id": "M-2",
                    "kind": "dead_end",
                    "title": "Dead end",
                    "preview": "tried X",
                    "reason": "expiring",
                    "expiresAt": "2026-12-01T00:00:00Z"
                }]
            })
        );
    }

    #[test]
    fn match_and_predicate_status_serialize_and_skip_empty() {
        for (status, expected) in [
            (PredicateStatus::Holds, "holds"),
            (PredicateStatus::Violated, "violated"),
            (PredicateStatus::Unknown, "unknown"),
        ] {
            assert_eq!(status.as_str(), expected);
            assert_eq!(to_json(&status), serde_json::json!(expected));
        }

        for (reason, expected) in [
            (MatchReason::Scope, "scope"),
            (MatchReason::Anchor, "anchor"),
            (MatchReason::DeadEnd, "deadEnd"),
            (MatchReason::Invariant, "invariant"),
            (MatchReason::Search, "search"),
        ] {
            assert_eq!(reason.as_str(), expected);
            assert_eq!(to_json(&reason), serde_json::json!(expected));
        }

        assert_eq!(to_json(&MatchData::default()), serde_json::json!({}));

        let item_min = MatchItem {
            id: "DE-1".to_owned(),
            rev: "a".repeat(64),
            kind: MemoryKind::DeadEnd,
            title: None,
            text: "avoid X".to_owned(),
            reason: MatchReason::DeadEnd,
            status: None,
        };
        assert_eq!(
            to_json(&item_min),
            serde_json::json!({
                "id": "DE-1",
                "rev": "a".repeat(64),
                "kind": "dead_end",
                "text": "avoid X",
                "reason": "deadEnd"
            })
        );

        let data_full = MatchData {
            items: vec![MatchItem {
                id: "INV-1".to_owned(),
                rev: "b".repeat(64),
                kind: MemoryKind::Invariant,
                title: Some("Symbol exists".to_owned()),
                text: "keep main".to_owned(),
                reason: MatchReason::Invariant,
                status: Some(PredicateStatus::Violated),
            }],
            omitted: 3,
            quirks: vec![QuirkItem {
                id: "Q-0123abcd".to_owned(),
                text: "quote globs".to_owned(),
                tags: vec![],
                added_at: "2026-11-30T20:00:00Z".to_owned(),
            }],
            quirks_error: Some("unreadable".to_owned()),
        };
        assert_eq!(
            to_json(&data_full),
            serde_json::json!({
                "items": [{
                    "id": "INV-1",
                    "rev": "b".repeat(64),
                    "kind": "invariant",
                    "title": "Symbol exists",
                    "text": "keep main",
                    "reason": "invariant",
                    "status": "violated"
                }],
                "omitted": 3,
                "quirks": [{
                    "id": "Q-0123abcd",
                    "text": "quote globs",
                    "addedAt": "2026-11-30T20:00:00Z"
                }],
                "quirksError": "unreadable"
            })
        );
    }

    #[test]
    fn impact_capture_quirks_and_commits_skip_empty_fields() {
        assert_eq!(to_json(&ImpactData::default()), serde_json::json!({}));

        let safe_impact = ImpactItem::basic("src/lib.rs".to_owned(), None, None, vec![], false);
        assert_eq!(
            to_json(&safe_impact),
            serde_json::json!({ "path": "src/lib.rs" })
        );

        let unsafe_impact = ImpactItem::basic(
            "src/lib.rs".to_owned(),
            Some("Cargo.toml".to_owned()),
            Some("cargo".to_owned()),
            vec!["cargo nextest run -p engram".to_owned()],
            true,
        );
        assert_eq!(
            to_json(&ImpactData {
                items: vec![unsafe_impact],
                unknown: vec!["README.md".to_owned()],
            }),
            serde_json::json!({
                "items": [{
                    "path": "src/lib.rs",
                    "manifest": "Cargo.toml",
                    "ecosystem": "cargo",
                    "commands": ["cargo nextest run -p engram"],
                    "unsafeName": true
                }],
                "unknown": ["README.md"]
            })
        );

        let capture_empty = CaptureData {
            head: "0".repeat(64),
            created: vec![],
            existing: vec![],
        };
        assert_eq!(
            to_json(&capture_empty),
            serde_json::json!({ "head": "0".repeat(64) })
        );

        assert_eq!(to_json(&QuirkListData::default()), serde_json::json!({}));
        let quirk_no_tags = QuirkItem {
            id: "Q-deadbeef".to_owned(),
            text: "use rg with path".to_owned(),
            tags: vec![],
            added_at: "2026-11-30T20:00:00Z".to_owned(),
        };
        let quirk_json = to_json(&quirk_no_tags);
        assert_eq!(
            quirk_json,
            serde_json::json!({
                "id": "Q-deadbeef",
                "text": "use rg with path",
                "addedAt": "2026-11-30T20:00:00Z"
            })
        );
        let parsed_quirk: QuirkItem = serde_json::from_value(quirk_json).unwrap();
        assert_eq!(parsed_quirk, quirk_no_tags);

        let commit_min = CommitFactItem {
            id: "0123456789ab".to_owned(),
            summary: "init".to_owned(),
            time: "2026-11-30T20:00:00Z".to_owned(),
            paths: vec![],
            truncated: false,
        };
        assert_eq!(
            to_json(&commit_min),
            serde_json::json!({
                "id": "0123456789ab",
                "summary": "init",
                "time": "2026-11-30T20:00:00Z"
            })
        );
    }

    #[test]
    fn task_brief_skips_empty_fields() {
        assert!(TaskBriefTest::default().is_empty());
        assert!(TaskBriefOmitted::default().is_empty());

        let task_min = TaskBriefData {
            task: "find parser".to_owned(),
            relaxed: false,
            symbols: vec![],
            memories: vec![],
            test: None,
            commits: vec![],
            quirks: vec![],
            quirks_error: None,
            omitted: TaskBriefOmitted::default(),
        };
        assert_eq!(
            to_json(&task_min),
            serde_json::json!({ "task": "find parser" })
        );

        let task_omitted = TaskBriefData {
            task: "find parser".to_owned(),
            relaxed: false,
            symbols: vec![],
            memories: vec![],
            test: Some(TaskBriefTest {
                name: Some("test_parse".to_owned()),
                path: Some("tests/parse.rs".to_owned()),
                line: Some(10),
                commands: vec!["cargo test --test parse".to_owned()],
            }),
            commits: vec![],
            quirks: vec![],
            quirks_error: None,
            omitted: TaskBriefOmitted {
                bodies: true,
                graph: false,
                memories: 2,
                symbols: 0,
            },
        };
        assert!(!task_omitted.test.as_ref().unwrap().is_empty());
        assert_eq!(
            to_json(&task_omitted),
            serde_json::json!({
                "task": "find parser",
                "test": {
                    "name": "test_parse",
                    "path": "tests/parse.rs",
                    "line": 10,
                    "commands": ["cargo test --test parse"]
                },
                "omitted": {
                    "bodies": true,
                    "memories": 2
                }
            })
        );
    }

    #[test]
    fn dirty_brief_skips_empty_fields() {
        let dirty_file_min = DirtyFileItem {
            path: "src/main.rs".to_owned(),
            memories: vec![],
            symbols: vec![],
        };
        assert_eq!(
            to_json(&dirty_file_min),
            serde_json::json!({ "path": "src/main.rs" })
        );

        let clean_brief = DirtyBriefData {
            clean: true,
            hint: Some(r#"engram brief "<task>" or engram brief --story <ID>"#.to_owned()),
            branch: None,
            modified: vec![],
            deleted: vec![],
            untracked: vec![],
            files: vec![],
            latest_handoff: None,
            quirks: vec![],
            quirks_error: None,
        };
        assert_eq!(
            to_json(&clean_brief),
            serde_json::json!({
                "clean": true,
                "hint": "engram brief \"<task>\" or engram brief --story <ID>"
            })
        );
    }
}
