//! Additive v1.6/v1.8 wire response payloads with deterministic camelCase field ordering.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::contract::requests::{HandoffCheck, TrackedFileRef};
use crate::contract::responses_v21::{CallerCoverage, TargetFreshness};
use crate::contract::types::MemoryKind;
use crate::contract::types_v16::HandoffTier;

const fn is_zero(n: &u32) -> bool {
    *n == 0
}

const fn is_zero_count(n: &u64) -> bool {
    *n == 0
}

const fn is_false(b: &bool) -> bool {
    !*b
}

/// Serde skip predicate: the default `rich` tier stays off the wire (v1.6).
pub(crate) fn is_rich_tier(tier: &HandoffTier) -> bool {
    *tier == HandoffTier::Rich
}

/// Response payload for `handoff_resolve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoffResolveData {
    pub id: String,
    pub already_resolved: bool,
}

/// Reason a memory matched a target path in `match`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MatchReason {
    Scope,
    Anchor,
    DeadEnd,
}

impl MatchReason {
    /// Canonical camelCase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scope => "scope",
            Self::Anchor => "anchor",
            Self::DeadEnd => "deadEnd",
        }
    }
}

/// One active memory matched to a file path by `match`.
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
}

/// Response payload for `match`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MatchData {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<MatchItem>,
    #[serde(skip_serializing_if = "is_zero")]
    pub omitted: u32,
}

/// File line-budget status against project size caps (`softLimit = 450`, `hardLimit = 600`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LineBudgetStatus {
    #[serde(rename = "OK")]
    Ok,
    #[serde(rename = "WATCH")]
    Watch,
    #[serde(rename = "SPLIT_REQUIRED")]
    SplitRequired,
}

/// Deterministic line-budget measurement for one target file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactLineBudget {
    pub total_lines: usize,
    pub product_lines: usize,
    pub soft_limit: usize,
    pub hard_limit: usize,
    pub headroom_to_hard: i64,
    pub status: LineBudgetStatus,
}

/// Freshness of the read-only L2 `cache.db` for a target file during `impact --blast`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactCacheStatus {
    Fresh,
    Stale,
    Missing,
}

/// One public or top-level symbol declared in a target file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactSymbol {
    pub name: String,
    pub kind: String,
    pub line: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enclosing_symbol: Option<String>,
}

/// One cross-file caller call site referencing a symbol declared in the target file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactCaller {
    pub path: String,
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enclosing_symbol: Option<String>,
    pub line: u32,
    #[serde(skip_serializing_if = "is_false")]
    pub is_test: bool,
}

/// One historically co-changed sibling file from bounded `git log` history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactCoChange {
    pub path: String,
    pub commits: u32,
    #[serde(skip_serializing_if = "is_false")]
    pub is_test: bool,
}

/// One ranked blast-radius or reverse-fault candidate path with deterministic Q16 score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactRankedPath {
    pub path: String,
    pub score: u32,
}

/// Severity of one deterministic pre-flight gate recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactGateSeverity {
    Required,
    Warning,
    Blocker,
}

/// One deterministic pre-flight verification gate computed from path, ecosystem, and repo signals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactGate {
    pub id: String,
    pub severity: ImpactGateSeverity,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// One detected `#[cfg(...)]` or path-inferred platform gate on an impact target file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactCfgGate {
    pub target_platform: String,
    pub gate: String,
    pub active_on_host: bool,
    pub start_line: usize,
    pub end_line: usize,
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
    pub target_freshness: Option<TargetFreshness>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_coverage: Option<CallerCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbols: Option<Vec<ImpactSymbol>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callers: Option<Vec<ImpactCaller>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub co_changed: Option<Vec<ImpactCoChange>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ranked_blast: Option<Vec<ImpactRankedPath>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memories: Option<Vec<MatchItem>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gates: Option<Vec<ImpactGate>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub targeted_tests: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cfg_gates: Vec<ImpactCfgGate>,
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
            target_freshness: None,
            caller_coverage: None,
            symbols: None,
            callers: None,
            co_changed: None,
            ranked_blast: None,
            memories: None,
            gates: None,
            targeted_tests: Vec::new(),
            cfg_gates: Vec::new(),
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_candidates: Option<Vec<ImpactRankedPath>>,
}

/// Rich pointer to the latest open session handoff included in `boot.data.latestHandoff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootHandoffHint {
    pub id: String,
    pub at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub story: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<String>,
    /// Quality tier; serialised only when `auto` (v1.6).
    #[serde(default, skip_serializing_if = "is_rich_tier")]
    pub tier: HandoffTier,
}

/// Response payload for `handoff_save`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoffSaveData {
    pub handoff_id: String,
    pub snapshot: String,
    pub epoch: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub superseded_id: Option<String>,
    /// `"unchanged"` when a tier-auto save reused an identical open checkpoint (v1.6).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
}

/// One structured session handoff record returned by `handoff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoffItem {
    pub handoff_id: String,
    pub created_at: String,
    pub snapshot: String,
    pub snapshot_drifted: bool,
    pub epoch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub story: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_count: Option<u64>,
    pub summary: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub completed: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub touched_files: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub open_questions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_head: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tracked_files: Vec<TrackedFileRef>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<HandoffCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supersedes_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
    /// Quality tier; serialised only when `auto` (v1.6).
    #[serde(skip_serializing_if = "is_rich_tier")]
    pub tier: HandoffTier,
}

/// Response payload for `handoff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoffData {
    pub head: String,
    pub epoch: String,
    pub items: Vec<HandoffItem>,
    pub next_cursor: Option<String>,
}

/// Actionable adoption and pin-budget telemetry included in `engram status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusHealth {
    pub active_memories: u64,
    pub pinned_memories: u64,
    /// Number of active pinned memories at HEAD (v1.6.2 pin-budget telemetry).
    pub pinned_count: u64,
    /// Reference `bytes/4` tokens consumed by active global pinned memories including boot envelope overhead.
    pub pinned_tokens: u64,
    /// Default `boot` token budget ceiling (`4096`) for pin-budget comparison (v1.6.2).
    pub boot_budget_tokens: u64,
    pub open_handoffs: u64,
    pub latest_handoff_at: Option<i64>,
    pub hints: Vec<String>,
    /// Active draft memories at HEAD, expired ones included (v1.6).
    #[serde(skip_serializing_if = "is_zero_count")]
    pub drafts: u64,
    /// The subset of `drafts` with `expiresAt` at or before the status time (v1.6).
    #[serde(skip_serializing_if = "is_zero_count")]
    pub expired_drafts: u64,
    /// Active memories with `verificationStatus=disputed` (v1.6).
    #[serde(skip_serializing_if = "is_zero_count")]
    pub disputed_memories: u64,
}

/// Operator `status` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusData {
    pub project_id: String,
    pub root_id: String,
    pub head: String,
    pub head_seq: i64,
    pub snapshots: u64,
    pub active_memories: u64,
    pub archived_memories: u64,
    pub open_handoffs: u64,
    pub registered_roots: u64,
    pub ledger_bytes: u64,
    pub ledger_wal_bytes: u64,
    pub cache_bytes: u64,
    pub cache_wal_bytes: u64,
    /// Number of source files currently indexed in this worktree's L2 `cache.db` (v1.6.2).
    pub indexed_files: u64,
    /// Whether the worktree L2 `cache.db` is cold, lacks a completed full index, or drifted from HEAD/index (v1.6.2).
    pub cache_stale: bool,
    pub roots: BTreeMap<String, String>,
    pub health: StatusHealth,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_json<T: Serialize>(value: &T) -> serde_json::Value {
        serde_json::to_value(value).expect("serialize v1.6 response")
    }

    #[test]
    fn handoff_resolve_serializes_camel_case() {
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
    fn match_types_serialize_and_skip_empty() {
        for (reason, expected) in [
            (MatchReason::Scope, "scope"),
            (MatchReason::Anchor, "anchor"),
            (MatchReason::DeadEnd, "deadEnd"),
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
                reason: MatchReason::Anchor,
            }],
            omitted: 3,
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
                    "reason": "anchor"
                }],
                "omitted": 3
            })
        );
    }

    #[test]
    fn impact_skips_empty_fields() {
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
                root_candidates: None,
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
    }
}
