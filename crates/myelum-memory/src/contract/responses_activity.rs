//! Wire response payloads for claims, activity streams, handoffs, and operator status.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::contract::responses_resume::{HandoffCheck, TrackedFileRef};
use crate::contract::types::{ClaimState, LeaseMode};
use crate::contract::types_v16::{HandoffTier, Settings};

/// Serde skip predicate: the default `rich` tier stays off the wire (v1.6).
pub(crate) fn is_rich_tier(tier: &HandoffTier) -> bool {
    *tier == HandoffTier::Rich
}

const fn is_zero_count(n: &u64) -> bool {
    *n == 0
}

/// Serde skip predicate: all-default settings stay off the wire (v1.6).
fn is_default_settings(settings: &Settings) -> bool {
    *settings == Settings::default()
}

/// Response payload for `claim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimData {
    pub story: String,
    pub claim_id: String,
    pub lease_mode: LeaseMode,
    pub expires_at: String,
}

/// Response payload for `heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeartbeatData {
    pub claim_id: String,
    pub beat_seq: u64,
    pub expires_at: String,
}

/// Response payload for `release`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseData {
    pub event_id: String,
    pub state: String,
    pub expires_at: Option<String>,
}

/// Entry in `claims` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimListItem {
    pub story: String,
    pub claim_id: String,
    pub session: String,
    pub harness: String,
    pub model: String,
    pub worktree: String,
    pub state: ClaimState,
    pub expires_at: String,
}

/// Response payload for `claims`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimsData {
    pub observed_at: String,
    pub items: Vec<ClaimListItem>,
    pub next_cursor: Option<String>,
    /// Count of expired (`stale`) claims in the current epoch (and optional `story` scope); omitted when 0 (v1.6.2).
    #[serde(skip_serializing_if = "is_zero_count")]
    pub stale_count: u64,
}

/// Response payload for `prune_claims` (v1.6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PruneClaimsData {
    pub observed_at: String,
    pub pruned: u64,
    pub stories: Vec<String>,
}

/// Entry in `activity` response (decimal-string IDs, internal request fields excluded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityEventItem {
    pub event_id: String,
    pub kind: String,
    pub at: String,
    pub snapshot: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub story: Option<String>,
    pub epoch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub turn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_heartbeat_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub beat_count: Option<u64>,
}

/// Response payload for `activity`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityData {
    pub items: Vec<ActivityEventItem>,
    pub next_after: String,
    pub has_more: bool,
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

/// Claim lifecycle counters and release rates computed from `activity_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimHealthStats {
    pub claimed: u64,
    pub released: u64,
    pub revoked: u64,
    pub expired: u64,
    /// Rounded percentage of claims closed via explicit `release` (excludes revocations and TTL expiry).
    pub clean_rate_pct: u8,
    /// Rounded percentage of claims closed without TTL expiry (`released + revoked`).
    pub non_expired_rate_pct: u8,
}

/// Actionable adoption and lease-health telemetry included in `engram status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusHealth {
    pub active_memories: u64,
    pub pinned_memories: u64,
    /// Number of active pinned memories at HEAD (v1.6.2 pin-budget telemetry).
    pub pinned_count: u64,
    /// Reference `cl100k_base` tokens consumed by active pinned memories (v1.6.2).
    pub pinned_tokens: u64,
    /// Default `boot` token budget ceiling (`4096`) for pin-budget comparison (v1.6.2).
    pub boot_budget_tokens: u64,
    pub open_handoffs: u64,
    pub latest_handoff_at: Option<i64>,
    pub claims: ClaimHealthStats,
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
    pub tickets: u64,
    pub edges: u64,
    pub active_claims: u64,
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
    /// Effective project settings; omitted while every value is the v1.5 default (v1.6).
    #[serde(skip_serializing_if = "is_default_settings")]
    pub settings: Settings,
}
