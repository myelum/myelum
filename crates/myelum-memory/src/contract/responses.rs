//! Compact wire response payloads with deterministic field ordering.

use serde::{Deserialize, Serialize};

use crate::contract::responses_activity::is_rich_tier;
pub use crate::contract::responses_activity::{
    ActivityData, ActivityEventItem, ClaimData, ClaimHealthStats, ClaimListItem, ClaimsData,
    HandoffData, HandoffItem, HandoffSaveData, HeartbeatData, PruneClaimsData, ReleaseData,
    StatusData, StatusHealth,
};
pub use crate::contract::responses_resume::{
    BriefData, CheckOutcome, DependencyChange, DriftStatus, ExpectedEvidenceItem, HandoffCheck,
    ResumeBaseline, ResumeCheckStatus, ResumeData, ResumeFileStatus, ResumeMemoryItem,
    ResumeOmitted, ResumeStory, ScopedRuleItem, TrackedFileRef,
};
use crate::contract::responses_v16::PredicateStatus;
use crate::contract::types::{
    EvidenceRef, MemoryKind, StoryStatus, TicketKind, VerificationStatus,
};
use crate::contract::types_v16::HandoffTier;

/// One entry in `boot.data.hot`; v1.6 labels are skipped at their 1.5 defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootHotItem {
    pub id: String,
    pub kind: MemoryKind,
    pub text: String,
    pub heat: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub pinned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_status: Option<VerificationStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contradicted_by: Vec<String>,
    /// Pre-strip text, kept only to rebuild the exact 1.5 fallback row; never serialized.
    #[serde(skip)]
    pub legacy_text: Option<String>,
}

impl BootHotItem {
    /// Copies this row into a compact wire shape stripping optional v1.6 metadata while keeping `pinned`.
    #[must_use]
    pub fn to_compact_keeping_pin(&self) -> Self {
        Self {
            id: self.id.clone(),
            kind: self.kind,
            text: self.legacy_text.as_ref().unwrap_or(&self.text).clone(),
            heat: self.heat,
            path: self.path.clone(),
            title: None,
            pinned: self.pinned,
            origin: None,
            verification_status: None,
            contradicted_by: Vec::new(),
            legacy_text: None,
        }
    }

    /// Copies this row into the exact v1.5 wire shape, restoring any stripped title line.
    #[must_use]
    pub fn to_v15_shape(&self) -> Self {
        Self {
            pinned: false,
            ..self.to_compact_keeping_pin()
        }
    }
}

/// Ready candidate included in `boot.data.ready`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BootReadyItem {
    pub id: String,
    pub title: String,
    pub epic: String,
    pub priority: u8,
}

/// Scoped target included in `boot.data.focus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BootFocus {
    pub kind: TicketKind,
    pub id: String,
    pub title: String,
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

/// Response payload for `boot` (field order fixed for pin prefix split).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootData {
    pub snapshot: String,
    pub as_of: String,
    pub hot: Vec<BootHotItem>,
    pub ready: Vec<BootReadyItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub focus: Option<BootFocus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_handoff: Option<BootHandoffHint>,
    #[serde(skip_serializing_if = "is_zero")]
    pub scoped_omitted: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub agent_rows_omitted: u32,
}

/// Item in `memory_search` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemorySearchItem {
    pub id: String,
    pub rev: String,
    pub kind: MemoryKind,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub story: Option<String>,
    pub verification_status: VerificationStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub draft: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub expired: bool,
}

/// Response payload for `memory_search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemorySearchData {
    pub snapshot: String,
    pub items: Vec<MemorySearchItem>,
    pub next_cursor: Option<String>,
    /// True when a zero-hit literal page was answered by the labeled relaxed retry (FR2b).
    #[serde(skip_serializing_if = "is_false")]
    pub relaxed: bool,
    /// Space-joined relaxed retry terms; present only on relaxed pages.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relaxed_query: Option<String>,
}

/// Item in `decay` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecayItem {
    pub id: String,
    pub kind: MemoryKind,
    pub last_touch: String,
    pub heat: u16,
    pub pinned: bool,
}

/// Response payload for `decay`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecayData {
    pub snapshot: String,
    pub as_of: String,
    pub items: Vec<DecayItem>,
    pub next_cursor: Option<String>,
}

/// Neighbor summary inside `ready` or `inspect(view:"story")`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketNeighbor {
    pub id: String,
    pub status: StoryStatus,
    pub title: String,
}

/// Item in `ready` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReadyItem {
    pub id: String,
    pub epic: String,
    pub title: String,
    pub priority: u8,
    pub owner: Option<String>,
    pub neighbors: Vec<TicketNeighbor>,
}

/// Response payload for `ready`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadyData {
    pub snapshot: String,
    pub items: Vec<ReadyItem>,
    pub next_cursor: Option<String>,
}

/// Structured skip breakdown for L2 `index`/`recall`/`outline`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SkippedCounts {
    #[serde(skip_serializing_if = "is_zero")]
    pub secret: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub too_large: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub parse_error: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub non_utf8: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub denied: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub busy: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub discovery_limit: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub needs_index: u32,
    /// Graph entries dropped without live validation (RT1); recall only.
    #[serde(skip_serializing_if = "is_zero")]
    pub graph_capped: u32,
}

const fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl SkippedCounts {
    /// Returns true if any skip counter is non-zero.
    #[must_use]
    pub const fn any(&self) -> bool {
        self.secret > 0
            || self.too_large > 0
            || self.parse_error > 0
            || self.non_utf8 > 0
            || self.denied > 0
            || self.busy > 0
            || self.discovery_limit > 0
            || self.needs_index > 0
            || self.graph_capped > 0
    }
}

/// Coverage classification for L2 recall/outline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    Verified,
    Indexed,
    Partial,
}

/// One verified 1-hop graph neighbor: a caller, sibling or test location (RT1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphNeighbor {
    pub name: String,
    pub path: String,
    pub line: u32,
    /// Symbol kind; present on siblings only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// Bounded 1-hop symbol graph attached to a recall hit when `graph` is requested (RT1):
/// at most 3 callers, 5 siblings and 2 tests, each live-verified.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SymbolGraph {
    pub callers: Vec<GraphNeighbor>,
    pub siblings: Vec<GraphNeighbor>,
    pub tests: Vec<GraphNeighbor>,
}

/// One verified symbol hit from `recall` or `outline`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SymbolHit {
    pub path: String,
    pub blob: String,
    pub kind: String,
    pub name: String,
    pub signature: String,
    pub first_line: u32,
    pub last_line: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enclosing_symbol: Option<String>,
    /// Bounded 1-hop graph; present only when `graph` is requested (RT1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graph: Option<SymbolGraph>,
    /// Verified source lines `firstLine..=lastLine`; present only when `body` is requested (RT1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// True when the body was clipped to 80 lines or 4 KiB (RT1).
    #[serde(default, skip_serializing_if = "is_false")]
    pub body_truncated: bool,
    /// True when secret screening withheld the body entirely (RT1).
    #[serde(default, skip_serializing_if = "is_false")]
    pub body_redacted: bool,
}

/// Response payload for `recall` and `outline`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecallData {
    pub items: Vec<SymbolHit>,
    pub coverage: Coverage,
    pub skipped: SkippedCounts,
    pub next_cursor: Option<String>,
    /// True when a zero-hit literal page was answered by the labeled relaxed retry (FR2a).
    #[serde(default, skip_serializing_if = "is_false")]
    pub relaxed: bool,
    /// Space-joined relaxed retry terms; present only on relaxed pages.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relaxed_query: Option<String>,
    /// Suggested full-index command while no completed full index exists (set by FR4b).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index_hint: Option<String>,
}

/// Response payload for `index`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IndexData {
    pub checked: u32,
    pub indexed: u32,
    pub skipped: SkippedCounts,
    pub next_cursor: Option<String>,
}

/// One ticket mutation entry reported inside `commit.data.applied`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TicketAppliedSummary {
    pub id: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<StoryStatus>,
}

/// Structured mutation summary emitted by both real `commit` and `commit --dry-run`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitAppliedSummary {
    #[serde(skip_serializing_if = "is_zero")]
    pub memories_put: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub memories_touched: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub memories_archived: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub memories_restored: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tickets: Vec<TicketAppliedSummary>,
    #[serde(skip_serializing_if = "is_zero")]
    pub edges_added: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub edges_removed: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub claims_released: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub claims_revoked: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub handoffs_resolved: u32,
    /// Ids that `agentWrites=provisional` stored as drafts.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub drafted: Vec<String>,
    /// Puts that landed on an identical active memory.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub deduplicated: Vec<DeduplicatedPut>,
    /// Existing memories close in text to a put.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub similar: Vec<SimilarPut>,
}

/// One `applied.deduplicated` entry: the id the put asked for and the id it landed on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeduplicatedPut {
    pub requested: String,
    pub existing: String,
}

/// One `applied.similar` entry: a put id and the ids of memories with close text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SimilarPut {
    pub id: String,
    pub similar_ids: Vec<String>,
}

const fn is_false(b: &bool) -> bool {
    !*b
}

/// Response payload for `commit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitData {
    pub snapshot: String,
    pub parent: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub released_event_id: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub dry_run: bool,
    pub applied: CommitAppliedSummary,
}

/// Response payload for `rollback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackData {
    pub snapshot: String,
    pub parent: String,
    pub restored_from: String,
}

/// Entry in `history` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryItem {
    pub snapshot: String,
    pub parent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restored_from: Option<String>,
    pub at: String,
    pub actor: String,
    pub message: String,
}

/// Response payload for `history`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryData {
    pub items: Vec<HistoryItem>,
    pub next_cursor: Option<String>,
}

/// Entry in `diff` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffItem {
    pub kind: String,
    pub id: String,
    pub before_rev: Option<String>,
    pub after_rev: Option<String>,
}

/// Response payload for `diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffData {
    pub items: Vec<DiffItem>,
    pub next_cursor: Option<String>,
}

/// Live evidence check result on `inspect(verifyEvidence:true)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceFreshness {
    Matching,
    Relocated,
    Changed,
    Missing,
    Unknown,
}

/// Live evidence probe result handed from the source layer to ledger reads (not a wire payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceProbe {
    pub freshness: EvidenceFreshness,
    pub relocated_to: Option<(u32, u32)>,
}

impl From<EvidenceFreshness> for EvidenceProbe {
    fn from(freshness: EvidenceFreshness) -> Self {
        Self {
            freshness,
            relocated_to: None,
        }
    }
}

/// One stored extra evidence pointer with its live status on `inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectEvidenceItem {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub blob: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_line: Option<u32>,
    pub status: EvidenceFreshness,
}

/// Detailed inspected memory item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectMemoryItem {
    pub id: String,
    pub rev: String,
    pub kind: MemoryKind,
    pub text: String,
    pub pinned: bool,
    pub archived: bool,
    pub last_touch: String,
    pub origin: String,
    pub verification_status: VerificationStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub story: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EvidenceRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_status: Option<EvidenceFreshness>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub supersedes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contradicts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra_evidence: Vec<InspectEvidenceItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relocated_to: Option<(u32, u32)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub predicate_status: Option<PredicateStatus>,
}

/// Live claim overlay for `inspect(view:"story")` at HEAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoryLiveClaim {
    pub observed_at: String,
    pub claim: Option<ClaimListItem>,
}

/// Detailed inspected ticket item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectTicketItem {
    pub id: String,
    pub rev: String,
    pub kind: TicketKind,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epic: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<StoryStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acceptance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires: Option<Vec<TicketNeighbor>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dependents: Option<Vec<TicketNeighbor>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linked_memories: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_claim: Option<StoryLiveClaim>,
}

/// Tagged inspect payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum InspectedItem {
    Memory(InspectMemoryItem),
    Ticket(InspectTicketItem),
}

/// Response payload for `inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectData {
    pub snapshot: String,
    pub item: InspectedItem,
}
