//! Decoded v1 request structures and atomic change operations.

use serde::{Deserialize, Serialize};

use crate::contract::budget::BudgetProfile;
use crate::contract::requests_v16::{
    CaptureArgs, HandoffResolveArgs, ImpactArgs, MatchArgs, PruneClaimsArgs, QuirkAddArgs,
    QuirkListArgs, QuirkRemoveArgs, ReviewArgs, SettingsArgs, SettingsSetArgs,
};
use crate::contract::types::{
    ClaimState, EvidenceRef, InspectKind, InspectView, LeaseMode, MemoryKind, MemorySetStatus,
    StoryStatus, TicketKind, VerificationStatus,
};
use crate::contract::types_v16::{MemoryOutcome, Predicate};

/// Caller-supplied budget limits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestBudget {
    pub tokens: Option<usize>,
    pub bytes: Option<usize>,
}

/// Top-level decoded v1 request shared by CLI and stdio MCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestV1 {
    pub v: u8,
    pub op: OperationV1,
    pub budget: RequestBudget,
}

/// All v1 operations decoded into strictly validated Rust variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationV1 {
    Boot(BootArgs),
    MemorySearch(MemorySearchArgs),
    Decay(DecayArgs),
    Ready(ReadyArgs),
    Recall(RecallArgs),
    Outline(OutlineArgs),
    Index(IndexArgs),
    Commit(CommitArgs),
    Rollback(RollbackArgs),
    History(HistoryArgs),
    Diff(DiffArgs),
    Claim(ClaimArgs),
    Heartbeat(HeartbeatArgs),
    Release(ReleaseArgs),
    Claims(ClaimsArgs),
    Activity(ActivityArgs),
    Inspect(InspectArgs),
    Handoff(HandoffArgs),
    HandoffSave(Box<HandoffSaveArgs>),
    Resume(ResumeArgs),
    Brief(BriefArgs),
    Settings(SettingsArgs),
    SettingsSet(SettingsSetArgs),
    Review(ReviewArgs),
    HandoffResolve(HandoffResolveArgs),
    Match(MatchArgs),
    Impact(ImpactArgs),
    Capture(CaptureArgs),
    QuirkList(QuirkListArgs),
    QuirkAdd(QuirkAddArgs),
    QuirkRemove(QuirkRemoveArgs),
    PruneClaims(PruneClaimsArgs),
}

impl OperationV1 {
    /// Selects the default budget profile for this operation class.
    #[must_use]
    pub const fn budget_profile(&self) -> BudgetProfile {
        match self {
            Self::Boot(_) | Self::Decay(_) | Self::Resume(_) | Self::Brief(_) => {
                BudgetProfile::BootOrDecay
            }
            Self::Outline(_) | Self::Impact(ImpactArgs { blast: true, .. }) => {
                BudgetProfile::Outline
            }
            _ => BudgetProfile::Standard,
        }
    }

    /// Whether this op requires ledger/lease write permission (`--allow-write`).
    #[must_use]
    pub const fn requires_write(&self) -> bool {
        matches!(
            self,
            Self::Commit(_)
                | Self::Rollback(_)
                | Self::Claim(_)
                | Self::Heartbeat(_)
                | Self::Release(_)
                | Self::HandoffSave(_)
                | Self::SettingsSet(_)
                | Self::HandoffResolve(_)
                | Self::Capture(_)
                | Self::QuirkAdd(_)
                | Self::QuirkRemove(_)
                | Self::PruneClaims(_)
        )
    }

    /// Whether this op requires persistent cache refresh permission (`--allow-cache-refresh`).
    #[must_use]
    pub const fn requires_cache_refresh(&self) -> bool {
        matches!(self, Self::Index(_))
    }
}

/// Arguments for `boot`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BootArgs {
    pub snapshot: Option<String>,
    pub as_of: Option<String>,
    pub story: Option<String>,
    pub epic: Option<String>,
}

/// Arguments for `memory_search`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemorySearchArgs {
    pub query: String,
    pub snapshot: Option<String>,
    pub kind: Option<MemoryKind>,
    pub story: Option<String>,
    pub path: Option<String>,
    #[serde(default)]
    pub status: MemorySetStatus,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

/// Arguments for `decay`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecayArgs {
    pub snapshot: Option<String>,
    pub as_of: Option<String>,
    pub kind: Option<MemoryKind>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

/// Arguments for `ready`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadyArgs {
    pub snapshot: Option<String>,
    pub epic: Option<String>,
    pub depth: Option<u8>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

/// Arguments for `recall`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecallArgs {
    pub query: String,
    pub path: Option<String>,
    #[serde(default)]
    pub include_calls: bool,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
    /// Attach a bounded 1-hop graph (callers, siblings, tests) to each hit (RT1).
    #[serde(default)]
    pub graph: bool,
    /// Attach the verified, capped and secret-screened source body to each hit (RT1).
    #[serde(default)]
    pub body: bool,
    /// Optional story ID: search the story's linked files first before repo-wide matches.
    #[serde(default)]
    pub story: Option<String>,
}

/// Arguments for `outline`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutlineArgs {
    pub path: String,
    #[serde(default)]
    pub include_calls: bool,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

/// Arguments for `index`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IndexArgs {
    pub path: Option<String>,
    pub cursor: Option<String>,
    #[serde(default)]
    pub all: bool,
}

/// Optional atomic release fence carried on `commit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseClaimSpec {
    pub story: String,
    pub claim_id: String,
    pub run: String,
}

/// One atomic change inside `commit.changes[]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
#[expect(
    clippy::large_enum_variant,
    reason = "heterogeneous wire ops, bounded at 256 short-lived changes per commit; boxing payloads would leak indirection into every handler"
)]
pub enum ChangeOp {
    #[serde(rename = "memory.put")]
    MemoryPut {
        id: String,
        kind: MemoryKind,
        text: String,
        #[serde(default)]
        pinned: bool,
        #[serde(default)]
        story: Option<String>,
        #[serde(default = "default_origin")]
        origin: String,
        #[serde(default, rename = "verificationStatus")]
        verification_status: VerificationStatus,
        #[serde(default)]
        evidence: Option<EvidenceRef>,
        #[serde(default)]
        supersedes: Vec<String>,
        #[serde(default)]
        contradicts: Vec<String>,
        #[serde(default, rename = "scopePaths")]
        scope_paths: Vec<String>,
        #[serde(default)]
        title: Option<String>,
        #[serde(default, rename = "extraEvidence")]
        extra_evidence: Vec<EvidenceRef>,
        #[serde(default)]
        draft: bool,
        #[serde(default, rename = "expiresAt")]
        expires_at: Option<String>,
        #[serde(default)]
        session: Option<String>,
        #[serde(default)]
        predicate: Option<Predicate>,
    },
    #[serde(rename = "memory.touch")]
    MemoryTouch { id: String },
    #[serde(rename = "memory.archive")]
    MemoryArchive { id: String },
    #[serde(rename = "memory.restore")]
    MemoryRestore { id: String },
    #[serde(rename = "memory.pin")]
    MemoryPin { id: String, pinned: bool },
    #[serde(rename = "memory.outcome")]
    MemoryOutcomeOp { id: String, outcome: MemoryOutcome },
    #[serde(rename = "memory.promote")]
    MemoryPromote { id: String },
    #[serde(rename = "ticket.put")]
    TicketPut {
        id: String,
        kind: TicketKind,
        title: String,
        #[serde(default)]
        epic: Option<String>,
        #[serde(default)]
        status: Option<StoryStatus>,
        #[serde(default)]
        priority: Option<u8>,
        #[serde(default)]
        owner: Option<String>,
        #[serde(default)]
        acceptance: Option<String>,
    },
    #[serde(rename = "ticket.patch")]
    TicketPatch {
        id: String,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        status: Option<StoryStatus>,
        #[serde(default)]
        priority: Option<u8>,
        #[serde(default)]
        owner: Option<String>,
        #[serde(default)]
        acceptance: Option<String>,
    },
    #[serde(rename = "ticket.archive")]
    TicketArchive { id: String },
    #[serde(rename = "edge.add")]
    EdgeAdd { story: String, requires: String },
    #[serde(rename = "edge.remove")]
    EdgeRemove { story: String, requires: String },
}

fn default_origin() -> String {
    "agent".to_owned()
}

/// Arguments for `commit`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommitArgs {
    pub expect_head: String,
    #[serde(default)]
    pub request_id: String,
    pub message: String,
    #[serde(default)]
    pub actor: Option<String>,
    pub changes: Vec<ChangeOp>,
    pub release_claim: Option<ReleaseClaimSpec>,
    #[serde(default)]
    pub dry_run: bool,
}

/// Arguments for `rollback`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RollbackArgs {
    pub expect_head: String,
    pub request_id: String,
    pub target: String,
    #[serde(default)]
    pub actor: Option<String>,
}

/// Arguments for `history`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistoryArgs {
    pub snapshot: Option<String>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

/// Arguments for `diff`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiffArgs {
    pub from: String,
    pub to: String,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

/// Arguments for `claim`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimArgs {
    pub story: String,
    pub request_id: String,
    pub run: String,
    pub turn: String,
    pub session: String,
    pub harness: String,
    pub model: String,
    #[serde(default)]
    pub lease_mode: LeaseMode,
    /// Optional lease TTL override in seconds (`30..=7200`); defaults to `lease_mode.ttl_seconds()`.
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
}

/// Arguments for `heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HeartbeatArgs {
    pub story: String,
    pub claim_id: String,
    pub run: String,
    pub beat_seq: u64,
    pub model: Option<String>,
    /// Optional lease TTL override in seconds (`30..=7200`); defaults to the claim's lease mode TTL.
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
}

/// Arguments for `release`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseArgs {
    pub story: String,
    pub claim_id: String,
    pub run: String,
    pub request_id: String,
}

/// Arguments for `claims`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimsArgs {
    pub story: Option<String>,
    pub state: Option<ClaimState>,
    /// Filter results to active (unexpired) claims only while still surfacing `staleCount` (v1.6.2).
    #[serde(default)]
    pub active_only: bool,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

/// Arguments for `activity`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActivityArgs {
    pub after_event_id: Option<String>,
    pub story: Option<String>,
    pub limit: Option<usize>,
}

/// Arguments for `inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InspectArgs {
    pub snapshot: Option<String>,
    pub kind: InspectKind,
    pub id: String,
    #[serde(default)]
    pub verify_evidence: bool,
    #[serde(default)]
    pub view: InspectView,
}

pub use crate::contract::requests_session::{BriefArgs, HandoffArgs, HandoffSaveArgs, ResumeArgs};
