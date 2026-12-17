//! Decoded v1 request structures and atomic change operations.

use serde::Deserialize;

use crate::contract::budget::BudgetProfile;
use crate::contract::types::{
    DomainError, ErrorCode, EvidenceRef, InspectKind, MemoryKind, MemorySetStatus,
    VerificationStatus,
};
use crate::contract::types_v16::MemoryOutcome;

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
    Outline(OutlineArgs),
    Index(IndexArgs),
    Commit(CommitArgs),
    Rollback(RollbackArgs),
    History(HistoryArgs),
    Diff(DiffArgs),
    Sync(SyncArgs),
    Inspect(InspectArgs),
    Handoff(HandoffArgs),
    HandoffSave(Box<HandoffSaveArgs>),
    HandoffResolve(HandoffResolveArgs),
    Match(MatchArgs),
    Impact(ImpactArgs),
}

impl OperationV1 {
    /// Selects the default budget profile for this operation class.
    #[must_use]
    pub const fn budget_profile(&self) -> BudgetProfile {
        match self {
            Self::Boot(_) | Self::Decay(_) => BudgetProfile::BootOrDecay,
            Self::Outline(_)
            | Self::Impact(ImpactArgs { blast: true, .. } | ImpactArgs { reverse: true, .. }) => {
                BudgetProfile::Outline
            }
            _ => BudgetProfile::Standard,
        }
    }

    /// Whether this op requires ledger write permission (`--allow-write`).
    #[must_use]
    pub const fn requires_write(&self) -> bool {
        matches!(
            self,
            Self::Commit(_) | Self::Rollback(_) | Self::HandoffSave(_) | Self::HandoffResolve(_)
        )
    }

    /// Whether this op requires persistent cache refresh permission (`--allow-cache-refresh`).
    #[must_use]
    pub const fn requires_cache_refresh(&self) -> bool {
        matches!(self, Self::Index(_))
    }
}

/// Incremental decisions. Omit since for a checkpoint without any replay.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncArgs {
    pub since: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
    pub exclude_session: Option<String>,
}

/// Arguments for `boot`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BootArgs {
    pub snapshot: Option<String>,
    pub as_of: Option<String>,
    #[serde(default)]
    pub focus: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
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

/// Arguments for `inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InspectArgs {
    pub snapshot: Option<String>,
    pub kind: InspectKind,
    pub id: String,
    #[serde(default)]
    pub verify_evidence: bool,
}

pub use crate::contract::requests_ops::{
    CheckOutcome, HandoffArgs, HandoffCheck, HandoffResolveArgs, HandoffSaveArgs, ImpactArgs,
    MAX_IMPACT_PATHS, MAX_MATCH_EXCLUDE, MatchArgs, TrackedFileRef,
};

macro_rules! operation_table {
    ($( $variant:ident($args:ty) => $name:literal; )+) => {
        impl OperationV1 {
            /// Canonical wire name of the operation.
            #[must_use]
            pub const fn op_name(&self) -> &'static str {
                match self {
                    $(Self::$variant(_) => $name,)+
                }
            }

            /// Decodes one canonical operation name and its `args` through the same declaration.
            pub(crate) fn decode_named(
                op_name: &str,
                sv: serde_json::Value,
            ) -> Result<Self, DomainError> {
                match op_name {
                    $($name => Ok(Self::$variant(parse_args::<$args>(sv, $name)?)),)+
                    _ => Err(DomainError::new(
                        ErrorCode::InvalidInput,
                        "unknown operation name",
                    )),
                }
            }
        }

        fn parse_args<T: serde::de::DeserializeOwned>(
            sv: serde_json::Value,
            op_name: &str,
        ) -> Result<T, DomainError> {
            serde_json::from_value(sv).map_err(|_| {
                DomainError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid or unknown fields in {op_name} args"),
                )
            })
        }
    };
}

operation_table! {
    Boot(BootArgs) => "boot";
    MemorySearch(MemorySearchArgs) => "memory_search";
    Decay(DecayArgs) => "decay";
    Outline(OutlineArgs) => "outline";
    Index(IndexArgs) => "index";
    Commit(CommitArgs) => "commit";
    Rollback(RollbackArgs) => "rollback";
    History(HistoryArgs) => "history";
    Diff(DiffArgs) => "diff";
    Sync(SyncArgs) => "sync";
    Inspect(InspectArgs) => "inspect";
    Handoff(HandoffArgs) => "handoff";
    HandoffSave(Box<HandoffSaveArgs>) => "handoff_save";
    HandoffResolve(HandoffResolveArgs) => "handoff_resolve";
    Match(MatchArgs) => "match";
    Impact(ImpactArgs) => "impact";
}
