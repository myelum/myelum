//! The operation table: one declaration pairs each `OperationV1` variant with its wire name and
//! argument type, so naming and decoding cannot drift apart.

use crate::contract::requests::{
    ActivityArgs, BootArgs, BriefArgs, ClaimArgs, ClaimsArgs, CommitArgs, DecayArgs, DiffArgs,
    HandoffArgs, HandoffSaveArgs, HeartbeatArgs, HistoryArgs, IndexArgs, InspectArgs,
    MemorySearchArgs, OperationV1, OutlineArgs, ReadyArgs, RecallArgs, ReleaseArgs, ResumeArgs,
    RollbackArgs,
};
use crate::contract::requests_v16::{
    CaptureArgs, HandoffResolveArgs, ImpactArgs, MatchArgs, PruneClaimsArgs, QuirkAddArgs,
    QuirkListArgs, QuirkRemoveArgs, ReviewArgs, SettingsArgs, SettingsSetArgs,
};
use crate::contract::types::{DomainError, ErrorCode};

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
    Ready(ReadyArgs) => "ready";
    Recall(RecallArgs) => "recall";
    Outline(OutlineArgs) => "outline";
    Index(IndexArgs) => "index";
    Commit(CommitArgs) => "commit";
    Rollback(RollbackArgs) => "rollback";
    History(HistoryArgs) => "history";
    Diff(DiffArgs) => "diff";
    Claim(ClaimArgs) => "claim";
    Heartbeat(HeartbeatArgs) => "heartbeat";
    Release(ReleaseArgs) => "release";
    Claims(ClaimsArgs) => "claims";
    Activity(ActivityArgs) => "activity";
    Inspect(InspectArgs) => "inspect";
    Handoff(HandoffArgs) => "handoff";
    HandoffSave(Box<HandoffSaveArgs>) => "handoff_save";
    Resume(ResumeArgs) => "resume";
    Brief(BriefArgs) => "brief";
    Settings(SettingsArgs) => "settings";
    SettingsSet(SettingsSetArgs) => "settings_set";
    Review(ReviewArgs) => "review";
    HandoffResolve(HandoffResolveArgs) => "handoff_resolve";
    Match(MatchArgs) => "match";
    Impact(ImpactArgs) => "impact";
    Capture(CaptureArgs) => "capture";
    QuirkList(QuirkListArgs) => "quirk_list";
    QuirkAdd(QuirkAddArgs) => "quirk_add";
    QuirkRemove(QuirkRemoveArgs) => "quirk_remove";
    PruneClaims(PruneClaimsArgs) => "prune_claims";
}
