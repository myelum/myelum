//! The operation table: one declaration pairs each `OperationV1` variant with its wire name and
//! argument type, so naming and decoding cannot drift apart.

use crate::contract::requests::{
    BootArgs, CommitArgs, DecayArgs, DiffArgs, HandoffArgs, HandoffSaveArgs, HistoryArgs,
    IndexArgs, InspectArgs, MemorySearchArgs, OperationV1, OutlineArgs, RecallArgs, RollbackArgs,
};
use crate::contract::requests_v16::{HandoffResolveArgs, ImpactArgs, MatchArgs};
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
    Recall(RecallArgs) => "recall";
    Outline(OutlineArgs) => "outline";
    Index(IndexArgs) => "index";
    Commit(CommitArgs) => "commit";
    Rollback(RollbackArgs) => "rollback";
    History(HistoryArgs) => "history";
    Diff(DiffArgs) => "diff";
    Inspect(InspectArgs) => "inspect";
    Handoff(HandoffArgs) => "handoff";
    HandoffSave(Box<HandoffSaveArgs>) => "handoff_save";
    HandoffResolve(HandoffResolveArgs) => "handoff_resolve";
    Match(MatchArgs) => "match";
    Impact(ImpactArgs) => "impact";
}
