//! Core domain enums, error/exit codes, and envelopes; re-exports the field validators.

use serde::{Deserialize, Serialize};

pub use crate::contract::fields::{
    MAX_EVIDENCE_LINE, format_utc_timestamp, parse_nonneg_decimal_id, parse_positive_decimal_id,
    parse_utc_timestamp, validate_evidence_span, validate_limit, validate_limit_with_default,
    validate_logical_id, validate_relative_path, validate_sha256_hex, validate_tagged_blob,
    validate_text, validate_uuid,
};

/// Wire major version supported by this binary.
pub const WIRE_VERSION: u8 = 1;
/// Default page limit when omitted.
pub const DEFAULT_LIST_LIMIT: usize = 20;
/// Default page limit for `outline` (covers typical modules in one call).
pub const DEFAULT_OUTLINE_LIMIT: usize = 64;
/// Default page limit for `handoff` listing.
pub const DEFAULT_HANDOFF_LIMIT: usize = 5;
/// Maximum page limit allowed on the wire.
pub const MAX_LIST_LIMIT: usize = 100;
/// Maximum changes per atomic commit.
pub const MAX_CHANGES_PER_COMMIT: usize = 256;
/// Maximum `supersedes` + `contradicts` links per memory revision.
pub const MAX_MEMORY_LINKS: usize = 4;

/// Wire and storage UTF-8 byte limits (`ARCHITECTURE.md:57` & v1.2 amendments).
pub mod limits {
    pub const LOGICAL_ID: usize = 64;
    pub const SHORT_LABEL: usize = 64;
    pub const SESSION_FIELD: usize = 128;
    pub const TITLE: usize = 160;
    pub const COMMIT_MESSAGE: usize = 512;
    pub const MEMORY_TEXT: usize = 4_096;
    pub const HANDOFF_SUMMARY: usize = 4_096;
    pub const HANDOFF_VERIFICATION: usize = 2_048;
    pub const HANDOFF_NOTES: usize = 16_384;
    pub const HANDOFF_ITEM: usize = 512;
    pub const PATH: usize = 1_024;
    pub const SYMBOL_NAME: usize = 256;
    pub const SIGNATURE: usize = 512;
    pub const QUERY: usize = 512;
}

/// Stable domain error codes mapped to CLI exit codes (`ARCHITECTURE.md:73`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidInput,
    NotFound,
    PermissionDenied,
    UnsupportedVersion,
    BudgetTooSmall,
    PinsOverBudget,
    PinLimit,
    SecretBlocked,
    CapacityLimit,
    MigrationRequired,
    UnregisteredRoot,
    Conflict,
    StaleCursor,
    InvalidTransition,
    IdempotencyMismatch,
    Busy,
    DeadlineExceeded,
    Corrupt,
    DiskFull,
    IoError,
    InternalError,
}

impl ErrorCode {
    /// Returns the stable CLI exit status (`2`, `3`, `4`, or `5`).
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::InvalidInput
            | Self::NotFound
            | Self::PermissionDenied
            | Self::UnsupportedVersion
            | Self::BudgetTooSmall
            | Self::PinsOverBudget
            | Self::PinLimit
            | Self::SecretBlocked
            | Self::CapacityLimit
            | Self::MigrationRequired
            | Self::UnregisteredRoot => 2,
            Self::Conflict
            | Self::StaleCursor
            | Self::InvalidTransition
            | Self::IdempotencyMismatch => 3,
            Self::Busy | Self::DeadlineExceeded => 4,
            Self::Corrupt | Self::DiskFull | Self::IoError | Self::InternalError => 5,
        }
    }

    /// Whether clients should automatically retry this error.
    #[must_use]
    pub const fn retryable(self) -> bool {
        matches!(self, Self::Busy | Self::DeadlineExceeded)
    }
}

/// Optional bounded machine-readable recovery hints attached to domain errors.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorDetails {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needed_tokens: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needed_bytes: Option<usize>,
    /// Short human recovery hint (v1.6; ≤ 200 UTF-8 bytes, errors only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// Blocking state fact on `invalid_transition` (v1.6; ≤ 200 UTF-8 bytes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_state: Option<String>,
    /// Allowed transition targets in order (v1.6; ≤ 8 items, ≤ 64 bytes each;
    /// `Some(vec![])` means nothing is allowed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed: Option<Vec<String>>,
}

impl ErrorDetails {
    /// Returns true if no recovery fields are populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.current_head.is_none()
            && self.needed_tokens.is_none()
            && self.needed_bytes.is_none()
            && self.hint.is_none()
            && self.current_state.is_none()
            && self.allowed.is_none()
    }
}

/// v1.6 bounds for transition details; the hint bound mirrors the CLI hint cap.
const MAX_CURRENT_STATE_BYTES: usize = 200;
const MAX_ALLOWED_ITEMS: usize = 8;
const MAX_ALLOWED_ITEM_BYTES: usize = 64;
const MAX_HINT_BYTES: usize = 200;

/// Truncates detail text to `max_bytes` UTF-8 bytes on a char boundary.
fn cap_detail_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    text[..text.floor_char_boundary(max_bytes)].to_owned()
}

/// Wire error body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<ErrorDetails>,
}

/// Success wire envelope (field order fixed: `v`, `ok`, `data`, `truncated`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnvelopeOk<T: Serialize> {
    pub v: u8,
    pub ok: bool,
    pub data: T,
    pub truncated: bool,
}

/// Error wire envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnvelopeErr {
    pub v: u8,
    pub ok: bool,
    pub error: ErrorBody,
}

/// Domain error carrying stable code, user-safe message, and optional bounded details.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct DomainError {
    pub code: ErrorCode,
    pub message: String,
    pub details: Option<Box<ErrorDetails>>,
}

impl DomainError {
    /// Creates a domain error without extra details.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    /// Attaches bounded recovery details when non-empty.
    #[must_use]
    pub fn with_details(mut self, details: ErrorDetails) -> Self {
        if !details.is_empty() {
            self.details = Some(Box::new(details));
        }
        self
    }

    /// Attaches bounded `invalid_transition` details (v1.6): the blocking state, allowed
    /// targets in order, and an optional hint. Over-bound values truncate on char boundaries.
    #[must_use]
    pub fn with_transition(
        mut self,
        current: impl Into<String>,
        allowed: Vec<String>,
        hint: Option<&str>,
    ) -> Self {
        let mut details = self.details.map(|boxed| *boxed).unwrap_or_default();
        details.current_state = Some(cap_detail_bytes(&current.into(), MAX_CURRENT_STATE_BYTES));
        details.allowed = Some(
            allowed
                .into_iter()
                .take(MAX_ALLOWED_ITEMS)
                .map(|item| cap_detail_bytes(&item, MAX_ALLOWED_ITEM_BYTES))
                .collect(),
        );
        if let Some(hint) = hint {
            details.hint = Some(cap_detail_bytes(hint, MAX_HINT_BYTES));
        }
        self.details = Some(Box::new(details));
        self
    }

    /// Converts this error into its wire envelope representation.
    #[must_use]
    pub fn to_envelope(&self, include_details: bool) -> EnvelopeErr {
        EnvelopeErr {
            v: WIRE_VERSION,
            ok: false,
            error: ErrorBody {
                code: self.code,
                message: self.message.clone(),
                retryable: self.code.retryable(),
                details: if include_details {
                    self.details.as_deref().cloned()
                } else {
                    None
                },
            },
        }
    }
}

/// Memory entry categories with fixed decay half-lives (`ARCHITECTURE.md:137`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryKind {
    Invariant,
    Decision,
    Blocker,
    Finding,
    File,
    DeadEnd,
}

impl MemoryKind {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invariant => "invariant",
            Self::Decision => "decision",
            Self::Blocker => "blocker",
            Self::Finding => "finding",
            Self::File => "file",
            Self::DeadEnd => "dead_end",
        }
    }

    /// Parses canonical lowercase string into `MemoryKind`.
    pub fn parse_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "invariant" => Ok(Self::Invariant),
            "decision" => Ok(Self::Decision),
            "blocker" => Ok(Self::Blocker),
            "finding" => Ok(Self::Finding),
            "file" => Ok(Self::File),
            "dead_end" => Ok(Self::DeadEnd),
            _ => Err(DomainError::new(
                ErrorCode::InvalidInput,
                "invalid memory kind",
            )),
        }
    }
}

/// Provenance verification status on a memory revision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    #[default]
    Unverified,
    Verified,
    Disputed,
}

impl VerificationStatus {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Verified => "verified",
            Self::Disputed => "disputed",
        }
    }

    /// Parses canonical wire string.
    pub fn parse_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "unverified" => Ok(Self::Unverified),
            "verified" => Ok(Self::Verified),
            "disputed" => Ok(Self::Disputed),
            _ => Err(DomainError::new(
                ErrorCode::InvalidInput,
                "invalid verificationStatus",
            )),
        }
    }
}

/// Active vs archived filter for `memory_search`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemorySetStatus {
    #[default]
    Active,
    Archived,
    All,
}

impl MemorySetStatus {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Archived => "archived",
            Self::All => "all",
        }
    }
}

/// Inspect target category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectKind {
    Memory,
}

impl InspectKind {
    /// Static error message for invalid `InspectKind` wire values (never echoes input).
    pub const INVALID_MSG: &'static str = "kind must be one of: memory (aliases: invariant, decision, blocker, finding, file, dead_end)";
}

impl<'de> Deserialize<'de> for InspectKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct InspectKindVisitor;

        impl serde::de::Visitor<'_> for InspectKindVisitor {
            type Value = InspectKind;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(InspectKind::INVALID_MSG)
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "memory" => Ok(InspectKind::Memory),
                    other if MemoryKind::parse_str(other).is_ok() => Ok(InspectKind::Memory),
                    _ => Err(E::custom(InspectKind::INVALID_MSG)),
                }
            }
        }

        deserializer
            .deserialize_str(InspectKindVisitor)
            .map_err(|_| serde::de::Error::custom(Self::INVALID_MSG))
    }
}

/// Returns the static safe message when a serde error came from `InspectKind`.
#[must_use]
pub fn inspect_deserialize_error(err_msg: &str) -> Option<&'static str> {
    (err_msg == InspectKind::INVALID_MSG).then_some(InspectKind::INVALID_MSG)
}

/// Historical evidence pointer attached to a memory revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceRef {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub blob: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span_hash: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transition_details_are_bounded_on_char_boundaries() {
        let err = DomainError::new(ErrorCode::InvalidTransition, "x").with_transition(
            "é".repeat(150),
            (0..10)
                .map(|i| format!("item-{i}-{}", "x".repeat(80)))
                .collect(),
            Some("hint"),
        );
        let details = err.details.expect("details attached");
        let current = details.current_state.as_deref().expect("current state");
        assert!(current.len() <= 200, "{}", current.len());
        assert!(current.chars().all(|c| c == 'é'), "cut stays valid UTF-8");
        let allowed = details.allowed.as_ref().expect("allowed");
        assert_eq!(allowed.len(), 8);
        assert!(allowed.iter().all(|a| a.len() <= 64));
        assert_eq!(details.hint.as_deref(), Some("hint"));
        assert!(!details.is_empty());
    }

    #[test]
    fn empty_allowed_is_kept_and_counts_as_non_empty() {
        let err = DomainError::new(ErrorCode::InvalidTransition, "x").with_transition(
            "state",
            Vec::new(),
            None,
        );
        let details = err.details.expect("details attached");
        assert!(details.allowed.as_ref().is_some_and(Vec::is_empty));
        assert!(!details.is_empty());
        assert!(ErrorDetails::default().is_empty());
    }

    #[test]
    fn with_transition_preserves_existing_details() {
        let err = DomainError::new(ErrorCode::Conflict, "x")
            .with_details(ErrorDetails {
                current_head: Some("abc".to_owned()),
                ..ErrorDetails::default()
            })
            .with_transition("state", vec!["todo".to_owned()], None);
        let details = err.details.expect("details attached");
        assert_eq!(details.current_head.as_deref(), Some("abc"));
        assert_eq!(details.current_state.as_deref(), Some("state"));
        assert_eq!(details.hint, None);
    }
}
