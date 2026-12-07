//! L2 cursor validation (bounded resume keys + keyset rank tuples), live-file blob
//! verification under uniform ignore/confinement policy, and fixed-envelope helpers.

use sha2::{Digest, Sha256};

use crate::contract::{
    Coverage, CursorPayload, DomainError, EffectiveBudget, EnvelopeOk, ErrorCode, ErrorDetails,
    RecallData, SkippedCounts, WIRE_VERSION, decode_cursor, encode_cursor, encode_envelope_if_fits,
    encode_envelope_with_lf, retry_hint,
};
use crate::source::git::{GitWorktreeInfo, hash_working_blob};
use crate::source::paths::{
    FileSkipReason, RootHandle, VerifiedFileRead, read_confined_file, resolve_confined_spelling,
};
use crate::store::cache_ops::CompactRecallCursorKey;

/// Maximum raw path length stored verbatim in an `index` resume cursor; longer paths hash to 64 hex.
const MAX_VERBATIM_INDEX_KEY: usize = 192;

/// Parsed resume state for `index`: either an exact relative path or its SHA-256 digest.
pub(super) enum IndexResumeKey {
    Exact(String),
    Hashed(String),
}

impl IndexResumeKey {
    /// Returns the first slice index in `sorted` strictly AFTER this resume key; returns
    /// `StaleCursor` if a hashed long-path anchor disappeared from the worktree between pages.
    pub(super) fn start_index_after<T>(
        &self,
        sorted: &[(String, T)],
    ) -> Result<usize, DomainError> {
        match self {
            Self::Exact(last) => Ok(sorted.partition_point(|(p, _)| p.as_str() <= last.as_str())),
            Self::Hashed(target_hex) => start_index_after_hashed(sorted, target_hex),
        }
    }
}

fn start_index_after_hashed<T>(
    sorted: &[(String, T)],
    target_hex: &str,
) -> Result<usize, DomainError> {
    for (idx, (p, _)) in sorted.iter().enumerate() {
        if hex::encode(Sha256::digest(p.as_bytes())) == target_hex {
            return Ok(idx + 1);
        }
    }
    Err(DomainError::new(
        ErrorCode::StaleCursor,
        "index resume anchor disappeared; restart index from page 1",
    ))
}

/// Validates an optional `index` discovery cursor against the current cache incarnation.
pub(super) fn validate_index_cursor(
    cursor: Option<&str>,
    incarnation: &str,
) -> Result<Option<IndexResumeKey>, DomainError> {
    let Some(tok) = cursor else {
        return Ok(None);
    };
    let parsed = decode_cursor(tok)
        .map_err(|_| DomainError::new(ErrorCode::StaleCursor, "invalid index cursor"))?;
    if parsed.op != "index" || parsed.incarnation.as_deref() != Some(incarnation) {
        return Err(DomainError::new(
            ErrorCode::StaleCursor,
            "index cursor stale for current cache incarnation",
        ));
    }
    if let Some(h) = parsed.key.strip_prefix("h:") {
        Ok(Some(IndexResumeKey::Hashed(h.to_owned())))
    } else if let Some(p) = parsed.key.strip_prefix("p:") {
        Ok(Some(IndexResumeKey::Exact(p.to_owned())))
    } else {
        Ok(Some(IndexResumeKey::Exact(parsed.key)))
    }
}

/// Encodes a bounded opaque `index` continuation cursor guaranteed <= 512 bytes even for 1 KiB paths.
pub(super) fn build_index_cursor(
    incarnation: String,
    last_path: &str,
) -> Result<String, DomainError> {
    let key = if last_path.len() <= MAX_VERBATIM_INDEX_KEY {
        format!("p:{last_path}")
    } else {
        format!("h:{}", hex::encode(Sha256::digest(last_path.as_bytes())))
    };
    encode_cursor(&CursorPayload {
        v: 1,
        op: "index".to_owned(),
        filter_hash: "all".to_owned(),
        snapshot: None,
        as_of: None,
        incarnation: Some(incarnation),
        generation: None,
        epoch: None,
        key,
    })
    .map_err(|_| DomainError::new(ErrorCode::InternalError, "cursor encode failed"))
}

/// Parsed global `recall` cursor `(incarnation, generation, compact_rank_key)`.
pub(super) struct ParsedRecallCursor {
    pub incarnation: String,
    pub generation: u64,
    pub after_rank: CompactRecallCursorKey,
}

/// Decodes and validates shape/filter of a global `recall` cursor; incarnation/generation are then
/// verified atomically inside the cache's deferred snapshot transaction.
pub(super) fn parse_recall_cursor(
    cursor: Option<&str>,
    filter_hash: &str,
) -> Result<Option<ParsedRecallCursor>, DomainError> {
    let Some(tok) = cursor else {
        return Ok(None);
    };
    let parsed = decode_cursor(tok)
        .map_err(|_| DomainError::new(ErrorCode::StaleCursor, "invalid recall cursor"))?;
    let (Some(inc), Some(gen_val)) = (parsed.incarnation, parsed.generation) else {
        return Err(DomainError::new(
            ErrorCode::StaleCursor,
            "recall cursor missing generation metadata",
        ));
    };
    if parsed.op != "recall" || parsed.filter_hash != filter_hash {
        return Err(DomainError::new(
            ErrorCode::StaleCursor,
            "recall cursor mismatched with operation or filters",
        ));
    }
    let after_rank = CompactRecallCursorKey::parse(&parsed.key)?;
    Ok(Some(ParsedRecallCursor {
        incarnation: inc,
        generation: gen_val,
        after_rank,
    }))
}

/// Validates a path-scoped `outline`/`recall` cursor against `(op, filter_hash, live_blob)`.
pub(super) fn validate_blob_cursor(
    cursor: Option<&str>,
    expected_op: &str,
    expected_filter: &str,
    expected_blob: &str,
) -> Result<Option<usize>, DomainError> {
    let Some(tok) = cursor else {
        return Ok(None);
    };
    let parsed = decode_cursor(tok)
        .map_err(|_| DomainError::new(ErrorCode::StaleCursor, "invalid cursor"))?;
    if parsed.op != expected_op
        || parsed.filter_hash != expected_filter
        || parsed.snapshot.as_deref() != Some(expected_blob)
    {
        return Err(DomainError::new(
            ErrorCode::StaleCursor,
            "cursor stale; file blob or filters changed",
        ));
    }
    let idx = parsed
        .key
        .parse::<usize>()
        .map_err(|_| DomainError::new(ErrorCode::StaleCursor, "invalid cursor key"))?;
    Ok(Some(idx))
}

/// Reads a root-confined source file under uniform ignore policy, retrying once on a race.
pub(super) fn read_live_with_retry(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    rel_path: &str,
) -> Result<VerifiedFileRead, FileSkipReason> {
    let policy = Some(git.common_dir.as_deref());
    match read_confined_file(root, rel_path, true, policy) {
        Err(FileSkipReason::Raced) => read_confined_file(root, rel_path, true, policy),
        other => other,
    }
}

/// Verifies exact OS path spelling, uniform ignore policy, and computes live working-byte blob.
pub(super) fn verify_live_blob(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    rel_path: &str,
) -> Result<String, FileSkipReason> {
    let policy = Some(git.common_dir.as_deref());
    let exact = resolve_confined_spelling(root, rel_path, policy)?;
    if exact != rel_path {
        return Err(FileSkipReason::Missing);
    }
    let read = read_live_with_retry(root, git, rel_path)?;
    Ok(hash_working_blob(git.blob_alg, &read.bytes))
}

/// Convenience helper returning `Some(blob)` only when the exact live path verifies cleanly.
pub(super) fn live_blob_for_path(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    rel_path: &str,
) -> Option<String> {
    verify_live_blob(root, git, rel_path).ok()
}

/// Encodes an empty `RecallData` response with `Coverage::Partial`.
pub(super) fn empty_partial_recall(
    skipped: SkippedCounts,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    empty_partial_recall_with_hint(skipped, None, budget)
}

/// Encodes an empty `RecallData` response with `Coverage::Partial` and an optional `indexHint`.
pub(super) fn empty_partial_recall_with_hint(
    skipped: SkippedCounts,
    index_hint: Option<String>,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    encode_fixed_envelope(
        &RecallData {
            items: Vec::new(),
            coverage: Coverage::Partial,
            skipped,
            next_cursor: None,
            relaxed: false,
            relaxed_query: None,
            index_hint,
        },
        false,
        budget,
    )
}

/// Encodes an empty `RecallData` response with `Coverage::Verified`.
pub(super) fn empty_verified_recall(
    skipped: SkippedCounts,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    encode_fixed_envelope(
        &RecallData {
            items: Vec::new(),
            coverage: Coverage::Verified,
            skipped,
            next_cursor: None,
            relaxed: false,
            relaxed_query: None,
            index_hint: None,
        },
        false,
        budget,
    )
}

/// Encodes a fixed success envelope with explicit `truncated` flag and verifies budget admission.
pub(super) fn encode_fixed_envelope<T: serde::Serialize>(
    data: &T,
    truncated: bool,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    let env = EnvelopeOk {
        v: WIRE_VERSION,
        ok: true,
        data,
        truncated,
    };
    if let Some(encoded) = encode_envelope_if_fits(&env, budget)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "response encode failed"))?
    {
        return Ok(encoded);
    }
    let (_, meas) = encode_envelope_with_lf(&env)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "response encode failed"))?;
    let needed = retry_hint(meas);
    Err(DomainError::new(
        ErrorCode::BudgetTooSmall,
        "response exceeds requested budget",
    )
    .with_details(ErrorDetails {
        needed_tokens: Some(needed.tokens),
        needed_bytes: Some(needed.bytes),
        ..ErrorDetails::default()
    }))
}
