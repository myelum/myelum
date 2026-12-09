//! L2 cursor validation (bounded resume keys + keyset rank tuples), live-file blob
//! verification under uniform ignore/confinement policy, and fixed-envelope helpers.

use sha2::{Digest, Sha256};

use crate::contract::{
    Coverage, CursorPayload, DomainError, EffectiveBudget, EnvelopeOk, ErrorCode, ErrorDetails,
    RecallData, SkippedCounts, SymbolHit, WIRE_VERSION, decode_cursor, encode_cursor,
    encode_envelope_if_fits, encode_envelope_with_lf, retry_hint,
};
use crate::source::git::{GitWorktreeInfo, hash_working_blob};
use crate::source::paths::{
    FileSkipReason, RootHandle, VerifiedFileRead, read_confined_file, resolve_confined_spelling,
};
use crate::store::cache::CachedSymbolRow;
use crate::store::ledger_read::pack_paged_list;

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

/// Validates a path-scoped `outline` cursor against `(op, filter_hash, live_blob)`.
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

/// Converts source-ordered symbol rows into keyset-paginated `(ordinal, SymbolHit)` pairs,
/// preserving each row's verified `blob_id` directly.
pub(super) fn symbols_to_pairs(
    syms: Vec<CachedSymbolRow>,
    after_idx: Option<usize>,
) -> Vec<(String, SymbolHit)> {
    syms.into_iter()
        .enumerate()
        .filter(|(idx, _)| after_idx.is_none_or(|a| *idx > a))
        .map(|(idx, s)| {
            (
                idx.to_string(),
                SymbolHit {
                    path: s.path_key,
                    blob: s.blob_id,
                    kind: s.kind,
                    name: s.name,
                    signature: s.signature,
                    first_line: s.first_line,
                    last_line: s.last_line,
                    enclosing_symbol: s.enclosing_symbol,
                },
            )
        })
        .collect()
}

/// Packs path-scoped `outline` hits with a blob-bound continuation cursor.
#[expect(
    clippy::too_many_arguments,
    reason = "packs path-scoped outline response with blob-bound cursor"
)]
pub(super) fn pack_blob_paged_recall(
    op_name: &'static str,
    pairs: Vec<(String, SymbolHit)>,
    filter_hash: String,
    live_blob: String,
    coverage: Coverage,
    skipped: SkippedCounts,
    index_hint: Option<String>,
    limit: usize,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    pack_paged_list(
        pairs,
        limit,
        budget,
        |key| CursorPayload {
            v: 1,
            op: op_name.to_owned(),
            filter_hash: filter_hash.clone(),
            snapshot: Some(live_blob.clone()),
            as_of: None,
            incarnation: None,
            generation: None,
            epoch: None,
            key: key.to_owned(),
        },
        |items, next_cursor| RecallData {
            items,
            coverage,
            skipped: skipped.clone(),
            next_cursor,
            index_hint: index_hint.clone(),
        },
    )
}

/// Encodes an empty `RecallData` response with `Coverage::Partial`.
pub(super) fn empty_partial_recall(
    skipped: SkippedCounts,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    encode_fixed_envelope(
        &RecallData {
            items: Vec::new(),
            coverage: Coverage::Partial,
            skipped,
            next_cursor: None,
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

/// Fast root-confined non-following stat check verifying a cached file's `(size, mtime_ns,
/// handle_identity)` without reading file bytes.
pub(super) fn fast_stat_matches(
    root: &RootHandle,
    meta: &crate::store::cache::CachedGraphFileMeta<'_>,
) -> bool {
    if meta.mtime_ns <= 0 || crate::source::paths::validate_rel_path_syntax(meta.path_key).is_err()
    {
        return false;
    }
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, FileType, statat};
        let Ok(st) = statat(root.dir_fd(), meta.path_key, AtFlags::SYMLINK_NOFOLLOW) else {
            return false;
        };
        let nsec = i64::try_from(st.st_mtime_nsec).unwrap_or(0);
        let mtime_ns = st
            .st_mtime
            .saturating_mul(1_000_000_000)
            .saturating_add(nsec);
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
            && st.st_size == meta.size
            && mtime_ns == meta.mtime_ns
            && format!("unix:{}:{}", st.st_dev, st.st_ino) == meta.handle_identity
    }
    #[cfg(not(unix))]
    {
        let Ok(m) = std::fs::symlink_metadata(root.path().join(meta.path_key)) else {
            return false;
        };
        m.file_type().is_file()
            && i64::try_from(m.len()).ok() == Some(meta.size)
            && crate::source::paths::metadata_mtime_ns(&m) == meta.mtime_ns
            && crate::source::paths::handle_identity(&m, meta.path_key) == meta.handle_identity
    }
}
