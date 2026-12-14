//! Refreshes one source file into `cache.db`: confined read, blob hash, parse and publication
//! fenced against the pre-read `file_gen`. Used by discovery, `index`, `recall` and `outline`.

use std::time::Instant;

use crate::contract::{DomainError, SkippedCounts};
use crate::source::git::GitWorktreeInfo;
use crate::source::parser::{PARSER_VERSION, extract_symbols_with_deadline};
use crate::source::paths::{
    FileSkipReason, RootHandle, SourceLanguage, VerifiedFileRead, language_for_path,
    read_confined_file,
};
use crate::store::cache::{CachedFileRow, CachedSymbolRow, RowRestamp, WorktreeCache};

/// Outcome of refreshing one source file into `cache.db`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshOutcome {
    Published(u64),
    Unchanged,
    Removed,
    Skipped,
    CacheBusy,
}

/// Target descriptor for refreshing one source file into `cache.db`.
pub struct RefreshTarget<'a> {
    pub rel_path: &'a str,
    pub index_oid: Option<&'a str>,
    pub now_secs: i64,
}

/// Captures `expected_file_gen` BEFORE reading live bytes, enforces uniform ignore + confinement,
/// hashes, parses outside lock, and publishes fenced against `expected_file_gen`.
pub fn refresh_single_file(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    cache: &mut WorktreeCache,
    target: RefreshTarget<'_>,
    skipped: &mut SkippedCounts,
) -> Result<RefreshOutcome, DomainError> {
    let mut restamps = Vec::new();
    let outcome = refresh_deferring_restamp(root, git, cache, target, skipped, &mut restamps)?;
    // No watermark commit follows here, so a stamp takes its own. It is only an optimisation.
    for restamp in &restamps {
        let _ = cache.restamp_indexed_at_fenced(restamp);
    }
    Ok(outcome)
}

/// As [`refresh_single_file`], but pushes the stamp an unchanged racy row needs onto `restamps`
/// instead of committing it, so a discovery pass can write its stamps with its watermark.
pub(super) fn refresh_deferring_restamp(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    cache: &mut WorktreeCache,
    target: RefreshTarget<'_>,
    skipped: &mut SkippedCounts,
    restamps: &mut Vec<RowRestamp>,
) -> Result<RefreshOutcome, DomainError> {
    let Some(lang) = language_for_path(target.rel_path) else {
        return Ok(RefreshOutcome::Skipped);
    };
    let policy = Some(git.common_dir.as_deref());
    // Resolve exact OS directory-entry spelling BEFORE capturing the pre-IO `file_gen` fence!
    let resolved_key =
        match crate::source::paths::resolve_confined_spelling(root, target.rel_path, policy) {
            Ok(k) => k,
            Err(FileSkipReason::Missing) => {
                if let Some(ex) = cache.get_file(target.rel_path)? {
                    let _ = cache.remove_file_fenced(target.rel_path, ex.file_gen)?;
                    return Ok(RefreshOutcome::Removed);
                }
                return Ok(RefreshOutcome::Skipped);
            }
            Err(reason) => {
                reason.record(skipped);
                if let Some(ex) = cache.get_file(target.rel_path)? {
                    let _ = cache.remove_file_fenced(target.rel_path, ex.file_gen)?;
                }
                return Ok(RefreshOutcome::Skipped);
            }
        };

    let existing = cache.get_file(&resolved_key)?;
    let expected_gen = existing.as_ref().map(|r| r.file_gen);

    let read = match read_confined_file(root, &resolved_key, true, policy) {
        Ok(r) => r,
        Err(FileSkipReason::Missing) => {
            if let Some(fg) = expected_gen {
                let _ = cache.remove_file_fenced(&resolved_key, fg)?;
                return Ok(RefreshOutcome::Removed);
            }
            return Ok(RefreshOutcome::Skipped);
        }
        Err(reason) => {
            reason.record(skipped);
            if let Some(fg) = expected_gen {
                let _ = cache.remove_file_fenced(&resolved_key, fg)?;
            }
            return Ok(RefreshOutcome::Skipped);
        }
    };
    if read.path_key != resolved_key {
        skipped.busy += 1;
        return Ok(RefreshOutcome::Skipped);
    }

    let blob_id = crate::source::git::hash_working_blob(git.blob_alg, &read.bytes);
    if is_cached_row_unchanged(existing.as_ref(), &read, &blob_id, target.index_oid) {
        restamps.extend(
            existing
                .as_ref()
                .and_then(|r| racy_restamp(r, target.now_secs)),
        );
        return Ok(RefreshOutcome::Unchanged);
    }
    publish_verified_read(
        PublishFileInput {
            read: &read,
            blob_id: &blob_id,
            lang,
            index_oid: target.index_oid,
            expected_file_gen: expected_gen,
            now_secs: target.now_secs,
        },
        cache,
        skipped,
    )
}

/// Verified file payload ready for fenced cache publication using pre-IO `expected_file_gen`.
pub struct PublishFileInput<'a> {
    pub read: &'a VerifiedFileRead,
    pub blob_id: &'a str,
    pub lang: SourceLanguage,
    pub index_oid: Option<&'a str>,
    pub expected_file_gen: Option<u64>,
    pub now_secs: i64,
}

/// Parses and publishes an already-read, verified file into `cache.db`, fenced against the
/// `expected_file_gen` observed BEFORE reading live source bytes (`ARCHITECTURE.md:159`).
pub fn publish_verified_read(
    input: PublishFileInput<'_>,
    cache: &mut WorktreeCache,
    skipped: &mut SkippedCounts,
) -> Result<RefreshOutcome, DomainError> {
    publish_verified_read_with_deadline(input, cache, None, skipped)
}

/// Deadline-aware variant of [`publish_verified_read`] used by interactive `outline` paths.
pub(crate) fn publish_verified_read_with_deadline(
    input: PublishFileInput<'_>,
    cache: &mut WorktreeCache,
    deadline: Option<Instant>,
    skipped: &mut SkippedCounts,
) -> Result<RefreshOutcome, DomainError> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        skipped.busy += 1;
        return Ok(RefreshOutcome::Skipped);
    }
    let Ok(text) = std::str::from_utf8(&input.read.bytes) else {
        skipped.non_utf8 += 1;
        return Ok(RefreshOutcome::Skipped);
    };
    let extracted = match extract_symbols_with_deadline(input.lang, text, deadline) {
        Ok(s) => s,
        Err(reason) => {
            reason.record(skipped);
            if reason != FileSkipReason::Raced
                && let Some(fg) = input.expected_file_gen
            {
                let _ = cache.remove_file_fenced(&input.read.path_key, fg)?;
            }
            return Ok(RefreshOutcome::Skipped);
        }
    };
    if deadline.is_some_and(|d| Instant::now() >= d) {
        skipped.busy += 1;
        return Ok(RefreshOutcome::Skipped);
    }
    let (file_row, symbols) = build_cached_rows(
        input.read,
        input.blob_id,
        input.index_oid,
        input.expected_file_gen,
        input.now_secs,
        extracted,
    );
    if deadline.is_some_and(|d| Instant::now() >= d) {
        skipped.busy += 1;
        return Ok(RefreshOutcome::Skipped);
    }
    match cache.publish_file_symbols(input.expected_file_gen, &file_row, &symbols)? {
        Some(_) => Ok(RefreshOutcome::Published(input.read.size)),
        None => {
            skipped.busy += 1;
            Ok(RefreshOutcome::CacheBusy)
        }
    }
}

/// The stamp that lets later passes stat-skip a racy row just verified unchanged (racy-git rule,
/// see `indexing.rs`). `None` until the clock passes the mtime second: a stamp would leave the row
/// racy. `now_secs` predates the read, so a later write stays at least as new as the stamp.
fn racy_restamp(row: &CachedFileRow, now_secs: i64) -> Option<RowRestamp> {
    let mtime_secs = row.mtime_ns.div_euclid(1_000_000_000);
    (mtime_secs >= row.indexed_at && mtime_secs < now_secs).then(|| RowRestamp {
        path_key: row.path_key.clone(),
        file_gen: row.file_gen,
        now_secs,
    })
}

pub(crate) fn is_cached_row_unchanged(
    existing: Option<&CachedFileRow>,
    read: &VerifiedFileRead,
    blob_id: &str,
    index_oid: Option<&str>,
) -> bool {
    let Some(row) = existing else {
        return false;
    };
    row.blob_id == blob_id
        && row.parser_version == PARSER_VERSION
        && row.handle_identity == read.handle_identity
        && row.size == i64::try_from(read.size).unwrap_or(i64::MAX)
        && row.mtime_ns == read.mtime_ns
        && row.index_oid.as_deref() == index_oid
}

pub(crate) fn build_cached_rows(
    read: &VerifiedFileRead,
    blob_id: &str,
    index_oid: Option<&str>,
    expected_gen: Option<u64>,
    now_secs: i64,
    extracted: Vec<crate::source::parser::ExtractedSymbol>,
) -> (CachedFileRow, Vec<CachedSymbolRow>) {
    let mut payload_bytes: i64 = 0;
    let mut symbols: Vec<CachedSymbolRow> = extracted
        .into_iter()
        .map(|s| {
            payload_bytes += if s.is_call {
                (s.name.len() + 24) as i64
            } else {
                (s.name.len() + s.signature.len() + 64) as i64
            };
            // `cache_ops` stores `path_key`/`blob_id` on `files`, not per symbol row; leaving
            // them empty here avoids 2 heap allocations per symbol/call site on bulk publishes.
            CachedSymbolRow {
                rowid: 0,
                path_key: String::new(),
                blob_id: String::new(),
                parser_version: PARSER_VERSION,
                kind: s.kind,
                is_call: s.is_call,
                name: s.name,
                enclosing_symbol: s.enclosing_symbol,
                signature: s.signature,
                first_line: s.first_line,
                last_line: s.last_line,
                ordinal: s.ordinal,
                span_hash: None,
            }
        })
        .collect();
    crate::source::span::span_hashes_for(&read.bytes, &mut symbols);
    let file_row = CachedFileRow {
        path_key: read.path_key.clone(),
        display_path: read.path_key.clone(),
        handle_identity: read.handle_identity.clone(),
        size: i64::try_from(read.size).unwrap_or(i64::MAX),
        mtime_ns: read.mtime_ns,
        index_oid: index_oid.map(str::to_owned),
        blob_id: blob_id.to_owned(),
        parser_version: PARSER_VERSION,
        state: "ok".to_owned(),
        file_gen: expected_gen.unwrap_or(0),
        indexed_at: now_secs,
        payload_bytes,
    };
    (file_row, symbols)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_version_bump_invalidates_stale_cached_rows() {
        assert_eq!(PARSER_VERSION, 7);
        let read = VerifiedFileRead {
            path_key: "sql/q.sql".to_owned(),
            handle_identity: "dev:1".to_owned(),
            size: 32,
            mtime_ns: 1234,
            bytes: b"SELECT filter(), over();".to_vec(),
        };
        let mut row = CachedFileRow {
            path_key: read.path_key.clone(),
            display_path: read.path_key.clone(),
            handle_identity: read.handle_identity.clone(),
            size: 32,
            mtime_ns: 1234,
            index_oid: Some("oid1".to_owned()),
            blob_id: "blob1".to_owned(),
            parser_version: 5,
            state: "ok".to_owned(),
            file_gen: 1,
            indexed_at: 100,
            payload_bytes: 0,
        };
        assert!(!is_cached_row_unchanged(
            Some(&row),
            &read,
            "blob1",
            Some("oid1")
        ));
        row.parser_version = 6;
        assert!(!is_cached_row_unchanged(
            Some(&row),
            &read,
            "blob1",
            Some("oid1")
        ));
        row.parser_version = PARSER_VERSION;
        assert!(is_cached_row_unchanged(
            Some(&row),
            &read,
            "blob1",
            Some("oid1")
        ));
    }
}
