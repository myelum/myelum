//! Parallel LPT batch preparation and non-racy stat + Git OID fast-skip checks for `index` sweeps.
//!
//! All filesystem reads, SHA/Git blob hashing, and tree-sitter parsing run lock-free outside
//! SQLite, scheduled largest-file-first (LPT) to avoid tail stragglers and re-sorted into
//! deterministic input order before batched SQLite publication.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::contract::{DomainError, SkippedCounts};
use crate::source::discovery::{RefreshTarget, build_cached_rows, is_cached_row_unchanged};
use crate::source::git::{GitWorktreeInfo, hash_working_blob};
use crate::source::parser::{PARSER_VERSION, extract_symbols};
use crate::source::paths::{
    FileSkipReason, RepoIgnoreCache, RootHandle, language_for_path, read_confined_file_with_cache,
    resolve_confined_spelling_with_cache, stat_confined_regular_file, validate_rel_path_syntax,
};
use crate::store::cache::{CachedFileRow, WorktreeCache};
use crate::store::cache_ops::PendingFilePublish;

/// Minimum batch length before spawning parallel worker threads.
const PARALLEL_BATCH_MIN_LEN: usize = 4;

/// Maximum worker threads spawned for parallel `index_batch` parsing/hashing.
const MAX_INDEX_WORKERS: usize = 16;

/// Per-file outcome produced without SQLite access during batch preparation.
pub(super) enum PreparedItem {
    None,
    Publish(PendingFilePublish),
    Skip {
        reason: Option<FileSkipReason>,
        remove: Option<(String, u64)>,
    },
}

/// Safe non-racy stat + Git index OID fast-skip check for bulk `index` sweeps.
///
/// Returns `true` only when `existing` matches `(PARSER_VERSION, index_oid, size, mtime_ns,
/// handle_identity)` against a root-confined, non-symlink regular file with exact OS path
/// spelling, AND the file modification second is strictly older than both `row.indexed_at` and
/// `now_secs` (Git's non-racy rule so same-second edits are never falsely skipped). Never called
/// for explicit single-path `index --path P`.
#[must_use]
pub fn can_stat_skip_bulk_file(
    root: &RootHandle,
    rel_path: &str,
    index_oid: Option<&str>,
    existing: Option<&CachedFileRow>,
    now_secs: i64,
) -> bool {
    let Some(row) = existing else {
        return false;
    };
    if row.path_key != rel_path
        || row.state != "ok"
        || row.parser_version != PARSER_VERSION
        || row.index_oid.as_deref() != index_oid
        || row.indexed_at <= 0
        || row.mtime_ns <= 0
        || validate_rel_path_syntax(rel_path).is_err()
    {
        return false;
    }
    let row_mtime_secs = row.mtime_ns.div_euclid(1_000_000_000);
    if row_mtime_secs >= row.indexed_at || row_mtime_secs >= now_secs {
        return false;
    }
    let Ok(stat) = stat_confined_regular_file(root, rel_path) else {
        return false;
    };
    let Ok(size) = i64::try_from(stat.size) else {
        return false;
    };
    if size != row.size || stat.mtime_ns <= 0 || stat.mtime_ns != row.mtime_ns {
        return false;
    }
    let mtime_secs = stat.mtime_ns.div_euclid(1_000_000_000);
    if mtime_secs >= row.indexed_at || mtime_secs >= now_secs {
        return false;
    }
    stat.handle_identity == row.handle_identity
}

/// Prepares a page of eligible worktree files for batched SQLite publication, parallelizing
/// across up to [`MAX_INDEX_WORKERS`] threads when the page is large enough.
pub(super) fn prepare_batch(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    page: &[(String, Option<String>)],
    existing_map: &HashMap<String, CachedFileRow>,
    now_secs: i64,
    ignore_cache: &mut RepoIgnoreCache,
) -> Vec<PreparedItem> {
    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, MAX_INDEX_WORKERS)
        .min(page.len());

    if page.len() >= PARALLEL_BATCH_MIN_LEN && workers > 1 {
        prepare_batch_parallel(root, git, page, existing_map, now_secs, workers)
    } else {
        page.iter()
            .map(|(rel_path, oid)| {
                let target = RefreshTarget {
                    rel_path,
                    index_oid: oid.as_deref(),
                    now_secs,
                };
                prepare_batch_item(root, git, existing_map, target, ignore_cache)
            })
            .collect()
    }
}

/// Splits prepared outcomes into publishable rows, recorded skip counters, and fenced deletions.
pub(super) fn apply_prepared_items(
    prepared: Vec<PreparedItem>,
    cache: &mut WorktreeCache,
    skipped: &mut SkippedCounts,
    pending: &mut Vec<PendingFilePublish>,
) -> Result<(), DomainError> {
    for item in prepared {
        match item {
            PreparedItem::None => {}
            PreparedItem::Publish(p) => pending.push(p),
            PreparedItem::Skip { reason, remove } => {
                if let Some(r) = reason.filter(|r| *r != FileSkipReason::Missing) {
                    r.record(skipped);
                }
                if let Some((path, fg)) = remove {
                    let _ = cache.remove_file_fenced(&path, fg)?;
                }
            }
        }
    }
    Ok(())
}

struct IndexBatchCtx<'a> {
    root: &'a RootHandle,
    git: &'a GitWorktreeInfo,
    page: &'a [(String, Option<String>)],
    dispatch_order: &'a [usize],
    existing_map: &'a HashMap<String, CachedFileRow>,
    now_secs: i64,
}

fn run_index_worker(
    ctx: &IndexBatchCtx<'_>,
    next_slot: &AtomicUsize,
) -> Vec<(usize, PreparedItem)> {
    let mut local_ignore = RepoIgnoreCache::new(ctx.root.path(), ctx.git.common_dir.as_deref());
    let mut out = Vec::new();
    loop {
        let slot = next_slot.fetch_add(1, Ordering::Relaxed);
        let Some(&idx) = ctx.dispatch_order.get(slot) else {
            break;
        };
        let (rel_path, oid) = &ctx.page[idx];
        let target = RefreshTarget {
            rel_path,
            index_oid: oid.as_deref(),
            now_secs: ctx.now_secs,
        };
        out.push((
            idx,
            prepare_batch_item(
                ctx.root,
                ctx.git,
                ctx.existing_map,
                target,
                &mut local_ignore,
            ),
        ));
    }
    out
}

/// Schedules largest files first (LPT) using a non-authoritative `symlink_metadata` size hint so
/// giant test/generated files near the end of alphabetical order start immediately rather than
/// straggling on one core while all other workers sit idle. Output is still re-sorted by original
/// index for deterministic publication order.
fn lpt_dispatch_order(root: &RootHandle, page: &[(String, Option<String>)]) -> Vec<usize> {
    let mut sized: Vec<(u64, usize)> = page
        .iter()
        .enumerate()
        .map(|(idx, (rel_path, _))| {
            let len = std::fs::symlink_metadata(root.path().join(rel_path))
                .map(|m| m.len())
                .unwrap_or(0);
            (len, idx)
        })
        .collect();
    sized.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    sized.into_iter().map(|(_, idx)| idx).collect()
}

fn prepare_batch_parallel(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    page: &[(String, Option<String>)],
    existing_map: &HashMap<String, CachedFileRow>,
    now_secs: i64,
    workers: usize,
) -> Vec<PreparedItem> {
    let dispatch_order = lpt_dispatch_order(root, page);
    let ctx = IndexBatchCtx {
        root,
        git,
        page,
        dispatch_order: &dispatch_order,
        existing_map,
        now_secs,
    };
    let next_slot = AtomicUsize::new(0);
    let worker_outputs: Vec<Vec<(usize, PreparedItem)>> = std::thread::scope(|scope| {
        let ctx_ref = &ctx;
        let handles: Vec<_> = (1..workers)
            .map(|_| {
                let next_slot_ref = &next_slot;
                scope.spawn(move || run_index_worker(ctx_ref, next_slot_ref))
            })
            .collect();
        let mut outputs = Vec::with_capacity(workers);
        outputs.push(run_index_worker(ctx_ref, &next_slot));
        for h in handles {
            match h.join() {
                Ok(v) => outputs.push(v),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        outputs
    });

    let mut merged: Vec<(usize, PreparedItem)> = Vec::with_capacity(page.len());
    for chunk in worker_outputs {
        merged.extend(chunk);
    }
    merged.sort_unstable_by_key(|(idx, _)| *idx);
    merged.into_iter().map(|(_, item)| item).collect()
}

fn prepare_batch_item(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    existing_map: &HashMap<String, CachedFileRow>,
    target: RefreshTarget<'_>,
    ignore_cache: &mut RepoIgnoreCache,
) -> PreparedItem {
    let Some(lang) = language_for_path(target.rel_path) else {
        return PreparedItem::None;
    };
    let initial_existing = existing_map.get(target.rel_path);
    if can_stat_skip_bulk_file(
        root,
        target.rel_path,
        target.index_oid,
        initial_existing,
        target.now_secs,
    ) {
        return PreparedItem::None;
    }

    let read = match read_confined_file_with_cache(root, target.rel_path, true, ignore_cache) {
        Ok(r) => r,
        Err(reason) => {
            let remove = if let Some(ex) = initial_existing {
                Some((target.rel_path.to_owned(), ex.file_gen))
            } else if !existing_map.is_empty() && reason != FileSkipReason::Missing {
                resolve_confined_spelling_with_cache(root, target.rel_path, ignore_cache)
                    .ok()
                    .and_then(|rk| existing_map.get(&rk).map(|ex| (rk, ex.file_gen)))
            } else {
                None
            };
            return PreparedItem::Skip {
                reason: Some(reason),
                remove,
            };
        }
    };

    let existing = existing_map.get(&read.path_key);
    let expected_gen = existing.map(|r| r.file_gen);
    let blob_id = hash_working_blob(git.blob_alg, &read.bytes);
    if is_cached_row_unchanged(existing, &read, &blob_id, target.index_oid) {
        return PreparedItem::None;
    }
    let Ok(text) = std::str::from_utf8(&read.bytes) else {
        return PreparedItem::Skip {
            reason: Some(FileSkipReason::NonUtf8),
            remove: None,
        };
    };
    let extracted = match extract_symbols(lang, text) {
        Ok(s) => s,
        Err(reason) => {
            return PreparedItem::Skip {
                reason: Some(reason),
                remove: expected_gen.map(|fg| (read.path_key.clone(), fg)),
            };
        }
    };
    let (file, symbols) = build_cached_rows(
        &read,
        &blob_id,
        target.index_oid,
        expected_gen,
        target.now_secs,
        extracted,
    );
    PreparedItem::Publish(PendingFilePublish {
        expected_file_gen: expected_gen,
        file,
        symbols,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit test setup panics on failure")]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn lpt_dispatch_schedules_largest_first_with_stable_index_tiebreak() {
        let tmp = TempDir::new().unwrap();
        let root_dir = tmp.path().join("repo");
        fs::create_dir_all(&root_dir).unwrap();
        fs::write(root_dir.join("a.rs"), "x".repeat(10)).unwrap();
        fs::write(root_dir.join("b.rs"), "x".repeat(10)).unwrap();
        fs::write(root_dir.join("c.rs"), "x".repeat(500)).unwrap();
        fs::write(root_dir.join("d.rs"), "x".repeat(100)).unwrap();
        let canonical = fs::canonicalize(&root_dir).unwrap();
        let fs_id = crate::store::path_fs_identity(&canonical).unwrap();
        let root = RootHandle::open(canonical, &fs_id).unwrap();

        let page = vec![
            ("a.rs".to_owned(), None),
            ("b.rs".to_owned(), None),
            ("c.rs".to_owned(), None),
            ("d.rs".to_owned(), None),
            ("missing.rs".to_owned(), None),
        ];
        assert_eq!(lpt_dispatch_order(&root, &page), vec![2, 3, 0, 1, 4]);
    }
}
