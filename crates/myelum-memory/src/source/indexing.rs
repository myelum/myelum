//! Exhaustive worktree `index` execution: explicit single-path refresh, paged discovery sweep,
//! full `--all` sweep, safe non-racy stat + Git OID fast-skip, batched SQLite publication, and
//! reuse of live enumeration for deleted-path pruning (`ARCHITECTURE.md:150, 159`).

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::contract::{
    DomainError, EffectiveBudget, ErrorCode, IndexArgs, IndexData, SkippedCounts,
};
use crate::source::cursors::{build_index_cursor, encode_fixed_envelope, validate_index_cursor};
use crate::source::discovery::{
    RefreshOutcome, RefreshTarget, build_cached_rows, enumerate_eligible_files_with_cache,
    is_cached_row_unchanged, refresh_single_file,
};
use crate::source::git::{GitWorktreeInfo, compute_worktree_baseline, hash_working_blob};
use crate::source::parser::{PARSER_VERSION, extract_symbols};
use crate::source::paths::{
    FileSkipReason, IgnoreDecision, RepoIgnoreCache, RootHandle, language_for_path,
    read_confined_file_with_cache, resolve_confined_spelling_with_cache,
    stat_confined_regular_file, validate_rel_path_syntax,
};
use crate::source::{INDEX_PAGE_SIZE, SourceEngine};
use crate::store::cache::{CachedFileRow, WorktreeCache};
use crate::store::cache_ops::PendingFilePublish;

/// Bounded batch size for `index --all` so medium repos commit in one transaction while giant
/// repos keep peak parsed-AST RAM and disk-cap checks bounded.
const FULL_SWEEP_BATCH_SIZE: usize = 512;

/// Minimum batch length before spawning parallel worker threads.
const PARALLEL_BATCH_MIN_LEN: usize = 4;

/// Maximum worker threads spawned for parallel `index_batch` parsing/hashing.
const MAX_INDEX_WORKERS: usize = 8;

/// Per-file outcome produced without SQLite access during batch preparation.
enum PreparedItem {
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

impl SourceEngine {
    /// Executes `index`: preflights worst-case receipt BEFORE touching/creating `cache.db`, then
    /// refreshes one path, one deterministic discovery page, or the full worktree (`--all`).
    pub fn index(
        &self,
        args: &IndexArgs,
        now_secs: i64,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let paged = args.path.is_none() && !args.all;
        preflight_worst_case_index_budget(paged, args.all, budget)?;
        // Drop any warm handle we hold so exclusive rebuild can quiesce cleanly within this process.
        self.drop_warm_cache();
        let mut cache = self.open_writable_cache()?;
        let mut skipped = SkippedCounts::default();

        if let Some(rel_path) = &args.path {
            return self.index_single_path(cache, rel_path, now_secs, &mut skipped, budget);
        }
        if args.all {
            return self.index_all_sweep(&mut cache, now_secs, skipped, budget);
        }
        self.index_paged_sweep(
            &mut cache,
            args.cursor.as_deref(),
            now_secs,
            skipped,
            budget,
        )
    }

    fn index_single_path(
        &self,
        mut cache: WorktreeCache,
        rel_path: &str,
        now_secs: i64,
        skipped: &mut SkippedCounts,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        // Explicit `index --path P` never stat-skips: always reads and hashes live bytes.
        let target = RefreshTarget {
            rel_path,
            index_oid: None,
            now_secs,
        };
        let outcome = match refresh_single_file(&self.root, &self.git, &mut cache, target, skipped)
        {
            Ok(v) => v,
            Err(e) if e.code == ErrorCode::Corrupt => {
                drop(cache);
                let mut rebuilt = self.rebuild_corrupt_writable_cache()?;
                refresh_single_file(
                    &self.root,
                    &self.git,
                    &mut rebuilt,
                    RefreshTarget {
                        rel_path,
                        index_oid: None,
                        now_secs,
                    },
                    skipped,
                )?
            }
            Err(e) => return Err(e),
        };
        let indexed = u32::from(matches!(outcome, RefreshOutcome::Published(_)));
        encode_fixed_envelope(
            &IndexData {
                checked: 1,
                indexed,
                skipped: skipped.clone(),
                next_cursor: None,
            },
            false,
            budget,
        )
    }

    fn index_all_sweep(
        &self,
        cache: &mut WorktreeCache,
        now_secs: i64,
        mut skipped: SkippedCounts,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let mut ignore_cache =
            RepoIgnoreCache::new(self.root.path(), self.git.common_dir.as_deref());
        let enumerated =
            enumerate_eligible_files_with_cache(&self.root, &self.git, &mut ignore_cache);
        enumerated.record_walk_skips(&mut skipped);
        let all = &enumerated.entries;
        let mut checked = 0u32;
        let mut indexed = 0u32;
        for chunk in all.chunks(FULL_SWEEP_BATCH_SIZE) {
            let (c, i, _) =
                self.index_batch(cache, chunk, now_secs, &mut ignore_cache, &mut skipped)?;
            checked = checked.saturating_add(c);
            indexed = indexed.saturating_add(i);
        }
        // Only a complete traversal can distinguish deleted paths from unreadable subtrees
        // or stamp `full_index_at`; partial sweeps also clear any stale completion marker (FR4b).
        let mut sweep_complete = enumerated.is_complete() && skipped.busy == 0;
        if enumerated.is_complete() {
            let prune_clean = prune_deleted_cached_paths(
                &self.root,
                cache,
                all,
                &mut ignore_cache,
                &mut skipped,
            )?;
            sweep_complete &= prune_clean && skipped.busy == 0;
        }
        if sweep_complete {
            let baseline = compute_worktree_baseline(self.root.path(), &self.git);
            let _ = cache.mark_full_index_completed(now_secs, &baseline)?;
        } else {
            let _ = cache.clear_full_index_completed()?;
        }
        encode_fixed_envelope(
            &IndexData {
                checked,
                indexed,
                skipped,
                next_cursor: None,
            },
            false,
            budget,
        )
    }

    fn index_paged_sweep(
        &self,
        cache: &mut WorktreeCache,
        cursor: Option<&str>,
        now_secs: i64,
        mut skipped: SkippedCounts,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let meta = cache.read_meta()?;
        let resume = validate_index_cursor(cursor, &meta.incarnation)?;
        let mut ignore_cache =
            RepoIgnoreCache::new(self.root.path(), self.git.common_dir.as_deref());
        let enumerated =
            enumerate_eligible_files_with_cache(&self.root, &self.git, &mut ignore_cache);
        enumerated.record_walk_skips(&mut skipped);
        let all = &enumerated.entries;
        let start_idx = match resume {
            Some(rk) => rk.start_index_after(all)?,
            None => 0,
        };
        let remaining = &all[start_idx..];
        let has_more = remaining.len() > INDEX_PAGE_SIZE;
        let page = &remaining[..remaining.len().min(INDEX_PAGE_SIZE)];

        let (checked, indexed, last_path) =
            self.index_batch(cache, page, now_secs, &mut ignore_cache, &mut skipped)?;
        if !has_more && enumerated.is_complete() {
            let _ = prune_deleted_cached_paths(
                &self.root,
                cache,
                all,
                &mut ignore_cache,
                &mut skipped,
            )?;
        }

        let next_cursor = has_more
            .then(|| build_index_cursor(meta.incarnation, &last_path))
            .transpose()?;
        encode_fixed_envelope(
            &IndexData {
                checked,
                indexed,
                skipped,
                next_cursor,
            },
            has_more,
            budget,
        )
    }

    pub(super) fn index_batch(
        &self,
        cache: &mut WorktreeCache,
        page: &[(String, Option<String>)],
        now_secs: i64,
        ignore_cache: &mut RepoIgnoreCache,
        skipped: &mut SkippedCounts,
    ) -> Result<(u32, u32, String), DomainError> {
        if page.is_empty() {
            return Ok((0, 0, String::new()));
        }
        let existing_map = cache.get_all_files()?;
        let checked = u32::try_from(page.len()).unwrap_or(u32::MAX);
        let last_path = page.last().map(|(p, _)| p.clone()).unwrap_or_default();

        let workers = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .clamp(1, MAX_INDEX_WORKERS)
            .min(page.len());

        let prepared: Vec<PreparedItem> = if page.len() >= PARALLEL_BATCH_MIN_LEN && workers > 1 {
            prepare_batch_parallel(
                &self.root,
                &self.git,
                page,
                &existing_map,
                now_secs,
                workers,
            )
        } else {
            page.iter()
                .map(|(rel_path, oid)| {
                    let target = RefreshTarget {
                        rel_path,
                        index_oid: oid.as_deref(),
                        now_secs,
                    };
                    prepare_batch_item(&self.root, &self.git, &existing_map, target, ignore_cache)
                })
                .collect()
        };

        let mut pending = Vec::with_capacity(page.len());
        apply_prepared_items(prepared, cache, skipped, &mut pending)?;

        let outcome = cache.publish_file_symbols_batch(&pending)?;
        skipped.busy = skipped.busy.saturating_add(outcome.busy_or_raced);
        Ok((checked, outcome.published, last_path))
    }
}

fn apply_prepared_items(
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

fn run_index_worker(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    page: &[(String, Option<String>)],
    existing_map: &HashMap<String, CachedFileRow>,
    now_secs: i64,
    next_idx: &AtomicUsize,
) -> Vec<(usize, PreparedItem)> {
    let mut local_ignore = RepoIgnoreCache::new(root.path(), git.common_dir.as_deref());
    let mut out = Vec::new();
    loop {
        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
        if idx >= page.len() {
            break;
        }
        let (rel_path, oid) = &page[idx];
        let target = RefreshTarget {
            rel_path,
            index_oid: oid.as_deref(),
            now_secs,
        };
        out.push((
            idx,
            prepare_batch_item(root, git, existing_map, target, &mut local_ignore),
        ));
    }
    out
}

fn prepare_batch_parallel(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    page: &[(String, Option<String>)],
    existing_map: &HashMap<String, CachedFileRow>,
    now_secs: i64,
    workers: usize,
) -> Vec<PreparedItem> {
    let next_idx = AtomicUsize::new(0);
    let worker_outputs: Vec<Vec<(usize, PreparedItem)>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let next_idx_ref = &next_idx;
                scope.spawn(move || {
                    run_index_worker(root, git, page, existing_map, now_secs, next_idx_ref)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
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

/// Outcome of revalidating a cached path absent from a walk before pruning it.
pub(super) enum PruneDecision {
    Prune,
    KeepIncomplete,
}

/// Revalidates a cached path that did not appear in a walk so directory-swap races, unreadable
/// ancestors, or broken ignore files never cause silent cache pruning.
pub(super) fn classify_missing_cached_path(
    root: &RootHandle,
    cached_path: &str,
    ignore_cache: &mut RepoIgnoreCache,
    skipped: &mut SkippedCounts,
) -> PruneDecision {
    for (end, _) in cached_path.match_indices('/') {
        let dir = &cached_path[..end];
        match std::fs::symlink_metadata(root.path().join(dir).join(".git")) {
            Ok(_) => return PruneDecision::Prune,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                skipped.denied = skipped.denied.saturating_add(1);
                return PruneDecision::KeepIncomplete;
            }
            Err(_) => {
                skipped.busy = skipped.busy.saturating_add(1);
                return PruneDecision::KeepIncomplete;
            }
        }
    }
    match ignore_cache.evaluate(cached_path) {
        IgnoreDecision::Ignored => PruneDecision::Prune,
        IgnoreDecision::PolicyError => {
            skipped.denied = skipped.denied.saturating_add(1);
            PruneDecision::KeepIncomplete
        }
        IgnoreDecision::Allow => match stat_confined_regular_file(root, cached_path) {
            Ok(_) | Err(FileSkipReason::Raced) => {
                skipped.busy = skipped.busy.saturating_add(1);
                PruneDecision::KeepIncomplete
            }
            Err(_) => PruneDecision::Prune,
        },
    }
}

fn prune_deleted_cached_paths(
    root: &RootHandle,
    cache: &mut WorktreeCache,
    live_entries: &[(String, Option<String>)],
    ignore_cache: &mut RepoIgnoreCache,
    skipped: &mut SkippedCounts,
) -> Result<bool, DomainError> {
    let live_set: BTreeSet<&str> = live_entries.iter().map(|(p, _)| p.as_str()).collect();
    let mut clean = true;
    for (cached_path, file_gen) in cache.list_cached_path_gens()? {
        if live_set.contains(cached_path.as_str()) {
            continue;
        }
        match classify_missing_cached_path(root, &cached_path, ignore_cache, skipped) {
            PruneDecision::Prune => {
                let _ = cache.remove_file_fenced(&cached_path, file_gen)?;
            }
            PruneDecision::KeepIncomplete => clean = false,
        }
    }
    Ok(clean)
}

fn preflight_worst_case_index_budget(
    paged: bool,
    full_sweep: bool,
    budget: EffectiveBudget,
) -> Result<(), DomainError> {
    let worst_count = if full_sweep { 999_999 } else { 999 };
    let worst_skips = SkippedCounts {
        secret: worst_count,
        too_large: worst_count,
        parse_error: worst_count,
        non_utf8: worst_count,
        denied: worst_count,
        busy: worst_count,
        discovery_limit: worst_count,
        needs_index: worst_count,
        graph_capped: 0,
    };
    let _ = encode_fixed_envelope(
        &IndexData {
            checked: worst_count,
            indexed: worst_count,
            skipped: worst_skips,
            next_cursor: paged.then(|| "X".repeat(384)),
        },
        paged,
        budget,
    )?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit test setup panics on failure")]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn missing_cached_path_revalidation_blocks_prune_on_swap_race_and_allows_real_delete() {
        let tmp = TempDir::new().unwrap();
        let root_dir = tmp.path().join("repo");
        fs::create_dir_all(root_dir.join("private")).unwrap();
        fs::write(root_dir.join("private/b.rs"), "pub fn b() {}\n").unwrap();
        let canonical = fs::canonicalize(&root_dir).unwrap();
        let fs_id = crate::store::path_fs_identity(&canonical).unwrap();
        let root = RootHandle::open(canonical, &fs_id).unwrap();
        let mut ignore_cache = RepoIgnoreCache::new(root.path(), None);
        let mut skipped = SkippedCounts::default();

        // File still exists on disk (e.g. missed by a directory-swap race during walk): do not prune.
        assert!(matches!(
            classify_missing_cached_path(&root, "private/b.rs", &mut ignore_cache, &mut skipped),
            PruneDecision::KeepIncomplete
        ));
        assert_eq!(skipped.busy, 1);

        // Once genuinely deleted, revalidation allows pruning.
        fs::remove_file(root_dir.join("private/b.rs")).unwrap();
        assert!(matches!(
            classify_missing_cached_path(&root, "private/b.rs", &mut ignore_cache, &mut skipped),
            PruneDecision::Prune
        ));
    }
}
