//! Cold-cache auto-indexing and directory-prefix `recall --path <dir>` support (v1.6.2).

use std::collections::BTreeSet;
use std::fs;
use std::time::{Duration, Instant};

use crate::contract::{DomainError, EffectiveBudget, ErrorCode, RecallArgs, SkippedCounts};
use crate::source::cursors::{
    ParsedRecallCursor, empty_partial_recall, empty_partial_recall_with_hint, parse_recall_cursor,
};
use crate::source::discovery::enumerate_eligible_files_with_cache;
use crate::source::indexing::{PruneDecision, classify_missing_cached_path};
use crate::source::parser::PARSER_VERSION;
use crate::source::paths::{
    FileSkipReason, RepoIgnoreCache, RootHandle, resolve_confined_spelling,
};
use crate::source::recall::VerifiedRecallOutcome;
use crate::source::recall_pack::{FULL_INDEX_HINT, pack_global_recall_page};
use crate::source::{INDEX_PAGE_SIZE, MAX_RECALL_CANDIDATES, SourceEngine};
use crate::store::cache::{CacheOpenResult, WorktreeCache};
use crate::store::ledger_read::digest_filter;

/// Maximum files indexed automatically on a cold/empty cache or directory prefix in one recall.
pub(super) const AUTO_INDEX_MAX_FILES: usize = 512;
/// Time ceiling for automatic cold/prefix L2 indexing before starting interactive recall.
pub(super) const AUTO_INDEX_DEADLINE: Duration = Duration::from_millis(1_500);

impl SourceEngine {
    /// Checks whether `rel_path` resolves to a confined, non-symlink, non-nested-repo directory.
    ///
    /// Returns `Ok(Some(exact_dir_key))` when `rel_path` is a directory, `Ok(None)` when it is a
    /// regular file or missing (letting single-file recall handle it), and `Err(reason)` when
    /// denied by confinement, symlink, nested `.git`, or ignore policy.
    pub(super) fn resolve_confined_dir_prefix(
        &self,
        rel_path: &str,
    ) -> Result<Option<String>, FileSkipReason> {
        let policy = Some(self.git.common_dir.as_deref());
        let exact_key = match resolve_confined_spelling(&self.root, rel_path, policy) {
            Ok(key) => key,
            Err(FileSkipReason::Missing) => return Ok(None),
            Err(reason) => return Err(reason),
        };
        let full = self.root.path().join(&exact_key);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            return Ok(None);
        };
        if meta.file_type().is_symlink() {
            return Err(FileSkipReason::Denied);
        }
        if !meta.is_dir() {
            return Ok(None);
        }
        // Reject directories that are themselves a nested Git worktree/repo boundary.
        if fs::symlink_metadata(full.join(".git")).is_ok() {
            return Err(FileSkipReason::Denied);
        }
        Ok(Some(exact_key))
    }

    /// Runs a fast, bounded batch index when `cache.db` has zero indexed files so the very first
    /// `recall` in a fresh repo returns real symbols instead of an empty page.
    ///
    /// Intentionally leaves `full_index_at` unset so explicit `engram admin index --all` still
    /// records exhaustive completion and clears `indexHint` (`FR4b`).
    pub(super) fn auto_index_cold_cache(
        &self,
        cache: &mut WorktreeCache,
        now_secs: i64,
        skipped: &mut SkippedCounts,
    ) -> Result<bool, DomainError> {
        let mut ignore_cache =
            RepoIgnoreCache::new(self.root.path(), self.git.common_dir.as_deref());
        let enumerated =
            enumerate_eligible_files_with_cache(&self.root, &self.git, &mut ignore_cache);
        enumerated.record_walk_skips(skipped);
        let exhausted = self.index_bounded_entries(
            cache,
            &enumerated.entries,
            now_secs,
            &mut ignore_cache,
            skipped,
        )?;
        Ok(exhausted || !enumerated.is_complete())
    }

    /// Refreshes new/dirty eligible files under `prefix` (ending with `/`) and prunes deleted rows
    /// under `prefix` within the auto-index cap. Unchanged files stat-skip in microseconds.
    pub(super) fn auto_refresh_dir_prefix(
        &self,
        cache: &mut WorktreeCache,
        prefix: &str,
        now_secs: i64,
        skipped: &mut SkippedCounts,
    ) -> Result<bool, DomainError> {
        let mut ignore_cache =
            RepoIgnoreCache::new(self.root.path(), self.git.common_dir.as_deref());
        let enumerated =
            enumerate_eligible_files_with_cache(&self.root, &self.git, &mut ignore_cache);
        enumerated.record_walk_skips(skipped);
        let complete = enumerated.is_complete();
        let matching: Vec<(String, Option<String>)> = enumerated
            .entries
            .into_iter()
            .filter(|(p, _)| p.starts_with(prefix))
            .collect();
        let exhausted =
            self.index_bounded_entries(cache, &matching, now_secs, &mut ignore_cache, skipped)?;
        let mut prune_clean = true;
        if !exhausted && complete {
            prune_clean = prune_deleted_under_prefix(
                &self.root,
                cache,
                prefix,
                &matching,
                &mut ignore_cache,
                skipped,
            )?;
        }
        Ok(exhausted || !complete || !prune_clean)
    }

    fn index_bounded_entries(
        &self,
        cache: &mut WorktreeCache,
        entries: &[(String, Option<String>)],
        now_secs: i64,
        ignore_cache: &mut RepoIgnoreCache,
        skipped: &mut SkippedCounts,
    ) -> Result<bool, DomainError> {
        let start = Instant::now();
        let cap = entries.len().min(AUTO_INDEX_MAX_FILES);
        let mut exhausted = entries.len() > AUTO_INDEX_MAX_FILES;
        let mut processed = 0usize;
        for chunk in entries[..cap].chunks(INDEX_PAGE_SIZE) {
            if processed > 0 && start.elapsed() >= AUTO_INDEX_DEADLINE {
                exhausted = true;
                break;
            }
            let _ = self.index_batch(cache, chunk, now_secs, ignore_cache, skipped)?;
            processed += chunk.len();
        }
        Ok(exhausted)
    }

    /// Executes directory-prefix `recall --path <dir>` over `cache.db`, auto-refreshing files
    /// under `<dir>/` when writable and keeping `--read-only` strictly read-only.
    #[expect(
        clippy::too_many_arguments,
        reason = "directory-prefix recall shares validated args, capability flag, clock, and budget"
    )]
    pub(super) fn recall_dir_prefix(
        &self,
        args: &RecallArgs,
        dir_key: &str,
        allow_cache_refresh: bool,
        now_secs: i64,
        limit: usize,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let prefix = format!("{dir_key}/");
        let mut skipped = SkippedCounts::default();
        let filter_hash = digest_filter(&[
            &self.root_id,
            &PARSER_VERSION.to_string(),
            &args.query,
            &prefix,
            if args.include_calls { "1" } else { "0" },
        ]);
        let parsed_cursor = parse_recall_cursor(args.cursor.as_deref(), &filter_hash)?;
        let is_continuation = parsed_cursor.is_some();
        let mut cache = match self.open_recall_cache(is_continuation, allow_cache_refresh)? {
            CacheOpenResult::Ready(c) => c,
            CacheOpenResult::Busy => {
                skipped.busy += 1;
                return empty_partial_recall(skipped, budget);
            }
            CacheOpenResult::NeedsRebuild => {
                skipped.needs_index += 1;
                return empty_partial_recall_with_hint(
                    skipped,
                    Some(FULL_INDEX_HINT.to_owned()),
                    budget,
                );
            }
            CacheOpenResult::Unreadable(err) => return Err(err),
        };

        let discovery_exhausted = if !is_continuation && allow_cache_refresh {
            match self.auto_refresh_dir_prefix(&mut cache, &prefix, now_secs, &mut skipped) {
                Ok(exh) => exh,
                Err(e) if e.code == ErrorCode::Corrupt => {
                    drop(cache);
                    return self.corrupt_recall_fallback(false, true, skipped, budget);
                }
                Err(e) => return Err(e),
            }
        } else {
            false
        };

        let start = Instant::now();
        let mut outcome = match self.verify_prefix_candidates(
            &mut cache,
            args,
            &prefix,
            parsed_cursor.as_ref(),
            allow_cache_refresh,
            now_secs,
            start,
            &mut skipped,
        ) {
            Ok(v) => v,
            Err(e) if e.code == ErrorCode::Corrupt => {
                drop(cache);
                return self.corrupt_recall_fallback(
                    is_continuation,
                    allow_cache_refresh && !is_continuation,
                    skipped,
                    budget,
                );
            }
            Err(e) => return Err(e),
        };
        self.enrich_global_outcome(&mut outcome, args, &mut cache, &mut skipped, start);

        pack_global_recall_page(
            outcome,
            filter_hash,
            discovery_exhausted,
            skipped,
            limit,
            budget,
        )
    }

    pub(super) fn corrupt_recall_fallback(
        &self,
        is_continuation: bool,
        allow_rebuild: bool,
        mut skipped: SkippedCounts,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        self.try_rebuild_corrupt_cache(allow_rebuild);
        if is_continuation {
            return Err(DomainError::new(
                ErrorCode::StaleCursor,
                "recall cursor invalidated by cache corruption",
            ));
        }
        skipped.needs_index += 1;
        empty_partial_recall_with_hint(skipped, Some(FULL_INDEX_HINT.to_owned()), budget)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "prefix candidate verification coordinates single-tx search, refresh, deadline, and skips"
    )]
    fn verify_prefix_candidates(
        &self,
        cache: &mut WorktreeCache,
        args: &RecallArgs,
        prefix: &str,
        parsed_cursor: Option<&ParsedRecallCursor>,
        allow_cache_refresh: bool,
        now_secs: i64,
        start: Instant,
        skipped: &mut SkippedCounts,
    ) -> Result<VerifiedRecallOutcome, DomainError> {
        let expected_gen = parsed_cursor.map(|c| (c.incarnation.as_str(), c.generation));
        let after_rank = parsed_cursor.map(|c| c.after_rank);
        let mut snap = cache.search_candidates_snapshot_with_prefix(
            &args.query,
            Some(prefix),
            args.include_calls,
            MAX_RECALL_CANDIDATES,
            expected_gen,
            after_rank,
        )?;
        if parsed_cursor.is_none() && allow_cache_refresh {
            let refreshed =
                self.refresh_stale_candidates(cache, &snap.candidates, now_secs, start, skipped)?;
            if refreshed {
                snap = cache.search_candidates_snapshot_with_prefix(
                    &args.query,
                    Some(prefix),
                    args.include_calls,
                    MAX_RECALL_CANDIDATES,
                    None,
                    None,
                )?;
            }
        }
        let verify_start = Instant::now();
        let (pairs, last_examined_key, stopped_early, verified_files) =
            self.emit_verified_candidates(snap.candidates, verify_start, skipped);
        let mut outcome = VerifiedRecallOutcome {
            pairs,
            last_examined_key,
            has_unexamined: snap.more_candidates_exist || stopped_early,
            incarnation: snap.meta.incarnation,
            generation: snap.meta.generation,
            relaxed_terms: None,
            full_index_at: snap.meta.full_index_at,
            verified_files,
        };
        if outcome.pairs.is_empty() && parsed_cursor.is_none() {
            outcome = self.retry_zero_hit(cache, &args.query, Some(prefix), outcome, skipped)?;
        }
        Ok(outcome)
    }
}

fn prune_deleted_under_prefix(
    root: &RootHandle,
    cache: &mut WorktreeCache,
    prefix: &str,
    live_entries: &[(String, Option<String>)],
    ignore_cache: &mut RepoIgnoreCache,
    skipped: &mut SkippedCounts,
) -> Result<bool, DomainError> {
    let live_set: BTreeSet<&str> = live_entries.iter().map(|(p, _)| p.as_str()).collect();
    let mut clean = true;
    for (cached_path, file_gen) in cache.list_cached_path_gens()? {
        if !cached_path.starts_with(prefix) || live_set.contains(cached_path.as_str()) {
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
