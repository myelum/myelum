//! Exhaustive worktree `index` execution: explicit single-path refresh, paged discovery sweep,
//! full `--all` sweep, safe non-racy stat + Git OID fast-skip, batched SQLite publication, and
//! reuse of live enumeration for deleted-path pruning (`ARCHITECTURE.md:150, 159`).

use std::collections::{BTreeMap, BTreeSet};

use myelum_core::language::{
    PathLanguage, SUPPORTED_LANGUAGE_IDS, classify_path, format_unsupported_counts,
};

use crate::contract::{
    DomainError, EffectiveBudget, ErrorCode, IndexArgs, IndexData, SkippedCounts,
};
use crate::source::cursors::{build_index_cursor, encode_fixed_envelope, validate_index_cursor};
use crate::source::discovery::{
    RefreshOutcome, RefreshTarget, enumerate_eligible_files_with_cache, refresh_single_file,
};
use crate::source::git::compute_worktree_baseline;
pub use crate::source::index_batch::can_stat_skip_bulk_file;
use crate::source::index_batch::{apply_prepared_items, prepare_batch};
use crate::source::paths::{
    FileSkipReason, IgnoreDecision, RepoIgnoreCache, RootHandle, is_excluded_relative_path,
    is_ignored_by_repo_policy, stat_confined_regular_file,
};
use crate::source::{INDEX_PAGE_SIZE, SourceEngine};
use crate::store::cache::WorktreeCache;

/// Bounded batch size for `index --all` so medium repos commit in one transaction while giant
/// repos keep peak parsed-AST RAM and disk-cap checks bounded.
const FULL_SWEEP_BATCH_SIZE: usize = 512;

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
        let (outcome, indexed_files) =
            match refresh_single_file(&self.root, &self.git, &mut cache, target, skipped) {
                Ok(v) => (v, cache.indexed_file_count()?),
                Err(e) if e.code == ErrorCode::Corrupt => {
                    drop(cache);
                    let mut rebuilt = self.rebuild_corrupt_writable_cache()?;
                    let v = refresh_single_file(
                        &self.root,
                        &self.git,
                        &mut rebuilt,
                        RefreshTarget {
                            rel_path,
                            index_oid: None,
                            now_secs,
                        },
                        skipped,
                    )?;
                    (v, rebuilt.indexed_file_count()?)
                }
                Err(e) => return Err(e),
            };
        let indexed = u32::from(matches!(outcome, RefreshOutcome::Published(_)));
        let unsupported_languages = self.detect_single_unsupported_language(rel_path);
        let diagnostic = build_index_diagnostic(1, indexed_files, &unsupported_languages);
        encode_fixed_envelope(
            &IndexData {
                checked: 1,
                indexed,
                indexed_files,
                skipped: skipped.clone(),
                next_cursor: None,
                unsupported_languages,
                diagnostic,
            },
            false,
            budget,
        )
    }

    fn detect_single_unsupported_language(&self, rel_path: &str) -> BTreeMap<String, u32> {
        let mut unsupported = BTreeMap::new();
        if let PathLanguage::Unsupported(lang) = classify_path(rel_path)
            && !is_excluded_relative_path(rel_path)
            && !is_ignored_by_repo_policy(
                self.root.path(),
                self.git.common_dir.as_deref(),
                rel_path,
            )
            && stat_confined_regular_file(&self.root, rel_path).is_ok()
        {
            unsupported.insert(lang.to_owned(), 1);
        }
        unsupported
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
        let indexed_files = cache.indexed_file_count()?;
        let unsupported_languages = enumerated.unsupported_languages;
        let diagnostic = build_index_diagnostic(checked, indexed_files, &unsupported_languages);
        encode_fixed_envelope(
            &IndexData {
                checked,
                indexed,
                indexed_files,
                skipped,
                next_cursor: None,
                unsupported_languages,
                diagnostic,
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

        let indexed_files = cache.indexed_file_count()?;
        let unsupported_languages = enumerated.unsupported_languages;
        let diagnostic = build_index_diagnostic(checked, indexed_files, &unsupported_languages);
        let next_cursor = has_more
            .then(|| build_index_cursor(meta.incarnation, &last_path))
            .transpose()?;
        encode_fixed_envelope(
            &IndexData {
                checked,
                indexed,
                indexed_files,
                skipped,
                next_cursor,
                unsupported_languages,
                diagnostic,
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

        let prepared = prepare_batch(
            &self.root,
            &self.git,
            page,
            &existing_map,
            now_secs,
            ignore_cache,
        );

        let mut pending = Vec::with_capacity(page.len());
        apply_prepared_items(prepared, cache, skipped, &mut pending)?;

        let outcome = cache.publish_file_symbols_batch(&pending)?;
        skipped.busy = skipped.busy.saturating_add(outcome.busy_or_raced);
        Ok((checked, outcome.published, last_path))
    }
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
    };
    let _ = encode_fixed_envelope(
        &IndexData {
            checked: worst_count,
            indexed: worst_count,
            indexed_files: u64::from(worst_count),
            skipped: worst_skips,
            next_cursor: paged.then(|| "X".repeat(384)),
            unsupported_languages: BTreeMap::new(),
            diagnostic: None,
        },
        paged,
        budget,
    )?;
    Ok(())
}

fn build_index_diagnostic(
    checked: u32,
    indexed_files: u64,
    unsupported_languages: &BTreeMap<String, u32>,
) -> Option<String> {
    if checked == 0 && indexed_files == 0 {
        let supported = SUPPORTED_LANGUAGE_IDS.join(", ");
        if unsupported_languages.is_empty() {
            return Some(format!(
                "0 supported source files found (no indexable source files detected). Supported: {supported}"
            ));
        }
        return Some(format!(
            "0 supported source files found; detected unsupported languages: {}. Supported: {supported}",
            format_unsupported_counts(unsupported_languages)
        ));
    }
    if !unsupported_languages.is_empty() {
        return Some(format!(
            "skipped unsupported languages: {}",
            format_unsupported_counts(unsupported_languages)
        ));
    }
    None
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
