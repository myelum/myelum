//! Source/FS/read-only-L2 collectors for D923 `engram impact --blast`.
//!
//! Strictly read-only: opens `cache.db` with coordinated `SQLITE_OPEN_READ_ONLY` while failing
//! closed on missing WAL sidecars without creating them, excludes target self-calls in SQL, and
//! evaluates target freshness independently from cross-file caller validation limits.

use std::time::Instant;

use crate::contract::{
    CallerCoverage, ImpactCacheStatus, ImpactCaller, ImpactRankedPath, ImpactSymbol,
    TargetFreshness,
};
use crate::core::freshness::{
    CachedTargetMeta, CallerCoverageSignals, classify_caller_coverage, classify_target_freshness,
    project_legacy_cache_status,
};
use crate::core::impact_blast::{
    MAX_BLAST_CALLERS, RawSymbol, caller_query_names, rank_blast_callers, select_blast_symbols,
};
use crate::core::impact_fusion::RRF_INPUT_CAP;
use crate::core::impact_heat::{CompactFileGraph, WeightedCoChange};
use crate::core::impact_tests_cfg::{count_distinct_callers, rank_symbol_scoped_callers};
use crate::source::SourceEngine;
use crate::source::git::hash_working_blob;
use crate::source::impact_callers::CallerValidator;
pub use crate::source::impact_git::{
    CoChangeOutcome, GitCoChangeHandle, empty_co_changed, empty_history_co_changed,
    empty_weighted_co_changed,
};
use crate::source::parser::PARSER_VERSION;
use crate::source::paths::read_confined_file;
use crate::store::cache::{CacheOpenResult, WorktreeCache};

/// Max symbols queried per target file for cross-file call sites.
const MAX_CALLER_QUERY_SYMBOLS: usize = 16;
/// Max declared symbols read per file from `cache.db` before filtering to public/top-level.
const FILE_SYMBOLS_FETCH: usize = 64;
/// Max confined stat probes performed while filtering deleted historical files per target.
const MAX_HISTORY_EXISTENCE_PROBES: usize = 64;
/// Max live co-change entries kept per target for graph injection and 2:1 history-first fusion.
const MAX_LIVE_COCHANGE_CANDIDATES: usize = 32;

/// Root-confined repository sentinel flags passed into pure gate calculation.
#[derive(Debug, Clone, Default)]
pub struct RepoGateSignals {
    pub has_no_egress_sentinel: bool,
    pub wincheck_script: Option<String>,
}

/// Live UTF-8 working file text and blob digest read once under root confinement.
#[derive(Debug, Clone)]
pub struct LiveFileBlastInfo {
    pub path_key: String,
    pub text: String,
    pub blob_id: String,
}

/// Read-only L2 cache lookup outcome for one target path.
#[derive(Debug, Clone)]
pub struct CacheFileBlast {
    pub cache_status: ImpactCacheStatus,
    pub target_freshness: TargetFreshness,
    pub caller_coverage: Option<CallerCoverage>,
    pub symbols: Vec<ImpactSymbol>,
    pub callers: Vec<ImpactCaller>,
}

impl SourceEngine {
    /// Probes root-confined repository sentinel files used by deterministic gate recipes.
    #[must_use]
    pub fn repo_gate_signals(&self) -> RepoGateSignals {
        let wincheck_script = [
            ("wincheck.sh", "./wincheck.sh"),
            ("scripts/wincheck.sh", "scripts/wincheck.sh"),
        ]
        .into_iter()
        .find(|(probe, _)| self.confined_exists(probe))
        .map(|(_, cmd)| cmd.to_owned());
        RepoGateSignals {
            has_no_egress_sentinel: myelum_core::NO_EGRESS_PATHS
                .iter()
                .any(|rel| self.confined_exists(rel)),
            wincheck_script,
        }
    }

    /// Reads one root-confined UTF-8 file and computes its working-byte blob digest.
    #[must_use]
    pub fn read_live_blast_file(&self, rel: &str) -> Option<LiveFileBlastInfo> {
        let policy = Some(self.git.common_dir.as_deref());
        let read = read_confined_file(&self.root, rel, true, policy).ok()?;
        let blob_id = hash_working_blob(self.git.blob_alg, &read.bytes);
        let text = String::from_utf8(read.bytes).ok()?;
        Some(LiveFileBlastInfo {
            path_key: read.path_key,
            text,
            blob_id,
        })
    }

    /// Opens `cache.db` strictly read-only once and extracts symbols + live-validated cross-file
    /// callers for each target path under `deadline`. Never creates, rebuilds, or mutates
    /// `cache.db` (refuses missing WAL sidecars without creating them).
    #[must_use]
    pub fn collect_cache_blast(
        &self,
        targets: &[(String, Option<&LiveFileBlastInfo>)],
        deadline: Instant,
    ) -> (Vec<CacheFileBlast>, bool) {
        let (out, _graph, incomplete) =
            self.collect_cache_blast_with_graph(targets, &[], &[], deadline);
        (out, incomplete)
    }

    /// Strictly read-only `cache.db` blast pass that also loads the bounded compact symbol/call
    /// graph once on the same open handle for Q16 directed heat-kernel ranking.
    #[must_use]
    pub fn collect_cache_blast_with_graph(
        &self,
        targets: &[(String, Option<&LiveFileBlastInfo>)],
        symbol_filters: &[Option<String>],
        extra_query_hashes: &[u64],
        deadline: Instant,
    ) -> (Vec<CacheFileBlast>, Option<CompactFileGraph>, bool) {
        let cache = match self.open_cache_read_only(deadline) {
            Ok(c) => c,
            Err((freshness, inc)) => {
                let empty = targets
                    .iter()
                    .map(|_| empty_cache_blast(freshness))
                    .collect();
                return (empty, None, inc);
            }
        };
        let mut validator = CallerValidator::new(targets);
        let mut out = Vec::with_capacity(targets.len());
        let mut incomplete = false;
        for (idx, (_, info)) in targets.iter().enumerate() {
            let sym = symbol_filters.get(idx).and_then(Option::as_deref);
            let (entry, item_inc) =
                self.collect_one_file_blast(&cache, *info, sym, &mut validator, deadline);
            incomplete |= item_inc;
            out.push(entry);
        }
        let (graph, graph_inc) =
            self.load_verified_compact_graph(&cache, targets, extra_query_hashes, deadline);
        (out, graph, incomplete || graph_inc)
    }

    /// Fast strictly read-only graph-only loader used by `impact --reverse` so candidate fault
    /// ranking avoids per-file caller validation round-trips while live-validating cached files.
    #[must_use]
    pub fn load_compact_graph_read_only(
        &self,
        live_targets: &[(String, Option<&LiveFileBlastInfo>)],
        extra_query_hashes: &[u64],
        deadline: Instant,
    ) -> (Option<CompactFileGraph>, bool) {
        match self.open_cache_read_only(deadline) {
            Ok(cache) => {
                self.load_verified_compact_graph(&cache, live_targets, extra_query_hashes, deadline)
            }
            Err((_, inc)) => (None, inc),
        }
    }

    /// Filters history-first co-change candidates down to currently existing confined regular
    /// files (up to `RRF_INPUT_CAP`), reusing verified graph membership before issuing stat probes.
    #[must_use]
    pub fn filter_existing_history(
        &self,
        graph: Option<&CompactFileGraph>,
        history: Vec<ImpactRankedPath>,
    ) -> Vec<ImpactRankedPath> {
        let mut out = Vec::with_capacity(RRF_INPUT_CAP);
        let mut probes = 0_usize;
        for entry in history {
            if out.len() >= RRF_INPUT_CAP {
                break;
            }
            if self.cochange_candidate_exists(graph, &entry.path, &mut probes) {
                out.push(entry);
            }
        }
        out
    }

    /// Filters weighted co-change entries down to currently existing confined regular files
    /// (up to `MAX_LIVE_COCHANGE_CANDIDATES`) so deleted files are not injected into diffusion.
    #[must_use]
    pub fn filter_existing_weighted(
        &self,
        graph: Option<&CompactFileGraph>,
        weighted: Vec<WeightedCoChange>,
    ) -> Vec<WeightedCoChange> {
        let mut out = Vec::with_capacity(weighted.len().min(MAX_LIVE_COCHANGE_CANDIDATES));
        let mut probes = 0_usize;
        for entry in weighted {
            if out.len() >= MAX_LIVE_COCHANGE_CANDIDATES {
                break;
            }
            if self.cochange_candidate_exists(graph, &entry.path, &mut probes) {
                out.push(entry);
            }
        }
        out
    }

    fn cochange_candidate_exists(
        &self,
        graph: Option<&CompactFileGraph>,
        path: &str,
        probes: &mut usize,
    ) -> bool {
        if graph.is_some_and(|g| g.paths.binary_search_by(|p| p.as_str().cmp(path)).is_ok()) {
            return true;
        }
        if *probes >= MAX_HISTORY_EXISTENCE_PROBES {
            return false;
        }
        *probes += 1;
        self.confined_exists(path)
    }

    fn open_cache_read_only(
        &self,
        deadline: Instant,
    ) -> Result<WorktreeCache, (TargetFreshness, bool)> {
        match WorktreeCache::open_strict_read_only_until(
            &self.cache_db_path,
            &self.project_id,
            &self.root_id,
            Some(deadline),
        ) {
            Ok(CacheOpenResult::Ready(c)) => Ok(c),
            Ok(CacheOpenResult::NeedsRebuild) => Err((TargetFreshness::Missing, false)),
            Ok(CacheOpenResult::Busy | CacheOpenResult::Unreadable(_)) | Err(_) => {
                Err((TargetFreshness::Unreadable, true))
            }
        }
    }

    fn collect_one_file_blast(
        &self,
        cache: &WorktreeCache,
        info: Option<&LiveFileBlastInfo>,
        symbol_filter: Option<&str>,
        validator: &mut CallerValidator,
        deadline: Instant,
    ) -> (CacheFileBlast, bool) {
        let Some(live) = info else {
            return (empty_cache_blast(TargetFreshness::Unreadable), false);
        };
        let symbols = match load_fresh_target_symbols(cache, live) {
            Ok(syms) => syms,
            Err((freshness, inc)) => return (empty_cache_blast(freshness), inc),
        };
        let query_names = match symbol_filter {
            Some(sym) => vec![sym.to_owned()],
            None => caller_query_names(&symbols, MAX_CALLER_QUERY_SYMBOLS),
        };
        let exclude = if symbol_filter.is_some() {
            ""
        } else {
            live.path_key.as_str()
        };
        let outcome =
            self.fetch_verified_callers(cache, exclude, &query_names, validator, deadline);
        let distinct_verified = count_distinct_callers(&outcome.raw_callers);
        let display_capped = distinct_verified > MAX_BLAST_CALLERS;
        let caller_coverage = classify_caller_coverage(CallerCoverageSignals {
            had_query_error: outcome.had_query_error,
            hit_deadline: outcome.hit_deadline,
            hit_validation_limit: outcome.hit_validation_limit,
            per_symbol_capped: outcome.per_symbol_capped,
            display_capped,
        });
        let truncated = outcome.is_incomplete() || display_capped;
        let cache_status = project_legacy_cache_status(
            TargetFreshness::Fresh,
            Some(caller_coverage),
            outcome.had_stale_caller,
        );
        let callers = match symbol_filter {
            Some(sym) => rank_symbol_scoped_callers(
                &live.path_key,
                sym,
                Some(&live.text),
                outcome.raw_callers,
            ),
            None => rank_blast_callers(&live.path_key, outcome.raw_callers),
        };
        (
            CacheFileBlast {
                cache_status,
                target_freshness: TargetFreshness::Fresh,
                caller_coverage: Some(caller_coverage),
                symbols,
                callers,
            },
            truncated,
        )
    }
}

fn load_fresh_target_symbols(
    cache: &WorktreeCache,
    live: &LiveFileBlastInfo,
) -> Result<Vec<ImpactSymbol>, (TargetFreshness, bool)> {
    let cached_row = cache
        .get_file(&live.path_key)
        .map_err(|_| (TargetFreshness::Unreadable, true))?;
    let target_freshness = classify_target_freshness(
        cached_row.as_ref().map(|r| CachedTargetMeta {
            blob_id: &r.blob_id,
            parser_version: r.parser_version,
            state: &r.state,
        }),
        &live.blob_id,
        PARSER_VERSION,
    );
    if target_freshness != TargetFreshness::Fresh {
        return Err((target_freshness, false));
    }
    let rows = match cache.list_file_symbols(
        &live.path_key,
        &live.blob_id,
        PARSER_VERSION,
        FILE_SYMBOLS_FETCH,
    ) {
        Ok(Some(rows)) => rows,
        Ok(None) => return Err((TargetFreshness::Missing, true)),
        Err(_) => return Err((TargetFreshness::Unreadable, true)),
    };
    let raw_syms: Vec<RawSymbol> = rows
        .into_iter()
        .map(|r| RawSymbol {
            name: r.name,
            kind: r.kind,
            signature: r.signature,
            first_line: r.first_line,
            enclosing_symbol: r.enclosing_symbol,
        })
        .collect();
    Ok(select_blast_symbols(&raw_syms))
}

fn empty_cache_blast(target_freshness: TargetFreshness) -> CacheFileBlast {
    CacheFileBlast {
        cache_status: project_legacy_cache_status(target_freshness, None, false),
        target_freshness,
        caller_coverage: None,
        symbols: Vec::new(),
        callers: Vec::new(),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test verifying deadline-bounded close-lock contention in collect_cache_blast"
)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::time::Duration;

    use crate::store::ledger::LedgerStore;
    use crate::store::{
        build_project_paths, compute_project_key, compute_root_id, path_fs_identity,
    };

    #[test]
    fn same_length_edit_is_distinct_from_expired_caller_verification()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::contract::SkippedCounts;
        use crate::source::discovery::{RefreshTarget, refresh_single_file};

        let tmp = tempfile::TempDir::new()?;
        let root = tmp.path().join("repo");
        fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        let file = "same_size.rs";
        let before = "pub fn alpha() -> u32 { 100 }\n";
        let after = "pub fn bravo() -> u32 { 200 }\n";
        assert_eq!(before.len(), after.len());
        fs::write(root.join(file), before)?;
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &root),
            compute_root_id(&root),
            root.clone(),
        );
        let now = 1_795_700_000;
        let (project_id, _, _) = LedgerStore::init_or_register_root(&paths, now)
            .map_err(|e| format!("init_or_register_root failed: {e:?}"))?;
        let engine = SourceEngine::new(
            root.clone(),
            paths.cache_db.clone(),
            project_id.clone(),
            paths.root_id.clone(),
            path_fs_identity(&root).map_err(|e| format!("path_fs_identity failed: {e:?}"))?,
        )
        .map_err(|e| format!("SourceEngine::new failed: {e:?}"))?;
        let CacheOpenResult::Ready(mut cache) =
            WorktreeCache::open_or_rebuild_quiesced(&paths.cache_db, &project_id, &paths.root_id)
                .map_err(|e| format!("open_or_rebuild_quiesced failed: {e:?}"))?
        else {
            return Err("expected ready cache".into());
        };
        refresh_single_file(
            &engine.root,
            &engine.git,
            &mut cache,
            RefreshTarget {
                rel_path: file,
                index_oid: None,
                now_secs: now,
            },
            &mut SkippedCounts::default(),
        )
        .map_err(|e| format!("refresh_single_file failed: {e:?}"))?;
        // Pin the cache handle. Exercise the caller deadline without sleeping,
        // lock contention, a Git process, or depending on scheduler timing.
        let inspect = |deadline| -> Result<_, &'static str> {
            let live = engine
                .read_live_blast_file(file)
                .ok_or("expected live blast file")?;
            let targets = [(file.to_string(), Some(&live))];
            let mut validator = CallerValidator::new(&targets);
            Ok(engine.collect_one_file_blast(&cache, Some(&live), None, &mut validator, deadline))
        };
        let (fresh, incomplete) = inspect(Instant::now() + Duration::from_secs(30))?;
        assert!(!incomplete);
        assert_eq!(fresh.target_freshness, TargetFreshness::Fresh);
        assert_eq!(fresh.caller_coverage, Some(CallerCoverage::Complete));
        assert_eq!(fresh.cache_status, ImpactCacheStatus::Fresh);

        let (late, incomplete) = inspect(Instant::now())?;
        assert!(incomplete);
        assert_eq!(late.target_freshness, TargetFreshness::Fresh);
        assert_eq!(late.caller_coverage, Some(CallerCoverage::DeadlineReached));
        assert_eq!(late.cache_status, ImpactCacheStatus::Stale);

        fs::write(root.join(file), after)?;
        let (stale, _) = inspect(Instant::now() + Duration::from_secs(30))?;
        assert_eq!(stale.target_freshness, TargetFreshness::Stale);
        assert_eq!(stale.cache_status, ImpactCacheStatus::Stale);
        assert_eq!(stale.caller_coverage, None);
        Ok(())
    }

    #[test]
    fn collect_cache_blast_degrades_within_deadline_when_close_lock_contended() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        let data = tmp.path().join("data");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn alpha() {}\n").unwrap();
        let root_canon = fs::canonicalize(&root).unwrap();
        let fs_id = path_fs_identity(&root_canon).unwrap();
        let project_key = compute_project_key(None, &root_canon);
        let root_id = compute_root_id(&root_canon);
        let paths = build_project_paths(data, project_key, root_id.clone(), root_canon.clone());
        let (project_id, _head, _created) =
            LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
        let init_cache =
            WorktreeCache::open_or_rebuild_quiesced(&paths.cache_db, &project_id, &root_id)
                .unwrap();
        drop(init_cache);

        let close_lock_path = {
            let mut os = paths.cache_db.as_os_str().to_os_string();
            os.push(".close.lock");
            std::path::PathBuf::from(os)
        };
        let held_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&close_lock_path)
            .unwrap();
        held_lock.lock().unwrap();

        let engine = SourceEngine::new(
            root_canon,
            paths.cache_db.clone(),
            project_id,
            root_id,
            fs_id,
        )
        .unwrap();
        let live = engine.read_live_blast_file("src/lib.rs");
        let targets = vec![("src/lib.rs".to_owned(), live.as_ref())];

        let t0 = Instant::now();
        let (results, truncated) =
            engine.collect_cache_blast(&targets, Instant::now() + Duration::from_millis(25));
        let elapsed = t0.elapsed();
        drop(held_lock);

        assert!(
            truncated,
            "contended cache.db.close.lock must mark blast result truncated"
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].cache_status, ImpactCacheStatus::Stale);
        assert_eq!(results[0].target_freshness, TargetFreshness::Unreadable);
        assert!(
            elapsed < Duration::from_millis(250),
            "collect_cache_blast blocked past service deadline ({elapsed:?})"
        );
    }

    #[test]
    fn load_compact_graph_read_only_marks_incomplete_when_deadline_expired() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        let data = tmp.path().join("data");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn alpha() {}\n").unwrap();
        let root_canon = fs::canonicalize(&root).unwrap();
        let fs_id = path_fs_identity(&root_canon).unwrap();
        let project_key = compute_project_key(None, &root_canon);
        let root_id = compute_root_id(&root_canon);
        let paths = build_project_paths(data, project_key, root_id.clone(), root_canon.clone());
        let (project_id, _head, _created) =
            LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
        drop(
            WorktreeCache::open_or_rebuild_quiesced(&paths.cache_db, &project_id, &root_id)
                .unwrap(),
        );

        let engine =
            SourceEngine::new(root_canon, paths.cache_db, project_id, root_id, fs_id).unwrap();
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        let cache = match WorktreeCache::open_strict_read_only_until(
            &engine.cache_db_path,
            &engine.project_id,
            &engine.root_id,
            None,
        )
        .unwrap()
        {
            CacheOpenResult::Ready(c) => c,
            _ => panic!("expected ready cache"),
        };
        let (graph, incomplete) = engine.load_verified_compact_graph(&cache, &[], &[], expired);
        assert!(graph.is_none(), "expired deadline must skip loading graph");
        assert!(
            incomplete,
            "expired deadline on ready cache must mark result incomplete"
        );
    }

    #[test]
    fn repo_gate_signals_detects_both_engram_and_myelum_no_egress_sentinels()
    -> Result<(), Box<dyn std::error::Error>> {
        for rel in myelum_core::NO_EGRESS_PATHS {
            let tmp = tempfile::TempDir::new()?;
            let root = tmp.path().join("repo");
            let data = tmp.path().join("data");
            fs::create_dir_all(&root)?;
            let root_canon = fs::canonicalize(&root)?;
            let fs_id = path_fs_identity(&root_canon)?;
            let project_key = compute_project_key(None, &root_canon);
            let root_id = compute_root_id(&root_canon);
            let paths = build_project_paths(data, project_key, root_id.clone(), root_canon.clone());
            let (project_id, _head, _created) =
                LedgerStore::init_or_register_root(&paths, 1_795_700_000)?;
            let engine = SourceEngine::new(
                root_canon.clone(),
                paths.cache_db,
                project_id,
                root_id,
                fs_id,
            )?;
            assert!(!engine.repo_gate_signals().has_no_egress_sentinel);

            let sentinel = root_canon.join(rel);
            if let Some(parent) = sentinel.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&sentinel, "offline\n")?;
            assert!(
                engine.repo_gate_signals().has_no_egress_sentinel,
                "repo_gate_signals must detect {rel}"
            );
        }
        Ok(())
    }
}
