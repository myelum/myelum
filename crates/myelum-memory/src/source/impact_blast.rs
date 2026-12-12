//! Source/FS/read-only-L2 collectors for D923 `engram impact --blast`.
//!
//! Strictly read-only: opens `cache.db` with coordinated `SQLITE_OPEN_READ_ONLY` while failing
//! closed on missing WAL sidecars without creating them, excludes target self-calls in SQL, and
//! live-validates every cross-file caller against its cached blob and parser version.

use std::collections::BTreeMap;
use std::time::Instant;

use crate::contract::{ImpactCacheStatus, ImpactCaller, ImpactSymbol};
use crate::core::impact_blast::{
    MAX_BLAST_CALLERS, RawCaller, RawSymbol, caller_query_names, rank_blast_callers,
    select_blast_symbols,
};
use crate::core::impact_heat::CompactFileGraph;
use crate::core::impact_tests_cfg::{count_distinct_callers, rank_symbol_scoped_callers};
use crate::source::cursors::{fast_stat_matches, verify_live_blob};
use crate::source::git::hash_working_blob;
pub use crate::source::impact_git::{
    GitCoChangeHandle, empty_co_changed, empty_weighted_co_changed,
};
use crate::source::parser::PARSER_VERSION;
use crate::source::paths::read_confined_file;
use crate::source::{MAX_FILE_VALIDATIONS_PER_PAGE, SourceEngine};
use crate::store::cache::{CacheOpenResult, CachedSymbolRow, WorktreeCache};

/// Max symbols queried per target file for cross-file call sites.
const MAX_CALLER_QUERY_SYMBOLS: usize = 16;
/// Max declared symbols read per file from `cache.db` before filtering to public/top-level.
const FILE_SYMBOLS_FETCH: usize = 64;
/// Bounded cross-file call-site cap per queried symbol name (fetched as `+ 1` to detect truncation).
const CALLERS_PER_SYMBOL_FETCH: usize = 16;
/// Row bounds when loading the repo-wide file/symbol/call graph from `cache.db`.
const MAX_GRAPH_FILES: usize = 4_096;
const MAX_GRAPH_DECLS: usize = 65_536;
const MAX_GRAPH_CALLS: usize = 131_072;
/// Bounded live-blob fallback reads when a non-target file's stat differs from `cache.db`.
const MAX_GRAPH_BLOB_FALLBACKS: usize = 64;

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
    pub symbols: Vec<ImpactSymbol>,
    pub callers: Vec<ImpactCaller>,
}

/// Shared per-request call-site query cache and live-validation state for cross-file callers.
struct CallerValidator {
    call_cache: BTreeMap<(String, String), Option<Vec<CachedSymbolRow>>>,
    live_blobs: BTreeMap<String, Option<String>>,
    validated_files: usize,
}

impl CallerValidator {
    fn new(targets: &[(String, Option<&LiveFileBlastInfo>)]) -> Self {
        let live_blobs = targets
            .iter()
            .filter_map(|(_, info)| {
                info.map(|live| (live.path_key.clone(), Some(live.blob_id.clone())))
            })
            .collect();
        Self {
            call_cache: BTreeMap::new(),
            live_blobs,
            validated_files: 0,
        }
    }

    fn cached_sites(
        &mut self,
        cache: &WorktreeCache,
        sym_name: &str,
        exclude_path: &str,
    ) -> Option<&[CachedSymbolRow]> {
        let key = (sym_name.to_owned(), exclude_path.to_owned());
        let cap = CALLERS_PER_SYMBOL_FETCH + 1;
        self.call_cache
            .entry(key)
            .or_insert_with(|| {
                if exclude_path.is_empty() {
                    cache.graph_call_sites(sym_name, cap).ok()
                } else {
                    cache
                        .graph_call_sites_excluding(sym_name, exclude_path, cap)
                        .ok()
                }
            })
            .as_deref()
    }

    /// True iff `site` matches the current parser version and the live working file's blob digest.
    fn verify(&mut self, engine: &SourceEngine, site: &CachedSymbolRow) -> bool {
        if site.parser_version != PARSER_VERSION {
            return false;
        }
        if !self.live_blobs.contains_key(&site.path_key) {
            if self.validated_files >= MAX_FILE_VALIDATIONS_PER_PAGE {
                return false;
            }
            self.validated_files += 1;
            let blob = verify_live_blob(&engine.root, &engine.git, &site.path_key).ok();
            self.live_blobs.insert(site.path_key.clone(), blob);
        }
        self.live_blobs
            .get(&site.path_key)
            .and_then(Option::as_deref)
            == Some(site.blob_id.as_str())
    }
}

struct CallerFetchOutcome {
    raw_callers: Vec<RawCaller>,
    degraded: bool,
    capped: bool,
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
            Err((status, inc)) => {
                let empty = targets.iter().map(|_| empty_cache_blast(status)).collect();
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

    fn open_cache_read_only(
        &self,
        deadline: Instant,
    ) -> Result<WorktreeCache, (ImpactCacheStatus, bool)> {
        match WorktreeCache::open_strict_read_only_until(
            &self.cache_db_path,
            &self.project_id,
            &self.root_id,
            Some(deadline),
        ) {
            Ok(CacheOpenResult::Ready(c)) => Ok(c),
            Ok(CacheOpenResult::NeedsRebuild) => Err((ImpactCacheStatus::Missing, false)),
            Ok(CacheOpenResult::Busy | CacheOpenResult::Unreadable(_)) | Err(_) => {
                Err((ImpactCacheStatus::Stale, true))
            }
        }
    }

    fn load_verified_compact_graph(
        &self,
        cache: &WorktreeCache,
        live_targets: &[(String, Option<&LiveFileBlastInfo>)],
        extra_query_hashes: &[u64],
        deadline: Instant,
    ) -> (Option<CompactFileGraph>, bool) {
        if Instant::now() >= deadline {
            return (None, true);
        }
        let live_blobs: BTreeMap<&str, Option<&str>> = live_targets
            .iter()
            .map(|(p, info)| (p.as_str(), info.map(|i| i.blob_id.as_str())))
            .collect();
        let (mut blob_fallbacks, mut deadline_hit) = (0_usize, false);
        let loaded = cache.load_compact_file_graph(
            extra_query_hashes,
            MAX_GRAPH_FILES,
            MAX_GRAPH_DECLS,
            MAX_GRAPH_CALLS,
            |meta| {
                if deadline_hit || Instant::now() >= deadline {
                    deadline_hit = true;
                    return false;
                }
                if meta.state != "ok" || meta.parser_version != PARSER_VERSION {
                    return false;
                }
                if let Some(live) = live_blobs.get(meta.path_key) {
                    return *live == Some(meta.blob_id);
                }
                if fast_stat_matches(&self.root, meta) {
                    return true;
                }
                if blob_fallbacks >= MAX_GRAPH_BLOB_FALLBACKS {
                    return false;
                }
                blob_fallbacks += 1;
                verify_live_blob(&self.root, &self.git, meta.path_key)
                    .ok()
                    .as_deref()
                    == Some(meta.blob_id)
            },
        );
        match loaded {
            Ok(res) => (Some(res.graph), res.truncated || deadline_hit),
            Err(_) => (None, true),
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
            return (empty_cache_blast(ImpactCacheStatus::Stale), false);
        };
        let rows = match cache.list_file_symbols(
            &live.path_key,
            &live.blob_id,
            PARSER_VERSION,
            FILE_SYMBOLS_FETCH,
        ) {
            Ok(Some(rows)) => rows,
            Ok(None) => return (empty_cache_blast(ImpactCacheStatus::Stale), false),
            Err(_) => return (empty_cache_blast(ImpactCacheStatus::Stale), true),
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
        let symbols = select_blast_symbols(&raw_syms);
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
        let callers = match symbol_filter {
            Some(sym) => rank_symbol_scoped_callers(
                &live.path_key,
                sym,
                Some(&live.text),
                outcome.raw_callers,
            ),
            None => rank_blast_callers(&live.path_key, outcome.raw_callers),
        };
        let truncated = outcome.degraded || outcome.capped || distinct_verified > MAX_BLAST_CALLERS;
        let cache_status = if outcome.degraded {
            ImpactCacheStatus::Stale
        } else {
            ImpactCacheStatus::Fresh
        };
        (
            CacheFileBlast {
                cache_status,
                symbols,
                callers,
            },
            truncated,
        )
    }

    fn fetch_verified_callers(
        &self,
        cache: &WorktreeCache,
        target_path_key: &str,
        query_names: &[String],
        validator: &mut CallerValidator,
        deadline: Instant,
    ) -> CallerFetchOutcome {
        let mut raw_callers = Vec::new();
        let mut degraded = false;
        let mut capped = false;
        for sym_name in query_names {
            if Instant::now() >= deadline {
                degraded = true;
                break;
            }
            let Some(sites) = validator
                .cached_sites(cache, sym_name, target_path_key)
                .map(<[CachedSymbolRow]>::to_vec)
            else {
                degraded = true;
                continue;
            };
            capped |= sites.len() > CALLERS_PER_SYMBOL_FETCH;
            let bounded = &sites[..sites.len().min(CALLERS_PER_SYMBOL_FETCH)];
            let (hit_deadline, had_stale) =
                self.append_verified_sites(bounded, validator, deadline, &mut raw_callers);
            degraded |= had_stale || hit_deadline;
            if hit_deadline {
                break;
            }
        }
        CallerFetchOutcome {
            raw_callers,
            degraded,
            capped,
        }
    }

    fn append_verified_sites(
        &self,
        sites: &[CachedSymbolRow],
        validator: &mut CallerValidator,
        deadline: Instant,
        out: &mut Vec<RawCaller>,
    ) -> (bool, bool) {
        let mut had_stale = false;
        for site in sites {
            if Instant::now() >= deadline {
                return (true, had_stale);
            }
            if validator.verify(self, site) {
                out.push(RawCaller {
                    path: site.path_key.clone(),
                    symbol: site.name.clone(),
                    enclosing_symbol: site.enclosing_symbol.clone(),
                    line: site.first_line,
                });
            } else {
                had_stale = true;
            }
        }
        (false, had_stale)
    }
}

fn empty_cache_blast(status: ImpactCacheStatus) -> CacheFileBlast {
    CacheFileBlast {
        cache_status: status,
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
    fn repo_gate_signals_detects_both_engram_and_myelum_no_egress_sentinels() {
        for rel in myelum_core::NO_EGRESS_PATHS {
            let tmp = tempfile::TempDir::new().unwrap();
            let root = tmp.path().join("repo");
            let data = tmp.path().join("data");
            fs::create_dir_all(&root).unwrap();
            let root_canon = fs::canonicalize(&root).unwrap();
            let fs_id = path_fs_identity(&root_canon).unwrap();
            let project_key = compute_project_key(None, &root_canon);
            let root_id = compute_root_id(&root_canon);
            let paths = build_project_paths(data, project_key, root_id.clone(), root_canon.clone());
            let (project_id, _head, _created) =
                LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
            let engine = SourceEngine::new(
                root_canon.clone(),
                paths.cache_db,
                project_id,
                root_id,
                fs_id,
            )
            .unwrap();
            assert!(!engine.repo_gate_signals().has_no_egress_sentinel);

            let sentinel = root_canon.join(rel);
            fs::create_dir_all(sentinel.parent().unwrap()).unwrap();
            fs::write(&sentinel, "offline\n").unwrap();
            assert!(
                engine.repo_gate_signals().has_no_egress_sentinel,
                "repo_gate_signals must detect {rel}"
            );
        }
    }
}
