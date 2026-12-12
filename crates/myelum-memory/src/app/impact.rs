//! Application dispatch for `impact` (v1.6 RT8 + v1.8 D923 `--blast` radar).

use std::sync::Arc;
use std::time::{Duration, Instant};

use myelum_core::HostTarget;

use crate::app::match_op::Probes;
use crate::app::{AppDispatcher, Capabilities, Clock};
use crate::contract::{
    DomainError, EffectiveBudget, ImpactArgs, ImpactData, ImpactItem, ImpactRankedPath,
};
use crate::core::heat::floor_to_minute_secs;
use crate::core::impact_blast::{
    GateContext, compute_gates, compute_line_budget, pack_impact_envelope, rank_blast_memories,
};
use crate::core::impact_fault::{
    CandidateLiveText, ReverseFaultInput, compute_reverse_fault_candidates,
};
use crate::core::impact_fusion::build_blast_rankings;
use crate::core::impact_heat::{WeightedCoChange, compute_ranked_blast, fnv1a64};
use crate::core::impact_tests_cfg::{
    compute_impact_cfg_gates, parse_impact_target_spec, symbol_leaf_name, synthesize_targeted_tests,
};
use crate::source::impact_blast::{
    LiveFileBlastInfo, empty_co_changed, empty_history_co_changed, empty_weighted_co_changed,
};
use crate::source::{L2_SERVICE_DEADLINE, SourceEngine};
use crate::store::ProjectPaths;
use crate::store::ledger::LedgerStore;
use crate::store::ledger_sets::StoredMemoryRev;

/// Bounded wall-clock deadline for forced-`quick_check` strict read-only opens (`myelum doctor`).
const DOCTOR_RO_OPEN_DEADLINE: Duration = Duration::from_millis(1000);
/// Bounded wall-clock deadline for gated interactive strict read-only opens (`impact --blast`,
/// `context`), matching `sqlite_deadline::bounded_busy_timeout` (250 ms) so loaded CI runners
/// do not fail cold SQLite opens at 50 ms while contended close-lock waits stay tightly bounded.
const INTERACTIVE_RO_OPEN_DEADLINE: Duration = Duration::from_millis(250);

impl AppDispatcher {
    /// Strictly zero-write dispatcher open for `impact --blast`: opens `engram.db` read-only
    /// without creating missing WAL sidecars and sets `Capabilities::read_only()`.
    ///
    /// It always runs the real `PRAGMA quick_check` (`myelum doctor` relies on that);
    /// [`Self::open_strict_read_only_gated`] is the hot-path variant.
    pub fn open_strict_read_only(
        paths: ProjectPaths,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, DomainError> {
        Self::open_strict_with(
            paths,
            clock,
            DOCTOR_RO_OPEN_DEADLINE,
            LedgerStore::open_strict_read_only_until,
        )
    }

    /// [`Self::open_strict_read_only`] that skips `PRAGMA quick_check` when the ledger's change
    /// stamp still vouches for the files. It only reads the stamp, so it stays zero-write.
    pub fn open_strict_read_only_gated(
        paths: ProjectPaths,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, DomainError> {
        Self::open_strict_with(
            paths,
            clock,
            INTERACTIVE_RO_OPEN_DEADLINE,
            LedgerStore::open_strict_read_only_gated_until,
        )
    }

    fn open_strict_with(
        paths: ProjectPaths,
        clock: Arc<dyn Clock>,
        open_budget: Duration,
        open_ledger: fn(ProjectPaths, Option<Instant>) -> Result<LedgerStore, DomainError>,
    ) -> Result<Self, DomainError> {
        let deadline = Instant::now() + open_budget;
        let ledger = open_ledger(paths.clone(), Some(deadline))?;
        let mut source = SourceEngine::new(
            paths.root_path.clone(),
            paths.cache_db.clone(),
            ledger.project_id().to_owned(),
            paths.root_id.clone(),
            ledger.root_fs_identity().to_owned(),
        )?;
        source.set_strict_zero_write(true);
        Ok(Self {
            ledger: Some(ledger),
            source,
            paths,
            caps: Capabilities::read_only(),
            clock,
            deadline: Some(deadline),
        })
    }
    /// Handles `impact`: fixed-template test commands (default, RT4b/RT8 exact parity) or
    /// full read-only pre-flight blast-radius & gate radar when `args.blast` is true (D923).
    pub(super) fn impact_op(
        &mut self,
        args: ImpactArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        if args.reverse {
            return self.impact_reverse_fault_op(&args, budget);
        }
        if !args.blast {
            return self.source.impact(&args, budget);
        }
        self.impact_blast_op(&args, budget)
    }

    fn impact_reverse_fault_op(
        &mut self,
        args: &ImpactArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let deadline = Instant::now() + L2_SERVICE_DEADLINE;
        let mut confined_paths = Vec::with_capacity(args.paths.len());
        let mut unknown = Vec::new();
        for path in &args.paths {
            if self.source.path_chain_confined(path) {
                confined_paths.push(path.clone());
            } else {
                unknown.push(path.clone());
            }
        }
        let git_handle = self.source.start_co_changed(&confined_paths);
        let extra_hashes: Vec<u64> = args
            .error_symbols
            .iter()
            .filter(|s| s.len() >= 2)
            .map(|s| fnv1a64(s.as_bytes()))
            .collect();
        let live_files: Vec<Option<LiveFileBlastInfo>> = confined_paths
            .iter()
            .map(|p| self.source.read_live_blast_file(p))
            .collect();
        let live_targets: Vec<(String, Option<&LiveFileBlastInfo>)> = confined_paths
            .iter()
            .zip(live_files.iter())
            .map(|(p, live)| (p.clone(), live.as_ref()))
            .collect();
        let (graph_input, cache_incomplete) =
            self.source
                .load_compact_graph_read_only(&live_targets, &extra_hashes, deadline);
        let (weighted_co_map, git_timed_out) = match git_handle {
            Some(handle) => {
                let out = handle.finish_with_weights(&confined_paths, deadline);
                (out.weighted, out.truncated)
            }
            None => (empty_weighted_co_changed(&confined_paths), false),
        };
        let live_texts: Vec<CandidateLiveText<'_>> = confined_paths
            .iter()
            .zip(live_files.iter())
            .filter_map(|(path, live)| {
                live.as_ref().map(|info| CandidateLiveText {
                    path: path.as_str(),
                    text: info.text.as_str(),
                })
            })
            .collect();
        let ranked = compute_reverse_fault_candidates(&ReverseFaultInput {
            candidates: &confined_paths,
            error_symbols: &args.error_symbols,
            graph: graph_input.as_ref(),
            co_changes: &weighted_co_map,
            live_texts: &live_texts,
        });
        let truncated = cache_incomplete || git_timed_out;
        pack_impact_envelope(
            ImpactData {
                items: Vec::new(),
                unknown,
                root_candidates: (!ranked.is_empty()).then_some(ranked),
            },
            truncated,
            budget,
        )
    }

    fn impact_blast_op(
        &mut self,
        args: &ImpactArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let deadline = Instant::now() + L2_SERVICE_DEADLINE;
        let (mut items, symbol_filters, unknown) = self.resolve_blast_items(&args.paths);

        let confined_paths: Vec<String> = items.iter().map(|i| i.path.clone()).collect();
        // Spawn bounded read-only git log first so it overlaps local SQLite and file reads.
        let git_handle = self.source.start_co_changed(&confined_paths);
        let signals = self.source.repo_gate_signals();

        let live_files: Vec<Option<LiveFileBlastInfo>> = confined_paths
            .iter()
            .map(|p| self.source.read_live_blast_file(p))
            .collect();
        let cache_targets: Vec<(String, Option<&LiveFileBlastInfo>)> = confined_paths
            .iter()
            .zip(live_files.iter())
            .map(|(p, live)| (p.clone(), live.as_ref()))
            .collect();
        let (cache_results, graph_input, cache_incomplete) = self
            .source
            .collect_cache_blast_with_graph(&cache_targets, &symbol_filters, &[], deadline);

        let as_of_secs = floor_to_minute_secs(self.clock.now_utc_secs());
        let stored_live: Vec<StoredMemoryRev> = self
            .ledger_mut()?
            .head_live_memories(as_of_secs)?
            .into_iter()
            .map(|lm| lm.memory)
            .collect();
        let probes = Probes::with_deadline(&self.source, deadline);

        let import_couplings = collect_import_couplings(
            &self.source,
            &items,
            &live_files,
            graph_input.as_ref(),
            deadline,
        );

        let mut co_out = finish_blast_co_changes(git_handle, &confined_paths, deadline);

        for (((item, live), cache), imports) in items
            .iter_mut()
            .zip(live_files.iter())
            .zip(cache_results)
            .zip(import_couplings.iter())
        {
            let weighted_co = self.source.filter_existing_weighted(
                graph_input.as_ref(),
                co_out.weighted.remove(&item.path).unwrap_or_default(),
            );
            let history_rank = self.source.filter_existing_history(
                graph_input.as_ref(),
                co_out.history.remove(&item.path).unwrap_or_default(),
            );
            let co_changed = co_out.co_changed.remove(&item.path).unwrap_or_default();
            let mem_candidates = probes.matches(&stored_live, &item.path, as_of_secs);
            populate_blast_item(
                item,
                BlastItemInputs {
                    live: live.as_ref(),
                    cache,
                    signals: &signals,
                    graph_input: graph_input.as_ref(),
                    imports: imports.as_ref(),
                    co_changed,
                    weighted_co: &weighted_co,
                    history_rank,
                    mem_candidates,
                },
            );
        }

        let truncated = cache_incomplete || co_out.truncated || probes.skipped.get();
        pack_impact_envelope(
            ImpactData {
                items,
                unknown,
                root_candidates: None,
            },
            truncated,
            budget,
        )
    }

    fn resolve_blast_items(
        &self,
        paths: &[String],
    ) -> (Vec<ImpactItem>, Vec<Option<String>>, Vec<String>) {
        let mut items = Vec::with_capacity(paths.len());
        let mut filters = Vec::with_capacity(paths.len());
        let mut unknown = Vec::new();
        for raw in paths {
            // Literal-filename-first precedence: existing files containing `:` are not split.
            if raw.contains(':') && self.source.literal_colon_file_exists(raw) {
                unknown.push(raw.clone());
                continue;
            }
            let Ok((file_path, opt_sym)) = parse_impact_target_spec(raw) else {
                unknown.push(raw.clone());
                continue;
            };
            let sym_leaf = opt_sym.map(|s| symbol_leaf_name(s).to_owned());
            if let Some(item) = self.source.resolve_impact_item(file_path) {
                items.push(item);
                filters.push(sym_leaf);
            } else if self.source.path_chain_confined(file_path) {
                items.push(ImpactItem::basic(
                    file_path.to_owned(),
                    None,
                    None,
                    Vec::new(),
                    false,
                ));
                filters.push(sym_leaf);
            } else {
                unknown.push(raw.clone());
            }
        }
        (items, filters, unknown)
    }
}

fn finish_blast_co_changes(
    git_handle: Option<crate::source::impact_blast::GitCoChangeHandle>,
    confined_paths: &[String],
    deadline: Instant,
) -> crate::source::impact_blast::CoChangeOutcome {
    match git_handle {
        Some(handle) => handle.finish_with_weights(confined_paths, deadline),
        None => crate::source::impact_blast::CoChangeOutcome {
            co_changed: empty_co_changed(confined_paths),
            weighted: empty_weighted_co_changed(confined_paths),
            history: empty_history_co_changed(confined_paths),
            truncated: false,
        },
    }
}

fn collect_import_couplings(
    source: &SourceEngine,
    items: &[ImpactItem],
    live_files: &[Option<LiveFileBlastInfo>],
    graph_input: Option<&crate::core::impact_heat::CompactFileGraph>,
    deadline: Instant,
) -> Vec<Option<crate::core::impact_heat::SeedImportCoupling>> {
    let scan_rev = items.len() <= 2;
    items
        .iter()
        .zip(live_files.iter())
        .map(|(item, live)| {
            graph_input.map(|g| {
                source.collect_seed_import_coupling(
                    &item.path,
                    live.as_ref().map(|info| info.text.as_str()),
                    &g.paths,
                    scan_rev,
                    deadline,
                )
            })
        })
        .collect()
}

struct BlastItemInputs<'a> {
    live: Option<&'a LiveFileBlastInfo>,
    cache: crate::source::impact_blast::CacheFileBlast,
    signals: &'a crate::source::impact_blast::RepoGateSignals,
    graph_input: Option<&'a crate::core::impact_heat::CompactFileGraph>,
    imports: Option<&'a crate::core::impact_heat::SeedImportCoupling>,
    co_changed: Vec<crate::contract::ImpactCoChange>,
    weighted_co: &'a [WeightedCoChange],
    history_rank: Vec<ImpactRankedPath>,
    mem_candidates: Vec<crate::core::matching::MatchCandidate>,
}

fn populate_blast_item(item: &mut ImpactItem, inp: BlastItemInputs<'_>) {
    let line_budget = inp
        .live
        .map(|info| compute_line_budget(&item.path, &info.text));
    let gates = compute_gates(&GateContext {
        path: &item.path,
        ecosystem: item.ecosystem.as_deref(),
        commands: &item.commands,
        line_budget: line_budget.as_ref(),
        has_no_egress_sentinel: inp.signals.has_no_egress_sentinel,
        wincheck_script: inp.signals.wincheck_script.as_deref(),
    });
    let targeted_tests = synthesize_targeted_tests(
        item.manifest.as_deref(),
        item.ecosystem.as_deref(),
        &item.commands,
        &inp.cache.callers,
        &inp.co_changed,
    );
    let cfg_gates = inp.live.map_or_else(Vec::new, |info| {
        compute_impact_cfg_gates(&item.path, &info.text, HostTarget::current())
    });
    let graph_rank = if inp.graph_input.is_some() || inp.history_rank.is_empty() {
        compute_ranked_blast(&item.path, inp.graph_input, inp.weighted_co, inp.imports)
    } else {
        Vec::new()
    };
    let rankings = build_blast_rankings(&item.path, inp.history_rank, graph_rank);
    item.line_budget = line_budget;
    item.cache_status = Some(inp.cache.cache_status);
    item.target_freshness = Some(inp.cache.target_freshness);
    item.caller_coverage = inp.cache.caller_coverage;
    item.symbols = Some(inp.cache.symbols);
    item.callers = Some(inp.cache.callers);
    item.co_changed = Some(inp.co_changed);
    item.ranked_blast = (!rankings.fused.is_empty()).then_some(rankings.fused);
    item.memories = Some(rank_blast_memories(inp.mem_candidates));
    item.gates = Some(gates);
    item.targeted_tests = targeted_tests;
    item.cfg_gates = cfg_gates;
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "end-to-end impact --blast deadline contention regression test"
)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use tempfile::TempDir;

    use crate::app::{AppDispatcher, Capabilities, Clock};
    use crate::contract::decode_and_validate_request;
    use crate::store::cache::WorktreeCache;
    use crate::store::ledger::LedgerStore;
    use crate::store::{build_project_paths, compute_project_key, compute_root_id};

    const T0: i64 = 1_795_700_000;

    struct FixedClock;
    impl Clock for FixedClock {
        fn now_utc_secs(&self) -> i64 {
            T0
        }
    }

    fn dispatch(app: &mut AppDispatcher, op: &str, args: &Value) -> Value {
        let raw = serde_json::to_vec(&json!({"v": 1, "op": op, "args": args})).unwrap();
        let res = app.dispatch(decode_and_validate_request(&raw).unwrap());
        assert!(res.ok, "{op} must succeed: {}", res.json_with_lf);
        serde_json::from_str(&res.json_with_lf).unwrap()
    }

    fn seed_four_invariants(paths: &crate::store::ProjectPaths) -> String {
        let (project_id, _head, _created) = LedgerStore::init_or_register_root(paths, T0).unwrap();
        let mut writer =
            AppDispatcher::open(paths.clone(), Capabilities::full(), Arc::new(FixedClock)).unwrap();
        let changes: Vec<Value> = ["alpha", "beta", "gamma", "delta"]
            .iter()
            .enumerate()
            .map(|(idx, sym)| {
                json!({
                    "type": "memory.put",
                    "id": format!("INV-SYM-{idx}"),
                    "kind": "invariant",
                    "text": format!("{sym} must remain exported in src/core.rs"),
                    "scopePaths": ["src/core.rs"]
                })
            })
            .collect();
        let head = writer.head_hash().unwrap();
        dispatch(
            &mut writer,
            "commit",
            &json!({
                "expectHead": head,
                "requestId": "18000000-0000-4000-8000-000000000001",
                "message": "seed four invariants",
                "changes": changes,
            }),
        );
        project_id
    }

    #[test]
    fn impact_blast_shares_single_deadline_across_contended_cache_and_memories() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/core.rs"),
            "pub fn alpha() {}\npub fn beta() {}\npub fn gamma() {}\npub fn delta() {}\n",
        )
        .unwrap();
        let canonical = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canonical),
            compute_root_id(&canonical),
            canonical,
        );
        let project_id = seed_four_invariants(&paths);
        drop(
            WorktreeCache::open_or_rebuild_quiesced(&paths.cache_db, &project_id, &paths.root_id)
                .unwrap(),
        );

        // Hold LOCK_EX on `cache.db.close.lock` throughout the full `impact --blast` dispatch.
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

        let mut ro = AppDispatcher::open_strict_read_only(paths, Arc::new(FixedClock)).unwrap();
        let t0 = Instant::now();
        let resp = dispatch(
            &mut ro,
            "impact",
            &json!({"paths": ["src/core.rs"], "blast": true}),
        );
        let elapsed = t0.elapsed();
        drop(held_lock);

        assert_eq!(resp["ok"], true, "{resp}");
        assert_eq!(
            resp["truncated"], true,
            "contended blast must report truncated: {resp}"
        );
        let item = &resp["data"]["items"][0];
        assert_eq!(item["cacheStatus"], "stale", "{item}");
        assert!(
            elapsed < Duration::from_millis(120),
            "impact --blast exceeded single deadline window (took {elapsed:?})"
        );
        let memories = item["memories"].as_array().unwrap();
        assert_eq!(
            memories.len(),
            4,
            "expected 4 scoped invariant memories: {item}"
        );
    }

    #[test]
    fn strict_read_only_gated_open_bounds_contended_ledger_close_lock() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/core.rs"), "pub fn alpha() {}\n").unwrap();
        let canonical = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canonical),
            compute_root_id(&canonical),
            canonical,
        );
        let _ = seed_four_invariants(&paths);

        let close_lock_path = {
            let mut os = paths.ledger_db.as_os_str().to_os_string();
            os.push(".close.lock");
            std::path::PathBuf::from(os)
        };
        let held_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&close_lock_path)
            .unwrap();
        held_lock.lock().unwrap();

        let t0 = Instant::now();
        let err = AppDispatcher::open_strict_read_only_gated(paths, Arc::new(FixedClock))
            .err()
            .expect("contended ledger close lock must fail within interactive deadline");
        let elapsed = t0.elapsed();
        drop(held_lock);

        assert_eq!(err.code, crate::contract::ErrorCode::Busy, "{err:?}");
        assert!(
            elapsed
                >= super::INTERACTIVE_RO_OPEN_DEADLINE.saturating_sub(Duration::from_millis(25))
                && elapsed < Duration::from_millis(600),
            "gated open waited {elapsed:?} (expected ~{:?})",
            super::INTERACTIVE_RO_OPEN_DEADLINE
        );
    }

    #[test]
    fn stale_cache_rows_excluded_and_marked_truncated_in_reverse_and_blast() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/alpha.rs"),
            "pub fn old_symbol() -> u32 { 1 }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/beta.rs"),
            "pub fn caller() -> u32 { crate::alpha::old_symbol() }\n",
        )
        .unwrap();
        fs::write(root.join("src/other.rs"), "pub fn other() -> u32 { 2 }\n").unwrap();

        let canonical = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canonical),
            compute_root_id(&canonical),
            canonical,
        );
        let _ = LedgerStore::init_or_register_root(&paths, T0).unwrap();
        let mut writer =
            AppDispatcher::open(paths.clone(), Capabilities::full(), Arc::new(FixedClock)).unwrap();
        dispatch(&mut writer, "index", &json!({}));
        drop(writer);

        // Mutate src/alpha.rs on disk without refreshing cache.db: remove old_symbol.
        fs::write(
            root.join("src/alpha.rs"),
            "pub fn completely_renamed_now() -> u32 { 99 }\n",
        )
        .unwrap();

        let mut ro = AppDispatcher::open_strict_read_only(paths, Arc::new(FixedClock)).unwrap();

        // 1) Reverse impact for removed `old_symbol` must mark truncated and not award stale
        //    declaration ownership to src/alpha.rs over src/other.rs.
        let rev = dispatch(
            &mut ro,
            "impact",
            &json!({
                "paths": ["src/alpha.rs", "src/other.rs"],
                "blast": true,
                "reverse": true,
                "errorSymbols": ["old_symbol"]
            }),
        );
        assert_eq!(
            rev["truncated"], true,
            "stale cached candidate must set truncated=true: {rev}"
        );
        let cands = rev["data"]["rootCandidates"].as_array().unwrap();
        let alpha_score = cands.iter().find(|c| c["path"] == "src/alpha.rs").unwrap()["score"]
            .as_u64()
            .unwrap();
        let other_score = cands.iter().find(|c| c["path"] == "src/other.rs").unwrap()["score"]
            .as_u64()
            .unwrap();
        assert_eq!(
            alpha_score, other_score,
            "stale cached decl must not boost src/alpha.rs over src/other.rs: {cands:?}"
        );

        // 2) Forward blast on src/beta.rs (while related src/alpha.rs is stale on disk) must
        //    detect the stale cached file and set truncated=true.
        let blast = dispatch(
            &mut ro,
            "impact",
            &json!({
                "paths": ["src/beta.rs"],
                "blast": true
            }),
        );
        assert_eq!(
            blast["truncated"], true,
            "stale related cache row must set truncated=true in blast: {blast}"
        );
    }

    #[test]
    fn reverse_impact_ranks_two_char_error_symbol_from_cache_and_live_text() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/has_id.rs"), "pub fn id() -> u32 { 1 }\n").unwrap();
        fs::write(root.join("src/no_id.rs"), "pub fn other() -> u32 { 2 }\n").unwrap();

        let canonical = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canonical),
            compute_root_id(&canonical),
            canonical,
        );
        let _ = LedgerStore::init_or_register_root(&paths, T0).unwrap();
        let mut writer =
            AppDispatcher::open(paths.clone(), Capabilities::full(), Arc::new(FixedClock)).unwrap();
        dispatch(&mut writer, "index", &json!({}));
        drop(writer);

        let mut ro = AppDispatcher::open_strict_read_only(paths, Arc::new(FixedClock)).unwrap();
        let rev = dispatch(
            &mut ro,
            "impact",
            &json!({
                "paths": ["src/no_id.rs", "src/has_id.rs"],
                "blast": true,
                "reverse": true,
                "errorSymbols": ["id"]
            }),
        );
        assert_eq!(rev["truncated"], false, "{rev}");
        let cands = rev["data"]["rootCandidates"].as_array().unwrap();
        assert_eq!(cands[0]["path"], "src/has_id.rs", "cands={cands:?}");
        assert!(
            cands[0]["score"].as_u64().unwrap() > cands[1]["score"].as_u64().unwrap(),
            "2-char error symbol must score declarer strictly higher: {cands:?}"
        );
    }
}
