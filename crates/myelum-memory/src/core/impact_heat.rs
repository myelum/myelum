//! Deterministic Q16 directed heat-kernel blast ranking (`rankedBlast`).
//!
//! Pure domain logic: zero SQL, filesystem, git subprocess, floating point, or system clock access.
//! Combines hub-suppressed symbol/signature call coupling, root-confined import mentions,
//! cross-layer filename/symbol stem coupling, recency/size-weighted git co-change, and
//! module-tree adjacency into a compact CSR integer Q16 personalized heat diffusion walk.

use std::collections::BTreeMap;

use crate::contract::ImpactRankedPath;
pub use crate::core::impact_cochange::{
    WeightedCoChange, fnv1a64, fnv1a64_lower, for_each_ident_token, for_each_path_stem_hash,
    for_each_symbol_subtoken_hash, isqrt_u64, parse_history_co_changed, parse_weighted_co_changed,
};
use crate::core::impact_graph::{
    CsrGraph, SymbolEdgeCfg, add_module_tree_edges, add_stem_clique_edges, add_symbol_clique_edges,
    build_csr, diffuse_ppr_q16, is_integration_test_path, is_module_hub, is_reexport_hub,
    is_test_file_path, parent_dir,
};

/// Fixed-point Q16 unit (`1.0 == 65_536`).
pub const Q16_ONE: u64 = 65_536;
/// Maximum ranked blast paths emitted per target item.
pub const MAX_RANKED_BLAST: usize = 16;
/// Maximum history-only co-change paths appended to the graph node set when absent from L2 cache.
const MAX_HISTORY_ONLY_GRAPH_NODES: usize = 32;
/// Maximum files sharing a stem token or import mention before hub suppression drops it.
const MAX_STEM_FILES: usize = 16;
const MAX_STEM_SYM_FILES: usize = 24;
const MAX_IMPORT_MENTION_FILES: usize = 48;
/// Number of integer diffusion iterations (`(I - gamma P)^{-1}` resolvent approximation).
const DIFFUSION_STEPS: usize = 8;
/// Restart probability in Q16 (`0.30`, preserving 2-hop architectural chain reach).
const RESTART_ALPHA_Q16: u64 = 19_661;

const FORWARD_SYMBOL_CFG: SymbolEdgeCfg = SymbolEdgeCfg {
    max_decl_files: 8,
    max_ref_files: 40,
    fwd_num: 1,
    fwd_den: 1,
    rev_num: 3,
    rev_den: 4,
    sig_fwd_num: 5,
    sig_fwd_den: 4,
};

/// Compact zero-copy hashed repository symbol/call graph loaded from read-only `cache.db`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompactFileGraph {
    /// Sorted, deduplicated repository-relative file paths (`0..paths.len()`).
    pub paths: Vec<String>,
    /// Sorted, deduplicated `(file_idx, sym_hash)` declared symbols (`len >= 3`).
    pub decls: Vec<(u32, u64)>,
    /// Sorted, deduplicated `(file_idx, sym_hash)` call-site references.
    pub calls: Vec<(u32, u64)>,
    /// Sorted, deduplicated `(file_idx, sym_hash)` signature-type references.
    pub sig_refs: Vec<(u32, u64)>,
    /// Sorted, deduplicated `(file_idx, stem_tok_hash)` declared symbols containing repo stem tokens.
    pub stem_sym_hits: Vec<(u32, u64)>,
}

/// Optional direct import coupling collected from the seed's own `use`/`mod` lines and bounded
/// root-confined header scans of indexed source files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeedImportCoupling {
    /// Indices into `CompactFileGraph::paths` imported by the seed's own header.
    pub forward_imports: Vec<u32>,
    /// Indices into `CompactFileGraph::paths` whose header mentions the seed's module stem.
    pub reverse_mentions: Vec<u32>,
}

/// Computes deterministic Q16 directed heat-kernel blast rankings for `seed_path`.
#[must_use]
pub fn compute_ranked_blast(
    seed_path: &str,
    graph: Option<&CompactFileGraph>,
    co_changes: &[WeightedCoChange],
    imports: Option<&SeedImportCoupling>,
) -> Vec<ImpactRankedPath> {
    let Some(graph) = graph.filter(|g| !g.paths.is_empty()) else {
        return fallback_cochange_rank(seed_path, co_changes);
    };

    let graph_len = graph.paths.len();
    let mut owned_paths: Vec<String>;
    let mut extra_indices: BTreeMap<&str, usize> = BTreeMap::new();
    let missing_co: Vec<&str> = co_changes
        .iter()
        .filter(|wc| {
            wc.weight_q16 > 0
                && wc.path != seed_path
                && graph
                    .paths
                    .binary_search_by(|p| p.as_str().cmp(&wc.path))
                    .is_err()
        })
        .map(|wc| wc.path.as_str())
        .collect();
    let seed_in_graph = graph.paths.binary_search_by(|p| p.as_str().cmp(seed_path));
    let (paths, seed_idx): (&[String], usize) = match (seed_in_graph, missing_co.is_empty()) {
        (Ok(idx), true) => (&graph.paths, idx),
        (seed_res, _) => {
            owned_paths = Vec::with_capacity(
                graph_len
                    + usize::from(seed_res.is_err())
                    + missing_co.len().min(MAX_HISTORY_ONLY_GRAPH_NODES),
            );
            owned_paths.extend_from_slice(&graph.paths);
            let idx = match seed_res {
                Ok(i) => i,
                Err(_) => {
                    let i = owned_paths.len();
                    owned_paths.push(seed_path.to_owned());
                    i
                }
            };
            for path in missing_co {
                if extra_indices.len() >= MAX_HISTORY_ONLY_GRAPH_NODES {
                    break;
                }
                if !extra_indices.contains_key(path) {
                    let node_idx = owned_paths.len();
                    owned_paths.push(path.to_owned());
                    extra_indices.insert(path, node_idx);
                }
            }
            (&owned_paths, idx)
        }
    };
    let n = paths.len();
    let mut edges: Vec<(u32, u32, u64)> = Vec::with_capacity(n * 8);

    add_symbol_clique_edges(graph, paths, FORWARD_SYMBOL_CFG, &mut edges);
    add_stem_clique_edges(paths, MAX_STEM_FILES, 24_576, 1_024, &mut edges);
    add_seed_stem_sym_edges(paths, seed_idx, &graph.stem_sym_hits, &mut edges);
    add_module_tree_edges(paths, &mut edges);
    if is_test_file_path(seed_path) {
        add_test_seed_sibling_edges(seed_idx, seed_path, paths, &mut edges);
    }
    if let Some(imp) = imports {
        add_import_edges(seed_idx, n, imp, &mut edges);
    }
    let co_changed = add_cochange_edges(
        seed_idx,
        graph_len,
        paths,
        &extra_indices,
        co_changes,
        &mut edges,
    );

    let csr = build_csr(n, &mut edges);
    let scores = diffuse_forward_q16(seed_idx, &csr);
    finalize_ranking(seed_idx, seed_path, paths, &scores, &co_changed)
}

fn fallback_cochange_rank(
    seed_path: &str,
    co_changes: &[WeightedCoChange],
) -> Vec<ImpactRankedPath> {
    let mut ranked: Vec<ImpactRankedPath> = co_changes
        .iter()
        .filter(|wc| wc.path != seed_path && wc.weight_q16 > 0)
        .map(|wc| ImpactRankedPath {
            path: wc.path.clone(),
            score: u32::try_from(wc.weight_q16.min(u64::from(u32::MAX))).unwrap_or(u32::MAX),
        })
        .collect();
    ranked.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    ranked.truncate(MAX_RANKED_BLAST);
    ranked
}

fn add_seed_stem_sym_edges(
    paths: &[String],
    seed_idx: usize,
    stem_sym_hits: &[(u32, u64)],
    edges: &mut Vec<(u32, u32, u64)>,
) {
    let mut seed_toks: Vec<u64> = Vec::new();
    for_each_path_stem_hash(&paths[seed_idx], |h| seed_toks.push(h));
    if seed_toks.is_empty() || stem_sym_hits.is_empty() {
        return;
    }
    seed_toks.sort_unstable();
    seed_toks.dedup();
    let seed_u32 = u32::try_from(seed_idx).unwrap_or(u32::MAX);
    let mut hits_for_tok: Vec<u32> = Vec::new();
    for &tok in &seed_toks {
        hits_for_tok.clear();
        for &(f, h) in stem_sym_hits {
            if h == tok && f != seed_u32 {
                hits_for_tok.push(f);
            }
        }
        hits_for_tok.sort_unstable();
        hits_for_tok.dedup();
        let cnt = hits_for_tok.len();
        if (1..=MAX_STEM_SYM_FILES).contains(&cnt) {
            let w = (16_384_u64 / (1 + isqrt_u64(cnt as u64))).max(512);
            for &v in &hits_for_tok {
                edges.push((seed_u32, v, w));
                edges.push((v, seed_u32, w / 2));
            }
        }
    }
}

fn add_test_seed_sibling_edges(
    seed_idx: usize,
    seed_path: &str,
    paths: &[String],
    edges: &mut Vec<(u32, u32, u64)>,
) {
    let seed_dir = parent_dir(seed_path);
    if seed_dir.is_empty() || is_integration_test_path(seed_path) {
        return;
    }
    let parent_mod_rs = format!("{seed_dir}.rs");
    let mut siblings = Vec::new();
    for (idx, path) in paths.iter().enumerate() {
        if idx == seed_idx || is_test_file_path(path) {
            continue;
        }
        if parent_dir(path) == seed_dir || path == &parent_mod_rs {
            siblings.push(u32::try_from(idx).unwrap_or(u32::MAX));
        }
    }
    if siblings.is_empty() {
        return;
    }
    let seed_u32 = u32::try_from(seed_idx).unwrap_or(u32::MAX);
    let w = (Q16_ONE.saturating_mul(2) / (1 + isqrt_u64(siblings.len() as u64))).max(8_192);
    for v in siblings {
        edges.push((seed_u32, v, w));
        edges.push((v, seed_u32, w / 2));
    }
}

fn add_import_edges(
    seed_idx: usize,
    n: usize,
    imp: &SeedImportCoupling,
    edges: &mut Vec<(u32, u32, u64)>,
) {
    let seed_u32 = u32::try_from(seed_idx).unwrap_or(u32::MAX);
    let fwd_cnt = imp.forward_imports.len();
    if (1..=MAX_IMPORT_MENTION_FILES).contains(&fwd_cnt) {
        let w = (Q16_ONE.saturating_mul(2) / (1 + isqrt_u64(fwd_cnt as u64))).max(2_048);
        for &v in &imp.forward_imports {
            if (v as usize) < n && v != seed_u32 {
                edges.push((seed_u32, v, w));
                edges.push((v, seed_u32, w / 2));
            }
        }
    }
    let rev_cnt = imp.reverse_mentions.len();
    if (1..=MAX_IMPORT_MENTION_FILES).contains(&rev_cnt) {
        let w = (Q16_ONE.saturating_mul(3) / (1 + isqrt_u64(rev_cnt as u64))).max(2_048);
        for &v in &imp.reverse_mentions {
            if (v as usize) < n && v != seed_u32 {
                edges.push((seed_u32, v, w));
                edges.push((v, seed_u32, w.saturating_mul(3) / 4));
            }
        }
    }
}

fn add_cochange_edges(
    seed_idx: usize,
    sorted_len: usize,
    paths: &[String],
    extra_indices: &BTreeMap<&str, usize>,
    co_changes: &[WeightedCoChange],
    edges: &mut Vec<(u32, u32, u64)>,
) -> Vec<bool> {
    let mut co_changed = vec![false; paths.len()];
    let seed_u32 = u32::try_from(seed_idx).unwrap_or(u32::MAX);
    for wc in co_changes {
        let target_idx = paths[..sorted_len]
            .binary_search_by(|p| p.as_str().cmp(&wc.path))
            .ok()
            .or_else(|| extra_indices.get(wc.path.as_str()).copied());
        if let Some(target_idx) = target_idx
            && target_idx != seed_idx
        {
            co_changed[target_idx] = true;
            let target_u32 = u32::try_from(target_idx).unwrap_or(u32::MAX);
            let w = wc.weight_q16.min(Q16_ONE * 8).saturating_mul(2);
            edges.push((seed_u32, target_u32, w));
            edges.push((target_u32, seed_u32, w));
        }
    }
    co_changed
}

fn diffuse_forward_q16(seed_idx: usize, csr: &CsrGraph) -> Vec<u64> {
    let n = csr.row_sums.len();
    let mut seed_dist = vec![0_u64; n];
    seed_dist[seed_idx] = Q16_ONE;
    let heat = diffuse_ppr_q16(&seed_dist, csr, RESTART_ALPHA_Q16, DIFFUSION_STEPS);

    let seed_sum = csr.row_sums[seed_idx];
    let mut direct = vec![0_u64; n];
    if seed_sum > 0 {
        for e in csr.offsets[seed_idx]..csr.offsets[seed_idx + 1] {
            let v = csr.targets[e] as usize;
            direct[v] =
                ((u128::from(csr.weights[e]) * u128::from(Q16_ONE)) / u128::from(seed_sum)) as u64;
        }
    }
    let mut combined = vec![0_u64; n];
    for v in 0..n {
        if v != seed_idx {
            combined[v] = (heat[v]
                .saturating_mul(7)
                .saturating_add(direct[v].saturating_mul(3)))
                / 10;
        }
    }
    combined
}

fn finalize_ranking(
    seed_idx: usize,
    seed_path: &str,
    paths: &[String],
    scores: &[u64],
    co_changed: &[bool],
) -> Vec<ImpactRankedPath> {
    let seed_is_hub = is_module_hub(seed_path);
    let mut out = Vec::new();

    for (idx, &raw_score) in scores.iter().enumerate() {
        if idx == seed_idx || raw_score == 0 {
            continue;
        }
        let path = &paths[idx];
        let calibrated = calibrate_rank_score(raw_score, path, seed_is_hub, co_changed[idx]);
        if calibrated == 0 {
            continue;
        }
        out.push(ImpactRankedPath {
            path: path.clone(),
            score: u32::try_from(calibrated.min(u64::from(u32::MAX))).unwrap_or(u32::MAX),
        });
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    out.truncate(MAX_RANKED_BLAST);
    out
}

fn calibrate_rank_score(raw_score: u64, path: &str, seed_is_hub: bool, is_cochanged: bool) -> u64 {
    if !seed_is_hub && is_reexport_hub(path) {
        let num = if is_cochanged { 90 } else { 70 };
        return (raw_score.saturating_mul(num)) / 100;
    }
    raw_score
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        reason = "unit and property tests for Q16 CSR heat ranking"
    )]
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn weighted_cochange_prefers_small_recent_commits_over_mega_sweeps() {
        let mut log = Vec::new();
        log.extend_from_slice(b"\x1e\0\nsrc/seed.rs\0src/partner.rs\0");
        log.extend_from_slice(b"\x1e\0\nsrc/seed.rs\0");
        for i in 0..19 {
            log.extend_from_slice(format!("src/bulk_{i:02}.rs\0").as_bytes());
        }
        let targets = vec!["src/seed.rs".to_owned()];
        let map = parse_weighted_co_changed(&log, &targets);
        let items = &map["src/seed.rs"];
        assert_eq!(items[0].path, "src/partner.rs");
        assert!(items[0].weight_q16 > items[1].weight_q16 * 10);
    }

    #[test]
    fn heat_kernel_ranks_unique_caller_and_signature_type_above_generic_hub() {
        let paths = vec![
            "src/real_caller.rs".to_owned(),
            "src/seed.rs".to_owned(),
            "src/type_user.rs".to_owned(),
            "src/unrelated.rs".to_owned(),
        ];
        let graph = CompactFileGraph {
            paths,
            decls: vec![
                (1, fnv1a64(b"SeedConfig")),
                (1, fnv1a64(b"run_seed_pass")),
                (2, fnv1a64(b"apply_cfg")),
                (3, fnv1a64(b"other_fn")),
            ],
            calls: vec![(0, fnv1a64(b"run_seed_pass"))],
            sig_refs: vec![(2, fnv1a64(b"SeedConfig"))],
            stem_sym_hits: Vec::new(),
        };
        let ranked = compute_ranked_blast("src/seed.rs", Some(&graph), &[], None);
        let top2: Vec<&str> = ranked.iter().take(2).map(|r| r.path.as_str()).collect();
        assert!(top2.contains(&"src/real_caller.rs"), "ranked={ranked:?}");
        assert!(top2.contains(&"src/type_user.rs"), "ranked={ranked:?}");
        assert!(ranked.iter().all(|r| r.path != "src/seed.rs"));
    }

    #[test]
    fn stub_seed_couples_across_layers_via_stem_tokens_and_imports() {
        let paths = vec![
            "src/app/review.rs".to_owned(),
            "src/store/mod.rs".to_owned(),
            "src/store/other.rs".to_owned(),
            "src/store/review_store.rs".to_owned(),
        ];
        let graph = CompactFileGraph {
            paths,
            decls: Vec::new(),
            calls: Vec::new(),
            sig_refs: Vec::new(),
            stem_sym_hits: vec![(0, fnv1a64_lower(b"review"))],
        };
        let ranked = compute_ranked_blast("src/store/review_store.rs", Some(&graph), &[], None);
        assert_eq!(ranked[0].path, "src/app/review.rs");
    }

    #[test]
    fn test_seed_boosts_same_directory_production_siblings_and_rust2018_parent() {
        let paths = vec![
            "src/arena.rs".to_owned(),
            "src/diff/ast.rs".to_owned(),
            "src/diff/ast/places.rs".to_owned(),
            "src/diff/ast/tests.rs".to_owned(),
            "src/diff/ast/types.rs".to_owned(),
        ];
        let graph = CompactFileGraph {
            paths,
            decls: vec![(0, fnv1a64(b"ArenaHelper"))],
            calls: vec![(3, fnv1a64(b"ArenaHelper"))],
            sig_refs: Vec::new(),
            stem_sym_hits: Vec::new(),
        };
        let ranked = compute_ranked_blast("src/diff/ast/tests.rs", Some(&graph), &[], None);
        let top3: Vec<&str> = ranked.iter().take(3).map(|r| r.path.as_str()).collect();
        assert!(
            top3.contains(&"src/diff/ast/places.rs"),
            "ranked={ranked:?}"
        );
        assert!(top3.contains(&"src/diff/ast/types.rs"), "ranked={ranked:?}");
        assert!(top3.contains(&"src/diff/ast.rs"), "ranked={ranked:?}");
    }

    #[test]
    fn boilerplate_mod_rs_dampened_below_real_sibling_while_still_bridging() {
        let paths = vec![
            "src/transport/cli.rs".to_owned(),
            "src/transport/cli_ticket.rs".to_owned(),
            "src/transport/mod.rs".to_owned(),
        ];
        let graph = CompactFileGraph {
            paths,
            decls: vec![(1, fnv1a64(b"run_ticket"))],
            calls: vec![(0, fnv1a64(b"run_ticket"))],
            sig_refs: Vec::new(),
            stem_sym_hits: Vec::new(),
        };
        let ranked = compute_ranked_blast("src/transport/cli_ticket.rs", Some(&graph), &[], None);
        assert_eq!(ranked[0].path, "src/transport/cli.rs", "ranked={ranked:?}");
    }

    #[test]
    fn test_files_rank_equally_with_production_files() {
        let paths = vec![
            "other/prod_user.rs".to_owned(),
            "src/seed.rs".to_owned(),
            "tests/test_user.rs".to_owned(),
        ];
        let graph = CompactFileGraph {
            paths,
            decls: vec![(1, fnv1a64(b"shared_api"))],
            calls: vec![(0, fnv1a64(b"shared_api")), (2, fnv1a64(b"shared_api"))],
            sig_refs: Vec::new(),
            stem_sym_hits: Vec::new(),
        };
        let ranked = compute_ranked_blast("src/seed.rs", Some(&graph), &[], None);
        let prod = ranked
            .iter()
            .find(|r| r.path == "other/prod_user.rs")
            .unwrap();
        let test = ranked
            .iter()
            .find(|r| r.path == "tests/test_user.rs")
            .unwrap();
        assert_eq!(
            prod.score, test.score,
            "test file must receive equal score to production file with identical coupling: {ranked:?}"
        );
    }

    #[test]
    fn history_only_cochange_paths_survive_graph_ranking() {
        let graph = CompactFileGraph {
            paths: vec!["src/other.rs".to_owned(), "src/seed.rs".to_owned()],
            decls: vec![(1, fnv1a64(b"run_job"))],
            calls: vec![(0, fnv1a64(b"run_job"))],
            sig_refs: Vec::new(),
            stem_sym_hits: Vec::new(),
        };
        let co = vec![
            WeightedCoChange {
                path: "pyproject.toml".to_owned(),
                weight_q16: Q16_ONE * 4,
            },
            WeightedCoChange {
                path: "pkg/unindexed.py".to_owned(),
                weight_q16: Q16_ONE * 3,
            },
        ];
        let ranked = compute_ranked_blast("src/seed.rs", Some(&graph), &co, None);
        let paths: Vec<&str> = ranked.iter().map(|r| r.path.as_str()).collect();
        assert!(paths.contains(&"pyproject.toml"), "ranked={ranked:?}");
        assert!(paths.contains(&"pkg/unindexed.py"), "ranked={ranked:?}");
    }

    proptest! {
        #[test]
        fn ranked_blast_is_deterministic_permutation_invariant_and_self_free(
            file_count in 3usize..10,
            edges in prop::collection::vec((0usize..10, 0usize..10), 0..20),
        ) {
            let paths: Vec<String> = (0..file_count).map(|i| format!("src/m{i}.rs")).collect();
            let mut decls = Vec::new();
            let mut calls = Vec::new();
            for (k, (u, v)) in edges.iter().enumerate() {
                let sym = fnv1a64(format!("sym_{k}").as_bytes());
                decls.push(((u % file_count) as u32, sym));
                calls.push(((v % file_count) as u32, sym));
            }
            let g1 = CompactFileGraph {
                paths: paths.clone(),
                decls: decls.clone(),
                calls: calls.clone(),
                sig_refs: Vec::new(),
                stem_sym_hits: Vec::new(),
            };
            decls.reverse();
            calls.reverse();
            let g2 = CompactFileGraph {
                paths,
                decls,
                calls,
                sig_refs: Vec::new(),
                stem_sym_hits: Vec::new(),
            };
            let r1 = compute_ranked_blast("src/m0.rs", Some(&g1), &[], None);
            let r2 = compute_ranked_blast("src/m0.rs", Some(&g2), &[], None);
            prop_assert_eq!(&r1, &r2);
            prop_assert!(r1.iter().all(|r| r.path != "src/m0.rs"));
            for w in r1.windows(2) {
                prop_assert!(w[0].score > w[1].score || (w[0].score == w[1].score && w[0].path < w[1].path));
            }
        }
    }
}
