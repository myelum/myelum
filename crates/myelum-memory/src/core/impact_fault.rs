//! Deterministic Q16 reverse fault localization (`impact --blast --reverse`).
//!
//! Pure domain logic: zero SQL, filesystem, git subprocess, floating point, or system clock access.
//! Ranks candidate files by combining:
//! 1. Repo-wide IDF-weighted exact `--error-symbol` ownership (decl > sig > call > live text).
//! 2. Transposed Q16 directed heat diffusion (caller -> callee/definition + stem) seeded at error sites.
//! 3. Active-gated candidate cohesion (error-active partners pull coupled files while inactive
//!    distractor cliques cannot self-amplify).
//! 4. Calibrated dampening for integration test harnesses when not directly owning a rare symbol.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract::ImpactRankedPath;
use crate::core::impact_cochange::{WeightedCoChange, fnv1a64, isqrt_u64};
use crate::core::impact_graph::{
    SymbolEdgeCfg, add_stem_clique_edges, add_symbol_clique_edges, build_csr,
    contains_decl_pattern, contains_whole_word, diffuse_ppr_q16, is_integration_test_path,
    is_test_file_path,
};
use crate::core::impact_heat::{CompactFileGraph, Q16_ONE};

const MAX_FAULT_DECL_FILES: usize = 24;
const MAX_FAULT_REF_FILES: usize = 64;
const REV_DIFFUSION_STEPS: usize = 6;
const REV_RESTART_ALPHA_Q16: u64 = 29_491;
const MAX_ROOT_CANDIDATES: usize = 32;

const TRANSPOSED_SYMBOL_CFG: SymbolEdgeCfg = SymbolEdgeCfg {
    max_decl_files: 8,
    max_ref_files: 40,
    fwd_num: 1,
    fwd_den: 2,
    rev_num: 5,
    rev_den: 4,
    sig_fwd_num: 1,
    sig_fwd_den: 1,
};

/// Candidate live text slice (read once under root confinement) for exact symbol matching.
#[derive(Debug, Clone, Copy)]
pub struct CandidateLiveText<'a> {
    pub path: &'a str,
    pub text: &'a str,
}

/// Pure inputs for reverse Q16 fault localization.
pub struct ReverseFaultInput<'a> {
    pub candidates: &'a [String],
    pub error_symbols: &'a [String],
    pub graph: Option<&'a CompactFileGraph>,
    pub co_changes: &'a BTreeMap<String, Vec<WeightedCoChange>>,
    pub live_texts: &'a [CandidateLiveText<'a>],
}

/// Ranks `candidates` by likelihood of containing the root cause of `error_symbols`.
#[must_use]
pub fn compute_reverse_fault_candidates(inp: &ReverseFaultInput<'_>) -> Vec<ImpactRankedPath> {
    if inp.candidates.is_empty() {
        return Vec::new();
    }
    let unique_cands = dedup_candidates(inp.candidates);
    let cand_set: BTreeSet<&str> = unique_cands.iter().map(String::as_str).collect();
    let sym_hashes: Vec<u64> = inp
        .error_symbols
        .iter()
        .filter(|s| s.len() >= 2)
        .map(|s| fnv1a64(s.as_bytes()))
        .collect();

    let text_scores = score_candidate_texts(&unique_cands, inp.error_symbols, inp.live_texts);

    let Some(graph) = inp.graph.filter(|g| !g.paths.is_empty()) else {
        return finalize_without_graph(&unique_cands, &text_scores, inp.co_changes);
    };

    let (direct_node, owns_rare_sym) = score_error_symbols_on_graph(graph, &sym_hashes);
    let rev_heat = run_reverse_diffusion(graph, &direct_node);
    let cand_graph_idx: Vec<Option<usize>> = unique_cands
        .iter()
        .map(|c| graph.paths.binary_search_by(|p| p.as_str().cmp(c)).ok())
        .collect();

    let active: Vec<bool> = (0..unique_cands.len())
        .map(|ci| cand_graph_idx[ci].is_some_and(|u| direct_node[u] > 0) || text_scores[ci] > 0)
        .collect();
    let sym_cohesion = score_candidate_symbol_cohesion(graph, &cand_graph_idx, &active);
    let cochange_cohesion =
        score_candidate_cochange_cohesion(&unique_cands, &cand_set, inp.co_changes, &active);

    let ranked: Vec<ImpactRankedPath> = unique_cands
        .iter()
        .enumerate()
        .map(|(ci, path)| {
            let gidx = cand_graph_idx[ci];
            let direct = gidx.map_or(0, |u| direct_node[u]);
            let diffused = gidx.map_or(0, |u| rev_heat[u]);
            let rare_owner = gidx.is_some_and(|u| owns_rare_sym[u]);
            let raw = direct
                .saturating_mul(3)
                .saturating_add(diffused.saturating_mul(4))
                .saturating_add(text_scores[ci].saturating_mul(2))
                .saturating_add(sym_cohesion[ci].saturating_mul(2))
                .saturating_add(cochange_cohesion[ci].saturating_mul(2))
                .max(1);
            let calibrated = calibrate_fault_score(raw, path, rare_owner);
            ImpactRankedPath {
                path: path.clone(),
                score: u32::try_from(calibrated.min(u64::from(u32::MAX))).unwrap_or(u32::MAX),
            }
        })
        .collect();
    sort_truncate_ranked(ranked)
}

fn sort_truncate_ranked(mut ranked: Vec<ImpactRankedPath>) -> Vec<ImpactRankedPath> {
    ranked.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    ranked.truncate(MAX_ROOT_CANDIDATES);
    ranked
}

fn calibrate_fault_score(raw: u64, path: &str, rare_owner: bool) -> u64 {
    if rare_owner {
        raw
    } else if is_integration_test_path(path) {
        (raw.saturating_mul(40)) / 100
    } else if is_test_file_path(path) {
        (raw.saturating_mul(85)) / 100
    } else {
        raw
    }
}

fn dedup_candidates(candidates: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    candidates
        .iter()
        .filter(|c| seen.insert(c.as_str()))
        .cloned()
        .collect()
}

fn score_error_symbols_on_graph(
    graph: &CompactFileGraph,
    sym_hashes: &[u64],
) -> (Vec<u64>, Vec<bool>) {
    let n = graph.paths.len();
    let (mut scores, mut rare_owner) = (vec![0_u64; n], vec![false; n]);
    if sym_hashes.is_empty() {
        return (scores, rare_owner);
    }
    let mut uniq_syms = sym_hashes.to_vec();
    uniq_syms.sort_unstable();
    uniq_syms.dedup();

    let decl_hits = collect_sym_hits(&graph.decls, &uniq_syms);
    let sig_hits = collect_sym_hits(&graph.sig_refs, &uniq_syms);
    let call_hits = collect_sym_hits(&graph.calls, &uniq_syms);

    for &h in &uniq_syms {
        if let Some(files) = decl_hits.get(&h)
            && (1..=MAX_FAULT_DECL_FILES).contains(&files.len())
        {
            let d_cnt = files.len();
            let idf = (Q16_ONE * 3) / (1 + d_cnt as u64 + isqrt_u64(d_cnt as u64));
            add_weighted_nodes(&mut scores, files, idf);
            if d_cnt <= 3 {
                mark_rare_owners(&mut rare_owner, files);
            }
        }
        let (s_files, c_files) = (sig_hits.get(&h), call_hits.get(&h));
        let ref_cnt = s_files.map_or(0, Vec::len) + c_files.map_or(0, Vec::len);
        if (1..=MAX_FAULT_REF_FILES).contains(&ref_cnt) {
            let ref_idf = (Q16_ONE * 2) / (2 + isqrt_u64(ref_cnt as u64) * 2);
            if let Some(files) = s_files {
                add_weighted_nodes(&mut scores, files, ref_idf);
            }
            if let Some(files) = c_files {
                add_weighted_nodes(&mut scores, files, (ref_idf * 3) / 4);
            }
        }
    }
    (scores, rare_owner)
}

fn collect_sym_hits(pairs: &[(u32, u64)], uniq_syms: &[u64]) -> BTreeMap<u64, Vec<usize>> {
    let mut hits: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for &(f, h) in pairs {
        if uniq_syms.binary_search(&h).is_ok() {
            hits.entry(h).or_default().push(f as usize);
        }
    }
    hits
}

fn add_weighted_nodes(scores: &mut [u64], files: &[usize], weight: u64) {
    files
        .iter()
        .for_each(|&u| scores[u] = scores[u].saturating_add(weight));
}

fn mark_rare_owners(rare_owner: &mut [bool], files: &[usize]) {
    files.iter().for_each(|&u| rare_owner[u] = true);
}

fn run_reverse_diffusion(graph: &CompactFileGraph, direct_node: &[u64]) -> Vec<u64> {
    let n = graph.paths.len();
    let seed_sum: u64 = direct_node.iter().copied().fold(0, u64::saturating_add);
    if seed_sum == 0 {
        return vec![0_u64; n];
    }
    let mut edges: Vec<(u32, u32, u64)> = Vec::with_capacity(n * 8);
    add_symbol_clique_edges(graph, &graph.paths, TRANSPOSED_SYMBOL_CFG, &mut edges);
    add_stem_clique_edges(&graph.paths, 12, 16_384, 512, &mut edges);
    let csr = build_csr(n, &mut edges);

    let mut seed_dist = vec![0_u64; n];
    for (u, &sig) in direct_node.iter().enumerate() {
        if sig > 0 {
            let s = (u128::from(sig) * u128::from(Q16_ONE)) / u128::from(seed_sum);
            seed_dist[u] = u64::try_from(s).unwrap_or(u64::MAX);
        }
    }
    diffuse_ppr_q16(&seed_dist, &csr, REV_RESTART_ALPHA_Q16, REV_DIFFUSION_STEPS)
}

fn score_candidate_texts(
    cands: &[String],
    error_symbols: &[String],
    live_texts: &[CandidateLiveText<'_>],
) -> Vec<u64> {
    let mut scores = vec![0_u64; cands.len()];
    if error_symbols.is_empty() || live_texts.is_empty() {
        return scores;
    }
    let text_map: BTreeMap<&str, &str> = live_texts.iter().map(|t| (t.path, t.text)).collect();
    for sym in error_symbols {
        if sym.len() < 2 {
            continue;
        }
        let needle = sym.as_bytes();
        let matched: Vec<(usize, bool)> = cands
            .iter()
            .enumerate()
            .filter_map(|(ci, path)| {
                let txt = *text_map.get(path.as_str())?;
                contains_whole_word(txt.as_bytes(), needle)
                    .then(|| (ci, contains_decl_pattern(txt, sym)))
            })
            .collect();
        let cnt = matched.len();
        if cnt == 0 || cnt == cands.len() {
            continue;
        }
        let idf = (Q16_ONE * 2) / (1 + cnt as u64 + isqrt_u64(cnt as u64));
        for (ci, is_decl) in matched {
            scores[ci] = scores[ci].saturating_add(if is_decl { idf * 2 } else { idf });
        }
    }
    scores
}

fn score_candidate_symbol_cohesion(
    graph: &CompactFileGraph,
    cand_graph_idx: &[Option<usize>],
    active: &[bool],
) -> Vec<u64> {
    let mut scores = vec![0_u64; cand_graph_idx.len()];
    let idx_to_cand: BTreeMap<u32, usize> = cand_graph_idx
        .iter()
        .enumerate()
        .filter_map(|(ci, g)| g.map(|u| (u32::try_from(u).unwrap_or(u32::MAX), ci)))
        .collect();
    if idx_to_cand.len() < 2 {
        return scores;
    }
    let mut sym_to_cands: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for &(f, h) in graph
        .decls
        .iter()
        .chain(graph.calls.iter())
        .chain(graph.sig_refs.iter())
    {
        if let Some(&ci) = idx_to_cand.get(&f) {
            sym_to_cands.entry(h).or_default().push(ci);
        }
    }
    let any_active = active.iter().any(|&a| a);
    for members in sym_to_cands.values_mut() {
        members.sort_unstable();
        members.dedup();
        let cnt = members.len();
        if !(2..=6).contains(&cnt) {
            continue;
        }
        accumulate_cohesion_clique(
            members,
            active,
            any_active,
            4_096_u64 / (cnt as u64),
            &mut scores,
        );
    }
    scores
}

fn accumulate_cohesion_clique(
    members: &[usize],
    active: &[bool],
    any_active: bool,
    base: u64,
    scores: &mut [u64],
) {
    for &a in members {
        for &b in members {
            if a == b {
                continue;
            }
            let mult = partner_cohesion_mult(active[b], any_active);
            if mult > 0 {
                scores[a] = scores[a].saturating_add(base.saturating_mul(mult));
            }
        }
    }
}

fn partner_cohesion_mult(partner_active: bool, any_active: bool) -> u64 {
    if partner_active {
        4
    } else if !any_active {
        1
    } else {
        0
    }
}

fn score_candidate_cochange_cohesion(
    cands: &[String],
    cand_set: &BTreeSet<&str>,
    co_changes: &BTreeMap<String, Vec<WeightedCoChange>>,
    active: &[bool],
) -> Vec<u64> {
    let mut scores = vec![0_u64; cands.len()];
    let any_active = active.iter().any(|&a| a);
    let cand_pos: BTreeMap<&str, usize> = cands
        .iter()
        .enumerate()
        .map(|(i, p)| (p.as_str(), i))
        .collect();
    for (ci, path) in cands.iter().enumerate() {
        let Some(entries) = co_changes.get(path) else {
            continue;
        };
        for wc in entries {
            if !cand_set.contains(wc.path.as_str()) {
                continue;
            }
            let is_act = cand_pos.get(wc.path.as_str()).is_some_and(|&pi| active[pi]);
            let mult = partner_cohesion_mult(is_act, any_active);
            if mult > 0 {
                let w = (wc.weight_q16.min(Q16_ONE * 2) / 4).saturating_mul(mult);
                scores[ci] = scores[ci].saturating_add(w);
            }
        }
    }
    scores
}

fn finalize_without_graph(
    cands: &[String],
    text_scores: &[u64],
    co_changes: &BTreeMap<String, Vec<WeightedCoChange>>,
) -> Vec<ImpactRankedPath> {
    let cand_set: BTreeSet<&str> = cands.iter().map(String::as_str).collect();
    let active: Vec<bool> = text_scores.iter().map(|&s| s > 0).collect();
    let co = score_candidate_cochange_cohesion(cands, &cand_set, co_changes, &active);
    let out: Vec<ImpactRankedPath> = cands
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let raw = text_scores[i]
                .saturating_mul(2)
                .saturating_add(co[i])
                .max(1);
            let s = calibrate_fault_score(raw, p, false);
            ImpactRankedPath {
                path: p.clone(),
                score: u32::try_from(s.min(u64::from(u32::MAX))).unwrap_or(u32::MAX),
            }
        })
        .collect();
    sort_truncate_ranked(out)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        reason = "unit tests for reverse Q16 fault localization"
    )]
    use super::*;

    #[test]
    fn reverse_fault_ranks_root_declarer_and_coupled_partner_above_distractors() {
        let paths = vec![
            "src/boot.rs".to_owned(),
            "src/caller_err.rs".to_owned(),
            "src/distractor_a.rs".to_owned(),
            "src/distractor_b.rs".to_owned(),
            "src/ledger_boot.rs".to_owned(),
        ];
        let graph = CompactFileGraph {
            paths,
            decls: vec![
                (0, fnv1a64(b"pack_boot_envelope")),
                (4, fnv1a64(b"load_boot_rows")),
                (2, fnv1a64(b"unrelated_a")),
                (3, fnv1a64(b"unrelated_b")),
            ],
            calls: vec![
                (1, fnv1a64(b"pack_boot_envelope")),
                (0, fnv1a64(b"load_boot_rows")),
            ],
            sig_refs: Vec::new(),
            stem_sym_hits: Vec::new(),
        };
        let cands = vec![
            "src/distractor_a.rs".to_owned(),
            "src/distractor_b.rs".to_owned(),
            "src/ledger_boot.rs".to_owned(),
            "src/boot.rs".to_owned(),
        ];
        let err_syms = vec!["pack_boot_envelope".to_owned()];
        let ranked = compute_reverse_fault_candidates(&ReverseFaultInput {
            candidates: &cands,
            error_symbols: &err_syms,
            graph: Some(&graph),
            co_changes: &BTreeMap::new(),
            live_texts: &[],
        });
        assert_eq!(ranked[0].path, "src/boot.rs");
        assert_eq!(ranked[1].path, "src/ledger_boot.rs");
    }

    #[test]
    fn active_gated_cohesion_suppresses_inactive_distractor_clique_and_integration_tests() {
        let paths = vec![
            "src/app/review.rs".to_owned(),
            "src/store/ledger_init.rs".to_owned(),
            "src/store/review_store.rs".to_owned(),
            "src/transport/cli_init.rs".to_owned(),
            "tests/conformance_review.rs".to_owned(),
        ];
        let graph = CompactFileGraph {
            paths,
            decls: vec![
                (0, fnv1a64(b"review_op")),
                (1, fnv1a64(b"init_helper")),
                (2, fnv1a64(b"fetch_reviews")),
            ],
            calls: vec![
                (0, fnv1a64(b"fetch_reviews")),
                (3, fnv1a64(b"init_helper")),
                (4, fnv1a64(b"review_op")),
            ],
            sig_refs: Vec::new(),
            stem_sym_hits: Vec::new(),
        };
        let cands = vec![
            "src/store/ledger_init.rs".to_owned(),
            "src/transport/cli_init.rs".to_owned(),
            "tests/conformance_review.rs".to_owned(),
            "src/store/review_store.rs".to_owned(),
            "src/app/review.rs".to_owned(),
        ];
        let err_syms = vec!["review_op".to_owned()];
        let ranked = compute_reverse_fault_candidates(&ReverseFaultInput {
            candidates: &cands,
            error_symbols: &err_syms,
            graph: Some(&graph),
            co_changes: &BTreeMap::new(),
            live_texts: &[],
        });
        assert_eq!(ranked[0].path, "src/app/review.rs", "ranked={ranked:?}");
        assert_eq!(
            ranked[1].path, "src/store/review_store.rs",
            "ranked={ranked:?}"
        );
    }

    #[test]
    fn two_char_error_symbol_scores_live_text_candidate() {
        let cands = vec!["src/no_id.rs".to_owned(), "src/has_id.rs".to_owned()];
        let err_syms = vec!["id".to_owned()];
        let live_texts = vec![
            CandidateLiveText {
                path: "src/no_id.rs",
                text: "pub fn other() -> u32 { 2 }\n",
            },
            CandidateLiveText {
                path: "src/has_id.rs",
                text: "pub fn id() -> u32 { 1 }\n",
            },
        ];
        let ranked = compute_reverse_fault_candidates(&ReverseFaultInput {
            candidates: &cands,
            error_symbols: &err_syms,
            graph: None,
            co_changes: &BTreeMap::new(),
            live_texts: &live_texts,
        });
        assert_eq!(ranked[0].path, "src/has_id.rs", "ranked={ranked:?}");
        assert!(
            ranked[0].score > ranked[1].score,
            "2-char error symbol must raise declarer score: {ranked:?}"
        );
    }
}
