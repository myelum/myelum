//! Deterministic Q16 reverse fault localization (`impact --blast --reverse`).
//!
//! Pure domain logic: zero SQL, filesystem, git subprocess, floating point, or system clock access.
//! Ranks candidate files by combining:
//! 1. Repo-wide IDF-weighted exact `--error-symbol` ownership (decl > sig > call > live text).
//! 2. Transposed Q16 directed heat diffusion (caller -> callee/definition) seeded at error sites.
//! 3. Candidate-set cohesion (inter-candidate symbol + recency/size-weighted co-change edges,
//!    weighted by partner error-symbol activation).
//! 4. Mild test-path calibration when a test file does not directly own a rare error symbol.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract::ImpactRankedPath;
use crate::core::impact_blast::is_test_path;
use crate::core::impact_cochange::{WeightedCoChange, fnv1a64, for_each_path_stem_hash, isqrt_u64};
use crate::core::impact_heat::{CompactFileGraph, Q16_ONE, build_csr, same_source_family};

/// Maximum files declaring a symbol before treating it as ubiquitous noise for fault seeding.
const MAX_FAULT_DECL_FILES: usize = 24;
/// Maximum files referencing a symbol before treating it as ubiquitous noise for fault seeding.
const MAX_FAULT_REF_FILES: usize = 64;
/// Reverse diffusion steps from error-symbol sites into callees/definitions.
const REV_DIFFUSION_STEPS: usize = 6;
/// Restart probability in Q16 (`0.45`) for reverse personalized PageRank.
const REV_RESTART_ALPHA_Q16: u64 = 29_491;
/// Maximum ranked root-cause candidates emitted.
const MAX_ROOT_CANDIDATES: usize = 32;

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

    let n = graph.paths.len();
    let (direct_node, owns_rare_sym) = score_error_symbols_on_graph(graph, &sym_hashes);
    let rev_heat = run_reverse_diffusion(graph, &direct_node);
    let cand_graph_idx = map_candidates_to_graph(&unique_cands, &graph.paths);
    let sym_cohesion = score_candidate_symbol_cohesion(graph, &cand_graph_idx, &direct_node);
    let cochange_cohesion =
        score_candidate_cochange_cohesion(&unique_cands, &cand_set, inp.co_changes, &text_scores);

    let mut ranked = Vec::with_capacity(unique_cands.len());
    for (ci, path) in unique_cands.iter().enumerate() {
        let gidx = cand_graph_idx[ci];
        let direct = gidx.map_or(0, |u| direct_node[u]);
        let diffused = gidx.map_or(0, |u| rev_heat[u]);
        let rare_owner = gidx.is_some_and(|u| owns_rare_sym[u]);
        let text_s = text_scores[ci];
        let sym_c = sym_cohesion[ci];
        let co_c = cochange_cohesion[ci];

        let mut total = direct
            .saturating_mul(3)
            .saturating_add(diffused.saturating_mul(4))
            .saturating_add(text_s.saturating_mul(2))
            .saturating_add(sym_c.saturating_mul(2))
            .saturating_add(co_c.saturating_mul(2));
        if total == 0 {
            total = 1;
        }
        if is_test_path(path) && !rare_owner {
            total = (total.saturating_mul(85)) / 100;
        }
        ranked.push(ImpactRankedPath {
            path: path.clone(),
            score: u32::try_from(total.min(u64::from(u32::MAX))).unwrap_or(u32::MAX),
        });
    }
    let _ = n;
    ranked.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    ranked.truncate(MAX_ROOT_CANDIDATES);
    ranked
}

fn dedup_candidates(candidates: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(candidates.len());
    for c in candidates {
        if seen.insert(c.as_str()) {
            out.push(c.clone());
        }
    }
    out
}

fn map_candidates_to_graph(cands: &[String], paths: &[String]) -> Vec<Option<usize>> {
    cands
        .iter()
        .map(|c| paths.binary_search_by(|p| p.as_str().cmp(c)).ok())
        .collect()
}

fn score_error_symbols_on_graph(
    graph: &CompactFileGraph,
    sym_hashes: &[u64],
) -> (Vec<u64>, Vec<bool>) {
    let n = graph.paths.len();
    let mut scores = vec![0_u64; n];
    let mut rare_owner = vec![false; n];
    if sym_hashes.is_empty() {
        return (scores, rare_owner);
    }

    let mut uniq_syms = sym_hashes.to_vec();
    uniq_syms.sort_unstable();
    uniq_syms.dedup();

    let mut decl_hits: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for &(f, h) in &graph.decls {
        if uniq_syms.binary_search(&h).is_ok() {
            decl_hits.entry(h).or_default().push(f as usize);
        }
    }
    let mut sig_hits: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for &(f, h) in &graph.sig_refs {
        if uniq_syms.binary_search(&h).is_ok() {
            sig_hits.entry(h).or_default().push(f as usize);
        }
    }
    let mut call_hits: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for &(f, h) in &graph.calls {
        if uniq_syms.binary_search(&h).is_ok() {
            call_hits.entry(h).or_default().push(f as usize);
        }
    }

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
        let s_files = sig_hits.get(&h);
        let c_files = call_hits.get(&h);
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

fn add_weighted_nodes(scores: &mut [u64], files: &[usize], weight: u64) {
    for &u in files {
        scores[u] = scores[u].saturating_add(weight);
    }
}

fn mark_rare_owners(rare_owner: &mut [bool], files: &[usize]) {
    for &u in files {
        rare_owner[u] = true;
    }
}

fn run_reverse_diffusion(graph: &CompactFileGraph, direct_node: &[u64]) -> Vec<u64> {
    let n = graph.paths.len();
    let seed_sum: u64 = direct_node.iter().copied().fold(0, u64::saturating_add);
    if seed_sum == 0 {
        return vec![0_u64; n];
    }

    let mut edges: Vec<(u32, u32, u64)> = Vec::with_capacity(n * 8);
    add_transposed_symbol_edges(graph, &mut edges);
    add_reverse_stem_edges(&graph.paths, &mut edges);
    let csr = build_csr(n, &mut edges);

    let mut seed_dist = vec![0_u64; n];
    for u in 0..n {
        if direct_node[u] > 0 {
            let s = (u128::from(direct_node[u]) * u128::from(Q16_ONE)) / u128::from(seed_sum);
            seed_dist[u] = u64::try_from(s).unwrap_or(u64::MAX);
        }
    }

    let gamma = Q16_ONE.saturating_sub(REV_RESTART_ALPHA_Q16);
    let mut heat = seed_dist.clone();
    let mut next = vec![0_u64; n];

    for _ in 0..REV_DIFFUSION_STEPS {
        next.fill(0);
        for u in 0..n {
            let hu = heat[u];
            let sum = csr.row_sums[u];
            if hu == 0 || sum == 0 {
                continue;
            }
            for e in csr.offsets[u]..csr.offsets[u + 1] {
                let v = csr.targets[e] as usize;
                let flow = (u128::from(hu) * u128::from(csr.weights[e])) / u128::from(sum);
                next[v] = next[v].saturating_add(u64::try_from(flow).unwrap_or(u64::MAX));
            }
        }
        for v in 0..n {
            let restart = (u128::from(REV_RESTART_ALPHA_Q16) * u128::from(seed_dist[v]))
                / u128::from(Q16_ONE);
            let prop = (u128::from(gamma) * u128::from(next[v])) / u128::from(Q16_ONE);
            next[v] = u64::try_from(restart + prop).unwrap_or(u64::MAX);
        }
        std::mem::swap(&mut heat, &mut next);
    }
    heat
}

fn add_transposed_symbol_edges(graph: &CompactFileGraph, edges: &mut Vec<(u32, u32, u64)>) {
    let mut decl_by_sym: Vec<(u64, u32)> = graph.decls.iter().map(|&(f, h)| (h, f)).collect();
    decl_by_sym.sort_unstable();
    decl_by_sym.dedup();

    let mut refs_by_sym: Vec<(u64, u32)> =
        Vec::with_capacity(graph.calls.len() + graph.sig_refs.len());
    refs_by_sym.extend(graph.calls.iter().map(|&(f, h)| (h, f)));
    refs_by_sym.extend(graph.sig_refs.iter().map(|&(f, h)| (h, f)));
    refs_by_sym.sort_unstable();
    refs_by_sym.dedup();

    let mut di = 0;
    let mut ri = 0;
    while di < decl_by_sym.len() && ri < refs_by_sym.len() {
        let sym = decl_by_sym[di].0;
        let d_start = di;
        while di < decl_by_sym.len() && decl_by_sym[di].0 == sym {
            di += 1;
        }
        while ri < refs_by_sym.len() && refs_by_sym[ri].0 < sym {
            ri += 1;
        }
        let r_start = ri;
        while ri < refs_by_sym.len() && refs_by_sym[ri].0 == sym {
            ri += 1;
        }
        let d_cnt = di - d_start;
        let r_cnt = ri - r_start;
        if d_cnt == 0 || d_cnt > 8 || r_cnt == 0 || r_cnt > 40 {
            continue;
        }
        let base_w = (Q16_ONE / ((d_cnt as u64) * (1 + isqrt_u64(r_cnt as u64))).max(1)).max(64);
        emit_transposed_clique(
            &decl_by_sym[d_start..di],
            &refs_by_sym[r_start..ri],
            &graph.paths,
            base_w,
            edges,
        );
    }
}

fn emit_transposed_clique(
    declarers: &[(u64, u32)],
    refs: &[(u64, u32)],
    paths: &[String],
    base_w: u64,
    edges: &mut Vec<(u32, u32, u64)>,
) {
    let rev_w = (base_w.saturating_mul(5)) / 4;
    let fwd_w = base_w / 2;
    for &(_, decl_u) in declarers {
        for &(_, ref_v) in refs {
            if decl_u == ref_v
                || !same_source_family(&paths[decl_u as usize], &paths[ref_v as usize])
            {
                continue;
            }
            // Transposed direction dominates: caller/referencer -> callee/declarer.
            edges.push((ref_v, decl_u, rev_w));
            edges.push((decl_u, ref_v, fwd_w));
        }
    }
}

fn add_reverse_stem_edges(paths: &[String], edges: &mut Vec<(u32, u32, u64)>) {
    let mut by_tok: Vec<(u64, u32)> = Vec::with_capacity(paths.len() * 2);
    for (idx, p) in paths.iter().enumerate() {
        let u = u32::try_from(idx).unwrap_or(u32::MAX);
        for_each_path_stem_hash(p, |h| by_tok.push((h, u)));
    }
    by_tok.sort_unstable();
    by_tok.dedup();
    let mut i = 0;
    while i < by_tok.len() {
        let tok = by_tok[i].0;
        let start = i;
        while i < by_tok.len() && by_tok[i].0 == tok {
            i += 1;
        }
        let cnt = i - start;
        if !(2..=12).contains(&cnt) {
            continue;
        }
        let w = (16_384_u64 / (1 + isqrt_u64(cnt as u64))).max(512);
        emit_stem_pairs(&by_tok[start..i], paths, w, edges);
    }
}

fn emit_stem_pairs(
    group: &[(u64, u32)],
    paths: &[String],
    w: u64,
    edges: &mut Vec<(u32, u32, u64)>,
) {
    for a in 0..group.len() {
        for b in (a + 1)..group.len() {
            let u = group[a].1;
            let v = group[b].1;
            if same_source_family(&paths[u as usize], &paths[v as usize]) {
                edges.push((u, v, w));
                edges.push((v, u, w));
            }
        }
    }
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
        if sym.len() < 3 {
            continue;
        }
        let needle = sym.as_bytes();
        let mut matched: Vec<(usize, bool)> = Vec::new();
        for (ci, path) in cands.iter().enumerate() {
            let Some(&txt) = text_map.get(path.as_str()) else {
                continue;
            };
            if contains_whole_word(txt.as_bytes(), needle) {
                let is_decl = contains_decl_pattern(txt, sym);
                matched.push((ci, is_decl));
            }
        }
        let cnt = matched.len();
        if cnt == 0 || cnt == cands.len() {
            continue;
        }
        let idf = (Q16_ONE * 2) / (1 + cnt as u64 + isqrt_u64(cnt as u64));
        for (ci, is_decl) in matched {
            let add = if is_decl { idf.saturating_mul(2) } else { idf };
            scores[ci] = scores[ci].saturating_add(add);
        }
    }
    scores
}

fn score_candidate_symbol_cohesion(
    graph: &CompactFileGraph,
    cand_graph_idx: &[Option<usize>],
    direct_node: &[u64],
) -> Vec<u64> {
    let mut scores = vec![0_u64; cand_graph_idx.len()];
    let mut idx_to_cand: BTreeMap<u32, usize> = BTreeMap::new();
    for (ci, gidx) in cand_graph_idx.iter().enumerate() {
        if let Some(u) = gidx {
            idx_to_cand.insert(u32::try_from(*u).unwrap_or(u32::MAX), ci);
        }
    }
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
    for members in sym_to_cands.values_mut() {
        members.sort_unstable();
        members.dedup();
        let cnt = members.len();
        if !(2..=6).contains(&cnt) {
            continue;
        }
        let base = 4_096_u64 / (cnt as u64);
        accumulate_cohesion_clique(members, cand_graph_idx, direct_node, base, &mut scores);
    }
    scores
}

fn accumulate_cohesion_clique(
    members: &[usize],
    cand_graph_idx: &[Option<usize>],
    direct_node: &[u64],
    base: u64,
    scores: &mut [u64],
) {
    for &a in members {
        for &b in members {
            if a == b {
                continue;
            }
            let b_active = cand_graph_idx[b].is_some_and(|u| direct_node[u] > 0);
            let mult = if b_active { 3 } else { 1 };
            scores[a] = scores[a].saturating_add(base.saturating_mul(mult));
        }
    }
}

fn score_candidate_cochange_cohesion(
    cands: &[String],
    cand_set: &BTreeSet<&str>,
    co_changes: &BTreeMap<String, Vec<WeightedCoChange>>,
    text_scores: &[u64],
) -> Vec<u64> {
    let mut scores = vec![0_u64; cands.len()];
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
            let partner_boost = cand_pos
                .get(wc.path.as_str())
                .map_or(1, |&pi| if text_scores[pi] > 0 { 2 } else { 1 });
            let w = (wc.weight_q16.min(Q16_ONE * 2) / 4).saturating_mul(partner_boost);
            scores[ci] = scores[ci].saturating_add(w);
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
    let co = score_candidate_cochange_cohesion(cands, &cand_set, co_changes, text_scores);
    let mut out: Vec<ImpactRankedPath> = cands
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mut s = text_scores[i]
                .saturating_mul(2)
                .saturating_add(co[i])
                .max(1);
            if is_test_path(p) {
                s = (s.saturating_mul(85)) / 100;
            }
            ImpactRankedPath {
                path: p.clone(),
                score: u32::try_from(s.min(u64::from(u32::MAX))).unwrap_or(u32::MAX),
            }
        })
        .collect();
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    out.truncate(MAX_ROOT_CANDIDATES);
    out
}

fn contains_decl_pattern(text: &str, sym: &str) -> bool {
    let prefixes = [
        "fn ", "struct ", "enum ", "trait ", "type ", "const ", "def ", "class ",
    ];
    for p in prefixes {
        let mut pat = String::with_capacity(p.len() + sym.len());
        pat.push_str(p);
        pat.push_str(sym);
        if text.contains(&pat) {
            return true;
        }
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_whole_word(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let last_pos = haystack.len() - needle.len();
    let mut i = 0;
    while i <= last_pos {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            let left_ok = i == 0 || !is_ident_byte(haystack[i - 1]);
            let right_ok =
                i + needle.len() == haystack.len() || !is_ident_byte(haystack[i + needle.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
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
}
