//! Deterministic Q16 directed heat-kernel blast ranking (`rankedBlast`).
//!
//! Pure domain logic: zero SQL, filesystem, git subprocess, floating point, or system clock access.
//! Combines hub-suppressed symbol/signature call coupling, root-confined import mentions,
//! cross-layer filename/symbol stem coupling, recency/size-weighted git co-change, and dampened
//! module-tree adjacency into a compact CSR integer Q16 personalized heat diffusion walk.

use std::collections::BTreeMap;

use crate::contract::ImpactRankedPath;
use crate::core::impact_blast::is_test_path;
pub use crate::core::impact_cochange::{
    WeightedCoChange, fnv1a64, fnv1a64_lower, for_each_ident_token, for_each_path_stem_hash,
    for_each_symbol_subtoken_hash, isqrt_u64, parse_weighted_co_changed,
};

/// Fixed-point Q16 unit (`1.0 == 65_536`).
pub const Q16_ONE: u64 = 65_536;
/// Maximum ranked blast paths emitted per target item.
pub const MAX_RANKED_BLAST: usize = 16;
/// Maximum files declaring the same symbol before treating the symbol name as ambiguous.
const MAX_SYMBOL_DECL_FILES: usize = 8;
/// Maximum distinct files referencing a symbol before treating it as a ubiquitous hub.
const MAX_SYMBOL_REF_FILES: usize = 40;
/// Maximum files sharing a stem token or import mention before hub suppression drops it.
const MAX_STEM_FILES: usize = 16;
const MAX_STEM_SYM_FILES: usize = 24;
const MAX_IMPORT_MENTION_FILES: usize = 48;
/// Number of integer diffusion iterations (`(I - gamma P)^{-1}` resolvent approximation).
const DIFFUSION_STEPS: usize = 8;
/// Restart probability in Q16 (`0.40`).
const RESTART_ALPHA_Q16: u64 = 26_214;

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

    let mut owned_paths: Vec<String>;
    let (paths, seed_idx): (&[String], usize) =
        match graph.paths.binary_search_by(|p| p.as_str().cmp(seed_path)) {
            Ok(idx) => (&graph.paths, idx),
            Err(_) => {
                owned_paths = graph.paths.clone();
                owned_paths.push(seed_path.to_owned());
                let idx = owned_paths.len() - 1;
                (&owned_paths, idx)
            }
        };
    let n = paths.len();
    let mut edges: Vec<(u32, u32, u64)> = Vec::with_capacity(n * 8);

    add_symbol_edges(graph, paths, &mut edges);
    add_stem_edges(paths, seed_idx, &graph.stem_sym_hits, &mut edges);
    add_module_tree_edges(paths, &mut edges);
    if let Some(imp) = imports {
        add_import_edges(seed_idx, n, imp, &mut edges);
    }
    add_cochange_edges(seed_idx, paths, co_changes, &mut edges);

    let csr = build_csr(n, &mut edges);
    let scores = diffuse_q16(seed_idx, &csr);
    finalize_ranking(seed_idx, seed_path, paths, &scores)
}

fn fallback_cochange_rank(
    seed_path: &str,
    co_changes: &[WeightedCoChange],
) -> Vec<ImpactRankedPath> {
    let seed_is_test = is_test_path(seed_path);
    let mut ranked: Vec<ImpactRankedPath> = co_changes
        .iter()
        .filter(|wc| wc.path != seed_path && wc.weight_q16 > 0)
        .map(|wc| {
            let mut s = wc.weight_q16;
            if !seed_is_test && is_test_path(&wc.path) {
                s = (s.saturating_mul(3)) / 5;
            }
            ImpactRankedPath {
                path: wc.path.clone(),
                score: u32::try_from(s.min(u64::from(u32::MAX))).unwrap_or(u32::MAX),
            }
        })
        .collect();
    ranked.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    ranked.truncate(MAX_RANKED_BLAST);
    ranked
}

fn add_symbol_edges(graph: &CompactFileGraph, paths: &[String], edges: &mut Vec<(u32, u32, u64)>) {
    // Group decls, calls, and sig_refs by sym_hash via flat sorted Vecs (zero BTreeMap/BTreeSet).
    let mut decl_by_sym: Vec<(u64, u32)> = graph.decls.iter().map(|&(f, h)| (h, f)).collect();
    decl_by_sym.sort_unstable();
    decl_by_sym.dedup();

    // Tag refs: bit 0 = is_sig_ref; higher bits = file_idx.
    let mut refs_by_sym: Vec<(u64, u32, bool)> =
        Vec::with_capacity(graph.calls.len() + graph.sig_refs.len());
    for &(f, h) in &graph.calls {
        refs_by_sym.push((h, f, false));
    }
    for &(f, h) in &graph.sig_refs {
        refs_by_sym.push((h, f, true));
    }
    refs_by_sym.sort_unstable_by_key(|&(h, f, sig)| (h, f, !sig));

    let mut di = 0;
    let mut ri = 0;
    let mut uniq_refs: Vec<(u32, bool)> = Vec::with_capacity(MAX_SYMBOL_REF_FILES);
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
        if d_cnt == 0 || d_cnt > MAX_SYMBOL_DECL_FILES || r_start == ri {
            continue;
        }
        uniq_refs.clear();
        for &(_, f, is_sig) in &refs_by_sym[r_start..ri] {
            if let Some(last) = uniq_refs.last_mut()
                && last.0 == f
            {
                last.1 |= is_sig;
                continue;
            }
            if uniq_refs.len() > MAX_SYMBOL_REF_FILES {
                break;
            }
            uniq_refs.push((f, is_sig));
        }
        let r_cnt = uniq_refs.len();
        if r_cnt == 0 || r_cnt > MAX_SYMBOL_REF_FILES {
            continue;
        }
        let denom = (d_cnt as u64).saturating_mul(1 + isqrt_u64(r_cnt as u64));
        let base_w = (Q16_ONE / denom.max(1)).max(64);
        emit_symbol_clique(&decl_by_sym[d_start..di], &uniq_refs, paths, base_w, edges);
    }
}

fn emit_symbol_clique(
    declarers: &[(u64, u32)],
    uniq_refs: &[(u32, bool)],
    paths: &[String],
    base_w: u64,
    edges: &mut Vec<(u32, u32, u64)>,
) {
    let rev_w = base_w.saturating_mul(3) / 4;
    for &(_, u) in declarers {
        for &(v, is_sig) in uniq_refs {
            if u == v || !same_source_family(&paths[u as usize], &paths[v as usize]) {
                continue;
            }
            let fwd_w = if is_sig {
                base_w.saturating_mul(5) / 4
            } else {
                base_w
            };
            edges.push((u, v, fwd_w));
            edges.push((v, u, rev_w));
        }
    }
}

fn add_stem_edges(
    paths: &[String],
    seed_idx: usize,
    stem_sym_hits: &[(u32, u64)],
    edges: &mut Vec<(u32, u32, u64)>,
) {
    let mut by_tok: Vec<(u64, u32)> = Vec::with_capacity(paths.len() * 2);
    for (idx, p) in paths.iter().enumerate() {
        let idx_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
        for_each_path_stem_hash(p, |h| by_tok.push((h, idx_u32)));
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
        if !(2..=MAX_STEM_FILES).contains(&cnt) {
            continue;
        }
        let w = (24_576_u64 / (1 + isqrt_u64(cnt as u64))).max(1_024);
        emit_stem_clique(&by_tok[start..i], paths, w, edges);
    }

    // Couple seed to files declaring symbols containing any of seed's rare filename stem tokens.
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

fn emit_stem_clique(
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

fn add_module_tree_edges(paths: &[String], edges: &mut Vec<(u32, u32, u64)>) {
    let mut by_dir: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
    let mut dir_hub: BTreeMap<&str, u32> = BTreeMap::new();
    for (idx, path) in paths.iter().enumerate() {
        let u = u32::try_from(idx).unwrap_or(u32::MAX);
        let dir = parent_dir(path);
        by_dir.entry(dir).or_default().push(u);
        if is_module_hub(path) {
            dir_hub.entry(dir).or_insert(u);
        }
    }
    for (dir, members) in &by_dir {
        if let Some(&hub) = dir_hub.get(dir) {
            emit_dir_hub_edges(dir, hub, members, &dir_hub, edges);
        }
        let dir_len = members.len();
        if !(2..=24).contains(&dir_len) {
            continue;
        }
        let sib_w = (4_096_u64 / dir_len as u64).clamp(128, 1_024);
        for (pos, &a) in members.iter().enumerate() {
            for &b in &members[pos + 1..] {
                edges.push((a, b, sib_w));
                edges.push((b, a, sib_w));
            }
        }
    }
}

fn emit_dir_hub_edges(
    dir: &str,
    hub: u32,
    members: &[u32],
    dir_hub: &BTreeMap<&str, u32>,
    edges: &mut Vec<(u32, u32, u64)>,
) {
    for &m in members {
        if m != hub {
            edges.push((hub, m, 3_072));
            edges.push((m, hub, 3_072));
        }
    }
    if !dir.is_empty()
        && let Some(&ph) = dir_hub.get(parent_dir(dir))
        && ph != hub
    {
        edges.push((hub, ph, 2_048));
        edges.push((ph, hub, 2_048));
    }
}

fn add_cochange_edges(
    seed_idx: usize,
    paths: &[String],
    co_changes: &[WeightedCoChange],
    edges: &mut Vec<(u32, u32, u64)>,
) {
    let seed_u32 = u32::try_from(seed_idx).unwrap_or(u32::MAX);
    // `paths` is sorted except possibly an appended seed at the end.
    let sorted_len = if paths.len() > 1 && paths[paths.len() - 1] < paths[paths.len() - 2] {
        paths.len() - 1
    } else {
        paths.len()
    };
    for wc in co_changes {
        if let Ok(target_idx) = paths[..sorted_len].binary_search_by(|p| p.as_str().cmp(&wc.path))
            && target_idx != seed_idx
        {
            let target_u32 = u32::try_from(target_idx).unwrap_or(u32::MAX);
            let w = wc.weight_q16.min(Q16_ONE * 8).saturating_mul(2);
            edges.push((seed_u32, target_u32, w));
            edges.push((target_u32, seed_u32, w));
        }
    }
}

pub(crate) struct CsrGraph {
    pub(crate) offsets: Vec<usize>,
    pub(crate) targets: Vec<u32>,
    pub(crate) weights: Vec<u64>,
    pub(crate) row_sums: Vec<u64>,
}

pub(crate) fn build_csr(n: usize, edges: &mut [(u32, u32, u64)]) -> CsrGraph {
    edges.sort_unstable_by_key(|&(u, v, _)| (u, v));
    let mut offsets = vec![0_usize; n + 1];
    let mut targets = Vec::with_capacity(edges.len());
    let mut weights = Vec::with_capacity(edges.len());
    let mut row_sums = vec![0_u64; n];

    let mut i = 0;
    while i < edges.len() {
        let (u, v, mut w) = edges[i];
        i += 1;
        while i < edges.len() && edges[i].0 == u && edges[i].1 == v {
            w = w.saturating_add(edges[i].2);
            i += 1;
        }
        let u_idx = u as usize;
        if u == v || w == 0 || u_idx >= n || (v as usize) >= n {
            continue;
        }
        targets.push(v);
        weights.push(w);
        offsets[u_idx + 1] += 1;
        row_sums[u_idx] = row_sums[u_idx].saturating_add(w);
    }
    for u in 0..n {
        offsets[u + 1] += offsets[u];
    }
    CsrGraph {
        offsets,
        targets,
        weights,
        row_sums,
    }
}

fn diffuse_q16(seed_idx: usize, csr: &CsrGraph) -> Vec<u64> {
    let n = csr.row_sums.len();
    let gamma = Q16_ONE.saturating_sub(RESTART_ALPHA_Q16);
    let mut heat = vec![0_u64; n];
    let mut next = vec![0_u64; n];
    heat[seed_idx] = Q16_ONE;

    for _ in 0..DIFFUSION_STEPS {
        next.fill(0);
        for u in 0..n {
            let hu = heat[u];
            let sum = csr.row_sums[u];
            if hu == 0 || sum == 0 {
                continue;
            }
            let start = csr.offsets[u];
            let end = csr.offsets[u + 1];
            for e in start..end {
                let v = csr.targets[e] as usize;
                let flow = (u128::from(hu) * u128::from(csr.weights[e])) / u128::from(sum);
                next[v] = next[v].saturating_add(u64::try_from(flow).unwrap_or(u64::MAX));
            }
        }
        for (v, val) in next.iter_mut().enumerate() {
            let restart = if v == seed_idx { RESTART_ALPHA_Q16 } else { 0 };
            let prop = (u128::from(gamma) * u128::from(*val)) / u128::from(Q16_ONE);
            *val = restart.saturating_add(u64::try_from(prop).unwrap_or(u64::MAX));
        }
        std::mem::swap(&mut heat, &mut next);
    }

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
                .saturating_mul(3)
                .saturating_add(direct[v].saturating_mul(2)))
                / 5;
        }
    }
    combined
}

fn finalize_ranking(
    seed_idx: usize,
    seed_path: &str,
    paths: &[String],
    scores: &[u64],
) -> Vec<ImpactRankedPath> {
    let seed_is_test = is_test_path(seed_path);
    let mut out = Vec::new();
    for (idx, &raw_score) in scores.iter().enumerate() {
        if idx == seed_idx || raw_score == 0 {
            continue;
        }
        let path = &paths[idx];
        let calibrated = if !seed_is_test && is_test_path(path) {
            (raw_score.saturating_mul(3)) / 5
        } else {
            raw_score
        };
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

fn is_module_hub(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    matches!(
        file,
        "mod.rs" | "lib.rs" | "main.rs" | "__init__.py" | "index.ts" | "index.js"
    )
}

fn parent_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[..idx],
        None => "",
    }
}

fn source_family(path: &str) -> &str {
    let f = path.rsplit('/').next().unwrap_or(path);
    match f.rsplit_once('.').map_or("", |(_, e)| e) {
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => "js",
        other => other,
    }
}

pub(crate) fn same_source_family(a: &str, b: &str) -> bool {
    source_family(a) == source_family(b)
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
