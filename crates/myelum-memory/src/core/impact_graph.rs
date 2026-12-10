//! Shared pure-domain CSR graph construction, edge builders, and Q16 PPR diffusion
//! for forward blast ranking (`impact_heat`) and reverse fault localization (`impact_fault`).
//!
//! Zero SQL, filesystem, git subprocess, floating point, or system clock access.

use std::collections::BTreeMap;

use crate::core::impact_cochange::{for_each_path_stem_hash, isqrt_u64};
use crate::core::impact_heat::{CompactFileGraph, Q16_ONE};

/// Compact Compressed-Sparse-Row directed weighted graph over `0..n`.
pub(crate) struct CsrGraph {
    pub(crate) offsets: Vec<usize>,
    pub(crate) targets: Vec<u32>,
    pub(crate) weights: Vec<u64>,
    pub(crate) row_sums: Vec<u64>,
}

/// Direction and hub-suppression parameters for symbol-clique edge emission.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SymbolEdgeCfg {
    pub(crate) max_decl_files: usize,
    pub(crate) max_ref_files: usize,
    /// Forward (`declarer -> referencer`) multiplier numerator/denominator.
    pub(crate) fwd_num: u64,
    pub(crate) fwd_den: u64,
    /// Reverse (`referencer -> declarer`) multiplier numerator/denominator.
    pub(crate) rev_num: u64,
    pub(crate) rev_den: u64,
    /// Extra numerator/denominator boost applied to signature-type forward edges.
    pub(crate) sig_fwd_num: u64,
    pub(crate) sig_fwd_den: u64,
}

/// Builds a coalesced CSR graph from unsorted `(u, v, weight)` edge triples.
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

/// Runs deterministic integer Q16 personalized PageRank over `csr` starting from `seed_dist`.
pub(crate) fn diffuse_ppr_q16(
    seed_dist: &[u64],
    csr: &CsrGraph,
    restart_alpha_q16: u64,
    steps: usize,
) -> Vec<u64> {
    let n = csr.row_sums.len();
    let gamma = Q16_ONE.saturating_sub(restart_alpha_q16);
    let mut heat = seed_dist.to_vec();
    let mut next = vec![0_u64; n];

    for _ in 0..steps {
        next.fill(0);
        for ((&hu, &sum), off) in heat
            .iter()
            .zip(csr.row_sums.iter())
            .zip(csr.offsets.windows(2))
        {
            if hu == 0 || sum == 0 {
                continue;
            }
            for e in off[0]..off[1] {
                let v = csr.targets[e] as usize;
                let flow = (u128::from(hu) * u128::from(csr.weights[e])) / u128::from(sum);
                next[v] = next[v].saturating_add(u64::try_from(flow).unwrap_or(u64::MAX));
            }
        }
        for (nv, &sd) in next.iter_mut().zip(seed_dist.iter()) {
            let restart = if sd == 0 {
                0
            } else {
                (u128::from(restart_alpha_q16) * u128::from(sd)) / u128::from(Q16_ONE)
            };
            let prop = (u128::from(gamma) * u128::from(*nv)) / u128::from(Q16_ONE);
            *nv = u64::try_from(restart + prop).unwrap_or(u64::MAX);
        }
        std::mem::swap(&mut heat, &mut next);
    }
    heat
}

/// Emits hub-suppressed symbol declaration <-> reference edges for `graph`.
pub(crate) fn add_symbol_clique_edges(
    graph: &CompactFileGraph,
    paths: &[String],
    cfg: SymbolEdgeCfg,
    edges: &mut Vec<(u32, u32, u64)>,
) {
    let mut decl_by_sym: Vec<(u64, u32)> = graph.decls.iter().map(|&(f, h)| (h, f)).collect();
    decl_by_sym.sort_unstable();
    decl_by_sym.dedup();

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
    let mut uniq_refs: Vec<(u32, bool)> = Vec::with_capacity(cfg.max_ref_files);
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
        if d_cnt == 0 || d_cnt > cfg.max_decl_files || r_start == ri {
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
            if uniq_refs.len() > cfg.max_ref_files {
                break;
            }
            uniq_refs.push((f, is_sig));
        }
        let r_cnt = uniq_refs.len();
        if r_cnt == 0 || r_cnt > cfg.max_ref_files {
            continue;
        }
        let denom = (d_cnt as u64).saturating_mul(1 + isqrt_u64(r_cnt as u64));
        let base_w = (Q16_ONE / denom.max(1)).max(64);
        emit_symbol_clique(
            &decl_by_sym[d_start..di],
            &uniq_refs,
            paths,
            base_w,
            cfg,
            edges,
        );
    }
}

fn emit_symbol_clique(
    declarers: &[(u64, u32)],
    uniq_refs: &[(u32, bool)],
    paths: &[String],
    base_w: u64,
    cfg: SymbolEdgeCfg,
    edges: &mut Vec<(u32, u32, u64)>,
) {
    let rev_w = (base_w.saturating_mul(cfg.rev_num)) / cfg.rev_den.max(1);
    for &(_, u) in declarers {
        for &(v, is_sig) in uniq_refs {
            if u == v || !same_source_family(&paths[u as usize], &paths[v as usize]) {
                continue;
            }
            let base_fwd = (base_w.saturating_mul(cfg.fwd_num)) / cfg.fwd_den.max(1);
            let fwd_w = if is_sig {
                (base_fwd.saturating_mul(cfg.sig_fwd_num)) / cfg.sig_fwd_den.max(1)
            } else {
                base_fwd
            };
            edges.push((u, v, fwd_w));
            edges.push((v, u, rev_w));
        }
    }
}

/// Emits bidirectional stem-token clique edges across same-language files sharing rare filename stems.
pub(crate) fn add_stem_clique_edges(
    paths: &[String],
    max_group: usize,
    base_weight: u64,
    min_weight: u64,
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
        if !(2..=max_group).contains(&cnt) {
            continue;
        }
        let w = (base_weight / (1 + isqrt_u64(cnt as u64))).max(min_weight);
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

/// Emits directory-sibling and module-hub edges, including Rust 2018 `<dir>.rs` parent modules.
pub(crate) fn add_module_tree_edges(paths: &[String], edges: &mut Vec<(u32, u32, u64)>) {
    let mut by_dir: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
    let mut dir_hub: BTreeMap<&str, u32> = BTreeMap::new();
    let mut stem_file_idx: BTreeMap<&str, u32> = BTreeMap::new();

    for (idx, path) in paths.iter().enumerate() {
        let u = u32::try_from(idx).unwrap_or(u32::MAX);
        let dir = parent_dir(path);
        by_dir.entry(dir).or_default().push(u);
        if is_module_hub(path) {
            dir_hub.entry(dir).or_insert(u);
        }
        if let Some(stem_path) = path.strip_suffix(".rs") {
            stem_file_idx.entry(stem_path).or_insert(u);
        }
    }
    // Rust 2018 module layout: `<dir>.rs` acts as parent hub for `<dir>/*` when no `mod.rs` exists.
    for &dir in by_dir.keys() {
        if !dir.is_empty()
            && !dir_hub.contains_key(dir)
            && let Some(&parent_mod) = stem_file_idx.get(dir)
        {
            dir_hub.insert(dir, parent_mod);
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
        let sib_w = (12_288_u64 / dir_len as u64).clamp(384, 3_072);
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
            edges.push((hub, m, 1_280));
            edges.push((m, hub, 1_280));
        }
    }
    if !dir.is_empty()
        && let Some(&ph) = dir_hub.get(parent_dir(dir))
        && ph != hub
    {
        edges.push((hub, ph, 1_024));
        edges.push((ph, hub, 1_024));
    }
}

/// Returns true for classic boilerplate module re-export/entry files (`mod.rs`, `lib.rs`, etc.).
pub(crate) fn is_module_hub(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    matches!(
        file,
        "mod.rs" | "lib.rs" | "main.rs" | "__init__.py" | "index.ts" | "index.js"
    )
}

/// Returns true for pure re-export module files (excludes executable `main.rs`).
pub(crate) fn is_reexport_hub(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    matches!(
        file,
        "mod.rs" | "lib.rs" | "__init__.py" | "index.ts" | "index.js"
    )
}

/// Returns true for dedicated integration-test harness paths under a `tests/` directory.
pub(crate) fn is_integration_test_path(path: &str) -> bool {
    path.starts_with("tests/") || path.contains("/tests/")
}

/// Returns true for any test file, including Rust colocated `tests.rs` / `*_tests.rs` modules.
pub(crate) fn is_test_file_path(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    crate::core::impact_blast::is_test_path(path)
        || matches!(file, "tests.rs" | "test.rs")
        || file.contains("_tests.")
}

/// Returns the parent directory prefix of a slash-separated relative path (empty for top-level).
pub(crate) fn parent_dir(path: &str) -> &str {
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

/// Returns true when both paths belong to the same source-language family.
pub(crate) fn same_source_family(a: &str, b: &str) -> bool {
    source_family(a) == source_family(b)
}

/// ASCII whole-word identifier containment check (`O(n * m)` with fast first-byte skip).
pub(crate) fn contains_whole_word(haystack: &[u8], needle: &[u8]) -> bool {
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

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Checks whether `text` contains a simple declaration header for `sym`.
pub(crate) fn contains_decl_pattern(text: &str, sym: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "fn ", "struct ", "enum ", "trait ", "type ", "const ", "def ", "class ",
    ];
    PREFIXES.iter().any(|p| text.contains(&format!("{p}{sym}")))
}
