//! Deterministic Q16 directed heat-kernel blast ranking (`rankedBlast`).
//!
//! Pure domain logic: zero SQL, filesystem, git subprocess, floating point, or system clock access.
//! Combines hub-suppressed symbol/signature call coupling, recency/size-weighted git co-change,
//! and module-tree adjacency into an integer Q16 personalized heat diffusion walk.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract::ImpactRankedPath;
use crate::core::impact_blast::is_test_path;
pub use crate::core::impact_cochange::{WeightedCoChange, parse_weighted_co_changed};

/// Fixed-point Q16 unit (`1.0 == 65_536`).
pub const Q16_ONE: u64 = 65_536;
/// Maximum ranked blast paths emitted per target item.
pub const MAX_RANKED_BLAST: usize = 16;
/// Maximum files declaring the same symbol before treating the symbol name as ambiguous.
const MAX_SYMBOL_DECL_FILES: usize = 8;
/// Maximum distinct files referencing a symbol before treating it as a ubiquitous hub.
const MAX_SYMBOL_REF_FILES: usize = 40;
/// Number of integer diffusion iterations (`(I - gamma P)^{-1}` resolvent approximation).
const DIFFUSION_STEPS: usize = 8;
/// Restart probability in Q16 (`0.40`).
const RESTART_ALPHA_Q16: u64 = 26_214;

/// One indexed file node in the repository graph snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphFile {
    pub file_id: i64,
    pub path_key: String,
}

/// One declared symbol row used to build symbol-definition and signature-type edges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphDecl {
    pub file_id: i64,
    pub name: String,
    pub signature: String,
}

/// One distinct `(file_id, called_name)` call-site edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphCall {
    pub file_id: i64,
    pub name: String,
}

/// Pure snapshot of the worktree symbol/call graph loaded from read-only `cache.db`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileGraphInput {
    pub files: Vec<GraphFile>,
    pub decls: Vec<GraphDecl>,
    pub calls: Vec<GraphCall>,
}

/// Computes deterministic Q16 directed heat-kernel blast rankings for `seed_path`.
#[must_use]
pub fn compute_ranked_blast(
    seed_path: &str,
    graph: Option<&FileGraphInput>,
    co_changes: &[WeightedCoChange],
) -> Vec<ImpactRankedPath> {
    let Some(graph) = graph.filter(|g| !g.files.is_empty()) else {
        return fallback_cochange_rank(seed_path, co_changes);
    };

    let mut paths: Vec<String> = graph.files.iter().map(|f| f.path_key.clone()).collect();
    if !paths.iter().any(|p| p == seed_path) {
        paths.push(seed_path.to_owned());
    }
    paths.sort();
    paths.dedup();
    let n = paths.len();
    let path_to_idx: BTreeMap<&str, usize> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| (p.as_str(), i))
        .collect();
    let Some(&seed_idx) = path_to_idx.get(seed_path) else {
        return Vec::new();
    };
    let file_id_to_idx: BTreeMap<i64, usize> = graph
        .files
        .iter()
        .filter_map(|f| {
            path_to_idx
                .get(f.path_key.as_str())
                .map(|&i| (f.file_id, i))
        })
        .collect();

    let mut adj: Vec<BTreeMap<usize, u64>> = vec![BTreeMap::new(); n];
    add_symbol_edges(graph, &file_id_to_idx, &mut adj);
    add_module_tree_edges(&paths, &path_to_idx, &mut adj);
    add_cochange_edges(seed_idx, co_changes, &path_to_idx, &mut adj);

    let scores = diffuse_q16(seed_idx, &adj);
    finalize_ranking(seed_idx, seed_path, &paths, &scores)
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

fn add_symbol_edges(
    graph: &FileGraphInput,
    file_id_to_idx: &BTreeMap<i64, usize>,
    adj: &mut [BTreeMap<usize, u64>],
) {
    let mut decl_files: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for d in &graph.decls {
        if d.name.len() < 3 {
            continue;
        }
        if let Some(&idx) = file_id_to_idx.get(&d.file_id) {
            decl_files.entry(d.name.as_str()).or_default().insert(idx);
        }
    }

    let mut call_refs: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for c in &graph.calls {
        if decl_files.contains_key(c.name.as_str())
            && let Some(&idx) = file_id_to_idx.get(&c.file_id)
        {
            call_refs.entry(c.name.as_str()).or_default().insert(idx);
        }
    }

    let mut sig_refs: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for d in &graph.decls {
        let Some(&idx) = file_id_to_idx.get(&d.file_id) else {
            continue;
        };
        for tok in extract_ident_tokens(&d.signature) {
            if tok != d.name
                && let Some((&key, _)) = decl_files.get_key_value(tok)
            {
                sig_refs.entry(key).or_default().insert(idx);
            }
        }
    }

    for (sym, declarers) in &decl_files {
        let d_cnt = declarers.len();
        if d_cnt == 0 || d_cnt > MAX_SYMBOL_DECL_FILES {
            continue;
        }
        let callers = call_refs.get(sym);
        let sigs = sig_refs.get(sym);
        if callers.is_none() && sigs.is_none() {
            continue;
        }
        let mut all_refs: BTreeSet<usize> = BTreeSet::new();
        if let Some(c) = callers {
            all_refs.extend(c.iter().copied());
        }
        if let Some(s) = sigs {
            all_refs.extend(s.iter().copied());
        }
        let r_cnt = all_refs.len();
        if r_cnt == 0 || r_cnt > MAX_SYMBOL_REF_FILES {
            continue;
        }
        let denom = (d_cnt as u64).saturating_mul(1 + isqrt_u64(r_cnt as u64));
        let base_w = (Q16_ONE / denom.max(1)).max(64);
        connect_symbol_edges(declarers, &all_refs, sigs, base_w, adj);
    }
}

fn connect_symbol_edges(
    declarers: &BTreeSet<usize>,
    all_refs: &BTreeSet<usize>,
    sigs: Option<&BTreeSet<usize>>,
    base_w: u64,
    adj: &mut [BTreeMap<usize, u64>],
) {
    let rev_w = base_w.saturating_mul(3) / 4;
    for &u in declarers {
        for &v in all_refs {
            if u == v {
                continue;
            }
            let fwd_w = if sigs.is_some_and(|s| s.contains(&v)) {
                base_w.saturating_mul(5) / 4
            } else {
                base_w
            };
            add_edge(adj, u, v, fwd_w);
            add_edge(adj, v, u, rev_w);
        }
    }
}

fn add_module_tree_edges(
    paths: &[String],
    path_to_idx: &BTreeMap<&str, usize>,
    adj: &mut [BTreeMap<usize, u64>],
) {
    let mut by_dir: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (idx, path) in paths.iter().enumerate() {
        by_dir.entry(parent_dir(path)).or_default().push(idx);
    }
    for (dir, members) in &by_dir {
        connect_module_dir(dir, members, paths, path_to_idx, adj);
    }
}

fn connect_module_dir(
    dir: &str,
    members: &[usize],
    paths: &[String],
    path_to_idx: &BTreeMap<&str, usize>,
    adj: &mut [BTreeMap<usize, u64>],
) {
    if let Some(hub_idx) = members.iter().copied().find(|&i| is_module_hub(&paths[i])) {
        connect_hub_edges(dir, hub_idx, members, path_to_idx, adj);
    }
    let dir_len = members.len();
    if !(2..=24).contains(&dir_len) {
        return;
    }
    let sib_w = (8_192_u64 / dir_len as u64).clamp(256, 2_048);
    for (pos, &a) in members.iter().enumerate() {
        for &b in &members[pos + 1..] {
            add_edge(adj, a, b, sib_w);
            add_edge(adj, b, a, sib_w);
        }
    }
}

fn connect_hub_edges(
    dir: &str,
    hub_idx: usize,
    members: &[usize],
    path_to_idx: &BTreeMap<&str, usize>,
    adj: &mut [BTreeMap<usize, u64>],
) {
    for &m in members {
        if m != hub_idx {
            add_edge(adj, hub_idx, m, 12_288);
            add_edge(adj, m, hub_idx, 12_288);
        }
    }
    if dir.is_empty() {
        return;
    }
    let grand = parent_dir(dir);
    if let Some(ph) = lookup_dir_hub(grand, path_to_idx)
        && ph != hub_idx
    {
        add_edge(adj, hub_idx, ph, 10_240);
        add_edge(adj, ph, hub_idx, 10_240);
    }
}

fn lookup_dir_hub(dir: &str, path_to_idx: &BTreeMap<&str, usize>) -> Option<usize> {
    if dir.is_empty() {
        return path_to_idx
            .get("mod.rs")
            .or_else(|| path_to_idx.get("lib.rs"))
            .copied();
    }
    let mod_p = format!("{dir}/mod.rs");
    let lib_p = format!("{dir}/lib.rs");
    path_to_idx
        .get(mod_p.as_str())
        .or_else(|| path_to_idx.get(lib_p.as_str()))
        .copied()
}

fn add_cochange_edges(
    seed_idx: usize,
    co_changes: &[WeightedCoChange],
    path_to_idx: &BTreeMap<&str, usize>,
    adj: &mut [BTreeMap<usize, u64>],
) {
    for wc in co_changes {
        if let Some(&target_idx) = path_to_idx.get(wc.path.as_str())
            && target_idx != seed_idx
        {
            let w = wc.weight_q16.min(Q16_ONE * 8).saturating_mul(2);
            add_edge(adj, seed_idx, target_idx, w);
            add_edge(adj, target_idx, seed_idx, w);
        }
    }
}

fn diffuse_q16(seed_idx: usize, adj: &[BTreeMap<usize, u64>]) -> Vec<u64> {
    let n = adj.len();
    let row_sums: Vec<u64> = adj
        .iter()
        .map(|edges| edges.values().copied().fold(0_u64, u64::saturating_add))
        .collect();
    let gamma = Q16_ONE.saturating_sub(RESTART_ALPHA_Q16);
    let mut heat = vec![0_u64; n];
    heat[seed_idx] = Q16_ONE;

    for _ in 0..DIFFUSION_STEPS {
        let mut next = vec![0_u64; n];
        for (u, edges) in adj.iter().enumerate() {
            let hu = heat[u];
            let sum = row_sums[u];
            if hu == 0 || sum == 0 {
                continue;
            }
            for (&v, &w) in edges {
                let flow = (u128::from(hu) * u128::from(w)) / u128::from(sum);
                next[v] = next[v].saturating_add(u64::try_from(flow).unwrap_or(u64::MAX));
            }
        }
        for (v, val) in next.iter_mut().enumerate() {
            let restart = if v == seed_idx { RESTART_ALPHA_Q16 } else { 0 };
            let prop = (u128::from(gamma) * u128::from(*val)) / u128::from(Q16_ONE);
            *val = restart.saturating_add(u64::try_from(prop).unwrap_or(u64::MAX));
        }
        heat = next;
    }

    let seed_sum = row_sums[seed_idx];
    let mut combined = vec![0_u64; n];
    for v in 0..n {
        if v == seed_idx {
            continue;
        }
        let direct = if seed_sum > 0 {
            adj[seed_idx].get(&v).map_or(0, |&w| {
                ((u128::from(w) * u128::from(Q16_ONE)) / u128::from(seed_sum)) as u64
            })
        } else {
            0
        };
        combined[v] = (heat[v]
            .saturating_mul(3)
            .saturating_add(direct.saturating_mul(2)))
            / 5;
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

fn add_edge(adj: &mut [BTreeMap<usize, u64>], u: usize, v: usize, w: u64) {
    if u == v || w == 0 {
        return;
    }
    let entry = adj[u].entry(v).or_insert(0);
    *entry = entry.saturating_add(w);
}

/// Extracts ASCII identifier tokens of length `>= 3` from a symbol signature string.
pub(crate) fn extract_ident_tokens(sig: &str) -> Vec<&str> {
    let bytes = sig.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if i - start >= 3 {
                out.push(&sig[start..i]);
            }
        } else {
            i += 1;
        }
    }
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

/// Deterministic integer square root (`floor(sqrt(n))`).
#[must_use]
pub(crate) fn isqrt_u64(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = 1_u64 << (u64::BITS - (n - 1).leading_zeros()).div_ceil(2);
    loop {
        let next = (x + n / x) / 2;
        if next >= x {
            return x;
        }
        x = next;
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "unit and property tests for Q16 heat ranking"
)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn weighted_cochange_prefers_small_recent_commits_over_mega_sweeps() {
        let mut log = Vec::new();
        // Commit 0 (recent, 2 files): seed + real_partner
        log.extend_from_slice(b"\x1e\0\nsrc/seed.rs\0src/partner.rs\0");
        // Commit 1 (20 files): seed + 19 bulk files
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
        let graph = FileGraphInput {
            files: vec![
                GraphFile {
                    file_id: 1,
                    path_key: "src/seed.rs".to_owned(),
                },
                GraphFile {
                    file_id: 2,
                    path_key: "src/real_caller.rs".to_owned(),
                },
                GraphFile {
                    file_id: 3,
                    path_key: "src/type_user.rs".to_owned(),
                },
                GraphFile {
                    file_id: 4,
                    path_key: "src/unrelated.rs".to_owned(),
                },
            ],
            decls: vec![
                GraphDecl {
                    file_id: 1,
                    name: "SeedConfig".to_owned(),
                    signature: "pub struct SeedConfig".to_owned(),
                },
                GraphDecl {
                    file_id: 1,
                    name: "run_seed_pass".to_owned(),
                    signature: "pub fn run_seed_pass()".to_owned(),
                },
                GraphDecl {
                    file_id: 3,
                    name: "apply_cfg".to_owned(),
                    signature: "pub fn apply_cfg(cfg: &SeedConfig)".to_owned(),
                },
                GraphDecl {
                    file_id: 4,
                    name: "other_fn".to_owned(),
                    signature: "pub fn other_fn()".to_owned(),
                },
            ],
            calls: vec![GraphCall {
                file_id: 2,
                name: "run_seed_pass".to_owned(),
            }],
        };
        let ranked = compute_ranked_blast("src/seed.rs", Some(&graph), &[]);
        let top2: Vec<&str> = ranked.iter().take(2).map(|r| r.path.as_str()).collect();
        assert!(top2.contains(&"src/real_caller.rs"), "ranked={ranked:?}");
        assert!(top2.contains(&"src/type_user.rs"), "ranked={ranked:?}");
        assert!(ranked.iter().all(|r| r.path != "src/seed.rs"));
    }

    proptest! {
        #[test]
        fn ranked_blast_is_deterministic_permutation_invariant_and_self_free(
            file_count in 3usize..10,
            edges in prop::collection::vec((0usize..10, 0usize..10), 0..20),
        ) {
            let files: Vec<GraphFile> = (0..file_count)
                .map(|i| GraphFile {
                    file_id: (i + 1) as i64,
                    path_key: format!("src/m{i}.rs"),
                })
                .collect();
            let mut decls = Vec::new();
            let mut calls = Vec::new();
            for (k, (u, v)) in edges.iter().enumerate() {
                let u_id = ((u % file_count) + 1) as i64;
                let v_id = ((v % file_count) + 1) as i64;
                let sym = format!("sym_{k}");
                decls.push(GraphDecl {
                    file_id: u_id,
                    name: sym.clone(),
                    signature: format!("pub fn {sym}()"),
                });
                calls.push(GraphCall {
                    file_id: v_id,
                    name: sym,
                });
            }
            let g1 = FileGraphInput {
                files: files.clone(),
                decls: decls.clone(),
                calls: calls.clone(),
            };
            let mut files_rev = files;
            files_rev.reverse();
            let mut decls_rev = decls;
            decls_rev.reverse();
            let mut calls_rev = calls;
            calls_rev.reverse();
            let g2 = FileGraphInput {
                files: files_rev,
                decls: decls_rev,
                calls: calls_rev,
            };
            let r1 = compute_ranked_blast("src/m0.rs", Some(&g1), &[]);
            let r2 = compute_ranked_blast("src/m0.rs", Some(&g2), &[]);
            prop_assert_eq!(&r1, &r2);
            prop_assert!(r1.iter().all(|r| r.path != "src/m0.rs"));
            for w in r1.windows(2) {
                prop_assert!(w[0].score > w[1].score || (w[0].score == w[1].score && w[0].path < w[1].path));
            }
        }
    }
}
