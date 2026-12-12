//! Fixed 2:1 history-first reciprocal-rank fusion (RRF) for `--blast` ranking.
//!
//! Pure domain logic: zero SQL, filesystem, git subprocess, floating point, or system clock access.
//! Weights are pre-declared constants (`HISTORY_RRF_WEIGHT = 2`, `GRAPH_RRF_WEIGHT = 1`,
//! `RRF_K = 20`) to avoid in-sample tuning across repositories.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract::ImpactRankedPath;
use crate::core::impact_heat::MAX_RANKED_BLAST;

/// Pre-declared fixed RRF weight for Git co-change history candidates.
pub const HISTORY_RRF_WEIGHT: u64 = 2;
/// Pre-declared fixed RRF weight for structural graph/import blast candidates.
pub const GRAPH_RRF_WEIGHT: u64 = 1;
/// RRF smoothing denominator offset (`denominator = RRF_K + zero_based_rank`).
pub const RRF_K: u64 = 20;
/// Fixed-point integer scale for RRF scores (eliminates floating-point drift).
pub const RRF_SCALE: u64 = 1_000_000;
/// Maximum ranked candidates consumed from each list before fusion.
pub const RRF_INPUT_CAP: usize = MAX_RANKED_BLAST;

/// Independently observable blast rankings before and after 2:1 history-first fusion.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlastRankings {
    pub graph: Vec<ImpactRankedPath>,
    pub history: Vec<ImpactRankedPath>,
    pub fused: Vec<ImpactRankedPath>,
}

/// Computes deterministic integer RRF contribution for a 0-based `rank` and `weight`.
#[must_use]
pub const fn rrf_score(rank: usize, weight: u64) -> u64 {
    let denom = RRF_K.saturating_add(rank as u64);
    weight.saturating_mul(RRF_SCALE) / denom
}

/// Fuses history co-change and structural graph rankings with fixed 2:1 history-first RRF.
///
/// Consumes up to `RRF_INPUT_CAP` unique non-seed paths from each list, sums deterministic integer
/// RRF scores, sorts by `score DESC, path ASC`, and truncates to `MAX_RANKED_BLAST`.
#[must_use]
pub fn fuse_blast_rankings(
    seed_path: &str,
    history: &[ImpactRankedPath],
    graph: &[ImpactRankedPath],
) -> Vec<ImpactRankedPath> {
    let mut scores: BTreeMap<&str, u64> = BTreeMap::new();
    accumulate_rrf(seed_path, history, HISTORY_RRF_WEIGHT, &mut scores);
    accumulate_rrf(seed_path, graph, GRAPH_RRF_WEIGHT, &mut scores);

    let mut out: Vec<ImpactRankedPath> = scores
        .into_iter()
        .filter(|&(_, score)| score > 0)
        .map(|(path, score)| ImpactRankedPath {
            path: path.to_owned(),
            score: u32::try_from(score.min(u64::from(u32::MAX))).unwrap_or(u32::MAX),
        })
        .collect();
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    out.truncate(MAX_RANKED_BLAST);
    out
}

/// Builds the full [`BlastRankings`] triple (`graph`, `history`, and 2:1 `fused`).
#[must_use]
pub fn build_blast_rankings(
    seed_path: &str,
    history: Vec<ImpactRankedPath>,
    graph: Vec<ImpactRankedPath>,
) -> BlastRankings {
    let fused = fuse_blast_rankings(seed_path, &history, &graph);
    BlastRankings {
        graph,
        history,
        fused,
    }
}

fn accumulate_rrf<'a>(
    seed_path: &str,
    list: &'a [ImpactRankedPath],
    weight: u64,
    scores: &mut BTreeMap<&'a str, u64>,
) {
    let mut seen: BTreeSet<&'a str> = BTreeSet::new();
    let mut rank = 0_usize;
    for entry in list {
        if rank >= RRF_INPUT_CAP {
            break;
        }
        let path = entry.path.as_str();
        if path == seed_path || !seen.insert(path) {
            continue;
        }
        let contrib = rrf_score(rank, weight);
        let slot = scores.entry(path).or_insert(0);
        *slot = slot.saturating_add(contrib);
        rank += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(path: &str, score: u32) -> ImpactRankedPath {
        ImpactRankedPath {
            path: path.to_owned(),
            score,
        }
    }

    #[test]
    fn fixed_two_to_one_fusion_prioritizes_agreement_then_history_over_graph_only() {
        let history = vec![
            item("tests/history_only.py", 900),
            item("src/both.py", 800),
            item("pyproject.toml", 700),
        ];
        let graph = vec![item("src/graph_only.py", 950), item("src/both.py", 850)];

        let rankings = build_blast_rankings("src/seed.py", history, graph);
        let paths: Vec<&str> = rankings.fused.iter().map(|r| r.path.as_str()).collect();
        // `src/both.py` gets rank-1 history (2e6/21 = 95_238) + rank-1 graph (1e6/21 = 47_619) = 142_857.
        // `tests/history_only.py` gets rank-0 history (2e6/20 = 100_000).
        // `pyproject.toml` gets rank-2 history (2e6/22 = 90_909).
        // `src/graph_only.py` gets rank-0 graph (1e6/20 = 50_000).
        assert_eq!(
            paths,
            vec![
                "src/both.py",
                "tests/history_only.py",
                "pyproject.toml",
                "src/graph_only.py",
            ]
        );
        assert_eq!(rankings.fused[0].score, 142_857);
        assert_eq!(rankings.fused[1].score, 100_000);
        assert_eq!(rankings.fused[2].score, 90_909);
        assert_eq!(rankings.fused[3].score, 50_000);
    }

    #[test]
    fn fusion_excludes_seed_deduplicates_and_preserves_order_when_one_side_empty() {
        let history = vec![
            item("src/seed.rs", 999),
            item("src/a.rs", 500),
            item("src/a.rs", 400),
            item("src/b.rs", 300),
        ];
        let fused_hist_only = fuse_blast_rankings("src/seed.rs", &history, &[]);
        let hist_paths: Vec<&str> = fused_hist_only.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(hist_paths, vec!["src/a.rs", "src/b.rs"]);

        let graph = vec![item("src/g1.rs", 500), item("src/g2.rs", 400)];
        let fused_graph_only = fuse_blast_rankings("src/seed.rs", &[], &graph);
        let graph_paths: Vec<&str> = fused_graph_only.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(graph_paths, vec!["src/g1.rs", "src/g2.rs"]);
    }
}
