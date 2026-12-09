//! Recency- and commit-size-weighted co-change parser for Q16 blast diffusion.
//!
//! Pure domain logic: zero SQL, filesystem, git subprocess, or floating-point access.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract::{detect_secret, validate_relative_path};
use crate::core::impact_heat::Q16_ONE;

/// Commits touching more than this many files are treated as bulk sweeps for weighted co-change.
const MAX_WEIGHTED_COCHANGE_FILES: usize = 64;

/// Recency- and commit-size-weighted co-change entry for one sibling path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeightedCoChange {
    pub path: String,
    pub weight_q16: u64,
}

/// Parses `\x1e`-separated NUL-delimited `git log` stdout into recency- and commit-size-weighted
/// co-change scores per target path.
#[must_use]
pub fn parse_weighted_co_changed(
    git_log_stdout: &[u8],
    target_paths: &[String],
) -> BTreeMap<String, Vec<WeightedCoChange>> {
    let target_set: BTreeSet<&str> = target_paths.iter().map(String::as_str).collect();
    let mut scores: BTreeMap<&str, BTreeMap<String, u64>> = BTreeMap::new();
    let mut target_commit_idx: BTreeMap<&str, u64> = BTreeMap::new();

    let mut tokens = git_log_stdout.split(|&b| b == 0);
    let _ = tokens.next_back();

    let mut in_commit = false;
    let mut first_file = false;
    let mut commit_files: BTreeSet<&str> = BTreeSet::new();

    for token in tokens {
        if token == b"\x1e" {
            flush_weighted_commit(
                &mut commit_files,
                &target_set,
                &mut target_commit_idx,
                &mut scores,
            );
            in_commit = true;
            first_file = true;
            continue;
        }
        if !in_commit {
            continue;
        }
        let raw_path = if first_file {
            first_file = false;
            token.strip_prefix(b"\n").unwrap_or(token)
        } else {
            token
        };
        if raw_path.is_empty() {
            continue;
        }
        let Ok(path) = std::str::from_utf8(raw_path) else {
            continue;
        };
        if validate_relative_path(path, "coChanged").is_ok() && detect_secret(path).is_none() {
            commit_files.insert(path);
        }
    }
    flush_weighted_commit(
        &mut commit_files,
        &target_set,
        &mut target_commit_idx,
        &mut scores,
    );

    let mut out = BTreeMap::new();
    for target in target_paths {
        let mut items: Vec<WeightedCoChange> = scores
            .remove(target.as_str())
            .unwrap_or_default()
            .into_iter()
            .map(|(path, weight_q16)| WeightedCoChange { path, weight_q16 })
            .collect();
        items.sort_by(|a, b| {
            b.weight_q16
                .cmp(&a.weight_q16)
                .then_with(|| a.path.cmp(&b.path))
        });
        out.insert(target.clone(), items);
    }
    out
}

fn flush_weighted_commit<'a>(
    files: &mut BTreeSet<&str>,
    target_set: &BTreeSet<&'a str>,
    commit_indices: &mut BTreeMap<&'a str, u64>,
    scores: &mut BTreeMap<&'a str, BTreeMap<String, u64>>,
) {
    let m = files.len();
    if !(2..=MAX_WEIGHTED_COCHANGE_FILES).contains(&m) {
        files.clear();
        return;
    }
    let denom = (m as u64).saturating_sub(1);
    let size_denom = if m <= 8 {
        denom
    } else {
        (denom.saturating_mul(denom) / 4).max(denom)
    };
    for &target in target_set {
        if !files.contains(target) {
            continue;
        }
        let idx = commit_indices.entry(target).or_insert(0);
        let recency_q16 = ((Q16_ONE * 24) / (24 + *idx)).max(4_096);
        *idx = idx.saturating_add(1);
        let delta = (recency_q16 / size_denom).max(16);
        record_weighted_siblings(scores.entry(target).or_default(), target, files, delta);
    }
    files.clear();
}

fn record_weighted_siblings(
    entry: &mut BTreeMap<String, u64>,
    target: &str,
    files: &BTreeSet<&str>,
    delta: u64,
) {
    for &sibling in files {
        if sibling != target {
            let w = entry.entry(sibling.to_owned()).or_insert(0);
            *w = w.saturating_add(delta);
        }
    }
}
