//! Recency- and commit-size-weighted co-change parser for Q16 blast diffusion.
//!
//! Pure domain logic: zero SQL, filesystem, git subprocess, or floating-point access.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract::{ImpactRankedPath, detect_secret, validate_relative_path};
use crate::core::impact_heat::Q16_ONE;

/// Commits touching more than this many files are treated as bulk sweeps for weighted co-change.
const MAX_WEIGHTED_COCHANGE_FILES: usize = 64;
/// Maximum non-merge commits accumulated per target for history-first co-change ranking.
const HISTORY_MAX_COMMITS: usize = 100;
/// Maximum files per commit included in history-first co-change scoring (`1 / m`).
const HISTORY_MAX_COMMIT_FILES: usize = 30;
/// Fixed-point integer scale for `1 / files.len()` commit contributions.
const HISTORY_WEIGHT_SCALE: u64 = 1_000_000;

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

    for_each_git_commit(git_log_stdout, |commit_files| {
        flush_weighted_commit(
            commit_files,
            &target_set,
            &mut target_commit_idx,
            &mut scores,
        );
    });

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

/// Parses `\x1e`-separated NUL-delimited `git log` stdout into clean `1 / commit_file_count`
/// history-first co-change rankings per target path (up to 100 commits, skipping >30-file sweeps).
///
/// Preserves all valid co-changed relative paths (including files absent from the L2 symbol graph
/// and non-code config files) and applies no test-file discount.
#[must_use]
pub fn parse_history_co_changed(
    git_log_stdout: &[u8],
    target_paths: &[String],
) -> BTreeMap<String, Vec<ImpactRankedPath>> {
    let target_set: BTreeSet<&str> = target_paths.iter().map(String::as_str).collect();
    let mut scores: BTreeMap<&str, BTreeMap<String, u64>> = BTreeMap::new();
    let mut seen_commits: BTreeMap<&str, usize> = BTreeMap::new();

    for_each_git_commit(git_log_stdout, |commit_files| {
        flush_history_commit(commit_files, &target_set, &mut seen_commits, &mut scores);
    });

    let mut out = BTreeMap::new();
    for target in target_paths {
        let mut items: Vec<ImpactRankedPath> = scores
            .remove(target.as_str())
            .unwrap_or_default()
            .into_iter()
            .filter(|&(_, score)| score > 0)
            .map(|(path, score)| ImpactRankedPath {
                path,
                score: u32::try_from(score.min(u64::from(u32::MAX))).unwrap_or(u32::MAX),
            })
            .collect();
        items.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
        out.insert(target.clone(), items);
    }
    out
}

fn for_each_git_commit<'a>(
    git_log_stdout: &'a [u8],
    mut on_commit: impl FnMut(&mut BTreeSet<&'a str>),
) {
    let mut tokens = git_log_stdout.split(|&b| b == 0);
    let _ = tokens.next_back();

    let mut in_commit = false;
    let mut first_file = false;
    let mut commit_files: BTreeSet<&'a str> = BTreeSet::new();

    for token in tokens {
        if token == b"\x1e" {
            on_commit(&mut commit_files);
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
    on_commit(&mut commit_files);
}

fn flush_history_commit<'a>(
    files: &mut BTreeSet<&str>,
    target_set: &BTreeSet<&'a str>,
    seen_commits: &mut BTreeMap<&'a str, usize>,
    scores: &mut BTreeMap<&'a str, BTreeMap<String, u64>>,
) {
    let m = files.len();
    for &target in target_set {
        if !files.contains(target) {
            continue;
        }
        let count = seen_commits.entry(target).or_insert(0);
        if *count >= HISTORY_MAX_COMMITS {
            continue;
        }
        *count += 1;
        if (2..=HISTORY_MAX_COMMIT_FILES).contains(&m) {
            let delta = HISTORY_WEIGHT_SCALE / u64::try_from(m).unwrap_or(1);
            record_weighted_siblings(scores.entry(target).or_default(), target, files, delta);
        }
    }
    files.clear();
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

/// Deterministic 64-bit FNV-1a hash for ASCII symbol and stem identifiers.
#[must_use]
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Deterministic lowercase ASCII 64-bit FNV-1a hash (zero allocation).
#[must_use]
pub fn fnv1a64_lower(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b.to_ascii_lowercase());
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Invokes `f` for every ASCII identifier token of length `>= 3` inside `bytes`.
pub fn for_each_ident_token(bytes: &[u8], mut f: impl FnMut(&[u8])) {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if i - start >= 3 {
                f(&bytes[start..i]);
            }
        } else {
            i += 1;
        }
    }
}

/// Normalizes an ASCII stem token by trimming simple English plural/gerund suffixes (`-ing`, `-es`, `-s`).
#[must_use]
pub fn normalize_stem_bytes(raw: &[u8]) -> &[u8] {
    if raw.len() >= 7 && raw.ends_with(b"ing") {
        return &raw[..raw.len() - 3];
    }
    if raw.len() >= 6 && raw.ends_with(b"es") && !raw.ends_with(b"ies") {
        return &raw[..raw.len() - 2];
    }
    if raw.len() >= 5 && raw.ends_with(b"s") && !raw.ends_with(b"ss") && !raw.ends_with(b"us") {
        return &raw[..raw.len() - 1];
    }
    raw
}

/// Extracts non-generic normalized stem token hashes from a repository-relative file path.
pub fn for_each_path_stem_hash(path: &str, mut f: impl FnMut(u64)) {
    let file = path.rsplit('/').next().unwrap_or(path);
    let stem = file.rsplit_once('.').map_or(file, |(s, _)| s);
    for raw in stem.split(['_', '-', '.']) {
        if raw.len() < 3 || is_generic_stem_bytes(raw.as_bytes()) {
            continue;
        }
        let norm = normalize_stem_bytes(raw.as_bytes());
        if norm.len() >= 3 && !is_generic_stem_bytes(norm) {
            f(fnv1a64_lower(norm));
        }
    }
}

/// Splits a declared symbol name on `_` and `CamelCase` boundaries and emits normalized token hashes.
pub fn for_each_symbol_subtoken_hash(name: &[u8], mut f: impl FnMut(u64)) {
    let n = name.len();
    let mut i = 0;
    while i < n {
        if !name[i].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        while i < n && name[i].is_ascii_alphabetic() {
            if name[i].is_ascii_uppercase() && name[i - 1].is_ascii_lowercase() {
                break;
            }
            i += 1;
        }
        let tok = &name[start..i];
        if tok.len() >= 4 {
            let norm = normalize_stem_bytes(tok);
            if norm.len() >= 3 && !is_generic_stem_bytes(norm) {
                f(fnv1a64_lower(norm));
            }
        }
    }
}

fn is_generic_stem_bytes(tok: &[u8]) -> bool {
    const GENERIC: &[&[u8]] = &[
        b"mod", b"lib", b"main", b"src", b"test", b"tests", b"store", b"core", b"app", b"cli",
        b"ops", b"type", b"types", b"rule", b"rules", b"common", b"util", b"utils", b"error",
        b"errors", b"data", b"read", b"write", b"check", b"build", b"load", b"args", b"cmd",
        b"run", b"impl", b"v11", b"v16", b"v17", b"v18", b"index",
    ];
    GENERIC.iter().any(|g| tok.eq_ignore_ascii_case(g))
}

/// Deterministic integer square root (`floor(sqrt(n))`).
#[must_use]
pub fn isqrt_u64(n: u64) -> u64 {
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
