//! Bounded, zero-write L2-seeded discovery and raw-byte pre-filtering for `myelum brief`.

use super::brief_policy::{eligible, safe};
use super::brief_rank::Query;
use super::{Engine, active_cwd};
use engram::source::{
    discovery::enumerate_eligible_files,
    git::inspect_git_worktree,
    paths::{RootHandle, read_confined_file},
    policy::{is_excluded_relative_path, language_for_path},
};
use engram::store::cache::{CacheOpenResult, WorktreeCache};
use engram::store::ledger::LedgerStore;
use std::{
    cmp::Reverse,
    collections::BTreeSet,
    io,
    path::Path,
    time::{Duration, Instant},
};

const MAX_PREFILTER_PATHS: usize = 2_048;
const MAX_SCORE_CANDIDATES: usize = 384;
const MAX_SCAN_BYTES: usize = 12 * 1024 * 1024;
const MAX_RESULTS: usize = 24;
const L2_PROBE_BUDGET: Duration = Duration::from_millis(5);
const L2_PATH_LIMIT: usize = 64;

pub(super) struct Source {
    pub(super) path: String,
    pub(super) text: String,
    pub(super) score: u16,
}

#[derive(Default)]
pub(super) struct Scan {
    pub(super) visited: usize,
    pub(super) bytes: usize,
    pub(super) limited: bool,
    pub(super) sources: Vec<Source>,
}

/// Strictly read-only, <= 5ms probe of Engram's indexed `cache.db` `symbols` table to pre-seed
/// exact declaration-defining paths before any directory scan. Never creates or modifies files.
fn probe_l2_symbol_paths(cwd: &Path, q: &Query) -> BTreeSet<String> {
    let names = q.symbol_names();
    if names.is_empty() {
        return BTreeSet::new();
    }
    let deadline = Instant::now() + L2_PROBE_BUDGET;
    let Ok(data_dir) = engram::store::resolve_data_dir() else {
        return BTreeSet::new();
    };
    let Ok(paths) = engram::store::resolve_registered_root(&data_dir, cwd) else {
        return BTreeSet::new();
    };
    if Instant::now() >= deadline || !paths.cache_db.exists() {
        return BTreeSet::new();
    }
    let Ok(ledger) = LedgerStore::open_strict_read_only_gated_until(paths.clone(), Some(deadline))
    else {
        return BTreeSet::new();
    };
    let project_id = ledger.project_id().to_owned();
    drop(ledger);
    if Instant::now() >= deadline {
        return BTreeSet::new();
    }
    let Ok(CacheOpenResult::Ready(cache)) = WorktreeCache::open_strict_read_only_until(
        &paths.cache_db,
        &project_id,
        &paths.root_id,
        Some(deadline),
    ) else {
        return BTreeSet::new();
    };
    let Ok(rel_paths) = cache.lookup_declaration_paths(&names, L2_PATH_LIMIT) else {
        return BTreeSet::new();
    };
    let cwd_prefix = cwd
        .strip_prefix(&paths.root_path)
        .ok()
        .filter(|p| !p.as_os_str().is_empty())
        .and_then(|p| p.to_str())
        .map(|s| format!("{}/", s.trim_end_matches('/')));
    rel_paths
        .into_iter()
        .filter_map(|p| match &cwd_prefix {
            Some(prefix) => p.strip_prefix(prefix).map(str::to_owned),
            None => Some(p),
        })
        .filter(|p| safe(p))
        .collect()
}

fn collect_candidate_paths(
    root: &RootHandle,
    git: &engram::source::git::GitWorktreeInfo,
    files: &[String],
    engine: Option<&Engine>,
) -> super::Result<Vec<String>> {
    if !files.is_empty() {
        let valid = files.len() <= 48
            && files.iter().all(|p| {
                safe(p)
                    && p.match_indices('/').all(|(i, _)| {
                        matches!(
                            std::fs::symlink_metadata(root.path().join(&p[..i]).join(".git")),
                            Err(e) if e.kind() == io::ErrorKind::NotFound
                        )
                    })
            });
        if !valid {
            return Err("invalid --file scope".into());
        }
        return Ok(files.to_vec());
    }
    if let Some(git_files) = engine.and_then(Engine::git_files) {
        return Ok(git_files
            .iter()
            .filter(|p| safe(p) && language_for_path(p).is_some() && !is_excluded_relative_path(p))
            .cloned()
            .collect());
    }
    Ok(enumerate_eligible_files(root, git)
        .into_iter()
        .map(|(p, _)| p)
        .filter(|p| safe(p))
        .collect())
}

pub(super) fn discover(
    q: &Query,
    files: &[String],
    engine: Option<&Engine>,
) -> super::Result<Scan> {
    let cwd = active_cwd().map_err(|_| "working directory unavailable")?;
    let identity =
        engram::store::path_fs_identity(&cwd).map_err(|_| "cannot verify working directory")?;
    let git = inspect_git_worktree(&cwd);
    let root =
        RootHandle::open(cwd.clone(), &identity).map_err(|_| "cannot open working directory")?;
    let l2_hits = if files.is_empty() {
        probe_l2_symbol_paths(&cwd, q)
    } else {
        BTreeSet::new()
    };
    let mut paths = collect_candidate_paths(&root, &git, files, engine)?;
    // L2 symbol hits first, then path/subword affinity, then live dirty files, then path order.
    paths.sort_by_cached_key(|p| {
        (
            !l2_hits.contains(p),
            Reverse(q.affinity(p)),
            !engine.is_some_and(|e| e.relevant(p)),
            p.clone(),
        )
    });
    paths.dedup();
    Ok(scan_candidates(&root, &git, paths, q, &l2_hits, engine))
}

fn scan_candidates(
    root: &RootHandle,
    git: &engram::source::git::GitWorktreeInfo,
    paths: Vec<String>,
    q: &Query,
    l2_hits: &BTreeSet<String>,
    engine: Option<&Engine>,
) -> Scan {
    let mut scan = Scan::default();
    let mut scored_candidates = 0usize;
    let mut defined_names = BTreeSet::new();
    for path in paths {
        let is_l2 = l2_hits.contains(&path);
        let aff = q.affinity(&path);
        let is_rel = engine.is_some_and(|e| e.relevant(&path));
        if !l2_hits.is_empty()
            && !is_l2
            && aff == 0
            && !is_rel
            && !scan.sources.is_empty()
            && q.has_all_strong_definitions(&defined_names)
        {
            break;
        }
        if scan.visited >= MAX_PREFILTER_PATHS
            || scored_candidates >= MAX_SCORE_CANDIDATES
            || scan.bytes >= MAX_SCAN_BYTES
        {
            scan.limited = true;
            break;
        }
        scan.visited += 1;
        let Ok(read) = read_confined_file(root, &path, true, Some(git.common_dir.as_deref()))
        else {
            continue;
        };
        scan.bytes += read.bytes.len();
        if !is_l2 && aff == 0 && !q.matches_raw_bytes(&read.bytes) {
            continue;
        }
        scored_candidates += 1;
        let Ok(text) = String::from_utf8(read.bytes) else {
            continue;
        };
        if text.contains('\0') {
            continue;
        }
        let score = q.file_score(&path, &text);
        if score > 0 && eligible(&text) {
            if !l2_hits.is_empty() {
                q.record_defined_names(&text, &mut defined_names);
            }
            scan.sources.push(Source { path, text, score });
        }
    }
    scan.sources.sort_by_key(|src| Reverse(src.score));
    scan.limited |= scan.sources.len() > MAX_RESULTS;
    scan.sources.truncate(MAX_RESULTS);
    scan
}
