//! Bounded dirty/untracked file discovery with persisted wrap-around watermark,
//! pre-descent directory pruning, pre-read byte reservation, and exhaustive paged `index`
//! enumeration (`ARCHITECTURE.md:150`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::{Duration, Instant};

use crate::contract::{DomainError, SkippedCounts};
use crate::source::git::{
    GitWorktreeInfo, compute_worktree_baseline, read_git_index_hints_for_git,
};
pub use crate::source::indexing::can_stat_skip_bulk_file;
use crate::source::parser::PARSER_VERSION;
use crate::source::paths::{
    IgnoreDecision, RepoIgnoreCache, RootHandle, is_excluded_relative_path, language_for_path,
    metadata_mtime_ns,
};
use crate::source::refresh::refresh_deferring_restamp;
pub use crate::source::refresh::{
    PublishFileInput, RefreshOutcome, RefreshTarget, publish_verified_read, refresh_single_file,
};
pub(crate) use crate::source::refresh::{build_cached_rows, is_cached_row_unchanged};
use crate::source::walk::{
    NestedBoundaries, build_pruned_walker, classify_walk_error, probe_dir_gitignore,
    walk_worktree_files,
};
use crate::store::cache::{RowRestamp, WorktreeCache};

/// Maximum time reserved for pre-FTS dirty discovery inside the 50 ms service deadline.
pub const DISCOVERY_TIME_RESERVE: Duration = Duration::from_millis(10);
/// Maximum filesystem metadata probes per bounded discovery pass.
pub const MAX_DISCOVERY_PROBES: usize = 64;
/// Maximum changed files hashed/parsed/published per bounded discovery pass.
pub const MAX_DISCOVERY_CHANGED_FILES: usize = 4;
/// Maximum raw input bytes reserved/parsed per bounded discovery pass (256 KiB).
pub const MAX_DISCOVERY_INPUT_BYTES: u64 = 256 * 1024;

/// Summary of one bounded pre-FTS discovery pass.
#[derive(Debug, Default)]
pub struct DiscoveryReport {
    pub exhausted: bool,
    pub published_any: bool,
}

/// Runs one bounded pre-FTS discovery pass within `DISCOVERY_TIME_RESERVE`, persisting a
/// wrap-around watermark across tracked and untracked passes (`ARCHITECTURE.md:150`).
pub fn run_bounded_discovery(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    cache: &mut WorktreeCache,
    now_secs: i64,
    skipped: &mut SkippedCounts,
) -> Result<DiscoveryReport, DomainError> {
    let start = Instant::now();
    let meta = cache.read_meta()?;
    let baseline = compute_worktree_baseline(root.path(), git);
    let (mut phase, mut cursor) = if meta.baseline_id != baseline {
        ("tracked".to_owned(), String::new())
    } else {
        (meta.discovery_phase, meta.discovery_cursor)
    };

    let mut report = DiscoveryReport::default();
    let mut state = DiscoveryState {
        start,
        probes: 0,
        changed_files: 0,
        reserved_bytes: 0,
        last_examined: cursor.clone(),
        wrapped: true,
        restamps: Vec::new(),
    };

    if phase == "tracked"
        && let Some(hints) = read_git_index_hints_for_git(root.path(), git)
    {
        scan_tracked_hints(
            root,
            git,
            cache,
            hints,
            &cursor,
            now_secs,
            &mut state,
            &mut report,
            skipped,
        )?;
    } else {
        let tracked: BTreeSet<String> = if phase == "untracked" {
            read_git_index_hints_for_git(root.path(), git)
                .map(|m| m.into_keys().collect())
                .unwrap_or_default()
        } else {
            BTreeSet::new()
        };
        scan_walked_files(
            root,
            git,
            cache,
            &tracked,
            &cursor,
            now_secs,
            &mut state,
            &mut report,
            skipped,
        )?;
    }

    if state.wrapped {
        phase = if phase == "tracked" {
            "untracked".to_owned()
        } else {
            "tracked".to_owned()
        };
        cursor.clear();
    } else {
        cursor = state.last_examined;
    }
    // A commit per restamp spent the reserve, so the watermark commit carries them all.
    let _ = cache.update_discovery_watermark(&phase, &cursor, &baseline, &state.restamps)?;
    Ok(report)
}

struct DiscoveryState {
    start: Instant,
    probes: usize,
    changed_files: usize,
    reserved_bytes: u64,
    last_examined: String,
    wrapped: bool,
    /// Racy rows verified unchanged in this pass; at most one per probe.
    restamps: Vec<RowRestamp>,
}

impl DiscoveryState {
    fn at_limit(&self) -> bool {
        self.start.elapsed() >= DISCOVERY_TIME_RESERVE
            || self.probes >= MAX_DISCOVERY_PROBES
            || self.changed_files >= MAX_DISCOVERY_CHANGED_FILES
            || self.reserved_bytes >= MAX_DISCOVERY_INPUT_BYTES
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "bounded discovery loop over git index entries shares budget and watermark state"
)]
fn scan_tracked_hints(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    cache: &mut WorktreeCache,
    hints: BTreeMap<String, crate::source::git::TrackedIndexHint>,
    cursor: &str,
    now_secs: i64,
    st: &mut DiscoveryState,
    report: &mut DiscoveryReport,
    skipped: &mut SkippedCounts,
) -> Result<(), DomainError> {
    for (rel_path, hint) in hints {
        if !cursor.is_empty() && rel_path.as_str() <= cursor {
            continue;
        }
        if !visit_discovery_candidate(
            root,
            git,
            cache,
            &rel_path,
            Some(hint.index_oid.as_str()),
            now_secs,
            st,
            report,
            skipped,
        )? {
            break;
        }
    }
    Ok(())
}

fn record_discovery_walk_errors(
    denied: u32,
    io_other: u32,
    skipped: &mut SkippedCounts,
    report: &mut DiscoveryReport,
) {
    if denied > 0 || io_other > 0 {
        skipped.denied = skipped.denied.saturating_add(denied);
        skipped.busy = skipped.busy.saturating_add(io_other);
        report.exhausted = true;
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "streamed directory walk shares discovery budget and watermark state"
)]
fn scan_walked_files(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    cache: &mut WorktreeCache,
    skip_tracked: &BTreeSet<String>,
    cursor: &str,
    now_secs: i64,
    st: &mut DiscoveryState,
    report: &mut DiscoveryReport,
    skipped: &mut SkippedCounts,
) -> Result<(), DomainError> {
    let (walker, filter_errors) = build_pruned_walker(root.path(), git.common_dir.as_deref());
    for item in walker.build() {
        if st.start.elapsed() >= DISCOVERY_TIME_RESERVE {
            report.exhausted = true;
            st.wrapped = false;
            skipped.discovery_limit += 1;
            break;
        }
        let entry = match item {
            Ok(entry) => entry,
            Err(err) => {
                let (mut denied, mut io_other) = (0u32, 0u32);
                classify_walk_error(&err, &mut denied, &mut io_other);
                record_discovery_walk_errors(denied, io_other, skipped, report);
                continue;
            }
        };
        if let Some(err) = entry.error() {
            let (mut denied, mut io_other) = (0u32, 0u32);
            classify_walk_error(err, &mut denied, &mut io_other);
            record_discovery_walk_errors(denied, io_other, skipped, report);
        }
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            let (mut denied, mut io_other) = (0u32, 0u32);
            probe_dir_gitignore(entry.path(), &mut denied, &mut io_other);
            record_discovery_walk_errors(denied, io_other, skipped, report);
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root.path()) else {
            continue;
        };
        let Some(rel_str) = rel.to_str() else {
            skipped.non_utf8 += 1;
            continue;
        };
        let normalized = rel_str.replace('\\', "/");
        if language_for_path(&normalized).is_none()
            || is_excluded_relative_path(&normalized)
            || skip_tracked.contains(&normalized)
        {
            continue;
        }
        if !cursor.is_empty() && normalized.as_str() <= cursor {
            continue;
        }
        if !visit_discovery_candidate(
            root,
            git,
            cache,
            &normalized,
            None,
            now_secs,
            st,
            report,
            skipped,
        )? {
            break;
        }
    }
    let (filter_denied, filter_io) = filter_errors.snapshot();
    record_discovery_walk_errors(filter_denied, filter_io, skipped, report);
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "single candidate probe and byte-reserved refresh inside bounded discovery"
)]
fn visit_discovery_candidate(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    cache: &mut WorktreeCache,
    rel_path: &str,
    index_oid: Option<&str>,
    now_secs: i64,
    st: &mut DiscoveryState,
    report: &mut DiscoveryReport,
    skipped: &mut SkippedCounts,
) -> Result<bool, DomainError> {
    if st.at_limit() {
        report.exhausted = true;
        st.wrapped = false;
        skipped.discovery_limit += 1;
        return Ok(false);
    }
    st.probes += 1;

    let Some(size_if_dirty) = probe_dirty_size(root, cache, rel_path, index_oid)? else {
        st.last_examined = rel_path.to_owned();
        return Ok(true);
    };

    // Skip an individually over-budget file AND advance the watermark so one large dirty file
    // cannot stall opportunistic discovery indefinitely.
    if size_if_dirty > MAX_DISCOVERY_INPUT_BYTES {
        if size_if_dirty > crate::source::paths::MAX_SOURCE_FILE_BYTES {
            skipped.too_large += 1;
        } else {
            skipped.discovery_limit += 1;
        }
        st.last_examined = rel_path.to_owned();
        return Ok(true);
    }
    // Reserve input bytes BEFORE reading/parsing so discovery never exceeds 256 KiB.
    if st.reserved_bytes.saturating_add(size_if_dirty) > MAX_DISCOVERY_INPUT_BYTES {
        report.exhausted = true;
        st.wrapped = false;
        skipped.discovery_limit += 1;
        return Ok(false);
    }
    st.reserved_bytes = st.reserved_bytes.saturating_add(size_if_dirty);
    st.last_examined = rel_path.to_owned();

    match refresh_deferring_restamp(
        root,
        git,
        cache,
        RefreshTarget {
            rel_path,
            index_oid,
            now_secs,
        },
        skipped,
        &mut st.restamps,
    )? {
        RefreshOutcome::Published(_) | RefreshOutcome::Removed => {
            st.changed_files += 1;
            report.published_any = true;
        }
        RefreshOutcome::Skipped | RefreshOutcome::Unchanged => {}
    }
    Ok(true)
}

/// Result of enumerating eligible worktree files, including whether traversal completed cleanly.
#[derive(Debug, Default)]
pub struct EnumeratedFiles {
    pub entries: Vec<(String, Option<String>)>,
    pub walk_denied: u32,
    pub walk_io_errors: u32,
}

impl EnumeratedFiles {
    /// Returns `true` when the filesystem walk encountered no permission or I/O traversal errors.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.walk_denied == 0 && self.walk_io_errors == 0
    }

    /// Adds any walk-time traversal failures to `skipped`.
    pub fn record_walk_skips(&self, skipped: &mut SkippedCounts) {
        skipped.denied = skipped.denied.saturating_add(self.walk_denied);
        skipped.busy = skipped.busy.saturating_add(self.walk_io_errors);
    }
}

/// Enumerates all eligible source files in a worktree in deterministic binary UTF-8 path order,
/// respecting `.gitignore`, non-overridable exclusions and nested `.git` boundaries
/// (`ARCHITECTURE.md:150, 176`).
#[must_use]
pub fn enumerate_eligible_files(
    root: &RootHandle,
    git: &GitWorktreeInfo,
) -> Vec<(String, Option<String>)> {
    let mut ignore_cache = RepoIgnoreCache::new(root.path(), git.common_dir.as_deref());
    enumerate_eligible_files_with_cache(root, git, &mut ignore_cache).entries
}

/// Enumerates all eligible source files using a caller-owned per-operation `RepoIgnoreCache`
/// so `.gitignore` / `.git/info/exclude` files are parsed at most once across enumeration and
/// subsequent indexing reads, while preserving walk completeness metadata.
#[must_use]
pub fn enumerate_eligible_files_with_cache(
    root: &RootHandle,
    git: &GitWorktreeInfo,
    ignore_cache: &mut RepoIgnoreCache,
) -> EnumeratedFiles {
    let mut merged: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut policy_denied = 0u32;
    if let Some(hints) = read_git_index_hints_for_git(root.path(), git) {
        let mut nested = NestedBoundaries::new(root.path());
        for (path, hint) in hints {
            match ignore_cache.evaluate(&path) {
                IgnoreDecision::Allow if !nested.contains(&path) => {
                    merged.insert(path, Some(hint.index_oid));
                }
                IgnoreDecision::PolicyError => {
                    policy_denied = policy_denied.saturating_add(1);
                }
                _ => {}
            }
        }
    }
    let walked = walk_worktree_files(root.path(), git.common_dir.as_deref());
    for rel in walked.files {
        if merged.contains_key(&rel) {
            continue;
        }
        match ignore_cache.evaluate(&rel) {
            IgnoreDecision::Allow => {
                merged.insert(rel, None);
            }
            IgnoreDecision::PolicyError => {
                policy_denied = policy_denied.saturating_add(1);
            }
            IgnoreDecision::Ignored => {}
        }
    }
    EnumeratedFiles {
        entries: merged.into_iter().collect(),
        walk_denied: walked.denied_errors.saturating_add(policy_denied),
        walk_io_errors: walked.io_errors,
    }
}

/// Probes whether `rel_path` needs refresh; returns `Some(estimated_bytes)` if dirty/deleted, else `None`.
fn probe_dirty_size(
    root: &RootHandle,
    cache: &WorktreeCache,
    rel_path: &str,
    index_oid: Option<&str>,
) -> Result<Option<u64>, DomainError> {
    let cached = cache.get_file(rel_path)?;
    let full = root.path().join(rel_path);
    let Ok(meta) = fs::symlink_metadata(&full) else {
        return Ok(cached.is_some().then_some(0));
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(cached.is_some().then_some(0));
    }
    let Some(row) = cached else {
        return Ok(Some(meta.len()));
    };
    if row.parser_version != PARSER_VERSION || row.index_oid.as_deref() != index_oid {
        return Ok(Some(meta.len()));
    }
    let mtime = metadata_mtime_ns(&meta);
    let size = i64::try_from(meta.len()).unwrap_or(i64::MAX);
    // Racy-git rule: a file modified in the second it was indexed can hide a same-size edit
    // behind an unchanged (size, mtime) pair, so re-hash it (as `can_stat_skip_bulk_file` does).
    let racy = mtime.div_euclid(1_000_000_000) >= row.indexed_at;
    if racy || row.size != size || row.mtime_ns != mtime {
        Ok(Some(meta.len()))
    } else {
        Ok(None)
    }
}
