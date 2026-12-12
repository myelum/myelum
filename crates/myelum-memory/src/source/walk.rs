//! Filesystem walk and exhaustive eligible-file enumeration for one worktree root:
//! `.gitignore`-aware, sorted, symlink-free traversal that prunes excluded directories and
//! nested `.git` boundaries before descent while recording unsupported-language diagnostics.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use ignore::WalkBuilder;
use myelum_core::language::{PathLanguage, classify_path};

use crate::contract::SkippedCounts;
use crate::source::git::{GitWorktreeInfo, read_git_index_hints_for_git};
use crate::source::paths::{
    IgnoreDecision, MAX_IGNORE_FILE_BYTES, RepoIgnoreCache, RootHandle, is_excluded_dir_name,
    is_excluded_relative_path,
};
use crate::source::policy::is_reparse_or_symlink;
use crate::store::roots::has_git_entry;

/// Traversal errors observed inside `filter_entry` (e.g. an unreadable directory whose `.git`
/// boundary check returns `PermissionDenied` before `ignore` attempts `readdir`).
#[derive(Clone, Default)]
pub(crate) struct WalkFilterErrors {
    denied: Arc<AtomicU32>,
    io_other: Arc<AtomicU32>,
}

impl WalkFilterErrors {
    pub(crate) fn snapshot(&self) -> (u32, u32) {
        (
            self.denied.load(Ordering::Relaxed),
            self.io_other.load(Ordering::Relaxed),
        )
    }

    fn record_kind(&self, kind: ErrorKind) {
        if kind == ErrorKind::PermissionDenied {
            self.denied.fetch_add(1, Ordering::Relaxed);
        } else {
            self.io_other.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Memoised per-directory test for root-relative paths that sit behind a nested `.git` boundary.
pub(crate) struct NestedBoundaries<'a> {
    root: &'a Path,
    dirs: HashMap<String, bool>,
}

impl<'a> NestedBoundaries<'a> {
    pub(crate) fn new(root: &'a Path) -> Self {
        Self {
            root,
            dirs: HashMap::new(),
        }
    }

    /// True when any directory between the root and `rel_path`'s leaf holds a `.git` entry.
    pub(crate) fn contains(&mut self, rel_path: &str) -> bool {
        rel_path.match_indices('/').any(|(end, _)| {
            let dir = &rel_path[..end];
            if let Some(&nested) = self.dirs.get(dir) {
                return nested;
            }
            let nested = has_git_entry(&self.root.join(dir));
            self.dirs.insert(dir.to_owned(), nested);
            nested
        })
    }
}

/// Builds the sorted, pruned directory walker shared by bounded discovery and full enumeration,
/// returning a handle to any filter-stage traversal errors encountered during nested-`.git` probes.
pub(crate) fn build_pruned_walker(
    root: &Path,
    git_common_dir: Option<&Path>,
) -> (WalkBuilder, WalkFilterErrors) {
    let filter_errors = WalkFilterErrors::default();
    let probe_errors = filter_errors.clone();
    let mut walker = WalkBuilder::new(root);
    walker
        .hidden(false)
        .follow_links(false)
        .parents(false)
        .require_git(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .sort_by_file_name(|a, b| a.as_encoded_bytes().cmp(b.as_encoded_bytes()))
        .filter_entry(move |entry| {
            if entry.depth() == 0 || !entry.file_type().is_some_and(|ft| ft.is_dir()) {
                return true;
            }
            let excluded = entry.file_name().to_str().is_some_and(is_excluded_dir_name);
            if excluded {
                return false;
            }
            match fs::symlink_metadata(entry.path().join(".git")) {
                Ok(_) => false,
                Err(err) if err.kind() == ErrorKind::NotFound => true,
                Err(err) => {
                    // Fail closed (do not descend into an unreadable directory), but record the
                    // error so callers know the walk was partial.
                    probe_errors.record_kind(err.kind());
                    false
                }
            }
        });
    if let Some(common) = git_common_dir {
        let exclude = common.join("info").join("exclude");
        match fs::symlink_metadata(&exclude) {
            Ok(meta)
                if !is_reparse_or_symlink(&meta)
                    && meta.is_file()
                    && meta.len() <= MAX_IGNORE_FILE_BYTES =>
            {
                walker.add_ignore(&exclude);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Ok(_) => filter_errors.record_kind(ErrorKind::PermissionDenied),
            Err(err) => filter_errors.record_kind(err.kind()),
        }
    }
    (walker, filter_errors)
}

/// Checks whether an optional `.gitignore` in `dir` is a symlink, non-regular file, or unreadable,
/// recording a fail-closed error so the walk never mistakes a broken ignore file for clean coverage.
pub(crate) fn probe_dir_gitignore(dir: &Path, denied: &mut u32, io_other: &mut u32) {
    match fs::symlink_metadata(dir.join(".gitignore")) {
        Ok(meta)
            if !is_reparse_or_symlink(&meta)
                && meta.is_file()
                && meta.len() <= MAX_IGNORE_FILE_BYTES => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Ok(_) => *denied = denied.saturating_add(1),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => *denied = denied.saturating_add(1),
        Err(_) => *io_other = io_other.saturating_add(1),
    }
}

/// Result of walking a worktree root: sorted eligible files, recognized unsupported-language
/// counts (post-exclusion), and traversal error counts.
#[derive(Debug, Default)]
pub(crate) struct WalkInventory {
    pub(crate) files: Vec<String>,
    pub(crate) unsupported_languages: BTreeMap<String, u32>,
    pub(crate) denied_errors: u32,
    pub(crate) io_errors: u32,
}

/// Classifies an `ignore::Error` traversal or ignore-rule failure into permission-denied vs other
/// errors so partial inventories are never treated as complete.
pub(crate) fn classify_walk_error(err: &ignore::Error, denied: &mut u32, io_other: &mut u32) {
    match err {
        ignore::Error::Partial(errs) => {
            for inner in errs {
                classify_walk_error(inner, denied, io_other);
            }
        }
        _ => match err.io_error().map(std::io::Error::kind) {
            Some(ErrorKind::PermissionDenied) => {
                *denied = denied.saturating_add(1);
            }
            _ => {
                *io_other = io_other.saturating_add(1);
            }
        },
    }
}

/// Lists every eligible source file under `root` as sorted root-relative `/` paths alongside
/// recognized unsupported-language counts and any traversal or ignore-rule errors.
pub(crate) fn walk_worktree_files(root: &Path, git_common_dir: Option<&Path>) -> WalkInventory {
    let (walker, filter_errors) = build_pruned_walker(root, git_common_dir);
    let mut inventory = WalkInventory::default();
    for item in walker.build() {
        let entry = match item {
            Ok(entry) => entry,
            Err(err) => {
                classify_walk_error(&err, &mut inventory.denied_errors, &mut inventory.io_errors);
                continue;
            }
        };
        if let Some(err) = entry.error() {
            classify_walk_error(err, &mut inventory.denied_errors, &mut inventory.io_errors);
        }
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            probe_dir_gitignore(
                entry.path(),
                &mut inventory.denied_errors,
                &mut inventory.io_errors,
            );
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let Some(rel_str) = rel.to_str() else {
            continue;
        };
        let normalized = rel_str.replace('\\', "/");
        if is_excluded_relative_path(&normalized) {
            continue;
        }
        match classify_path(&normalized) {
            PathLanguage::Supported(_) => inventory.files.push(normalized),
            PathLanguage::Unsupported(lang) => {
                let count = inventory
                    .unsupported_languages
                    .entry(lang.to_owned())
                    .or_insert(0);
                *count = count.saturating_add(1);
            }
            PathLanguage::NonSource => {}
        }
    }
    let (filter_denied, filter_io) = filter_errors.snapshot();
    inventory.denied_errors = inventory.denied_errors.saturating_add(filter_denied);
    inventory.io_errors = inventory.io_errors.saturating_add(filter_io);
    inventory
        .files
        .sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    inventory
}

/// Result of enumerating eligible worktree files, including unsupported-language counts and
/// whether traversal completed cleanly.
#[derive(Debug, Default)]
pub struct EnumeratedFiles {
    pub entries: Vec<(String, Option<String>)>,
    pub unsupported_languages: BTreeMap<String, u32>,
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
/// subsequent indexing reads, while preserving walk completeness and unsupported-language metadata.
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
        unsupported_languages: walked.unsupported_languages,
        walk_denied: walked.denied_errors.saturating_add(policy_denied),
        walk_io_errors: walked.io_errors,
    }
}
