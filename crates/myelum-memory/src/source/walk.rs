//! Filesystem walk of one worktree root for source discovery: `.gitignore`-aware, sorted,
//! symlink-free traversal that prunes excluded directories and nested `.git` boundaries
//! (nested repos, linked worktrees, submodules) before descent.

use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use ignore::WalkBuilder;

use crate::source::paths::{
    MAX_IGNORE_FILE_BYTES, is_excluded_dir_name, is_excluded_relative_path, language_for_path,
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

/// Result of walking a worktree root: sorted eligible files plus traversal error counts.
#[derive(Debug, Default)]
pub(crate) struct WalkInventory {
    pub(crate) files: Vec<String>,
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

/// Lists every eligible source file under `root` as sorted root-relative `/` paths alongside any
/// traversal or ignore-rule errors that made the inventory incomplete.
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
        if language_for_path(&normalized).is_none() || is_excluded_relative_path(&normalized) {
            continue;
        }
        inventory.files.push(normalized);
    }
    let (filter_denied, filter_io) = filter_errors.snapshot();
    inventory.denied_errors = inventory.denied_errors.saturating_add(filter_denied);
    inventory.io_errors = inventory.io_errors.saturating_add(filter_io);
    inventory
        .files
        .sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    inventory
}
