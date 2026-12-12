//! Filesystem-aware path resolution, walk state tracking, and directory
//! identity comparison used by `egress`, `egress_git`, and `config_load`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};

use crate::egress::{NO_EGRESS_COMPONENTS, SentinelCheck, SentinelTraceStep};
pub(crate) use crate::egress_git::{
    GitMarkerKind, classify_git_marker, resolve_git_pointer_parent_roots,
    resolve_git_symlink_dir_parent_roots,
};
use crate::redact::scrub_home_paths;

/// Check a single directory for any supported zero-egress sentinel path
/// (`.engram/no-egress` or `.myelum/no-egress`), failing closed on indeterminate I/O errors.
pub(crate) fn check_dir_sentinel(dir: &Path, state: &mut WalkState<'_>) -> Option<SentinelCheck> {
    for (subdir, name) in NO_EGRESS_COMPONENTS {
        let sentinel = dir.join(subdir).join(name);
        match fs::symlink_metadata(&sentinel) {
            Ok(_) => {
                state.record(&sentinel, "sentinel_found", None);
                return Some(SentinelCheck::Found(sentinel));
            }
            Err(err) if is_absent_error(&err) => {}
            Err(err) => {
                let reason = err.to_string();
                state.record(&sentinel, "sentinel_indeterminate", Some(&reason));
                return Some(SentinelCheck::Indeterminate {
                    path: sentinel,
                    reason,
                });
            }
        }
    }
    state.record(dir, "checked_clear", None);
    None
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GitFileVisitAction {
    Follow,
    Skip(&'static str),
    Cycle,
}

pub(crate) struct WalkState<'a> {
    pub(crate) visited_roots: BTreeSet<PathBuf>,
    pub(crate) visited_git_files: BTreeSet<PathBuf>,
    pub(crate) active_git_files: Vec<(PathBuf, PathBuf)>,
    pub(crate) trace: Option<&'a mut Vec<SentinelTraceStep>>,
}

impl<'a> WalkState<'a> {
    pub(crate) fn new(trace: Option<&'a mut Vec<SentinelTraceStep>>) -> Self {
        Self {
            visited_roots: BTreeSet::new(),
            visited_git_files: BTreeSet::new(),
            active_git_files: Vec::new(),
            trace,
        }
    }

    pub(crate) fn record(&mut self, path: &Path, event: &str, detail: Option<&str>) {
        if let Some(steps) = self.trace.as_deref_mut() {
            record_trace_step(steps, path, event, detail);
        }
    }

    pub(crate) fn classify_git_file_visit(
        &self,
        canon_marker: &Path,
        is_direct_target: bool,
    ) -> GitFileVisitAction {
        if let Some(pos) = self
            .active_git_files
            .iter()
            .position(|(marker, _)| marker == canon_marker)
        {
            let parent_dir = &self.active_git_files[pos].1;
            let same_subtree = !is_direct_target
                && self.active_git_files[pos + 1..]
                    .iter()
                    .all(|(_, sub_dir)| sub_dir.starts_with(parent_dir));
            return if same_subtree {
                GitFileVisitAction::Skip("git_pointer_ancestor_skip")
            } else {
                GitFileVisitAction::Cycle
            };
        }
        if self.visited_git_files.contains(canon_marker) {
            return GitFileVisitAction::Skip("git_pointer_visited_skip");
        }
        GitFileVisitAction::Follow
    }
}

pub(crate) fn record_trace_step(
    steps: &mut Vec<SentinelTraceStep>,
    path: &Path,
    event: &str,
    detail: Option<&str>,
) {
    steps.push(SentinelTraceStep {
        path: scrub_home_paths(&path.display().to_string()),
        event: event.to_owned(),
        detail: detail.map(scrub_home_paths),
    });
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DirCompare {
    Same,
    Different,
    Indeterminate(String),
}

pub(crate) fn join_if_relative(base: &Path, target: &Path) -> PathBuf {
    if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.join(target)
    }
}

pub(crate) fn resolve_fs_aware(
    path: &Path,
    max_hops: usize,
    hops: &mut usize,
    visited: &mut Vec<PathBuf>,
) -> Result<PathBuf, (PathBuf, String)> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !cur.as_os_str().is_empty() {
                    visited.push(cur.clone());
                }
                let _ = cur.pop();
            }
            Component::Normal(seg) => {
                cur.push(seg);
                cur = resolve_normal_component(cur, max_hops, hops, visited)?;
            }
        }
    }
    Ok(cur)
}

fn resolve_normal_component(
    cur: PathBuf,
    max_hops: usize,
    hops: &mut usize,
    visited: &mut Vec<PathBuf>,
) -> Result<PathBuf, (PathBuf, String)> {
    match fs::symlink_metadata(&cur) {
        Ok(meta) if meta.file_type().is_symlink() => {
            *hops += 1;
            if *hops > max_hops {
                return Err((cur, "symlink loop detected (too many hops)".to_owned()));
            }
            visited.push(cur.clone());
            let target = fs::read_link(&cur)
                .map_err(|err| (cur.clone(), format!("read_link failed: {err}")))?;
            let next_path =
                join_if_relative(cur.parent().unwrap_or_else(|| Path::new("")), &target);
            let resolved = resolve_fs_aware(&next_path, max_hops, hops, visited)?;
            visited.push(resolved.clone());
            Ok(resolved)
        }
        Ok(_) => Ok(cur),
        Err(err) if is_absent_error(&err) => Ok(cur),
        Err(err) => Err((cur, err.to_string())),
    }
}

pub(crate) fn is_absent_error(err: &io::Error) -> bool {
    matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

pub(crate) fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn compare_directories(pwd: &Path, cwd: &Path) -> DirCompare {
    let mp = match fs::metadata(pwd) {
        Ok(m) => m,
        Err(err) => return DirCompare::Indeterminate(format!("metadata failed: {err}")),
    };
    if !mp.is_dir() {
        return DirCompare::Indeterminate("path is not a directory".to_owned());
    }
    let mc = match fs::metadata(cwd) {
        Ok(m) => m,
        Err(err) => {
            return DirCompare::Indeterminate(format!(
                "metadata failed for current_dir {}: {err}",
                cwd.display()
            ));
        }
    };
    if !mc.is_dir() {
        return DirCompare::Indeterminate(format!(
            "current_dir {} is not a directory",
            cwd.display()
        ));
    }
    compare_verified_dirs(pwd, &mp, cwd, &mc)
}

#[cfg(unix)]
fn compare_verified_dirs(
    _pwd: &Path,
    mp: &fs::Metadata,
    _cwd: &Path,
    mc: &fs::Metadata,
) -> DirCompare {
    use std::os::unix::fs::MetadataExt;
    if mp.dev() == mc.dev() && mp.ino() == mc.ino() {
        DirCompare::Same
    } else {
        DirCompare::Different
    }
}

#[cfg(not(unix))]
fn compare_verified_dirs(
    pwd: &Path,
    _mp: &fs::Metadata,
    cwd: &Path,
    _mc: &fs::Metadata,
) -> DirCompare {
    compare_by_canonicalize(pwd, cwd)
}

#[cfg(any(not(unix), test))]
pub(crate) fn compare_by_canonicalize(pwd: &Path, cwd: &Path) -> DirCompare {
    let cp = match fs::canonicalize(pwd) {
        Ok(p) => p,
        Err(err) => return DirCompare::Indeterminate(format!("canonicalize failed: {err}")),
    };
    let cc = match fs::canonicalize(cwd) {
        Ok(p) => p,
        Err(err) => {
            return DirCompare::Indeterminate(format!(
                "canonicalize failed for current_dir {}: {err}",
                cwd.display()
            ));
        }
    };
    if cp == cc {
        DirCompare::Same
    } else {
        DirCompare::Different
    }
}
