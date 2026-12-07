//! Filesystem-aware path resolution, Git worktree/submodule `.git` pointer
//! resolution, and directory identity comparison used by `egress` and `config_load`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, ErrorKind, Read as _};
use std::path::{Component, Path, PathBuf};

use crate::egress::SentinelTraceStep;
use crate::redact::scrub_home_paths;

/// Maximum bytes read from a `.git` or `commondir` pointer file.
const MAX_GIT_POINTER_BYTES: usize = 4096;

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

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GitMarkerKind {
    Dir,
    PointerFile,
    SymlinkDir,
    Error(String),
}

pub(crate) fn classify_git_marker(git_marker: &Path, meta: &fs::Metadata) -> GitMarkerKind {
    if meta.file_type().is_dir() {
        return GitMarkerKind::Dir;
    }
    if meta.file_type().is_file() {
        return GitMarkerKind::PointerFile;
    }
    if meta.file_type().is_symlink() {
        return match fs::metadata(git_marker) {
            Ok(target) if target.is_dir() => GitMarkerKind::SymlinkDir,
            Ok(target) if target.is_file() => GitMarkerKind::PointerFile,
            Ok(_) => GitMarkerKind::Error("unexpected .git symlink target type".to_owned()),
            Err(err) => GitMarkerKind::Error(err.to_string()),
        };
    }
    GitMarkerKind::Error("unexpected .git entry type".to_owned())
}

/// Resolve parent repository root(s) referenced by a `.git` worktree or submodule pointer file.
pub(crate) fn resolve_git_pointer_parent_roots(
    worktree_dir: &Path,
    git_file: &Path,
    max_hops: usize,
) -> Result<Vec<PathBuf>, (PathBuf, String)> {
    let raw = read_bounded_small_file(git_file)?;
    let first_line = raw.lines().next().unwrap_or("").trim();
    let Some(raw_gitdir) = first_line.strip_prefix("gitdir:").map(str::trim) else {
        return Err((
            git_file.to_path_buf(),
            "malformed .git pointer file (missing 'gitdir:')".to_owned(),
        ));
    };
    if raw_gitdir.is_empty() {
        return Err((
            git_file.to_path_buf(),
            "malformed .git pointer file (empty gitdir path)".to_owned(),
        ));
    }

    let gitdir_candidate = join_if_relative(worktree_dir, Path::new(raw_gitdir));
    let lexical_gitdir = normalize_lexical(&gitdir_candidate);
    let (gitdir, gitdir_visited) = verify_git_pointer_dir(&gitdir_candidate, "gitdir", max_hops)?;
    let canon_worktree = fs::canonicalize(worktree_dir).ok();
    if canon_worktree.as_deref() == Some(gitdir.as_path()) {
        return Err((
            git_file.to_path_buf(),
            "cyclic .git pointer (gitdir targets worktree itself)".to_owned(),
        ));
    }

    let mut roots = Vec::new();
    let common_dir = collect_commondir_parent(&gitdir, &lexical_gitdir, max_hops, &mut roots)?;
    if let Some(ref common) = common_dir
        && canon_worktree.as_deref() == Some(common.as_path())
    {
        return Err((
            git_file.to_path_buf(),
            "cyclic .git pointer (commondir targets worktree itself)".to_owned(),
        ));
    }
    collect_dot_git_ancestor_roots(&lexical_gitdir, &mut roots);
    for visited in &gitdir_visited {
        collect_dot_git_ancestor_roots(visited, &mut roots);
    }
    let canonical_had_dot_git = collect_dot_git_ancestor_roots(&gitdir, &mut roots);
    if roots.is_empty() || (common_dir.is_none() && !canonical_had_dot_git) {
        push_unique(&mut roots, gitdir);
    }
    Ok(roots)
}

fn verify_git_pointer_dir(
    candidate: &Path,
    label: &str,
    max_hops: usize,
) -> Result<(PathBuf, Vec<PathBuf>), (PathBuf, String)> {
    let mut hops = 0usize;
    let mut visited = Vec::new();
    let _ = resolve_fs_aware(candidate, max_hops, &mut hops, &mut visited)?;
    let canonical = fs::canonicalize(candidate).map_err(|err| {
        (
            candidate.to_path_buf(),
            format!("broken {label} target: {err}"),
        )
    })?;
    let meta = fs::metadata(&canonical).map_err(|err| {
        (
            canonical.clone(),
            format!("unreadable {label} target: {err}"),
        )
    })?;
    if !meta.is_dir() {
        return Err((
            canonical,
            format!("invalid {label} target: expected directory"),
        ));
    }
    Ok((canonical, visited))
}

fn collect_commondir_parent(
    gitdir: &Path,
    lexical_gitdir: &Path,
    max_hops: usize,
    roots: &mut Vec<PathBuf>,
) -> Result<Option<PathBuf>, (PathBuf, String)> {
    let commondir_file = gitdir.join("commondir");
    match fs::symlink_metadata(&commondir_file) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err((commondir_file, err.to_string())),
    }
    let meta = fs::metadata(&commondir_file).map_err(|err| {
        (
            commondir_file.clone(),
            format!("unreadable git commondir file: {err}"),
        )
    })?;
    if !meta.is_file() {
        return Err((
            commondir_file,
            "invalid git commondir entry: expected regular file".to_owned(),
        ));
    }
    let raw_common = read_bounded_small_file(&commondir_file)?;
    let common_rel = raw_common.lines().next().unwrap_or("").trim();
    if common_rel.is_empty() {
        return Err((
            commondir_file,
            "malformed git commondir file (empty path)".to_owned(),
        ));
    }
    let common_candidate = join_if_relative(gitdir, Path::new(common_rel));
    let (common_dir, common_visited) =
        verify_git_pointer_dir(&common_candidate, "git commondir", max_hops)?;

    let lexical_from_gitdir =
        normalize_lexical(&join_if_relative(lexical_gitdir, Path::new(common_rel)));
    let lexical_from_canon = normalize_lexical(&common_candidate);
    collect_dot_git_ancestor_roots(&lexical_from_gitdir, roots);
    collect_dot_git_ancestor_roots(&lexical_from_canon, roots);
    for visited in &common_visited {
        collect_dot_git_ancestor_roots(visited, roots);
    }
    if !collect_dot_git_ancestor_roots(&common_dir, roots) {
        push_unique(roots, common_dir.clone());
    }
    Ok(Some(common_dir))
}

fn collect_dot_git_ancestor_roots(path: &Path, roots: &mut Vec<PathBuf>) -> bool {
    let mut found = false;
    for anc in path.ancestors() {
        if anc.file_name().and_then(|n| n.to_str()) == Some(".git")
            && let Some(parent) = anc.parent()
            && !parent.as_os_str().is_empty()
        {
            push_unique(roots, parent.to_path_buf());
            found = true;
        }
    }
    found
}

fn push_unique(out: &mut Vec<PathBuf>, item: PathBuf) {
    if !out.iter().any(|existing| existing == &item) {
        out.push(item);
    }
}

fn join_if_relative(base: &Path, target: &Path) -> PathBuf {
    if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.join(target)
    }
}

fn read_bounded_small_file(path: &Path) -> Result<String, (PathBuf, String)> {
    let file = fs::File::open(path).map_err(|err| (path.to_path_buf(), err.to_string()))?;
    let mut buf = Vec::new();
    file.take((MAX_GIT_POINTER_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|err| (path.to_path_buf(), err.to_string()))?;
    if buf.len() > MAX_GIT_POINTER_BYTES {
        return Err((
            path.to_path_buf(),
            format!("git pointer file exceeds {MAX_GIT_POINTER_BYTES} bytes"),
        ));
    }
    String::from_utf8(buf).map_err(|err| (path.to_path_buf(), err.to_string()))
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
