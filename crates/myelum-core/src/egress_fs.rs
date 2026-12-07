//! Filesystem-aware path resolution, Git worktree/submodule `.git` pointer
//! resolution, and directory identity comparison used by `egress` and `config_load`.

use std::fs;
use std::io::{self, ErrorKind, Read as _};
use std::path::{Component, Path, PathBuf};

/// Maximum bytes read from a `.git` or `commondir` pointer file.
const MAX_GIT_POINTER_BYTES: usize = 4096;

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
    let mut hops = 0usize;
    let mut visited = Vec::new();
    let gitdir = resolve_fs_aware(&gitdir_candidate, max_hops, &mut hops, &mut visited)?;

    let mut roots = Vec::new();
    collect_commondir_parent(&gitdir, max_hops, &mut roots)?;
    for anc in gitdir.ancestors() {
        if anc.file_name().and_then(|n| n.to_str()) == Some(".git")
            && let Some(parent) = anc.parent()
            && !parent.as_os_str().is_empty()
        {
            push_unique(&mut roots, parent.to_path_buf());
        }
    }
    Ok(roots)
}

fn collect_commondir_parent(
    gitdir: &Path,
    max_hops: usize,
    roots: &mut Vec<PathBuf>,
) -> Result<(), (PathBuf, String)> {
    let commondir_file = gitdir.join("commondir");
    match fs::symlink_metadata(&commondir_file) {
        Ok(_) => {}
        Err(err) if is_absent_error(&err) => return Ok(()),
        Err(err) => return Err((commondir_file, err.to_string())),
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
    let mut hops = 0usize;
    let mut visited = Vec::new();
    let common_dir = resolve_fs_aware(&common_candidate, max_hops, &mut hops, &mut visited)?;
    if let Some(parent) = common_dir.parent()
        && !parent.as_os_str().is_empty()
    {
        push_unique(roots, parent.to_path_buf());
    }
    Ok(())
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
