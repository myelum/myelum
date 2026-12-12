//! Git `.git` marker classification, worktree/submodule pointer resolution,
//! and `commondir/config` (`core.worktree`) inspection for zero-egress walks.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::egress_fs::{join_if_relative, normalize_lexical, resolve_fs_aware};
use crate::egress_git_config::{read_bounded_utf8_file, read_git_config_core_worktree};

/// Maximum bytes read from a `.git` or `commondir` pointer file.
const MAX_GIT_POINTER_BYTES: usize = 4096;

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

/// Resolve parent repository root(s) referenced by a symlinked `.git` directory.
pub(crate) fn resolve_git_symlink_dir_parent_roots(
    worktree_dir: &Path,
    git_symlink: &Path,
    max_hops: usize,
) -> Result<Vec<PathBuf>, (PathBuf, String)> {
    let raw_target = fs::read_link(git_symlink).map_err(|err| {
        (
            git_symlink.to_path_buf(),
            format!("read_link failed: {err}"),
        )
    })?;
    if raw_target.as_os_str().is_empty() {
        return Err((
            git_symlink.to_path_buf(),
            "malformed .git symlink (empty target)".to_owned(),
        ));
    }
    let target_candidate = join_if_relative(worktree_dir, &raw_target);
    resolve_gitdir_parent_roots(
        worktree_dir,
        git_symlink,
        &target_candidate,
        "git symlink",
        max_hops.saturating_sub(1),
    )
}

/// Resolve parent repository root(s) referenced by a `.git` worktree or submodule pointer file.
pub(crate) fn resolve_git_pointer_parent_roots(
    worktree_dir: &Path,
    git_file: &Path,
    max_hops: usize,
) -> Result<Vec<PathBuf>, (PathBuf, String)> {
    let raw = read_bounded_utf8_file(git_file, MAX_GIT_POINTER_BYTES, "git pointer")?;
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
    resolve_gitdir_parent_roots(
        worktree_dir,
        git_file,
        &gitdir_candidate,
        "gitdir",
        max_hops,
    )
}

fn resolve_gitdir_parent_roots(
    worktree_dir: &Path,
    git_marker: &Path,
    gitdir_candidate: &Path,
    label: &str,
    max_hops: usize,
) -> Result<Vec<PathBuf>, (PathBuf, String)> {
    let lexical_gitdir = normalize_lexical(gitdir_candidate);
    let (gitdir, gitdir_visited) = verify_git_pointer_dir(gitdir_candidate, label, max_hops)?;
    let canon_worktree = fs::canonicalize(worktree_dir).ok();
    if canon_worktree.as_deref() == Some(gitdir.as_path()) {
        return Err((
            git_marker.to_path_buf(),
            format!("cyclic .git marker ({label} targets worktree itself)"),
        ));
    }

    let mut roots = Vec::new();
    let common_dir = collect_commondir_parent(
        &gitdir,
        &lexical_gitdir,
        &gitdir_visited,
        max_hops,
        &mut roots,
    )?;
    if let Some(ref common) = common_dir
        && canon_worktree.as_deref() == Some(common.as_path())
    {
        return Err((
            git_marker.to_path_buf(),
            "cyclic .git marker (commondir targets worktree itself)".to_owned(),
        ));
    }
    if common_dir.is_none() {
        let mut wt_roots = Vec::new();
        let _ = collect_core_worktree_parent(&gitdir, max_hops, &mut wt_roots)?;
        for root in wt_roots {
            if canon_worktree
                .as_deref()
                .is_none_or(|cw| fs::canonicalize(&root).ok().as_deref() != Some(cw))
            {
                push_unique(&mut roots, root);
            }
        }
    }
    collect_dot_git_ancestor_roots(&lexical_gitdir, &mut roots);
    for visited in &gitdir_visited {
        collect_dot_git_ancestor_roots(visited, &mut roots);
    }
    let canonical_had_dot_git = collect_dot_git_ancestor_roots(&gitdir, &mut roots);
    if let Some(ref common) = common_dir
        && !collect_dot_git_ancestor_roots(common, &mut roots)
    {
        push_unique(&mut roots, common.clone());
    }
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
    gitdir_visited: &[PathBuf],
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
    let raw_common = read_bounded_utf8_file(&commondir_file, MAX_GIT_POINTER_BYTES, "git pointer")?;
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
    let mut found_main_root =
        push_verified_dot_git_parent(&lexical_from_gitdir, &common_dir, roots)
            | push_verified_dot_git_parent(&lexical_from_canon, &common_dir, roots)
            | push_dot_git_parent(&common_dir, roots);
    for visited in common_visited.iter().chain(gitdir_visited.iter()) {
        found_main_root |= push_verified_dot_git_parent(visited, &common_dir, roots);
    }
    found_main_root |= collect_core_worktree_parent(&common_dir, max_hops, roots)?;

    if !found_main_root {
        return Err((
            commondir_file,
            "cannot determine main repository root for linked worktree \
             (commondir is not named '.git' and commondir/config has no core.worktree)"
                .to_owned(),
        ));
    }
    Ok(Some(common_dir))
}

fn collect_core_worktree_parent(
    common_dir: &Path,
    max_hops: usize,
    roots: &mut Vec<PathBuf>,
) -> Result<bool, (PathBuf, String)> {
    let config_path = common_dir.join("config");
    let Some(raw_worktree) = read_git_config_core_worktree(&config_path)? else {
        return Ok(false);
    };
    if raw_worktree.is_empty() {
        return Err((
            config_path,
            "malformed git config core.worktree (empty path)".to_owned(),
        ));
    }
    let wt_candidate = join_if_relative(common_dir, Path::new(&raw_worktree));
    let (wt_canon, _visited) =
        verify_git_pointer_dir(&wt_candidate, "git core.worktree", max_hops)?;
    push_unique(roots, normalize_lexical(&wt_candidate));
    push_unique(roots, wt_canon);
    Ok(true)
}

fn push_verified_dot_git_parent(
    path: &Path,
    expected_canonical: &Path,
    roots: &mut Vec<PathBuf>,
) -> bool {
    if path.file_name().and_then(|n| n.to_str()) != Some(".git") {
        return false;
    }
    if fs::canonicalize(path).ok().as_deref() != Some(expected_canonical) {
        return false;
    }
    push_dot_git_parent(path, roots)
}

fn push_dot_git_parent(path: &Path, roots: &mut Vec<PathBuf>) -> bool {
    if path.file_name().and_then(|n| n.to_str()) == Some(".git")
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        push_unique(roots, parent.to_path_buf());
        return true;
    }
    false
}

fn collect_dot_git_ancestor_roots(path: &Path, roots: &mut Vec<PathBuf>) -> bool {
    let mut found = false;
    for anc in path.ancestors() {
        found |= push_dot_git_parent(anc, roots);
    }
    found
}

fn push_unique(out: &mut Vec<PathBuf>, item: PathBuf) {
    if !out.iter().any(|existing| existing == &item) {
        out.push(item);
    }
}
