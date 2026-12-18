//! In-process `gix` repository inspection, worktree common-dir resolution, and working-byte
//! Git blob hashing (SHA-1 or SHA-256) without invoking any external `git` executable.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::source::paths::{is_excluded_relative_path, language_for_path, metadata_mtime_ns};

/// Blob hash algorithm matching the bound repository's object format (or SHA-256 outside Git).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobHashAlg {
    Sha1,
    Sha256,
}

/// Discovered Git repository context for one worktree root.
#[derive(Debug, Clone)]
pub struct GitWorktreeInfo {
    pub common_dir: Option<PathBuf>,
    pub git_dir: Option<PathBuf>,
    pub blob_alg: BlobHashAlg,
}

/// One tracked index entry summary used as a fast discovery hint (`ARCHITECTURE.md:150`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedIndexHint {
    pub rel_path: String,
    pub index_oid: String,
    pub index_size: u64,
    pub index_mtime_secs: i64,
}

/// Open options that deny inherited `GIT_*` repo-redirection env vars (`GIT_DIR`,
/// `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, etc.) so `gix` always inspects
/// the explicitly bound root while preserving user/system `safe.directory` configuration.
fn root_bound_open_options() -> gix::open::Options {
    let mut perms = gix::open::Permissions::all();
    perms.config.env = false;
    perms.env.git_prefix = gix::sec::Permission::Deny;
    perms.env.objects = gix::sec::Permission::Deny;
    gix::open::Options::default().permissions(perms)
}

pub(super) fn discover_root_bound(path: &Path) -> Option<gix::Repository> {
    gix::discover_opts(path, Default::default(), root_bound_open_options()).ok()
}

/// Discovers Git metadata in-process using `gix` (no external `git` subprocess).
/// Only attaches `git_dir` / `common_dir` when `canonical_root` matches the repository's canonical
/// worktree root; subdirectories nested inside a Git repo are treated as non-Git roots so
/// parent-relative index paths/OIDs are never emitted.
#[must_use]
pub fn inspect_git_worktree(canonical_root: &Path) -> GitWorktreeInfo {
    let non_git = || GitWorktreeInfo {
        common_dir: None,
        git_dir: None,
        blob_alg: BlobHashAlg::Sha256,
    };
    let Some(repo) = discover_root_bound(canonical_root) else {
        return non_git();
    };
    let is_worktree_root = repo
        .workdir()
        .and_then(|w| fs::canonicalize(w).ok())
        .as_deref()
        == Some(canonical_root);
    if !is_worktree_root {
        return non_git();
    }
    let common_dir = fs::canonicalize(repo.common_dir()).ok();
    let git_dir = fs::canonicalize(repo.git_dir()).ok();
    let blob_alg = match repo.object_hash() {
        gix::hash::Kind::Sha1 => BlobHashAlg::Sha1,
        gix::hash::Kind::Sha256 => BlobHashAlg::Sha256,
        _ => BlobHashAlg::Sha256,
    };
    GitWorktreeInfo {
        common_dir,
        git_dir,
        blob_alg,
    }
}

/// Finds the Git worktree containing `path` and returns its canonical top and common dir.
/// `None` outside Git, in a bare repository, when `path` lies outside the discovered worktree
/// (`core.worktree`), or when `inspect_git_worktree` would not treat the top as Git.
#[must_use]
pub fn discover_worktree_top(path: &Path) -> Option<(PathBuf, PathBuf)> {
    let canonical = fs::canonicalize(path).ok()?;
    let repo = discover_root_bound(&canonical)?;
    let top = fs::canonicalize(repo.workdir()?).ok()?;
    if !canonical.starts_with(&top) {
        return None;
    }
    let common_dir = inspect_git_worktree(&top).common_dir?;
    Some((top, common_dir))
}

/// Computes the exact working-byte blob digest:
/// `hash("blob " + decimal_length + NUL + bytes)` tagged as `sha1:<hex>` or `sha256:<hex>`.
/// Never runs clean/smudge filters and never writes Git objects (`ARCHITECTURE.md:155`).
#[must_use]
pub fn hash_working_blob(alg: BlobHashAlg, bytes: &[u8]) -> String {
    let header = format!("blob {}\0", bytes.len());
    match alg {
        BlobHashAlg::Sha1 => {
            let mut h = Sha1::new();
            h.update(header.as_bytes());
            h.update(bytes);
            format!("sha1:{}", hex::encode(h.finalize()))
        }
        BlobHashAlg::Sha256 => {
            let mut h = Sha256::new();
            h.update(header.as_bytes());
            h.update(bytes);
            format!("sha256:{}", hex::encode(h.finalize()))
        }
    }
}

/// Reads the current Git HEAD commit hash as lowercase hex in-process via `gix`
/// (returns `None` outside Git, on unborn HEAD, or if discovery fails).
#[must_use]
pub fn read_git_head_hex(canonical_root: &Path) -> Option<String> {
    let repo = discover_root_bound(canonical_root)?;
    let is_worktree_root = repo
        .workdir()
        .and_then(|w| fs::canonicalize(w).ok())
        .as_deref()
        == Some(canonical_root);
    if !is_worktree_root {
        return None;
    }
    repo.head_id().ok().map(|id| id.to_hex().to_string())
}

/// Result of inspecting a canonical path as a Git worktree root in-process via `gix`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorktreeRootInspect {
    /// Path is outside Git, a bare repo, or a subdirectory rather than the worktree root.
    NotWorktreeRoot,
    /// Path is the exact canonical worktree root.
    WorktreeRoot {
        /// Lowercase hex HEAD commit OID, or `None` on an unborn HEAD.
        head_oid: Option<String>,
        /// `Some(Ok(paths))` when all tracked index entries decoded as UTF-8,
        /// `Some(Err(()))` when any tracked index entry had non-UTF-8 bytes,
        /// `None` if `gix` could not read the index (caller may fall back to `git ls-files`).
        tracked_paths: Option<Result<BTreeSet<String>, ()>>,
    },
}

/// Inspects `canonical_root` in a single in-process `gix` open: verifies exact worktree root,
/// resolves `HEAD` (handling unborn HEAD), and enumerates tracked index paths up to `max_files + 1`.
#[must_use]
pub fn inspect_worktree_root_and_tracked(
    canonical_root: &Path,
    max_files: usize,
) -> WorktreeRootInspect {
    let Some(repo) = discover_root_bound(canonical_root) else {
        return WorktreeRootInspect::NotWorktreeRoot;
    };
    let is_worktree_root = repo
        .workdir()
        .and_then(|w| fs::canonicalize(w).ok())
        .as_deref()
        == Some(canonical_root);
    if !is_worktree_root {
        return WorktreeRootInspect::NotWorktreeRoot;
    }
    let head_oid = repo.head_id().ok().map(|id| id.to_hex().to_string());
    let tracked_paths = match repo.index_or_empty() {
        Ok(index) => Some(collect_all_tracked_paths(&index, max_files)),
        Err(_) => None,
    };
    WorktreeRootInspect::WorktreeRoot {
        head_oid,
        tracked_paths,
    }
}

fn collect_all_tracked_paths(
    index: &gix::index::State,
    max_files: usize,
) -> Result<BTreeSet<String>, ()> {
    let mut out = BTreeSet::new();
    for entry in index.entries() {
        let path_bytes = entry.path(index);
        let rel = std::str::from_utf8(path_bytes.as_ref()).map_err(|_| ())?;
        if out.insert(rel.to_owned()) && out.len() > max_files {
            break;
        }
    }
    Ok(out)
}

/// Computes a lightweight baseline identifier for the current Git HEAD + index file state
/// (or root dir mtime outside Git) so discovery invalidates its watermark when baseline changes.
#[must_use]
pub fn compute_worktree_baseline(root: &Path, git: &GitWorktreeInfo) -> String {
    let mut h = Sha256::new();
    if let Some(git_dir) = &git.git_dir {
        if let Ok(repo) = gix::open_opts(root, root_bound_open_options())
            && let Ok(head_id) = repo.head_id()
        {
            h.update(head_id.to_hex().to_string().as_bytes());
        }
        let idx_path = git_dir.join("index");
        if let Ok(meta) = fs::metadata(&idx_path) {
            h.update(meta.len().to_le_bytes());
            h.update(metadata_mtime_ns(&meta).to_le_bytes());
        }
    } else if let Ok(meta) = fs::metadata(root) {
        h.update(metadata_mtime_ns(&meta).to_le_bytes());
    }
    hex::encode(h.finalize())[..16].to_owned()
}

/// Reads eligible tracked source file hints from the Git index in deterministic binary path order.
/// Returns `None` outside Git repositories or if the index cannot be opened.
#[must_use]
pub fn read_git_index_hints(root: &Path) -> Option<BTreeMap<String, TrackedIndexHint>> {
    let repo = gix::open_opts(root, root_bound_open_options()).ok()?;
    let index = repo.index_or_empty().ok()?;
    Some(collect_index_hints(&index))
}

/// Reads eligible tracked source file hints directly from `git.git_dir/index` via
/// `gix::index::File::at`, bypassing full `gix::open` config discovery on every call.
/// Falls back to `read_git_index_hints` when the direct index file is absent or unreadable.
#[must_use]
pub fn read_git_index_hints_for_git(
    root: &Path,
    git: &GitWorktreeInfo,
) -> Option<BTreeMap<String, TrackedIndexHint>> {
    let git_dir = git.git_dir.as_deref()?;
    let index_path = git_dir.join("index");
    let hash_kind = match git.blob_alg {
        BlobHashAlg::Sha1 => gix::hash::Kind::Sha1,
        BlobHashAlg::Sha256 => gix::hash::Kind::Sha256,
    };
    if let Ok(index) = gix::index::File::at(
        &index_path,
        hash_kind,
        false,
        gix::index::decode::Options::default(),
    ) {
        return Some(collect_index_hints(&index));
    }
    read_git_index_hints(root)
}

fn collect_index_hints(index: &gix::index::State) -> BTreeMap<String, TrackedIndexHint> {
    let mut map = BTreeMap::new();
    for entry in index.entries() {
        let path_bytes = entry.path(index);
        let Ok(rel_path) = std::str::from_utf8(path_bytes.as_ref()) else {
            continue;
        };
        if language_for_path(rel_path).is_none() || is_excluded_relative_path(rel_path) {
            continue;
        }
        let oid = entry.id.to_hex().to_string();
        map.insert(
            rel_path.to_owned(),
            TrackedIndexHint {
                rel_path: rel_path.to_owned(),
                index_oid: oid,
                index_size: u64::from(entry.stat.size),
                index_mtime_secs: i64::from(entry.stat.mtime.secs),
            },
        );
    }
    map
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test fixture setup"
)]
mod tests {
    use std::process::Command;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn sha1_blob_matches_canonical_git_hash_object() {
        // Known git hash-object for "hello\n": ce013625030ba8dba906f756967f9e9ca394464a
        assert_eq!(
            hash_working_blob(BlobHashAlg::Sha1, b"hello\n"),
            "sha1:ce013625030ba8dba906f756967f9e9ca394464a"
        );
        let s256 = hash_working_blob(BlobHashAlg::Sha256, b"hello\n");
        assert!(s256.starts_with("sha256:") && s256.len() == 71);
    }

    #[test]
    fn direct_gix_index_reader_matches_repo_open_and_handles_empty_or_non_git() {
        let tmp = TempDir::new().unwrap();
        let non_git = tmp.path().join("plain");
        fs::create_dir_all(&non_git).unwrap();
        let plain_info = inspect_git_worktree(&non_git);
        assert!(read_git_index_hints_for_git(&non_git, &plain_info).is_none());

        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        let git_ok = Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", tmp.path())
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .is_ok_and(|s| s.success());
        if !git_ok {
            return;
        }
        let canon = fs::canonicalize(&repo).unwrap();
        let info = inspect_git_worktree(&canon);
        assert!(info.git_dir.is_some());
        // Freshly initialized repo has no `.git/index` yet: fallback returns empty map cleanly.
        assert_eq!(
            read_git_index_hints_for_git(&canon, &info),
            read_git_index_hints(&canon)
        );

        fs::write(canon.join("src/lib.rs"), "pub fn direct_hint() {}\n").unwrap();
        fs::write(canon.join("README.md"), "# ignored extension\n").unwrap();
        let add_ok = Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", tmp.path())
            .args(["add", "src/lib.rs", "README.md"])
            .current_dir(&canon)
            .status()
            .is_ok_and(|s| s.success());
        assert!(add_ok);

        let direct = read_git_index_hints_for_git(&canon, &info).unwrap();
        let via_open = read_git_index_hints(&canon).unwrap();
        assert_eq!(direct, via_open);
        assert!(direct.contains_key("src/lib.rs"));
        assert!(!direct.contains_key("README.md"));
    }

    #[test]
    fn subdirectory_root_inside_git_repo_does_not_inherit_parent_git_dir() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("sub/src")).unwrap();
        let git_ok = Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", tmp.path())
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .is_ok_and(|s| s.success());
        if !git_ok {
            return;
        }
        fs::write(repo.join("top.rs"), "pub fn top_fn() {}\n").unwrap();
        fs::write(repo.join("sub/src/leaf.rs"), "pub fn leaf_fn() {}\n").unwrap();
        let add_ok = Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", tmp.path())
            .args(["add", "top.rs", "sub/src/leaf.rs"])
            .current_dir(&repo)
            .status()
            .is_ok_and(|s| s.success());
        assert!(add_ok);

        let canon_sub = fs::canonicalize(repo.join("sub")).unwrap();
        let sub_info = inspect_git_worktree(&canon_sub);
        assert!(
            sub_info.git_dir.is_none(),
            "subdirectory root must not inherit parent repo git_dir"
        );
        assert!(
            sub_info.common_dir.is_none(),
            "subdirectory root must not inherit parent repo common_dir"
        );
        assert!(
            read_git_index_hints_for_git(&canon_sub, &sub_info).is_none(),
            "subdirectory root must not emit parent-relative git index hints"
        );
    }
}
