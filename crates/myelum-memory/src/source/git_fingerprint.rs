//! Sound in-process Git worktree dirty-diff fingerprint helper using `gix` and `lstat`.
//!
//! Produces a SHA-256 fingerprint covering HEAD OID, index metadata, relevant git config and
//! attributes files, and `lstat` metadata of every tracked index entry (with a racily-clean
//! guard on both `mtime` and `ctime`). Returns `None` whenever the repo is outside Git, unborn,
//! has submodules/unmerged stages, exceeds `max_files`, or has any recently mutated file.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::source::git::discover_root_bound;

/// Maximum tracked index entries fingerprinted in-process before falling back to `git diff`.
pub const MAX_FINGERPRINT_TRACKED_FILES: usize = 4_096;
/// Margin guarding against coarse filesystem `mtime`/`ctime` timer ticks (100 ms >= 10x HZ=100).
pub const DEFAULT_RACILY_CLEAN_GUARD_NS: u128 = 100_000_000;

/// Compute a conservative SHA-256 fingerprint for `git diff --numstat HEAD` under `canonical_root`.
#[must_use]
pub fn compute_worktree_dirty_fingerprint(
    canonical_root: &Path,
    max_files: usize,
    now_ns: u128,
    racily_clean_guard_ns: u128,
) -> Option<String> {
    let repo = discover_root_bound(canonical_root)?;
    let is_worktree_root = repo
        .workdir()
        .and_then(|w| fs::canonicalize(w).ok())
        .as_deref()
        == Some(canonical_root);
    if !is_worktree_root {
        return None;
    }
    let head_oid = repo.head_id().ok()?;
    let git_dir = fs::canonicalize(repo.git_dir()).ok()?;
    let common_dir = fs::canonicalize(repo.common_dir()).ok()?;
    let index = repo.index_or_empty().ok()?;
    if index.entries().len() > max_files {
        return None;
    }
    let cfg = repo.config_snapshot();
    if cfg.string("core.attributesfile").is_some() || cfg.boolean("core.splitindex") == Some(true) {
        return None;
    }
    let cutoff_ns = i128::try_from(now_ns.saturating_sub(racily_clean_guard_ns)).ok()?;

    let mut h = Sha256::new();
    h.update(b"dirty-fp-v1\0");
    update_bytes(&mut h, canonical_root.as_os_str().as_encoded_bytes());
    update_bytes(&mut h, head_oid.as_bytes());

    let index_path = git_dir.join("index");
    if !hash_path_stat(&mut h, &index_path, true, cutoff_ns, true) {
        return None;
    }
    let meta_paths = collect_meta_paths(canonical_root, &git_dir, &common_dir);
    for path in &meta_paths {
        if !hash_path_stat(&mut h, path, false, cutoff_ns, true) {
            return None;
        }
    }

    let mut parent_dirs = BTreeSet::<PathBuf>::new();
    for entry in index.entries() {
        if entry.stage() != gix::index::entry::Stage::Unconflicted
            || entry.mode.contains(gix::index::entry::Mode::COMMIT)
        {
            return None;
        }
        let path_bytes = entry.path(&index);
        let rel = std::str::from_utf8(path_bytes.as_ref()).ok()?;
        let mut cur = Path::new(rel).parent();
        while let Some(dir) = cur {
            if dir.as_os_str().is_empty() || !parent_dirs.insert(dir.to_path_buf()) {
                break;
            }
            cur = dir.parent();
        }
        update_bytes(&mut h, rel.as_bytes());
        update_bytes(&mut h, entry.id.as_bytes());
        h.update(entry.mode.bits().to_le_bytes());
        let full = canonical_root.join(rel);
        if !hash_path_stat(&mut h, &full, false, cutoff_ns, true) {
            return None;
        }
    }
    for dir in parent_dirs {
        update_bytes(&mut h, dir.as_os_str().as_encoded_bytes());
        let attr = canonical_root.join(dir).join(".gitattributes");
        if !hash_path_stat(&mut h, &attr, false, cutoff_ns, true) {
            return None;
        }
    }
    Some(hex::encode(h.finalize()))
}

fn collect_meta_paths(canonical_root: &Path, git_dir: &Path, common_dir: &Path) -> Vec<PathBuf> {
    let mut paths = vec![
        git_dir.join("config"),
        git_dir.join("config.worktree"),
        common_dir.join("config"),
        common_dir.join("info/attributes"),
        canonical_root.join(".gitattributes"),
        canonical_root.join(".gitmodules"),
        PathBuf::from("/etc/gitconfig"),
    ];
    if git_dir != common_dir {
        paths.push(git_dir.join("info/attributes"));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        paths.push(PathBuf::from(home).join(".gitconfig"));
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        let base = PathBuf::from(xdg).join("git");
        paths.push(base.join("config"));
        paths.push(base.join("attributes"));
    } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let base = PathBuf::from(home).join(".config/git");
        paths.push(base.join("config"));
        paths.push(base.join("attributes"));
    }
    paths
}

fn update_bytes(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

fn hash_path_stat(
    h: &mut Sha256,
    path: &Path,
    require_exists: bool,
    cutoff_ns: i128,
    check_racy: bool,
) -> bool {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if require_exists {
                return false;
            }
            h.update([0u8]);
            return true;
        }
        Err(_) => return false,
    };
    let (mtime_ns, ctime_ns) = metadata_times_ns(&meta);
    if check_racy && (mtime_ns >= cutoff_ns || ctime_ns >= cutoff_ns) {
        return false;
    }
    h.update([1u8]);
    h.update(meta.len().to_le_bytes());
    h.update(mtime_ns.to_le_bytes());
    h.update(ctime_ns.to_le_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        h.update(meta.dev().to_le_bytes());
        h.update(meta.ino().to_le_bytes());
        h.update(meta.mode().to_le_bytes());
    }
    #[cfg(not(unix))]
    {
        h.update([u8::from(meta.permissions().readonly())]);
        h.update([u8::from(meta.is_symlink())]);
        h.update([u8::from(meta.is_dir())]);
    }
    true
}

fn metadata_times_ns(meta: &fs::Metadata) -> (i128, i128) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mtime = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
        let ctime = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
        (mtime, ctime)
    }
    #[cfg(not(unix))]
    {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|d| i128::try_from(d.as_nanos()).ok())
            .unwrap_or(i128::MAX);
        (mtime, mtime)
    }
}
