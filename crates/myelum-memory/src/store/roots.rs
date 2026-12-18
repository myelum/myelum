//! Local user root registry (`<data_dir>/roots.json`): persisted worktree root mappings and
//! binding a target directory to its registered root.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{
    ProjectPaths, build_project_paths, ensure_private_dir, open_lock_file,
    open_private_file_create, path_fs_identity, sync_dir, verify_private_path,
};
use crate::contract::{DomainError, ErrorCode};

/// Persisted root mapping stored in `<data_dir>/roots.json` (private 0600 file).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RootRegistryFile {
    pub roots: BTreeMap<String, RegisteredRootEntry>,
}

/// One registered worktree entry in the local user root registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredRootEntry {
    pub project_key: String,
    pub root_id: String,
    pub fs_identity: String,
}

/// Loads the user's private root registry file (`roots.json`).
pub fn load_root_registry(data_dir: &Path) -> Result<RootRegistryFile, DomainError> {
    let reg_path = data_dir.join("roots.json");
    if !reg_path.exists() {
        return Ok(RootRegistryFile::default());
    }
    verify_private_path(&reg_path, false)?;
    let bytes = fs::read(&reg_path)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed to read root registry"))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "root registry JSON is corrupt"))
}

/// Atomically writes `roots.json` (temp file + fsync + rename + parent dir fsync, mode 0600).
pub fn save_root_registry(data_dir: &Path, reg: &RootRegistryFile) -> Result<(), DomainError> {
    ensure_private_dir(data_dir)?;
    let reg_path = data_dir.join("roots.json");
    let tmp_path = data_dir.join(format!(".roots.json.tmp.{}", uuid::Uuid::new_v4()));
    let bytes = serde_json::to_vec_pretty(reg)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "registry serialization failed"))?;
    {
        let mut f = open_private_file_create(&tmp_path, true)?;
        f.write_all(&bytes)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed to write temp registry"))?;
        f.sync_all()
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed to fsync temp registry"))?;
    }
    fs::rename(&tmp_path, &reg_path).map_err(|_| {
        let _ = fs::remove_file(&tmp_path);
        DomainError::new(ErrorCode::IoError, "failed to replace root registry")
    })?;
    sync_dir(data_dir)?;
    Ok(())
}

/// Serializes read-modify-write updates to `roots.json` under `<data_dir>/roots.lock`.
pub fn update_root_registry<F>(data_dir: &Path, mutate: F) -> Result<(), DomainError>
where
    F: FnOnce(&mut RootRegistryFile),
{
    ensure_private_dir(data_dir)?;
    let lock_path = data_dir.join("roots.lock");
    let lock_file = open_lock_file(&lock_path, false)?;
    lock_file
        .lock()
        .map_err(|_| DomainError::new(ErrorCode::Busy, "failed acquiring root registry lock"))?;
    let mut reg = load_root_registry(data_dir)?;
    mutate(&mut reg);
    save_root_registry(data_dir, &reg)
}

/// Result of pruning nonexistent root directory entries from `<data_dir>/roots.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcRootsResult {
    pub kept: usize,
    pub pruned: Vec<String>,
}

/// Prunes entries in `<data_dir>/roots.json` whose directory no longer exists on disk
/// (including leaked temporary directories such as `/tmp/myelum*`).
/// When `dry_run` is false, updates `roots.json` atomically under `roots.lock`.
pub fn gc_root_registry(data_dir: &Path, dry_run: bool) -> Result<GcRootsResult, DomainError> {
    if dry_run {
        let reg = load_root_registry(data_dir)?;
        let mut pruned = Vec::new();
        let mut kept = 0usize;
        for root_str in reg.roots.keys() {
            if Path::new(root_str).is_dir() {
                kept += 1;
            } else {
                pruned.push(root_str.clone());
            }
        }
        return Ok(GcRootsResult { kept, pruned });
    }
    ensure_private_dir(data_dir)?;
    let lock_path = data_dir.join("roots.lock");
    let lock_file = open_lock_file(&lock_path, false)?;
    lock_file
        .lock()
        .map_err(|_| DomainError::new(ErrorCode::Busy, "failed acquiring root registry lock"))?;
    let mut reg = load_root_registry(data_dir)?;
    let mut pruned = Vec::new();
    reg.roots.retain(|root_str, _| {
        if Path::new(root_str).is_dir() {
            true
        } else {
            pruned.push(root_str.clone());
            false
        }
    });
    let kept = reg.roots.len();
    if !pruned.is_empty() {
        save_root_registry(data_dir, &reg)?;
    }
    Ok(GcRootsResult { kept, pruned })
}

/// Entry name (directory, `gitdir:` file or symlink) marking a Git repository or worktree root.
pub const GIT_ENTRY: &str = ".git";

/// Returns true when `dir` holds a `.git` entry. A stat error other than not-found counts as
/// present, so callers treat an unreadable directory as a boundary (fail closed).
#[must_use]
pub fn has_git_entry(dir: &Path) -> bool {
    match fs::symlink_metadata(dir.join(GIT_ENTRY)) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Finds the registered root containing `target_dir` (longest canonical prefix match) and
/// verifies its filesystem identity. Inside Git, only roots at or below the nearest `.git`
/// boundary are eligible, so a nested repo or linked worktree never binds to its parent.
pub fn resolve_registered_root(
    data_dir: &Path,
    target_dir: &Path,
) -> Result<ProjectPaths, DomainError> {
    let canonical = fs::canonicalize(target_dir).map_err(|_| {
        DomainError::new(
            ErrorCode::UnregisteredRoot,
            "target root path cannot be resolved",
        )
    })?;
    let reg = load_root_registry(data_dir)?;
    let boundary = canonical.ancestors().find(|dir| has_git_entry(dir));

    let mut best: Option<(&String, &RegisteredRootEntry)> = None;
    for (root_str, entry) in &reg.roots {
        let registered_path = Path::new(root_str);
        let eligible = canonical.starts_with(registered_path)
            && boundary.is_none_or(|b| registered_path.starts_with(b));
        if eligible && best.is_none_or(|(b, _)| root_str.len() > b.len()) {
            best = Some((root_str, entry));
        }
    }
    let Some((root_str, entry)) = best else {
        let message = match boundary {
            Some(b) => format!(
                "unregistered Git root; run `engram init --root {}`",
                b.display()
            ),
            None => "directory is not under a registered engram root; run `engram init --root DIR`"
                .to_owned(),
        };
        return Err(DomainError::new(ErrorCode::UnregisteredRoot, message));
    };
    let root_path = PathBuf::from(root_str);
    let current_id = path_fs_identity(&root_path)?;
    if current_id != entry.fs_identity {
        return Err(DomainError::new(
            ErrorCode::UnregisteredRoot,
            "registered root filesystem identity changed; rebind explicitly with `engram init`",
        ));
    }
    Ok(build_project_paths(
        data_dir.to_path_buf(),
        entry.project_key.clone(),
        entry.root_id.clone(),
        root_path,
    ))
}
