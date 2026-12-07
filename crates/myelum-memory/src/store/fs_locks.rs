//! Project path derivation, filesystem identity, maintenance lock guards, and dir fsync helpers.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::contract::{DomainError, ErrorCode};
use crate::store::{ProjectPaths, verify_private_path};

/// Message prefix of [`data_dir_read_only_error`].
const DATA_DIR_READ_ONLY: &str = "engram data directory is read-only";

/// Computes a stable OS filesystem identity string for a canonical directory path.
pub fn path_fs_identity(path: &Path) -> Result<String, DomainError> {
    let meta = fs::metadata(path).map_err(|_| {
        DomainError::new(ErrorCode::IoError, "failed to read root directory metadata")
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(format!("unix:{}:{}", meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Ok(format!("path:{}", path.to_string_lossy()))
    }
}

/// Derives deterministic project key (hex SHA-256) from canonical Git common dir or directory root.
#[must_use]
pub fn compute_project_key(git_common_dir: Option<&Path>, canonical_root: &Path) -> String {
    let mut hasher = Sha256::new();
    if let Some(common) = git_common_dir {
        hasher.update(b"git:");
        hasher.update(common.to_string_lossy().as_bytes());
    } else {
        hasher.update(b"dir:");
        hasher.update(canonical_root.to_string_lossy().as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Hashes an unambiguous sequence of length-prefixed (`len_u64_le || bytes`) fields with SHA-256.
#[must_use]
pub fn sha256_length_prefixed_hex(fields: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for field in fields {
        let len = u64::try_from(field.len()).unwrap_or(u64::MAX);
        hasher.update(len.to_le_bytes());
        hasher.update(field);
    }
    hex::encode(hasher.finalize())
}

/// Derives deterministic short root ID (`wt-<16 hex>`) for one canonical worktree root.
#[must_use]
pub fn compute_root_id(canonical_root: &Path) -> String {
    let digest = Sha256::digest(canonical_root.to_string_lossy().as_bytes());
    format!("wt-{}", &hex::encode(digest)[..16])
}

/// Builds `ProjectPaths` for a `(data_dir, project_key, root_id, root_path)`.
#[must_use]
pub fn build_project_paths(
    data_dir: PathBuf,
    project_key: String,
    root_id: String,
    root_path: PathBuf,
) -> ProjectPaths {
    let project_dir = data_dir.join("projects").join(&project_key);
    let ledger_db = project_dir.join("engram.db");
    let maintenance_lock = project_dir.join("maintenance.lock");
    let worktree_cache_dir = project_dir.join("worktrees").join(&root_id);
    let cache_db = worktree_cache_dir.join("cache.db");
    ProjectPaths {
        data_dir,
        project_key,
        project_dir,
        ledger_db,
        maintenance_lock,
        root_id,
        root_path,
        worktree_cache_dir,
        cache_db,
    }
}

/// RAII guard holding either a shared (normal client) or exclusive (`migrate`/`restore`) lock on
/// `<project_dir>/maintenance.lock`.
pub struct MaintenanceLockGuard {
    _file: File,
}

impl MaintenanceLockGuard {
    /// Acquires a non-blocking shared lock; returns `Busy` if an exclusive maintenance op is active.
    /// `read_only` opens an existing lock file without write access and never creates it.
    pub fn acquire_shared(lock_path: &Path, read_only: bool) -> Result<Self, DomainError> {
        let file = open_lock_file(lock_path, read_only)?;
        file.try_lock_shared().map_err(|_| {
            DomainError::new(
                ErrorCode::Busy,
                "project maintenance lock is held exclusively; retry shortly",
            )
        })?;
        Ok(Self { _file: file })
    }

    /// Acquires a non-blocking exclusive lock for `migrate`; fails with `Busy` if clients are open.
    pub fn acquire_exclusive(lock_path: &Path) -> Result<Self, DomainError> {
        let file = open_lock_file(lock_path, false)?;
        file.try_lock().map_err(|_| {
            DomainError::new(
                ErrorCode::Busy,
                "active clients hold the project open; quiesce clients before maintenance",
            )
        })?;
        Ok(Self { _file: file })
    }
}

/// Opens a lock file; read-write mode creates it (`0600`), read-only mode needs it to exist.
pub(crate) fn open_lock_file(lock_path: &Path, read_only: bool) -> Result<File, DomainError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    if !read_only {
        opts.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
    }
    let file = opts
        .open(lock_path)
        .map_err(|e| lock_open_error(&e, read_only))?;
    verify_private_path(lock_path, false)?;
    Ok(file)
}

fn lock_open_error(err: &std::io::Error, read_only: bool) -> DomainError {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::NotFound if read_only => DomainError::new(
            ErrorCode::IoError,
            "maintenance.lock is missing and --read-only never creates it; \
             run one engram command with a writable data directory first",
        ),
        ErrorKind::ReadOnlyFilesystem | ErrorKind::PermissionDenied if !read_only => {
            data_dir_read_only_error()
        }
        _ => DomainError::new(ErrorCode::IoError, "failed to open maintenance lock"),
    }
}

/// Error for a write-mode open on an unwritable data directory (read-only mount or modes).
fn data_dir_read_only_error() -> DomainError {
    DomainError::new(
        ErrorCode::PermissionDenied,
        format!(
            "{DATA_DIR_READ_ONLY}; pass --read-only for read commands, \
             writes need a writable data directory"
        ),
    )
}

/// True when `err` came from [`data_dir_read_only_error`]; read commands may then reopen read-only.
#[must_use]
pub fn is_data_dir_read_only(err: &DomainError) -> bool {
    err.code == ErrorCode::PermissionDenied && err.message.starts_with(DATA_DIR_READ_ONLY)
}

/// Fsyncs a directory for POSIX crash atomicity after renames, propagating errors on Unix.
pub fn sync_dir(dir: &Path) -> Result<(), DomainError> {
    #[cfg(unix)]
    {
        let f = File::open(dir)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed opening dir for fsync"))?;
        f.sync_all()
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed fsyncing directory"))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Computes file size in bytes, returning 0 if the file does not exist.
#[must_use]
pub fn file_size_or_zero(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}
