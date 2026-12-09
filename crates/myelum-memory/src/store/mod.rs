//! SQLite storage layer: private app-data layout, root registry, maintenance locks,
//! authoritative project ledger (`engram.db`), and disposable worktree cache (`cache.db`).

pub mod activity_read;
pub mod activity_store;
pub mod backup_restore;
pub mod cache;
mod cache_bulk;
mod cache_graph;
mod cache_open;
pub mod cache_ops;
mod cache_rows;
mod cache_search;
mod claim_rules;
mod commit_memory;
mod commit_v16;
mod fs_locks;
mod handoff_select;
pub mod handoff_store;
pub mod handoff_v16;
mod inspect_items;
pub mod ledger;
pub mod ledger_boot;
pub mod ledger_check;
pub mod ledger_commit;
mod ledger_init;
pub mod ledger_inspect;
mod ledger_page;
pub mod ledger_read;
pub mod ledger_resume;
pub mod ledger_sets;
pub mod ledger_tx;
mod link_graph;
pub mod match_store;
pub mod migrations;
pub mod outcomes;
pub(crate) mod quick_check_stamp;
pub mod quirks;
mod rev_store;
pub mod review_store;
pub mod roots;
pub mod settings_store;
mod sidecar_restore;
mod sidecars;
pub(crate) mod sqlite_deadline;
mod status_v16;
pub mod telemetry;
mod telemetry_init;
mod ticket_commit;

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

pub(crate) use self::fs_locks::open_lock_file;
pub use self::fs_locks::{
    MaintenanceLockGuard, build_project_paths, compute_project_key, compute_root_id,
    file_size_or_zero, is_data_dir_read_only, path_fs_identity, sha256_length_prefixed_hex,
    sync_dir,
};
use self::ledger_init::sidecar_path;
pub use self::roots::{
    RegisteredRootEntry, RootRegistryFile, load_root_registry, resolve_registered_root,
    save_root_registry, update_root_registry,
};
pub use self::sidecars::has_missing_sidecars;
#[cfg(test)]
pub(crate) use self::sidecars::{
    CloseLockOutcomeKind, clear_recorded_close_lock_events, take_recorded_close_lock_events,
};
use crate::contract::{DomainError, ErrorCode, error_fits_floor};

/// Default local ledger storage cap (512 MiB, with 32 MiB reserved WAL headroom).
pub const DEFAULT_LEDGER_STORAGE_CAP_BYTES: u64 = 512 * 1024 * 1024;
/// Reserved headroom inside the storage cap for WAL/checkpoint writes.
pub const STORAGE_CAP_WAL_RESERVE_BYTES: u64 = 32 * 1024 * 1024;

/// Resolved filesystem layout for one registered project + worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectPaths {
    pub data_dir: PathBuf,
    pub project_key: String,
    pub project_dir: PathBuf,
    pub ledger_db: PathBuf,
    pub maintenance_lock: PathBuf,
    pub root_id: String,
    pub root_path: PathBuf,
    pub worktree_cache_dir: PathBuf,
    pub cache_db: PathBuf,
}

/// Resolves the OS user's private application-data directory (`ENGRAM_DATA_DIR` overrides for isolation).
pub fn resolve_data_dir() -> Result<PathBuf, DomainError> {
    // `var_os`: a non-UTF-8 override must be used as is, never replaced by the platform ledger.
    if let Some(override_dir) = std::env::var_os("ENGRAM_DATA_DIR")
        && !override_dir.to_str().is_some_and(|s| s.trim().is_empty())
    {
        return Ok(PathBuf::from(override_dir));
    }
    let base = dirs::data_local_dir().ok_or_else(|| {
        DomainError::new(
            ErrorCode::IoError,
            "cannot resolve user private application-data directory",
        )
    })?;
    Ok(base.join("engram"))
}

/// Ensures a directory exists with owner-only `0700` permissions (Unix) and verifies ownership/mode.
pub fn ensure_private_dir(dir: &Path) -> Result<(), DomainError> {
    if !dir.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(dir).map_err(|_| {
                DomainError::new(ErrorCode::IoError, "failed to create private dir")
            })?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir).map_err(|_| {
                DomainError::new(ErrorCode::IoError, "failed to create private dir")
            })?;
        }
        set_private_dir_mode(dir)?;
    }
    verify_private_path(dir, true)
}

/// Creates a private regular file with owner-only `0600` mode at creation time (Unix).
pub fn open_private_file_create(path: &Path, create_new: bool) -> Result<File, DomainError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    if create_new {
        opts.create_new(true);
    } else {
        opts.create(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            DomainError::new(ErrorCode::Conflict, "destination file already exists")
        } else {
            DomainError::new(ErrorCode::IoError, "failed to create private file")
        }
    })
}

/// Atomically publishes a staged file to `dest` without replacing an existing destination.
pub fn publish_file_no_clobber(staged: &Path, dest: &Path) -> Result<(), DomainError> {
    match fs::hard_link(staged, dest) {
        Ok(()) => {
            let _ = fs::remove_file(staged);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(DomainError::new(
            ErrorCode::Conflict,
            "destination file already exists; refusing to overwrite",
        )),
        Err(_) => Err(DomainError::new(
            ErrorCode::IoError,
            "failed publishing file without clobber",
        )),
    }
}

/// Atomically publishes a staged directory to `dest` without replacing an existing directory.
pub fn publish_dir_no_clobber(staged: &Path, dest: &Path) -> Result<(), DomainError> {
    #[cfg(target_os = "linux")]
    {
        match rustix::fs::renameat_with(
            rustix::fs::CWD,
            staged,
            rustix::fs::CWD,
            dest,
            rustix::fs::RenameFlags::NOREPLACE,
        ) {
            Ok(()) => Ok(()),
            Err(e) if e == rustix::io::Errno::EXIST || e == rustix::io::Errno::NOTEMPTY => {
                Err(DomainError::new(
                    ErrorCode::Conflict,
                    "destination directory already exists; refusing to overwrite",
                ))
            }
            Err(_) => Err(DomainError::new(
                ErrorCode::IoError,
                "failed publishing restored directory",
            )),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        match fs::symlink_metadata(dest) {
            Ok(_) => Err(DomainError::new(
                ErrorCode::Conflict,
                "destination directory already exists; refusing to overwrite",
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::rename(staged, dest).map_err(|_| {
                    DomainError::new(ErrorCode::IoError, "failed publishing restored directory")
                })
            }
            Err(_) => Err(DomainError::new(
                ErrorCode::IoError,
                "failed checking destination directory",
            )),
        }
    }
}

/// Maps a statement-level SQLite write error while preserving `Busy` and `DiskFull` codes.
#[must_use]
pub fn map_sqlite_stmt_err(err: &rusqlite::Error, fallback_msg: &'static str) -> DomainError {
    if sqlite_deadline::is_sqlite_interrupted(err) {
        DomainError::new(
            ErrorCode::DeadlineExceeded,
            "ledger write deadline exceeded",
        )
    } else if crate::store::cache::is_sqlite_busy(err) {
        DomainError::new(ErrorCode::Busy, "ledger writer busy")
    } else if is_sqlite_disk_full(err) {
        DomainError::new(ErrorCode::DiskFull, "storage exhausted during ledger write")
    } else {
        DomainError::new(ErrorCode::IoError, fallback_msg)
    }
}

/// Maps a SQLite read error so transient `BUSY`/`INTERRUPT`/`IOERR`/`FULL` never masquerade as fatal `Corrupt`.
#[must_use]
pub fn map_sqlite_read_err(err: &rusqlite::Error, corrupt_msg: &'static str) -> DomainError {
    if sqlite_deadline::is_sqlite_interrupted(err) {
        return DomainError::new(
            ErrorCode::DeadlineExceeded,
            "ledger query deadline exceeded",
        );
    }
    if crate::store::cache::is_sqlite_busy(err) {
        return DomainError::new(ErrorCode::Busy, "ledger database is busy; retry shortly");
    }
    if is_sqlite_disk_full(err) {
        return DomainError::new(ErrorCode::DiskFull, "storage exhausted");
    }
    match err.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase) => {
            DomainError::new(ErrorCode::Corrupt, corrupt_msg)
        }
        Some(_) => DomainError::new(ErrorCode::IoError, "transient ledger read I/O failure"),
        None => DomainError::new(ErrorCode::Corrupt, corrupt_msg),
    }
}

/// Sets owner-only `0600` permissions on a file (Unix).
pub fn set_private_file_mode(path: &Path) -> Result<(), DomainError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed to set 0600 permissions"))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Sets owner-only `0700` permissions on a directory (Unix).
pub fn set_private_dir_mode(path: &Path) -> Result<(), DomainError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(path, perms)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed to set 0700 permissions"))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// A private-storage refusal: `sentence`, then the offending path (lossy UTF-8). A path too long
/// for the error envelope floor loses its front, so the message never becomes "Request failed.".
fn refuse_path(code: ErrorCode, sentence: &str, path: &Path) -> DomainError {
    let shown = path.to_string_lossy();
    for (start, _) in shown.char_indices().step_by(8) {
        let mark = if start == 0 { "" } else { "…" };
        let err = DomainError::new(code, format!("{sentence}: {mark}{}", &shown[start..]));
        if error_fits_floor(&err) {
            return err;
        }
    }
    DomainError::new(code, sentence)
}

/// Refuses unsafe ownership, symlinks/reparse points, special files, or group/world permissions.
pub fn verify_private_path(path: &Path, expect_dir: bool) -> Result<(), DomainError> {
    let meta = fs::symlink_metadata(path).map_err(|_| {
        DomainError::new(
            ErrorCode::IoError,
            "failed to inspect storage path metadata",
        )
    })?;
    verify_private_metadata(path, &meta, expect_dir)
}

fn verify_private_metadata(
    path: &Path,
    meta: &fs::Metadata,
    expect_dir: bool,
) -> Result<(), DomainError> {
    if meta.file_type().is_symlink() {
        return Err(refuse_path(
            ErrorCode::PermissionDenied,
            "refusing symlink in private storage directory",
            path,
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(refuse_path(
                ErrorCode::PermissionDenied,
                "refusing reparse point in private storage directory",
                path,
            ));
        }
    }
    let type_ok = if expect_dir {
        meta.is_dir()
    } else {
        meta.is_file()
    };
    if !type_ok {
        return Err(refuse_path(
            ErrorCode::Corrupt,
            "unexpected filesystem entry type in storage directory",
            path,
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != euid {
            return Err(refuse_path(
                ErrorCode::PermissionDenied,
                "storage path is not owned by the current user",
                path,
            ));
        }
        let mode = meta.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(refuse_path(
                ErrorCode::PermissionDenied,
                "storage path permissions are too permissive; require owner-only 0700/0600",
                path,
            ));
        }
    }
    Ok(())
}

/// Verifies a SQLite database file and any existing `-wal` / `-shm` sidecars (including dangling
/// symlinks) are private regular files owned by the current user, using one `symlink_metadata`
/// syscall per sidecar so concurrent WAL sidecar removal cannot trigger a TOCTOU I/O error.
pub fn verify_db_and_sidecars(db_path: &Path) -> Result<(), DomainError> {
    verify_private_path(db_path, false)?;
    for suffix in ["-wal", "-shm"] {
        let sidecar = sidecar_path(db_path, suffix);
        match fs::symlink_metadata(&sidecar) {
            Ok(meta) => verify_private_metadata(&sidecar, &meta, false)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(DomainError::new(
                    ErrorCode::IoError,
                    "failed inspecting SQLite sidecar metadata",
                ));
            }
        }
    }
    Ok(())
}

/// Returns true when a rusqlite error indicates SQLite ran out of disk space (`SQLITE_FULL`).
#[must_use]
pub fn is_sqlite_disk_full(err: &rusqlite::Error) -> bool {
    matches!(err.sqlite_error_code(), Some(rusqlite::ErrorCode::DiskFull))
}
