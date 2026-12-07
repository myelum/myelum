//! Operator `backup`, `migrate`, and crash-atomic `restore` over `engram.db` only.

use std::fs;
use std::path::Path;
use std::time::Duration;

use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags, params};

use crate::contract::{DomainError, ErrorCode};
use crate::store::ledger::{SidecarConnection, ensure_sidecar_close_lock, keep_sidecars};
use crate::store::ledger_check::deep_check_conn;
use crate::store::migrations::{
    apply_pending_migrations, configure_ledger_connection, verify_ledger_at_version,
    verify_ledger_on_open,
};
use crate::store::{
    MaintenanceLockGuard, ensure_private_dir, open_private_file_create, publish_dir_no_clobber,
    publish_file_no_clobber, sync_dir, verify_db_and_sidecars, verify_private_path,
};

/// Takes a consistent SQLite online backup of `engram.db` into a new private destination file
/// without clobbering an existing destination (`ARCHITECTURE.md:59, 173`).
pub fn online_backup_ledger(src_conn: &Connection, dest_file: &Path) -> Result<(), DomainError> {
    online_backup_ledger_at_version(src_conn, dest_file, None)
}

fn online_backup_ledger_at_version(
    src_conn: &Connection,
    dest_file: &Path,
    expected_user_version: Option<i32>,
) -> Result<(), DomainError> {
    if dest_file.exists() {
        return Err(DomainError::new(
            ErrorCode::Conflict,
            "backup destination already exists; refusing to overwrite",
        ));
    }
    let parent = normalized_parent(dest_file)?;
    ensure_parent_container(parent)?;

    let tmp_file = parent.join(format!(".engram-backup.tmp.{}", uuid::Uuid::new_v4()));
    let _precreate = open_private_file_create(&tmp_file, true)?;
    drop(_precreate);
    let mut dst_conn = Connection::open_with_flags(
        &tmp_file,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| {
        let _ = fs::remove_file(&tmp_file);
        DomainError::new(ErrorCode::IoError, "failed opening temp backup file")
    })?;

    let backup_res = (|| -> Result<(), DomainError> {
        let backup = Backup::new(src_conn, &mut dst_conn).map_err(|_| {
            DomainError::new(ErrorCode::IoError, "failed initializing SQLite backup")
        })?;
        backup
            .run_to_completion(128, Duration::from_millis(10), None)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "SQLite online backup failed"))?;
        Ok(())
    })();
    drop(dst_conn);
    if let Err(err) = backup_res {
        let _ = fs::remove_file(&tmp_file);
        return Err(err);
    }

    let verify_res = (|| -> Result<(), DomainError> {
        let verify_conn = Connection::open_with_flags(
            &tmp_file,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| {
            DomainError::new(
                ErrorCode::Corrupt,
                "failed reopening backup for verification",
            )
        })?;
        verify_ledger_at_version(&verify_conn, expected_user_version)?;
        drop(verify_conn);
        // Windows FlushFileBuffers requires a write handle; no truncate, so content is unchanged.
        let f = fs::OpenOptions::new()
            .write(true)
            .open(&tmp_file)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed opening backup for fsync"))?;
        f.sync_all()
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed fsyncing backup"))?;
        Ok(())
    })();
    if let Err(err) = verify_res {
        let _ = fs::remove_file(&tmp_file);
        return Err(err);
    }

    if let Err(err) = publish_file_no_clobber(&tmp_file, dest_file) {
        let _ = fs::remove_file(&tmp_file);
        return Err(err);
    }
    sync_dir(parent)?;
    Ok(())
}

/// Operator `migrate`: acquires exclusive maintenance lock, backs up the ledger at its source
/// schema version, applies pending migrations transactionally, and verifies invariants.
pub fn run_operator_migrate(
    ledger_db: &Path,
    lock_path: &Path,
    backup_dir: &Path,
    now_secs: i64,
) -> Result<(usize, String), DomainError> {
    let _guard = MaintenanceLockGuard::acquire_exclusive(lock_path)?;
    verify_db_and_sidecars(ledger_db)?;
    ensure_private_dir(backup_dir)?;
    let backup_path = backup_dir.join(format!(
        "pre-migrate-{now_secs}-{}.db",
        uuid::Uuid::new_v4()
    ));

    let mut conn = SidecarConnection::open_writable(
        ledger_db,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        "failed opening ledger for migrate",
    )?;
    configure_ledger_connection(&conn)?;
    let src_ver: i32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed reading source user_version"))?;
    verify_ledger_at_version(&conn, Some(src_ver))?;

    online_backup_ledger_at_version(&conn, &backup_path, Some(src_ver))?;
    let applied = apply_pending_migrations(&mut conn, now_secs)?;
    verify_ledger_on_open(&conn)?;
    Ok((applied, backup_path.to_string_lossy().into_owned()))
}

/// Operator `restore`: validates backup privacy and deep logical integrity inside an exclusively
/// created private staging directory, clears stale roots/claims, advances lease epoch, truncates
/// WAL, re-verifies, and atomically publishes `dest_project_dir` without replacing an existing dir.
pub fn run_operator_restore(
    backup_file: &Path,
    dest_project_dir: &Path,
    now_secs: i64,
) -> Result<i64, DomainError> {
    if !backup_file.exists() {
        return Err(DomainError::new(
            ErrorCode::NotFound,
            "backup file does not exist",
        ));
    }
    verify_db_and_sidecars(backup_file)?;
    if dest_project_dir.exists() {
        return Err(DomainError::new(
            ErrorCode::Conflict,
            "restore destination already exists; restore only into a brand-new private directory",
        ));
    }
    let dest_parent = normalized_parent(dest_project_dir)?;
    ensure_parent_container(dest_parent)?;

    let staging_dir = dest_parent.join(format!(".engram-restore-{}", uuid::Uuid::new_v4()));
    create_exclusive_private_dir(&staging_dir)?;

    let new_epoch = match stage_and_fence_restore(backup_file, &staging_dir, now_secs) {
        Ok(ep) => ep,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    if let Err(err) = publish_dir_no_clobber(&staging_dir, dest_project_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }
    sync_dir(dest_parent)?;
    Ok(new_epoch)
}

fn stage_and_fence_restore(
    backup_file: &Path,
    staging_dir: &Path,
    now_secs: i64,
) -> Result<i64, DomainError> {
    let src_conn = Connection::open_with_flags(
        backup_file,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed opening backup file"))?;
    verify_ledger_on_open(&src_conn)?;
    let src_project_id: String = src_conn
        .query_row(
            "SELECT project_id FROM project WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "backup missing project singleton"))?;

    let dest_db = staging_dir.join("engram.db");
    online_backup_ledger(&src_conn, &dest_db)?;
    drop(src_conn);

    let mut conn = Connection::open_with_flags(
        &dest_db,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed opening staged restored ledger"))?;
    configure_ledger_connection(&conn)?;
    // Run full deep check (including FTS5 external-content check) on the untouched staged copy
    // before fencing epochs and clearing roots/claims.
    let _ = deep_check_conn(&conn, &src_project_id)?;
    let tx = conn
        .transaction()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting restore tx"))?;
    let old_epoch: i64 = tx
        .query_row(
            "SELECT current_epoch FROM lease_state WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "missing lease_state row"))?;
    let new_epoch = old_epoch.saturating_add(1);
    tx.execute(
        "UPDATE lease_state SET current_epoch = ?1 WHERE singleton = 1",
        params![new_epoch],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed advancing lease epoch"))?;
    tx.execute("DELETE FROM claim_heads", [])
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed clearing stale claim_heads"))?;
    tx.execute("DELETE FROM roots", [])
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed clearing old root bindings"))?;
    let head_hash: Vec<u8> = tx
        .query_row(
            "SELECT hash FROM snapshots ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "restored ledger has no snapshots"))?;
    tx.execute(
        "INSERT INTO activity_events (kind, at, snapshot, epoch) VALUES ('rollback', ?1, ?2, ?3)",
        params![now_secs, head_hash, new_epoch],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed recording restore epoch event"))?;
    tx.commit()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed committing restore state"))?;
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    verify_ledger_on_open(&conn)?;
    let _ = deep_check_conn(&conn, &src_project_id)?;
    drop(conn);
    verify_db_and_sidecars(&dest_db)?;
    keep_sidecars(&dest_db);
    let _ = ensure_sidecar_close_lock(&dest_db)?;
    sync_dir(staging_dir)?;
    Ok(new_epoch)
}

fn normalized_parent(path: &Path) -> Result<&Path, DomainError> {
    match path.parent() {
        Some(p) if p.as_os_str().is_empty() => Ok(Path::new(".")),
        Some(p) => Ok(p),
        None => Err(DomainError::new(
            ErrorCode::InvalidInput,
            "destination path must have a parent directory",
        )),
    }
}

fn ensure_parent_container(parent: &Path) -> Result<(), DomainError> {
    if !parent.exists() {
        return ensure_private_dir(parent);
    }
    let meta = fs::metadata(parent)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed to inspect parent directory"))?;
    if !meta.is_dir() {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "destination parent path is not a directory",
        ));
    }
    Ok(())
}

fn create_exclusive_private_dir(dir: &Path) -> Result<(), DomainError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = fs::DirBuilder::new();
        b.mode(0o700);
        b.create(dir).map_err(|_| {
            DomainError::new(ErrorCode::IoError, "failed creating private staging dir")
        })?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(dir).map_err(|_| {
            DomainError::new(ErrorCode::IoError, "failed creating private staging dir")
        })?;
    }
    verify_private_path(dir, true)
}
