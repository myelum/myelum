//! Crash-atomic ledger genesis creation and trusted worktree root registration (`engram init`).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use uuid::Uuid;

use crate::contract::{DomainError, ErrorCode, detect_secret};
use crate::core::ledger::{SnapshotPreimage, hash_changes, hash_snapshot};
use crate::store::ledger::{LedgerStore, SidecarConnection, load_head_snapshot_tx};
use crate::store::ledger_sets::seed_empty_sets;
use crate::store::ledger_tx::insert_snapshot_row;
use crate::store::migrations::{
    apply_pending_migrations, configure_ledger_connection, verify_ledger_on_open,
};
use crate::store::{
    DEFAULT_LEDGER_STORAGE_CAP_BYTES, MaintenanceLockGuard, ProjectPaths, RegisteredRootEntry,
    ensure_private_dir, map_sqlite_read_err, open_private_file_create, path_fs_identity,
    publish_file_no_clobber, sync_dir, update_root_registry, verify_db_and_sidecars,
    verify_private_path,
};

impl LedgerStore {
    /// Operator `init --root DIR`: crash-atomically creates `engram.db` if absent and registers
    /// the trusted root in both SQLite and the lock-serialized global `roots.json`.
    pub fn init_or_register_root(
        paths: &ProjectPaths,
        now_secs: i64,
    ) -> Result<(String, String, bool), DomainError> {
        // A lossy spelling would register a root that no later lookup can match.
        let Some(root_str) = paths.root_path.to_str().map(str::to_owned) else {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "root path is not valid UTF-8; rename the directory before `engram init`",
            ));
        };
        if detect_secret(&root_str).is_some() {
            return Err(DomainError::new(
                ErrorCode::SecretBlocked,
                "root path rejected by secret screening",
            ));
        }
        ensure_private_dir(&paths.data_dir)?;
        ensure_private_dir(&paths.data_dir.join("projects"))?;
        ensure_private_dir(&paths.project_dir)?;
        let _lock = MaintenanceLockGuard::acquire_shared(&paths.maintenance_lock, false)?;

        let mut created = false;
        if !paths.ledger_db.exists() {
            created = stage_and_publish_genesis_db(&paths.project_dir, &paths.ledger_db, now_secs)?;
        }

        verify_db_and_sidecars(&paths.ledger_db)?;
        let mut conn = SidecarConnection::open_writable(
            &paths.ledger_db,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            "failed opening engram.db for init",
        )?;
        conn.busy_timeout(Duration::from_millis(250))
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed setting busy_timeout"))?;
        verify_ledger_on_open(&conn)?;
        configure_ledger_connection(&conn)?;

        let fs_id = path_fs_identity(&paths.root_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting root init tx"))?;
        crate::store::ledger_fts::upgrade_memory_fts_tokenizer_in_tx(&tx)?;
        tx.execute(
            "INSERT INTO roots (root_id, root_path, fs_identity, registered_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(root_id) DO UPDATE SET
                root_path = excluded.root_path,
                fs_identity = excluded.fs_identity,
                registered_at = excluded.registered_at",
            params![paths.root_id, root_str, fs_id, now_secs],
        )
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed registering root in ledger"))?;
        let project_id: String = tx
            .query_row(
                "SELECT project_id FROM project WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| map_sqlite_read_err(&e, "missing project singleton"))?;
        let head_bytes: Vec<u8> = tx
            .query_row(
                "SELECT hash FROM snapshots ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| map_sqlite_read_err(&e, "missing head snapshot"))?;
        tx.commit()
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed committing root init"))?;

        update_root_registry(&paths.data_dir, |reg| {
            reg.roots.insert(
                root_str,
                RegisteredRootEntry {
                    project_key: paths.project_key.clone(),
                    root_id: paths.root_id.clone(),
                    fs_identity: fs_id,
                },
            );
        })?;

        Ok((project_id, hex::encode(head_bytes), created))
    }

    /// Latest `roots.registered_at` of an existing ledger, read without binding a root. `None`
    /// when the ledger records no root (a restore clears them).
    pub fn latest_registration(paths: &ProjectPaths) -> Result<Option<i64>, DomainError> {
        verify_private_path(&paths.project_dir, true)?;
        verify_db_and_sidecars(&paths.ledger_db)?;
        let _lock = MaintenanceLockGuard::acquire_shared(&paths.maintenance_lock, true)?;
        let conn = Connection::open_with_flags(
            &paths.ledger_db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed opening engram.db"))?;
        conn.busy_timeout(Duration::from_millis(250))
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed setting busy_timeout"))?;
        verify_ledger_on_open(&conn)?;
        conn.query_row("SELECT MAX(registered_at) FROM roots", [], |r| r.get(0))
            .map_err(|e| map_sqlite_read_err(&e, "failed reading roots"))
    }
}

/// Builds, verifies and no-clobber publishes a genesis ledger; returns `false` when another
/// process published `engram.db` first. No `.engram-init-*` file survives any return path.
fn stage_and_publish_genesis_db(
    project_dir: &Path,
    ledger_db: &Path,
    now_secs: i64,
) -> Result<bool, DomainError> {
    let staged = project_dir.join(format!(".engram-init-{}.db", Uuid::new_v4()));
    drop(open_private_file_create(&staged, true)?);
    let prepared = build_staged_genesis(&staged, now_secs)
        .and_then(|()| verify_staged_standalone(&staged))
        .and_then(|()| clear_staged_sidecars(&staged))
        .and_then(|()| sync_staged_file(&staged));
    if let Err(err) = prepared {
        discard_staged(&staged);
        return Err(err);
    }
    match publish_file_no_clobber(&staged, ledger_db) {
        Ok(()) => {
            sync_dir(project_dir)?;
            Ok(true)
        }
        Err(e) if e.code == ErrorCode::Conflict => {
            discard_staged(&staged);
            Ok(false)
        }
        Err(e) => {
            discard_staged(&staged);
            Err(e)
        }
    }
}

/// Migrates and seeds the staged DB, then checkpoints its WAL into the main file and closes it.
fn build_staged_genesis(staged: &Path, now_secs: i64) -> Result<(), DomainError> {
    let mut conn = Connection::open_with_flags(
        staged,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed opening staged init DB"))?;
    configure_ledger_connection(&conn)?;
    apply_pending_migrations(&mut conn, now_secs)?;
    let project_id = Uuid::new_v4().hyphenated().to_string();
    seed_genesis_project(&mut conn, &project_id, now_secs)?;
    let busy: i64 = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
        .map_err(|_| DomainError::new(ErrorCode::IoError, "genesis WAL checkpoint failed"))?;
    if busy != 0 {
        return Err(DomainError::new(
            ErrorCode::Busy,
            "genesis WAL checkpoint did not complete cleanly",
        ));
    }
    verify_ledger_on_open(&conn)
}

/// Reopens the closed staged DB read-only to prove it is a complete standalone ledger.
fn verify_staged_standalone(staged: &Path) -> Result<(), DomainError> {
    let ro = Connection::open_with_flags(
        staged,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed reopening staged genesis DB"))?;
    verify_ledger_on_open(&ro)?;
    load_head_snapshot_tx(&ro)?;
    Ok(())
}

/// Removes the closed staged DB's sidecars before publication. A read-only close cannot delete
/// them; a non-empty `-wal` still holds frames the published name would orphan, so it fails.
fn clear_staged_sidecars(staged: &Path) -> Result<(), DomainError> {
    let wal = sidecar_path(staged, "-wal");
    if let Ok(meta) = fs::symlink_metadata(&wal)
        && (!meta.is_file() || meta.len() > 0)
    {
        return Err(DomainError::new(
            ErrorCode::Busy,
            "staged genesis WAL still holds frames; refusing to publish",
        ));
    }
    for path in [wal, sidecar_path(staged, "-shm")] {
        match fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(DomainError::new(
                    ErrorCode::IoError,
                    "failed removing staged genesis sidecar",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Fsyncs the staged DB file contents before it is linked under the published name.
/// Windows FlushFileBuffers requires a write handle, so open for write without truncating.
fn sync_staged_file(staged: &Path) -> Result<(), DomainError> {
    let f = fs::OpenOptions::new()
        .write(true)
        .open(staged)
        .map_err(|_| {
            DomainError::new(
                ErrorCode::IoError,
                "failed opening staged genesis DB for sync",
            )
        })?;
    f.sync_all()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed fsyncing staged genesis DB"))
}

/// Best-effort removal of an unpublished staged DB and its sidecars on a failure or conflict path.
fn discard_staged(staged: &Path) {
    for path in [
        sidecar_path(staged, "-wal"),
        sidecar_path(staged, "-shm"),
        staged.to_path_buf(),
    ] {
        let _ = fs::remove_file(path);
    }
}

/// Returns the SQLite sidecar path (`<db><suffix>`) for a database path.
pub(super) fn sidecar_path(db: &Path, suffix: &str) -> PathBuf {
    let mut name = db.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn seed_genesis_project(
    conn: &mut Connection,
    project_id: &str,
    now_secs: i64,
) -> Result<(), DomainError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting genesis tx"))?;
    tx.execute(
        "INSERT INTO project (singleton, project_id, created_at, storage_cap_bytes) VALUES (1, ?1, ?2, ?3)",
        params![project_id, now_secs, DEFAULT_LEDGER_STORAGE_CAP_BYTES as i64],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed inserting project row"))?;
    tx.execute(
        "INSERT INTO lease_state (singleton, current_epoch) VALUES (1, 1)",
        [],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed inserting lease_state"))?;

    let (active_root, archived_root, ticket_root, edge_root) = seed_empty_sets(&tx)?;
    let changes_digest = hash_changes(&[]);
    let genesis_hash = hash_snapshot(&SnapshotPreimage {
        project_id: project_id.to_owned(),
        seq: 0,
        parent: None,
        restored_from: None,
        active_memory_set: active_root,
        archived_memory_set: archived_root,
        ticket_set: ticket_root,
        edge_set: edge_root,
        changes_digest,
        message: "genesis".to_owned(),
        actor: "system".to_owned(),
        at: now_secs,
    });
    insert_snapshot_row(
        &tx,
        &genesis_hash,
        0,
        None,
        None,
        now_secs,
        "system",
        "genesis",
        (&active_root, &archived_root, &ticket_root, &edge_root),
        &changes_digest,
    )?;
    tx.commit()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed committing genesis"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::store::build_project_paths;

    /// Lists every `.engram-init-*` entry anywhere under `dir`.
    fn staging_leftovers(dir: &Path) -> Vec<PathBuf> {
        let mut all = Vec::new();
        collect_entries(dir, &mut all);
        all.into_iter()
            .filter(|p| {
                let name = p.file_name().unwrap().to_string_lossy();
                name.starts_with(".engram-init-")
            })
            .collect()
    }

    fn collect_entries(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect_entries(&path, out);
            }
            out.push(path);
        }
    }

    fn fresh_paths(tmp: &TempDir) -> ProjectPaths {
        let root = tmp.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        build_project_paths(
            tmp.path().join("data"),
            "p-test".to_owned(),
            "wt-test".to_owned(),
            root,
        )
    }

    #[test]
    fn init_and_reinit_leave_no_staging_files() {
        let tmp = TempDir::new().unwrap();
        let paths = fresh_paths(&tmp);
        let (_, _, created) = LedgerStore::init_or_register_root(&paths, 1_800_000_000).unwrap();
        assert!(created);
        assert_eq!(staging_leftovers(&paths.data_dir), Vec::<PathBuf>::new());
        let (_, _, created) = LedgerStore::init_or_register_root(&paths, 1_800_000_001).unwrap();
        assert!(!created);
        assert_eq!(staging_leftovers(&paths.data_dir), Vec::<PathBuf>::new());
    }

    #[test]
    fn publish_conflict_discards_staging_and_keeps_ledger_sidecars() {
        let tmp = TempDir::new().unwrap();
        let project_dir = tmp.path().join("project");
        fs::create_dir_all(&project_dir).unwrap();
        let ledger_db = project_dir.join("engram.db");
        assert!(stage_and_publish_genesis_db(&project_dir, &ledger_db, 1_800_000_000).unwrap());
        let ledger_wal = project_dir.join("engram.db-wal");
        let ledger_shm = project_dir.join("engram.db-shm");
        fs::write(&ledger_wal, b"published wal bytes").unwrap();
        fs::write(&ledger_shm, b"published shm bytes").unwrap();
        let published = fs::read(&ledger_db).unwrap();

        let created =
            stage_and_publish_genesis_db(&project_dir, &ledger_db, 1_800_000_001).unwrap();
        assert!(!created);
        assert_eq!(staging_leftovers(tmp.path()), Vec::<PathBuf>::new());
        assert_eq!(fs::read(&ledger_db).unwrap(), published);
        assert_eq!(fs::read(&ledger_wal).unwrap(), b"published wal bytes");
        assert_eq!(fs::read(&ledger_shm).unwrap(), b"published shm bytes");
    }

    #[test]
    fn publish_failure_discards_staging_files() {
        let tmp = TempDir::new().unwrap();
        let project_dir = tmp.path().join("project");
        fs::create_dir_all(&project_dir).unwrap();
        let unreachable = project_dir.join("missing-dir").join("engram.db");
        let err = stage_and_publish_genesis_db(&project_dir, &unreachable, 1_800_000_000);
        assert_eq!(err.unwrap_err().code, ErrorCode::IoError);
        assert_eq!(staging_leftovers(tmp.path()), Vec::<PathBuf>::new());
    }

    #[test]
    fn non_empty_staged_wal_blocks_publication_and_is_kept() {
        let tmp = TempDir::new().unwrap();
        let staged = tmp.path().join(".engram-init-probe.db");
        let wal = sidecar_path(&staged, "-wal");
        fs::write(&staged, b"db").unwrap();
        fs::write(&wal, b"uncheckpointed frames").unwrap();
        let err = clear_staged_sidecars(&staged).unwrap_err();
        assert_eq!(err.code, ErrorCode::Busy);
        assert_eq!(fs::read(&wal).unwrap(), b"uncheckpointed frames");
    }
}
