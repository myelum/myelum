//! Atomic staged initialization, v1->v2 migration, and incomplete-file recovery for
//! `<project_dir>/telemetry.db`.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use uuid::Uuid;

use crate::contract::{DomainError, ErrorCode};
use crate::store::ledger::keep_sidecars;
use crate::store::ledger_init::sidecar_path;
use crate::store::outcomes::seed_builtin_antipatterns_tx;
use crate::store::sidecars::{
    SidecarConnection, ensure_sidecar_close_lock, open_staged_immutable_sqlite,
};
use crate::store::telemetry::{
    TELEMETRY_APPLICATION_ID, TELEMETRY_SCHEMA_SQL, TELEMETRY_SCHEMA_VERSION,
    TELEMETRY_SCHEMA_VERSION_V1, configure_writable_wal, lock_retrying,
};
use crate::store::{
    map_sqlite_stmt_err, open_lock_file, open_private_file_create, set_private_file_mode, sync_dir,
    verify_db_and_sidecars, verify_private_path,
};

const MIGRATE_V1_TO_V2_SQL: &str = r#"
CREATE TABLE elr_telemetry_v2 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN (
        'rerank', 'ci_slice', 'extract', 'route',
        'batch_preflight', 'visual_check', 'pack', 'preflight_diff'
    )),
    backend TEXT NOT NULL,
    model TEXT,
    raw_tokens INTEGER NOT NULL CHECK (raw_tokens >= 0),
    emitted_tokens INTEGER NOT NULL CHECK (emitted_tokens >= 0),
    latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0)
) STRICT;

INSERT INTO elr_telemetry_v2 (id, at, kind, backend, model, raw_tokens, emitted_tokens, latency_ms)
SELECT id, at, kind, backend, model, raw_tokens, emitted_tokens, latency_ms FROM elr_telemetry;

DROP TABLE elr_telemetry;
ALTER TABLE elr_telemetry_v2 RENAME TO elr_telemetry;

CREATE INDEX idx_elr_telemetry_at ON elr_telemetry(at DESC, id DESC);
CREATE INDEX idx_elr_telemetry_kind_at ON elr_telemetry(kind, at DESC);

CREATE TABLE IF NOT EXISTS telemetry_outcomes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    event_id INTEGER NOT NULL,
    atom_id TEXT,
    pr_ref TEXT,
    passed_first_gate INTEGER NOT NULL CHECK (passed_first_gate IN (0, 1)),
    terra_rounds INTEGER NOT NULL CHECK (terra_rounds >= 0),
    ci_failures INTEGER NOT NULL CHECK (ci_failures >= 0),
    note TEXT
) STRICT;

CREATE INDEX IF NOT EXISTS idx_telemetry_outcomes_event_id ON telemetry_outcomes(event_id);

CREATE TABLE IF NOT EXISTS review_antipatterns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    code TEXT NOT NULL UNIQUE,
    path_glob TEXT NOT NULL,
    tag TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('blocking', 'warning')),
    pattern_kind TEXT NOT NULL CHECK (pattern_kind IN ('literal', 'regex')),
    pattern TEXT NOT NULL,
    message TEXT NOT NULL,
    source_round TEXT NOT NULL
) STRICT;
"#;

pub(super) fn ensure_telemetry_db_initialized(
    db_path: &Path,
    lock_path: &Path,
    now_secs: i64,
) -> Result<(), DomainError> {
    match fs::symlink_metadata(db_path) {
        Ok(meta) if meta.is_file() && meta.len() > 0 => return Ok(()),
        Ok(meta) if !meta.is_file() => {
            verify_private_path(db_path, false)?;
            return Ok(());
        }
        Ok(_) => {} // 0-byte leftover file: recover under exclusive lock.
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => {
            return Err(DomainError::new(
                ErrorCode::IoError,
                "failed checking telemetry.db existence",
            ));
        }
    }
    stage_and_publish_telemetry_db(db_path, lock_path, now_secs)
}

/// Performs an atomic, idempotent in-place v1 -> v2 schema migration under `telemetry.lock`
/// (`LOCK_EX`) and `SidecarConnection` (`telemetry.db.close.lock` fencing).
pub(super) fn migrate_telemetry_v1_to_v2(
    db_path: &Path,
    lock_path: &Path,
    now_secs: i64,
) -> Result<(), DomainError> {
    let lock = open_lock_file(lock_path, false)?;
    lock_retrying(
        || lock.lock(),
        "telemetry lock held exclusively; retry shortly",
    )?;
    verify_db_and_sidecars(db_path)?;

    let mut conn = SidecarConnection::open_writable(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        "failed opening telemetry.db for migration",
    )?;
    conn.busy_timeout(Duration::from_millis(250))
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed setting telemetry timeout"))?;

    let app_id: i32 = conn
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "telemetry app_id unreadable"))?;
    if app_id != TELEMETRY_APPLICATION_ID {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "telemetry.db application_id mismatch",
        ));
    }
    let user_ver: i32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "telemetry user_version unreadable"))?;
    if user_ver == TELEMETRY_SCHEMA_VERSION {
        drop(conn);
        ensure_private_sidecars(db_path);
        drop(lock);
        return Ok(());
    }
    if user_ver > TELEMETRY_SCHEMA_VERSION {
        return Err(DomainError::new(
            ErrorCode::UnsupportedVersion,
            "telemetry.db schema version is newer than this engram binary",
        ));
    }
    if user_ver != TELEMETRY_SCHEMA_VERSION_V1 {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "telemetry.db schema version is unsupported",
        ));
    }

    configure_writable_wal(&conn)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_sqlite_stmt_err(&e, "failed starting telemetry v1->v2 migration tx"))?;
    tx.execute_batch(MIGRATE_V1_TO_V2_SQL)
        .map_err(|e| map_sqlite_stmt_err(&e, "failed migrating telemetry.db v1->v2"))?;
    seed_builtin_antipatterns_tx(&tx, now_secs)?;
    tx.pragma_update(None, "user_version", TELEMETRY_SCHEMA_VERSION)
        .map_err(|e| map_sqlite_stmt_err(&e, "failed updating telemetry user_version to v2"))?;
    tx.commit()
        .map_err(|e| map_sqlite_stmt_err(&e, "failed committing telemetry v1->v2 migration"))?;
    drop(conn);
    ensure_private_sidecars(db_path);
    drop(lock);
    Ok(())
}

/// Atomically stages a private `0600` telemetry DB under the exclusive lock and publishes it via
/// rename only after schema initialization and WAL checkpoint succeed. Also safely recovers a
/// 0-byte or uninitialized-schema leftover file under the same exclusive lock.
pub(super) fn stage_and_publish_telemetry_db(
    db_path: &Path,
    lock_path: &Path,
    now_secs: i64,
) -> Result<(), DomainError> {
    let lock = open_lock_file(lock_path, false)?;
    lock_retrying(
        || lock.lock(),
        "telemetry lock held exclusively; retry shortly",
    )?;

    match fs::symlink_metadata(db_path) {
        Ok(meta) => {
            verify_private_path(db_path, false)?;
            if meta.len() > 0 {
                verify_db_and_sidecars(db_path)?;
                if !is_incomplete_telemetry_file(db_path) {
                    return Ok(());
                }
            }
            remove_db_and_sidecars(db_path);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => {
            return Err(DomainError::new(
                ErrorCode::IoError,
                "failed re-checking telemetry.db under lock",
            ));
        }
    }

    let parent = db_path
        .parent()
        .ok_or_else(|| DomainError::new(ErrorCode::IoError, "invalid telemetry.db path"))?;
    let staged = parent.join(format!(".telemetry-init-{}.db", Uuid::new_v4()));
    drop(open_private_file_create(&staged, true)?);

    let prepared = build_staged_telemetry_db(&staged, now_secs).and_then(|()| {
        remove_sidecars(&staged);
        verify_staged_standalone(&staged)?;
        File::open(&staged)
            .and_then(|f| f.sync_all())
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed syncing staged telemetry.db"))
    });
    if let Err(err) = prepared {
        remove_db_and_sidecars(&staged);
        return Err(err);
    }

    if fs::rename(&staged, db_path).is_err() {
        remove_db_and_sidecars(&staged);
        return Err(DomainError::new(
            ErrorCode::IoError,
            "failed publishing staged telemetry.db",
        ));
    }
    sync_dir(parent)?;
    drop(ensure_sidecar_close_lock(db_path)?);
    keep_sidecars(db_path);
    ensure_private_sidecars(db_path);
    drop(lock);
    Ok(())
}

/// Initializes the unpublished private (`0600`) staged database and checkpoints its WAL into the
/// main file before atomic `fs::rename`.
fn build_staged_telemetry_db(staged: &Path, now_secs: i64) -> Result<(), DomainError> {
    // preflight-allow:MISSING_CLOSE_LOCK (unpublished private staging file, flushed before rename)
    let mut conn = Connection::open_with_flags(
        // preflight-allow:MISSING_CLOSE_LOCK
        staged,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed creating staged telemetry.db"))?;
    conn.busy_timeout(Duration::from_millis(250))
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed setting telemetry timeout"))?;
    configure_writable_wal(&conn)?;

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting telemetry init tx"))?;
    tx.execute_batch(TELEMETRY_SCHEMA_SQL)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed creating telemetry schema"))?;
    seed_builtin_antipatterns_tx(&tx, now_secs)?;
    tx.pragma_update(None, "application_id", TELEMETRY_APPLICATION_ID)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed setting telemetry app_id"))?;
    tx.pragma_update(None, "user_version", TELEMETRY_SCHEMA_VERSION)
        .map_err(|_| {
            DomainError::new(ErrorCode::IoError, "failed setting telemetry user_version")
        })?;
    tx.commit()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed committing telemetry init"))?;
    let (busy, log, checkpointed): (i64, i64, i64) = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|_| {
            DomainError::new(
                ErrorCode::IoError,
                "failed checkpointing staged telemetry WAL",
            )
        })?;
    if busy != 0 || log != checkpointed {
        return Err(DomainError::new(
            ErrorCode::Busy,
            "staged telemetry WAL checkpoint was incomplete",
        ));
    }
    Ok(())
}

/// Verifies the standalone staged file via `mode=ro&immutable=1` after removing staged sidecars.
fn verify_staged_standalone(staged: &Path) -> Result<(), DomainError> {
    let conn = open_staged_immutable_sqlite(staged).map_err(|_| {
        DomainError::new(ErrorCode::IoError, "failed verifying staged telemetry.db")
    })?;
    let app_id: i32 = conn
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "staged telemetry app_id unreadable"))?;
    let user_ver: i32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "staged telemetry version unreadable"))?;
    let table_count: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_schema
             WHERE type = 'table'
               AND name IN ('elr_telemetry', 'telemetry_outcomes', 'review_antipatterns')",
            [],
            |r| r.get(0),
        )
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "staged telemetry schema unreadable"))?;
    if app_id != TELEMETRY_APPLICATION_ID
        || user_ver != TELEMETRY_SCHEMA_VERSION
        || table_count != 3
    {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "staged telemetry.db failed standalone verification",
        ));
    }
    Ok(())
}

/// True only when an open SQLite DB has `application_id == 0`, `user_version == 0`, and zero
/// tables in `sqlite_schema` (a file left by an interrupted initialization, not a foreign DB).
pub(super) fn is_incomplete_telemetry_conn(conn: &Connection) -> bool {
    let app_id: Result<i32, _> = conn.pragma_query_value(None, "application_id", |r| r.get(0));
    let user_ver: Result<i32, _> = conn.pragma_query_value(None, "user_version", |r| r.get(0));
    let tables: Result<i64, _> = conn.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type = 'table'",
        [],
        |r| r.get(0),
    );
    matches!((app_id, user_ver, tables), (Ok(0), Ok(0), Ok(0)))
}

fn is_incomplete_telemetry_file(db_path: &Path) -> bool {
    SidecarConnection::open_with_mode(db_path, true, "failed probing telemetry.db")
        .is_ok_and(|conn| is_incomplete_telemetry_conn(&conn))
}

fn ensure_private_sidecars(db_path: &Path) {
    for suffix in ["-wal", "-shm"] {
        let sc = sidecar_path(db_path, suffix);
        if sc.exists() {
            let _ = set_private_file_mode(&sc);
        }
    }
}

fn remove_sidecars(db_path: &Path) {
    for suffix in ["-wal", "-shm"] {
        let _ = fs::remove_file(sidecar_path(db_path, suffix));
    }
}

pub(super) fn remove_db_and_sidecars(db_path: &Path) {
    let _ = fs::remove_file(db_path);
    remove_sidecars(db_path);
}
