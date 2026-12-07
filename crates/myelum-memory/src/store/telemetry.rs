//! Disposable per-project SQLite WAL telemetry ledger (`<project_dir>/telemetry.db`).
//!
//! Kept strictly separate from authoritative `engram.db` and worktree `cache.db` (never
//! `ATTACH`ed, zero contention with ledger writes/leases, no `engram.db` schema migration).
//! Every writable close restores `-wal`/`-shm` sidecars under `telemetry.db.close.lock` via
//! [`SidecarConnection`] (`INV-3e66e624`).

use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};

use crate::contract::{DomainError, ErrorCode};
use crate::core::telemetry::{
    TelemetryEventInput, TelemetryKind, TelemetryRow, validate_telemetry_input,
};
use crate::store::sidecars::{
    SidecarCloseLockOutcome, SidecarCloseReadGuard, SidecarConnection,
    acquire_sidecar_close_shared_until,
};
use crate::store::telemetry_init::{
    ensure_telemetry_db_initialized, is_incomplete_telemetry_conn, migrate_telemetry_v1_to_v2,
    stage_and_publish_telemetry_db,
};
use crate::store::{
    has_missing_sidecars, map_sqlite_read_err, map_sqlite_stmt_err, open_lock_file,
    verify_db_and_sidecars, verify_private_path,
};

/// SQLite `PRAGMA application_id` identifying an Engram WAL telemetry database (`"ENTL"`).
pub const TELEMETRY_APPLICATION_ID: i32 = 0x454E_544C;
/// Legacy v1 schema `PRAGMA user_version` (migrated in-place on first v2 write).
pub const TELEMETRY_SCHEMA_VERSION_V1: i32 = 1;
/// Current schema `PRAGMA user_version` for `telemetry.db`.
pub const TELEMETRY_SCHEMA_VERSION: i32 = 2;

const TELEMETRY_DB_NAME: &str = "telemetry.db";
const TELEMETRY_LOCK_NAME: &str = "telemetry.lock";
const CLOSE_LOCK_WAIT_MS: u64 = 250;

pub(super) const TELEMETRY_SCHEMA_SQL: &str = r#"
CREATE TABLE elr_telemetry (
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

CREATE INDEX idx_elr_telemetry_at ON elr_telemetry(at DESC, id DESC);
CREATE INDEX idx_elr_telemetry_kind_at ON elr_telemetry(kind, at DESC);

CREATE TABLE telemetry_outcomes (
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

CREATE INDEX idx_telemetry_outcomes_event_id ON telemetry_outcomes(event_id);

CREATE TABLE review_antipatterns (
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

/// Read-only telemetry handle keeping lock guards alive for the lifetime of the connection.
/// Field order matters: `conn` drops BEFORE `_close_guard`, which drops BEFORE `_lock`.
pub(super) struct TelemetryReadHandle {
    pub(super) conn: SidecarConnection,
    _close_guard: Option<SidecarCloseReadGuard>,
    _lock: Option<File>,
    pub(super) schema_version: i32,
}

/// Path to one project's WAL telemetry database (`<project_dir>/telemetry.db`).
#[must_use]
pub fn telemetry_db_path(project_dir: &Path) -> PathBuf {
    project_dir.join(TELEMETRY_DB_NAME)
}

/// Executes a writable operation against a v2 `telemetry.db`, handling staged init, incomplete
/// recovery, in-place v1->v2 migration, and `SidecarConnection` + `close.lock` fencing.
pub(super) fn with_telemetry_writable_v2<T, F>(
    project_dir: &Path,
    now_secs: i64,
    mut op: F,
) -> Result<T, DomainError>
where
    F: FnMut(&mut Connection) -> Result<T, DomainError>,
{
    verify_private_path(project_dir, true)?;
    let db_path = telemetry_db_path(project_dir);
    let lock_path = project_dir.join(TELEMETRY_LOCK_NAME);
    ensure_telemetry_db_initialized(&db_path, &lock_path, now_secs)?;

    let mut recovered = false;
    let mut migrated = false;
    loop {
        let lock = acquire_shared_lock(&lock_path, false)?;
        verify_db_and_sidecars(&db_path)?;

        let mut conn = SidecarConnection::open_writable(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            "failed opening telemetry.db",
        )?;
        conn.busy_timeout(Duration::from_millis(250)).map_err(|_| {
            DomainError::new(ErrorCode::IoError, "failed setting telemetry timeout")
        })?;
        if !recovered && is_incomplete_telemetry_conn(&conn) {
            drop(conn);
            drop(lock);
            stage_and_publish_telemetry_db(&db_path, &lock_path, now_secs)?;
            recovered = true;
            continue;
        }
        let ver = verify_telemetry_header(&conn, true)?;
        if ver == TELEMETRY_SCHEMA_VERSION_V1 && !migrated {
            drop(conn);
            drop(lock);
            migrate_telemetry_v1_to_v2(&db_path, &lock_path, now_secs)?;
            migrated = true;
            continue;
        }
        if ver != TELEMETRY_SCHEMA_VERSION {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "telemetry.db schema version is unsupported",
            ));
        }
        configure_writable_wal(&conn)?;
        let out = op(&mut conn)?;
        drop(conn);
        drop(lock);
        return Ok(out);
    }
}

/// Records one validated ELR v2.0/v2.1 telemetry event in `<project_dir>/telemetry.db` (WAL mode).
pub fn record_telemetry(
    project_dir: &Path,
    input: &TelemetryEventInput,
    now_secs: i64,
) -> Result<TelemetryRow, DomainError> {
    validate_telemetry_input(input)?;
    let raw_i64 = i64::try_from(input.raw_tokens)
        .map_err(|_| DomainError::new(ErrorCode::InvalidInput, "raw_tokens out of range"))?;
    let emitted_i64 = i64::try_from(input.emitted_tokens)
        .map_err(|_| DomainError::new(ErrorCode::InvalidInput, "emitted_tokens out of range"))?;
    let latency_i64 = i64::try_from(input.latency_ms)
        .map_err(|_| DomainError::new(ErrorCode::InvalidInput, "latency_ms out of range"))?;

    with_telemetry_writable_v2(project_dir, now_secs, |conn| {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_sqlite_stmt_err(&e, "failed starting telemetry write transaction"))?;
        tx.execute(
            "INSERT INTO elr_telemetry (at, kind, backend, model, raw_tokens, emitted_tokens, latency_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                now_secs,
                input.kind.as_str(),
                input.backend,
                input.model,
                raw_i64,
                emitted_i64,
                latency_i64,
            ],
        )
        .map_err(|e| map_sqlite_stmt_err(&e, "failed inserting telemetry event"))?;
        let id = tx.last_insert_rowid();
        tx.commit()
            .map_err(|e| map_sqlite_stmt_err(&e, "failed committing telemetry event"))?;

        Ok(TelemetryRow {
            id,
            at: now_secs,
            kind: input.kind,
            backend: input.backend.clone(),
            model: input.model.clone(),
            raw_tokens: input.raw_tokens,
            emitted_tokens: input.emitted_tokens,
            latency_ms: input.latency_ms,
        })
    })
}

/// Opens `telemetry.db` read-only with `close.lock` coordination (`acquire_sidecar_close_shared_until`).
///
/// Never creates `telemetry.db`, `telemetry.lock`, or `telemetry.db.close.lock` under `read_only`.
/// Returns `Ok(None)` when `telemetry.db` does not exist (or cannot be read-only opened without
/// creating missing WAL sidecars/close.lock).
pub(super) fn open_telemetry_readonly(
    project_dir: &Path,
    read_only: bool,
) -> Result<Option<TelemetryReadHandle>, DomainError> {
    verify_private_path(project_dir, true)?;
    let db_path = telemetry_db_path(project_dir);
    match fs::symlink_metadata(&db_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(DomainError::new(
                ErrorCode::IoError,
                "failed inspecting telemetry.db metadata",
            ));
        }
        Ok(_) => {}
    }

    let lock_path = project_dir.join(TELEMETRY_LOCK_NAME);
    let lock = acquire_optional_shared_lock(&lock_path, read_only)?;

    let deadline = Some(Instant::now() + Duration::from_millis(CLOSE_LOCK_WAIT_MS));
    let close_guard = match acquire_sidecar_close_shared_until(&db_path, deadline)? {
        SidecarCloseLockOutcome::Locked(guard) => Some(guard),
        SidecarCloseLockOutcome::Missing => None,
        SidecarCloseLockOutcome::Busy => {
            return Err(DomainError::new(
                ErrorCode::Busy,
                "telemetry.db close lock is busy; retry shortly",
            ));
        }
    };

    verify_db_and_sidecars(&db_path)?;
    if read_only && has_missing_sidecars(&db_path) {
        return Ok(None);
    }
    let (conn, schema_version) = match open_readonly_once(&db_path) {
        Ok(pair) => pair,
        Err(err)
            if read_only && err.code == ErrorCode::IoError && has_missing_sidecars(&db_path) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err),
    };

    Ok(Some(TelemetryReadHandle {
        conn,
        _close_guard: close_guard,
        _lock: lock,
        schema_version,
    }))
}

/// Loads persisted telemetry rows using a read-only SQLite connection (v1 and v2 compatible).
///
/// If `telemetry.db` does not exist yet, returns an empty vector without creating any files.
pub fn load_telemetry_rows(
    project_dir: &Path,
    kind_filter: Option<TelemetryKind>,
    since_secs: Option<i64>,
    read_only: bool,
) -> Result<Vec<TelemetryRow>, DomainError> {
    let Some(handle) = open_telemetry_readonly(project_dir, read_only)? else {
        return Ok(Vec::new());
    };
    let kind_str = kind_filter.map(TelemetryKind::as_str);
    let mut stmt = handle
        .conn
        .prepare(
            "SELECT id, at, kind, backend, model, raw_tokens, emitted_tokens, latency_ms
             FROM elr_telemetry
             WHERE (?1 IS NULL OR kind = ?1)
               AND (?2 IS NULL OR at >= ?2)
             ORDER BY at DESC, id DESC",
        )
        .map_err(|e| map_sqlite_read_err(&e, "failed preparing telemetry query"))?;

    let mut rows_out = Vec::new();
    let iter = stmt
        .query_map(params![kind_str, since_secs], decode_telemetry_row)
        .map_err(|e| map_sqlite_read_err(&e, "failed querying telemetry events"))?;
    for row in iter {
        let decoded =
            row.map_err(|e| map_sqlite_read_err(&e, "failed decoding telemetry row"))??;
        rows_out.push(decoded);
    }
    Ok(rows_out)
}

pub(super) fn lock_retrying<F>(mut lock_fn: F, err_msg: &'static str) -> Result<(), DomainError>
where
    F: FnMut() -> std::io::Result<()>,
{
    loop {
        match lock_fn() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(DomainError::new(ErrorCode::Busy, err_msg)),
        }
    }
}

fn acquire_shared_lock(lock_path: &Path, read_only: bool) -> Result<File, DomainError> {
    let file = open_lock_file(lock_path, read_only)?;
    lock_retrying(
        || file.lock_shared(),
        "telemetry lock is busy; retry shortly",
    )?;
    Ok(file)
}

fn acquire_optional_shared_lock(
    lock_path: &Path,
    read_only: bool,
) -> Result<Option<File>, DomainError> {
    if read_only {
        match fs::symlink_metadata(lock_path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => {
                return Err(DomainError::new(
                    ErrorCode::IoError,
                    "failed inspecting telemetry.lock metadata",
                ));
            }
            Ok(_) => {}
        }
    }
    acquire_shared_lock(lock_path, read_only).map(Some)
}

pub(super) fn configure_writable_wal(conn: &Connection) -> Result<(), DomainError> {
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;\
         PRAGMA journal_mode = WAL;\
         PRAGMA synchronous = FULL;\
         PRAGMA wal_autocheckpoint = 1000;",
    )
    .map_err(|_| {
        DomainError::new(
            ErrorCode::IoError,
            "failed configuring telemetry WAL PRAGMAs",
        )
    })
}

fn open_readonly_once(db_path: &Path) -> Result<(SidecarConnection, i32), DomainError> {
    let conn =
        SidecarConnection::open_with_mode(db_path, true, "failed opening telemetry.db read-only")?;
    conn.busy_timeout(Duration::from_millis(250))
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed setting telemetry timeout"))?;
    let ver = verify_telemetry_header(&conn, true)?;
    conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA query_only = ON;")
        .map_err(|_| {
            DomainError::new(
                ErrorCode::IoError,
                "failed configuring read-only telemetry PRAGMAs",
            )
        })?;
    Ok((conn, ver))
}

fn verify_telemetry_header(conn: &Connection, allow_v1: bool) -> Result<i32, DomainError> {
    let app_id: i32 = conn
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .map_err(|e| map_sqlite_read_err(&e, "failed reading telemetry application_id"))?;
    if app_id != TELEMETRY_APPLICATION_ID {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "telemetry.db application_id mismatch",
        ));
    }
    let user_ver: i32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|e| map_sqlite_read_err(&e, "failed reading telemetry user_version"))?;
    if user_ver > TELEMETRY_SCHEMA_VERSION {
        return Err(DomainError::new(
            ErrorCode::UnsupportedVersion,
            "telemetry.db schema version is newer than this engram binary",
        ));
    }
    let valid_ver = user_ver == TELEMETRY_SCHEMA_VERSION
        || (allow_v1 && user_ver == TELEMETRY_SCHEMA_VERSION_V1);
    if !valid_ver {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "telemetry.db schema version is unsupported",
        ));
    }
    let qc: String = conn
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .map_err(|e| map_sqlite_read_err(&e, "telemetry quick_check failed"))?;
    if qc != "ok" {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "telemetry.db failed SQLite quick_check",
        ));
    }
    Ok(user_ver)
}

fn decode_telemetry_row(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<TelemetryRow, DomainError>> {
    let id: i64 = r.get(0)?;
    let at: i64 = r.get(1)?;
    let kind_raw: String = r.get(2)?;
    let backend: String = r.get(3)?;
    let model: Option<String> = r.get(4)?;
    let raw_i64: i64 = r.get(5)?;
    let emitted_i64: i64 = r.get(6)?;
    let latency_i64: i64 = r.get(7)?;
    Ok((|| {
        let kind = TelemetryKind::parse(&kind_raw)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "corrupt telemetry kind"))?;
        let raw_tokens = u64::try_from(raw_i64)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "negative raw_tokens"))?;
        let emitted_tokens = u64::try_from(emitted_i64)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "negative emitted_tokens"))?;
        let latency_ms = u64::try_from(latency_i64)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "negative latency_ms"))?;
        Ok(TelemetryRow {
            id,
            at,
            kind,
            backend,
            model,
            raw_tokens,
            emitted_tokens,
            latency_ms,
        })
    })())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests verify WAL sidecar retention, close.lock fencing, concurrency, and read-only safety"
)]
mod tests {
    use super::*;
    use crate::store::ledger_init::sidecar_path;
    use crate::store::sidecars::sidecar_close_lock_path;
    use crate::store::telemetry_init::remove_db_and_sidecars;
    use crate::store::{ensure_private_dir, open_private_file_create};

    fn project_dir() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("project");
        ensure_private_dir(&dir).unwrap();
        (tmp, dir)
    }

    fn event(kind: TelemetryKind, raw: u64, emitted: u64, ms: u64) -> TelemetryEventInput {
        TelemetryEventInput {
            kind,
            backend: "openrouter".to_owned(),
            model: Some("openai/gpt-6-luna".to_owned()),
            raw_tokens: raw,
            emitted_tokens: emitted,
            latency_ms: ms,
        }
    }

    #[test]
    fn missing_telemetry_db_reads_empty_without_creating_files() {
        let (_tmp, dir) = project_dir();
        let rows = load_telemetry_rows(&dir, None, None, true).unwrap();
        assert!(rows.is_empty());
        assert!(!telemetry_db_path(&dir).exists());
        assert!(!dir.join(TELEMETRY_LOCK_NAME).exists());
        assert!(!sidecar_close_lock_path(&telemetry_db_path(&dir)).exists());
    }

    #[test]
    fn record_keeps_wal_sidecars_and_close_lock_and_supports_filtering() {
        let (_tmp, dir) = project_dir();
        let db = telemetry_db_path(&dir);

        let r1 =
            record_telemetry(&dir, &event(TelemetryKind::Rerank, 3200, 1200, 400), 1000).unwrap();
        assert_eq!(r1.id, 1);
        assert!(sidecar_close_lock_path(&db).exists());
        assert!(
            sidecar_path(&db, "-wal").exists() && sidecar_path(&db, "-shm").exists(),
            "writable close must preserve WAL sidecars via SidecarConnection"
        );

        let r2 = record_telemetry(
            &dir,
            &event(TelemetryKind::BatchPreflight, 10000, 900, 280),
            2000,
        )
        .unwrap();
        assert_eq!(r2.id, 2);
        assert!(sidecar_path(&db, "-wal").exists() && sidecar_path(&db, "-shm").exists());

        let all = load_telemetry_rows(&dir, None, None, true).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, 2);
        assert_eq!(all[1].id, 1);

        let only_bp =
            load_telemetry_rows(&dir, Some(TelemetryKind::BatchPreflight), None, true).unwrap();
        assert_eq!(only_bp.len(), 1);
        assert_eq!(only_bp[0].kind, TelemetryKind::BatchPreflight);

        let recent_only = load_telemetry_rows(&dir, None, Some(1500), true).unwrap();
        assert_eq!(recent_only.len(), 1);
        assert_eq!(recent_only[0].id, 2);
    }

    #[cfg(unix)]
    #[test]
    fn readonly_summary_works_when_project_dir_is_chmod_0500() {
        use std::os::unix::fs::PermissionsExt;

        let (_tmp, dir) = project_dir();
        record_telemetry(&dir, &event(TelemetryKind::Route, 4000, 300, 180), 5000).unwrap();

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        let res = load_telemetry_rows(&dir, None, None, true);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let rows = res.expect("read-only open should succeed with preserved WAL sidecars");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].raw_tokens, 4000);
    }

    fn write_batch(dir: &Path, worker: u64) {
        for i in 0..8_u64 {
            record_telemetry(
                dir,
                &event(TelemetryKind::CiSlice, 1000 + i, 100, 5 + worker),
                10_000 + (worker * 100 + i) as i64,
            )
            .unwrap();
        }
    }

    #[test]
    fn concurrent_writers_lose_no_events() {
        let (_tmp, dir) = project_dir();
        std::thread::scope(|scope| {
            for t in 0..4_u64 {
                let dir = &dir;
                scope.spawn(move || write_batch(dir, t));
            }
        });
        let rows = load_telemetry_rows(&dir, None, None, true).unwrap();
        assert_eq!(rows.len(), 32);
    }

    #[test]
    fn rejects_secrets_and_corrupt_application_id() {
        let (_tmp, dir) = project_dir();
        let mut bad = event(TelemetryKind::Extract, 100, 10, 5);
        bad.backend = "ghp_1234567890abcdefghijklmnop".to_owned();
        assert_eq!(
            record_telemetry(&dir, &bad, 100).unwrap_err().code,
            ErrorCode::SecretBlocked
        );
        assert!(!telemetry_db_path(&dir).exists());

        let db = telemetry_db_path(&dir);
        drop(open_private_file_create(&db, true).unwrap());
        Connection::open(&db) // preflight-allow:MISSING_CLOSE_LOCK
            .unwrap()
            .pragma_update(None, "application_id", 0x1122_3344_i32)
            .unwrap();
        assert_eq!(
            load_telemetry_rows(&dir, None, None, false)
                .unwrap_err()
                .code,
            ErrorCode::Corrupt
        );
    }

    #[test]
    fn recovers_from_empty_or_incomplete_telemetry_db_without_leaving_staged_files() {
        let (_tmp, dir) = project_dir();
        let db = telemetry_db_path(&dir);

        drop(open_private_file_create(&db, true).unwrap());
        assert_eq!(fs::metadata(&db).unwrap().len(), 0);
        let r1 =
            record_telemetry(&dir, &event(TelemetryKind::Rerank, 2000, 800, 90), 1000).unwrap();
        assert_eq!(r1.id, 1);
        assert_eq!(
            load_telemetry_rows(&dir, None, None, true).unwrap().len(),
            1
        );

        remove_db_and_sidecars(&db);
        drop(open_private_file_create(&db, true).unwrap());
        {
            let conn = Connection::open(&db).unwrap(); // preflight-allow:MISSING_CLOSE_LOCK
            conn.execute_batch("PRAGMA journal_mode = WAL;").unwrap();
        }
        let r2 =
            record_telemetry(&dir, &event(TelemetryKind::Extract, 5000, 400, 50), 2000).unwrap();
        assert_eq!(r2.id, 1);
        assert_eq!(
            load_telemetry_rows(&dir, None, None, true).unwrap().len(),
            1
        );

        for entry in fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.starts_with(".telemetry-init-"), "leftover {name}");
        }
    }

    #[test]
    fn readonly_respects_telemetry_close_lock_exclusivity() {
        let (_tmp, dir) = project_dir();
        record_telemetry(&dir, &event(TelemetryKind::Pack, 2000, 400, 12), 5000).unwrap();
        let db = telemetry_db_path(&dir);
        let close_lock = sidecar_close_lock_path(&db);
        assert!(close_lock.exists());

        let holder = open_lock_file(&close_lock, false).unwrap();
        holder.lock().unwrap();
        let err = load_telemetry_rows(&dir, None, None, true).unwrap_err();
        assert_eq!(err.code, ErrorCode::Busy);
        holder.unlock().unwrap();

        let rows = load_telemetry_rows(&dir, None, None, true).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, TelemetryKind::Pack);
    }

    #[test]
    fn readonly_never_creates_missing_wal_sidecars_on_writable_dir() {
        let (_tmp, dir) = project_dir();
        record_telemetry(&dir, &event(TelemetryKind::Route, 1200, 300, 15), 5000).unwrap();
        let db = telemetry_db_path(&dir);
        for suffix in ["-wal", "-shm"] {
            let sc = sidecar_path(&db, suffix);
            if sc.exists() {
                fs::remove_file(&sc).unwrap();
            }
        }
        assert!(has_missing_sidecars(&db));

        let rows = load_telemetry_rows(&dir, None, None, true).unwrap();
        assert!(rows.is_empty());
        assert!(
            !sidecar_path(&db, "-wal").exists() && !sidecar_path(&db, "-shm").exists(),
            "read-only open must not recreate missing -wal/-shm sidecars on writable dir"
        );
    }

    #[test]
    fn lock_retrying_retries_eintr_until_success() {
        let mut attempts = 0usize;
        lock_retrying(
            || {
                attempts += 1;
                if attempts < 3 {
                    Err(std::io::Error::from(ErrorKind::Interrupted))
                } else {
                    Ok(())
                }
            },
            "busy",
        )
        .unwrap();
        assert_eq!(attempts, 3);
    }
}
