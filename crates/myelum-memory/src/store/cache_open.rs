//! Lifecycle of a worktree `cache.db`: lock-fenced open, health recheck and quiesced rebuild.

use std::fs::{self, File, OpenOptions};
use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags};

use crate::contract::{DomainError, ErrorCode};
use crate::store::cache::{
    CACHE_APPLICATION_ID, CACHE_FORMAT_VERSION, WorktreeCache, is_sqlite_busy,
};
use crate::store::cache_rows::create_cache_db;
use crate::store::ledger::{
    SidecarCloseLockOutcome, SidecarConnection, acquire_sidecar_close_shared_until,
    ensure_sidecar_close_lock, has_missing_sidecars,
};
use crate::store::ledger_init::sidecar_path;
use crate::store::{
    ensure_private_dir, open_private_file_create, verify_db_and_sidecars, verify_private_path,
};

// Test seam: how long each `open_existing` on this thread takes, standing in for a slow
// filesystem so the deadline-clock test does not depend on the one under `TMPDIR`.
#[cfg(test)]
thread_local!(pub(crate) static TEST_OPEN_DELAY: std::cell::Cell<Duration> =
    const { std::cell::Cell::new(Duration::ZERO) });

/// Outcome of opening or rebuilding a worktree cache without disturbing live readers/writers.
pub enum CacheOpenResult {
    Ready(WorktreeCache),
    NeedsRebuild,
    Busy,
    /// A read-only open that the environment blocks: the cache may be sound but unreadable here.
    Unreadable(DomainError),
}

impl WorktreeCache {
    /// Opens an existing `cache.db` under a shared lifecycle lock (`cache.lock`), never unlinking
    /// files in use and distinguishing transient `Busy` from `NeedsRebuild` (`ARCHITECTURE.md:77, 172`).
    pub fn open_existing(
        db_path: &Path,
        project_id: &str,
        root_id: &str,
        read_only: bool,
    ) -> Result<CacheOpenResult, DomainError> {
        Self::open_existing_mode(db_path, project_id, root_id, read_only, false, None)
    }

    /// Strictly coordinated read-only open for `impact --blast`: refuses missing WAL sidecars
    /// without creating them and opens with coordinated `SQLITE_OPEN_READ_ONLY` (`INV-3e66e624`).
    pub fn open_strict_read_only(
        db_path: &Path,
        project_id: &str,
        root_id: &str,
    ) -> Result<CacheOpenResult, DomainError> {
        Self::open_existing_mode(db_path, project_id, root_id, true, true, None)
    }

    /// Deadline-bounded variant of [`Self::open_strict_read_only`]: returns `Busy` if
    /// `cache.db.close.lock` remains exclusively contended past `deadline`.
    pub fn open_strict_read_only_until(
        db_path: &Path,
        project_id: &str,
        root_id: &str,
        deadline: Option<Instant>,
    ) -> Result<CacheOpenResult, DomainError> {
        Self::open_existing_mode(db_path, project_id, root_id, true, true, deadline)
    }

    fn open_existing_mode(
        db_path: &Path,
        project_id: &str,
        root_id: &str,
        read_only: bool,
        require_existing_sidecars: bool,
        close_deadline: Option<Instant>,
    ) -> Result<CacheOpenResult, DomainError> {
        #[cfg(test)]
        std::thread::sleep(TEST_OPEN_DELAY.get());
        let Some(parent) = db_path.parent() else {
            return Ok(CacheOpenResult::NeedsRebuild);
        };
        if !parent.exists() || !db_path.exists() {
            return Ok(CacheOpenResult::NeedsRebuild);
        }
        let lock_file = match acquire_cache_lock_shared(parent, read_only)? {
            CacheLockOutcome::Locked(f) => f,
            CacheLockOutcome::Missing => {
                return Ok(CacheOpenResult::Unreadable(unreadable_cache_error(
                    "cache.lock is missing and read-only mode creates no files",
                )));
            }
            CacheLockOutcome::Busy => return Ok(CacheOpenResult::Busy),
        };
        if !db_path.exists() {
            return Ok(CacheOpenResult::NeedsRebuild);
        }
        let _close_lock = if require_existing_sidecars {
            match acquire_sidecar_close_shared_until(db_path, close_deadline)? {
                SidecarCloseLockOutcome::Locked(guard) => Some(guard),
                SidecarCloseLockOutcome::Busy => return Ok(CacheOpenResult::Busy),
                SidecarCloseLockOutcome::Missing => {
                    return Ok(CacheOpenResult::Unreadable(unreadable_cache_error(
                        "cache.db.close.lock is missing and read-only mode creates no files",
                    )));
                }
            }
        } else {
            None
        };
        verify_db_and_sidecars(db_path)?;
        if require_existing_sidecars && has_missing_sidecars(db_path) {
            return Ok(CacheOpenResult::Unreadable(unreadable_cache_error(
                "cache.db WAL sidecars (-wal/-shm) are missing; run `engram index` with a writable data directory",
            )));
        }
        open_and_check_handle(
            db_path,
            project_id,
            root_id,
            read_only,
            require_existing_sidecars,
            lock_file,
        )
    }

    /// Acquires an exclusive lifecycle lock (`cache.lock`), double-checks whether a concurrent
    /// initializer already produced a valid cache, and otherwise rebuilds cleanly with a fresh
    /// incarnation UUID. Propagates `Busy`/privacy/I/O errors without deleting files.
    pub fn open_or_rebuild_quiesced(
        db_path: &Path,
        project_id: &str,
        root_id: &str,
    ) -> Result<CacheOpenResult, DomainError> {
        Self::rebuild_quiesced_inner(db_path, project_id, root_id, false)
    }

    /// Acquires exclusive `cache.lock` after a query-time `Corrupt` error, verifies table/FTS
    /// health (`integrity_check` + `symbols` + `symbols_fts`), and rebuilds only if damaged.
    pub fn rebuild_if_corrupt_quiesced(
        db_path: &Path,
        project_id: &str,
        root_id: &str,
    ) -> Result<CacheOpenResult, DomainError> {
        Self::rebuild_quiesced_inner(db_path, project_id, root_id, true)
    }

    fn rebuild_quiesced_inner(
        db_path: &Path,
        project_id: &str,
        root_id: &str,
        deep_verify: bool,
    ) -> Result<CacheOpenResult, DomainError> {
        let Some(parent) = db_path.parent() else {
            return Err(DomainError::new(
                ErrorCode::IoError,
                "invalid cache path without parent",
            ));
        };
        ensure_private_dir(parent)?;
        let lock_path = parent.join("cache.lock");
        let lock_file = open_cache_lock_file(&lock_path, false)?;
        if lock_file.try_lock().is_err() {
            return Ok(CacheOpenResult::Busy);
        }

        // Double-check under exclusive lock: only unlink on confirmed incompatibility or corruption.
        match recheck_existing_cache_locked(db_path, &lock_path, project_id, root_id, deep_verify)?
        {
            LockedRecheck::Healthy => {
                drop(lock_file);
                return Self::open_existing(db_path, project_id, root_id, false);
            }
            LockedRecheck::Busy => return Ok(CacheOpenResult::Busy),
            LockedRecheck::Rebuild => {}
        }

        // Safe to replace because exclusive `cache.lock` proves no live handles exist.
        for suffix in ["", "-wal", "-shm"] {
            let p = sidecar_path(db_path, suffix);
            if p.exists() {
                let _ = fs::remove_file(&p);
            }
        }
        let _pre = open_private_file_create(db_path, true)?;
        drop(_pre);

        create_cache_db(db_path, project_id, root_id)?;
        drop(lock_file);

        Self::open_existing(db_path, project_id, root_id, false)
    }
}

enum LockedRecheck {
    Healthy,
    Busy,
    Rebuild,
}

fn recheck_existing_cache_locked(
    db_path: &Path,
    lock_path: &Path,
    project_id: &str,
    root_id: &str,
    deep_verify: bool,
) -> Result<LockedRecheck, DomainError> {
    if !db_path.exists() {
        return Ok(LockedRecheck::Rebuild);
    }
    if let Err(err) = verify_db_and_sidecars(db_path) {
        return if err.code == ErrorCode::Corrupt {
            Ok(LockedRecheck::Rebuild)
        } else {
            Err(err)
        };
    }
    let check_lock = open_cache_lock_file(lock_path, false)?;
    match open_and_check_handle(db_path, project_id, root_id, false, false, check_lock)? {
        CacheOpenResult::Ready(c) => {
            let healthy = !deep_verify || verify_cache_tables_healthy(&c.conn);
            Ok(if healthy {
                LockedRecheck::Healthy
            } else {
                LockedRecheck::Rebuild
            })
        }
        CacheOpenResult::Busy => Ok(LockedRecheck::Busy),
        CacheOpenResult::NeedsRebuild => Ok(LockedRecheck::Rebuild),
        // Only read-only opens report this; never unlink on it.
        CacheOpenResult::Unreadable(err) => Err(err),
    }
}

enum CacheLockOutcome {
    Locked(File),
    Missing,
    Busy,
}

fn verify_cache_tables_healthy(conn: &Connection) -> bool {
    let quick_ok = conn
        .query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
        .is_ok_and(|s| s == "ok");
    if !quick_ok {
        return false;
    }
    let sym_ok = conn
        .query_row("SELECT COUNT(*) FROM symbols", [], |r| r.get::<_, i64>(0))
        .is_ok();
    let call_ok = conn
        .query_row("SELECT COUNT(*) FROM call_sites", [], |r| {
            r.get::<_, i64>(0)
        })
        .is_ok();
    let fts_ok = conn
        .execute(
            "INSERT INTO symbol_fts(symbol_fts, rank) VALUES('integrity-check', 1)",
            [],
        )
        .is_ok();
    sym_ok && call_ok && fts_ok
}

/// Why an open-and-check attempt stopped short of a ready handle.
#[derive(Debug)]
enum OpenCheckErr {
    /// Valid SQLite file but wrong app/format/meta or an unusable handle: rebuild.
    Rebuild,
    /// A SQLite error to classify via [`open_failure`].
    Sqlite(rusqlite::Error),
}

fn open_and_check_handle(
    db_path: &Path,
    project_id: &str,
    root_id: &str,
    read_only: bool,
    require_existing_sidecars: bool,
    lock_file: File,
) -> Result<CacheOpenResult, DomainError> {
    let flags = if read_only {
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX
    };
    let mut close_lock = (!read_only)
        .then(|| ensure_sidecar_close_lock(db_path))
        .transpose()?;
    let attempt = retry_sidecar_block_once(
        db_path,
        read_only && !require_existing_sidecars,
        || open_and_check_inner(db_path, project_id, root_id, flags, close_lock.take()),
        || std::thread::sleep(Duration::from_millis(10)),
    );
    match attempt {
        Ok(conn) => Ok(CacheOpenResult::Ready(WorktreeCache {
            conn,
            db_path: db_path.to_path_buf(),
            _lifecycle_lock: lock_file,
        })),
        Err(OpenCheckErr::Rebuild) => Ok(CacheOpenResult::NeedsRebuild),
        Err(OpenCheckErr::Sqlite(e)) => Ok(open_failure(&e, read_only)),
    }
}

/// Opens the handle and runs the first identity reads; any of them can surface a missing-sidecar
/// block for a read-only WAL connection.
fn open_and_check_inner(
    db_path: &Path,
    project_id: &str,
    root_id: &str,
    flags: OpenFlags,
    close_lock: Option<File>,
) -> Result<SidecarConnection, OpenCheckErr> {
    let raw = Connection::open_with_flags(db_path, flags).map_err(OpenCheckErr::Sqlite)?;
    // `synchronous` is per connection, never stored in the file. The cache is derived data that
    // a rebuild restores, so a writable handle runs at NORMAL: WAL commits skip their fsync.
    let pragmas = match close_lock {
        Some(_) => {
            "PRAGMA foreign_keys = ON; PRAGMA synchronous = NORMAL; PRAGMA cache_size = -16384; PRAGMA temp_store = MEMORY;"
        }
        None => "PRAGMA foreign_keys = ON;",
    };
    let conn = match close_lock {
        Some(lock) => SidecarConnection::writable(raw, db_path, lock),
        None => SidecarConnection::readonly(raw),
    };
    if conn.busy_timeout(Duration::from_millis(0)).is_err() {
        return Err(OpenCheckErr::Rebuild);
    }
    conn.execute_batch(pragmas).map_err(OpenCheckErr::Sqlite)?;
    let app_id: Result<i32, _> = conn.pragma_query_value(None, "application_id", |r| r.get(0));
    match app_id {
        Ok(id) if id == CACHE_APPLICATION_ID => {}
        Ok(_) => return Err(OpenCheckErr::Rebuild),
        Err(e) => return Err(OpenCheckErr::Sqlite(e)),
    }
    let meta_ok: Result<(String, String, i32), _> = conn.query_row(
        "SELECT project_id, root_id, format_version FROM cache_meta WHERE singleton = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    );
    match meta_ok {
        Ok((pid, rid, fmt))
            if pid == project_id && rid == root_id && fmt == CACHE_FORMAT_VERSION =>
        {
            Ok(conn)
        }
        Ok(_) => Err(OpenCheckErr::Rebuild),
        Err(e) => Err(OpenCheckErr::Sqlite(e)),
    }
}

/// Runs `attempt` once; on a read-only missing-sidecar block, runs `wait` (production: a 10 ms
/// sleep so a concurrent writable close can restore the sidecars) and retries exactly once.
fn retry_sidecar_block_once<T>(
    db_path: &Path,
    read_only: bool,
    mut attempt: impl FnMut() -> Result<T, OpenCheckErr>,
    wait: impl FnOnce(),
) -> Result<T, OpenCheckErr> {
    let first = attempt();
    if read_only
        && let Err(OpenCheckErr::Sqlite(e)) = &first
        && is_missing_sidecar_block(e, db_path)
    {
        wait();
        return attempt();
    }
    first
}

/// True when the error is `SQLITE_CANTOPEN`/`SQLITE_READONLY_*` and a WAL sidecar is absent.
fn is_missing_sidecar_block(err: &rusqlite::Error, db_path: &Path) -> bool {
    use rusqlite::ErrorCode::{CannotOpen, ReadOnly};
    if !matches!(err.sqlite_error_code(), Some(CannotOpen | ReadOnly)) {
        return false;
    }
    ["-wal", "-shm"]
        .iter()
        .any(|suffix| !sidecar_path(db_path, suffix).exists())
}

/// Maps a failed open or first read: contention is `Busy`; a read-only open blocked by the
/// environment is `Unreadable`; anything else means the content must be rebuilt.
fn open_failure(err: &rusqlite::Error, read_only: bool) -> CacheOpenResult {
    use rusqlite::ErrorCode::{CannotOpen, PermissionDenied, ReadOnly, SystemIoFailure};

    if is_sqlite_busy(err) {
        return CacheOpenResult::Busy;
    }
    let is_blocked = matches!(
        err.sqlite_error_code(),
        Some(CannotOpen | PermissionDenied | ReadOnly | SystemIoFailure)
    );
    if read_only && is_blocked {
        return CacheOpenResult::Unreadable(unreadable_cache_error(
            "SQLite cannot open it (missing -wal/-shm, permissions or I/O)",
        ));
    }
    CacheOpenResult::NeedsRebuild
}

/// The error read-only callers surface instead of an empty result.
fn unreadable_cache_error(cause: &str) -> DomainError {
    DomainError::new(
        ErrorCode::IoError,
        format!(
            "worktree cache.db cannot be read: {cause}; run `engram index` once with a writable \
             data directory"
        ),
    )
}

fn acquire_cache_lock_shared(
    parent: &Path,
    read_only: bool,
) -> Result<CacheLockOutcome, DomainError> {
    let lock_path = parent.join("cache.lock");
    if read_only && !lock_path.exists() {
        // Read-only mode never creates files AND never bypasses the lifecycle lock!
        return Ok(CacheLockOutcome::Missing);
    }
    let file = open_cache_lock_file(&lock_path, read_only)?;
    if file.try_lock_shared().is_err() {
        return Ok(CacheLockOutcome::Busy);
    }
    Ok(CacheLockOutcome::Locked(file))
}

fn open_cache_lock_file(lock_path: &Path, read_only: bool) -> Result<File, DomainError> {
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
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed opening cache.lock"))?;
    verify_private_path(lock_path, false)?;
    Ok(file)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test fixture setup"
)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::path::PathBuf;

    /// A `SQLITE_CANTOPEN` failure wrapped as the open-check error (a missing-sidecar block).
    fn cantopen() -> OpenCheckErr {
        OpenCheckErr::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
            None,
        ))
    }

    fn sidecar(db: &Path, suffix: &str) -> PathBuf {
        PathBuf::from(format!("{}{}", db.to_string_lossy(), suffix))
    }

    fn temp_db() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = tmp.path().join("cache.db");
        fs::write(&db, b"").unwrap();
        (tmp, db)
    }

    #[test]
    fn creating_a_cache_keeps_its_wal_sidecars() {
        let (_tmp, db) = temp_db();
        create_cache_db(&db, "project", "root").unwrap();
        assert!(
            sidecar(&db, "-wal").exists() && sidecar(&db, "-shm").exists(),
            "the writable close deleted the WAL sidecars"
        );
    }

    fn synchronous_level(cache: &WorktreeCache) -> i64 {
        cache
            .conn
            .pragma_query_value(None, "synchronous", |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn every_writable_cache_handle_runs_with_synchronous_normal() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("worktree");
        ensure_private_dir(&dir).unwrap();
        let db = dir.join("cache.db");

        // The cache is derived data: a lost tail after power loss is rebuilt, so NORMAL (1) is
        // enough. `synchronous` is per connection, so every writable open must set it again.
        let CacheOpenResult::Ready(created) =
            WorktreeCache::open_or_rebuild_quiesced(&db, "project", "root").unwrap()
        else {
            panic!("a new cache must open ready");
        };
        assert_eq!(
            synchronous_level(&created),
            1,
            "handle that built the cache"
        );
        drop(created);

        let CacheOpenResult::Ready(reopened) =
            WorktreeCache::open_existing(&db, "project", "root", false).unwrap()
        else {
            panic!("an existing cache must open ready");
        };
        assert_eq!(synchronous_level(&reopened), 1, "writable reopen");
    }

    #[test]
    fn a_creation_that_fails_midway_leaves_no_partial_schema() {
        let (_tmp, db) = temp_db();
        // The schema's last table already exists, so creation fails after the earlier ones.
        Connection::open(&db)
            .unwrap()
            .execute_batch("CREATE TABLE call_sites (x);")
            .unwrap();

        assert!(create_cache_db(&db, "project", "root").is_err());

        let left: String = Connection::open(&db)
            .unwrap()
            .query_row(
                "SELECT group_concat(name) FROM sqlite_schema ORDER BY name",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            left, "call_sites",
            "a failed creation left a partial schema"
        );
    }

    #[test]
    fn a_cache_killed_before_its_setup_commit_is_rebuilt() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("worktree");
        ensure_private_dir(&dir).unwrap();
        let db = dir.join("cache.db");
        drop(open_private_file_create(&db, true).unwrap());
        // What a kill before the commit leaves: a WAL-mode file with nothing in it.
        Connection::open(&db)
            .unwrap()
            .execute_batch("PRAGMA journal_mode = WAL;")
            .unwrap();

        let opened = WorktreeCache::open_or_rebuild_quiesced(&db, "project", "root").unwrap();

        assert!(
            matches!(opened, CacheOpenResult::Ready(c) if c.read_meta().unwrap().project_id == "project"),
            "the empty cache was not rebuilt"
        );
    }

    #[test]
    fn retry_restores_sidecars_then_succeeds_on_second_attempt() {
        let (_tmp, db) = temp_db();
        let attempts = Cell::new(0_u32);
        let waits = Cell::new(0_u32);
        let wait_db = db.clone();
        let res = retry_sidecar_block_once(
            &db,
            true,
            || {
                attempts.set(attempts.get() + 1);
                if attempts.get() == 1 {
                    Err(cantopen())
                } else {
                    Ok(7_u32)
                }
            },
            || {
                waits.set(waits.get() + 1);
                fs::write(sidecar(&wait_db, "-wal"), b"").unwrap();
                fs::write(sidecar(&wait_db, "-shm"), b"").unwrap();
            },
        );
        assert_eq!(res.unwrap(), 7);
        assert_eq!(attempts.get(), 2, "must attempt exactly twice");
        assert_eq!(waits.get(), 1, "wait must run once");
        assert!(sidecar(&db, "-wal").exists() && sidecar(&db, "-shm").exists());
    }

    #[test]
    fn no_retry_for_other_sqlite_error() {
        let (_tmp, db) = temp_db();
        let attempts = Cell::new(0_u32);
        let waits = Cell::new(0_u32);
        let res: Result<u32, OpenCheckErr> = retry_sidecar_block_once(
            &db,
            true,
            || {
                attempts.set(attempts.get() + 1);
                Err(OpenCheckErr::Sqlite(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
                    None,
                )))
            },
            || waits.set(waits.get() + 1),
        );
        assert!(res.is_err());
        assert_eq!(attempts.get(), 1);
        assert_eq!(waits.get(), 0);
    }

    #[test]
    fn no_retry_for_rebuild_error() {
        let (_tmp, db) = temp_db();
        let attempts = Cell::new(0_u32);
        let waits = Cell::new(0_u32);
        let res: Result<u32, OpenCheckErr> = retry_sidecar_block_once(
            &db,
            true,
            || {
                attempts.set(attempts.get() + 1);
                Err(OpenCheckErr::Rebuild)
            },
            || waits.set(waits.get() + 1),
        );
        assert!(matches!(res, Err(OpenCheckErr::Rebuild)));
        assert_eq!(attempts.get(), 1);
        assert_eq!(waits.get(), 0);
    }

    #[test]
    fn no_retry_when_sidecars_present() {
        let (_tmp, db) = temp_db();
        fs::write(sidecar(&db, "-wal"), b"").unwrap();
        fs::write(sidecar(&db, "-shm"), b"").unwrap();
        let attempts = Cell::new(0_u32);
        let waits = Cell::new(0_u32);
        let res: Result<u32, OpenCheckErr> = retry_sidecar_block_once(
            &db,
            true,
            || {
                attempts.set(attempts.get() + 1);
                Err(cantopen())
            },
            || waits.set(waits.get() + 1),
        );
        assert!(res.is_err());
        assert_eq!(attempts.get(), 1);
        assert_eq!(waits.get(), 0);
    }

    #[test]
    fn no_retry_for_read_write_open() {
        let (_tmp, db) = temp_db();
        let attempts = Cell::new(0_u32);
        let waits = Cell::new(0_u32);
        let res: Result<u32, OpenCheckErr> = retry_sidecar_block_once(
            &db,
            false,
            || {
                attempts.set(attempts.get() + 1);
                Err(cantopen())
            },
            || waits.set(waits.get() + 1),
        );
        assert!(res.is_err());
        assert_eq!(attempts.get(), 1);
        assert_eq!(waits.get(), 0);
    }

    #[test]
    fn never_retries_more_than_once() {
        let (_tmp, db) = temp_db();
        let attempts = Cell::new(0_u32);
        let waits = Cell::new(0_u32);
        let res: Result<u32, OpenCheckErr> = retry_sidecar_block_once(
            &db,
            true,
            || {
                attempts.set(attempts.get() + 1);
                Err(cantopen())
            },
            || waits.set(waits.get() + 1), // restores nothing
        );
        assert!(res.is_err());
        assert_eq!(attempts.get(), 2, "exactly one retry, never more");
        assert_eq!(waits.get(), 1);
    }
}
