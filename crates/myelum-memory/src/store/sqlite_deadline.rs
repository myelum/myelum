//! Deadline-bounded SQLite progress handler guards and write-retry helpers.
//!
//! SQLite `busy_timeout` only bounds lock waits, not long-running queries such as
//! `PRAGMA quick_check` on a large ledger. Installing a `sqlite3_progress_handler`
//! via an RAII guard bounds actual query execution and guarantees the handler is
//! always cleared before its heap-allocated `Instant` deadline is freed.

use std::ffi::{c_int, c_void};
use std::fs::{File, TryLockError};
use std::io::ErrorKind;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, ffi, params};

use crate::contract::{DomainError, ErrorCode};
use crate::store::cache::is_sqlite_busy;
use crate::store::migrations::{configure_ledger_connection, configure_ledger_readonly};
use crate::store::quick_check_stamp::{QuickCheckPolicy, QuickCheckSession};
use crate::store::sidecar_restore::explain_missing_sidecars;
use crate::store::{
    ProjectPaths, is_sqlite_disk_full, map_sqlite_read_err, map_sqlite_stmt_err, path_fs_identity,
};

/// Computes a SQLite `busy_timeout` bounded to `[1ms, 250ms]` and any remaining `deadline`.
pub(crate) fn bounded_busy_timeout(deadline: Option<Instant>) -> Duration {
    const MAX: Duration = Duration::from_millis(250);
    match deadline {
        Some(limit) => limit
            .saturating_duration_since(Instant::now())
            .min(MAX)
            .max(Duration::from_millis(1)),
        None => MAX,
    }
}

/// Acquires an exclusive flock on `file`, polling with <= 1 ms sleeps until `deadline`.
pub(crate) fn lock_exclusive_until(file: &File, deadline: Instant) -> std::io::Result<()> {
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(err)) if err.kind() == ErrorKind::Interrupted => continue,
            Err(TryLockError::Error(err)) => return Err(err),
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "sidecar close lock wait exceeded deadline",
            ));
        }
        let rem = deadline.saturating_duration_since(now);
        thread::sleep(rem.min(Duration::from_millis(1)));
    }
}

/// Number of SQLite VM opcodes (or integrity-check steps) between deadline checks.
const PROGRESS_VM_STEPS: c_int = 1000;

/// Returns `true` when SQLite aborted a query via `SQLITE_INTERRUPT` (e.g. deadline progress hook).
#[must_use]
pub(crate) fn is_sqlite_interrupted(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(rusqlite::ErrorCode::OperationInterrupted)
    )
}

/// SQLite progress callback invoked synchronously on the connection's thread.
///
/// # Safety
/// `ctx` must be null or a valid, aligned pointer to a live `Instant` that outlives the
/// installed progress handler (cleared in the owning guard's `Drop` before freeing).
unsafe extern "C" fn deadline_progress_cb(ctx: *mut c_void) -> c_int {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` was created via `Box::into_raw(Box::new(deadline))` in `install_progress`
    // and is never freed until after `clear_progress` unregisters this callback from SQLite.
    let deadline = unsafe { &*ctx.cast::<Instant>() };
    c_int::from(Instant::now() >= *deadline)
}

fn install_progress(conn: &Connection, deadline: Option<Instant>) -> *mut Instant {
    let Some(limit) = deadline else {
        return ptr::null_mut();
    };
    let ptr = Box::into_raw(Box::new(limit));
    // SAFETY: `conn` is a live SQLite connection and `ptr` points to a stable heap `Instant`
    // that stays alive until the matching `clear_progress` unregisters this handler on drop.
    unsafe {
        ffi::sqlite3_progress_handler(
            conn.handle(),
            PROGRESS_VM_STEPS,
            Some(deadline_progress_cb),
            ptr.cast::<c_void>(),
        );
    }
    ptr
}

fn clear_progress(conn: &Connection, deadline_ptr: *mut Instant) {
    if deadline_ptr.is_null() {
        return;
    }
    // SAFETY: `conn` is still live when the guard drops. Clearing the progress handler FIRST
    // guarantees SQLite will never invoke `deadline_progress_cb` with `deadline_ptr` again,
    // after which reclaiming the unique `Box::into_raw` allocation is sound.
    unsafe {
        ffi::sqlite3_progress_handler(conn.handle(), 0, None, ptr::null_mut());
        drop(Box::from_raw(deadline_ptr));
    }
}

/// RAII guard installing a deadline-checking SQLite progress handler on a shared `&Connection`.
pub(crate) struct DeadlineProgressGuard<'conn> {
    conn: &'conn Connection,
    deadline_ptr: *mut Instant,
}

impl<'conn> DeadlineProgressGuard<'conn> {
    /// Installs the progress handler if `deadline` is `Some`; clears it unconditionally on drop.
    pub(crate) fn install(conn: &'conn Connection, deadline: Option<Instant>) -> Self {
        let deadline_ptr = install_progress(conn, deadline);
        Self { conn, deadline_ptr }
    }
}

impl Drop for DeadlineProgressGuard<'_> {
    fn drop(&mut self) {
        clear_progress(self.conn, self.deadline_ptr);
    }
}

/// RAII guard installing a deadline-checking SQLite progress handler for a write transaction.
///
/// Never exposes `&mut Connection` directly, preventing callers from swapping or dropping the
/// underlying handle while the progress callback is registered.
pub(crate) struct MutDeadlineProgressGuard<'conn> {
    conn: &'conn mut Connection,
    deadline_ptr: *mut Instant,
}

impl<'conn> MutDeadlineProgressGuard<'conn> {
    /// Installs the progress handler if `deadline` is `Some`; clears it unconditionally on drop.
    pub(crate) fn install(conn: &'conn mut Connection, deadline: Option<Instant>) -> Self {
        let deadline_ptr = install_progress(conn, deadline);
        Self { conn, deadline_ptr }
    }

    /// Starts a transaction on the guarded connection while keeping the progress handler active.
    pub(crate) fn transaction_with_behavior(
        &mut self,
        behavior: TransactionBehavior,
    ) -> rusqlite::Result<Transaction<'_>> {
        self.conn.transaction_with_behavior(behavior)
    }
}

impl Drop for MutDeadlineProgressGuard<'_> {
    fn drop(&mut self) {
        clear_progress(self.conn, self.deadline_ptr);
    }
}

/// Configures ledger PRAGMAs using a deadline-bounded `busy_timeout` when `deadline` is `Some`.
pub(crate) fn configure_ledger_with_deadline(
    conn: &Connection,
    read_only: bool,
    deadline: Option<Instant>,
) -> Result<(), DomainError> {
    let Some(limit) = deadline else {
        return if read_only {
            configure_ledger_readonly(conn)
        } else {
            configure_ledger_connection(conn)
        };
    };
    if Instant::now() >= limit {
        return Err(DomainError::new(
            ErrorCode::DeadlineExceeded,
            "ledger open deadline exceeded",
        ));
    }
    conn.busy_timeout(bounded_busy_timeout(Some(limit)))
        .map_err(|e| map_sqlite_stmt_err(&e, "failed to set busy_timeout"))?;
    if read_only {
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA query_only = ON;")
            .map_err(|e| map_sqlite_read_err(&e, "failed to configure read-only PRAGMAs"))?;
    } else {
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;\
             PRAGMA journal_mode = WAL;\
             PRAGMA synchronous = FULL;\
             PRAGMA wal_autocheckpoint = 1000;",
        )
        .map_err(|e| map_sqlite_stmt_err(&e, "failed to configure SQLite PRAGMAs"))?;
    }
    Ok(())
}

/// Runs deadline-bounded open verification, PRAGMA setup, and root registration check on `conn`.
pub(crate) fn verify_and_configure_ledger_open(
    conn: &Connection,
    paths: &ProjectPaths,
    read_only: bool,
    policy: QuickCheckPolicy,
    close_deadline: Option<Instant>,
    rw_deadline: Option<Instant>,
) -> Result<(QuickCheckSession, String, String), DomainError> {
    conn.busy_timeout(bounded_busy_timeout(close_deadline))
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed setting busy_timeout"))?;
    let _progress = DeadlineProgressGuard::install(conn, close_deadline);
    let quick_check =
        QuickCheckSession::open(conn, &paths.ledger_db, read_only, policy, rw_deadline)
            .map_err(|e| explain_missing_sidecars(e, read_only, &paths.ledger_db))?;
    configure_ledger_with_deadline(conn, read_only, close_deadline)?;
    let project_id: String = conn
        .query_row(
            "SELECT project_id FROM project WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .map_err(|e| map_sqlite_read_err(&e, "missing project singleton"))?;
    let stored_fs_id: Option<String> = conn
        .query_row(
            "SELECT fs_identity FROM roots WHERE root_id = ?1",
            params![paths.root_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_sqlite_read_err(&e, "failed reading roots row"))?;
    let current_fs_id = path_fs_identity(&paths.root_path)?;
    if stored_fs_id.as_deref() != Some(current_fs_id.as_str()) {
        return Err(DomainError::new(
            ErrorCode::UnregisteredRoot,
            "worktree root is not registered in this ledger; run `engram init`",
        ));
    }
    Ok((quick_check, project_id, current_fs_id))
}

/// Maps a SQLite write/transaction error while preserving timeout, busy, and disk-full codes.
pub(crate) fn map_sqlite_write_err(err: rusqlite::Error) -> DomainError {
    if is_sqlite_interrupted(&err) {
        DomainError::new(
            ErrorCode::DeadlineExceeded,
            "ledger write deadline exceeded",
        )
    } else if is_sqlite_busy(&err) {
        DomainError::new(ErrorCode::Busy, "ledger writer busy")
    } else if is_sqlite_disk_full(&err) {
        DomainError::new(ErrorCode::DiskFull, "storage exhausted during ledger write")
    } else {
        DomainError::new(ErrorCode::IoError, "ledger write failed")
    }
}

/// Sleeps with bounded jitter before retrying a contended write transaction, never crossing `deadline`.
pub(crate) fn sleep_jittered_until(base_ms: u64, deadline: Instant) -> Result<(), DomainError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(DomainError::new(
            ErrorCode::DeadlineExceeded,
            "ledger writer retry deadline (1s) exceeded",
        ));
    }
    let jitter = u64::from(now.elapsed().subsec_nanos() % 23);
    let wait = Duration::from_millis(base_ms + jitter);
    if now + wait >= deadline {
        return Err(DomainError::new(
            ErrorCode::DeadlineExceeded,
            "ledger writer retry deadline (1s) exceeded",
        ));
    }
    thread::sleep(wait);
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests for SQLite deadline progress handler"
)]
mod tests {
    use super::*;
    use crate::store::migrations::run_quick_check;

    #[test]
    fn progress_guard_interrupts_infinite_cte_and_clears_on_drop() {
        let conn = Connection::open_in_memory().unwrap();
        let started = Instant::now();
        {
            let _guard =
                DeadlineProgressGuard::install(&conn, Some(started + Duration::from_millis(50)));
            let err = conn
                .query_row(
                    "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt) \
                     SELECT count(*) FROM cnt",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_err();
            assert!(
                is_sqlite_interrupted(&err),
                "expected SQLITE_INTERRUPT, got {err:?}"
            );
            let mapped = map_sqlite_read_err(&err, "cte failed");
            assert_eq!(mapped.code, ErrorCode::DeadlineExceeded);
            assert!(mapped.code.retryable());
        }
        assert!(
            started.elapsed() < Duration::from_millis(400),
            "progress guard took too long to interrupt CTE: {:?}",
            started.elapsed()
        );
        // After guard drop, progress handler must be cleared so subsequent queries succeed.
        let ok: i64 = conn.query_row("SELECT 42", [], |r| r.get(0)).unwrap();
        assert_eq!(ok, 42);
    }

    #[test]
    fn progress_guard_interrupts_quick_check_with_deadline_exceeded() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = tmp.path().join("big_qc.db");
        let conn = Connection::open(&db).unwrap();
        // Use 512-byte pages and ~1,400 rows so PRAGMA quick_check crosses PROGRESS_VM_STEPS (1000).
        conn.execute_batch(
            "PRAGMA page_size = 512;
             CREATE TABLE filler(id INTEGER PRIMARY KEY, pad BLOB NOT NULL);
             WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x < 1400)
             INSERT INTO filler(id, pad) SELECT x, zeroblob(400) FROM seq;",
        )
        .unwrap();

        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        let _guard = DeadlineProgressGuard::install(&conn, Some(expired));
        let err = run_quick_check(&conn).expect_err("expired deadline must interrupt quick_check");
        assert_eq!(
            err.code,
            ErrorCode::DeadlineExceeded,
            "interrupted quick_check must map to DeadlineExceeded, not Corrupt: {err:?}"
        );
    }
}
