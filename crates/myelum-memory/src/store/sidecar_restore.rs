//! WAL sidecar restoration after a writable close (`INV-3e66e624`): one overall deadline, retries
//! inside it, and at most one compact warning per database when it really fails.

use std::collections::BTreeSet;
use std::ffi::{c_int, c_void};
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::config::DbConfig;
use rusqlite::{Connection, ErrorCode as SqliteCode, OpenFlags, ffi};

use crate::contract::{DomainError, ErrorCode};
use crate::store::sidecars::has_missing_sidecars;
use crate::store::sqlite_deadline::DeadlineProgressGuard;

/// Total time one restore may take, across the open, every retry and the read.
const KEEP_SIDECARS_BUDGET: Duration = Duration::from_millis(250);
/// Maximum budget spent on best-effort passive WAL checkpointing during writable close.
const CLOSE_CHECKPOINT_BUDGET: Duration = Duration::from_millis(50);
/// Maximum budget spent truncating an oversized (`>= 4 MiB`) WAL during writable close.
const CLOSE_TRUNCATE_BUDGET: Duration = Duration::from_millis(250);
/// WAL size threshold above which writable close attempts `PRAGMA wal_checkpoint(TRUNCATE)`.
pub(crate) const WAL_TRUNCATE_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;

/// Runs a deadline-bounded WAL checkpoint on writable close under `LOCK_EX`:
/// when `<db>-wal` is at least [`WAL_TRUNCATE_THRESHOLD_BYTES`], attempts
/// `PRAGMA wal_checkpoint(TRUNCATE)` first to reclaim disk bloat, falling back to `PASSIVE`
/// when smaller or busy. Never fails close.
pub(crate) fn best_effort_wal_checkpoint_on_close(
    conn: &Connection,
    db: &Path,
    close_deadline: Option<Instant>,
) -> Option<(i64, i64, i64)> {
    let wal_path = crate::store::ledger_init::sidecar_path(db, "-wal");
    if crate::store::file_size_or_zero(&wal_path) >= WAL_TRUNCATE_THRESHOLD_BYTES {
        let now = Instant::now();
        let limit = match close_deadline {
            Some(limit) if now >= limit => return None,
            Some(limit) => limit.min(now + CLOSE_TRUNCATE_BUDGET),
            None => now + CLOSE_TRUNCATE_BUDGET,
        };
        if let Some(res) = run_wal_checkpoint(conn, "PRAGMA wal_checkpoint(TRUNCATE)", limit)
            && res.0 == 0
        {
            return Some(res);
        }
    }
    best_effort_wal_checkpoint_passive(conn, close_deadline)
}

/// Runs a best-effort, deadline-bounded `PRAGMA wal_checkpoint(PASSIVE)` on a writable connection
/// before close. Inspects `(busy, log, checkpointed)` without blocking readers or failing close.
pub(crate) fn best_effort_wal_checkpoint_passive(
    conn: &Connection,
    close_deadline: Option<Instant>,
) -> Option<(i64, i64, i64)> {
    let now = Instant::now();
    let limit = match close_deadline {
        Some(limit) if now >= limit => return None,
        Some(limit) => limit.min(now + CLOSE_CHECKPOINT_BUDGET),
        None => now + CLOSE_CHECKPOINT_BUDGET,
    };
    run_wal_checkpoint(conn, "PRAGMA wal_checkpoint(PASSIVE)", limit)
}

fn run_wal_checkpoint(conn: &Connection, pragma: &str, limit: Instant) -> Option<(i64, i64, i64)> {
    let now = Instant::now();
    if now >= limit {
        return None;
    }
    let _ = conn.busy_timeout(limit.saturating_duration_since(now));
    let _progress = DeadlineProgressGuard::install(conn, Some(limit));
    conn.query_row(pragma, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .ok()
}
/// Pause before retrying a lock that SQLite reported without waiting on it.
const RETRY_PAUSE: Duration = Duration::from_millis(5);
/// Databases remembered for the once-per-process warning; any beyond that stay silent.
const MAX_WARNED_DBS: usize = 256;

/// Databases this process already warned about.
static WARNED_DBS: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// What one sidecar restore did. Callers may ignore it: the restore is best effort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeepSidecarsOutcome {
    /// The read-only open and read succeeded, so a WAL database has its `-wal`/`-shm` again.
    Restored,
    /// The database file is gone, so there are no sidecars to keep.
    NothingToKeep,
    /// The restore did not happen.
    Failed(KeepSidecarsFailure),
}

/// Why a sidecar restore failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeepSidecarsFailure {
    /// Another connection kept the database locked until the deadline.
    Busy,
    /// The file is not a readable SQLite database.
    NotADatabase,
    /// Any other open or read failure.
    Io,
}

impl KeepSidecarsFailure {
    fn label(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::NotADatabase => "not a database",
            Self::Io => "io error",
        }
    }
}

/// SQLite deletes `-wal`/`-shm` on the last writable close, and a read-only data directory cannot
/// create them again. One read-only open, read and close brings them back and never removes them.
/// Call it after the writable close, under the database's lock. Best effort: a missing database
/// is silent, a real failure warns once per database and is returned for callers that care.
pub(crate) fn keep_sidecars(db: &Path) -> KeepSidecarsOutcome {
    keep_sidecars_until(db, Instant::now() + KEEP_SIDECARS_BUDGET)
}

/// [`keep_sidecars`] bounded by the caller's `deadline`. One attempt always runs, even when the
/// deadline has already passed.
pub(crate) fn keep_sidecars_until(db: &Path, deadline: Instant) -> KeepSidecarsOutcome {
    let outcome = restore_until(db, deadline);
    if let KeepSidecarsOutcome::Failed(failure) = outcome {
        warn_once(db, failure);
    }
    outcome
}

fn restore_until(db: &Path, deadline: Instant) -> KeepSidecarsOutcome {
    loop {
        if is_missing(db) {
            return KeepSidecarsOutcome::NothingToKeep;
        }
        let wait = deadline.saturating_duration_since(Instant::now());
        let failure = match read_once(db, wait) {
            Ok(()) => return KeepSidecarsOutcome::Restored,
            Err(err) => classify(&err),
        };
        // The file can vanish between the check above and the open: still nothing to keep.
        if is_missing(db) {
            return KeepSidecarsOutcome::NothingToKeep;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if failure != KeepSidecarsFailure::Busy || left.is_zero() {
            return KeepSidecarsOutcome::Failed(failure);
        }
        thread::sleep(RETRY_PAUSE.min(left));
    }
}

fn is_missing(db: &Path) -> bool {
    matches!(fs::symlink_metadata(db), Err(err) if err.kind() == ErrorKind::NotFound)
}

/// One read-only open, read and close; SQLite itself waits on a lock for at most `wait`.
fn read_once(db: &Path, wait: Duration) -> rusqlite::Result<()> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let ro = Connection::open_with_flags(db, flags)?;
    ro.busy_timeout(wait)?;
    ro.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))
}

fn classify(err: &rusqlite::Error) -> KeepSidecarsFailure {
    match err.sqlite_error_code() {
        Some(SqliteCode::DatabaseBusy | SqliteCode::DatabaseLocked) => KeepSidecarsFailure::Busy,
        Some(SqliteCode::NotADatabase | SqliteCode::DatabaseCorrupt) => {
            KeepSidecarsFailure::NotADatabase
        }
        _ => KeepSidecarsFailure::Io,
    }
}

/// Writes one compact stderr line the first time `db` fails in this process. It names the file
/// only: never a directory, the SQLite message or any row content.
fn warn_once(db: &Path, failure: KeepSidecarsFailure) {
    let first = WARNED_DBS
        .lock()
        .is_ok_and(|mut warned| warned.len() < MAX_WARNED_DBS && warned.insert(db.to_path_buf()));
    if !first {
        return;
    }
    let line = format!(
        "engram[sidecar_restore]: WAL sidecars of {} were not restored ({}); a read-only open \
         may fail until the next writable open",
        file_label(db),
        failure.label()
    );
    #[cfg(test)]
    RECORDED_WARNINGS.with(|cell| cell.borrow_mut().push(line.clone()));
    let _ = writeln!(io::stderr().lock(), "{line}");
}

/// The database's file name, reduced to a short plain token.
fn file_label(db: &Path) -> String {
    let name = db.file_name().unwrap_or_default().to_string_lossy();
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    name.chars()
        .take(64)
        .map(|c| if plain(c) { c } else { '?' })
        .collect()
}

/// Outcome of a fused WAL sidecar restore + close-time `PRAGMA quick_check(1)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestoreVerifyOutcome {
    /// One read-only open both restored `-wal`/`-shm` and confirmed `PRAGMA quick_check(1) == ok`.
    Verified,
    /// Integrity check failed or could not verify cleanly; sidecar restore fallback was attempted.
    Unverified,
}

/// Restores WAL sidecars AND verifies `PRAGMA quick_check(1)` in a single read-only SQLite open,
/// eliminating a redundant open/close cycle on writable ledger close (`INV-3e66e624`).
pub(crate) fn restore_sidecars_and_quick_check(
    db: &Path,
    verify_wait: Duration,
    restore_limit: Option<Instant>,
) -> RestoreVerifyOutcome {
    if is_missing(db) {
        return RestoreVerifyOutcome::Unverified;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if let Ok(conn) = Connection::open_with_flags(db, flags)
        && conn.busy_timeout(verify_wait).is_ok()
        && conn.execute_batch("PRAGMA query_only = ON;").is_ok()
    {
        let _progress = DeadlineProgressGuard::install(&conn, Some(Instant::now() + verify_wait));
        if let Ok(mut stmt) = conn.prepare("PRAGMA quick_check(1)") {
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .and_then(|iter| iter.collect::<Result<Vec<_>, _>>());
            if matches!(rows, Ok(r) if r.len() == 1 && r[0] == "ok") {
                return RestoreVerifyOutcome::Verified;
            }
        }
    }
    if has_missing_sidecars(db) {
        match restore_limit {
            Some(limit) => {
                keep_sidecars_until(db, limit.min(Instant::now() + KEEP_SIDECARS_BUDGET));
            }
            None => {
                keep_sidecars(db);
            }
        }
    }
    RestoreVerifyOutcome::Unverified
}

/// Enables SQLite's `SQLITE_FCNTL_PERSIST_WAL` file control on `"main"` AND
/// `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE` so closing `conn` after a bounded-close timeout neither
/// unlinks `-wal`/`-shm` sidecars nor runs an unbounded last-connection WAL checkpoint.
pub(crate) fn enable_persist_wal(conn: &Connection) -> bool {
    let mut persist: c_int = 1;
    // SAFETY: `conn` is a live SQLite connection, `c"main"` is a static NUL-terminated schema
    // name, and `persist` is a valid aligned `c_int` pointer for the synchronous
    // `SQLITE_FCNTL_PERSIST_WAL` file control call.
    let rc = unsafe {
        ffi::sqlite3_file_control(
            conn.handle(),
            c"main".as_ptr(),
            ffi::SQLITE_FCNTL_PERSIST_WAL,
            (&raw mut persist).cast::<c_void>(),
        )
    };
    if rc != ffi::SQLITE_OK {
        return false;
    }
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .is_ok_and(|enabled| enabled)
}

/// Actionable error when a strict read-only open cannot proceed without creating WAL sidecars.
pub(crate) fn missing_sidecars_error() -> DomainError {
    DomainError::new(
        ErrorCode::IoError,
        "engram.db WAL sidecars (-wal/-shm) are missing and a read-only data directory cannot \
         create them; run `engram --read-only status` once with a writable data directory",
    )
}

/// SQLite cannot read a WAL-mode ledger read-only when `-wal`/`-shm` are absent and the
/// directory refuses to create them; replace the generic I/O error with that cause.
pub(crate) fn explain_missing_sidecars(
    err: DomainError,
    read_only: bool,
    db: &Path,
) -> DomainError {
    if !read_only || err.code != ErrorCode::IoError || !has_missing_sidecars(db) {
        return err;
    }
    missing_sidecars_error()
}

#[cfg(test)]
thread_local! {
    static RECORDED_WARNINGS: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Test seam: warning lines this thread emitted since the last call.
#[cfg(test)]
pub(crate) fn take_recorded_warnings() -> Vec<String> {
    RECORDED_WARNINGS.with(|cell| std::mem::take(&mut *cell.borrow_mut()))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::thread;

    use super::*;

    fn sidecar(db: &Path, suffix: &str) -> PathBuf {
        PathBuf::from(format!("{}{}", db.to_string_lossy(), suffix))
    }

    /// A WAL database whose only connection has closed, so SQLite removed its sidecars.
    fn closed_wal_db(dir: &Path, name: &str) -> PathBuf {
        let db = dir.join(name);
        Connection::open(&db)
            .unwrap()
            .execute_batch(
                "PRAGMA journal_mode = WAL; CREATE TABLE t (x); INSERT INTO t VALUES (1);",
            )
            .unwrap();
        db
    }

    /// A rollback-journal database and a connection holding its exclusive lock.
    fn exclusively_locked_db(dir: &Path, name: &str) -> (PathBuf, Connection) {
        let db = dir.join(name);
        let holder = Connection::open(&db).unwrap();
        holder
            .execute_batch("CREATE TABLE t (x); BEGIN EXCLUSIVE;")
            .unwrap();
        (db, holder)
    }

    #[test]
    fn a_healthy_database_gets_its_sidecars_back_quietly() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = closed_wal_db(tmp.path(), "engram.db");
        assert!(!sidecar(&db, "-wal").exists(), "fixture kept its WAL");

        assert_eq!(keep_sidecars(&db), KeepSidecarsOutcome::Restored);

        assert!(sidecar(&db, "-wal").exists() && sidecar(&db, "-shm").exists());
        assert!(take_recorded_warnings().is_empty());
    }

    #[test]
    fn a_missing_database_is_silent_and_has_nothing_to_keep() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = tmp.path().join("gone.db");

        assert_eq!(keep_sidecars(&db), KeepSidecarsOutcome::NothingToKeep);
        assert_eq!(keep_sidecars(&db), KeepSidecarsOutcome::NothingToKeep);

        assert!(take_recorded_warnings().is_empty());
        assert!(
            fs::read_dir(tmp.path()).unwrap().next().is_none(),
            "a restore for a missing database created files"
        );
    }

    #[test]
    fn a_non_database_file_reports_its_category_and_warns_once() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = tmp.path().join("engram.db");
        fs::write(&db, vec![b'x'; 4096]).unwrap();

        for _ in 0..3 {
            assert_eq!(
                keep_sidecars(&db),
                KeepSidecarsOutcome::Failed(KeepSidecarsFailure::NotADatabase)
            );
        }

        let warnings = take_recorded_warnings();
        assert_eq!(warnings.len(), 1, "one warning per database: {warnings:?}");
        let line = &warnings[0];
        assert!(line.starts_with("engram[sidecar_restore]: "), "{line}");
        assert!(
            line.contains("engram.db") && line.contains("not a database"),
            "{line}"
        );
        assert!(
            !line.contains('/') && !line.contains(&*tmp.path().to_string_lossy()),
            "the warning must name only the file: {line}"
        );
        assert!(!line.contains('\n'), "one compact line: {line:?}");

        // Another database in the same process still gets its own single warning.
        let other = tmp.path().join("cache.db");
        fs::write(&other, vec![b'y'; 4096]).unwrap();
        let _ = keep_sidecars(&other);
        let _ = keep_sidecars(&other);
        let warnings = take_recorded_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("cache.db"), "{warnings:?}");
    }

    #[test]
    fn a_held_exclusive_lock_fails_busy_inside_the_deadline() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (db, _holder) = exclusively_locked_db(tmp.path(), "telemetry.db");

        let start = Instant::now();
        let outcome = keep_sidecars_until(&db, start + Duration::from_millis(40));
        let short = start.elapsed();
        assert_eq!(
            outcome,
            KeepSidecarsOutcome::Failed(KeepSidecarsFailure::Busy)
        );
        assert!(
            short < Duration::from_millis(200),
            "a 40 ms deadline was overrun: {short:?}"
        );

        let start = Instant::now();
        let outcome = keep_sidecars(&db);
        let full = start.elapsed();
        assert_eq!(
            outcome,
            KeepSidecarsOutcome::Failed(KeepSidecarsFailure::Busy)
        );
        assert!(
            full < KEEP_SIDECARS_BUDGET + Duration::from_millis(500),
            "retries must share the one budget: {full:?}"
        );
        let warnings = take_recorded_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("telemetry.db") && warnings[0].contains("busy"));
    }

    #[test]
    fn a_lock_released_inside_the_deadline_is_waited_out() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (db, holder) = exclusively_locked_db(tmp.path(), "engram.db");
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            holder.execute_batch("COMMIT;").unwrap();
        });

        let outcome = keep_sidecars_until(&db, Instant::now() + Duration::from_secs(10));
        release.join().unwrap();

        assert_eq!(outcome, KeepSidecarsOutcome::Restored);
        assert!(take_recorded_warnings().is_empty());
    }

    #[test]
    fn an_expired_deadline_still_makes_one_attempt() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = closed_wal_db(tmp.path(), "engram.db");
        assert_eq!(
            keep_sidecars_until(&db, Instant::now()),
            KeepSidecarsOutcome::Restored
        );
        assert!(sidecar(&db, "-wal").exists());
    }
}
