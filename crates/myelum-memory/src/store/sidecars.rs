//! SQLite WAL sidecar retention (`INV-3e66e624`), close-lock fencing, and read-only
//! missing-sidecar checks.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags};

use crate::contract::{DomainError, ErrorCode};
use crate::store::ledger_init::sidecar_path;
pub(crate) use crate::store::sidecar_restore::{keep_sidecars, keep_sidecars_until};
use crate::store::{open_lock_file, verify_private_path};

/// Suffix of the dedicated close-coordination lock beside each WAL database (`<db>.close.lock`).
const CLOSE_LOCK_SUFFIX: &str = ".close.lock";

/// Returns true when either `-wal` or `-shm` sidecar is missing beside `db`.
#[must_use]
pub fn has_missing_sidecars(db: &Path) -> bool {
    ["-wal", "-shm"]
        .iter()
        .any(|suffix| !sidecar_path(db, suffix).exists())
}

/// Path of the sidecar close-coordination lock for `db` (`<db>.close.lock`), preserving non-UTF-8
/// path bytes verbatim (`GM11`).
#[must_use]
pub(crate) fn sidecar_close_lock_path(db: &Path) -> PathBuf {
    sidecar_path(db, CLOSE_LOCK_SUFFIX)
}

/// Opens or creates `<db>.close.lock` with owner-only `0600` permissions (unlocked).
/// Every writable open prepares this file BEFORE opening SQLite so strict read-only opens can
/// coordinate with writable closes without creating any files.
pub(crate) fn ensure_sidecar_close_lock(db: &Path) -> Result<File, DomainError> {
    let lock_path = sidecar_close_lock_path(db);
    open_lock_file(&lock_path, false)
}

/// Shared flock guard on `<db>.close.lock` held by strict read-only opens from BEFORE verifying
/// WAL sidecars until AFTER SQLite has established WAL/SHM coordination.
pub(crate) struct SidecarCloseReadGuard {
    _file: File,
}

/// Outcome of acquiring `<db>.close.lock` (`LOCK_SH`) without creating any files.
pub(crate) enum SidecarCloseLockOutcome {
    Locked(SidecarCloseReadGuard),
    Missing,
    Busy,
}

#[cfg(test)]
pub(crate) use self::tests::{
    CloseLockOutcomeKind, clear_recorded_close_lock_events, take_recorded_close_lock_events,
};

/// Opens an existing `<db>.close.lock` read-only (never creating files) and acquires a shared
/// flock, optionally bounded by `deadline`.
///
/// When `deadline` is `Some(limit)`, retries `try_lock_shared()` with <= 1 ms sleeps until
/// `Instant::now() >= limit`, returning `Busy` if the exclusive close lock remains contended.
/// When `deadline` is `None`, blocks on `lock_shared()` (retrying `EINTR`) until released.
pub(crate) fn acquire_sidecar_close_shared_until(
    db: &Path,
    deadline: Option<Instant>,
) -> Result<SidecarCloseLockOutcome, DomainError> {
    if let Some(limit) = deadline
        && Instant::now() >= limit
    {
        #[cfg(test)]
        tests::record_close_lock_event(deadline, CloseLockOutcomeKind::BusyBeforeWait);
        return Ok(SidecarCloseLockOutcome::Busy);
    }
    let lock_path = sidecar_close_lock_path(db);
    let file = match OpenOptions::new().read(true).open(&lock_path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            #[cfg(test)]
            tests::record_close_lock_event(deadline, CloseLockOutcomeKind::Missing);
            return Ok(SidecarCloseLockOutcome::Missing);
        }
        Err(_) => {
            return Err(DomainError::new(
                ErrorCode::IoError,
                "failed opening sidecar close lock",
            ));
        }
    };
    verify_private_path(&lock_path, false)?;
    match file.try_lock_shared() {
        Ok(()) => {
            #[cfg(test)]
            tests::record_close_lock_event(deadline, CloseLockOutcomeKind::Locked);
            return Ok(SidecarCloseLockOutcome::Locked(SidecarCloseReadGuard {
                _file: file,
            }));
        }
        Err(TryLockError::WouldBlock) => {}
        Err(_) => {
            return Err(DomainError::new(
                ErrorCode::IoError,
                "failed acquiring shared sidecar close lock",
            ));
        }
    }
    #[cfg(test)]
    tests::notify_reader_blocked(db);
    wait_sidecar_close_shared_until(file, deadline)
}

fn wait_sidecar_close_shared_until(
    file: File,
    deadline: Option<Instant>,
) -> Result<SidecarCloseLockOutcome, DomainError> {
    let Some(limit) = deadline else {
        loop {
            match file.lock_shared() {
                Ok(()) => {
                    #[cfg(test)]
                    tests::record_close_lock_event(deadline, CloseLockOutcomeKind::Locked);
                    return Ok(SidecarCloseLockOutcome::Locked(SidecarCloseReadGuard {
                        _file: file,
                    }));
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    return Err(DomainError::new(
                        ErrorCode::Busy,
                        "sidecar close lock is busy; retry shortly",
                    ));
                }
            }
        }
    };
    loop {
        let now = Instant::now();
        if now >= limit {
            #[cfg(test)]
            tests::record_close_lock_event(Some(limit), CloseLockOutcomeKind::BusyInWait);
            return Ok(SidecarCloseLockOutcome::Busy);
        }
        let rem = limit.saturating_duration_since(now);
        std::thread::sleep(rem.min(Duration::from_millis(1)));
        if Instant::now() >= limit {
            #[cfg(test)]
            tests::record_close_lock_event(Some(limit), CloseLockOutcomeKind::BusyInWait);
            return Ok(SidecarCloseLockOutcome::Busy);
        }
        match file.try_lock_shared() {
            Ok(()) => {
                #[cfg(test)]
                tests::record_close_lock_event(Some(limit), CloseLockOutcomeKind::Locked);
                return Ok(SidecarCloseLockOutcome::Locked(SidecarCloseReadGuard {
                    _file: file,
                }));
            }
            Err(TryLockError::WouldBlock) => continue,
            Err(_) => {
                return Err(DomainError::new(
                    ErrorCode::IoError,
                    "failed acquiring shared sidecar close lock",
                ));
            }
        }
    }
}

/// Acquires `engram.db.close.lock` (`LOCK_SH`, optionally bounded by `deadline`), then verifies
/// `engram.db` and its WAL sidecars strictly under the lock so a concurrent last-writer close
/// cannot cause spurious pre-lock metadata errors or missing-sidecar races (`INV-3e66e624`).
pub(crate) fn acquire_strict_ledger_close_lock(
    db: &Path,
    deadline: Option<Instant>,
) -> Result<SidecarCloseReadGuard, DomainError> {
    let guard = match acquire_sidecar_close_shared_until(db, deadline)? {
        SidecarCloseLockOutcome::Locked(guard) => guard,
        SidecarCloseLockOutcome::Missing => return Err(missing_close_lock_error()),
        SidecarCloseLockOutcome::Busy => {
            return Err(DomainError::new(
                ErrorCode::Busy,
                "engram.db close lock is busy; retry shortly",
            ));
        }
    };
    crate::store::verify_db_and_sidecars(db)?;
    if has_missing_sidecars(db) {
        return Err(missing_sidecars_error());
    }
    Ok(guard)
}

/// Actionable error when `<db>.close.lock` is absent during a strict read-only ledger open.
pub(crate) fn missing_close_lock_error() -> DomainError {
    DomainError::new(
        ErrorCode::IoError,
        "engram.db.close.lock is missing and read-only mode never creates it; \
         run one engram command with a writable data directory first",
    )
}

fn lock_exclusive_retrying<F>(mut lock_fn: F) -> std::io::Result<()>
where
    F: FnMut() -> std::io::Result<()>,
{
    loop {
        match lock_fn() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

/// Executes the fenced writable-close protocol:
/// 1. Acquires `LOCK_EX` (retrying `ErrorKind::Interrupted`).
/// 2. If a fatal OS lock error occurs, fails closed by leaking `conn` via [`std::mem::forget`]
///    and skipping `restore_fn` / `unlock()`, so SQLite never executes an uncoordinated
///    `sqlite3WalClose` that could unlink `-wal`/`-shm` while a strict reader holds `LOCK_SH`.
/// 3. Once `LOCK_EX` is held, drops `conn` and invokes `restore_fn(db)` (`keep_sidecars`) before
///    the caller releases `LOCK_EX`.
fn close_writable_connection<F, R>(conn: Connection, db: &Path, lock_fn: F, restore_fn: R) -> bool
where
    F: FnMut() -> std::io::Result<()>,
    R: FnOnce(&Path),
{
    if lock_exclusive_retrying(lock_fn).is_err() {
        std::mem::forget(conn);
        return false;
    }
    drop(conn);
    #[cfg(test)]
    tests::notify_writer_mid_close(db);
    restore_fn(db);
    true
}

fn lock_exclusive_until(file: &File, deadline: Instant) -> std::io::Result<()> {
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
        std::thread::sleep(rem.min(Duration::from_millis(1)));
    }
}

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

struct WritableCloseFence {
    db: PathBuf,
    lock_file: File,
    close_deadline: Option<Instant>,
}

/// SQLite connection whose writable close is fenced under `<db>.close.lock` (`LOCK_EX`)
/// together with [`keep_sidecars`] WAL sidecar restoration (`INV-3e66e624`).
///
/// If acquiring `LOCK_EX` fails with a non-`EINTR` OS error, [`Drop`] fails closed by forgetting
/// `conn` instead of running an uncoordinated SQLite close that could unlink `-wal`/`-shm`.
pub(crate) struct SidecarConnection {
    conn: Option<Connection>,
    fence: Option<WritableCloseFence>,
}

impl SidecarConnection {
    /// Wraps an already-opened read-only connection (no close lock or sidecar restoration).
    pub(crate) fn readonly(conn: Connection) -> Self {
        Self {
            conn: Some(conn),
            fence: None,
        }
    }

    /// Wraps an already-opened writable connection with its pre-opened `<db>.close.lock`.
    pub(crate) fn writable(conn: Connection, db: &Path, close_lock: File) -> Self {
        Self::writable_until(conn, db, close_lock, None)
    }

    /// Wraps an already-opened writable connection with an optional close-lock deadline.
    pub(crate) fn writable_until(
        conn: Connection,
        db: &Path,
        close_lock: File,
        close_deadline: Option<Instant>,
    ) -> Self {
        Self {
            conn: Some(conn),
            fence: Some(WritableCloseFence {
                db: db.to_path_buf(),
                lock_file: close_lock,
                close_deadline,
            }),
        }
    }

    /// Prepares `<db>.close.lock` (`0600`) and opens a writable SQLite connection wrapped so every
    /// close path (normal drop, early `?`, unwind) restores WAL sidecars under `LOCK_EX`.
    pub(crate) fn open_writable(
        db: &Path,
        flags: OpenFlags,
        open_err_msg: &'static str,
    ) -> Result<Self, DomainError> {
        Self::open_writable_until(db, flags, None, open_err_msg)
    }

    /// Deadline-bounded variant of [`Self::open_writable`].
    pub(crate) fn open_writable_until(
        db: &Path,
        flags: OpenFlags,
        close_deadline: Option<Instant>,
        open_err_msg: &'static str,
    ) -> Result<Self, DomainError> {
        let close_lock = ensure_sidecar_close_lock(db)?;
        let conn = Connection::open_with_flags(db, flags)
            .map_err(|_| DomainError::new(ErrorCode::IoError, open_err_msg))?;
        Ok(Self::writable_until(conn, db, close_lock, close_deadline))
    }

    /// Opens a read-only or close-fenced writable SQLite connection depending on `read_only`.
    pub(crate) fn open_with_mode(
        db: &Path,
        read_only: bool,
        open_err_msg: &'static str,
    ) -> Result<Self, DomainError> {
        Self::open_with_mode_until(db, read_only, None, open_err_msg)
    }

    /// Deadline-bounded variant of [`Self::open_with_mode`].
    pub(crate) fn open_with_mode_until(
        db: &Path,
        read_only: bool,
        close_deadline: Option<Instant>,
        open_err_msg: &'static str,
    ) -> Result<Self, DomainError> {
        if read_only {
            let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            let raw = Connection::open_with_flags(db, flags)
                .map_err(|_| DomainError::new(ErrorCode::IoError, open_err_msg))?;
            Ok(Self::readonly(raw))
        } else {
            let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            Self::open_writable_until(db, flags, close_deadline, open_err_msg)
        }
    }
}

impl Drop for SidecarConnection {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        if let Some(fence) = self.fence.take() {
            // Best effort: a failed restore warns once on its own and never fails the close.
            let locked = match fence.close_deadline {
                Some(limit) => close_writable_connection(
                    conn,
                    &fence.db,
                    || lock_exclusive_until(&fence.lock_file, limit),
                    |db| {
                        keep_sidecars_until(
                            db,
                            limit.min(Instant::now() + Duration::from_millis(250)),
                        );
                    },
                ),
                None => close_writable_connection(
                    conn,
                    &fence.db,
                    || fence.lock_file.lock(),
                    |db| {
                        keep_sidecars(db);
                    },
                ),
            };
            if locked {
                let _ = fence.lock_file.unlock();
            }
        } else {
            drop(conn);
        }
    }
}

impl Deref for SidecarConnection {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        let Some(conn) = self.conn.as_ref() else {
            unreachable!("SidecarConnection::conn is only taken in Drop");
        };
        conn
    }
}

impl DerefMut for SidecarConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        let Some(conn) = self.conn.as_mut() else {
            unreachable!("SidecarConnection::conn is only taken in Drop");
        };
        conn
    }
}

/// Encodes an absolute UTF-8 path as a SQLite `file:...?mode=ro&immutable=1` URI.
/// Returns `None` for non-UTF-8 or relative paths so callers can safely fall back.
#[must_use]
fn sqlite_immutable_uri(db: &Path) -> Option<String> {
    if !db.is_absolute() {
        return None;
    }
    let raw = db.to_str()?;
    let mut encoded = String::with_capacity(raw.len() + 32);
    encoded.push_str("file:");
    #[cfg(windows)]
    if !raw.starts_with('/') {
        encoded.push('/');
    }
    for ch in raw.chars() {
        match ch {
            '%' => encoded.push_str("%25"),
            '?' => encoded.push_str("%3F"),
            '#' => encoded.push_str("%23"),
            #[cfg(windows)]
            '\\' => encoded.push('/'),
            other => encoded.push(other),
        }
    }
    encoded.push_str("?mode=ro&immutable=1");
    Some(encoded)
}

/// Opens an unpublished private staged SQLite file exclusively owned under an exclusive lock
/// via `file:...?mode=ro&immutable=1` (never for live databases where concurrent writers may run).
pub(crate) fn open_staged_immutable_sqlite(db: &Path) -> Result<Connection, rusqlite::Error> {
    if let Some(uri) = sqlite_immutable_uri(db) {
        return Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        );
    }
    Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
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
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "deterministic concurrent-close regression tests"
)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::fs;
    use std::sync::mpsc;

    use crate::store::cache::{CacheOpenResult, WorktreeCache};
    use crate::store::ledger::LedgerStore;
    use crate::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};

    type PathHook = Box<dyn FnOnce(&Path)>;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum CloseLockOutcomeKind {
        Locked,
        Missing,
        BusyBeforeWait,
        BusyInWait,
    }

    thread_local! {
        static WRITER_MID_CLOSE_HOOK: RefCell<Option<PathHook>> = RefCell::new(None);
        static READER_BLOCKED_HOOK: RefCell<Option<PathHook>> = RefCell::new(None);
        static RECORDED_CLOSE_LOCK_EVENTS: RefCell<Vec<(Option<Instant>, CloseLockOutcomeKind)>> =
            const { RefCell::new(Vec::new()) };
    }

    pub(super) fn record_close_lock_event(deadline: Option<Instant>, kind: CloseLockOutcomeKind) {
        RECORDED_CLOSE_LOCK_EVENTS.with(|cell| cell.borrow_mut().push((deadline, kind)));
    }

    pub(crate) fn clear_recorded_close_lock_events() {
        RECORDED_CLOSE_LOCK_EVENTS.with(|cell| cell.borrow_mut().clear());
    }

    pub(crate) fn take_recorded_close_lock_events() -> Vec<(Option<Instant>, CloseLockOutcomeKind)>
    {
        RECORDED_CLOSE_LOCK_EVENTS.with(|cell| std::mem::take(&mut *cell.borrow_mut()))
    }

    pub(super) fn notify_writer_mid_close(db: &Path) {
        if let Some(hook) = WRITER_MID_CLOSE_HOOK.with(|cell| cell.borrow_mut().take()) {
            hook(db);
        }
    }

    pub(super) fn notify_reader_blocked(db: &Path) {
        if let Some(hook) = READER_BLOCKED_HOOK.with(|cell| cell.borrow_mut().take()) {
            hook(db);
        }
    }

    fn set_writer_mid_close_hook(hook: impl FnOnce(&Path) + 'static) {
        WRITER_MID_CLOSE_HOOK.with(|cell| *cell.borrow_mut() = Some(Box::new(hook)));
    }

    fn set_reader_blocked_hook(hook: impl FnOnce(&Path) + 'static) {
        READER_BLOCKED_HOOK.with(|cell| *cell.borrow_mut() = Some(Box::new(hook)));
    }

    fn make_paths() -> (tempfile::TempDir, ProjectPaths) {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        let data = tmp.path().join("data");
        fs::create_dir_all(&root).unwrap();
        let root_canon = fs::canonicalize(&root).unwrap();
        let project_key = compute_project_key(None, &root_canon);
        let root_id = compute_root_id(&root_canon);
        let paths = build_project_paths(data, project_key, root_id, root_canon);
        let (_pid, _head, _created) =
            LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
        (tmp, paths)
    }

    #[test]
    fn ledger_strict_readonly_waits_for_concurrent_last_writer_close_without_creating_sidecars() {
        let (_tmp, paths) = make_paths();
        let ledger_db = paths.ledger_db.clone();
        let (mid_close_tx, mid_close_rx) = mpsc::sync_channel::<()>(1);
        let (resume_writer_tx, resume_writer_rx) = mpsc::sync_channel::<()>(1);
        let (reader_blocked_tx, reader_blocked_rx) = mpsc::sync_channel::<()>(1);

        let writer_paths = paths.clone();
        let writer = std::thread::spawn(move || {
            let store = LedgerStore::open(writer_paths).unwrap();
            set_writer_mid_close_hook(move |db| {
                // Proves SQLite really deleted `-wal`/`-shm` when the last writer closed.
                assert!(
                    has_missing_sidecars(db),
                    "last writable close must have unlinked WAL sidecars before SidecarKeeper runs"
                );
                mid_close_tx.send(()).unwrap();
                resume_writer_rx.recv().unwrap();
            });
            drop(store);
        });

        // Deterministic rendezvous: writer is now mid-close with sidecars absent under LOCK_EX.
        mid_close_rx.recv().unwrap();
        assert!(has_missing_sidecars(&ledger_db));

        let reader_paths = paths.clone();
        let reader = std::thread::spawn(move || {
            set_reader_blocked_hook(move |_db| {
                reader_blocked_tx.send(()).unwrap();
            });
            let ro = LedgerStore::open_strict_read_only(reader_paths).unwrap();
            ro.head_hash().unwrap()
        });

        // Deterministic rendezvous: strict reader has hit LOCK_EX contention and blocked.
        reader_blocked_rx.recv().unwrap();
        assert!(
            has_missing_sidecars(&ledger_db),
            "blocked strict reader must not create WAL sidecars before writer restores them"
        );

        // Allow writer's SidecarKeeper to restore sidecars and release LOCK_EX.
        resume_writer_tx.send(()).unwrap();
        writer.join().unwrap();
        let head = reader.join().unwrap();
        assert_eq!(head.len(), 64);
        assert!(!has_missing_sidecars(&ledger_db));
    }

    #[test]
    fn cache_strict_readonly_waits_for_concurrent_last_writer_close_without_creating_sidecars() {
        let (_tmp, paths) = make_paths();
        let cache_db = paths.cache_db.clone();
        let init_cache =
            WorktreeCache::open_or_rebuild_quiesced(&cache_db, "proj", &paths.root_id).unwrap();
        assert!(matches!(init_cache, CacheOpenResult::Ready(_)));
        drop(init_cache);

        let (mid_close_tx, mid_close_rx) = mpsc::sync_channel::<()>(1);
        let (resume_writer_tx, resume_writer_rx) = mpsc::sync_channel::<()>(1);
        let (reader_blocked_tx, reader_blocked_rx) = mpsc::sync_channel::<()>(1);

        let w_db = cache_db.clone();
        let w_root = paths.root_id.clone();
        let writer = std::thread::spawn(move || {
            let CacheOpenResult::Ready(cache) =
                WorktreeCache::open_existing(&w_db, "proj", &w_root, false).unwrap()
            else {
                panic!("expected writable cache ready");
            };
            set_writer_mid_close_hook(move |db| {
                assert!(
                    has_missing_sidecars(db),
                    "last writable cache close must have unlinked WAL sidecars before restore"
                );
                mid_close_tx.send(()).unwrap();
                resume_writer_rx.recv().unwrap();
            });
            drop(cache);
        });

        mid_close_rx.recv().unwrap();
        assert!(has_missing_sidecars(&cache_db));

        let r_db = cache_db.clone();
        let r_root = paths.root_id.clone();
        let reader = std::thread::spawn(move || {
            set_reader_blocked_hook(move |_db| {
                reader_blocked_tx.send(()).unwrap();
            });
            let CacheOpenResult::Ready(cache) =
                WorktreeCache::open_strict_read_only(&r_db, "proj", &r_root).unwrap()
            else {
                panic!("expected strict read-only cache ready after writer restored sidecars");
            };
            cache.read_meta().unwrap().project_id
        });

        reader_blocked_rx.recv().unwrap();
        assert!(
            has_missing_sidecars(&cache_db),
            "blocked strict cache reader must not create WAL sidecars before writer restores them"
        );

        resume_writer_tx.send(()).unwrap();
        writer.join().unwrap();
        let project_id = reader.join().unwrap();
        assert_eq!(project_id, "proj");
        assert!(!has_missing_sidecars(&cache_db));
    }

    #[test]
    fn strict_readonly_fails_closed_when_crashed_writer_releases_lock_without_sidecars() {
        let (_tmp, paths) = make_paths();
        let init_cache =
            WorktreeCache::open_or_rebuild_quiesced(&paths.cache_db, "proj", &paths.root_id)
                .unwrap();
        drop(init_cache);

        // 1. Ledger: simulate writer dying while holding LOCK_EX after unlinking sidecars.
        let ledger_lock = ensure_sidecar_close_lock(&paths.ledger_db).unwrap();
        ledger_lock.lock().unwrap();
        for suffix in ["-wal", "-shm"] {
            let p = sidecar_path(&paths.ledger_db, suffix);
            if p.exists() {
                fs::remove_file(p).unwrap();
            }
        }
        let (lb_tx, lb_rx) = mpsc::sync_channel::<()>(1);
        let l_paths = paths.clone();
        let l_reader = std::thread::spawn(move || {
            set_reader_blocked_hook(move |_| lb_tx.send(()).unwrap());
            LedgerStore::open_strict_read_only(l_paths)
        });
        lb_rx.recv().unwrap();
        // Release LOCK_EX without restoring sidecars (simulates SIGKILL mid-close).
        drop(ledger_lock);
        let l_err = l_reader.join().unwrap().err().expect("must fail closed");
        assert_eq!(l_err.code, ErrorCode::IoError);
        assert!(
            !sidecar_path(&paths.ledger_db, "-wal").exists()
                && !sidecar_path(&paths.ledger_db, "-shm").exists(),
            "strict ledger reader must not recreate missing sidecars on writable dir"
        );

        // 2. Cache: same crash-mid-close simulation.
        let cache_lock = ensure_sidecar_close_lock(&paths.cache_db).unwrap();
        cache_lock.lock().unwrap();
        for suffix in ["-wal", "-shm"] {
            let p = sidecar_path(&paths.cache_db, suffix);
            if p.exists() {
                fs::remove_file(p).unwrap();
            }
        }
        let (cb_tx, cb_rx) = mpsc::sync_channel::<()>(1);
        let c_db = paths.cache_db.clone();
        let c_root = paths.root_id.clone();
        let c_reader = std::thread::spawn(move || {
            set_reader_blocked_hook(move |_| cb_tx.send(()).unwrap());
            WorktreeCache::open_strict_read_only(&c_db, "proj", &c_root).unwrap()
        });
        cb_rx.recv().unwrap();
        drop(cache_lock);
        assert!(matches!(
            c_reader.join().unwrap(),
            CacheOpenResult::Unreadable(_)
        ));
        assert!(
            !sidecar_path(&paths.cache_db, "-wal").exists()
                && !sidecar_path(&paths.cache_db, "-shm").exists(),
            "strict cache reader must not recreate missing sidecars on writable dir"
        );
    }

    #[test]
    fn strict_readonly_preserves_wal_coordination_when_writer_closes_after_open() {
        let (_tmp, paths) = make_paths();
        let init_cache =
            WorktreeCache::open_or_rebuild_quiesced(&paths.cache_db, "proj", &paths.root_id)
                .unwrap();
        drop(init_cache);

        let w_ledger = LedgerStore::open(paths.clone()).unwrap();
        let CacheOpenResult::Ready(w_cache) =
            WorktreeCache::open_existing(&paths.cache_db, "proj", &paths.root_id, false).unwrap()
        else {
            panic!("expected writable cache");
        };

        let ro_ledger = LedgerStore::open_strict_read_only(paths.clone()).unwrap();
        let CacheOpenResult::Ready(ro_cache) =
            WorktreeCache::open_strict_read_only(&paths.cache_db, "proj", &paths.root_id).unwrap()
        else {
            panic!("expected strict read-only cache");
        };

        // Both writers close while strict readers remain open; readers already hold SQLite WAL
        // coordination so sidecars stay intact and subsequent queries succeed cleanly.
        drop(w_ledger);
        drop(w_cache);
        assert!(!has_missing_sidecars(&paths.ledger_db));
        assert!(!has_missing_sidecars(&paths.cache_db));
        assert_eq!(ro_ledger.head_hash().unwrap().len(), 64);
        assert_eq!(ro_cache.read_meta().unwrap().project_id, "proj");
        drop(ro_ledger);
        drop(ro_cache);
        assert!(!has_missing_sidecars(&paths.ledger_db));
        assert!(!has_missing_sidecars(&paths.cache_db));
    }

    fn init_wal_db(db: &Path) -> Connection {
        let conn = Connection::open(db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (1);",
        )
        .unwrap();
        assert!(
            !has_missing_sidecars(db),
            "WAL DB must have -wal/-shm sidecars while open"
        );
        conn
    }

    #[test]
    fn close_retries_interrupted_lock_then_closes_and_restores_sidecars() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = tmp.path().join("retry.db");
        let conn = init_wal_db(&db);
        let mut lock_attempts = 0usize;
        let mut restored = false;

        let ok = close_writable_connection(
            conn,
            &db,
            || {
                lock_attempts += 1;
                if lock_attempts < 3 {
                    Err(std::io::Error::from(ErrorKind::Interrupted))
                } else {
                    Ok(())
                }
            },
            |p| {
                restored = true;
                keep_sidecars(p);
            },
        );

        assert!(ok, "EINTR retries must succeed once lock succeeds");
        assert_eq!(lock_attempts, 3);
        assert!(restored, "keep_sidecars must run once LOCK_EX is acquired");
        assert!(!has_missing_sidecars(&db));
    }

    #[test]
    fn failed_exclusive_close_lock_forgets_connection_and_preserves_sidecars() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = tmp.path().join("fail_closed.db");
        let conn = init_wal_db(&db);
        let mut restore_called = false;

        let ok = close_writable_connection(
            conn,
            &db,
            || Err(std::io::Error::other("injected OS lock failure")),
            |_| {
                restore_called = true;
            },
        );

        assert!(!ok, "fatal OS lock failure must report unlocked");
        assert!(
            !restore_called,
            "restore must not run uncoordinated when LOCK_EX failed"
        );
        assert!(
            !has_missing_sidecars(&db),
            "forgetting the connection must prevent uncoordinated SQLite close from unlinking sidecars"
        );

        // Positive control on a separate DB: dropping a last writable connection directly really
        // does unlink `-wal`/`-shm`, proving `mem::forget` above prevented sidecar removal.
        let control_db = tmp.path().join("control.db");
        let control_conn = init_wal_db(&control_db);
        drop(control_conn);
        assert!(
            has_missing_sidecars(&control_db),
            "control drop without SidecarKeeper must unlink WAL sidecars"
        );
    }

    #[test]
    fn strict_readonly_returns_busy_within_deadline_when_close_lock_contended() {
        let (_tmp, paths) = make_paths();
        let init_cache =
            WorktreeCache::open_or_rebuild_quiesced(&paths.cache_db, "proj", &paths.root_id)
                .unwrap();
        drop(init_cache);

        let ledger_lock = ensure_sidecar_close_lock(&paths.ledger_db).unwrap();
        ledger_lock.lock().unwrap();
        let t0 = Instant::now();
        let ledger_err = LedgerStore::open_strict_read_only_until(
            paths.clone(),
            Some(Instant::now() + Duration::from_millis(20)),
        )
        .err()
        .expect("contended ledger close lock must fail with Busy within deadline");
        assert_eq!(ledger_err.code, ErrorCode::Busy);
        assert!(
            t0.elapsed() < Duration::from_millis(250),
            "ledger close-lock wait exceeded deadline bound: {:?}",
            t0.elapsed()
        );
        drop(ledger_lock);

        let cache_lock = ensure_sidecar_close_lock(&paths.cache_db).unwrap();
        cache_lock.lock().unwrap();
        let t1 = Instant::now();
        let cache_res = WorktreeCache::open_strict_read_only_until(
            &paths.cache_db,
            "proj",
            &paths.root_id,
            Some(Instant::now() + Duration::from_millis(20)),
        )
        .unwrap();
        assert!(
            matches!(cache_res, CacheOpenResult::Busy),
            "contended cache close lock must return Busy within deadline"
        );
        assert!(
            t1.elapsed() < Duration::from_millis(250),
            "cache close-lock wait exceeded deadline bound: {:?}",
            t1.elapsed()
        );

        // Already-expired deadline returns Busy immediately without sleeping.
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        let t2 = Instant::now();
        let fast_res = WorktreeCache::open_strict_read_only_until(
            &paths.cache_db,
            "proj",
            &paths.root_id,
            Some(expired),
        )
        .unwrap();
        assert!(matches!(fast_res, CacheOpenResult::Busy));
        assert!(t2.elapsed() < Duration::from_millis(50));
        drop(cache_lock);
    }

    #[test]
    fn ledger_strict_readonly_defers_sidecar_verification_until_close_lock_acquired() {
        let (_tmp, paths) = make_paths();
        let ledger_lock = ensure_sidecar_close_lock(&paths.ledger_db).unwrap();
        ledger_lock.lock().unwrap();

        // Simulate mid-close sidecar churn while LOCK_EX is held: remove `-shm`, and on Unix
        // temporarily widen `-wal` mode to 0644 (any pre-lock `verify_db_and_sidecars` would fail
        // immediately with PermissionDenied before ever waiting on `engram.db.close.lock`).
        let shm = sidecar_path(&paths.ledger_db, "-shm");
        let wal = sidecar_path(&paths.ledger_db, "-wal");
        if shm.exists() {
            fs::remove_file(&shm).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&wal, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let (blocked_tx, blocked_rx) = mpsc::sync_channel::<()>(1);
        let r_paths = paths.clone();
        let reader = std::thread::spawn(move || {
            set_reader_blocked_hook(move |_| blocked_tx.send(()).unwrap());
            let ro = LedgerStore::open_strict_read_only(r_paths).unwrap();
            ro.head_hash().unwrap()
        });

        // Proves reader reached and blocked on `engram.db.close.lock` without pre-lock failure.
        blocked_rx.recv().unwrap();

        // Writer finishes restoring clean 0600 sidecars and releases LOCK_EX.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&wal, fs::Permissions::from_mode(0o600)).unwrap();
        }
        keep_sidecars(&paths.ledger_db);
        drop(ledger_lock);

        let head = reader.join().unwrap();
        assert_eq!(head.len(), 64);
        assert!(!has_missing_sidecars(&paths.ledger_db));
    }

    #[test]
    fn writable_close_returns_within_deadline_and_preserves_sidecars_when_close_lock_contended() {
        let (_tmp, paths) = make_paths();
        let ledger_lock = ensure_sidecar_close_lock(&paths.ledger_db).unwrap();
        ledger_lock.lock().unwrap();

        let store = LedgerStore::open_writable_until(
            paths.clone(),
            Instant::now() + Duration::from_millis(40),
        )
        .unwrap();
        let t0 = Instant::now();
        drop(store);
        let elapsed = t0.elapsed();

        assert!(
            elapsed < Duration::from_millis(300),
            "bounded writable close hung past deadline: {elapsed:?}"
        );
        assert!(
            !has_missing_sidecars(&paths.ledger_db),
            "timed-out writable close must fail closed without unlinking WAL sidecars"
        );
        drop(ledger_lock);
    }
}
