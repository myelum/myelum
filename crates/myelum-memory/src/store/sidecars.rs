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
pub(crate) use crate::store::sidecar_restore::{
    best_effort_wal_checkpoint_on_close, enable_persist_wal, keep_sidecars, keep_sidecars_until,
    missing_sidecars_error,
};
pub(crate) use crate::store::sqlite_deadline::{bounded_busy_timeout, lock_exclusive_until};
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
        return Ok(SidecarCloseLockOutcome::Busy);
    }
    let lock_path = sidecar_close_lock_path(db);
    let file = match OpenOptions::new().read(true).open(&lock_path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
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
            return Ok(SidecarCloseLockOutcome::Busy);
        }
        let rem = limit.saturating_duration_since(now);
        std::thread::sleep(rem.min(Duration::from_millis(1)));
        if Instant::now() >= limit {
            return Ok(SidecarCloseLockOutcome::Busy);
        }
        match file.try_lock_shared() {
            Ok(()) => {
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

/// Outcome of closing a writable `SidecarConnection`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WritableCloseOutcome {
    /// Acquired `LOCK_EX`, closed `conn`, and ran `restore_fn`.
    ClosedUnderLock,
    /// `LOCK_EX` failed/timed out; enabled `SQLITE_FCNTL_PERSIST_WAL = 1` and closed `conn` cleanly.
    ClosedPersistWal,
    /// Both `LOCK_EX` and `SQLITE_FCNTL_PERSIST_WAL` failed; leaked `conn` to preserve sidecars.
    LeakedConnection,
}

/// Executes the fenced writable-close protocol:
/// 1. Acquires `LOCK_EX` (retrying `ErrorKind::Interrupted`).
/// 2. If `LOCK_EX` times out or fails, sets `SQLITE_FCNTL_PERSIST_WAL = 1` and closes `conn`
///    cleanly so zero FDs leak while SQLite leaves `-wal`/`-shm` intact for strict readers.
/// 3. Only if `SQLITE_FCNTL_PERSIST_WAL` itself fails does it fall back to `mem::forget(conn)`.
/// 4. Once `LOCK_EX` is held, runs a best-effort bounded passive WAL checkpoint, drops `conn`,
///    and invokes `restore_fn(db)` before unlocking.
fn close_writable_connection<F, R>(
    conn: Connection,
    db: &Path,
    close_deadline: Option<Instant>,
    lock_fn: F,
    restore_fn: R,
) -> WritableCloseOutcome
where
    F: FnMut() -> std::io::Result<()>,
    R: FnOnce(&Path),
{
    close_writable_connection_with(
        conn,
        db,
        close_deadline,
        lock_fn,
        enable_persist_wal,
        restore_fn,
    )
}

fn close_writable_connection_with<F, P, R>(
    conn: Connection,
    db: &Path,
    close_deadline: Option<Instant>,
    lock_fn: F,
    persist_wal_fn: P,
    restore_fn: R,
) -> WritableCloseOutcome
where
    F: FnMut() -> std::io::Result<()>,
    P: FnOnce(&Connection) -> bool,
    R: FnOnce(&Path),
{
    if lock_exclusive_retrying(lock_fn).is_err() {
        if persist_wal_fn(&conn) {
            drop(conn);
            return WritableCloseOutcome::ClosedPersistWal;
        }
        std::mem::forget(conn);
        return WritableCloseOutcome::LeakedConnection;
    }
    let _ = best_effort_wal_checkpoint_on_close(&conn, db, close_deadline);
    drop(conn);
    #[cfg(test)]
    tests::notify_writer_mid_close(db);
    restore_fn(db);
    WritableCloseOutcome::ClosedUnderLock
}

struct WritableCloseFence {
    db: PathBuf,
    lock_file: File,
    close_deadline: Option<Instant>,
}

/// SQLite connection whose writable close is fenced under `<db>.close.lock` (`LOCK_EX`)
/// together with [`keep_sidecars`] WAL sidecar restoration (`INV-3e66e624`).
///
/// If acquiring `LOCK_EX` times out or fails, [`Drop`] sets `SQLITE_FCNTL_PERSIST_WAL = 1`
/// and closes `conn` cleanly with zero FD leak while leaving `-wal`/`-shm` intact; only if
/// `sqlite3_file_control` itself fails does it fall back to leaking `conn`.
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

    /// Opens a read-only or close-fenced writable SQLite connection with an optional close deadline.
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
    /// Closes the underlying SQLite connection immediately, returning whether it had to leak.
    pub(crate) fn close_now(&mut self) -> WritableCloseOutcome {
        self.close_now_with_restore(|db, limit| match limit {
            Some(limit) => {
                keep_sidecars_until(db, limit.min(Instant::now() + Duration::from_millis(250)));
            }
            None => {
                keep_sidecars(db);
            }
        })
    }

    /// Closes the underlying SQLite connection under `<db>.close.lock` (`LOCK_EX`), delegating
    /// post-close WAL sidecar restoration to `restore_fn` while the exclusive fence is held.
    pub(crate) fn close_now_with_restore<R>(&mut self, restore_fn: R) -> WritableCloseOutcome
    where
        R: FnOnce(&Path, Option<Instant>),
    {
        let Some(conn) = self.conn.take() else {
            return WritableCloseOutcome::ClosedUnderLock;
        };
        let Some(fence) = self.fence.take() else {
            drop(conn);
            return WritableCloseOutcome::ClosedUnderLock;
        };
        let outcome = match fence.close_deadline {
            Some(limit) => close_writable_connection(
                conn,
                &fence.db,
                Some(limit),
                || lock_exclusive_until(&fence.lock_file, limit),
                |db| restore_fn(db, Some(limit)),
            ),
            None => close_writable_connection(
                conn,
                &fence.db,
                None,
                || fence.lock_file.lock(),
                |db| restore_fn(db, None),
            ),
        };
        if outcome == WritableCloseOutcome::ClosedUnderLock {
            let _ = fence.lock_file.unlock();
        }
        outcome
    }
}

impl Drop for SidecarConnection {
    fn drop(&mut self) {
        let _ = self.close_now();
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

    thread_local! {
        static WRITER_MID_CLOSE_HOOK: RefCell<Option<PathHook>> = RefCell::new(None);
        static READER_BLOCKED_HOOK: RefCell<Option<PathHook>> = RefCell::new(None);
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

        let outcome = close_writable_connection(
            conn,
            &db,
            None,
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

        assert_eq!(
            outcome,
            WritableCloseOutcome::ClosedUnderLock,
            "EINTR retries must succeed once lock succeeds"
        );
        assert_eq!(lock_attempts, 3);
        assert!(restored, "keep_sidecars must run once LOCK_EX is acquired");
        assert!(!has_missing_sidecars(&db));
    }

    #[test]
    fn failed_exclusive_close_lock_persists_wal_closes_cleanly_and_preserves_sidecars() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = tmp.path().join("fail_closed.db");
        let conn = init_wal_db(&db);
        let mut restore_called = false;

        let outcome = close_writable_connection(
            conn,
            &db,
            None,
            || Err(std::io::Error::other("injected OS lock failure")),
            |_| {
                restore_called = true;
            },
        );

        assert_eq!(
            outcome,
            WritableCloseOutcome::ClosedPersistWal,
            "lock failure must close cleanly via SQLITE_FCNTL_PERSIST_WAL"
        );
        assert!(
            !restore_called,
            "restore must not run uncoordinated when LOCK_EX failed"
        );
        assert!(
            !has_missing_sidecars(&db),
            "PERSIST_WAL close must leave -wal/-shm sidecars intact"
        );

        // Positive control on a separate DB: dropping a last writable connection directly really
        // does unlink `-wal`/`-shm`, proving `PERSIST_WAL` above prevented sidecar removal.
        let control_db = tmp.path().join("control.db");
        let control_conn = init_wal_db(&control_db);
        drop(control_conn);
        assert!(
            has_missing_sidecars(&control_db),
            "control drop without PERSIST_WAL or SidecarKeeper must unlink WAL sidecars"
        );
    }

    #[test]
    fn failed_lock_and_persist_wal_failure_falls_back_to_leaking_connection() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db = tmp.path().join("persist_fail.db");
        let conn = init_wal_db(&db);
        let mut restore_called = false;

        let outcome = close_writable_connection_with(
            conn,
            &db,
            None,
            || Err(std::io::Error::other("injected OS lock failure")),
            |_| false,
            |_| {
                restore_called = true;
            },
        );

        assert_eq!(outcome, WritableCloseOutcome::LeakedConnection);
        assert!(!restore_called);
        assert!(
            !has_missing_sidecars(&db),
            "fallback leak must still preserve WAL sidecars when PERSIST_WAL fails"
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
        #[cfg(unix)]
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
            Instant::now() + Duration::from_millis(100),
        )
        .unwrap();
        let t0 = Instant::now();
        drop(store);
        let elapsed = t0.elapsed();

        assert!(
            elapsed < Duration::from_millis(500),
            "bounded writable close hung past deadline: {elapsed:?}"
        );
        assert!(
            !has_missing_sidecars(&paths.ledger_db),
            "timed-out writable close must fail closed without unlinking WAL sidecars"
        );
        drop(ledger_lock);
    }

    #[cfg(target_os = "linux")]
    fn count_open_fds() -> usize {
        fs::read_dir("/proc/self/fd").unwrap().count()
    }

    #[cfg(target_os = "linux")]
    fn count_fds_under(dir: &Path) -> usize {
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|e| fs::read_link(e.path()).ok())
            .filter(|target| target.starts_with(dir))
            .count()
    }

    #[test]
    fn timed_out_bounded_writable_close_does_not_leak_fds_or_drop_sidecars_or_block_maintenance() {
        let (_tmp, paths) = make_paths();
        let ledger_lock = ensure_sidecar_close_lock(&paths.ledger_db).unwrap();
        ledger_lock.lock().unwrap();

        #[cfg(target_os = "linux")]
        let (fds_before, proj_fds_before) = (count_open_fds(), count_fds_under(&paths.project_dir));

        for _ in 0..10 {
            let store = LedgerStore::open_writable_until(
                paths.clone(),
                Instant::now() + Duration::from_millis(120),
            )
            .unwrap();
            drop(store);
        }

        #[cfg(target_os = "linux")]
        {
            let proj_fds_after = count_fds_under(&paths.project_dir);
            let fds_after = count_open_fds();
            assert_eq!(
                proj_fds_after, proj_fds_before,
                "timed-out bounded writable close leaked project FDs: before={proj_fds_before} after={proj_fds_after}"
            );
            assert!(
                fds_after.saturating_sub(fds_before) <= 1,
                "timed-out bounded writable close grew /proc/self/fd: before={fds_before} after={fds_after}"
            );
        }
        assert!(
            !has_missing_sidecars(&paths.ledger_db),
            "timed-out bounded writable close must preserve -wal/-shm sidecars"
        );
        let maint = crate::store::MaintenanceLockGuard::acquire_exclusive(&paths.maintenance_lock)
            .expect("exclusive maintenance lock must succeed after bounded writable closes");
        drop(maint);
        drop(ledger_lock);
    }

    #[test]
    fn timed_out_bounded_writable_close_skips_unbounded_wal_checkpoint() {
        let (_tmp, paths) = make_paths();
        let store = LedgerStore::open_writable_until(
            paths.clone(),
            Instant::now() + Duration::from_millis(250),
        )
        .unwrap();

        // Another connection writes a multi-MB uncheckpointed WAL while `store` stays open,
        // then closes so `store` becomes the last open connection.
        let writer = rusqlite::Connection::open(&paths.ledger_db).unwrap();
        writer
            .execute_batch(
                "PRAGMA wal_autocheckpoint=0; \
                 CREATE TABLE IF NOT EXISTS _ckpt_probe(blob BLOB); \
                 INSERT INTO _ckpt_probe VALUES(zeroblob(4194304));",
            )
            .unwrap();
        drop(writer);

        let wal_path = sidecar_path(&paths.ledger_db, "-wal");
        let db_before = fs::metadata(&paths.ledger_db).unwrap().len();
        let wal_before = fs::metadata(&wal_path).unwrap().len();
        assert!(
            wal_before >= 4 * 1024 * 1024,
            "expected multi-MB uncheckpointed WAL, got {wal_before}"
        );

        let ledger_lock = ensure_sidecar_close_lock(&paths.ledger_db).unwrap();
        ledger_lock.lock().unwrap();
        drop(store);

        let db_after = fs::metadata(&paths.ledger_db).unwrap().len();
        let wal_after = fs::metadata(&wal_path).unwrap().len();
        assert_eq!(
            db_after, db_before,
            "timed-out bounded close must not run last-connection WAL checkpoint"
        );
        assert_eq!(
            wal_after, wal_before,
            "timed-out bounded close must leave uncheckpointed WAL intact"
        );
        assert!(!has_missing_sidecars(&paths.ledger_db));
        drop(ledger_lock);
    }

    fn seed_1000_cache_rows(cache: &WorktreeCache, offset: usize) {
        cache
            .conn
            .execute_batch("PRAGMA wal_autocheckpoint = 0; BEGIN IMMEDIATE;")
            .unwrap();
        {
            let mut stmt = cache
                .conn
                .prepare(
                    "INSERT OR REPLACE INTO files(\
                        path_key, display_path, handle_identity, size, mtime_ns, index_oid, \
                        blob_id, parser_version, state, file_gen, indexed_at, payload_bytes\
                     ) VALUES (?1, ?2, 'id', 128, 1, NULL, 'blob', 1, 'ok', 1, 1795700000, 128)",
                )
                .unwrap();
            for i in offset..(offset + 1000) {
                let p = format!("src/f_{i:04}.rs");
                stmt.execute(rusqlite::params![p, p]).unwrap();
            }
        }
        cache.conn.execute_batch("COMMIT;").unwrap();
    }

    #[test]
    fn solo_writer_1000_cache_rows_checkpoints_wal_and_readonly_status_and_mmap_succeed() {
        let (_tmp, paths) = make_paths();
        let project_id = LedgerStore::open_strict_read_only(paths.clone())
            .unwrap()
            .project_id()
            .to_owned();
        let CacheOpenResult::Ready(cache) =
            WorktreeCache::open_or_rebuild_quiesced(&paths.cache_db, &project_id, &paths.root_id)
                .unwrap()
        else {
            panic!("expected writable cache ready");
        };
        #[cfg(target_os = "linux")]
        {
            let mmap: i64 = cache
                .conn
                .pragma_query_value(None, "mmap_size", |r| r.get(0))
                .unwrap();
            assert_eq!(
                mmap, 67_108_864,
                "writable cache must configure 64 MiB mmap"
            );
        }
        seed_1000_cache_rows(&cache, 0);
        let wal_path = sidecar_path(&paths.cache_db, "-wal");
        assert!(
            fs::metadata(&wal_path).unwrap().len() > 0,
            "expected uncheckpointed WAL frames before writer close"
        );
        drop(cache);

        assert!(!has_missing_sidecars(&paths.cache_db));
        let wal_after = fs::metadata(&wal_path).unwrap().len();
        assert_eq!(
            wal_after, 0,
            "solo writer close must checkpoint WAL cleanly (got {wal_after} bytes)"
        );

        let status = LedgerStore::open_strict_read_only(paths.clone())
            .unwrap()
            .status(1_795_700_000)
            .expect("strict --read-only status must succeed after clean writer close");
        assert_eq!(status.cache_wal_bytes, 0, "status={status:?}");

        let CacheOpenResult::Ready(ro_cache) =
            WorktreeCache::open_strict_read_only(&paths.cache_db, &project_id, &paths.root_id)
                .unwrap()
        else {
            panic!("expected strict read-only cache ready");
        };
        #[cfg(target_os = "linux")]
        {
            let mmap: i64 = ro_cache
                .conn
                .pragma_query_value(None, "mmap_size", |r| r.get(0))
                .unwrap();
            assert_eq!(
                mmap, 67_108_864,
                "read-only cache must configure 64 MiB mmap"
            );
        }
        let count: i64 = ro_cache
            .conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1000);
    }

    #[test]
    fn concurrent_active_strict_readonly_tx_does_not_block_writer_close_or_fail_reader() {
        let (_tmp, paths) = make_paths();
        let project_id = LedgerStore::open_strict_read_only(paths.clone())
            .unwrap()
            .project_id()
            .to_owned();
        let CacheOpenResult::Ready(init) =
            WorktreeCache::open_or_rebuild_quiesced(&paths.cache_db, &project_id, &paths.root_id)
                .unwrap()
        else {
            panic!("expected writable cache ready");
        };
        seed_1000_cache_rows(&init, 0);
        drop(init);

        // Long-lived strict read-only reader holds an active read snapshot transaction.
        let CacheOpenResult::Ready(ro_cache) =
            WorktreeCache::open_strict_read_only(&paths.cache_db, &project_id, &paths.root_id)
                .unwrap()
        else {
            panic!("expected strict read-only cache");
        };
        ro_cache.conn.execute_batch("BEGIN DEFERRED;").unwrap();
        let before_count: i64 = ro_cache
            .conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
            .unwrap();
        assert_eq!(before_count, 1000);

        // Writer inserts 1,000 more rows and closes while reader's read transaction is active.
        let CacheOpenResult::Ready(writer) =
            WorktreeCache::open_existing(&paths.cache_db, &project_id, &paths.root_id, false)
                .unwrap()
        else {
            panic!("expected writable cache");
        };
        seed_1000_cache_rows(&writer, 1000);
        let t0 = Instant::now();
        drop(writer);
        let elapsed = t0.elapsed();

        assert!(
            elapsed < Duration::from_millis(500),
            "writer close must finish within bounded deadline while reader holds tx: {elapsed:?}"
        );
        assert!(!has_missing_sidecars(&paths.cache_db));
        // Reader's active snapshot must still succeed cleanly without error.
        let during_count: i64 = ro_cache
            .conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
            .unwrap();
        assert_eq!(during_count, 1000);
        ro_cache.conn.execute_batch("COMMIT;").unwrap();
        // After ending its snapshot transaction, reader observes all 2,000 committed rows.
        let after_count: i64 = ro_cache
            .conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
            .unwrap();
        assert_eq!(after_count, 2000);
    }
}
