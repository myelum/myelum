//! Change-stamp gating of `PRAGMA quick_check` on ledger open.
//!
//! `quick_check` reads every page, so running it on each open makes every hook call pay for the
//! whole ledger. A private sidecar stamp (`<ledger>.qc-stamp`) records the file metadata of the
//! last state a real `quick_check` vouched for; an open whose metadata still matches skips the
//! check. Read-only opens only read the stamp. Any mismatch, an unreadable stamp, a stamp older
//! than a day, `engram check`, `myelum doctor` and a suspected fault run the real check.
//!
//! Metadata cannot see damage that keeps size, timestamps and inode (bit rot): the one-day limit
//! and the forced paths bound how long that can stay unnoticed.

use std::fs::{self, File, Metadata};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};

use crate::contract::DomainError;
use crate::store::ledger::LedgerStore;
use crate::store::ledger_init::sidecar_path;
use crate::store::migrations::{run_quick_check, verify_ledger_with};
use crate::store::sidecar_restore::{
    RestoreVerifyOutcome, keep_sidecars, keep_sidecars_until, restore_sidecars_and_quick_check,
};
use crate::store::sqlite_deadline::DeadlineProgressGuard;
use crate::store::{ProjectPaths, open_private_file_create, verify_private_path};

/// Suffix of the stamp file beside the ledger database.
const STAMP_SUFFIX: &str = ".qc-stamp";
const STAMP_VERSION: u32 = 1;
/// A stamp vouches for at most this long, so silent media damage is still found daily.
pub(crate) const STAMP_MAX_AGE_SECS: i64 = 86_400;
const STAMP_MAX_BYTES: u64 = 1024;
/// Clock probes tried before giving up on a stamp: one immediate retry, then 1 ms apart.
const SETTLE_ATTEMPTS: u32 = 26;
const SETTLE_PAUSE: Duration = Duration::from_millis(1);
/// Bound for close-time `PRAGMA quick_check(1)` before updating a stamp on writable close.
const CLOSE_VERIFY_TIMEOUT: Duration = Duration::from_millis(100);
static PROBE_SEQ: AtomicU32 = AtomicU32::new(0);

/// Whether an open may trust the stamp or must run the real check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuickCheckPolicy {
    /// Skip `quick_check` when the stamp vouches for the current files.
    Gated,
    /// Always run `quick_check` (`engram check`, `myelum doctor`, reopen after a fault).
    Forced,
}

/// Cheap identity of one file's bytes: any write changes `mtime_ns` or `ctime_ns`, a replaced
/// file changes `ino`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FileMark {
    pub len: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub dev: u64,
    pub ino: u64,
}

impl FileMark {
    /// The mark of a regular file; `None` for anything else and where inodes are unavailable.
    #[cfg(unix)]
    fn of(meta: &Metadata) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let nanos = |secs: i64, nsec: i64| secs.checked_mul(1_000_000_000)?.checked_add(nsec);
        meta.file_type().is_file().then_some(())?;
        Some(Self {
            len: meta.len(),
            mtime_ns: nanos(meta.mtime(), meta.mtime_nsec())?,
            ctime_ns: nanos(meta.ctime(), meta.ctime_nsec())?,
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }

    #[cfg(not(unix))]
    fn of(_meta: &Metadata) -> Option<Self> {
        None
    }

    fn newest_ns(&self) -> i64 {
        self.mtime_ns.max(self.ctime_ns)
    }
}

/// The ledger's on-disk state as far as metadata can tell. `wal` is `None` for a missing or
/// empty `-wal`: every last-writer close deletes it and the sidecar restore recreates it empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LedgerMark {
    pub db: FileMark,
    pub wal: Option<FileMark>,
}

impl LedgerMark {
    /// Reads the current mark without following symlinks; `None` when it cannot be trusted.
    fn capture(db: &Path) -> Option<Self> {
        let db_mark = FileMark::of(&fs::symlink_metadata(db).ok()?)?;
        let wal = match fs::symlink_metadata(sidecar_path(db, "-wal")) {
            Ok(meta) if meta.file_type().is_file() && meta.len() == 0 => None,
            Ok(meta) => Some(FileMark::of(&meta)?),
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(_) => return None,
        };
        Some(Self { db: db_mark, wal })
    }

    fn newest_ns(&self) -> i64 {
        let wal = self.wal.map_or(i64::MIN, |wal| wal.newest_ns());
        self.db.newest_ns().max(wal)
    }
}

/// One stored stamp: the state a real `quick_check` vouched for and when.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Stamp {
    pub v: u32,
    /// Wall-clock second of the last real `quick_check`; carried forward by a close re-stamp.
    pub verified_at: i64,
    /// Filesystem clock sampled before `db`/`wal` were read; it must be newer than both.
    pub probe_ns: i64,
    pub db: FileMark,
    pub wal: Option<FileMark>,
}

impl Stamp {
    fn covers(&self, mark: &LedgerMark) -> bool {
        self.v == STAMP_VERSION
            && self.db == mark.db
            && self.wal == mark.wal
            && self.probe_ns > mark.newest_ns()
    }

    pub(crate) fn trusts(&self, mark: &LedgerMark, now_secs: i64) -> bool {
        let age = now_secs.checked_sub(self.verified_at);
        self.covers(mark) && age.is_some_and(|age| (0..=STAMP_MAX_AGE_SECS).contains(&age))
    }
}

pub(crate) fn stamp_path(db: &Path) -> PathBuf {
    sidecar_path(db, STAMP_SUFFIX)
}

/// Reads the stamp beside `db`; `None` for anything but a private regular file (never a
/// symlink) that holds one well-formed stamp of the current version.
fn read_stamp(db: &Path) -> Option<Stamp> {
    let path = stamp_path(db);
    verify_private_path(&path, false).ok()?;
    let mut raw = Vec::new();
    File::open(&path)
        .ok()?
        .take(STAMP_MAX_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() as u64 > STAMP_MAX_BYTES {
        return None;
    }
    let stamp: Stamp = serde_json::from_slice(&raw).ok()?;
    (stamp.v == STAMP_VERSION).then_some(stamp)
}

fn remove_stamp(db: &Path) {
    let _ = fs::remove_file(stamp_path(db));
}

fn now_secs() -> Option<i64> {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(since.as_secs()).ok()
}

fn data_version(conn: &Connection) -> Option<i64> {
    conn.pragma_query_value(None, "data_version", |row| row.get(0))
        .ok()
}

fn verify_closed_quick_check(db: &Path, wait: Duration) -> bool {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(conn) = Connection::open_with_flags(db, flags) else {
        return false;
    };
    if conn.busy_timeout(wait).is_err() || conn.execute_batch("PRAGMA query_only = ON;").is_err() {
        return false;
    }
    let _progress = DeadlineProgressGuard::install(&conn, Some(Instant::now() + wait));
    let Ok(mut stmt) = conn.prepare("PRAGMA quick_check(1)") else {
        return false;
    };
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .and_then(|iter| iter.collect::<Result<Vec<_>, _>>());
    matches!(rows, Ok(r) if r.len() == 1 && r[0] == "ok")
}

/// A private temp file beside the stamp. Its own mtime samples the clock the filesystem stamps
/// writes with; published, it becomes the stamp, and dropped unpublished it is removed.
struct StampProbe {
    tmp: PathBuf,
    file: File,
    probe_ns: i64,
    published: bool,
}

impl StampProbe {
    fn create(db: &Path) -> Option<Self> {
        let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let suffix = format!("{STAMP_SUFFIX}.{}.{seq}.tmp", std::process::id());
        let tmp = sidecar_path(db, &suffix);
        let file = open_private_file_create(&tmp, true).ok()?;
        let mut probe = Self {
            tmp,
            file,
            probe_ns: i64::MIN,
            published: false,
        };
        probe.touch()?;
        Some(probe)
    }

    /// Samples the filesystem clock again by rewriting the temp file's first byte.
    fn touch(&mut self) -> Option<()> {
        self.file.seek(SeekFrom::Start(0)).ok()?;
        self.file.write_all(b"\n").ok()?;
        self.probe_ns = FileMark::of(&self.file.metadata().ok()?)?.mtime_ns;
        Some(())
    }

    /// Atomically replaces the stamp with one that vouches for `mark`. Best effort.
    fn publish(mut self, db: &Path, mark: LedgerMark, verified_at: i64) {
        let stamp = Stamp {
            v: STAMP_VERSION,
            verified_at,
            probe_ns: self.probe_ns,
            db: mark.db,
            wal: mark.wal,
        };
        let Ok(bytes) = serde_json::to_vec(&stamp) else {
            return;
        };
        let written = self.file.seek(SeekFrom::Start(0)).is_ok()
            && self.file.write_all(&bytes).is_ok()
            && self.file.flush().is_ok();
        self.published = written && fs::rename(&self.tmp, stamp_path(db)).is_ok();
    }
}

impl Drop for StampProbe {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

/// Captures the ledger mark behind a clock probe strictly newer than every timestamp in it.
/// Without that, a write in the same clock tick as the capture would leave the mark unchanged
/// (the racy-timestamp problem). Gives up after about 25 ms on a filesystem whose clock is too
/// coarse; the caller then writes no stamp and every open keeps running the real check.
fn settled_mark(db: &Path) -> Option<(StampProbe, LedgerMark)> {
    LedgerMark::capture(db)?;
    let mut probe = StampProbe::create(db)?;
    for attempt in 0..SETTLE_ATTEMPTS {
        let mark = LedgerMark::capture(db)?;
        if probe.probe_ns > mark.newest_ns() {
            return Some((probe, mark));
        }
        if attempt > 0 {
            thread::sleep(SETTLE_PAUSE);
        }
        probe.touch()?;
    }
    None
}

/// What an open learned about the ledger's integrity, kept for the close-time re-stamp.
#[derive(Debug)]
pub(crate) struct QuickCheckSession {
    db: PathBuf,
    /// A writable handle; only those ever create, replace or remove the stamp.
    writable: bool,
    /// Second of the real check that vouches for the state this handle opened on.
    verified_at: Option<i64>,
    /// `PRAGMA data_version` read before the open-time verification looked at the files.
    opened_version: Option<i64>,
    /// `PRAGMA data_version` just before the connection closed.
    closing_version: Option<i64>,
    /// Optional monotonic close deadline; when expired, close skips re-stamping instead of waiting.
    close_deadline: Option<Instant>,
    /// `true` once fused close-time restore + `quick_check(1)` already published or removed the
    /// stamp while `engram.db.close.lock` was held.
    pre_verify_handled: bool,
    pub(crate) suspect: bool,
}

impl QuickCheckSession {
    /// Verifies the ledger behind `conn` on open. The header, FTS5 and migration checks always
    /// run; only the page-level `quick_check` may be answered by the stamp.
    pub(crate) fn open(
        conn: &Connection,
        db: &Path,
        read_only: bool,
        policy: QuickCheckPolicy,
        close_deadline: Option<Instant>,
    ) -> Result<Self, DomainError> {
        let mut session = Self {
            db: db.to_path_buf(),
            writable: !read_only,
            verified_at: None,
            opened_version: None,
            closing_version: None,
            close_deadline,
            pre_verify_handled: false,
            suspect: false,
        };
        verify_ledger_with(conn, None, |conn| session.integrity(conn, policy))?;
        Ok(session)
    }

    fn integrity(
        &mut self,
        conn: &Connection,
        policy: QuickCheckPolicy,
    ) -> Result<(), DomainError> {
        // Read first: a commit by another connection from here on shows up at close.
        let version = self.writable.then(|| data_version(conn)).flatten();
        if policy == QuickCheckPolicy::Gated
            && let Some(verified_at) = trusted_stamp(&self.db)
        {
            self.verified_at = Some(verified_at);
            self.opened_version = version;
            return Ok(());
        }
        if !self.writable {
            return run_quick_check(conn);
        }
        let started = now_secs();
        let before = settled_mark(&self.db);
        if let Err(err) = run_quick_check(conn) {
            if !err.code.retryable() {
                remove_stamp(&self.db);
            }
            return Err(err);
        }
        self.verified_at = started;
        self.opened_version = version;
        // The check vouches for the mark only if nothing touched the files while it ran.
        if let (Some((probe, mark)), Some(started)) = (before, started)
            && LedgerMark::capture(&self.db) == Some(mark)
        {
            probe.publish(&self.db, mark, started);
        }
        Ok(())
    }

    /// Reads `PRAGMA data_version` while the connection is still open; the re-stamp itself
    /// waits until the connection has closed and its checkpoint has settled the files.
    pub(crate) fn note_close(&mut self, conn: &Connection) {
        if self.writable && !self.suspect && self.verified_at.is_some() {
            self.closing_version = data_version(conn);
        }
    }

    pub(crate) fn needs_close_verify(&self) -> bool {
        self.writable
            && !self.suspect
            && self.verified_at.is_some()
            && self.opened_version.is_some()
            && self.closing_version == self.opened_version
            && !thread::panicking()
            && self
                .close_deadline
                .is_none_or(|limit| Instant::now() < limit)
    }

    pub(crate) fn restore_and_verify_under_lock(&mut self, db: &Path, limit: Option<Instant>) {
        self.restore_and_verify_with(db, limit, restore_sidecars_and_quick_check);
    }

    fn restore_and_verify_with<F>(&mut self, db: &Path, limit: Option<Instant>, verify_fn: F)
    where
        F: FnOnce(&Path, Duration, Option<Instant>) -> RestoreVerifyOutcome,
    {
        let Some(verified_at) = self.verified_at else {
            return;
        };
        if let (Some(mark), Some(stamp)) = (LedgerMark::capture(db), read_stamp(db))
            && stamp.covers(&mark)
            && stamp.verified_at >= verified_at
        {
            restore_sidecars_only(db, limit);
            self.pre_verify_handled = true;
            return;
        }
        // Capture a settled mark BEFORE running `PRAGMA quick_check(1)` so concurrent writes or
        // corruption occurring during verification can never be stamped as verified.
        let Some((probe, before_mark)) = settled_mark(db) else {
            remove_stamp(db);
            restore_sidecars_only(db, limit);
            self.pre_verify_handled = true;
            return;
        };
        let wait = self.close_deadline.map_or(CLOSE_VERIFY_TIMEOUT, |l| {
            l.saturating_duration_since(Instant::now())
                .min(CLOSE_VERIFY_TIMEOUT)
        });
        let verified = matches!(verify_fn(db, wait, limit), RestoreVerifyOutcome::Verified);
        if verified
            && self.close_deadline.is_none_or(|l| Instant::now() < l)
            && LedgerMark::capture(db) == Some(before_mark)
        {
            probe.publish(db, before_mark, verified_at);
        } else {
            remove_stamp(db);
        }
        self.pre_verify_handled = true;
    }
}

fn restore_sidecars_only(db: &Path, limit: Option<Instant>) {
    match limit {
        Some(l) => {
            keep_sidecars_until(db, l.min(Instant::now() + Duration::from_millis(250)));
        }
        None => {
            keep_sidecars(db);
        }
    }
}

impl Drop for QuickCheckSession {
    /// Re-stamps a modified writable ledger on close only after a fresh `PRAGMA quick_check(1)`
    /// verifies the settled on-disk files. Any verification failure removes the stamp.
    fn drop(&mut self) {
        let Some(verified_at) = self.verified_at else {
            return;
        };
        let unchanged =
            self.opened_version.is_some() && self.closing_version == self.opened_version;
        if !self.writable || self.suspect || !unchanged || thread::panicking() {
            return;
        }
        if self.pre_verify_handled {
            return;
        }
        // Nothing to do when the stamp already vouches for these exact files.
        if let (Some(mark), Some(stamp)) = (LedgerMark::capture(&self.db), read_stamp(&self.db))
            && stamp.covers(&mark)
            && stamp.verified_at >= verified_at
        {
            return;
        }
        if let Some(limit) = self.close_deadline
            && Instant::now() >= limit
        {
            return remove_stamp(&self.db);
        }
        let Some((probe, mark)) = settled_mark(&self.db) else {
            if stamp_path(&self.db).exists() {
                remove_stamp(&self.db);
            }
            return;
        };
        let wait = self.close_deadline.map_or(CLOSE_VERIFY_TIMEOUT, |limit| {
            limit
                .saturating_duration_since(Instant::now())
                .min(CLOSE_VERIFY_TIMEOUT)
        });
        if verify_closed_quick_check(&self.db, wait) && LedgerMark::capture(&self.db) == Some(mark)
        {
            probe.publish(&self.db, mark, verified_at);
        } else {
            remove_stamp(&self.db);
        }
    }
}

/// `verified_at` of a stamp that vouches for the ledger files as they are right now.
fn trusted_stamp(db: &Path) -> Option<i64> {
    let mark = LedgerMark::capture(db)?;
    let stamp = read_stamp(db)?;
    stamp
        .trusts(&mark, now_secs()?)
        .then_some(stamp.verified_at)
}

impl LedgerStore {
    pub fn open_with_full_check(paths: ProjectPaths, read_only: bool) -> Result<Self, DomainError> {
        Self::open_inner(paths, read_only, false, None, QuickCheckPolicy::Forced)
    }

    pub fn open_strict_read_only_gated_until(
        paths: ProjectPaths,
        deadline: Option<Instant>,
    ) -> Result<Self, DomainError> {
        Self::open_inner(paths, true, true, deadline, QuickCheckPolicy::Gated)
    }

    /// Marks this handle suspect after a fault: close never re-stamps and writable removes stamp.
    pub fn invalidate_quick_check_stamp(&mut self) {
        self.quick_check.suspect = true;
        if self.quick_check.writable {
            remove_stamp(&self.quick_check.db);
        }
    }
}

/// Drops a ledger handle that just reported a fault, so neither its close nor a later open
/// trusts the stamp.
pub(crate) fn discard_suspect_ledger(ledger: &mut Option<LedgerStore>) {
    if let Some(mut store) = ledger.take() {
        store.invalidate_quick_check_stamp();
    }
}

#[cfg(test)]
thread_local! {
    static REAL_QUICK_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Test seam: counts real `PRAGMA quick_check` runs on this thread.
#[cfg(test)]
pub(crate) fn note_real_quick_check() {
    REAL_QUICK_CHECKS.with(|c| c.set(c.get() + 1));
}

/// Test seam: real `quick_check` runs on this thread since the last call.
#[cfg(test)]
pub(crate) fn take_real_quick_checks() -> usize {
    REAL_QUICK_CHECKS.with(|c| c.replace(0))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};

    const TOUCH: &str = "UPDATE lease_state SET current_epoch = current_epoch + 1";

    fn make_paths() -> (tempfile::TempDir, ProjectPaths) {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &root),
            compute_root_id(&root),
            root,
        );
        LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
        take_real_quick_checks();
        (tmp, paths)
    }

    /// Real `quick_check` runs caused by `f`.
    fn checks_during<T>(f: impl FnOnce() -> T) -> usize {
        take_real_quick_checks();
        drop(f());
        take_real_quick_checks()
    }

    #[cfg(unix)]
    use std::collections::BTreeMap;
    #[cfg(unix)]
    use std::sync::Arc;
    #[cfg(unix)]
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[cfg(unix)]
    use rusqlite::Connection;
    #[cfg(unix)]
    use serde_json::Value;

    #[cfg(unix)]
    use crate::app::{AppDispatcher, SystemClock};
    #[cfg(unix)]
    use crate::transport::cli_ops::check_ledger;

    #[cfg(unix)]
    fn now_secs() -> i64 {
        let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        i64::try_from(since.as_secs()).unwrap()
    }

    /// Opens writable once so a stamp exists, and asserts it does.
    #[cfg(unix)]
    fn seed_stamp(paths: &ProjectPaths) {
        drop(LedgerStore::open(paths.clone()).unwrap());
        assert!(
            stamp_path(&paths.ledger_db).is_file(),
            "a writable open that ran the real check must leave a stamp"
        );
        take_real_quick_checks();
    }

    /// Commits one harmless write through a connection that knows nothing about stamps.
    #[cfg(unix)]
    fn foreign_commit(paths: &ProjectPaths) {
        let conn = Connection::open(&paths.ledger_db).unwrap();
        conn.execute(TOUCH, []).unwrap();
    }

    #[cfg(unix)]
    fn edit_stamp(paths: &ProjectPaths, edit: impl FnOnce(&mut Value)) {
        let path = stamp_path(&paths.ledger_db);
        let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        edit(&mut value);
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    }

    /// Every file under the project directory with its bytes; `-shm` holds reader marks that a
    /// plain read rewrites, so only its presence is compared.
    #[cfg(unix)]
    fn project_snapshot(paths: &ProjectPaths) -> BTreeMap<String, Vec<u8>> {
        fs::read_dir(&paths.project_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_file())
            .map(|path| {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                let bytes = if name.ends_with("-shm") {
                    Vec::new()
                } else {
                    fs::read(&path).unwrap()
                };
                (name, bytes)
            })
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn second_open_of_an_unchanged_ledger_skips_quick_check() {
        let (_tmp, paths) = make_paths();
        assert_eq!(
            checks_during(|| LedgerStore::open(paths.clone()).unwrap()),
            1,
            "the first open has no stamp and must run the real check"
        );
        assert_eq!(
            checks_during(|| LedgerStore::open(paths.clone()).unwrap()),
            0,
            "an unchanged ledger must not be checked again by a writable open"
        );
        assert_eq!(
            checks_during(|| LedgerStore::open_with_mode(paths.clone(), true).unwrap()),
            0,
            "an unchanged ledger must not be checked again by a read-only open"
        );
        assert_eq!(
            checks_during(|| {
                LedgerStore::open_strict_read_only_gated_until(paths.clone(), None).unwrap()
            }),
            0,
            "an unchanged ledger must not be checked again by a gated strict open"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_commit_by_a_foreign_connection_forces_the_next_check() {
        let (_tmp, paths) = make_paths();
        seed_stamp(&paths);
        foreign_commit(&paths);
        assert_eq!(
            checks_during(|| LedgerStore::open(paths.clone()).unwrap()),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_writer_close_restamps_so_the_next_read_only_open_skips() {
        let (_tmp, paths) = make_paths();
        seed_stamp(&paths);
        let before = fs::read(stamp_path(&paths.ledger_db)).unwrap();
        let mut writer = LedgerStore::open(paths.clone()).unwrap();
        writer
            .run_write_tx(
                || 1_795_700_100,
                |tx, _| {
                    tx.execute(TOUCH, []).unwrap();
                    Ok(())
                },
            )
            .unwrap();
        drop(writer);
        let after = fs::read(stamp_path(&paths.ledger_db)).unwrap();
        assert_ne!(before, after, "the writer's close must re-stamp its commit");
        assert_eq!(
            checks_during(|| LedgerStore::open_with_mode(paths.clone(), true).unwrap()),
            0,
            "a read-only open after the writer's own re-stamp must skip the check"
        );
        let verified =
            |raw: &[u8]| serde_json::from_slice::<Value>(raw).unwrap()["verifiedAt"].clone();
        assert_eq!(
            verified(&before),
            verified(&after),
            "a close re-stamp carries the last real check forward and never refreshes it"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_open_checks_on_a_missing_or_stale_stamp_and_writes_nothing() {
        let (_tmp, paths) = make_paths();
        // The sidecars must exist first: a read-only open of a WAL ledger needs them.
        drop(LedgerStore::open_with_full_check(paths.clone(), false).unwrap());
        fs::remove_file(stamp_path(&paths.ledger_db)).ok();
        let missing = project_snapshot(&paths);
        let open_ro = |strict: bool| {
            if strict {
                LedgerStore::open_strict_read_only_gated_until(paths.clone(), None).unwrap()
            } else {
                LedgerStore::open_with_mode(paths.clone(), true).unwrap()
            }
        };
        for strict in [false, true] {
            let opened = checks_during(|| open_ro(strict));
            assert_eq!(
                opened, 1,
                "no stamp: strict={strict} must run the real check"
            );
            assert_eq!(project_snapshot(&paths), missing, "strict={strict} wrote");
        }

        seed_stamp(&paths);
        edit_stamp(&paths, |stamp| stamp["db"]["len"] = Value::from(1));
        let stale = project_snapshot(&paths);
        assert_eq!(
            checks_during(|| LedgerStore::open_with_mode(paths.clone(), true).unwrap()),
            1,
            "a stamp for another file size must not be trusted"
        );
        assert_eq!(
            project_snapshot(&paths),
            stale,
            "read-only repaired the stamp"
        );
    }

    #[cfg(unix)]
    #[test]
    fn tampering_with_the_database_file_forces_the_check() {
        let (_tmp, paths) = make_paths();
        seed_stamp(&paths);
        // Same bytes, new timestamps: only the metadata tells.
        let bytes = fs::read(&paths.ledger_db).unwrap();
        fs::write(&paths.ledger_db, bytes).unwrap();
        assert_eq!(
            checks_during(|| LedgerStore::open(paths.clone()).unwrap()),
            1,
            "a rewritten database file must be checked"
        );

        take_real_quick_checks();
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&paths.ledger_db)
            .unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        drop(file);
        assert_eq!(
            checks_during(|| LedgerStore::open(paths.clone()).unwrap()),
            1,
            "a changed mtime must be checked"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_garbage_or_symlinked_stamp_forces_the_check() {
        let (_tmp, paths) = make_paths();
        seed_stamp(&paths);
        let stamp = stamp_path(&paths.ledger_db);
        fs::write(&stamp, b"{\"v\":1,").unwrap();
        assert_eq!(
            checks_during(|| LedgerStore::open_with_mode(paths.clone(), true).unwrap()),
            1,
            "an unparsable stamp must not be trusted"
        );

        seed_stamp(&paths);
        edit_stamp(&paths, |value| value["v"] = Value::from(2));
        assert_eq!(
            checks_during(|| LedgerStore::open_with_mode(paths.clone(), true).unwrap()),
            1,
            "an unknown stamp version must not be trusted"
        );

        seed_stamp(&paths);
        let real = paths.project_dir.join("real-stamp");
        fs::rename(&stamp, &real).unwrap();
        std::os::unix::fs::symlink(&real, &stamp).unwrap();
        assert_eq!(
            checks_during(|| LedgerStore::open_with_mode(paths.clone(), true).unwrap()),
            1,
            "a symlinked stamp must not be trusted"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_stamp_older_than_a_day_or_from_the_future_forces_the_check() {
        let (_tmp, paths) = make_paths();
        seed_stamp(&paths);
        let now = now_secs();
        edit_stamp(&paths, |stamp| {
            stamp["verifiedAt"] = Value::from(now - STAMP_MAX_AGE_SECS - 60);
        });
        assert_eq!(
            checks_during(|| LedgerStore::open_with_mode(paths.clone(), true).unwrap()),
            1,
            "a stamp older than a day must not be trusted"
        );
        edit_stamp(&paths, |stamp| {
            stamp["verifiedAt"] = Value::from(now + 3600)
        });
        assert_eq!(
            checks_during(|| LedgerStore::open_with_mode(paths.clone(), true).unwrap()),
            1,
            "a stamp from the future (clock moved back) must not be trusted"
        );
        edit_stamp(&paths, |stamp| stamp["verifiedAt"] = Value::from(now - 60));
        assert_eq!(
            checks_during(|| LedgerStore::open_with_mode(paths.clone(), true).unwrap()),
            0,
            "control: a recent stamp is trusted"
        );
    }

    #[cfg(unix)]
    #[test]
    fn forced_paths_always_run_the_check() {
        let (_tmp, paths) = make_paths();
        seed_stamp(&paths);
        for read_only in [false, true] {
            assert_eq!(
                checks_during(|| LedgerStore::open_with_full_check(paths.clone(), read_only)),
                1,
                "open_with_full_check(read_only={read_only})"
            );
            assert!(
                checks_during(|| check_ledger(paths.clone(), read_only).unwrap()) >= 1,
                "engram check (read_only={read_only}) must run the real check"
            );
        }
        let clock = || Arc::new(SystemClock);
        assert_eq!(
            checks_during(|| AppDispatcher::open_strict_read_only(paths.clone(), clock()).unwrap()),
            1,
            "the doctor's strict open must run the real check"
        );
        assert_eq!(
            checks_during(|| {
                AppDispatcher::open_strict_read_only_gated(paths.clone(), clock()).unwrap()
            }),
            0,
            "the gated strict open trusts the stamp"
        );
    }

    #[cfg(unix)]
    #[test]
    fn invalidating_removes_the_stamp_and_suppresses_the_close_restamp() {
        let (_tmp, paths) = make_paths();
        seed_stamp(&paths);
        let stamp = stamp_path(&paths.ledger_db);
        let mut store = LedgerStore::open(paths.clone()).unwrap();
        store
            .run_write_tx(
                || 1_795_700_100,
                |tx, _| {
                    tx.execute(TOUCH, []).unwrap();
                    Ok(())
                },
            )
            .unwrap();
        store.invalidate_quick_check_stamp();
        assert!(!stamp.exists(), "invalidate must remove the stamp");
        drop(store);
        assert!(
            !stamp.exists(),
            "a suspect handle must not re-stamp on close"
        );
        assert_eq!(
            checks_during(|| LedgerStore::open(paths.clone()).unwrap()),
            1
        );

        let mut slot = Some(LedgerStore::open(paths.clone()).unwrap());
        assert!(stamp.exists());
        discard_suspect_ledger(&mut slot);
        assert!(slot.is_none());
        assert!(
            !stamp.exists(),
            "a discarded suspect ledger leaves no stamp"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_handle_never_removes_the_stamp() {
        let (_tmp, paths) = make_paths();
        seed_stamp(&paths);
        let before = project_snapshot(&paths);
        let mut store = LedgerStore::open_with_mode(paths.clone(), true).unwrap();
        store.invalidate_quick_check_stamp();
        drop(store);
        assert_eq!(project_snapshot(&paths), before);
    }

    #[cfg(unix)]
    #[test]
    fn a_commit_by_another_connection_during_the_session_suppresses_the_restamp() {
        let (_tmp, paths) = make_paths();
        seed_stamp(&paths);
        let before = fs::read(stamp_path(&paths.ledger_db)).unwrap();
        let mut store = LedgerStore::open(paths.clone()).unwrap();
        store
            .run_write_tx(
                || 1_795_700_100,
                |tx, _| {
                    tx.execute(TOUCH, []).unwrap();
                    Ok(())
                },
            )
            .unwrap();
        foreign_commit(&paths);
        drop(store);
        assert_eq!(
            fs::read(stamp_path(&paths.ledger_db)).unwrap(),
            before,
            "a session that saw another writer must not vouch for the result"
        );
        assert_eq!(
            checks_during(|| LedgerStore::open(paths.clone()).unwrap()),
            1
        );
    }

    #[cfg(not(unix))]
    #[test]
    fn non_unix_always_runs_quick_check_and_never_creates_stamp() {
        let (_tmp, paths) = make_paths();
        assert_eq!(
            checks_during(|| LedgerStore::open(paths.clone()).unwrap()),
            1
        );
        assert!(!stamp_path(&paths.ledger_db).exists());
        assert_eq!(
            checks_during(|| LedgerStore::open(paths.clone()).unwrap()),
            1
        );
        assert_eq!(
            checks_during(|| {
                LedgerStore::open_strict_read_only_gated_until(paths.clone(), None).unwrap()
            }),
            1
        );
        assert!(!stamp_path(&paths.ledger_db).exists());
    }

    #[test]
    fn the_trust_rule_needs_an_exact_mark_a_settled_probe_and_a_fresh_check() {
        let db = FileMark {
            len: 4096,
            mtime_ns: 1_000,
            ctime_ns: 1_200,
            dev: 7,
            ino: 9,
        };
        let mark = LedgerMark { db, wal: None };
        let stamp = Stamp {
            v: STAMP_VERSION,
            verified_at: 50_000,
            probe_ns: 1_201,
            db,
            wal: None,
        };
        assert!(stamp.trusts(&mark, 50_000));
        assert!(stamp.trusts(&mark, 50_000 + STAMP_MAX_AGE_SECS));
        assert!(!stamp.trusts(&mark, 50_001 + STAMP_MAX_AGE_SECS));
        assert!(!stamp.trusts(&mark, 49_999), "clock moved backwards");

        let grown = FileMark { len: 8192, ..db };
        assert!(!stamp.trusts(
            &LedgerMark {
                db: grown,
                wal: None
            },
            50_000
        ));
        let replaced = FileMark { ino: 10, ..db };
        assert!(!stamp.trusts(
            &LedgerMark {
                db: replaced,
                wal: None
            },
            50_000
        ));
        let with_wal = LedgerMark { db, wal: Some(db) };
        assert!(!stamp.trusts(&with_wal, 50_000));

        // A probe that is not newer than every timestamp cannot rule out a same-tick write.
        let racy = Stamp {
            probe_ns: 1_200,
            ..stamp
        };
        assert!(!racy.trusts(&mark, 50_000));
        let racy_wal = Stamp {
            wal: Some(FileMark {
                ctime_ns: 1_300,
                ..db
            }),
            ..stamp
        };
        let wal_mark = LedgerMark {
            db,
            wal: racy_wal.wal,
        };
        assert!(!racy_wal.trusts(&wal_mark, 50_000));
        assert!(!Stamp { v: 2, ..stamp }.trusts(&mark, 50_000));
    }

    #[test]
    fn the_ledger_keeps_synchronous_full() {
        let (_tmp, paths) = make_paths();
        let store = LedgerStore::open(paths).unwrap();
        let level: i64 = store
            .conn
            .pragma_query_value(None, "synchronous", |r| r.get(0))
            .unwrap();
        assert_eq!(level, 2, "engram.db must stay synchronous = FULL");
    }

    fn corrupt_last_page(db: &Path) {
        let len = fs::metadata(db).unwrap().len();
        assert!(
            len >= 8192,
            "expected multi-page ledger db, got {len} bytes"
        );
        let offset = len - 4096;
        let mut f = fs::OpenOptions::new().write(true).open(db).unwrap();
        f.seek(SeekFrom::Start(offset)).unwrap();
        f.write_all(&[0xFFu8; 4096]).unwrap();
        f.flush().unwrap();
    }

    #[test]
    fn close_does_not_certify_raw_db_corruption_while_writable_handle_is_open() {
        // Case 1: handle opens cleanly, raw DB page is corrupted on disk before close.
        let (_tmp, paths) = make_paths();
        drop(LedgerStore::open(paths.clone()).unwrap());
        #[cfg(unix)]
        assert!(stamp_path(&paths.ledger_db).is_file());
        let store = LedgerStore::open(paths.clone()).unwrap();
        corrupt_last_page(&paths.ledger_db);
        drop(store);

        let ro_err = LedgerStore::open_strict_read_only_gated_until(paths.clone(), None)
            .err()
            .expect("gated strict read-only reopen must detect corruption");
        assert_eq!(ro_err.code, crate::contract::ErrorCode::Corrupt);
        assert!(
            !stamp_path(&paths.ledger_db).exists(),
            "close must invalidate stamp instead of certifying corrupted files"
        );
        let rw_err = LedgerStore::open(paths.clone())
            .err()
            .expect("gated writable reopen must detect corruption");
        assert_eq!(rw_err.code, crate::contract::ErrorCode::Corrupt);

        // Case 2: handle commits a write, then raw DB page is corrupted before close.
        let (_tmp2, paths2) = make_paths();
        drop(LedgerStore::open(paths2.clone()).unwrap());
        #[cfg(unix)]
        assert!(stamp_path(&paths2.ledger_db).is_file());
        let mut writer = LedgerStore::open(paths2.clone()).unwrap();
        writer
            .run_write_tx(
                || 1_795_700_100,
                |tx, _| {
                    tx.execute(TOUCH, []).unwrap();
                    Ok(())
                },
            )
            .unwrap();
        corrupt_last_page(&paths2.ledger_db);
        drop(writer);

        let ro_err2 = LedgerStore::open_strict_read_only_gated_until(paths2.clone(), None)
            .err()
            .expect("gated strict read-only reopen after writer corruption must fail");
        assert_eq!(ro_err2.code, crate::contract::ErrorCode::Corrupt);
        assert!(
            !stamp_path(&paths2.ledger_db).exists(),
            "writer close must invalidate stamp when close quick_check detects corruption"
        );
    }

    #[cfg(unix)]
    #[test]
    fn close_verify_does_not_stamp_db_mutated_during_quick_check() {
        let (_tmp, paths) = make_paths();
        let db = paths.ledger_db.clone();
        seed_stamp(&paths);
        // Simulate a write that invalidated the previous stamp.
        remove_stamp(&db);
        let mut session = QuickCheckSession {
            db: db.clone(),
            writable: true,
            verified_at: Some(now_secs()),
            opened_version: Some(1),
            closing_version: Some(1),
            close_deadline: None,
            pre_verify_handled: false,
            suspect: false,
        };
        session.restore_and_verify_with(&db, None, |db_path, wait, limit| {
            let outcome = restore_sidecars_and_quick_check(db_path, wait, limit);
            assert_eq!(outcome, RestoreVerifyOutcome::Verified);
            // Concurrent writer/corruption alters db AFTER quick_check read its snapshot.
            corrupt_last_page(db_path);
            outcome
        });
        drop(session);
        assert!(
            !stamp_path(&db).exists(),
            "TOCTOU race: stamp must NOT certify bytes modified during close quick_check"
        );
    }

    #[cfg(unix)]
    #[test]
    fn close_verify_removes_stale_stamp_before_drop_under_lock() {
        let (_tmp, paths) = make_paths();
        let db = paths.ledger_db.clone();
        seed_stamp(&paths);
        assert!(stamp_path(&db).exists(), "seed stamp must exist");
        let mut session = QuickCheckSession {
            db: db.clone(),
            writable: true,
            verified_at: Some(now_secs().saturating_add(10)),
            opened_version: Some(1),
            closing_version: Some(1),
            close_deadline: None,
            pre_verify_handled: false,
            suspect: false,
        };
        session.restore_and_verify_with(&db, None, |_, _, _| RestoreVerifyOutcome::Unverified);
        // Must already be removed while close lock is held, NOT deferred until Drop.
        assert!(
            !stamp_path(&db).exists(),
            "failed close verify must remove stale stamp immediately under lock before Drop"
        );
        drop(session);
    }
}
