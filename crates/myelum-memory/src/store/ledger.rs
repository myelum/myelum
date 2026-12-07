//! Authoritative ledger store (`engram.db`): verified open, clock-in-tx write runner,
//! commit, rollback, snapshot header reads, and online backup.

use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::contract::{CommitArgs, DomainError, EffectiveBudget, ErrorCode, RollbackArgs};
use crate::core::ledger::{hash_commit_request, hash_rollback_request};
use crate::store::cache::is_sqlite_busy;
use crate::store::commit_v16::CommitPolicy;
use crate::store::ledger_sets::blob_to_hash;
pub use crate::store::ledger_tx::{
    enforce_storage_cap, lookup_request_receipt, preflight_envelope, save_request_receipt,
    verify_receipt_fits,
};
use crate::store::ledger_tx::{execute_commit_tx, execute_rollback_tx};
use crate::store::migrations::{
    configure_ledger_connection, configure_ledger_readonly, online_backup_ledger,
};
use crate::store::quick_check_stamp::{QuickCheckPolicy, QuickCheckSession};
pub(crate) use crate::store::sidecars::{
    SidecarCloseLockOutcome, SidecarConnection, acquire_sidecar_close_shared_until,
    acquire_strict_ledger_close_lock, bounded_busy_timeout, ensure_sidecar_close_lock,
    explain_missing_sidecars, has_missing_sidecars, keep_sidecars,
};
use crate::store::{
    MaintenanceLockGuard, ProjectPaths, is_sqlite_disk_full, map_sqlite_read_err, path_fs_identity,
    verify_db_and_sidecars, verify_private_path,
};

/// Metadata for one snapshot row loaded from `snapshots`.
#[derive(Debug, Clone)]
pub struct SnapshotHeader {
    pub hash: [u8; 32],
    pub seq: i64,
    pub parent: Option<[u8; 32]>,
    pub restored_from: Option<[u8; 32]>,
    pub at: i64,
    pub actor: String,
    pub message: String,
    pub active_memory_set: [u8; 32],
    pub archived_memory_set: [u8; 32],
    pub ticket_set: [u8; 32],
    pub edge_set: [u8; 32],
    pub changes_digest: [u8; 32],
}

/// Verified handle to one project's authoritative `engram.db` ledger.
pub struct LedgerStore {
    pub(crate) conn: SidecarConnection,
    pub(crate) paths: ProjectPaths,
    pub(crate) project_id: String,
    pub(crate) root_fs_identity: String,
    /// Operator channel (D4) for the commit rules; false until the app grants it.
    operator: bool,
    /// Optional monotonic deadline bounding write retries and close lock waits.
    write_deadline: Option<Instant>,
    // Drop order: `conn` closes + restores sidecars under `.close.lock`, then `quick_check`
    // verifies and re-stamps the closed files, then `_lock` releases.
    pub(crate) quick_check: QuickCheckSession,
    _lock: MaintenanceLockGuard,
}

impl LedgerStore {
    /// Opens an existing `engram.db` in read-write mode (verifying header/integrity BEFORE any PRAGMA writes).
    pub fn open(paths: ProjectPaths) -> Result<Self, DomainError> {
        Self::open_with_mode(paths, false)
    }

    /// Deadline-bounded writable open: bounds SQLite busy_timeout, write retries, and close lock waits.
    pub fn open_writable_until(
        paths: ProjectPaths,
        deadline: Instant,
    ) -> Result<Self, DomainError> {
        Self::open_inner(paths, false, false, Some(deadline), QuickCheckPolicy::Gated)
    }

    /// Coordinated read-only open (`impact --blast`): fences missing-sidecar verification and
    /// SQLite WAL/SHM establishment under `engram.db.close.lock` (`LOCK_SH`, `INV-3e66e624`).
    pub fn open_strict_read_only(paths: ProjectPaths) -> Result<Self, DomainError> {
        Self::open_inner(paths, true, true, None, QuickCheckPolicy::Forced)
    }

    /// Deadline-bounded variant of [`Self::open_strict_read_only`]: returns `Busy` if
    /// `engram.db.close.lock` remains exclusively contended past `deadline`.
    pub fn open_strict_read_only_until(
        paths: ProjectPaths,
        deadline: Option<Instant>,
    ) -> Result<Self, DomainError> {
        Self::open_inner(paths, true, true, deadline, QuickCheckPolicy::Forced)
    }

    /// Opens an existing `engram.db`, checking permissions, sidecars, maintenance lock, header,
    /// `PRAGMA quick_check`, root registration, and project identity (`ARCHITECTURE.md:171`).
    pub fn open_with_mode(paths: ProjectPaths, read_only: bool) -> Result<Self, DomainError> {
        Self::open_inner(paths, read_only, false, None, QuickCheckPolicy::Gated)
    }

    pub(crate) fn open_inner(
        paths: ProjectPaths,
        read_only: bool,
        require_existing_sidecars: bool,
        close_deadline: Option<Instant>,
        policy: QuickCheckPolicy,
    ) -> Result<Self, DomainError> {
        if let Some(limit) = close_deadline
            && Instant::now() >= limit
        {
            return Err(DomainError::new(
                ErrorCode::Busy,
                "ledger open deadline exceeded",
            ));
        }
        verify_private_path(&paths.project_dir, true)?;
        if !require_existing_sidecars {
            verify_db_and_sidecars(&paths.ledger_db)?;
        }
        let lock = MaintenanceLockGuard::acquire_shared(&paths.maintenance_lock, read_only)?;
        let _close_lock = require_existing_sidecars
            .then(|| acquire_strict_ledger_close_lock(&paths.ledger_db, close_deadline))
            .transpose()?;
        let rw_deadline = (!read_only).then_some(close_deadline).flatten();
        let conn = SidecarConnection::open_with_mode_until(
            &paths.ledger_db,
            read_only,
            rw_deadline,
            "failed opening engram.db",
        )?;
        // Set in-memory busy_timeout BEFORE verification so concurrent checkpoints do not look corrupt.
        conn.busy_timeout(bounded_busy_timeout(close_deadline))
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed setting busy_timeout"))?;
        // Verify header, user_version, FTS5, migrations, and quick_check BEFORE setting WAL mode.
        let quick_check =
            QuickCheckSession::open(&conn, &paths.ledger_db, read_only, policy, rw_deadline)
                .map_err(|e| explain_missing_sidecars(e, read_only, &paths.ledger_db))?;
        if read_only {
            configure_ledger_readonly(&conn)?;
        } else {
            configure_ledger_connection(&conn)?;
        }
        if close_deadline.is_some() {
            let _ = conn.busy_timeout(bounded_busy_timeout(close_deadline));
        }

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

        Ok(Self {
            conn,
            paths,
            project_id,
            root_fs_identity: current_fs_id,
            operator: false,
            write_deadline: rw_deadline,
            quick_check,
            _lock: lock,
        })
    }

    /// Sets whether later writes come from the operator channel (D4). Only the app calls this,
    /// from its launch capabilities.
    pub(crate) fn set_operator(&mut self, operator: bool) {
        self.operator = operator;
    }

    /// Registered filesystem identity for this bound root (`unix:<dev>:<ino>` on Unix).
    #[must_use]
    pub fn root_fs_identity(&self) -> &str {
        &self.root_fs_identity
    }

    /// Project UUID string.
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// Project filesystem paths.
    #[must_use]
    pub fn paths(&self) -> &ProjectPaths {
        &self.paths
    }

    /// Reads the current HEAD snapshot lowercase SHA-256 hex digest.
    pub fn head_hash(&self) -> Result<String, DomainError> {
        let head = load_head_snapshot_tx(&self.conn)?;
        Ok(hex::encode(head.hash))
    }

    /// Checks whether a request ID already committed and returns its stored receipt if matching.
    pub fn probe_committed_receipt(
        &self,
        request_id: &str,
        expected_digest: &[u8; 32],
        budget: EffectiveBudget,
    ) -> Result<Option<String>, DomainError> {
        let Some(receipt) = lookup_request_receipt(&self.conn, request_id, expected_digest)? else {
            return Ok(None);
        };
        Ok(Some(verify_receipt_fits(&receipt, budget)?))
    }

    /// Executes an idempotent write transaction with up to 3 bounded jittered retries strictly
    /// within a 1 s monotonic deadline, sampling `clock_fn()` AFTER `BEGIN IMMEDIATE` acquires the lock.
    pub(crate) fn run_write_tx<T, F, C>(&mut self, clock_fn: C, body: F) -> Result<T, DomainError>
    where
        C: Fn() -> i64,
        F: FnMut(&Transaction<'_>, i64) -> Result<T, DomainError>,
    {
        self.run_write_tx_mode(true, clock_fn, body)
    }

    fn run_write_tx_mode<T, F, C>(
        &mut self,
        commit_tx: bool,
        clock_fn: C,
        mut body: F,
    ) -> Result<T, DomainError>
    where
        C: Fn() -> i64,
        F: FnMut(&Transaction<'_>, i64) -> Result<T, DomainError>,
    {
        let tx_limit = Instant::now() + Duration::from_secs(1);
        let deadline = self.write_deadline.map_or(tx_limit, |d| tx_limit.min(d));
        let base_backoffs_ms = [15u64, 40, 80];
        let mut attempt = 0usize;
        let res = loop {
            let now = Instant::now();
            if now >= deadline {
                break Err(DomainError::new(
                    ErrorCode::DeadlineExceeded,
                    "ledger writer retry deadline exceeded",
                ));
            }
            let rem_ms = u64::try_from((deadline - now).as_millis()).unwrap_or(1);
            let _ = self
                .conn
                .busy_timeout(Duration::from_millis(rem_ms.clamp(1, 250)));
            match self.try_one_write_tx(commit_tx, &clock_fn, &mut body) {
                Ok(val) => break Ok(val),
                Err(err) if err.code == ErrorCode::Busy && attempt < base_backoffs_ms.len() => {
                    sleep_jittered_until(base_backoffs_ms[attempt], deadline)?;
                    attempt += 1;
                }
                Err(err) => break Err(err),
            }
        };
        let _ = self
            .conn
            .busy_timeout(bounded_busy_timeout(self.write_deadline));
        res
    }

    fn try_one_write_tx<T, F, C>(
        &mut self,
        commit_tx: bool,
        clock_fn: &C,
        body: &mut F,
    ) -> Result<T, DomainError>
    where
        C: Fn() -> i64,
        F: FnMut(&Transaction<'_>, i64) -> Result<T, DomainError>,
    {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_write_err)?;
        let locked_now = clock_fn();
        let val = body(&tx, locked_now)?;
        if commit_tx {
            tx.commit().map_err(map_sqlite_write_err)?;
        } else {
            tx.rollback().map_err(map_sqlite_write_err)?;
        }
        Ok(val)
    }

    /// Atomic `commit` sampling UTC time inside `BEGIN IMMEDIATE` (`ARCHITECTURE.md:55, 115`).
    pub fn commit(
        &mut self,
        args: &CommitArgs,
        clock_fn: &dyn Fn() -> i64,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let actor = args.actor.as_deref().unwrap_or("agent").to_owned();
        let req_digest = hash_commit_request(args, &actor);
        let project_id = self.project_id.clone();
        let ledger_path = self.paths.ledger_db.clone();
        let policy = CommitPolicy {
            operator: self.operator,
        };
        self.run_write_tx_mode(!args.dry_run, clock_fn, |tx, now_secs| {
            execute_commit_tx(
                tx,
                args,
                &actor,
                &req_digest,
                &project_id,
                &ledger_path,
                now_secs,
                budget,
                policy,
            )
        })
    }

    /// Appends a rollback snapshot copying `target`'s four set IDs, advances the lease epoch,
    /// clears live claims, and emits one `rollback` activity event (`ARCHITECTURE.md:103, 113`).
    pub fn rollback(
        &mut self,
        args: &RollbackArgs,
        clock_fn: &dyn Fn() -> i64,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let actor = args.actor.as_deref().unwrap_or("agent").to_owned();
        let req_digest = hash_rollback_request(args, &actor);
        let project_id = self.project_id.clone();
        let ledger_path = self.paths.ledger_db.clone();
        let target_hash = decode_hex_hash(&args.target)?;
        let policy = CommitPolicy {
            operator: self.operator,
        };
        self.run_write_tx(clock_fn, |tx, now_secs| {
            execute_rollback_tx(
                tx,
                args,
                &actor,
                &req_digest,
                &project_id,
                &ledger_path,
                &target_hash,
                now_secs,
                budget,
                policy,
            )
        })
    }

    /// Operator `backup`: consistent SQLite online backup of `engram.db` only.
    pub fn backup(&self, dest: &Path) -> Result<(), DomainError> {
        online_backup_ledger(&self.conn, dest)
    }
}

/// Loads HEAD snapshot header (`ORDER BY seq DESC LIMIT 1`).
pub fn load_head_snapshot_tx(conn: &Connection) -> Result<SnapshotHeader, DomainError> {
    conn.query_row(
        "SELECT hash, seq, parent, restored_from, at, actor, message,
                active_memory_set, archived_memory_set, ticket_set, edge_set, changes_digest
         FROM snapshots ORDER BY seq DESC LIMIT 1",
        [],
        decode_snapshot_header_row,
    )
    .map_err(|e| map_sqlite_read_err(&e, "ledger contains no snapshots"))?
}

/// Loads one snapshot header by 32-byte hash.
pub fn load_snapshot_by_hash_tx(
    conn: &Connection,
    hash: &[u8; 32],
) -> Result<Option<SnapshotHeader>, DomainError> {
    conn.query_row(
        "SELECT hash, seq, parent, restored_from, at, actor, message,
                active_memory_set, archived_memory_set, ticket_set, edge_set, changes_digest
         FROM snapshots WHERE hash = ?1",
        params![hash.as_slice()],
        decode_snapshot_header_row,
    )
    .optional()
    .map_err(|e| map_sqlite_read_err(&e, "failed reading snapshot"))?
    .transpose()
}

/// Decodes one row from `snapshots` into a `SnapshotHeader`.
pub fn decode_snapshot_header_row(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<SnapshotHeader, DomainError>> {
    let hash_b: Vec<u8> = r.get(0)?;
    let seq: i64 = r.get(1)?;
    let parent_b: Option<Vec<u8>> = r.get(2)?;
    let restored_b: Option<Vec<u8>> = r.get(3)?;
    let at: i64 = r.get(4)?;
    let actor: String = r.get(5)?;
    let message: String = r.get(6)?;
    let active_b: Vec<u8> = r.get(7)?;
    let archived_b: Vec<u8> = r.get(8)?;
    let ticket_b: Vec<u8> = r.get(9)?;
    let edge_b: Vec<u8> = r.get(10)?;
    let changes_b: Vec<u8> = r.get(11)?;

    Ok((|| {
        Ok(SnapshotHeader {
            hash: blob_to_hash(&hash_b)?,
            seq,
            parent: parent_b.as_deref().map(blob_to_hash).transpose()?,
            restored_from: restored_b.as_deref().map(blob_to_hash).transpose()?,
            at,
            actor,
            message,
            active_memory_set: blob_to_hash(&active_b)?,
            archived_memory_set: blob_to_hash(&archived_b)?,
            ticket_set: blob_to_hash(&ticket_b)?,
            edge_set: blob_to_hash(&edge_b)?,
            changes_digest: blob_to_hash(&changes_b)?,
        })
    })())
}

/// Reads the current global lease epoch.
pub fn load_current_epoch_tx(conn: &Connection) -> Result<i64, DomainError> {
    conn.query_row(
        "SELECT current_epoch FROM lease_state WHERE singleton = 1",
        [],
        |r| r.get(0),
    )
    .map_err(|e| map_sqlite_read_err(&e, "missing lease_state row"))
}

/// Decodes a validated 64-hex string into `[u8; 32]`.
pub fn decode_hex_hash(hex_str: &str) -> Result<[u8; 32], DomainError> {
    let raw = hex::decode(hex_str)
        .map_err(|_| DomainError::new(ErrorCode::InvalidInput, "invalid hex digest"))?;
    blob_to_hash(&raw)
}

fn map_sqlite_write_err(err: rusqlite::Error) -> DomainError {
    if is_sqlite_busy(&err) {
        DomainError::new(ErrorCode::Busy, "ledger writer busy")
    } else if is_sqlite_disk_full(&err) {
        DomainError::new(ErrorCode::DiskFull, "storage exhausted during ledger write")
    } else {
        DomainError::new(ErrorCode::IoError, "ledger write failed")
    }
}

fn sleep_jittered_until(base_ms: u64, deadline: Instant) -> Result<(), DomainError> {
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
