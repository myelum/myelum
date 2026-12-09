//! Authoritative ledger store (`engram.db`): verified open, clock-in-tx write runner,
//! commit, rollback, snapshot header reads, and online backup.

use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::contract::{CommitArgs, DomainError, EffectiveBudget, ErrorCode, RollbackArgs};
use crate::core::ledger::{hash_commit_request, hash_rollback_request};
use crate::store::commit_v16::CommitPolicy;
use crate::store::ledger_sets::blob_to_hash;
pub use crate::store::ledger_tx::{
    enforce_storage_cap, lookup_request_receipt, preflight_envelope, save_request_receipt,
    verify_receipt_fits,
};
use crate::store::ledger_tx::{execute_commit_tx, execute_rollback_tx};
use crate::store::migrations::online_backup_ledger;
use crate::store::quick_check_stamp::{QuickCheckPolicy, QuickCheckSession};
pub(crate) use crate::store::sidecars::{
    SidecarCloseLockOutcome, SidecarConnection, WritableCloseOutcome,
    acquire_sidecar_close_shared_until, acquire_strict_ledger_close_lock, bounded_busy_timeout,
    ensure_sidecar_close_lock, has_missing_sidecars, keep_sidecars,
};
use crate::store::sqlite_deadline::{
    DeadlineProgressGuard, MutDeadlineProgressGuard, map_sqlite_write_err, sleep_jittered_until,
    verify_and_configure_ledger_open,
};
use crate::store::{
    MaintenanceLockGuard, ProjectPaths, map_sqlite_read_err, verify_db_and_sidecars,
    verify_private_path,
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
    // Drop order: `conn` closes cleanly (or leaks `lock` alongside on extreme fallback),
    // then `quick_check` verifies/re-stamps, then `lock` releases.
    pub(crate) quick_check: QuickCheckSession,
    pub(crate) lock: Option<MaintenanceLockGuard>,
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
        let mut conn = SidecarConnection::open_with_mode_until(
            &paths.ledger_db,
            read_only,
            rw_deadline,
            "failed opening engram.db",
        )?;
        let (quick_check, project_id, current_fs_id) = match verify_and_configure_ledger_open(
            &conn,
            &paths,
            read_only,
            policy,
            close_deadline,
            rw_deadline,
        ) {
            Ok(v) => v,
            Err(err) => {
                if conn.close_now() == WritableCloseOutcome::LeakedConnection {
                    std::mem::forget(lock);
                }
                return Err(err);
            }
        };

        Ok(Self {
            conn,
            paths,
            project_id,
            root_fs_identity: current_fs_id,
            operator: false,
            write_deadline: rw_deadline,
            quick_check,
            lock: Some(lock),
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
        let _progress = DeadlineProgressGuard::install(&self.conn, self.write_deadline);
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
        let _progress = DeadlineProgressGuard::install(&self.conn, self.write_deadline);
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
            match self.try_one_write_tx(commit_tx, deadline, &clock_fn, &mut body) {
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
        deadline: Instant,
        clock_fn: &C,
        body: &mut F,
    ) -> Result<T, DomainError>
    where
        C: Fn() -> i64,
        F: FnMut(&Transaction<'_>, i64) -> Result<T, DomainError>,
    {
        let mut guarded = MutDeadlineProgressGuard::install(&mut self.conn, Some(deadline));
        let tx = guarded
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

impl Drop for LedgerStore {
    fn drop(&mut self) {
        self.quick_check.note_close(&self.conn);
        let outcome = if self.quick_check.needs_close_verify() {
            let qc = &mut self.quick_check;
            self.conn.close_now_with_restore(|db, limit| {
                qc.restore_and_verify_under_lock(db, limit);
            })
        } else {
            self.conn.close_now()
        };
        if outcome == WritableCloseOutcome::LeakedConnection {
            self.quick_check.suspect = true;
            if let Some(lock) = self.lock.take() {
                std::mem::forget(lock);
            }
        }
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
    let sets: [Vec<u8>; 5] = [r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?];
    Ok((|| {
        Ok(SnapshotHeader {
            hash: blob_to_hash(&hash_b)?,
            seq,
            parent: parent_b.as_deref().map(blob_to_hash).transpose()?,
            restored_from: restored_b.as_deref().map(blob_to_hash).transpose()?,
            at,
            actor,
            message,
            active_memory_set: blob_to_hash(&sets[0])?,
            archived_memory_set: blob_to_hash(&sets[1])?,
            ticket_set: blob_to_hash(&sets[2])?,
            edge_set: blob_to_hash(&sets[3])?,
            changes_digest: blob_to_hash(&sets[4])?,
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

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "deadline progress-handler regression tests"
)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::mpsc;
    use std::thread;

    use crate::store::{build_project_paths, compute_project_key, compute_root_id};

    fn make_paths() -> (tempfile::TempDir, ProjectPaths) {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        let root_canon = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &root_canon),
            compute_root_id(&root_canon),
            root_canon,
        );
        LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
        (tmp, paths)
    }

    #[test]
    fn open_writable_until_interrupts_slow_recursive_cte_within_deadline() {
        let (_tmp, paths) = make_paths();
        let (tx_done, rx_done) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            // Loaded CI runners can spend most of a short deadline inside the open itself.
            let deadline = Instant::now() + Duration::from_millis(250);
            let mut store = LedgerStore::open_writable_until(paths, deadline).unwrap();
            let started = Instant::now();
            let res = store.run_write_tx(
                || 1_795_700_100,
                |tx, _| {
                    tx.query_row(
                        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt) \
                         SELECT count(*) FROM cnt",
                        [],
                        |r| r.get::<_, i64>(0),
                    )
                    .map_err(|e| crate::store::map_sqlite_read_err(&e, "slow cte failed"))
                },
            );
            let _ = tx_done.send((res, started.elapsed()));
        });

        let (res, elapsed) = rx_done
            .recv_timeout(Duration::from_millis(1500))
            .expect("slow SQLite recursive CTE hung past deadline without progress interruption");
        worker.join().unwrap();

        let err = res.expect_err("infinite recursive CTE must fail with timeout/busy error");
        assert!(
            matches!(err.code, ErrorCode::DeadlineExceeded | ErrorCode::Busy),
            "expected DeadlineExceeded or Busy, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1000),
            "slow CTE interruption exceeded deadline budget: {elapsed:?}"
        );
    }
}
