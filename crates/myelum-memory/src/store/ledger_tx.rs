//! Atomic ledger write transactions (`commit` and `rollback`) and snapshot row insertion.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::contract::{
    CommitArgs, CommitData, DomainError, EffectiveBudget, EnvelopeMeasurement, EnvelopeOk,
    ErrorCode, ErrorDetails, ReleaseClaimSpec, RollbackArgs, RollbackData, WIRE_VERSION,
    encode_envelope_if_fits, encode_envelope_with_lf, retry_hint,
};
use crate::core::activity::validate_fenced_release;
use crate::core::ledger::{SnapshotPreimage, hash_changes, hash_snapshot};
use crate::store::activity_store::{delete_claim_head_tx, load_claim_head_tx};
use crate::store::claim_rules::{explain_lease_lost_tx, revoke_ineligible_claims_tx};
/// Write channel passed to [`execute_commit_tx`]; re-exported for app-level commits (capture).
pub(crate) use crate::store::commit_v16::CommitPolicy;
use crate::store::commit_v16::{enforce_rollback_confirmed_policy, enforce_rollback_pin_policy};
use crate::store::handoff_store::resolve_completed_story_handoffs_tx;
use crate::store::ledger::{
    SnapshotHeader, load_current_epoch_tx, load_head_snapshot_tx, load_snapshot_by_hash_tx,
};
use crate::store::ledger_commit::apply_commit_changes;
use crate::store::ledger_init::sidecar_path;
use crate::store::{
    DEFAULT_LEDGER_STORAGE_CAP_BYTES, STORAGE_CAP_WAL_RESERVE_BYTES, file_size_or_zero,
    map_sqlite_stmt_err,
};

fn check_expected_head_tx(
    tx: &Transaction<'_>,
    expect_head: &str,
    conflict_msg: &str,
) -> Result<(SnapshotHeader, String), DomainError> {
    let head = load_head_snapshot_tx(tx)?;
    let head_hex = hex::encode(head.hash);
    if head_hex != expect_head {
        return Err(
            DomainError::new(ErrorCode::Conflict, conflict_msg).with_details(ErrorDetails {
                current_head: Some(head_hex),
                ..ErrorDetails::default()
            }),
        );
    }
    Ok((head, head_hex))
}

/// Runs the atomic 5-step `commit` transaction (replay, CAS + lease check, CoW apply,
/// lease updates, receipt preflight and persistence).
#[expect(
    clippy::too_many_arguments,
    reason = "single atomic commit transaction helper taking transaction inputs"
)]
pub(crate) fn execute_commit_tx(
    tx: &Transaction<'_>,
    args: &CommitArgs,
    actor: &str,
    req_digest: &[u8; 32],
    project_id: &str,
    ledger_path: &Path,
    now_secs: i64,
    budget: EffectiveBudget,
    policy: CommitPolicy,
) -> Result<String, DomainError> {
    if !args.dry_run
        && let Some(replayed) = lookup_request_receipt(tx, &args.request_id, req_digest)?
    {
        return verify_receipt_fits(&replayed, budget);
    }
    enforce_storage_cap(tx, ledger_path)?;

    let (head, head_hex) =
        check_expected_head_tx(tx, &args.expect_head, "Read HEAD and reapply the change.")?;
    let epoch = load_current_epoch_tx(tx)?;
    if let Some(rc) = &args.release_claim {
        let claim_id: i64 = rc.claim_id.parse().unwrap_or(0);
        let live = load_claim_head_tx(tx, epoch, &rc.story)?;
        validate_fenced_release(live.as_ref(), claim_id, &rc.run, now_secs)
            .map_err(|e| explain_lease_lost_tx(tx, epoch, &rc.story, claim_id, &rc.run, e))?;
    }

    let mut applied = apply_commit_changes(tx, &head, &args.changes, now_secs, policy)?;
    let changes_digest = hash_changes(&args.changes);
    let next_seq = head.seq.saturating_add(1);
    let snap_hash = hash_snapshot(&SnapshotPreimage {
        project_id: project_id.to_owned(),
        seq: next_seq,
        parent: Some(head.hash),
        restored_from: None,
        active_memory_set: applied.active_root,
        archived_memory_set: applied.archived_root,
        ticket_set: applied.ticket_root,
        edge_set: applied.edge_root,
        changes_digest,
        message: args.message.clone(),
        actor: actor.to_owned(),
        at: now_secs,
    });
    insert_snapshot_row(
        tx,
        &snap_hash,
        next_seq,
        Some(&head.hash),
        None,
        now_secs,
        actor,
        &args.message,
        (
            &applied.active_root,
            &applied.archived_root,
            &applied.ticket_root,
            &applied.edge_root,
        ),
        &changes_digest,
    )?;
    let released_event_id =
        finalize_commit_side_effects_tx(tx, args, epoch, &snap_hash, now_secs, &mut applied)?;

    let receipt_data = CommitData {
        snapshot: hex::encode(snap_hash),
        parent: head_hex,
        released_event_id: (!args.dry_run)
            .then(|| released_event_id.map(|id| id.to_string()))
            .flatten(),
        dry_run: args.dry_run,
        applied: applied.applied,
    };
    let encoded = preflight_envelope(&receipt_data, budget)?;
    if !args.dry_run {
        save_request_receipt(
            tx,
            &args.request_id,
            req_digest,
            "commit",
            Some(&snap_hash),
            released_event_id,
            &encoded,
            now_secs,
        )?;
    }
    Ok(encoded)
}

fn finalize_commit_side_effects_tx(
    tx: &Transaction<'_>,
    args: &CommitArgs,
    epoch: i64,
    snap_hash: &[u8; 32],
    now_secs: i64,
    applied: &mut crate::store::ledger_commit::AppliedCommit,
) -> Result<Option<i64>, DomainError> {
    tx.execute(
        "INSERT INTO activity_events (kind, at, snapshot, epoch) VALUES ('snapshot', ?1, ?2, ?3)",
        params![now_secs, snap_hash.as_slice(), epoch],
    )
    .map_err(|e| crate::store::map_sqlite_stmt_err(&e, "failed appending snapshot event"))?;

    let released_event_id = match &args.release_claim {
        Some(rc) => release_claim_in_commit_tx(tx, rc, epoch, snap_hash, now_secs)?,
        None => None,
    };
    if released_event_id.is_some() {
        applied.applied.claims_released = 1;
    }
    applied.applied.claims_revoked = revoke_ineligible_claims_tx(
        tx,
        epoch,
        snap_hash,
        now_secs,
        &applied.tickets,
        &applied.blocked_stories,
    )?;
    applied.applied.handoffs_resolved =
        resolve_completed_story_handoffs_tx(tx, epoch, now_secs, &applied.tickets)?;
    Ok(released_event_id)
}

/// Runs the atomic `rollback` transaction: appends a child copying `target`'s 4 set roots,
/// advances `current_epoch`, clears live `claim_heads`, and logs one `rollback` event.
#[expect(
    clippy::too_many_arguments,
    reason = "single atomic rollback transaction helper taking transaction inputs"
)]
pub(crate) fn execute_rollback_tx(
    tx: &Transaction<'_>,
    args: &RollbackArgs,
    actor: &str,
    req_digest: &[u8; 32],
    project_id: &str,
    ledger_path: &Path,
    target_hash: &[u8; 32],
    now_secs: i64,
    budget: EffectiveBudget,
    policy: CommitPolicy,
) -> Result<String, DomainError> {
    if let Some(replayed) = lookup_request_receipt(tx, &args.request_id, req_digest)? {
        return verify_receipt_fits(&replayed, budget);
    }
    enforce_storage_cap(tx, ledger_path)?;

    let (head, head_hex) =
        check_expected_head_tx(tx, &args.expect_head, "Read HEAD and reapply rollback.")?;
    let target = load_snapshot_by_hash_tx(tx, target_hash)?.ok_or_else(|| {
        DomainError::new(ErrorCode::NotFound, "rollback target snapshot not found")
    })?;
    enforce_rollback_pin_policy(tx, &head, &target, policy)?;
    enforce_rollback_confirmed_policy(tx, &head, &target, policy)?;

    let changes_digest = hash_changes(&[]);
    let next_seq = head.seq.saturating_add(1);
    let message = format!("rollback to {}", &args.target[..12]);
    let snap_hash = hash_snapshot(&SnapshotPreimage {
        project_id: project_id.to_owned(),
        seq: next_seq,
        parent: Some(head.hash),
        restored_from: Some(target.hash),
        active_memory_set: target.active_memory_set,
        archived_memory_set: target.archived_memory_set,
        ticket_set: target.ticket_set,
        edge_set: target.edge_set,
        changes_digest,
        message: message.clone(),
        actor: actor.to_owned(),
        at: now_secs,
    });
    insert_snapshot_row(
        tx,
        &snap_hash,
        next_seq,
        Some(&head.hash),
        Some(&target.hash),
        now_secs,
        actor,
        &message,
        (
            &target.active_memory_set,
            &target.archived_memory_set,
            &target.ticket_set,
            &target.edge_set,
        ),
        &changes_digest,
    )?;

    let new_epoch = load_current_epoch_tx(tx)?.saturating_add(1);
    tx.execute(
        "UPDATE lease_state SET current_epoch = ?1 WHERE singleton = 1",
        params![new_epoch],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed bumping lease epoch"))?;
    tx.execute("DELETE FROM claim_heads", [])
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed clearing claim_heads"))?;
    tx.execute(
        "INSERT INTO activity_events (kind, at, snapshot, epoch) VALUES ('rollback', ?1, ?2, ?3)",
        params![now_secs, snap_hash.as_slice(), new_epoch],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed recording rollback event"))?;

    let data = RollbackData {
        snapshot: hex::encode(snap_hash),
        parent: head_hex,
        restored_from: args.target.clone(),
    };
    let encoded = preflight_envelope(&data, budget)?;
    save_request_receipt(
        tx,
        &args.request_id,
        req_digest,
        "rollback",
        Some(&snap_hash),
        None,
        &encoded,
        now_secs,
    )?;
    Ok(encoded)
}

fn release_claim_in_commit_tx(
    tx: &Transaction<'_>,
    rc: &ReleaseClaimSpec,
    epoch: i64,
    snap_hash: &[u8; 32],
    now_secs: i64,
) -> Result<Option<i64>, DomainError> {
    let claim_id: i64 = rc.claim_id.parse().unwrap_or(0);
    let Some(row) = load_claim_head_tx(tx, epoch, &rc.story)? else {
        return Ok(None);
    };
    tx.execute(
        "INSERT INTO activity_events (
            kind, at, snapshot, story, epoch, claim_id, run, turn, session, harness, model, worktree, last_heartbeat_at, beat_count
         ) VALUES ('released', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            now_secs,
            snap_hash.as_slice(),
            rc.story,
            epoch,
            claim_id,
            row.run,
            row.turn,
            row.session,
            row.harness,
            row.model,
            row.worktree,
            row.last_heartbeat_at,
            i64::try_from(row.beat_seq).unwrap_or(i64::MAX),
        ],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed appending released event"))?;
    let event_id = tx.last_insert_rowid();
    delete_claim_head_tx(tx, epoch, &rc.story)?;
    Ok(Some(event_id))
}

/// Inserts one immutable row into `snapshots`.
#[expect(
    clippy::too_many_arguments,
    reason = "single INSERT statement binding all columns of snapshots table"
)]
pub(crate) fn insert_snapshot_row(
    tx: &Transaction<'_>,
    snap_hash: &[u8; 32],
    seq: i64,
    parent: Option<&[u8; 32]>,
    restored_from: Option<&[u8; 32]>,
    at: i64,
    actor: &str,
    message: &str,
    sets: (&[u8; 32], &[u8; 32], &[u8; 32], &[u8; 32]),
    changes_digest: &[u8; 32],
) -> Result<(), DomainError> {
    tx.execute(
        "INSERT INTO snapshots (
            hash, seq, parent, restored_from, at, actor, message,
            active_memory_set, archived_memory_set, ticket_set, edge_set, changes_digest
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            snap_hash.as_slice(),
            seq,
            parent.map(|h| h.as_slice()),
            restored_from.map(|h| h.as_slice()),
            at,
            actor,
            message,
            sets.0.as_slice(),
            sets.1.as_slice(),
            sets.2.as_slice(),
            sets.3.as_slice(),
            changes_digest.as_slice(),
        ],
    )
    .map_err(|e| map_sqlite_stmt_err(&e, "failed inserting snapshot"))?;
    Ok(())
}

/// Checks `requests` table for an existing idempotency receipt. A `request_id` consumed by a
/// `policy` change lives only in `activity_events` (no receipt), so it is also rejected here to
/// keep one ID from naming two different mutations (`ARCHITECTURE.md:170`).
pub fn lookup_request_receipt(
    conn: &Connection,
    request_id: &str,
    expected_digest: &[u8; 32],
) -> Result<Option<String>, DomainError> {
    let existing: Option<(Vec<u8>, String)> = conn
        .query_row(
            "SELECT request_digest, receipt_json FROM requests WHERE request_id = ?1",
            params![request_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed reading requests receipt"))?;
    let Some((stored_digest, receipt_json)) = existing else {
        let policy_used: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM activity_events WHERE kind = 'policy' AND request_id = ?1",
                params![request_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| {
                DomainError::new(ErrorCode::IoError, "failed reading policy activity event")
            })?;
        if policy_used.is_some() {
            return Err(DomainError::new(
                ErrorCode::IdempotencyMismatch,
                "requestId was already used with a different mutation payload",
            ));
        }
        return Ok(None);
    };
    if stored_digest.as_slice() != expected_digest.as_slice() {
        return Err(DomainError::new(
            ErrorCode::IdempotencyMismatch,
            "requestId was already used with a different mutation payload",
        ));
    }
    Ok(Some(receipt_json))
}

/// Persists a durable mutation receipt inside the same transaction.
#[expect(
    clippy::too_many_arguments,
    reason = "durable receipt row binds all 7 columns of requests table atomically"
)]
pub fn save_request_receipt(
    tx: &Transaction<'_>,
    request_id: &str,
    request_digest: &[u8; 32],
    op: &str,
    result_snapshot: Option<&[u8; 32]>,
    released_event_id: Option<i64>,
    receipt_json: &str,
    created_at: i64,
) -> Result<(), DomainError> {
    tx.execute(
        "INSERT INTO requests (
            request_id, request_digest, op, result_snapshot, released_event_id, receipt_json, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            request_id,
            request_digest.as_slice(),
            op,
            result_snapshot.map(|h| h.as_slice()),
            released_event_id,
            receipt_json,
            created_at,
        ],
    )
    .map_err(|e| map_sqlite_stmt_err(&e, "failed persisting request receipt"))?;
    Ok(())
}

/// Preflights a mutation receipt envelope against the caller's budget before commit.
pub fn preflight_envelope<T: serde::Serialize>(
    data: &T,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    let env = EnvelopeOk {
        v: WIRE_VERSION,
        ok: true,
        data,
        truncated: false,
    };
    if let Some(encoded) = encode_envelope_if_fits(&env, budget)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "receipt encoding failed"))?
    {
        return Ok(encoded);
    }
    let (_, meas) = encode_envelope_with_lf(&env)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "receipt encoding failed"))?;
    let needed = retry_hint(meas);
    Err(
        DomainError::new(ErrorCode::BudgetTooSmall, "mutation receipt exceeds budget")
            .with_details(ErrorDetails {
                needed_tokens: Some(needed.tokens),
                needed_bytes: Some(needed.bytes),
                ..ErrorDetails::default()
            }),
    )
}

/// Verifies a replayed receipt fits the caller's current budget without mutating state.
pub fn verify_receipt_fits(receipt: &str, budget: EffectiveBudget) -> Result<String, DomainError> {
    let bytes = receipt.len();
    if bytes <= budget.bytes && bytes <= budget.tokens {
        return Ok(receipt.to_owned());
    }
    let tokens = crate::contract::count_tokens(receipt);
    if tokens > budget.tokens || bytes > budget.bytes {
        let needed = retry_hint(EnvelopeMeasurement { tokens, bytes });
        return Err(
            DomainError::new(ErrorCode::BudgetTooSmall, "replayed receipt exceeds budget")
                .with_details(ErrorDetails {
                    needed_tokens: Some(needed.tokens),
                    needed_bytes: Some(needed.bytes),
                    ..ErrorDetails::default()
                }),
        );
    }
    Ok(receipt.to_owned())
}

/// Enforces the local ledger storage ceiling with WAL headroom (`ARCHITECTURE.md:174`).
pub fn enforce_storage_cap(conn: &Connection, ledger_db: &Path) -> Result<(), DomainError> {
    let cap: i64 = conn
        .query_row(
            "SELECT storage_cap_bytes FROM project WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "missing project storage cap"))?;
    let cap_u64 = u64::try_from(cap).unwrap_or(DEFAULT_LEDGER_STORAGE_CAP_BYTES);
    let wal_path = sidecar_path(ledger_db, "-wal");
    let used = file_size_or_zero(ledger_db).saturating_add(file_size_or_zero(&wal_path));
    if used.saturating_add(STORAGE_CAP_WAL_RESERVE_BYTES) > cap_u64 {
        return Err(DomainError::new(
            ErrorCode::DiskFull,
            "ledger reached configured storage ceiling; history is never pruned automatically",
        ));
    }
    Ok(())
}
