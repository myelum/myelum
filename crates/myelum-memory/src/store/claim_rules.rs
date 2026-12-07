//! OP3: claim eligibility rules and lease_lost explanations.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::contract::{
    DomainError, ErrorCode, ErrorDetails, StoryStatus, TicketKind, format_utc_timestamp,
};
use crate::store::activity_store::{delete_claim_head_tx, load_claim_head_tx};
use crate::store::ledger::load_snapshot_by_hash_tx;
use crate::store::ledger_sets::{IdSetKind, blob_to_hash, load_id_set_map, load_ticket_rev};

/// Checks that a story exists at HEAD and is claimable (story kind, not done, not blocked).
pub(crate) fn verify_story_claimable_at_head(
    conn: &Connection,
    head: &crate::store::ledger::SnapshotHeader,
    story_id: &str,
) -> Result<(), DomainError> {
    let (ticket_map, _) = load_id_set_map(conn, IdSetKind::Ticket, &head.ticket_set)?;
    let rev = ticket_map
        .get(story_id)
        .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "story does not exist at HEAD"))?;
    let t = load_ticket_rev(conn, rev)?.record;
    if t.kind != TicketKind::Story {
        return Err(DomainError::new(
            ErrorCode::InvalidTransition,
            "target ticket is an epic, not a claimable story",
        )
        .with_transition("kind=epic", Vec::new(), None));
    }
    if t.status == Some(StoryStatus::Done) {
        return Err(
            DomainError::new(ErrorCode::InvalidTransition, "done story cannot be claimed")
                .with_transition(
                    "status=done",
                    Vec::new(),
                    Some("reopen the story to todo first"),
                ),
        );
    }
    let blocked: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM blocked_stories WHERE ticket_set = ?1 AND edge_set = ?2 AND story = ?3",
            params![
                head.ticket_set.as_slice(),
                head.edge_set.as_slice(),
                story_id
            ],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "failed checking blocked status"))?;
    if blocked.is_some() {
        return Err(DomainError::new(
            ErrorCode::InvalidTransition,
            "story is blocked by unsatisfied prerequisites",
        )
        .with_transition(
            "blocked by prerequisites",
            Vec::new(),
            Some(&format!("engram ticket show {story_id}")),
        ));
    }
    Ok(())
}

/// Revokes any remaining live claims whose stories became archived, done, or blocked after commit.
pub fn revoke_ineligible_claims_tx(
    tx: &Transaction<'_>,
    epoch: i64,
    snap_hash: &[u8; 32],
    now_secs: i64,
    tickets: &BTreeMap<String, crate::core::tickets::TicketRecord>,
    blocked_stories: &BTreeSet<String>,
) -> Result<u32, DomainError> {
    let mut to_revoke = Vec::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT story, claim_id, run, turn, session, harness, model, worktree, last_heartbeat_at, beat_seq
                 FROM claim_heads WHERE epoch = ?1",
            )
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed scanning claims"))?;
        let rows = stmt
            .query_map(params![epoch], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                ))
            })
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed querying claims"))?;
        for row in rows {
            let item =
                row.map_err(|_| DomainError::new(ErrorCode::IoError, "claim decode failed"))?;
            let eligible = tickets.get(&item.0).is_some_and(|t| {
                t.kind == TicketKind::Story
                    && t.status != Some(StoryStatus::Done)
                    && !blocked_stories.contains(&item.0)
            });
            if !eligible {
                to_revoke.push(item);
            }
        }
    }
    let revoked_count = u32::try_from(to_revoke.len()).unwrap_or(u32::MAX);
    for (story, claim_id, run, turn, session, harness, model, worktree, last_hb, beat_seq) in
        to_revoke
    {
        tx.execute(
            "INSERT INTO activity_events (
                kind, at, snapshot, story, epoch, claim_id, run, turn, session, harness, model, worktree, last_heartbeat_at, beat_count
             ) VALUES ('revoked', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                now_secs,
                snap_hash.as_slice(),
                story,
                epoch,
                claim_id,
                run,
                turn,
                session,
                harness,
                model,
                worktree,
                last_hb,
                beat_seq,
            ],
        )
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed recording revoked event"))?;
        delete_claim_head_tx(tx, epoch, &story)?;
    }
    Ok(revoked_count)
}

/// Adds lease-end details (`endedBy`, `endedAt`, `revokeReason`, `holder`, `hint`) to a
/// `lease_lost` error; other codes pass through unchanged. Best-effort: if the explanation
/// queries fail, the original error is returned so code and exit stay as in 1.5.
pub(crate) fn explain_lease_lost_tx(
    tx: &Transaction<'_>,
    epoch: i64,
    story: &str,
    claim_id: i64,
    run: &str,
    err: DomainError,
) -> DomainError {
    if err.code != ErrorCode::LeaseLost {
        return err;
    }
    match lease_lost_details_tx(tx, epoch, story, claim_id, run) {
        Ok(details) => err.with_details(details),
        Err(_) => err,
    }
}

/// Classifies how the fence's lease ended: a live head row means superseded (different
/// fence or run) or expired; otherwise the newest terminal event for the fence decides.
fn lease_lost_details_tx(
    tx: &Transaction<'_>,
    epoch: i64,
    story: &str,
    claim_id: i64,
    run: &str,
) -> Result<ErrorDetails, DomainError> {
    // Story ids are ≤ 64 ASCII bytes, so the hint stays under the 200-byte detail cap.
    let mut details = ErrorDetails {
        hint: Some(format!(
            "take a new claim: engram claim --story {story} (new run, beatSeq restarts at 1)"
        )),
        ..ErrorDetails::default()
    };
    if let Some(row) = load_claim_head_tx(tx, epoch, story)? {
        if row.claim_id != claim_id || row.run != run {
            details.ended_by = Some("superseded".to_owned());
            details.holder = Some(format!("{}:{}", row.harness, row.session));
        } else {
            // A matching live fence only produces lease_lost through expiry.
            details.ended_by = Some("expired".to_owned());
            details.ended_at = Some(format_utc_timestamp(row.expires_at));
        }
        return Ok(details);
    }
    let event: Option<(String, i64, Option<i64>, Vec<u8>)> = tx
        .query_row(
            "SELECT kind, at, expires_at, snapshot FROM activity_events
             WHERE claim_id = ?1 AND story = ?2 AND kind IN ('released', 'expired', 'revoked')
             ORDER BY event_id DESC LIMIT 1",
            params![claim_id, story],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "failed reading lease end event"))?;
    let Some((kind, at, expires_at, snapshot)) = event else {
        details.ended_by = Some("unknown".to_owned());
        return Ok(details);
    };
    // An expired event is logged at takeover; the lease itself ended at expires_at.
    let ended_at = if kind == "expired" {
        expires_at.unwrap_or(at)
    } else {
        at
    };
    details.ended_at = Some(format_utc_timestamp(ended_at));
    if kind == "revoked" {
        let snap_hash = blob_to_hash(&snapshot)?;
        let (reason, done_hint) = revoke_reason_tx(tx, story, &snap_hash)?;
        details.revoke_reason = Some(reason.to_owned());
        if let Some(hint) = done_hint {
            details.hint = Some(hint.to_owned());
        }
    }
    details.ended_by = Some(kind);
    Ok(details)
}

/// Classifies a revoked fence against the revoke event's own snapshot (not today's HEAD):
/// done story, blocked story, or operator action. Returns the reason and, for `story_done`,
/// the replacement reopen hint.
fn revoke_reason_tx(
    tx: &Transaction<'_>,
    story: &str,
    snapshot: &[u8; 32],
) -> Result<(&'static str, Option<&'static str>), DomainError> {
    let snap = load_snapshot_by_hash_tx(tx, snapshot)?
        .ok_or_else(|| DomainError::new(ErrorCode::Corrupt, "revoke event snapshot missing"))?;
    let (ticket_map, _) = load_id_set_map(tx, IdSetKind::Ticket, &snap.ticket_set)?;
    if let Some(rev) = ticket_map.get(story)
        && load_ticket_rev(tx, rev)?.record.status == Some(StoryStatus::Done)
    {
        return Ok((
            "story_done",
            Some("story is done; reopen it before claiming"),
        ));
    }
    let blocked: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM blocked_stories WHERE ticket_set = ?1 AND edge_set = ?2 AND story = ?3",
            params![snap.ticket_set.as_slice(), snap.edge_set.as_slice(), story],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "failed checking blocked status"))?;
    if blocked.is_some() {
        return Ok(("story_blocked", None));
    }
    Ok(("operator", None))
}
