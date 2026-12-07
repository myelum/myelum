//! Read queries over `claim_heads` and `activity_events` (`claims` and `activity` ops).

use rusqlite::{Connection, TransactionBehavior, params};

use crate::contract::{
    ActivityArgs, ActivityData, ActivityEventItem, ClaimListItem, ClaimsArgs, ClaimsData,
    CursorPayload, DomainError, EffectiveBudget, EnvelopeOk, ErrorCode, ErrorDetails, LeaseMode,
    WIRE_VERSION, decode_cursor, encode_envelope_if_fits, encode_envelope_with_lf,
    format_utc_timestamp, parse_nonneg_decimal_id, retry_hint, validate_limit,
};
use crate::core::activity::{ClaimActivityCounts, LiveClaimRow, compute_claim_state};
use crate::store::ledger::{LedgerStore, load_current_epoch_tx};
use crate::store::ledger_read::{digest_filter, pack_paged_list};

impl LedgerStore {
    /// Lists current-epoch live/stale claims sorted by story ID (`ARCHITECTURE.md:51, 109`).
    pub fn claims(
        &mut self,
        args: &ClaimsArgs,
        now_secs: i64,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let limit = validate_limit(args.limit)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting claims read tx"))?;
        let epoch = load_current_epoch_tx(&tx)?;
        let effective_state = if args.active_only {
            Some(crate::contract::ClaimState::Active)
        } else {
            args.state
        };
        let state_label = effective_state.map_or("", |s| match s {
            crate::contract::ClaimState::Active => "active",
            crate::contract::ClaimState::Stale => "stale",
        });
        let filter_hash = digest_filter(&[args.story.as_deref().unwrap_or(""), state_label]);
        let after_story = validate_claims_cursor(args.cursor.as_deref(), &filter_hash, epoch)?;
        let (pairs, stale_count) = collect_filtered_claims(
            &tx,
            epoch,
            args.story.as_deref(),
            effective_state,
            after_story.as_deref(),
            now_secs,
        )?;
        let observed_at = format_utc_timestamp(now_secs);
        pack_paged_list(
            pairs,
            limit,
            budget,
            |key| CursorPayload {
                v: 1,
                op: "claims".to_owned(),
                filter_hash: filter_hash.clone(),
                snapshot: None,
                as_of: None,
                incarnation: None,
                generation: None,
                epoch: Some(epoch),
                key: key.to_owned(),
            },
            |items, next_cursor| ClaimsData {
                observed_at: observed_at.clone(),
                items,
                next_cursor,
                stale_count,
            },
        )
    }

    /// Reads ascending committed transitions from `activity_events` (`ARCHITECTURE.md:52, 111`).
    pub fn activity(
        &mut self,
        args: &ActivityArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let limit = validate_limit(args.limit)?;
        let after_id = match &args.after_event_id {
            Some(s) => parse_nonneg_decimal_id(s, "afterEventId")?,
            None => 0,
        };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting activity tx"))?;
        let fetch_limit = i64::try_from(limit + 1).unwrap_or(101);
        let events = load_activity_events_tx(&tx, after_id, args.story.as_deref(), fetch_limit)?;

        let more_beyond_limit = events.len() > limit;
        let capped: Vec<ActivityEventItem> = events.into_iter().take(limit).collect();
        if capped.is_empty() {
            let env = EnvelopeOk {
                v: WIRE_VERSION,
                ok: true,
                data: ActivityData {
                    items: Vec::new(),
                    next_after: after_id.to_string(),
                    has_more: false,
                },
                truncated: false,
            };
            if let Some(encoded) = encode_envelope_if_fits(&env, budget)
                .map_err(|_| DomainError::new(ErrorCode::InternalError, "activity encode failed"))?
            {
                return Ok(encoded);
            }
            return Err(DomainError::new(
                ErrorCode::BudgetTooSmall,
                "empty activity envelope exceeds budget",
            ));
        }

        let total = capped.len();
        for take in (1..=total).rev() {
            let has_more = more_beyond_limit || take < total;
            let slice = capped[..take].to_vec();
            let next_after = slice[take - 1].event_id.clone();
            let env = EnvelopeOk {
                v: WIRE_VERSION,
                ok: true,
                data: ActivityData {
                    items: slice,
                    next_after,
                    has_more,
                },
                truncated: has_more,
            };
            if let Some(encoded) = encode_envelope_if_fits(&env, budget)
                .map_err(|_| DomainError::new(ErrorCode::InternalError, "activity encode failed"))?
            {
                return Ok(encoded);
            }
        }

        let single_env = EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            data: ActivityData {
                items: vec![capped[0].clone()],
                next_after: capped[0].event_id.clone(),
                has_more: more_beyond_limit || total > 1,
            },
            truncated: more_beyond_limit || total > 1,
        };
        let (_, meas) = encode_envelope_with_lf(&single_env)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "activity encode failed"))?;
        let needed = retry_hint(meas);
        Err(DomainError::new(
            ErrorCode::BudgetTooSmall,
            "next activity event exceeds budget",
        )
        .with_details(ErrorDetails {
            needed_tokens: Some(needed.tokens),
            needed_bytes: Some(needed.bytes),
            ..ErrorDetails::default()
        }))
    }
}

fn validate_claims_cursor(
    cursor: Option<&str>,
    filter_hash: &str,
    epoch: i64,
) -> Result<Option<String>, DomainError> {
    let Some(tok) = cursor else {
        return Ok(None);
    };
    let parsed = decode_cursor(tok)
        .map_err(|_| DomainError::new(ErrorCode::StaleCursor, "invalid claims cursor"))?;
    if parsed.op != "claims" || parsed.filter_hash != filter_hash || parsed.epoch != Some(epoch) {
        return Err(DomainError::new(
            ErrorCode::StaleCursor,
            "claims cursor stale or mismatched with current epoch/filters",
        ));
    }
    Ok(Some(parsed.key))
}

fn collect_filtered_claims(
    conn: &Connection,
    epoch: i64,
    story_filter: Option<&str>,
    state_filter: Option<crate::contract::ClaimState>,
    after_story: Option<&str>,
    now_secs: i64,
) -> Result<(Vec<(String, ClaimListItem)>, u64), DomainError> {
    let mut stmt = conn
        .prepare(
            "SELECT epoch, story, claim_id, run, turn, session, harness, model, worktree,
                    lease_mode, last_heartbeat_at, expires_at, beat_seq, last_beat_model
             FROM claim_heads WHERE epoch = ?1 ORDER BY story ASC",
        )
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "failed preparing claims query"))?;
    let rows = stmt
        .query_map(params![epoch], decode_claim_row)
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "failed running claims query"))?;
    let mut pairs = Vec::new();
    let mut stale_count = 0u64;
    for row in rows {
        let c =
            row.map_err(|e| crate::store::map_sqlite_read_err(&e, "claims row decode failed"))??;
        if story_filter.is_some_and(|st| c.story != st) {
            continue;
        }
        let state = compute_claim_state(c.expires_at, now_secs);
        if state == crate::contract::ClaimState::Stale {
            stale_count = stale_count.saturating_add(1);
        }
        if state_filter.is_some_and(|want| state != want) {
            continue;
        }
        if after_story.is_some_and(|ak| c.story.as_str() <= ak) {
            continue;
        }
        let key = c.story.clone();
        pairs.push((
            key,
            ClaimListItem {
                story: c.story,
                claim_id: c.claim_id.to_string(),
                session: c.session,
                harness: c.harness,
                model: c.model,
                worktree: c.worktree,
                state,
                expires_at: format_utc_timestamp(c.expires_at),
            },
        ));
    }
    Ok((pairs, stale_count))
}

fn load_activity_events_tx(
    conn: &Connection,
    after_id: i64,
    story_filter: Option<&str>,
    fetch_limit: i64,
) -> Result<Vec<ActivityEventItem>, DomainError> {
    let sql = if story_filter.is_some() {
        "SELECT event_id, kind, at, snapshot, story, epoch, claim_id, run, turn, session, harness, model, worktree, expires_at, last_heartbeat_at, beat_count
         FROM activity_events WHERE event_id > ?1 AND story = ?2 ORDER BY event_id ASC LIMIT ?3"
    } else {
        "SELECT event_id, kind, at, snapshot, story, epoch, claim_id, run, turn, session, harness, model, worktree, expires_at, last_heartbeat_at, beat_count
         FROM activity_events WHERE event_id > ?1 ORDER BY event_id ASC LIMIT ?2"
    };
    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "failed preparing activity query"))?;
    let rows = if let Some(st) = story_filter {
        stmt.query_map(params![after_id, st, fetch_limit], decode_activity_row)
    } else {
        stmt.query_map(params![after_id, fetch_limit], decode_activity_row)
    }
    .map_err(|e| crate::store::map_sqlite_read_err(&e, "failed running activity query"))?;

    let mut items = Vec::new();
    for row in rows {
        items.push(
            row.map_err(|e| crate::store::map_sqlite_read_err(&e, "activity decode failed"))?,
        );
    }
    Ok(items)
}

fn decode_activity_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ActivityEventItem> {
    let event_id: i64 = r.get(0)?;
    let kind: String = r.get(1)?;
    let at: i64 = r.get(2)?;
    let snapshot: Vec<u8> = r.get(3)?;
    let story: Option<String> = r.get(4)?;
    let epoch: i64 = r.get(5)?;
    let claim_id: Option<i64> = r.get(6)?;
    let run: Option<String> = r.get(7)?;
    let turn: Option<String> = r.get(8)?;
    let session: Option<String> = r.get(9)?;
    let harness: Option<String> = r.get(10)?;
    let model: Option<String> = r.get(11)?;
    let worktree: Option<String> = r.get(12)?;
    let expires_at: Option<i64> = r.get(13)?;
    let last_heartbeat_at: Option<i64> = r.get(14)?;
    let beat_count: Option<i64> = r.get(15)?;
    Ok(ActivityEventItem {
        event_id: event_id.to_string(),
        kind,
        at: format_utc_timestamp(at),
        snapshot: hex::encode(snapshot),
        story,
        epoch: epoch.to_string(),
        claim_id: claim_id.map(|v| v.to_string()),
        run,
        turn,
        session,
        harness,
        model,
        worktree,
        expires_at: expires_at.map(format_utc_timestamp),
        last_heartbeat_at: last_heartbeat_at.map(format_utc_timestamp),
        beat_count: beat_count.and_then(|v| u64::try_from(v).ok()),
    })
}

/// Aggregates lifetime claim transition counts from `activity_events` for `engram status`.
pub fn load_claim_activity_counts_tx(
    conn: &Connection,
) -> Result<ClaimActivityCounts, DomainError> {
    let mut stmt = conn
        .prepare(
            "SELECT kind, COUNT(*) FROM activity_events
             WHERE kind IN ('claimed', 'released', 'revoked', 'expired')
             GROUP BY kind",
        )
        .map_err(|e| {
            crate::store::map_sqlite_read_err(&e, "failed preparing claim health query")
        })?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "failed running claim health query"))?;
    let mut counts = ClaimActivityCounts::default();
    for row in rows {
        let (kind, n) =
            row.map_err(|e| crate::store::map_sqlite_read_err(&e, "claim health decode failed"))?;
        let count = u64::try_from(n).unwrap_or(0);
        match kind.as_str() {
            "claimed" => counts.claimed = count,
            "released" => counts.released = count,
            "revoked" => counts.revoked = count,
            "expired" => counts.expired = count,
            _ => {}
        }
    }
    Ok(counts)
}

/// Decodes one row from `claim_heads` into a `LiveClaimRow`.
pub(crate) fn decode_claim_row(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<LiveClaimRow, DomainError>> {
    let epoch: i64 = r.get(0)?;
    let story: String = r.get(1)?;
    let claim_id: i64 = r.get(2)?;
    let run: String = r.get(3)?;
    let turn: String = r.get(4)?;
    let session: String = r.get(5)?;
    let harness: String = r.get(6)?;
    let model: String = r.get(7)?;
    let worktree: String = r.get(8)?;
    let mode_s: String = r.get(9)?;
    let last_hb: i64 = r.get(10)?;
    let expires_at: i64 = r.get(11)?;
    let beat_seq: i64 = r.get(12)?;
    let last_beat_model: Option<String> = r.get(13)?;
    Ok((|| {
        Ok(LiveClaimRow {
            epoch,
            story,
            claim_id,
            run,
            turn,
            session,
            harness,
            model,
            worktree,
            lease_mode: LeaseMode::parse_str(&mode_s)?,
            last_heartbeat_at: last_hb,
            expires_at,
            beat_seq: u64::try_from(beat_seq).unwrap_or(0),
            last_beat_model,
        })
    })())
}
