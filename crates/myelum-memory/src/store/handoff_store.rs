//! Structured session handoff persistence, epoch-scoped reads, and auto-resolution on completion.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::contract::{
    CursorPayload, DEFAULT_HANDOFF_LIMIT, DomainError, EffectiveBudget, ErrorCode, HandoffArgs,
    HandoffCheck, HandoffData, HandoffItem, HandoffSaveArgs, HandoffSaveData, HandoffTier,
    StoryStatus, TrackedFileRef, format_utc_timestamp, parse_positive_decimal_id,
    validate_handoff_readable_within_server_max, validate_limit_with_default,
};
use crate::core::ledger::hash_handoff_save_request;
use crate::core::tickets::TicketRecord;
pub(crate) use crate::store::handoff_select::load_latest_story_handoff_tx;
use crate::store::handoff_select::select_supersede_target_tx;
pub use crate::store::handoff_select::{
    count_open_handoffs_tx, latest_handoff_at_tx, load_latest_open_handoff_candidate_tx,
};
use crate::store::handoff_v16::{SaveReceiptCtx, apply_auto_tier_tx, receipt_handoff_save_tx};
use crate::store::ledger::{
    LedgerStore, enforce_storage_cap, load_current_epoch_tx, load_head_snapshot_tx,
    lookup_request_receipt, preflight_envelope, verify_receipt_fits,
};
use crate::store::ledger_read::{digest_filter, pack_paged_list};
use crate::store::ledger_sets::{IdSetKind, load_id_set_buckets, lookup_id_in_set_bucket};
use crate::store::{map_sqlite_read_err, map_sqlite_stmt_err};

impl LedgerStore {
    /// Persists a bounded structured session handoff linked to HEAD and current epoch.
    /// When the write is not an idempotency replay, `enrich_baseline` captures live `git_head`
    /// and working-byte hashes for any referenced files missing explicit digests.
    pub fn handoff_save<F>(
        &mut self,
        args: &HandoffSaveArgs,
        clock_fn: &dyn Fn() -> i64,
        budget: EffectiveBudget,
        mut enrich_baseline: F,
    ) -> Result<String, DomainError>
    where
        F: FnMut(&mut HandoffSaveArgs),
    {
        validate_handoff_readable_within_server_max(args)?;
        let req_digest = hash_handoff_save_request(args);
        let ledger_path = self.paths.ledger_db.clone();
        let mut supersedes_id = args
            .supersedes_id
            .as_deref()
            .map(|s| parse_positive_decimal_id(s, "supersedesId"))
            .transpose()?;

        self.run_write_tx(clock_fn, |tx, now_secs| {
            if let Some(replayed) = lookup_request_receipt(tx, &args.request_id, &req_digest)? {
                return verify_receipt_fits(&replayed, budget);
            }
            enforce_storage_cap(tx, &ledger_path)?;
            let mut enriched = args.clone();
            enrich_baseline(&mut enriched);
            validate_handoff_readable_within_server_max(&enriched)?;
            let head = load_head_snapshot_tx(tx)?;
            let epoch = load_current_epoch_tx(tx)?;
            if args.supersede_latest {
                supersedes_id = select_supersede_target_tx(
                    tx,
                    args.story.as_deref(),
                    args.branch.as_deref(),
                    args.session.as_deref(),
                    args.continues_session.as_deref(),
                    args.tier,
                )?;
            }
            let receipt_ctx = SaveReceiptCtx {
                request_id: &args.request_id,
                req_digest: &req_digest,
                head_hash: &head.hash,
                epoch,
                now_secs,
                budget,
            };
            if let Some(encoded) =
                apply_auto_tier_tx(tx, &enriched, &receipt_ctx, &mut supersedes_id)?
            {
                return Ok(encoded);
            }
            verify_handoff_links_tx(
                tx,
                &head.ticket_set,
                epoch,
                enriched.story.as_deref(),
                supersedes_id,
                now_secs,
            )?;

            let handoff_id = insert_handoff_row_tx(
                tx,
                &enriched,
                &head.hash,
                epoch,
                now_secs,
                supersedes_id,
                &req_digest,
            )?;
            append_handoff_activity_tx(tx, args, &head.hash, epoch, now_secs)?;

            let data = HandoffSaveData {
                handoff_id: handoff_id.to_string(),
                snapshot: hex::encode(head.hash),
                epoch: epoch.to_string(),
                created_at: format_utc_timestamp(now_secs),
                superseded_id: supersedes_id.map(|id| id.to_string()),
                skipped: None,
            };
            receipt_handoff_save_tx(tx, &receipt_ctx, &data)
        })
    }

    /// Reads one handoff by ID or lists current-epoch handoffs newest-first with keyset paging.
    pub fn handoff(
        &mut self,
        args: &HandoffArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let limit = validate_limit_with_default(args.limit, DEFAULT_HANDOFF_LIMIT)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting handoff read tx"))?;
        let head = load_head_snapshot_tx(&tx)?;
        let head_hex = hex::encode(head.hash);
        let epoch = load_current_epoch_tx(&tx)?;

        if let Some(id_str) = &args.id {
            let target_id = parse_positive_decimal_id(id_str, "id")?;
            let item = load_single_handoff_tx(&tx, target_id, &head.hash)?
                .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "handoff record not found"))?;
            let data = HandoffData {
                head: head_hex,
                epoch: epoch.to_string(),
                items: vec![item],
                next_cursor: None,
            };
            return preflight_envelope(&data, budget);
        }

        let filter_hash = digest_filter(&[
            args.story.as_deref().unwrap_or(""),
            if args.include_resolved { "all" } else { "open" },
        ]);
        let before_id = validate_handoff_cursor(args.cursor.as_deref(), &filter_hash, epoch)?;
        let pairs = load_epoch_handoffs_tx(&tx, epoch, args, before_id, limit, &head.hash)?;
        let epoch_s = epoch.to_string();
        pack_paged_list(
            pairs,
            limit,
            budget,
            |key| CursorPayload {
                v: 1,
                op: "handoff".to_owned(),
                filter_hash: filter_hash.clone(),
                snapshot: None,
                as_of: None,
                incarnation: None,
                generation: None,
                epoch: Some(epoch),
                key: key.to_owned(),
            },
            |items, next_cursor| HandoffData {
                head: head_hex.clone(),
                epoch: epoch_s.clone(),
                items,
                next_cursor,
            },
        )
    }
}

/// Automatically resolves any open current-epoch handoffs whose story moved to `done` or was archived.
pub fn resolve_completed_story_handoffs_tx(
    tx: &Transaction<'_>,
    epoch: i64,
    now_secs: i64,
    tickets: &BTreeMap<String, TicketRecord>,
) -> Result<u32, DomainError> {
    let mut to_resolve = Vec::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT handoff_id, story FROM handoffs
                 WHERE epoch = ?1 AND resolved_at IS NULL AND story IS NOT NULL",
            )
            .map_err(|e| map_sqlite_read_err(&e, "failed scanning open handoffs"))?;
        let rows = stmt
            .query_map(params![epoch], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| map_sqlite_read_err(&e, "failed querying open handoffs"))?;
        for row in rows {
            let (hid, story) =
                row.map_err(|e| map_sqlite_read_err(&e, "failed decoding open handoff"))?;
            let finished = match tickets.get(&story) {
                None => true,
                Some(t) => t.status == Some(StoryStatus::Done),
            };
            if finished {
                to_resolve.push(hid);
            }
        }
    }
    let mut resolved = 0u32;
    for hid in to_resolve {
        tx.execute(
            "UPDATE handoffs SET resolved_at = ?1 WHERE handoff_id = ?2",
            params![now_secs, hid],
        )
        .map_err(|e| map_sqlite_stmt_err(&e, "failed auto-resolving handoff"))?;
        resolved = resolved.saturating_add(1);
    }
    Ok(resolved)
}

/// Appends the `handoff` activity event for a saved checkpoint.
fn append_handoff_activity_tx(
    tx: &Transaction<'_>,
    args: &HandoffSaveArgs,
    head_hash: &[u8; 32],
    epoch: i64,
    now_secs: i64,
) -> Result<(), DomainError> {
    tx.execute(
        "INSERT INTO activity_events (kind, at, snapshot, story, epoch, session, harness, model)
         VALUES ('handoff', ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            now_secs,
            head_hash.as_slice(),
            args.story,
            epoch,
            args.session,
            args.harness,
            args.model,
        ],
    )
    .map_err(|e| map_sqlite_stmt_err(&e, "failed appending handoff activity event"))?;
    Ok(())
}

fn verify_handoff_links_tx(
    tx: &Transaction<'_>,
    ticket_set: &[u8; 32],
    epoch: i64,
    story: Option<&str>,
    supersedes_id: Option<i64>,
    now_secs: i64,
) -> Result<(), DomainError> {
    if let Some(story_id) = story {
        let buckets = load_id_set_buckets(tx, IdSetKind::Ticket, ticket_set)?;
        if lookup_id_in_set_bucket(tx, IdSetKind::Ticket, &buckets, story_id)?.is_none() {
            return Err(DomainError::new(
                ErrorCode::NotFound,
                "handoff story or epic does not exist at HEAD",
            ));
        }
    }
    if let Some(sup_id) = supersedes_id {
        let updated = tx
            .execute(
                "UPDATE handoffs SET resolved_at = COALESCE(resolved_at, ?1)
                 WHERE handoff_id = ?2 AND epoch = ?3",
                params![now_secs, sup_id, epoch],
            )
            .map_err(|e| map_sqlite_stmt_err(&e, "failed resolving superseded handoff"))?;
        if updated == 0 {
            return Err(DomainError::new(
                ErrorCode::NotFound,
                "superseded handoffId not found in current epoch",
            ));
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "single INSERT binding all columns of the handoffs table"
)]
fn insert_handoff_row_tx(
    tx: &Transaction<'_>,
    args: &HandoffSaveArgs,
    head_hash: &[u8; 32],
    epoch: i64,
    now_secs: i64,
    supersedes_id: Option<i64>,
    req_digest: &[u8; 32],
) -> Result<i64, DomainError> {
    let completed_json = encode_json_vec(&args.completed)?;
    let next_steps_json = encode_json_vec(&args.next_steps)?;
    let touched_files_json = encode_json_vec(&args.touched_files)?;
    let open_questions_json = encode_json_vec(&args.open_questions)?;
    let tracked_files_json = encode_json_any(&args.tracked_files)?;
    let checks_json = encode_json_any(&args.checks)?;
    let token_count = args
        .token_count
        .map(|n| i64::try_from(n).unwrap_or(i64::MAX));

    tx.execute(
        "INSERT INTO handoffs (
            created_at, snapshot, epoch, story, branch, session, model, harness, token_count,
            summary, completed_json, next_steps_json, touched_files_json, open_questions_json,
            verification, notes, git_head, tracked_files_json, checks_json,
            supersedes_id, request_id, request_digest, tier
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)",
        params![
            now_secs,
            head_hash.as_slice(),
            epoch,
            args.story,
            args.branch,
            args.session,
            args.model,
            args.harness,
            token_count,
            args.summary,
            completed_json,
            next_steps_json,
            touched_files_json,
            open_questions_json,
            args.verification,
            args.notes,
            args.git_head,
            tracked_files_json,
            checks_json,
            supersedes_id,
            args.request_id,
            req_digest.as_slice(),
            args.tier.unwrap_or_default().as_str(),
        ],
    )
    .map_err(|e| map_sqlite_stmt_err(&e, "failed inserting handoff row"))?;
    Ok(tx.last_insert_rowid())
}

/// Handoff row projection; column order matches `decode_handoff_row`.
pub(super) const SELECT_HANDOFF_COLS: &str =
    "SELECT handoff_id, created_at, snapshot, epoch, story, branch, session, model, harness,
        token_count, summary, completed_json, next_steps_json, touched_files_json,
        open_questions_json, verification, notes, git_head, tracked_files_json, checks_json,
        supersedes_id, resolved_at, tier
 FROM handoffs";

fn load_single_handoff_tx(
    conn: &Connection,
    handoff_id: i64,
    head_hash: &[u8; 32],
) -> Result<Option<HandoffItem>, DomainError> {
    let sql = format!("{SELECT_HANDOFF_COLS} WHERE handoff_id = ?1");
    conn.query_row(&sql, params![handoff_id], |r| {
        decode_handoff_row(r, head_hash)
    })
    .optional()
    .map_err(|e| map_sqlite_read_err(&e, "failed reading handoff row"))?
    .transpose()
}

fn load_epoch_handoffs_tx(
    conn: &Connection,
    epoch: i64,
    args: &HandoffArgs,
    before_id: Option<i64>,
    limit: usize,
    head_hash: &[u8; 32],
) -> Result<Vec<(String, HandoffItem)>, DomainError> {
    let fetch_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
    let resolved_clause = if args.include_resolved {
        ""
    } else {
        " AND resolved_at IS NULL"
    };
    let cursor_clause = if before_id.is_some() {
        " AND handoff_id < ?3"
    } else {
        ""
    };
    let mut pairs = Vec::new();
    if let Some(story) = args.story.as_deref() {
        let sql = format!(
            "{SELECT_HANDOFF_COLS}
             WHERE epoch = ?1 AND story = ?2{resolved_clause}{cursor_clause}
             ORDER BY handoff_id DESC LIMIT ?4"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| map_sqlite_read_err(&e, "failed preparing story handoff list"))?;
        let rows = stmt
            .query_map(params![epoch, story, before_id, fetch_limit], |r| {
                Ok((r.get::<_, i64>(0)?, decode_handoff_row(r, head_hash)?))
            })
            .map_err(|e| map_sqlite_read_err(&e, "failed querying story handoffs"))?;
        for row in rows {
            let (hid, item_res) =
                row.map_err(|e| map_sqlite_read_err(&e, "failed decoding handoff row"))?;
            pairs.push((hid.to_string(), item_res?));
        }
    } else {
        let before_clause = if before_id.is_some() {
            " AND handoff_id < ?2"
        } else {
            ""
        };
        let sql = format!(
            "{SELECT_HANDOFF_COLS}
             WHERE epoch = ?1{resolved_clause}{before_clause}
             ORDER BY handoff_id DESC LIMIT ?3"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| map_sqlite_read_err(&e, "failed preparing handoff list"))?;
        let rows = stmt
            .query_map(params![epoch, before_id, fetch_limit], |r| {
                Ok((r.get::<_, i64>(0)?, decode_handoff_row(r, head_hash)?))
            })
            .map_err(|e| map_sqlite_read_err(&e, "failed querying handoffs"))?;
        for row in rows {
            let (hid, item_res) =
                row.map_err(|e| map_sqlite_read_err(&e, "failed decoding handoff row"))?;
            pairs.push((hid.to_string(), item_res?));
        }
    }
    Ok(pairs)
}

/// Decodes one `SELECT_HANDOFF_COLS` row, flagging drift against `head_hash`.
pub(super) fn decode_handoff_row(
    r: &rusqlite::Row<'_>,
    head_hash: &[u8; 32],
) -> rusqlite::Result<Result<HandoffItem, DomainError>> {
    let hid: i64 = r.get(0)?;
    let created_at: i64 = r.get(1)?;
    let snap_bytes: Vec<u8> = r.get(2)?;
    let epoch: i64 = r.get(3)?;
    let story: Option<String> = r.get(4)?;
    let branch: Option<String> = r.get(5)?;
    let session: Option<String> = r.get(6)?;
    let model: Option<String> = r.get(7)?;
    let harness: Option<String> = r.get(8)?;
    let token_count: Option<i64> = r.get(9)?;
    let summary: String = r.get(10)?;
    let completed_s: String = r.get(11)?;
    let next_steps_s: String = r.get(12)?;
    let touched_files_s: String = r.get(13)?;
    let open_questions_s: String = r.get(14)?;
    let verification: Option<String> = r.get(15)?;
    let notes: Option<String> = r.get(16)?;
    let git_head: Option<String> = r.get(17)?;
    let tracked_files_s: String = r.get(18)?;
    let checks_s: String = r.get(19)?;
    let supersedes_id: Option<i64> = r.get(20)?;
    let resolved_at: Option<i64> = r.get(21)?;
    let tier_s: String = r.get(22)?;

    Ok((|| {
        let tracked_files: Vec<TrackedFileRef> = decode_json_any(&tracked_files_s)?;
        let checks: Vec<HandoffCheck> = decode_json_any(&checks_s)?;
        Ok(HandoffItem {
            handoff_id: hid.to_string(),
            created_at: format_utc_timestamp(created_at),
            snapshot_drifted: snap_bytes.as_slice() != head_hash.as_slice(),
            snapshot: hex::encode(&snap_bytes),
            epoch: epoch.to_string(),
            story,
            branch,
            session,
            harness,
            model,
            token_count: token_count.and_then(|v| u64::try_from(v).ok()),
            summary,
            completed: decode_json_vec(&completed_s)?,
            next_steps: decode_json_vec(&next_steps_s)?,
            touched_files: decode_json_vec(&touched_files_s)?,
            open_questions: decode_json_vec(&open_questions_s)?,
            verification,
            notes,
            git_head,
            tracked_files,
            checks,
            supersedes_id: supersedes_id.map(|v| v.to_string()),
            resolved_at: resolved_at.map(format_utc_timestamp),
            tier: HandoffTier::parse_str(&tier_s)?,
        })
    })())
}

/// Populates missing `git_head` and auto-hashes any referenced `touched_files` / `checks[].files`
/// not already present in `tracked_files`.
pub fn auto_populate_handoff_baseline<G, H>(
    args: &mut HandoffSaveArgs,
    mut read_git_head: G,
    mut hash_file: H,
) where
    G: FnMut() -> Option<String>,
    H: FnMut(&str) -> Option<TrackedFileRef>,
{
    if args.git_head.is_none() {
        args.git_head = read_git_head();
    }
    let mut seen: BTreeSet<String> = args.tracked_files.iter().map(|f| f.path.clone()).collect();
    let mut candidate_paths = Vec::new();
    for p in &args.touched_files {
        if seen.insert(p.clone()) {
            candidate_paths.push(p.clone());
        }
    }
    for check in &args.checks {
        for p in &check.files {
            if seen.insert(p.clone()) {
                candidate_paths.push(p.clone());
            }
        }
    }
    for path in candidate_paths {
        if args.tracked_files.len() >= crate::contract::MAX_HANDOFF_FILES {
            break;
        }
        if let Some(tracked) = hash_file(&path) {
            args.tracked_files.push(tracked);
        }
    }
}

fn validate_handoff_cursor(
    cursor: Option<&str>,
    filter_hash: &str,
    epoch: i64,
) -> Result<Option<i64>, DomainError> {
    let Some(tok) = cursor else {
        return Ok(None);
    };
    let parsed = crate::contract::decode_cursor(tok)
        .map_err(|_| DomainError::new(ErrorCode::StaleCursor, "invalid handoff cursor"))?;
    if parsed.op != "handoff" || parsed.filter_hash != filter_hash || parsed.epoch != Some(epoch) {
        return Err(DomainError::new(
            ErrorCode::StaleCursor,
            "handoff cursor stale or mismatched with current epoch/filters",
        ));
    }
    let id = parse_positive_decimal_id(&parsed.key, "cursor")
        .map_err(|_| DomainError::new(ErrorCode::StaleCursor, "invalid handoff cursor key"))?;
    Ok(Some(id))
}

fn encode_json_vec(items: &[String]) -> Result<String, DomainError> {
    encode_json_any(items)
}

fn encode_json_any<T: serde::Serialize + ?Sized>(val: &T) -> Result<String, DomainError> {
    serde_json::to_string(val)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "handoff JSON encode failed"))
}

/// Decodes a stored handoff string list; invalid JSON is `corrupt`.
pub(super) fn decode_json_vec(raw: &str) -> Result<Vec<String>, DomainError> {
    decode_json_any(raw)
}

fn decode_json_any<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T, DomainError> {
    serde_json::from_str(raw)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "corrupt handoff list JSON"))
}
