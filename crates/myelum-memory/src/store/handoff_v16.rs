//! AW8a/AW9a: handoff resolve and the tier-auto checkpoint save rule (W7).

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::contract::{
    DomainError, EffectiveBudget, ErrorCode, HandoffResolveArgs, HandoffResolveData,
    HandoffSaveArgs, HandoffSaveData, HandoffTier, format_utc_timestamp,
};
use crate::store::handoff_store::decode_json_vec;
use crate::store::ledger::{
    LedgerStore, enforce_storage_cap, preflight_envelope, save_request_receipt, verify_receipt_fits,
};
use crate::store::{map_sqlite_read_err, map_sqlite_stmt_err};

/// Outcome of the tier-auto rule for a `tier=auto` save (W7).
pub(super) enum AutoSavePlan {
    /// The newest open auto checkpoint of the same scope is unchanged: reuse it, write nothing.
    Unchanged {
        handoff_id: i64,
        created_at: i64,
        snapshot: Vec<u8>,
    },
    /// Resolve this previous open auto checkpoint when inserting the new row.
    Supersede(i64),
    /// No tier action: explicit supersede intent, or no matching open auto checkpoint.
    NoRule,
}

/// Projection of the previous open auto checkpoint inspected by the tier-auto plan.
struct PrevAutoRow {
    handoff_id: i64,
    created_at: i64,
    git_head: Option<String>,
    touched_files_json: String,
    snapshot: Vec<u8>,
}

/// Plans a plain `tier=auto` save against the newest open auto checkpoint of the same
/// (story, branch, session), NULL = NULL. Equal git head and touched-file set (order and
/// duplicates ignored) means `Unchanged`; otherwise the previous auto is superseded.
/// Explicit `supersedesId`/`supersedeLatest` opt out; rich saves never call this.
pub(super) fn plan_auto_save_tx(
    conn: &Connection,
    args: &HandoffSaveArgs,
    epoch: i64,
) -> Result<AutoSavePlan, DomainError> {
    if args.supersede_latest || args.supersedes_id.is_some() {
        return Ok(AutoSavePlan::NoRule);
    }
    let prev: Option<PrevAutoRow> = conn
        .query_row(
            "SELECT handoff_id, created_at, git_head, touched_files_json, snapshot FROM handoffs
             WHERE epoch = ?1 AND resolved_at IS NULL AND tier = 'auto'
               AND story IS ?2 AND branch IS ?3 AND session IS ?4
             ORDER BY handoff_id DESC LIMIT 1",
            params![epoch, args.story, args.branch, args.session],
            |r| {
                Ok(PrevAutoRow {
                    handoff_id: r.get(0)?,
                    created_at: r.get(1)?,
                    git_head: r.get(2)?,
                    touched_files_json: r.get(3)?,
                    snapshot: r.get(4)?,
                })
            },
        )
        .optional()
        .map_err(|e| map_sqlite_read_err(&e, "failed selecting previous open auto handoff"))?;
    let Some(prev) = prev else {
        return Ok(AutoSavePlan::NoRule);
    };
    let prev_files: BTreeSet<String> = decode_json_vec(&prev.touched_files_json)?
        .into_iter()
        .collect();
    let new_files: BTreeSet<String> = args.touched_files.iter().cloned().collect();
    if prev.git_head == args.git_head && prev_files == new_files {
        return Ok(AutoSavePlan::Unchanged {
            handoff_id: prev.handoff_id,
            created_at: prev.created_at,
            snapshot: prev.snapshot,
        });
    }
    Ok(AutoSavePlan::Supersede(prev.handoff_id))
}

/// Immutable per-request context shared by the normal and unchanged-skip save receipt paths.
pub(super) struct SaveReceiptCtx<'a> {
    pub request_id: &'a str,
    pub req_digest: &'a [u8; 32],
    pub head_hash: &'a [u8; 32],
    pub epoch: i64,
    pub now_secs: i64,
    pub budget: EffectiveBudget,
}

/// Encodes a `handoff_save` response and stores its idempotency receipt.
pub(super) fn receipt_handoff_save_tx(
    tx: &Transaction<'_>,
    ctx: &SaveReceiptCtx<'_>,
    data: &HandoffSaveData,
) -> Result<String, DomainError> {
    let encoded = preflight_envelope(data, ctx.budget)?;
    save_request_receipt(
        tx,
        ctx.request_id,
        ctx.req_digest,
        "handoff_save",
        Some(ctx.head_hash),
        None,
        &encoded,
        ctx.now_secs,
    )?;
    Ok(encoded)
}

/// Applies the tier-auto rule (W7): returns the encoded `skipped="unchanged"` response when
/// the save reuses an identical open checkpoint, else records the tier supersede target.
/// Rich saves and explicit supersede intent leave the target untouched.
pub(super) fn apply_auto_tier_tx(
    tx: &Transaction<'_>,
    args: &HandoffSaveArgs,
    ctx: &SaveReceiptCtx<'_>,
    supersedes_id: &mut Option<i64>,
) -> Result<Option<String>, DomainError> {
    if args.tier != Some(HandoffTier::Auto) {
        return Ok(None);
    }
    if args.supersedes_id.is_some() {
        ensure_auto_target_not_rich_tx(tx, *supersedes_id)?;
    }
    match plan_auto_save_tx(tx, args, ctx.epoch)? {
        AutoSavePlan::Unchanged {
            handoff_id,
            created_at,
            snapshot,
        } => {
            let data = HandoffSaveData {
                handoff_id: handoff_id.to_string(),
                snapshot: hex::encode(snapshot),
                epoch: ctx.epoch.to_string(),
                created_at: format_utc_timestamp(created_at),
                superseded_id: None,
                skipped: Some("unchanged".to_owned()),
            };
            Ok(Some(receipt_handoff_save_tx(tx, ctx, &data)?))
        }
        AutoSavePlan::Supersede(id) => {
            *supersedes_id = Some(id);
            Ok(None)
        }
        AutoSavePlan::NoRule => Ok(None),
    }
}

/// An auto checkpoint may not supersede a rich handoff via explicit `supersedesId` (W7);
/// reject with `invalid_input` before any write. Unknown ids fall through to the link check.
fn ensure_auto_target_not_rich_tx(
    conn: &Connection,
    supersedes_id: Option<i64>,
) -> Result<(), DomainError> {
    let Some(id) = supersedes_id else {
        return Ok(());
    };
    let tier: Option<String> = conn
        .query_row(
            "SELECT tier FROM handoffs WHERE handoff_id = ?1",
            params![id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_sqlite_read_err(&e, "failed reading supersede target tier"))?;
    if tier.as_deref() == Some(HandoffTier::Rich.as_str()) {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "an auto checkpoint cannot supersede a rich handoff",
        ));
    }
    Ok(())
}

/// Closes one handoff by id, returning whether it was already resolved (`true` = no write).
/// Unknown ids yield `not_found`; an existing `resolved_at` timestamp is never rewritten.
/// Open handoffs enforce the storage ceiling before the write (`ARCHITECTURE.md:174`).
pub fn resolve_handoff_tx(
    conn: &Connection,
    handoff_id: i64,
    now_secs: i64,
    ledger_db: &Path,
) -> Result<bool, DomainError> {
    let resolved_at: Option<i64> = conn
        .query_row(
            "SELECT resolved_at FROM handoffs WHERE handoff_id = ?1",
            params![handoff_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_sqlite_read_err(&e, "failed reading handoff row"))?
        .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "handoff record not found"))?;
    if resolved_at.is_some() {
        return Ok(true);
    }
    enforce_storage_cap(conn, ledger_db)?;
    conn.execute(
        "UPDATE handoffs SET resolved_at = ?1 WHERE handoff_id = ?2 AND resolved_at IS NULL",
        params![now_secs, handoff_id],
    )
    .map_err(|e| map_sqlite_stmt_err(&e, "failed resolving handoff"))?;
    Ok(false)
}

impl LedgerStore {
    /// Closes one handoff by id; idempotent by value, with no request-receipt replay.
    pub fn handoff_resolve(
        &mut self,
        args: &HandoffResolveArgs,
        clock_fn: &dyn Fn() -> i64,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        // Wire validation guarantees `^[0-9]{1,20}$`; ids beyond i64 cannot exist in the ledger.
        let handoff_id = args
            .id
            .parse::<i64>()
            .map_err(|_| DomainError::new(ErrorCode::NotFound, "handoff record not found"))?;
        let ledger_path = self.paths.ledger_db.clone();
        self.run_write_tx(clock_fn, |tx, now_secs| {
            let already_resolved = resolve_handoff_tx(tx, handoff_id, now_secs, &ledger_path)?;
            let data = HandoffResolveData {
                id: args.id.clone(),
                already_resolved,
            };
            preflight_envelope(&data, budget)
        })
    }

    /// The stored receipt of an earlier `handoff save --auto` with the same caller arguments. The
    /// request digest covers worktree-derived fields, so `request_id` must instead name a
    /// `handoff_save` answered by an auto checkpoint of this story and session.
    pub fn auto_save_receipt(
        &self,
        request_id: &str,
        story: Option<&str>,
        session: Option<&str>,
        budget: EffectiveBudget,
    ) -> Result<Option<String>, DomainError> {
        let receipt: Option<String> = self
            .conn
            .query_row(
                "SELECT r.receipt_json FROM requests r JOIN handoffs h ON h.handoff_id =
                     CAST(json_extract(r.receipt_json, '$.data.handoffId') AS INTEGER)
                 WHERE r.request_id = ?1 AND r.op = 'handoff_save' AND h.tier = 'auto'
                   AND h.story IS ?2 AND h.session IS ?3",
                params![request_id, story, session],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_read_err(&e, "failed reading auto save receipt"))?;
        receipt
            .map(|stored| verify_receipt_fits(&stored, budget))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Missing ledger file: `file_size_or_zero` reports 0, so only the cap and WAL reserve decide.
    const NO_DB: &str = "/nonexistent-engram-handoff-v16-test.db";
    const ROOMY_CAP: i64 = 512 * 1024 * 1024;

    /// Minimal in-memory fixture: handoff 1 open, handoff 2 resolved at t=100.
    fn fixture(cap_bytes: i64) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE handoffs (handoff_id INTEGER PRIMARY KEY, resolved_at INTEGER);
             CREATE TABLE project (singleton INTEGER PRIMARY KEY, storage_cap_bytes INTEGER);
             INSERT INTO handoffs (handoff_id, resolved_at) VALUES (1, NULL), (2, 100);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO project (singleton, storage_cap_bytes) VALUES (1, ?1)",
            params![cap_bytes],
        )
        .unwrap();
        conn
    }

    fn resolved_at(conn: &Connection, id: i64) -> Option<i64> {
        conn.query_row(
            "SELECT resolved_at FROM handoffs WHERE handoff_id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap()
    }

    #[test]
    fn resolve_open_handoff_stamps_once_and_keeps_timestamp() {
        let conn = fixture(ROOMY_CAP);
        assert!(!resolve_handoff_tx(&conn, 1, 500, Path::new(NO_DB)).unwrap());
        assert_eq!(resolved_at(&conn, 1), Some(500));
        assert!(resolve_handoff_tx(&conn, 1, 900, Path::new(NO_DB)).unwrap());
        assert_eq!(
            resolved_at(&conn, 1),
            Some(500),
            "already-resolved handoff must keep its original timestamp"
        );
    }

    #[test]
    fn resolve_already_resolved_reports_true_without_write() {
        let conn = fixture(ROOMY_CAP);
        assert!(resolve_handoff_tx(&conn, 2, 500, Path::new(NO_DB)).unwrap());
        assert_eq!(resolved_at(&conn, 2), Some(100));
    }

    #[test]
    fn resolve_unknown_id_is_not_found() {
        let conn = fixture(ROOMY_CAP);
        let err = resolve_handoff_tx(&conn, 99, 500, Path::new(NO_DB)).unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
    }

    #[test]
    fn resolve_at_ceiling_blocks_open_but_not_resolved() {
        let conn = fixture(1);
        let err = resolve_handoff_tx(&conn, 1, 500, Path::new(NO_DB)).unwrap_err();
        assert_eq!(err.code, ErrorCode::DiskFull);
        assert_eq!(resolved_at(&conn, 1), None, "blocked write must not stamp");
        assert!(
            resolve_handoff_tx(&conn, 2, 500, Path::new(NO_DB)).unwrap(),
            "already-resolved no-op must skip the cap check"
        );
    }

    /// Rows for the tier-auto plan: epoch, tier, resolved and session filters each exclude one
    /// row; 7 is the newest open auto in (S1, feat/a, sess-1); 6 is fully unscoped (NULL = NULL).
    fn plan_fixture() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE handoffs (
                handoff_id INTEGER PRIMARY KEY, created_at INTEGER NOT NULL, epoch INTEGER NOT NULL,
                resolved_at INTEGER, tier TEXT NOT NULL, story TEXT, branch TEXT, session TEXT,
                git_head TEXT, touched_files_json TEXT NOT NULL DEFAULT '[]',
                snapshot BLOB NOT NULL DEFAULT (x'00')
            );
            INSERT INTO handoffs (handoff_id, created_at, epoch, resolved_at, tier, story, branch,
                session, git_head, touched_files_json) VALUES
             (1, 100, 1, NULL, 'auto', 'S1', 'feat/a', 'sess-1', 'h', '[\"a\"]'),
             (2, 200, 2, NULL, 'rich', 'S1', 'feat/a', 'sess-1', 'h', '[\"a\"]'),
             (3, 300, 2, 900, 'auto', 'S1', 'feat/a', 'sess-1', 'h', '[\"a\"]'),
             (4, 400, 2, NULL, 'auto', 'S1', 'feat/a', 'sess-2', 'h', '[\"a\"]'),
             (5, 500, 2, NULL, 'auto', 'S1', 'feat/a', 'sess-1', 'h', '[\"a\",\"b\"]'),
             (6, 600, 2, NULL, 'auto', NULL, NULL, NULL, NULL, '[]'),
             (7, 700, 2, NULL, 'auto', 'S1', 'feat/a', 'sess-1', 'h', '[\"a\",\"b\"]');",
        )
        .unwrap();
        conn
    }

    fn plan_args(
        story: Option<&str>,
        branch: Option<&str>,
        session: Option<&str>,
    ) -> HandoffSaveArgs {
        let mut v = serde_json::json!({
            "requestId": "169a0000-0000-4000-8000-0000000000e0",
            "summary": "checkpoint",
            "tier": "auto"
        });
        if let Some(s) = story {
            v["story"] = serde_json::json!(s);
        }
        if let Some(b) = branch {
            v["branch"] = serde_json::json!(b);
        }
        if let Some(s) = session {
            v["session"] = serde_json::json!(s);
        }
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn auto_plan_supersedes_newest_open_auto_in_scope() {
        let conn = plan_fixture();
        let mut args = plan_args(Some("S1"), Some("feat/a"), Some("sess-1"));
        args.git_head = Some("g".to_owned());
        assert!(matches!(
            plan_auto_save_tx(&conn, &args, 2).unwrap(),
            AutoSavePlan::Supersede(7)
        ));
        // Epoch scoping: epoch 1 only sees its own open auto (row 1), never row 7.
        assert!(matches!(
            plan_auto_save_tx(&conn, &args, 1).unwrap(),
            AutoSavePlan::Supersede(1)
        ));
        // Other session never matches; rich and resolved rows are excluded by the query.
        let other = plan_args(Some("S1"), Some("feat/a"), Some("sess-9"));
        assert!(matches!(
            plan_auto_save_tx(&conn, &other, 2).unwrap(),
            AutoSavePlan::NoRule
        ));
        // NULL = NULL: unscoped args match the unscoped open auto.
        let mut unscoped = plan_args(None, None, None);
        unscoped.git_head = Some("g".to_owned());
        assert!(matches!(
            plan_auto_save_tx(&conn, &unscoped, 2).unwrap(),
            AutoSavePlan::Supersede(6)
        ));
    }

    #[test]
    fn auto_plan_unchanged_ignores_touched_order_and_duplicates() {
        let conn = plan_fixture();
        let mut args = plan_args(Some("S1"), Some("feat/a"), Some("sess-1"));
        args.git_head = Some("h".to_owned());
        args.touched_files = vec!["b".to_owned(), "a".to_owned(), "b".to_owned()];
        assert!(matches!(
            plan_auto_save_tx(&conn, &args, 2).unwrap(),
            AutoSavePlan::Unchanged {
                handoff_id: 7,
                created_at: 700,
                ..
            }
        ));
        args.git_head = Some("g".to_owned());
        assert!(matches!(
            plan_auto_save_tx(&conn, &args, 2).unwrap(),
            AutoSavePlan::Supersede(7)
        ));
        args.git_head = Some("h".to_owned());
        args.touched_files = vec!["a".to_owned()];
        assert!(matches!(
            plan_auto_save_tx(&conn, &args, 2).unwrap(),
            AutoSavePlan::Supersede(7)
        ));
        // NULL head and empty touched set compare equal.
        let unscoped = plan_args(None, None, None);
        assert!(matches!(
            plan_auto_save_tx(&conn, &unscoped, 2).unwrap(),
            AutoSavePlan::Unchanged {
                handoff_id: 6,
                created_at: 600,
                ..
            }
        ));
    }

    #[test]
    fn auto_plan_defers_to_explicit_supersede() {
        let conn = plan_fixture();
        let mut args = plan_args(Some("S1"), Some("feat/a"), Some("sess-1"));
        args.git_head = Some("h".to_owned());
        args.touched_files = vec!["a".to_owned(), "b".to_owned()];
        args.supersede_latest = true;
        assert!(matches!(
            plan_auto_save_tx(&conn, &args, 2).unwrap(),
            AutoSavePlan::NoRule
        ));
        args.supersede_latest = false;
        args.supersedes_id = Some("5".to_owned());
        assert!(matches!(
            plan_auto_save_tx(&conn, &args, 2).unwrap(),
            AutoSavePlan::NoRule
        ));
    }

    #[test]
    fn auto_explicit_target_rich_is_rejected() {
        let conn = plan_fixture();
        // Row 2 is rich, row 7 is auto.
        let err = ensure_auto_target_not_rich_tx(&conn, Some(2)).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(
            err.message,
            "an auto checkpoint cannot supersede a rich handoff"
        );
        assert!(ensure_auto_target_not_rich_tx(&conn, Some(7)).is_ok());
        assert!(ensure_auto_target_not_rich_tx(&conn, None).is_ok());
        // Unknown ids fall through to the link check (not_found), not this guard.
        assert!(ensure_auto_target_not_rich_tx(&conn, Some(999)).is_ok());
    }
}
