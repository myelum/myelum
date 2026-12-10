//! Handoff selection reads: the winning boot checkpoint, plus the open count and latest
//! timestamp reported by `engram status`.

use rusqlite::{Connection, OptionalExtension, params};

use crate::contract::{DomainError, HandoffTier, format_utc_timestamp};
use crate::core::heat::BootHandoffCandidate;
use crate::store::handoff_store::decode_json_vec;
use crate::store::ledger::load_current_epoch_tx;
use crate::store::map_sqlite_read_err;

/// Selects the newest unresolved current-epoch handoff ID first, then fetches
/// only the rich boot-hint fields for that single winning row (never loading `notes`).
pub fn load_latest_open_handoff_candidate_tx(
    conn: &Connection,
    epoch: i64,
) -> Result<Option<BootHandoffCandidate>, DomainError> {
    let Some(winning_id) = select_latest_open_handoff_id_tx(conn, epoch)? else {
        return Ok(None);
    };
    let winning_id = prefer_open_rich_over_auto_tx(conn, epoch, winning_id)?;
    let row = conn
        .query_row(
            "SELECT handoff_id, created_at, story, branch, summary, next_steps_json, verification,
                    tier
             FROM handoffs
             WHERE handoff_id = ?1",
            params![winning_id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, String>(7)?,
                ))
            },
        )
        .optional()
        .map_err(|e| map_sqlite_read_err(&e, "failed loading winning boot handoff row"))?;
    let Some((id, created_at, story, branch, summary, next_steps_s, verification, tier_s)) = row
    else {
        return Ok(None);
    };
    Ok(Some(BootHandoffCandidate {
        id: id.to_string(),
        at: format_utc_timestamp(created_at),
        story,
        branch,
        summary,
        next_steps: decode_json_vec(&next_steps_s)?,
        verification,
        tier: HandoffTier::parse_str(&tier_s)?,
    }))
}

/// W7: an auto checkpoint never outranks an open rich handoff on a compatible
/// branch (exact branch match preferred, or a rich handoff saved without `--branch` (`NULL`)
/// against a named-branch auto checkpoint; different explicit branches never cross-override).
fn prefer_open_rich_over_auto_tx(
    conn: &Connection,
    epoch: i64,
    winning_id: i64,
) -> Result<i64, DomainError> {
    let winner: Option<(String, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT tier, story, branch FROM handoffs WHERE handoff_id = ?1",
            params![winning_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| map_sqlite_read_err(&e, "failed reading winning handoff tier"))?;
    let Some((tier, story, branch)) = winner else {
        return Ok(winning_id);
    };
    if tier != HandoffTier::Auto.as_str() {
        return Ok(winning_id);
    }
    let rich = conn
        .query_row(
            "SELECT handoff_id FROM handoffs
             WHERE epoch = ?1 AND resolved_at IS NULL AND tier = 'rich'
               AND (branch IS ?3 OR (?3 IS NOT NULL AND branch IS NULL))
             ORDER BY (story IS ?2) DESC, (branch IS ?3) DESC, handoff_id DESC LIMIT 1",
            params![epoch, story, branch],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_sqlite_read_err(&e, "failed selecting global open rich handoff"))?;
    Ok(rich.unwrap_or(winning_id))
}

fn select_latest_open_handoff_id_tx(
    conn: &Connection,
    epoch: i64,
) -> Result<Option<i64>, DomainError> {
    conn.query_row(
        "SELECT handoff_id FROM handoffs
         WHERE epoch = ?1 AND resolved_at IS NULL
         ORDER BY handoff_id DESC LIMIT 1",
        params![epoch],
        |r| r.get(0),
    )
    .optional()
    .map_err(|e| map_sqlite_read_err(&e, "failed selecting global boot handoff id"))
}

/// Picks the newest open current-epoch handoff whose story and branch match exactly (NULL = NULL)
/// and whose session equals `session` or, when present, `continues`; `None` means nothing matches.
/// Tier preference (W7): an auto save only targets auto rows; a rich (default) save prefers the
/// newest open rich row and falls back to the newest open row of any tier when none exists.
pub fn select_supersede_target_tx(
    conn: &Connection,
    story: Option<&str>,
    branch: Option<&str>,
    session: Option<&str>,
    continues: Option<&str>,
    tier: Option<HandoffTier>,
) -> Result<Option<i64>, DomainError> {
    let epoch = load_current_epoch_tx(conn)?;
    let params = params![epoch, story, branch, session, continues];
    let pick = |tier_clause: &str| -> Result<Option<i64>, DomainError> {
        let sql = format!(
            "SELECT handoff_id FROM handoffs
             WHERE epoch = ?1 AND resolved_at IS NULL AND story IS ?2 AND branch IS ?3
               AND (session IS ?4 OR (?5 IS NOT NULL AND session IS ?5)){tier_clause}
             ORDER BY handoff_id DESC LIMIT 1"
        );
        conn.query_row(&sql, params, |r| r.get(0))
            .optional()
            .map_err(|e| map_sqlite_read_err(&e, "failed selecting supersede-latest handoff id"))
    };
    match tier {
        Some(HandoffTier::Auto) => pick(" AND tier = 'auto'"),
        _ => match pick(" AND tier = 'rich'")? {
            Some(id) => Ok(Some(id)),
            None => pick(""),
        },
    }
}

/// Counts open (unresolved) handoffs in the active epoch for `engram status`.
pub fn count_open_handoffs_tx(conn: &Connection, epoch: i64) -> Result<u64, DomainError> {
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM handoffs WHERE epoch = ?1 AND resolved_at IS NULL",
            params![epoch],
            |r| r.get(0),
        )
        .map_err(|e| map_sqlite_read_err(&e, "failed counting open handoffs"))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Returns the UTC unix timestamp of the most recent handoff record for `engram status`.
pub fn latest_handoff_at_tx(conn: &Connection) -> Result<Option<i64>, DomainError> {
    conn.query_row("SELECT MAX(created_at) FROM handoffs", [], |r| r.get(0))
        .map_err(|e| map_sqlite_read_err(&e, "failed querying latest handoff timestamp"))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit regression tests for INV-MEM-1 handoff selection"
)]
mod tests {
    use std::fs;

    use super::*;
    use crate::store::ledger::LedgerStore;
    use crate::store::{build_project_paths, compute_project_key, compute_root_id};

    fn make_ledger() -> (tempfile::TempDir, LedgerStore) {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        let canon = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canon),
            compute_root_id(&canon),
            canon,
        );
        LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
        let store = LedgerStore::open(paths).unwrap();
        (tmp, store)
    }

    fn insert_handoff(
        conn: &Connection,
        story: Option<&str>,
        branch: Option<&str>,
        tier: &str,
        summary: &str,
        created_at: i64,
    ) -> i64 {
        let head: Vec<u8> = conn
            .query_row(
                "SELECT hash FROM snapshots ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let req_id = format!("req-{created_at}-{tier}");
        conn.execute(
            "INSERT INTO handoffs (
                created_at, snapshot, epoch, story, branch, session, harness, model, token_count,
                summary, completed_json, next_steps_json, touched_files_json, open_questions_json,
                verification, notes, git_head, tracked_files_json, checks_json, supersedes_id,
                resolved_at, request_id, request_digest, tier
             ) VALUES (
                ?1, ?2, 1, ?3, ?4, NULL, NULL, NULL, NULL,
                ?5, '[]', '[]', '[]', '[]',
                NULL, NULL, NULL, '[]', '[]', NULL,
                NULL, ?6, X'00', ?7
             )",
            params![created_at, head, story, branch, summary, req_id, tier],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    #[test]
    fn inv_mem_1_branch_null_rich_outranks_newer_main_auto() {
        let (_tmp, store) = make_ledger();
        let rich_id = insert_handoff(&store.conn, None, None, "rich", "rich summary", 100);
        let _auto_id = insert_handoff(&store.conn, None, Some("main"), "auto", "auto ckpt", 200);

        let chosen = load_latest_open_handoff_candidate_tx(&store.conn, 1)
            .unwrap()
            .unwrap();
        assert_eq!(chosen.id, rich_id.to_string());
    }

    #[test]
    fn inv_mem_1_global_auto_does_not_shadow_cross_story_rich_same_branch() {
        let (_tmp, store) = make_ledger();
        let rich_s1 = insert_handoff(
            &store.conn,
            Some("S1"),
            Some("main"),
            "rich",
            "rich S1",
            100,
        );
        let _auto_global = insert_handoff(&store.conn, None, Some("main"), "auto", "auto", 200);
        let chosen_global = load_latest_open_handoff_candidate_tx(&store.conn, 1)
            .unwrap()
            .unwrap();
        assert_eq!(chosen_global.id, rich_s1.to_string());

        // Different branch rich must NOT override auto on another branch (W7).
        let auto_other = insert_handoff(
            &store.conn,
            Some("S1"),
            Some("feat/other"),
            "auto",
            "auto other branch",
            400,
        );
        let chosen_other = load_latest_open_handoff_candidate_tx(&store.conn, 1)
            .unwrap()
            .unwrap();
        assert_eq!(chosen_other.id, auto_other.to_string());
    }
}
