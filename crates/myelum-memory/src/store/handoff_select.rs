//! Handoff selection reads: the winning boot and story checkpoints, plus the open count and latest
//! timestamp reported by `engram status`.

use rusqlite::{Connection, OptionalExtension, params};

use crate::contract::{DomainError, HandoffItem, HandoffTier, format_utc_timestamp};
use crate::core::heat::{BootHandoffCandidate, BootScope};
use crate::store::handoff_store::{SELECT_HANDOFF_COLS, decode_handoff_row, decode_json_vec};
use crate::store::ledger::load_current_epoch_tx;
use crate::store::map_sqlite_read_err;

/// Selects the newest unresolved current-epoch scope-matching handoff ID first, then fetches
/// only the rich boot-hint fields for that single winning row (never loading `notes`).
pub fn load_latest_open_handoff_candidate_tx(
    conn: &Connection,
    epoch: i64,
    scope: &BootScope,
) -> Result<Option<BootHandoffCandidate>, DomainError> {
    let Some(winning_id) = select_latest_open_handoff_id_tx(conn, epoch, scope)? else {
        return Ok(None);
    };
    let winning_id = prefer_open_rich_over_auto_tx(conn, epoch, scope, winning_id)?;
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

/// W7: an auto checkpoint never outranks an open rich handoff in the same scope and compatible
/// branch (exact branch match preferred, or a rich handoff saved without `--branch` (`NULL`)
/// against a named-branch auto checkpoint; different explicit branches never cross-override).
fn prefer_open_rich_over_auto_tx(
    conn: &Connection,
    epoch: i64,
    scope: &BootScope,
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
    let rich = match scope {
        BootScope::Story { .. } => conn
            .query_row(
                "SELECT handoff_id FROM handoffs
                 WHERE epoch = ?1 AND resolved_at IS NULL AND tier = 'rich'
                   AND story IS ?2
                   AND (branch IS ?3 OR (?3 IS NOT NULL AND branch IS NULL))
                 ORDER BY (branch IS ?3) DESC, handoff_id DESC LIMIT 1",
                params![epoch, story, branch],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_read_err(&e, "failed selecting open rich handoff"))?,
        BootScope::Global => conn
            .query_row(
                "SELECT handoff_id FROM handoffs
                 WHERE epoch = ?1 AND resolved_at IS NULL AND tier = 'rich'
                   AND (branch IS ?3 OR (?3 IS NOT NULL AND branch IS NULL))
                 ORDER BY (story IS ?2) DESC, (branch IS ?3) DESC, handoff_id DESC LIMIT 1",
                params![epoch, story, branch],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_read_err(&e, "failed selecting global open rich handoff"))?,
        BootScope::Epic { epic_id, story_ids } => {
            let mut stmt = conn
                .prepare(
                    "SELECT handoff_id, story FROM handoffs
                     WHERE epoch = ?1 AND resolved_at IS NULL AND tier = 'rich'
                       AND story IS NOT NULL
                       AND (branch IS ?3 OR (?3 IS NOT NULL AND branch IS NULL))
                     ORDER BY (story IS ?2) DESC, (branch IS ?3) DESC, handoff_id DESC",
                )
                .map_err(|e| {
                    map_sqlite_read_err(&e, "failed preparing epic open rich handoff scan")
                })?;
            let rows = stmt
                .query_map(params![epoch, story, branch], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(|e| {
                    map_sqlite_read_err(&e, "failed running epic open rich handoff scan")
                })?;
            let mut found = None;
            for row in rows {
                let (id, row_story) = row.map_err(|e| {
                    map_sqlite_read_err(&e, "failed decoding epic open rich handoff")
                })?;
                if row_story == *epic_id || story_ids.contains(&row_story) {
                    found = Some(id);
                    break;
                }
            }
            found
        }
    };
    Ok(rich.unwrap_or(winning_id))
}

fn select_latest_open_handoff_id_tx(
    conn: &Connection,
    epoch: i64,
    scope: &BootScope,
) -> Result<Option<i64>, DomainError> {
    match scope {
        BootScope::Global => conn
            .query_row(
                "SELECT handoff_id FROM handoffs
                 WHERE epoch = ?1 AND resolved_at IS NULL
                 ORDER BY handoff_id DESC LIMIT 1",
                params![epoch],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_read_err(&e, "failed selecting global boot handoff id")),
        BootScope::Story { story_id } => conn
            .query_row(
                "SELECT handoff_id FROM handoffs
                 WHERE epoch = ?1 AND story = ?2 AND resolved_at IS NULL
                 ORDER BY handoff_id DESC LIMIT 1",
                params![epoch, story_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_read_err(&e, "failed selecting story boot handoff id")),
        BootScope::Epic { epic_id, story_ids } => {
            let mut stmt = conn
                .prepare(
                    "SELECT handoff_id, story FROM handoffs
                     WHERE epoch = ?1 AND resolved_at IS NULL AND story IS NOT NULL
                     ORDER BY handoff_id DESC",
                )
                .map_err(|e| {
                    map_sqlite_read_err(&e, "failed preparing epic boot handoff id scan")
                })?;
            let rows = stmt
                .query_map(params![epoch], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(|e| map_sqlite_read_err(&e, "failed running epic boot handoff id scan"))?;
            for row in rows {
                let (id, story) =
                    row.map_err(|e| map_sqlite_read_err(&e, "failed decoding boot handoff id"))?;
                if story == *epic_id || story_ids.contains(&story) {
                    return Ok(Some(id));
                }
            }
            Ok(None)
        }
    }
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

/// Loads the newest handoff for `story` in `epoch`, preferring unresolved checkpoints and then
/// an open rich handoff over a newer auto of the same branch (W7, same rule as boot latest-open).
pub(crate) fn load_latest_story_handoff_tx(
    conn: &Connection,
    epoch: i64,
    story: &str,
    head_hash: &[u8; 32],
) -> Result<Option<HandoffItem>, DomainError> {
    let winning_id: Option<i64> = conn
        .query_row(
            "SELECT handoff_id FROM handoffs
             WHERE epoch = ?1 AND story = ?2
             ORDER BY (resolved_at IS NOT NULL) ASC, handoff_id DESC
             LIMIT 1",
            params![epoch, story],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_sqlite_read_err(&e, "failed selecting latest story handoff id"))?;
    let Some(winning_id) = winning_id else {
        return Ok(None);
    };
    let scope = BootScope::Story {
        story_id: story.to_owned(),
    };
    let winning_id = prefer_open_rich_over_auto_tx(conn, epoch, &scope, winning_id)?;
    let sql = format!("{SELECT_HANDOFF_COLS} WHERE handoff_id = ?1");
    conn.query_row(&sql, params![winning_id], |r| {
        decode_handoff_row(r, head_hash)
    })
    .optional()
    .map_err(|e| map_sqlite_read_err(&e, "failed querying latest story handoff"))?
    .transpose()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit regression tests for INV-MEM-1 handoff selection"
)]
mod tests {
    use std::collections::BTreeSet;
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

        let chosen = load_latest_open_handoff_candidate_tx(&store.conn, 1, &BootScope::Global)
            .unwrap()
            .unwrap();
        assert_eq!(chosen.id, rich_id.to_string());
    }

    #[test]
    fn inv_mem_1_global_and_epic_auto_do_not_shadow_cross_story_rich_same_branch() {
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
        let chosen_global =
            load_latest_open_handoff_candidate_tx(&store.conn, 1, &BootScope::Global)
                .unwrap()
                .unwrap();
        assert_eq!(chosen_global.id, rich_s1.to_string());

        let _auto_s2 = insert_handoff(
            &store.conn,
            Some("S2"),
            Some("main"),
            "auto",
            "auto S2",
            300,
        );
        let epic_scope = BootScope::Epic {
            epic_id: "E1".to_owned(),
            story_ids: BTreeSet::from(["S1".to_owned(), "S2".to_owned()]),
        };
        let chosen_epic = load_latest_open_handoff_candidate_tx(&store.conn, 1, &epic_scope)
            .unwrap()
            .unwrap();
        assert_eq!(chosen_epic.id, rich_s1.to_string());

        // Different branch rich must NOT override auto on another branch (W7).
        let auto_other = insert_handoff(
            &store.conn,
            Some("S1"),
            Some("feat/other"),
            "auto",
            "auto other branch",
            400,
        );
        let chosen_other =
            load_latest_open_handoff_candidate_tx(&store.conn, 1, &BootScope::Global)
                .unwrap()
                .unwrap();
        assert_eq!(chosen_other.id, auto_other.to_string());
    }
}
