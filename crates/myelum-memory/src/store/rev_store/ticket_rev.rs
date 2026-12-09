//! Immutable `ticket_rev` rows: insertion, hash-keyed hydration, and bounded bulk loading of
//! snapshot ticket maps with the snapshot's logical ids preserved.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, Row, Transaction, params, params_from_iter};

use super::StoredTicketRev;
use crate::contract::{DomainError, ErrorCode, StoryStatus, TicketKind};
use crate::core::ledger::{TicketRevPreimage, hash_ticket_rev};
use crate::core::tickets::TicketRecord;
use crate::store::ledger_sets::blob_to_hash;
use crate::store::map_sqlite_read_err;

/// Inserts an immutable `ticket_rev` row (`INSERT OR IGNORE`) and returns its 32-byte rev hash.
pub fn insert_ticket_rev(
    tx: &Transaction<'_>,
    rec: &TicketRecord,
) -> Result<[u8; 32], DomainError> {
    let rev = hash_ticket_rev(&TicketRevPreimage {
        id: rec.id.clone(),
        kind: rec.kind,
        epic: rec.epic.clone(),
        title: rec.title.clone(),
        priority: rec.priority,
        owner: rec.owner.clone(),
        acceptance: rec.acceptance.clone(),
        status: rec.status,
    });
    tx.execute(
        "INSERT OR IGNORE INTO ticket_rev (
            rev, logical_id, kind, epic, title, priority, owner, acceptance, status
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            rev.as_slice(),
            rec.id,
            rec.kind.as_str(),
            rec.epic,
            rec.title,
            rec.priority.map(i64::from),
            rec.owner,
            rec.acceptance,
            rec.status.map(StoryStatus::as_str),
        ],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed inserting ticket_rev"))?;
    Ok(rev)
}

/// Maximum revision hashes bound into one `ticket_rev` lookup (kept below SQLite's old 999
/// variable default so a maximum 2,048-ticket snapshot needs at most three statements).
const TICKET_REV_BATCH: usize = 900;

#[cfg(test)]
thread_local! {
    static TICKET_REV_SELECTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_ticket_rev_select() {
    TICKET_REV_SELECTS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(not(test))]
fn record_ticket_rev_select() {}

type TicketRevRow = (
    Vec<u8>,
    String,
    String,
    Option<String>,
    String,
    Option<i64>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn decode_ticket_rev_row(r: &Row<'_>) -> rusqlite::Result<Result<StoredTicketRev, DomainError>> {
    let row: TicketRevRow = (
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
    );
    Ok(decode_ticket_rev_values(row))
}

fn decode_ticket_rev_values(row: TicketRevRow) -> Result<StoredTicketRev, DomainError> {
    let rev_h = blob_to_hash(&row.0)?;
    let kind = TicketKind::parse_str(&row.2)?;
    let status = row.8.as_deref().map(StoryStatus::parse_str).transpose()?;
    let priority = match row.5 {
        None => None,
        Some(p) if (0..=3).contains(&p) => u8::try_from(p).ok(),
        Some(_) => {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "ticket_rev priority out of valid 0..=3 range",
            ));
        }
    };
    Ok(StoredTicketRev {
        rev: rev_h,
        record: TicketRecord {
            id: row.1,
            kind,
            epic: row.3,
            title: row.4,
            priority,
            owner: row.6,
            acceptance: row.7,
            status,
        },
    })
}

/// Loads one `StoredTicketRev` by its 32-byte rev hash.
pub fn load_ticket_rev(conn: &Connection, rev: &[u8; 32]) -> Result<StoredTicketRev, DomainError> {
    record_ticket_rev_select();
    conn.query_row(
        "SELECT rev, logical_id, kind, epic, title, priority, owner, acceptance, status
         FROM ticket_rev WHERE rev = ?1",
        params![rev.as_slice()],
        decode_ticket_rev_row,
    )
    .map_err(|e| map_sqlite_read_err(&e, "missing ticket_rev row"))?
}

/// Bulk-loads every revision named by a snapshot ticket map in bounded `IN` batches. The result
/// is keyed by the snapshot's logical id, exactly like the per-ticket loop this replaces; a
/// missing or corrupt revision still fails instead of being silently omitted.
pub fn load_ticket_revs(
    conn: &Connection,
    ticket_map: &BTreeMap<String, [u8; 32]>,
) -> Result<BTreeMap<String, TicketRecord>, DomainError> {
    if ticket_map.is_empty() {
        return Ok(BTreeMap::new());
    }
    let unique: BTreeSet<[u8; 32]> = ticket_map.values().copied().collect();
    let revs: Vec<[u8; 32]> = unique.into_iter().collect();
    let mut loaded: BTreeMap<[u8; 32], TicketRecord> = BTreeMap::new();

    for chunk in revs.chunks(TICKET_REV_BATCH) {
        record_ticket_rev_select();
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT rev, logical_id, kind, epic, title, priority, owner, acceptance, status
             FROM ticket_rev WHERE rev IN ({placeholders})"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| map_sqlite_read_err(&e, "failed preparing ticket revisions"))?;
        let rows = stmt
            .query_map(
                params_from_iter(chunk.iter().map(|rev| rev.as_slice())),
                decode_ticket_rev_row,
            )
            .map_err(|e| map_sqlite_read_err(&e, "failed reading ticket revisions"))?;
        for row in rows {
            let stored =
                row.map_err(|e| map_sqlite_read_err(&e, "ticket revision decode failed"))??;
            loaded.insert(stored.rev, stored.record);
        }
    }

    let mut out = BTreeMap::new();
    for (id, rev) in ticket_map {
        let Some(record) = loaded.get(rev) else {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "missing ticket_rev row",
            ));
        };
        out.insert(id.clone(), record.clone());
    }
    Ok(out)
}

/// Bulk-loads every row in `ticket_rev` in a single query.
pub(crate) fn load_all_ticket_revs(conn: &Connection) -> Result<Vec<StoredTicketRev>, DomainError> {
    record_ticket_rev_select();
    let mut stmt = conn
        .prepare(
            "SELECT rev, logical_id, kind, epic, title, priority, owner, acceptance, status
             FROM ticket_rev",
        )
        .map_err(|e| map_sqlite_read_err(&e, "failed preparing full ticket_rev scan"))?;
    let rows = stmt
        .query_map([], decode_ticket_rev_row)
        .map_err(|e| map_sqlite_read_err(&e, "failed reading all ticket_rev rows"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| map_sqlite_read_err(&e, "ticket revision decode failed"))??);
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test setup fails loudly")]
mod tests {
    use super::*;
    use crate::contract::{StoryStatus, TicketKind};
    use crate::store::migrations::apply_pending_migrations;

    fn record(id: &str) -> TicketRecord {
        TicketRecord {
            id: id.to_owned(),
            kind: TicketKind::Story,
            epic: Some("E-A6".to_owned()),
            title: format!("ticket {id}"),
            priority: Some(1),
            owner: Some("agent".to_owned()),
            acceptance: Some("pass".to_owned()),
            status: Some(StoryStatus::Todo),
        }
    }

    fn open_ledger() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        apply_pending_migrations(&mut conn, 1_795_700_000).unwrap();
        conn
    }

    fn seed(conn: &mut Connection, count: usize) -> BTreeMap<String, [u8; 32]> {
        let tx = conn.transaction().unwrap();
        let mut map = BTreeMap::new();
        for i in 0..count {
            let rec = record(&format!("S-{i:04}"));
            let rev = insert_ticket_rev(&tx, &rec).unwrap();
            map.insert(rec.id, rev);
        }
        tx.commit().unwrap();
        map
    }

    fn reset_selects() {
        TICKET_REV_SELECTS.with(|count| count.set(0));
    }

    fn selects() -> usize {
        TICKET_REV_SELECTS.with(std::cell::Cell::get)
    }

    #[test]
    fn bulk_reader_matches_per_revision_and_bounds_selects() {
        let mut conn = open_ledger();
        let empty = BTreeMap::new();
        assert!(load_ticket_revs(&conn, &empty).unwrap().is_empty());
        assert_eq!(selects(), 0, "an empty snapshot issues no revision select");

        // Maximum supported input: 2,048 tickets load in three bounded batches.
        let map = seed(&mut conn, 2_048);
        reset_selects();
        let mut per_ticket = BTreeMap::new();
        for (id, rev) in &map {
            per_ticket.insert(id.clone(), load_ticket_rev(&conn, rev).unwrap().record);
        }
        assert_eq!(selects(), map.len());
        reset_selects();
        let bulk = load_ticket_revs(&conn, &map).unwrap();
        assert_eq!(bulk, per_ticket);
        assert_eq!(selects(), 3, "2,048 revisions must use three IN batches");
    }

    #[test]
    #[ignore = "A6 per-ticket comparison benchmark"]
    fn per_ticket_scaling_benchmark() {
        let mut conn = open_ledger();
        let map = seed(&mut conn, 2_048);
        for _ in 0..500 {
            for rev in map.values() {
                load_ticket_rev(&conn, rev).unwrap();
            }
        }
    }

    #[test]
    #[ignore = "A6 bulk comparison benchmark"]
    fn bulk_scaling_benchmark() {
        let mut conn = open_ledger();
        let map = seed(&mut conn, 2_048);
        for _ in 0..500 {
            load_ticket_revs(&conn, &map).unwrap();
        }
    }

    #[test]
    fn bulk_reader_keeps_missing_and_corrupt_revision_errors() {
        let mut conn = open_ledger();
        let map = seed(&mut conn, 2);
        conn.execute(
            "UPDATE ticket_rev SET priority = 4 WHERE logical_id = 'S-0000'",
            [],
        )
        .unwrap();
        assert_eq!(
            load_ticket_revs(&conn, &map).unwrap_err().code,
            ErrorCode::Corrupt
        );

        let mut conn = open_ledger();
        let map = seed(&mut conn, 2);
        conn.execute("DELETE FROM ticket_rev WHERE logical_id = 'S-0001'", [])
            .unwrap();
        assert_eq!(
            load_ticket_revs(&conn, &map).unwrap_err().code,
            ErrorCode::Corrupt
        );
    }
}
