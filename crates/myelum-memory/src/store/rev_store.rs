//! Immutable `memory_text` and `memory_rev` rows: text interning plus memory revision
//! insertion and hydration by revision hash. Ticket revisions live in the `ticket_rev` submodule.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, Row, Transaction, params, params_from_iter};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::contract::{
    DomainError, ErrorCode, EvidenceRef, MemoryKind, OutcomeCounts, Predicate, VerificationStatus,
    validate_stored_evidence,
};
use crate::core::ledger::{MemoryRevPreimage, hash_memory_rev, hash_memory_text};
use crate::core::tickets::TicketRecord;
use crate::store::ledger_sets::blob_to_hash;
use crate::store::map_sqlite_read_err;

mod ticket_rev;
pub(crate) use ticket_rev::load_all_ticket_revs;
pub use ticket_rev::{insert_ticket_rev, load_ticket_rev, load_ticket_revs};

/// Full hydrated memory revision row read from `memory_rev` + `memory_text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMemoryRev {
    pub rev: [u8; 32],
    pub id: String,
    pub kind: MemoryKind,
    pub text_id: i64,
    pub text_hash: [u8; 32],
    pub text: String,
    pub story: Option<String>,
    pub archived: bool,
    pub pinned: bool,
    pub last_touch: i64,
    pub origin: String,
    pub verification_status: VerificationStatus,
    pub evidence: Option<EvidenceRef>,
    pub supersedes: Vec<String>,
    pub contradicts: Vec<String>,
    pub scope_paths: Vec<String>,
    pub title: Option<String>,
    pub extra_evidence: Vec<EvidenceRef>,
    pub draft: bool,
    pub expires_at: Option<i64>,
    pub session: Option<String>,
    pub outcomes: OutcomeCounts,
    pub predicate: Option<Predicate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EvidenceSpanJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    first_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    span_hash: Option<String>,
}

/// Full hydrated ticket revision row read from `ticket_rev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTicketRev {
    pub rev: [u8; 32],
    pub record: TicketRecord,
}

/// Interns UTF-8 memory text once in `memory_text`, verifying exact byte equality on hash reuse.
pub fn intern_memory_text(
    tx: &Transaction<'_>,
    text: &str,
) -> Result<(i64, [u8; 32]), DomainError> {
    let text_hash = hash_memory_text(text);
    let existing: Option<(i64, String)> = tx
        .query_row(
            "SELECT text_id, text FROM memory_text WHERE text_hash = ?1",
            params![text_hash.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed querying memory_text"))?;
    if let Some((text_id, stored_text)) = existing {
        if stored_text != text {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "SHA-256 text_hash collision detected in memory_text",
            ));
        }
        return Ok((text_id, text_hash));
    }
    tx.execute(
        "INSERT INTO memory_text (text_hash, text) VALUES (?1, ?2)",
        params![text_hash.as_slice(), text],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed inserting memory_text"))?;
    Ok((tx.last_insert_rowid(), text_hash))
}

fn encode_json<T: Serialize>(value: &T, label: &str) -> Result<String, DomainError> {
    serde_json::to_string(value)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, format!("{label} encode failed")))
}

fn decode_json<T: DeserializeOwned>(raw: &str, col: &str) -> Result<T, DomainError> {
    serde_json::from_str(raw)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, format!("corrupt {col}")))
}

/// A stored value that breaks the integrity rules is corruption, not bad input.
fn require_stored(rule: Result<(), DomainError>, col: &str) -> Result<(), DomainError> {
    rule.map_err(|_| DomainError::new(ErrorCode::Corrupt, format!("corrupt {col}")))
}

fn decode_extra_evidence(raw: &str) -> Result<Vec<EvidenceRef>, DomainError> {
    let extra: Vec<EvidenceRef> = decode_json(raw, "extra_evidence_json")?;
    for ev in &extra {
        require_stored(validate_stored_evidence(ev), "extra_evidence_json")?;
    }
    Ok(extra)
}

fn decode_predicate(raw: &str) -> Result<Predicate, DomainError> {
    let predicate: Predicate = decode_json(raw, "predicate_json")?;
    require_stored(predicate.validate_stored(), "predicate_json")?;
    Ok(predicate)
}

fn encode_evidence_span(evidence: Option<&EvidenceRef>) -> Result<Option<String>, DomainError> {
    let Some(ev) = evidence else {
        return Ok(None);
    };
    if ev.first_line.is_none() && ev.last_line.is_none() && ev.span_hash.is_none() {
        return Ok(None);
    }
    encode_json(
        &EvidenceSpanJson {
            first_line: ev.first_line,
            last_line: ev.last_line,
            span_hash: ev.span_hash.clone(),
        },
        "evidence_span",
    )
    .map(Some)
}

/// Inserts an immutable `memory_rev` row (`INSERT OR IGNORE`) and returns its 32-byte rev hash.
pub fn insert_memory_rev(
    tx: &Transaction<'_>,
    preimage: &MemoryRevPreimage,
    text_id: i64,
) -> Result<[u8; 32], DomainError> {
    let rev = hash_memory_rev(preimage);
    let mut sup = preimage.supersedes.clone();
    sup.sort();
    let mut con = preimage.contradicts.clone();
    con.sort();
    let sup_json = encode_json(&sup, "links")?;
    let con_json = encode_json(&con, "links")?;
    let scopes_json = encode_json(
        &crate::core::ledger::normalize_scope_paths(&preimage.scope_paths),
        "scope_paths",
    )?;
    let ev_span_json = encode_evidence_span(preimage.evidence.as_ref())?;
    let extra_ev_json = encode_json(&preimage.extra_evidence, "extra_evidence")?;
    let outcomes_json = (!preimage.outcomes.is_zero())
        .then(|| encode_json(&preimage.outcomes, "outcomes"))
        .transpose()?;
    let predicate_json = preimage
        .predicate
        .as_ref()
        .map(|p| encode_json(p, "predicate"))
        .transpose()?;
    let (ev_path, ev_sym, ev_blob) = match &preimage.evidence {
        Some(e) => (
            Some(e.path.as_str()),
            e.symbol.as_deref(),
            Some(e.blob.as_str()),
        ),
        None => (None, None, None),
    };
    tx.execute(
        "INSERT OR IGNORE INTO memory_rev (
            rev, logical_id, kind, text_id, story, archived, pinned, last_touch, origin,
            verification_status, evidence_path, evidence_symbol, evidence_blob,
            supersedes_json, contradicts_json, scope_paths_json,
            title, evidence_span_json, extra_evidence_json, draft, expires_at, session,
            outcomes_json, predicate_json
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
            ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24
        )",
        params![
            rev.as_slice(),
            preimage.id,
            preimage.kind.as_str(),
            text_id,
            preimage.story,
            i64::from(preimage.archived),
            i64::from(preimage.pinned),
            preimage.last_touch,
            preimage.origin,
            preimage.verification_status.as_str(),
            ev_path,
            ev_sym,
            ev_blob,
            sup_json,
            con_json,
            scopes_json,
            preimage.title,
            ev_span_json,
            extra_ev_json,
            i64::from(preimage.draft),
            preimage.expires_at,
            preimage.session,
            outcomes_json,
            predicate_json,
        ],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed inserting memory_rev"))?;
    Ok(rev)
}

/// Maximum revision hashes bound into one `memory_rev` lookup (kept below SQLite's old 999
/// variable default so a 2,048-memory snapshot needs at most three statements).
const MEMORY_REV_BATCH: usize = 900;

#[cfg(test)]
thread_local! {
    static MEMORY_REV_SELECTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_memory_rev_select() {
    MEMORY_REV_SELECTS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(not(test))]
fn record_memory_rev_select() {}

const MEMORY_REV_SELECT_COLS: &str = "m.rev, m.logical_id, m.kind, m.text_id, t.text_hash, t.text, \
    m.story, m.archived, m.pinned, m.last_touch, m.origin, m.verification_status, \
    m.evidence_path, m.evidence_symbol, m.evidence_blob, m.supersedes_json, m.contradicts_json, \
    m.scope_paths_json, m.title, m.evidence_span_json, m.extra_evidence_json, \
    m.draft, m.expires_at, m.session, m.outcomes_json, m.predicate_json";

/// Loads a `StoredMemoryRev` by its 32-byte rev hash.
pub fn load_memory_rev(conn: &Connection, rev: &[u8; 32]) -> Result<StoredMemoryRev, DomainError> {
    record_memory_rev_select();
    let sql = format!(
        "SELECT {MEMORY_REV_SELECT_COLS}
         FROM memory_rev m JOIN memory_text t ON t.text_id = m.text_id
         WHERE m.rev = ?1"
    );
    conn.query_row(&sql, params![rev.as_slice()], decode_memory_rev_row)
        .map_err(|e| map_sqlite_read_err(&e, "missing memory_rev row"))?
}

/// Bulk-loads every memory revision in `revs` using bounded `IN` batches inside the caller's
/// transaction. Fails with `Corrupt` if any requested revision row is missing or malformed.
pub fn load_memory_revs_by_hash(
    conn: &Connection,
    revs: &BTreeSet<[u8; 32]>,
) -> Result<BTreeMap<[u8; 32], StoredMemoryRev>, DomainError> {
    if revs.is_empty() {
        return Ok(BTreeMap::new());
    }
    let ordered: Vec<[u8; 32]> = revs.iter().copied().collect();
    let mut loaded: BTreeMap<[u8; 32], StoredMemoryRev> = BTreeMap::new();

    for chunk in ordered.chunks(MEMORY_REV_BATCH) {
        record_memory_rev_select();
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {MEMORY_REV_SELECT_COLS}
             FROM memory_rev m JOIN memory_text t ON t.text_id = m.text_id
             WHERE m.rev IN ({placeholders})"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| map_sqlite_read_err(&e, "failed preparing memory revisions"))?;
        let rows = stmt
            .query_map(
                params_from_iter(chunk.iter().map(|rev| rev.as_slice())),
                decode_memory_rev_row,
            )
            .map_err(|e| map_sqlite_read_err(&e, "failed reading memory revisions"))?;
        for row in rows {
            let stored =
                row.map_err(|e| map_sqlite_read_err(&e, "memory revision decode failed"))??;
            loaded.insert(stored.rev, stored);
        }
    }

    if loaded.len() != revs.len() {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "missing memory_rev row",
        ));
    }
    Ok(loaded)
}

/// Bulk-loads every row in `memory_rev` joined with `memory_text` in a single query.
pub(crate) fn load_all_memory_revs(conn: &Connection) -> Result<Vec<StoredMemoryRev>, DomainError> {
    record_memory_rev_select();
    let sql = format!(
        "SELECT {MEMORY_REV_SELECT_COLS}
         FROM memory_rev m JOIN memory_text t ON t.text_id = m.text_id"
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| map_sqlite_read_err(&e, "failed preparing full memory_rev scan"))?;
    let rows = stmt
        .query_map([], decode_memory_rev_row)
        .map_err(|e| map_sqlite_read_err(&e, "failed reading all memory_rev rows"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| map_sqlite_read_err(&e, "memory revision decode failed"))??);
    }
    Ok(out)
}

fn decode_evidence(
    path: Option<String>,
    symbol: Option<String>,
    blob: Option<String>,
    span_raw: Option<&str>,
) -> Result<Option<EvidenceRef>, DomainError> {
    let span = span_raw
        .map(|s| decode_json::<EvidenceSpanJson>(s, "evidence_span_json"))
        .transpose()?;
    match (path, blob) {
        (Some(path), Some(blob)) => {
            let ev = EvidenceRef {
                path,
                symbol,
                blob,
                first_line: span.as_ref().and_then(|s| s.first_line),
                last_line: span.as_ref().and_then(|s| s.last_line),
                span_hash: span.and_then(|s| s.span_hash),
            };
            require_stored(validate_stored_evidence(&ev), "evidence")?;
            Ok(Some(ev))
        }
        _ if span.is_some() => Err(DomainError::new(
            ErrorCode::Corrupt,
            "evidence_span_json present without evidence",
        )),
        _ => Ok(None),
    }
}

fn decode_memory_rev_row(r: &Row<'_>) -> rusqlite::Result<Result<StoredMemoryRev, DomainError>> {
    let rev_raw: Vec<u8> = r.get(0)?;
    let id: String = r.get(1)?;
    let kind_raw: String = r.get(2)?;
    let text_id: i64 = r.get(3)?;
    let text_hash_raw: Vec<u8> = r.get(4)?;
    let text: String = r.get(5)?;
    let story: Option<String> = r.get(6)?;
    let archived: i64 = r.get(7)?;
    let pinned: i64 = r.get(8)?;
    let last_touch: i64 = r.get(9)?;
    let origin: String = r.get(10)?;
    let ver_raw: String = r.get(11)?;
    let ev_path: Option<String> = r.get(12)?;
    let ev_sym: Option<String> = r.get(13)?;
    let ev_blob: Option<String> = r.get(14)?;
    let sup_raw: String = r.get(15)?;
    let con_raw: String = r.get(16)?;
    let scopes_raw: String = r.get(17)?;
    let title: Option<String> = r.get(18)?;
    let span_raw: Option<String> = r.get(19)?;
    let extra_raw: String = r.get(20)?;
    let draft: i64 = r.get(21)?;
    let expires_at: Option<i64> = r.get(22)?;
    let session: Option<String> = r.get(23)?;
    let outcomes_raw: Option<String> = r.get(24)?;
    let pred_raw: Option<String> = r.get(25)?;

    Ok((|| {
        Ok(StoredMemoryRev {
            rev: blob_to_hash(&rev_raw)?,
            id,
            kind: MemoryKind::parse_str(&kind_raw)?,
            text_id,
            text_hash: blob_to_hash(&text_hash_raw)?,
            text,
            story,
            archived: archived != 0,
            pinned: pinned != 0,
            last_touch,
            origin,
            verification_status: VerificationStatus::parse_str(&ver_raw)?,
            evidence: decode_evidence(ev_path, ev_sym, ev_blob, span_raw.as_deref())?,
            supersedes: decode_json(&sup_raw, "supersedes_json")?,
            contradicts: decode_json(&con_raw, "contradicts_json")?,
            scope_paths: decode_json(&scopes_raw, "scope_paths_json")?,
            title,
            extra_evidence: decode_extra_evidence(&extra_raw)?,
            draft: draft != 0,
            expires_at,
            session,
            outcomes: outcomes_raw
                .as_deref()
                .map(|s| decode_json::<OutcomeCounts>(s, "outcomes_json"))
                .transpose()?
                .unwrap_or_default(),
            predicate: pred_raw.as_deref().map(decode_predicate).transpose()?,
        })
    })())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test setup fails loudly")]
mod tests {
    use super::*;
    use crate::store::ledger_boot::load_live_memories;
    use crate::store::migrations::apply_pending_migrations;

    fn open_ledger() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        apply_pending_migrations(&mut conn, 1_795_700_000).unwrap();
        conn
    }

    fn seed_memories(conn: &mut Connection, count: usize) -> BTreeMap<String, [u8; 32]> {
        let tx = conn.transaction().unwrap();
        let mut active = BTreeMap::new();
        let mut prev_hex: Option<String> = None;
        for i in 0..count {
            let id = format!("M-{i:04}");
            let (text_id, text_hash) =
                intern_memory_text(&tx, &format!("memory body {i}")).unwrap();
            let contradicts = if i % 50 == 1 {
                prev_hex.iter().cloned().collect()
            } else {
                Vec::new()
            };
            let pre = MemoryRevPreimage {
                id: id.clone(),
                kind: MemoryKind::Finding,
                text_hash,
                story: None,
                archived: false,
                pinned: false,
                last_touch: 1_795_700_000,
                origin: "agent".to_owned(),
                verification_status: VerificationStatus::Unverified,
                evidence: None,
                supersedes: Vec::new(),
                contradicts,
                scope_paths: Vec::new(),
                title: None,
                extra_evidence: Vec::new(),
                draft: false,
                expires_at: None,
                session: None,
                outcomes: OutcomeCounts::default(),
                predicate: None,
            };
            let rev = insert_memory_rev(&tx, &pre, text_id).unwrap();
            prev_hex = Some(hex::encode(rev));
            active.insert(id, rev);
        }
        tx.commit().unwrap();
        active
    }

    fn reset_selects() {
        MEMORY_REV_SELECTS.with(|c| c.set(0));
    }

    fn selects() -> usize {
        MEMORY_REV_SELECTS.with(std::cell::Cell::get)
    }

    #[test]
    fn bulk_memory_reader_matches_per_revision_and_bounds_selects() {
        let mut conn = open_ledger();
        let empty = BTreeSet::new();
        reset_selects();
        assert!(load_memory_revs_by_hash(&conn, &empty).unwrap().is_empty());
        assert_eq!(selects(), 0);

        let active = seed_memories(&mut conn, 2_048);
        let rev_set: BTreeSet<[u8; 32]> = active.values().copied().collect();

        reset_selects();
        let mut per_rev = BTreeMap::new();
        for rev in &rev_set {
            per_rev.insert(*rev, load_memory_rev(&conn, rev).unwrap());
        }
        assert_eq!(selects(), active.len());

        reset_selects();
        let bulk = load_memory_revs_by_hash(&conn, &rev_set).unwrap();
        assert_eq!(bulk, per_rev);
        assert_eq!(selects(), 3, "2,048 memory revs must use three IN batches");

        // `load_live_memories` resolves all active memories AND in-set links in those same 3 queries.
        reset_selects();
        let live = load_live_memories(&conn, &active, 1_795_700_000).unwrap();
        assert_eq!(live.len(), 2_048);
        assert_eq!(
            selects(),
            3,
            "load_live_memories must not issue per-link SELECTs for already-loaded revs"
        );
        assert_eq!(live[0].contradicted_by, vec!["M-0001".to_owned()]);
    }

    #[test]
    fn bulk_memory_reader_keeps_missing_and_corrupt_revision_errors() {
        let mut conn = open_ledger();
        let active = seed_memories(&mut conn, 2);
        let revs: BTreeSet<[u8; 32]> = active.values().copied().collect();
        conn.execute(
            "UPDATE memory_rev SET supersedes_json = '{bad' WHERE logical_id = 'M-0000'",
            [],
        )
        .unwrap();
        assert_eq!(
            load_memory_revs_by_hash(&conn, &revs).unwrap_err().code,
            ErrorCode::Corrupt
        );

        let mut conn = open_ledger();
        let active = seed_memories(&mut conn, 2);
        let revs: BTreeSet<[u8; 32]> = active.values().copied().collect();
        conn.execute("DELETE FROM memory_rev WHERE logical_id = 'M-0001'", [])
            .unwrap();
        assert_eq!(
            load_memory_revs_by_hash(&conn, &revs).unwrap_err().code,
            ErrorCode::Corrupt
        );
    }
}
