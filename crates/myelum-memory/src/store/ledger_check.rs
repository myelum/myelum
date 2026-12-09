//! Operator `check` (full SQLite integrity, external-content FTS5 check, deduplicated radix
//! bucket checks, active/archived disjointness, blocked-story projection, and hash chain).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, params};

use crate::contract::{DomainError, ErrorCode};
use crate::core::ledger::{
    SnapshotPreimage, TicketRevPreimage, bucket_index, hash_edge_bucket, hash_id_rev_bucket,
    hash_memory_rev, hash_memory_text, hash_set_root, hash_snapshot, hash_ticket_rev,
};
use crate::core::tickets::validate_ticket_graph;
use crate::store::ledger::{LedgerStore, SnapshotHeader, decode_snapshot_header_row};
use crate::store::ledger_boot::load_blocked_stories;
use crate::store::ledger_commit::preimage_from_stored;
use crate::store::ledger_sets::{
    IdSetKind, blob_to_hash, load_edge_set, load_id_set_map, load_memory_rev, load_ticket_rev,
    unpack_buckets,
};

impl LedgerStore {
    /// Operator `check`: full logical, structural, FTS5 content, DAG projection, and hash check.
    pub fn deep_check(&self) -> Result<u64, DomainError> {
        deep_check_conn(&self.conn, &self.project_id)
    }

    /// Operator `--read-only check`: runs every read-only integrity check and skips SQLite's
    /// writable FTS5 `integrity-check` command.
    pub fn deep_check_read_only(&self) -> Result<u64, DomainError> {
        deep_check_conn_mode(&self.conn, &self.project_id, false)
    }
}

/// Runs the full deep integrity check in a single consistent savepoint transaction
/// (works on both standalone connections and inside active migration transactions).
pub fn deep_check_conn(conn: &Connection, project_id: &str) -> Result<u64, DomainError> {
    deep_check_conn_mode(conn, project_id, true)
}

fn deep_check_conn_mode(
    conn: &Connection,
    project_id: &str,
    verify_fts: bool,
) -> Result<u64, DomainError> {
    conn.execute_batch("SAVEPOINT engram_deep_check;")
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed starting check savepoint"))?;
    let res = deep_check_inner(conn, project_id, verify_fts);
    let _ = conn.execute_batch("RELEASE SAVEPOINT engram_deep_check;");
    res
}

fn deep_check_inner(
    conn: &Connection,
    project_id: &str,
    verify_fts: bool,
) -> Result<u64, DomainError> {
    let ic: Vec<String> = {
        let mut stmt = conn
            .prepare("PRAGMA integrity_check")
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "integrity_check prep failed"))?;
        stmt.query_map([], |r| r.get(0))
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "integrity_check run failed"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "integrity_check decode failed"))?
    };
    if ic.len() != 1 || ic[0] != "ok" {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "SQLite integrity_check failed",
        ));
    }
    let fk_issues: i64 = conn
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "foreign_key_check failed"))?;
    if fk_issues != 0 {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "SQLite foreign_key_check detected orphaned references",
        ));
    }
    if verify_fts {
        // rank=1 instructs SQLite FTS5 to verify external content against `memory_text` row-by-row.
        conn.execute(
            "INSERT INTO memory_fts(memory_fts, rank) VALUES('integrity-check', 1)",
            [],
        )
        .map_err(|_| {
            DomainError::new(
                ErrorCode::Corrupt,
                "memory_fts external-content integrity-check failed",
            )
        })?;
    }

    verify_revision_hashes(conn)?;
    verify_id_sets(conn)?;
    verify_edge_sets(conn)?;
    let snaps = verify_snapshot_chain(conn, project_id)?;
    verify_memory_set_invariants(conn, &snaps)?;
    verify_blocked_projections(conn, &snaps)?;
    Ok(snaps.len() as u64)
}

fn verify_revision_hashes(conn: &Connection) -> Result<(), DomainError> {
    let mut tstmt = conn
        .prepare("SELECT text_hash, text FROM memory_text")
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: memory_text scan failed"))?;
    let trows = tstmt
        .query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: memory_text query failed"))?;
    for row in trows {
        let (stored, text) =
            row.map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: text decode failed"))?;
        if stored.as_slice() != hash_memory_text(&text).as_slice() {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "memory_text hash mismatch",
            ));
        }
    }

    let mut mstmt = conn
        .prepare("SELECT rev FROM memory_rev")
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: memory_rev scan failed"))?;
    let mrevs: Vec<Vec<u8>> = mstmt
        .query_map([], |r| r.get(0))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: memory_rev query failed"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: rev decode failed"))?;
    for rev_b in mrevs {
        let rev_h = blob_to_hash(&rev_b)?;
        let m = load_memory_rev(conn, &rev_h)?;
        let expected = hash_memory_rev(&preimage_from_stored(&m, m.archived, m.last_touch));
        if expected != rev_h {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "memory_rev digest mismatch",
            ));
        }
    }

    let mut kstmt = conn
        .prepare("SELECT rev FROM ticket_rev")
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: ticket_rev scan failed"))?;
    let krevs: Vec<Vec<u8>> = kstmt
        .query_map([], |r| r.get(0))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: ticket_rev query failed"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: ticket decode failed"))?;
    for rev_b in krevs {
        let rev_h = blob_to_hash(&rev_b)?;
        let t = load_ticket_rev(conn, &rev_h)?;
        let expected = hash_ticket_rev(&TicketRevPreimage {
            id: t.record.id,
            kind: t.record.kind,
            epic: t.record.epic,
            title: t.record.title,
            priority: t.record.priority,
            owner: t.record.owner,
            acceptance: t.record.acceptance,
            status: t.record.status,
        });
        if expected != rev_h {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "ticket_rev digest mismatch",
            ));
        }
    }
    Ok(())
}

fn verify_id_sets(conn: &Connection) -> Result<(), DomainError> {
    let specs = [
        (
            "active_memory_set_roots",
            "active_memory_buckets",
            "active_memory_bucket_members",
            "engram.v1.bucket.active_memory",
            "engram.v1.set.active_memory",
        ),
        (
            "archived_memory_set_roots",
            "archived_memory_buckets",
            "archived_memory_bucket_members",
            "engram.v1.bucket.archived_memory",
            "engram.v1.set.archived_memory",
        ),
        (
            "ticket_set_roots",
            "ticket_buckets",
            "ticket_bucket_members",
            "engram.v1.bucket.ticket",
            "engram.v1.set.ticket",
        ),
    ];
    for (roots_tbl, buckets_tbl, members_tbl, bucket_tag, set_tag) in specs {
        verify_one_id_set_family(
            conn,
            roots_tbl,
            buckets_tbl,
            members_tbl,
            bucket_tag,
            set_tag,
        )?;
    }
    Ok(())
}

fn verify_one_id_set_family(
    conn: &Connection,
    roots_tbl: &str,
    buckets_tbl: &str,
    members_tbl: &str,
    bucket_tag: &str,
    set_tag: &str,
) -> Result<(), DomainError> {
    let mut stmt = conn
        .prepare(&format!("SELECT root_hash, buckets FROM {roots_tbl}"))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: set root scan failed"))?;
    let roots: Vec<(Vec<u8>, Vec<u8>)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: set root query failed"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: set root decode failed"))?;

    let exists_sql = format!("SELECT 1 FROM {buckets_tbl} WHERE bucket_hash = ?1");
    let member_sql = format!("SELECT logical_id, rev FROM {members_tbl} WHERE bucket_hash = ?1");
    let mut verified_with_idx: HashSet<(u8, [u8; 32])> = HashSet::new();
    let mut verified_any: HashSet<[u8; 32]> = HashSet::new();
    for (rh, bb) in roots {
        let buckets = unpack_buckets(&bb)?;
        if hash_set_root(set_tag, &buckets).as_slice() != rh.as_slice() {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "set root hash mismatch",
            ));
        }
        for (idx, bhash) in buckets.iter().enumerate() {
            let bucket_idx = idx as u8;
            if verified_with_idx.insert((bucket_idx, *bhash)) {
                verify_one_id_bucket(
                    conn,
                    &exists_sql,
                    &member_sql,
                    bucket_tag,
                    Some(bucket_idx),
                    bhash,
                )?;
                verified_any.insert(*bhash);
            }
        }
    }
    // Also independently verify any stored bucket row not already checked via a root.
    let mut bstmt = conn
        .prepare(&format!("SELECT bucket_hash FROM {buckets_tbl}"))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: bucket table scan failed"))?;
    let all_buckets: Vec<Vec<u8>> = bstmt
        .query_map([], |r| r.get(0))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: bucket table query failed"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: bucket hash decode failed"))?;
    for raw_bh in all_buckets {
        let bh = blob_to_hash(&raw_bh)?;
        if verified_any.insert(bh) {
            verify_one_id_bucket(conn, &exists_sql, &member_sql, bucket_tag, None, &bh)?;
        }
    }
    Ok(())
}

fn verify_one_id_bucket(
    conn: &Connection,
    exists_sql: &str,
    member_sql: &str,
    bucket_tag: &str,
    expected_idx: Option<u8>,
    bhash: &[u8; 32],
) -> Result<(), DomainError> {
    let exists: Option<i64> = conn
        .query_row(exists_sql, params![bhash.as_slice()], |r| r.get(0))
        .optional()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: bucket existence failed"))?;
    if exists.is_none() {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "referenced bucket row is missing",
        ));
    }
    let mut mstmt = conn
        .prepare_cached(member_sql)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: bucket prep failed"))?;
    let raw: Vec<(String, Vec<u8>)> = mstmt
        .query_map(params![bhash.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: bucket read failed"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: member decode"))?;
    let mut members = Vec::with_capacity(raw.len());
    for (id, r) in raw {
        if let Some(exp) = expected_idx
            && bucket_index(&id) != exp
        {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "bucket member resides in wrong radix partition",
            ));
        }
        members.push((id, blob_to_hash(&r)?));
    }
    if hash_id_rev_bucket(bucket_tag, &members) != *bhash {
        return Err(DomainError::new(ErrorCode::Corrupt, "bucket hash mismatch"));
    }
    Ok(())
}

fn verify_edge_sets(conn: &Connection) -> Result<(), DomainError> {
    let mut stmt = conn
        .prepare("SELECT root_hash, buckets FROM edge_set_roots")
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: edge root scan failed"))?;
    let roots: Vec<(Vec<u8>, Vec<u8>)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: edge root query failed"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: edge root decode failed"))?;

    let mut verified_with_idx: HashSet<(u8, [u8; 32])> = HashSet::new();
    let mut verified_any: HashSet<[u8; 32]> = HashSet::new();
    for (rh, bb) in roots {
        let buckets = unpack_buckets(&bb)?;
        if hash_set_root("engram.v1.set.edge", &buckets).as_slice() != rh.as_slice() {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "edge set root mismatch",
            ));
        }
        for (idx, bhash) in buckets.iter().enumerate() {
            let bucket_idx = idx as u8;
            if verified_with_idx.insert((bucket_idx, *bhash)) {
                verify_one_edge_bucket(conn, Some(bucket_idx), bhash)?;
                verified_any.insert(*bhash);
            }
        }
    }
    let mut bstmt = conn
        .prepare("SELECT bucket_hash FROM edge_buckets")
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: edge bucket scan failed"))?;
    let all_buckets: Vec<Vec<u8>> = bstmt
        .query_map([], |r| r.get(0))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: edge bucket query failed"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: edge bucket decode failed"))?;
    for raw_bh in all_buckets {
        let bh = blob_to_hash(&raw_bh)?;
        if verified_any.insert(bh) {
            verify_one_edge_bucket(conn, None, &bh)?;
        }
    }
    Ok(())
}

fn verify_one_edge_bucket(
    conn: &Connection,
    expected_idx: Option<u8>,
    bhash: &[u8; 32],
) -> Result<(), DomainError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM edge_buckets WHERE bucket_hash = ?1",
            params![bhash.as_slice()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: edge bucket existence failed"))?;
    if exists.is_none() {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "referenced edge bucket row is missing",
        ));
    }
    let mut mstmt = conn
        .prepare_cached("SELECT story, requires FROM edge_bucket_members WHERE bucket_hash = ?1")
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: edge prep failed"))?;
    let members: Vec<(String, String)> = mstmt
        .query_map(params![bhash.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: edge read failed"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: edge decode"))?;
    for (story, _) in &members {
        if let Some(exp) = expected_idx
            && bucket_index(story) != exp
        {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "edge bucket member resides in wrong radix partition",
            ));
        }
    }
    if hash_edge_bucket(&members) != *bhash {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "edge bucket hash mismatch",
        ));
    }
    Ok(())
}

fn verify_snapshot_chain(
    conn: &Connection,
    project_id: &str,
) -> Result<Vec<SnapshotHeader>, DomainError> {
    let mut stmt = conn
        .prepare(
            "SELECT hash, seq, parent, restored_from, at, actor, message,
                    active_memory_set, archived_memory_set, ticket_set, edge_set, changes_digest
             FROM snapshots ORDER BY seq ASC",
        )
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: snapshot scan failed"))?;
    let snaps: Vec<SnapshotHeader> = stmt
        .query_map([], decode_snapshot_header_row)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: snapshot query failed"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: snapshot decode failed"))?
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    if snaps.is_empty() {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "ledger contains zero snapshots; missing genesis",
        ));
    }

    let mut prev_hash: Option<[u8; 32]> = None;
    for (idx, snap) in snaps.iter().enumerate() {
        if snap.seq != idx as i64 || snap.parent != prev_hash {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "snapshot parent chain or seq is broken",
            ));
        }
        let expected = hash_snapshot(&SnapshotPreimage {
            project_id: project_id.to_owned(),
            seq: snap.seq,
            parent: snap.parent,
            restored_from: snap.restored_from,
            active_memory_set: snap.active_memory_set,
            archived_memory_set: snap.archived_memory_set,
            ticket_set: snap.ticket_set,
            edge_set: snap.edge_set,
            changes_digest: snap.changes_digest,
            message: snap.message.clone(),
            actor: snap.actor.clone(),
            at: snap.at,
        });
        if expected != snap.hash {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "snapshot hash recomputation mismatch",
            ));
        }
        prev_hash = Some(snap.hash);
    }
    Ok(snaps)
}

fn verify_memory_set_invariants(
    conn: &Connection,
    snaps: &[SnapshotHeader],
) -> Result<(), DomainError> {
    let mut rev_archived: HashMap<[u8; 32], bool> = HashMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT rev, archived FROM memory_rev")
            .map_err(|_| {
                DomainError::new(ErrorCode::Corrupt, "check: memory_rev flag scan failed")
            })?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, bool>(1)?)))
            .map_err(|_| {
                DomainError::new(ErrorCode::Corrupt, "check: memory_rev flag query failed")
            })?;
        for row in rows {
            let (raw_rev, archived) =
                row.map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: rev flag decode"))?;
            rev_archived.insert(blob_to_hash(&raw_rev)?, archived);
        }
    }
    let mut checked_pairs: HashSet<([u8; 32], [u8; 32])> = HashSet::new();
    for snap in snaps {
        if !checked_pairs.insert((snap.active_memory_set, snap.archived_memory_set)) {
            continue;
        }
        let (active_map, _) =
            load_id_set_map(conn, IdSetKind::ActiveMemory, &snap.active_memory_set)?;
        let (archived_map, _) =
            load_id_set_map(conn, IdSetKind::ArchivedMemory, &snap.archived_memory_set)?;
        for (id, rev) in &active_map {
            if archived_map.contains_key(id) {
                return Err(DomainError::new(
                    ErrorCode::Corrupt,
                    "memory id appears in both active and archived sets",
                ));
            }
            if rev_archived.get(rev) != Some(&false) {
                return Err(DomainError::new(
                    ErrorCode::Corrupt,
                    "active_memory_set references archived or missing memory_rev",
                ));
            }
        }
        for rev in archived_map.values() {
            if rev_archived.get(rev) != Some(&true) {
                return Err(DomainError::new(
                    ErrorCode::Corrupt,
                    "archived_memory_set references active or missing memory_rev",
                ));
            }
        }
    }
    Ok(())
}

fn verify_blocked_projections(
    conn: &Connection,
    snaps: &[SnapshotHeader],
) -> Result<(), DomainError> {
    let mut checked_pairs: BTreeSet<([u8; 32], [u8; 32])> = BTreeSet::new();
    let empty_transitioned = BTreeSet::new();
    for snap in snaps {
        let pair = (snap.ticket_set, snap.edge_set);
        if !checked_pairs.insert(pair) {
            continue;
        }
        let (tmap, _) = load_id_set_map(conn, IdSetKind::Ticket, &snap.ticket_set)?;
        let (edges, _) = load_edge_set(conn, &snap.edge_set)?;
        let mut tickets = BTreeMap::new();
        for (id, rev) in &tmap {
            tickets.insert(id.clone(), load_ticket_rev(conn, rev)?.record);
        }
        let recomputed = validate_ticket_graph(&tickets, &edges, &empty_transitioned)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "stored ticket DAG is invalid"))?;
        let stored = load_blocked_stories(conn, &snap.ticket_set, &snap.edge_set)?;
        if stored != recomputed.blocked_stories {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "materialized blocked_stories projection does not match ticket DAG",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit regression tests for INV-MEM-3 deep_check memory set invariants"
)]
mod tests {
    use std::fs;

    use super::*;
    use crate::contract::{MemoryKind, OutcomeCounts, VerificationStatus};
    use crate::core::ledger::MemoryRevPreimage;
    use crate::store::ledger::load_head_snapshot_tx;
    use crate::store::ledger_sets::{
        insert_memory_rev, intern_memory_text, persist_id_set_updates,
    };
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

    fn seed_memory_rev(tx: &rusqlite::Transaction<'_>, id: &str, archived: bool) -> [u8; 32] {
        let (text_id, text_hash) = intern_memory_text(tx, "inv-mem-3 test body").unwrap();
        let pre = MemoryRevPreimage {
            id: id.to_owned(),
            kind: MemoryKind::Decision,
            text_hash,
            story: None,
            archived,
            pinned: false,
            last_touch: 1_795_700_000,
            origin: "admin".to_owned(),
            verification_status: VerificationStatus::Unverified,
            evidence: None,
            supersedes: Vec::new(),
            contradicts: Vec::new(),
            scope_paths: Vec::new(),
            title: None,
            extra_evidence: Vec::new(),
            draft: false,
            expires_at: None,
            session: None,
            outcomes: OutcomeCounts::default(),
            predicate: None,
        };
        insert_memory_rev(tx, &pre, text_id).unwrap()
    }

    fn append_forged_snapshot(
        store: &mut LedgerStore,
        active: &BTreeMap<String, [u8; 32]>,
        archived: &BTreeMap<String, [u8; 32]>,
    ) {
        let project_id = store.project_id().to_owned();
        store
            .run_write_tx(
                || 1_795_700_100,
                |tx, now| {
                    let head = load_head_snapshot_tx(tx)?;
                    let (_, active_buckets) =
                        load_id_set_map(tx, IdSetKind::ActiveMemory, &head.active_memory_set)?;
                    let (_, archived_buckets) =
                        load_id_set_map(tx, IdSetKind::ArchivedMemory, &head.archived_memory_set)?;
                    let active_touched: BTreeSet<u8> =
                        active.keys().map(|id| bucket_index(id)).collect();
                    let archived_touched: BTreeSet<u8> =
                        archived.keys().map(|id| bucket_index(id)).collect();
                    let active_root = persist_id_set_updates(
                        tx,
                        IdSetKind::ActiveMemory,
                        &active_buckets,
                        active,
                        &active_touched,
                    )?;
                    let archived_root = persist_id_set_updates(
                        tx,
                        IdSetKind::ArchivedMemory,
                        &archived_buckets,
                        archived,
                        &archived_touched,
                    )?;
                    let changes_digest = [0u8; 32];
                    let snap_hash = hash_snapshot(&SnapshotPreimage {
                        project_id: project_id.clone(),
                        seq: head.seq + 1,
                        parent: Some(head.hash),
                        restored_from: None,
                        active_memory_set: active_root,
                        archived_memory_set: archived_root,
                        ticket_set: head.ticket_set,
                        edge_set: head.edge_set,
                        changes_digest,
                        message: "forged".to_owned(),
                        actor: "admin".to_owned(),
                        at: now,
                    });
                    tx.execute(
                        "INSERT INTO snapshots (
                            hash, seq, parent, restored_from, at, actor, message,
                            active_memory_set, archived_memory_set, ticket_set, edge_set, changes_digest
                         ) VALUES (?1, ?2, ?3, NULL, ?4, 'admin', 'forged', ?5, ?6, ?7, ?8, ?9)",
                        params![
                            snap_hash.as_slice(),
                            head.seq + 1,
                            head.hash.as_slice(),
                            now,
                            active_root.as_slice(),
                            archived_root.as_slice(),
                            head.ticket_set.as_slice(),
                            head.edge_set.as_slice(),
                            changes_digest.as_slice()
                        ],
                    )
                    .unwrap();
                    Ok(())
                },
            )
            .unwrap();
    }

    #[test]
    fn inv_mem_3_deep_check_rejects_overlapping_active_and_archived_sets() {
        let (_tmp, mut store) = make_ledger();
        let (active_rev, archived_rev) = store
            .run_write_tx(
                || 1_795_700_050,
                |tx, _| {
                    Ok((
                        seed_memory_rev(tx, "M-OVERLAP", false),
                        seed_memory_rev(tx, "M-OVERLAP", true),
                    ))
                },
            )
            .unwrap();
        let active = BTreeMap::from([("M-OVERLAP".to_owned(), active_rev)]);
        let archived = BTreeMap::from([("M-OVERLAP".to_owned(), archived_rev)]);
        append_forged_snapshot(&mut store, &active, &archived);

        let err = store
            .deep_check()
            .expect_err("deep_check must reject memory present in both active and archived sets");
        assert_eq!(err.code, ErrorCode::Corrupt);
    }

    #[test]
    fn inv_mem_3_deep_check_rejects_archived_rev_inside_active_set() {
        let (_tmp, mut store) = make_ledger();
        let archived_rev = store
            .run_write_tx(
                || 1_795_700_050,
                |tx, _| Ok(seed_memory_rev(tx, "M-WRONG", true)),
            )
            .unwrap();
        let active = BTreeMap::from([("M-WRONG".to_owned(), archived_rev)]);
        let archived = BTreeMap::new();
        append_forged_snapshot(&mut store, &active, &archived);

        let err = store
            .deep_check()
            .expect_err("deep_check must reject archived=true rev in active_memory_set");
        assert_eq!(err.code, ErrorCode::Corrupt);
    }
}
