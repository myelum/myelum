//! Operator `check` (full SQLite integrity, external-content FTS5 check, deduplicated radix
//! bucket checks, active/archived disjointness, blocked-story projection, and hash chain).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use rusqlite::Connection;

use crate::contract::{DomainError, ErrorCode};
use crate::core::ledger::{
    NUM_BUCKETS, SnapshotPreimage, TicketRevPreimage, bucket_index, hash_edge_bucket,
    hash_id_rev_bucket, hash_memory_rev, hash_memory_text, hash_set_root, hash_snapshot,
    hash_ticket_rev,
};
use crate::core::tickets::{TicketRecord, validate_ticket_graph};
use crate::store::ledger::{LedgerStore, SnapshotHeader, decode_snapshot_header_row};
use crate::store::ledger_boot::load_blocked_stories;
use crate::store::ledger_commit::preimage_from_stored;
use crate::store::ledger_sets::{BucketHashes, blob_to_hash, unpack_buckets};
use crate::store::rev_store::{load_all_memory_revs, load_all_ticket_revs};

struct VerifiedBucketFamily<M> {
    roots: HashMap<[u8; 32], BucketHashes>,
    buckets: HashMap<[u8; 32], Vec<M>>,
}

type VerifiedIdSetFamily = VerifiedBucketFamily<(String, [u8; 32])>;
type VerifiedEdgeSetFamily = VerifiedBucketFamily<(String, String)>;

struct VerifiedIdSets {
    active: VerifiedIdSetFamily,
    archived: VerifiedIdSetFamily,
    ticket: VerifiedIdSetFamily,
}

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

    let (rev_archived, ticket_revs) = verify_revision_hashes(conn)?;
    let id_sets = verify_id_sets(conn)?;
    let edge_sets = verify_edge_sets(conn)?;
    let snaps = verify_snapshot_chain(conn, project_id)?;
    verify_memory_set_invariants(&id_sets.active, &id_sets.archived, &rev_archived, &snaps)?;
    verify_blocked_projections(conn, &id_sets.ticket, &edge_sets, &ticket_revs, &snaps)?;
    Ok(snaps.len() as u64)
}

type VerifiedRevs = (HashMap<[u8; 32], bool>, HashMap<[u8; 32], TicketRecord>);

fn verify_revision_hashes(conn: &Connection) -> Result<VerifiedRevs, DomainError> {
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

    let all_mrevs = load_all_memory_revs(conn)?;
    let mut rev_archived = HashMap::with_capacity(all_mrevs.len());
    for m in all_mrevs {
        let expected = hash_memory_rev(&preimage_from_stored(&m, m.archived, m.last_touch));
        if expected != m.rev {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "memory_rev digest mismatch",
            ));
        }
        rev_archived.insert(m.rev, m.archived);
    }

    let all_trevs = load_all_ticket_revs(conn)?;
    let mut ticket_revs = HashMap::with_capacity(all_trevs.len());
    for t in all_trevs {
        let expected = hash_ticket_rev(&TicketRevPreimage {
            id: t.record.id.clone(),
            kind: t.record.kind,
            epic: t.record.epic.clone(),
            title: t.record.title.clone(),
            priority: t.record.priority,
            owner: t.record.owner.clone(),
            acceptance: t.record.acceptance.clone(),
            status: t.record.status,
        });
        if expected != t.rev {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "ticket_rev digest mismatch",
            ));
        }
        ticket_revs.insert(t.rev, t.record);
    }
    Ok((rev_archived, ticket_revs))
}

fn verify_id_sets(conn: &Connection) -> Result<VerifiedIdSets, DomainError> {
    let active = verify_one_id_set_family(
        conn,
        "active_memory_set_roots",
        "active_memory_buckets",
        "active_memory_bucket_members",
        "engram.v1.bucket.active_memory",
        "engram.v1.set.active_memory",
    )?;
    let archived = verify_one_id_set_family(
        conn,
        "archived_memory_set_roots",
        "archived_memory_buckets",
        "archived_memory_bucket_members",
        "engram.v1.bucket.archived_memory",
        "engram.v1.set.archived_memory",
    )?;
    let ticket = verify_one_id_set_family(
        conn,
        "ticket_set_roots",
        "ticket_buckets",
        "ticket_bucket_members",
        "engram.v1.bucket.ticket",
        "engram.v1.set.ticket",
    )?;
    Ok(VerifiedIdSets {
        active,
        archived,
        ticket,
    })
}

fn load_grouped_bucket_members<M>(
    conn: &Connection,
    sql: &str,
    known_buckets: &HashSet<[u8; 32]>,
    decode_row: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<Result<([u8; 32], M), DomainError>>,
) -> Result<HashMap<[u8; 32], Vec<M>>, DomainError> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: member table prep failed"))?;
    let rows = stmt
        .query_map([], decode_row)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: member table query failed"))?;
    let mut out: HashMap<[u8; 32], Vec<M>> = HashMap::with_capacity(known_buckets.len());
    for row in rows {
        let (bh, member) =
            row.map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: member decode"))??;
        if !known_buckets.contains(&bh) {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "member row references missing bucket",
            ));
        }
        out.entry(bh).or_default().push(member);
    }
    Ok(out)
}

fn verify_one_id_set_family(
    conn: &Connection,
    roots_tbl: &str,
    buckets_tbl: &str,
    members_tbl: &str,
    bucket_tag: &str,
    set_tag: &str,
) -> Result<VerifiedIdSetFamily, DomainError> {
    let known_buckets = load_bucket_hash_set(conn, buckets_tbl)?;
    let sql = format!("SELECT bucket_hash, logical_id, rev FROM {members_tbl}");
    let members_by_bucket = load_grouped_bucket_members(conn, &sql, &known_buckets, |r| {
        let raw_bh: Vec<u8> = r.get(0)?;
        let id: String = r.get(1)?;
        let raw_rev: Vec<u8> = r.get(2)?;
        Ok(blob_to_hash(&raw_bh).and_then(|bh| Ok((bh, (id, blob_to_hash(&raw_rev)?)))))
    })?;
    verify_bucket_family(
        conn,
        roots_tbl,
        set_tag,
        known_buckets,
        members_by_bucket,
        |(id, _)| id.as_str(),
        |members| hash_id_rev_bucket(bucket_tag, members),
    )
}

fn verify_edge_sets(conn: &Connection) -> Result<VerifiedEdgeSetFamily, DomainError> {
    let known_buckets = load_bucket_hash_set(conn, "edge_buckets")?;
    let members_by_bucket = load_grouped_bucket_members(
        conn,
        "SELECT bucket_hash, story, requires FROM edge_bucket_members",
        &known_buckets,
        |r| {
            let raw_bh: Vec<u8> = r.get(0)?;
            let story: String = r.get(1)?;
            let requires: String = r.get(2)?;
            Ok(blob_to_hash(&raw_bh).map(|bh| (bh, (story, requires))))
        },
    )?;
    verify_bucket_family(
        conn,
        "edge_set_roots",
        "engram.v1.set.edge",
        known_buckets,
        members_by_bucket,
        |(story, _)| story.as_str(),
        hash_edge_bucket,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "generic radix-bucket family verifier shares root/partition/hash checks across id & edge sets"
)]
fn verify_bucket_family<M>(
    conn: &Connection,
    roots_tbl: &str,
    set_tag: &str,
    known_buckets: HashSet<[u8; 32]>,
    members_by_bucket: HashMap<[u8; 32], Vec<M>>,
    key_of: impl Fn(&M) -> &str,
    hash_bucket: impl Fn(&[M]) -> [u8; 32],
) -> Result<VerifiedBucketFamily<M>, DomainError> {
    let mut stmt = conn
        .prepare(&format!("SELECT root_hash, buckets FROM {roots_tbl}"))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: set root scan failed"))?;
    let raw_roots: Vec<(Vec<u8>, Vec<u8>)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: set root query failed"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: set root decode failed"))?;

    let mut roots = HashMap::with_capacity(raw_roots.len());
    let mut verified_with_idx: HashSet<(u8, [u8; 32])> = HashSet::new();
    let mut verified_hash: HashSet<[u8; 32]> = HashSet::with_capacity(known_buckets.len());
    for (rh, bb) in raw_roots {
        let rh_arr = blob_to_hash(&rh)?;
        let buckets = unpack_buckets(&bb)?;
        if hash_set_root(set_tag, &buckets) != rh_arr {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "set root hash mismatch",
            ));
        }
        roots.insert(rh_arr, buckets);
        for (idx, bhash) in buckets.iter().enumerate() {
            if !known_buckets.contains(bhash) {
                return Err(DomainError::new(
                    ErrorCode::Corrupt,
                    "referenced bucket row is missing",
                ));
            }
            let bucket_idx = idx as u8;
            if !verified_with_idx.insert((bucket_idx, *bhash)) {
                continue;
            }
            let members = members_by_bucket.get(bhash).map_or(&[][..], Vec::as_slice);
            if members
                .iter()
                .any(|m| bucket_index(key_of(m)) != bucket_idx)
            {
                return Err(DomainError::new(
                    ErrorCode::Corrupt,
                    "bucket member resides in wrong radix partition",
                ));
            }
            if verified_hash.insert(*bhash) && hash_bucket(members) != *bhash {
                return Err(DomainError::new(ErrorCode::Corrupt, "bucket hash mismatch"));
            }
        }
    }
    for bh in &known_buckets {
        if verified_hash.insert(*bh) {
            let members = members_by_bucket.get(bh).map_or(&[][..], Vec::as_slice);
            if hash_bucket(members) != *bh {
                return Err(DomainError::new(ErrorCode::Corrupt, "bucket hash mismatch"));
            }
        }
    }
    Ok(VerifiedBucketFamily {
        roots,
        buckets: members_by_bucket,
    })
}

fn load_bucket_hash_set(
    conn: &Connection,
    buckets_tbl: &str,
) -> Result<HashSet<[u8; 32]>, DomainError> {
    let mut bstmt = conn
        .prepare(&format!("SELECT bucket_hash FROM {buckets_tbl}"))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: bucket table scan failed"))?;
    let rows = bstmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: bucket table query failed"))?;
    let mut out = HashSet::new();
    for row in rows {
        let raw_bh =
            row.map_err(|_| DomainError::new(ErrorCode::Corrupt, "check: bucket hash decode"))?;
        out.insert(blob_to_hash(&raw_bh)?);
    }
    Ok(out)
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

fn corrupt(msg: &'static str) -> DomainError {
    DomainError::new(ErrorCode::Corrupt, msg)
}

fn verify_memory_set_invariants(
    active: &VerifiedIdSetFamily,
    archived: &VerifiedIdSetFamily,
    rev_archived: &HashMap<[u8; 32], bool>,
    snaps: &[SnapshotHeader],
) -> Result<(), DomainError> {
    let empty_active = hash_id_rev_bucket("engram.v1.bucket.active_memory", &[]);
    let empty_archived = hash_id_rev_bucket("engram.v1.bucket.archived_memory", &[]);
    let mut checked_active_buckets: HashSet<[u8; 32]> = HashSet::new();
    let mut checked_archived_buckets: HashSet<[u8; 32]> = HashSet::new();
    let mut checked_root_pairs: HashSet<([u8; 32], [u8; 32])> = HashSet::new();
    let mut checked_bucket_pairs: HashSet<([u8; 32], [u8; 32])> = HashSet::new();

    for snap in snaps {
        if !checked_root_pairs.insert((snap.active_memory_set, snap.archived_memory_set)) {
            continue;
        }
        let active_buckets = active
            .roots
            .get(&snap.active_memory_set)
            .ok_or_else(|| corrupt("missing active_memory root"))?;
        let archived_buckets = archived
            .roots
            .get(&snap.archived_memory_set)
            .ok_or_else(|| corrupt("missing archived_memory root"))?;

        for idx in 0..NUM_BUCKETS {
            let (ab, rb) = (active_buckets[idx], archived_buckets[idx]);
            if ab != empty_active && checked_active_buckets.insert(ab) {
                verify_bucket_archived_flag(&active.buckets, &ab, rev_archived, false)?;
            }
            if rb != empty_archived && checked_archived_buckets.insert(rb) {
                verify_bucket_archived_flag(&archived.buckets, &rb, rev_archived, true)?;
            }
            if ab != empty_active && rb != empty_archived && checked_bucket_pairs.insert((ab, rb)) {
                verify_buckets_disjoint(&active.buckets, &ab, &archived.buckets, &rb)?;
            }
        }
    }
    Ok(())
}

fn verify_bucket_archived_flag(
    buckets: &HashMap<[u8; 32], Vec<(String, [u8; 32])>>,
    bhash: &[u8; 32],
    rev_archived: &HashMap<[u8; 32], bool>,
    expected_archived: bool,
) -> Result<(), DomainError> {
    let members = buckets.get(bhash).map_or(&[][..], Vec::as_slice);
    if members
        .iter()
        .any(|(_, rev)| rev_archived.get(rev) != Some(&expected_archived))
    {
        return Err(corrupt(if expected_archived {
            "archived_memory_set references active or missing memory_rev"
        } else {
            "active_memory_set references archived or missing memory_rev"
        }));
    }
    Ok(())
}

fn verify_buckets_disjoint(
    active_buckets: &HashMap<[u8; 32], Vec<(String, [u8; 32])>>,
    ab: &[u8; 32],
    archived_buckets: &HashMap<[u8; 32], Vec<(String, [u8; 32])>>,
    rb: &[u8; 32],
) -> Result<(), DomainError> {
    let a = active_buckets.get(ab).map_or(&[][..], Vec::as_slice);
    let r = archived_buckets.get(rb).map_or(&[][..], Vec::as_slice);
    let (small, large) = if a.len() <= r.len() { (a, r) } else { (r, a) };
    let ids: HashSet<&str> = small.iter().map(|(id, _)| id.as_str()).collect();
    if large.iter().any(|(id, _)| ids.contains(id.as_str())) {
        return Err(corrupt(
            "memory id appears in both active and archived sets",
        ));
    }
    Ok(())
}

fn verify_blocked_projections(
    conn: &Connection,
    ticket_sets: &VerifiedIdSetFamily,
    edge_sets: &VerifiedEdgeSetFamily,
    ticket_revs: &HashMap<[u8; 32], TicketRecord>,
    snaps: &[SnapshotHeader],
) -> Result<(), DomainError> {
    let mut checked_pairs: HashSet<([u8; 32], [u8; 32])> = HashSet::new();
    let empty_transitioned = BTreeSet::new();
    for snap in snaps {
        if !checked_pairs.insert((snap.ticket_set, snap.edge_set)) {
            continue;
        }
        let t_buckets = ticket_sets
            .roots
            .get(&snap.ticket_set)
            .ok_or_else(|| DomainError::new(ErrorCode::Corrupt, "missing ticket_set root"))?;
        let e_buckets = edge_sets
            .roots
            .get(&snap.edge_set)
            .ok_or_else(|| DomainError::new(ErrorCode::Corrupt, "missing edge_set root"))?;

        let tickets = hydrate_tickets_from_family(ticket_sets, t_buckets, ticket_revs)?;
        let edges = collect_edges_from_family(edge_sets, e_buckets);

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

fn hydrate_tickets_from_family(
    ticket_sets: &VerifiedIdSetFamily,
    buckets: &BucketHashes,
    ticket_revs: &HashMap<[u8; 32], TicketRecord>,
) -> Result<BTreeMap<String, TicketRecord>, DomainError> {
    let mut tickets = BTreeMap::new();
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    for bh in buckets {
        if !seen.insert(*bh) {
            continue;
        }
        for (id, rev) in ticket_sets.buckets.get(bh).map_or(&[][..], Vec::as_slice) {
            let rec = ticket_revs
                .get(rev)
                .ok_or_else(|| DomainError::new(ErrorCode::Corrupt, "missing ticket_rev row"))?;
            tickets.insert(id.clone(), rec.clone());
        }
    }
    Ok(tickets)
}

fn collect_edges_from_family(
    edge_sets: &VerifiedEdgeSetFamily,
    buckets: &BucketHashes,
) -> BTreeSet<(String, String)> {
    let mut edges = BTreeSet::new();
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    for bh in buckets {
        if !seen.insert(*bh) {
            continue;
        }
        for edge in edge_sets.buckets.get(bh).map_or(&[][..], Vec::as_slice) {
            edges.insert(edge.clone());
        }
    }
    edges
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
        IdSetKind, insert_memory_rev, intern_memory_text, load_id_set_map, persist_id_set_updates,
    };
    use crate::store::{build_project_paths, compute_project_key, compute_root_id};
    use rusqlite::params;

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
