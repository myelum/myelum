//! Copy-on-write 32-bucket sealed set persistence and full hash verification for `engram.db`.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::contract::{DomainError, ErrorCode};
use crate::core::ledger::{
    NUM_BUCKETS, bucket_index, hash_edge_bucket, hash_id_rev_bucket, hash_set_root,
};
use crate::store::map_sqlite_read_err;
pub use crate::store::rev_store::{
    StoredMemoryRev, StoredTicketRev, insert_memory_rev, insert_ticket_rev, intern_memory_text,
    load_memory_rev, load_memory_revs_by_hash, load_ticket_rev, load_ticket_revs,
};

/// Sealed set table family descriptor for the 3 id->rev sets.
#[derive(Debug, Clone, Copy)]
pub enum IdSetKind {
    ActiveMemory,
    ArchivedMemory,
    Ticket,
}

impl IdSetKind {
    const fn tables(
        self,
    ) -> (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    ) {
        match self {
            Self::ActiveMemory => (
                "active_memory_set_roots",
                "active_memory_buckets",
                "active_memory_bucket_members",
                "engram.v1.bucket.active_memory",
                "engram.v1.set.active_memory",
            ),
            Self::ArchivedMemory => (
                "archived_memory_set_roots",
                "archived_memory_buckets",
                "archived_memory_bucket_members",
                "engram.v1.bucket.archived_memory",
                "engram.v1.set.archived_memory",
            ),
            Self::Ticket => (
                "ticket_set_roots",
                "ticket_buckets",
                "ticket_bucket_members",
                "engram.v1.bucket.ticket",
                "engram.v1.set.ticket",
            ),
        }
    }
}

/// Fixed 32-element radix bucket digest array.
pub type BucketHashes = [[u8; 32]; NUM_BUCKETS];
/// Genesis empty set root digests `(active, archived, ticket, edge)`.
pub type EmptySetRoots = ([u8; 32], [u8; 32], [u8; 32], [u8; 32]);
/// Loaded id-to-revision map plus its 32 bucket digests.
pub type LoadedIdSet = (BTreeMap<String, [u8; 32]>, BucketHashes);
/// Loaded edge set plus its 32 bucket digests.
pub type LoadedEdgeSet = (BTreeSet<(String, String)>, BucketHashes);

/// Converts a SQLite 32-byte BLOB into `[u8; 32]`.
pub fn blob_to_hash(bytes: &[u8]) -> Result<[u8; 32], DomainError> {
    if bytes.len() != 32 {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "stored hash blob is not 32 bytes",
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Unpacks a 1024-byte `buckets` BLOB into 32 bucket hashes.
pub fn unpack_buckets(blob: &[u8]) -> Result<BucketHashes, DomainError> {
    let (chunks, rem) = blob.as_chunks::<32>();
    if !rem.is_empty() || chunks.len() != NUM_BUCKETS {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "stored set bucket vector is not 1024 bytes",
        ));
    }
    let mut out = [[0u8; 32]; NUM_BUCKETS];
    out.copy_from_slice(chunks);
    Ok(out)
}

/// Packs 32 bucket hashes into a 1024-byte BLOB.
#[must_use]
pub fn pack_buckets(buckets: &BucketHashes) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NUM_BUCKETS * 32);
    for b in buckets {
        buf.extend_from_slice(b);
    }
    buf
}

/// Seeds empty 32-bucket sets for genesis snapshot and returns `(active, archived, ticket, edge)` roots.
pub fn seed_empty_sets(tx: &Transaction<'_>) -> Result<EmptySetRoots, DomainError> {
    let active = write_empty_id_set(tx, IdSetKind::ActiveMemory)?;
    let archived = write_empty_id_set(tx, IdSetKind::ArchivedMemory)?;
    let ticket = write_empty_id_set(tx, IdSetKind::Ticket)?;
    let edge = write_empty_edge_set(tx)?;
    Ok((active, archived, ticket, edge))
}

fn write_empty_id_set(tx: &Transaction<'_>, kind: IdSetKind) -> Result<[u8; 32], DomainError> {
    let (roots_tbl, buckets_tbl, _, bucket_tag, set_tag) = kind.tables();
    let empty_bucket = hash_id_rev_bucket(bucket_tag, &[]);
    let mut buckets = [[0u8; 32]; NUM_BUCKETS];
    for (idx, slot) in buckets.iter_mut().enumerate() {
        *slot = empty_bucket;
        let sql = format!(
            "INSERT OR IGNORE INTO {buckets_tbl} (bucket_hash, bucket_idx) VALUES (?1, ?2)"
        );
        tx.execute(&sql, params![empty_bucket.as_slice(), idx as i64])
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed seeding empty bucket"))?;
    }
    let root = hash_set_root(set_tag, &buckets);
    let packed = pack_buckets(&buckets);
    let sql = format!("INSERT OR IGNORE INTO {roots_tbl} (root_hash, buckets) VALUES (?1, ?2)");
    tx.execute(&sql, params![root.as_slice(), packed.as_slice()])
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed seeding empty set root"))?;
    Ok(root)
}

fn write_empty_edge_set(tx: &Transaction<'_>) -> Result<[u8; 32], DomainError> {
    let empty_bucket = hash_edge_bucket(&[]);
    let mut buckets = [[0u8; 32]; NUM_BUCKETS];
    for (idx, slot) in buckets.iter_mut().enumerate() {
        *slot = empty_bucket;
        tx.execute(
            "INSERT OR IGNORE INTO edge_buckets (bucket_hash, bucket_idx) VALUES (?1, ?2)",
            params![empty_bucket.as_slice(), idx as i64],
        )
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed seeding empty edge bucket"))?;
    }
    let root = hash_set_root("engram.v1.set.edge", &buckets);
    let packed = pack_buckets(&buckets);
    tx.execute(
        "INSERT OR IGNORE INTO edge_set_roots (root_hash, buckets) VALUES (?1, ?2)",
        params![root.as_slice(), packed.as_slice()],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed seeding empty edge root"))?;
    Ok(root)
}

/// Loads ONLY the 32-element bucket vector for an id-set root (without walking bucket rows).
pub fn load_id_set_buckets(
    conn: &Connection,
    kind: IdSetKind,
    root_hash: &[u8; 32],
) -> Result<BucketHashes, DomainError> {
    let (roots_tbl, _, _, _, _) = kind.tables();
    let buckets_blob: Vec<u8> = conn
        .query_row(
            &format!("SELECT buckets FROM {roots_tbl} WHERE root_hash = ?1"),
            params![root_hash.as_slice()],
            |r| r.get(0),
        )
        .map_err(|e| map_sqlite_read_err(&e, "missing set root row"))?;
    unpack_buckets(&buckets_blob)
}

/// Point-checks whether one `logical_id` exists in its partitioned bucket without scanning other buckets.
pub fn lookup_id_in_set_bucket(
    conn: &Connection,
    kind: IdSetKind,
    buckets: &BucketHashes,
    logical_id: &str,
) -> Result<Option<[u8; 32]>, DomainError> {
    let (_, _, members_tbl, _, _) = kind.tables();
    let bhash = &buckets[usize::from(bucket_index(logical_id))];
    let rev: Option<Vec<u8>> = conn
        .query_row(
            &format!("SELECT rev FROM {members_tbl} WHERE bucket_hash = ?1 AND logical_id = ?2"),
            params![bhash.as_slice(), logical_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_sqlite_read_err(&e, "failed bucket point lookup"))?;
    rev.as_deref().map(blob_to_hash).transpose()
}

/// Loads all `(logical_id -> rev)` rows from a single bucket hash.
pub fn load_single_id_bucket(
    conn: &Connection,
    kind: IdSetKind,
    bhash: &[u8; 32],
) -> Result<BTreeMap<String, [u8; 32]>, DomainError> {
    let (_, _, members_tbl, _, _) = kind.tables();
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT logical_id, rev FROM {members_tbl} WHERE bucket_hash = ?1"
        ))
        .map_err(|e| map_sqlite_read_err(&e, "failed preparing single bucket read"))?;
    let rows = stmt
        .query_map(params![bhash.as_slice()], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .map_err(|e| map_sqlite_read_err(&e, "failed querying single bucket"))?;
    let mut map = BTreeMap::new();
    for row in rows {
        let (id, rev_bytes) =
            row.map_err(|e| map_sqlite_read_err(&e, "bucket member decode failed"))?;
        map.insert(id, blob_to_hash(&rev_bytes)?);
    }
    Ok(map)
}

/// Loads all `(logical_id -> rev)` pairs from an id-set root.
pub fn load_id_set_map(
    conn: &Connection,
    kind: IdSetKind,
    root_hash: &[u8; 32],
) -> Result<LoadedIdSet, DomainError> {
    let buckets = load_id_set_buckets(conn, kind, root_hash)?;
    let (_, _, members_tbl, _, _) = kind.tables();
    let mut unique_buckets: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut map = BTreeMap::new();
    let mut stmt = conn
        .prepare(&format!(
            "SELECT logical_id, rev FROM {members_tbl} WHERE bucket_hash = ?1"
        ))
        .map_err(|e| map_sqlite_read_err(&e, "failed preparing bucket read"))?;

    for bhash in &buckets {
        if !unique_buckets.insert(*bhash) {
            continue;
        }
        let rows = stmt
            .query_map(params![bhash.as_slice()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|e| map_sqlite_read_err(&e, "failed querying bucket members"))?;
        for row in rows {
            let (id, rev_bytes) =
                row.map_err(|e| map_sqlite_read_err(&e, "bucket member decode failed"))?;
            map.insert(id, blob_to_hash(&rev_bytes)?);
        }
    }
    Ok((map, buckets))
}

/// Persists updated id-set root by copying ONLY buckets listed in `touched_buckets`.
pub fn persist_id_set_updates(
    tx: &Transaction<'_>,
    kind: IdSetKind,
    old_buckets: &[[u8; 32]; NUM_BUCKETS],
    new_map: &BTreeMap<String, [u8; 32]>,
    touched_buckets: &BTreeSet<u8>,
) -> Result<[u8; 32], DomainError> {
    let (roots_tbl, buckets_tbl, members_tbl, bucket_tag, set_tag) = kind.tables();
    let mut new_buckets = *old_buckets;
    for &bidx in touched_buckets {
        let members: Vec<(String, [u8; 32])> = new_map
            .iter()
            .filter(|(id, _)| bucket_index(id) == bidx)
            .map(|(id, rev)| (id.clone(), *rev))
            .collect();
        let bhash = hash_id_rev_bucket(bucket_tag, &members);
        new_buckets[usize::from(bidx)] = bhash;
        tx.execute(
            &format!(
                "INSERT OR IGNORE INTO {buckets_tbl} (bucket_hash, bucket_idx) VALUES (?1, ?2)"
            ),
            params![bhash.as_slice(), i64::from(bidx)],
        )
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed inserting bucket"))?;
        let mut ins = tx
            .prepare_cached(&format!(
                "INSERT OR IGNORE INTO {members_tbl} (bucket_hash, logical_id, rev) VALUES (?1, ?2, ?3)"
            ))
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed preparing member insert"))?;
        for (id, rev) in &members {
            ins.execute(params![bhash.as_slice(), id, rev.as_slice()])
                .map_err(|_| {
                    DomainError::new(ErrorCode::IoError, "failed inserting bucket member")
                })?;
        }
    }
    let root = hash_set_root(set_tag, &new_buckets);
    let packed = pack_buckets(&new_buckets);
    tx.execute(
        &format!("INSERT OR IGNORE INTO {roots_tbl} (root_hash, buckets) VALUES (?1, ?2)"),
        params![root.as_slice(), packed.as_slice()],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed inserting set root"))?;
    Ok(root)
}

/// Loads all `(story, requires)` edges from an edge-set root.
pub fn load_edge_set(
    conn: &Connection,
    root_hash: &[u8; 32],
) -> Result<LoadedEdgeSet, DomainError> {
    let buckets_blob: Vec<u8> = conn
        .query_row(
            "SELECT buckets FROM edge_set_roots WHERE root_hash = ?1",
            params![root_hash.as_slice()],
            |r| r.get(0),
        )
        .map_err(|e| map_sqlite_read_err(&e, "missing edge_set_roots row"))?;
    let buckets = unpack_buckets(&buckets_blob)?;
    let mut unique = BTreeSet::new();
    let mut edges = BTreeSet::new();
    let mut stmt = conn
        .prepare("SELECT story, requires FROM edge_bucket_members WHERE bucket_hash = ?1")
        .map_err(|e| map_sqlite_read_err(&e, "failed preparing edge bucket read"))?;
    for bhash in &buckets {
        if !unique.insert(*bhash) {
            continue;
        }
        let rows = stmt
            .query_map(params![bhash.as_slice()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| map_sqlite_read_err(&e, "failed reading edge bucket"))?;
        for row in rows {
            let pair = row.map_err(|e| map_sqlite_read_err(&e, "edge decode failed"))?;
            edges.insert(pair);
        }
    }
    Ok((edges, buckets))
}

/// Persists updated edge-set root by copying ONLY touched buckets.
pub fn persist_edge_set_updates(
    tx: &Transaction<'_>,
    old_buckets: &[[u8; 32]; NUM_BUCKETS],
    new_edges: &BTreeSet<(String, String)>,
    touched_buckets: &BTreeSet<u8>,
) -> Result<[u8; 32], DomainError> {
    let mut new_buckets = *old_buckets;
    for &bidx in touched_buckets {
        let members: Vec<(String, String)> = new_edges
            .iter()
            .filter(|(story, _)| bucket_index(story) == bidx)
            .cloned()
            .collect();
        let bhash = hash_edge_bucket(&members);
        new_buckets[usize::from(bidx)] = bhash;
        tx.execute(
            "INSERT OR IGNORE INTO edge_buckets (bucket_hash, bucket_idx) VALUES (?1, ?2)",
            params![bhash.as_slice(), i64::from(bidx)],
        )
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed inserting edge bucket"))?;
        let mut ins = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO edge_bucket_members (bucket_hash, story, requires) VALUES (?1, ?2, ?3)",
            )
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed preparing edge insert"))?;
        for (s, r) in &members {
            ins.execute(params![bhash.as_slice(), s, r]).map_err(|_| {
                DomainError::new(ErrorCode::IoError, "failed inserting edge member")
            })?;
        }
    }
    let root = hash_set_root("engram.v1.set.edge", &new_buckets);
    let packed = pack_buckets(&new_buckets);
    tx.execute(
        "INSERT OR IGNORE INTO edge_set_roots (root_hash, buckets) VALUES (?1, ?2)",
        params![root.as_slice(), packed.as_slice()],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed inserting edge root"))?;
    Ok(root)
}
