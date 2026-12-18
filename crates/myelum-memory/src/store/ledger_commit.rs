//! Atomic commit change application, lazy archive bucket access, and write-time pin admission.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, Transaction, params_from_iter};

use crate::contract::{ChangeOp, CommitAppliedSummary, DomainError, ErrorCode, SimilarPut};
use crate::core::ledger::{MAX_ACTIVE_MEMORIES, bucket_index};
use crate::core::query::STOP_WORDS;
pub use crate::store::commit_memory::preimage_from_stored;
use crate::store::commit_memory::{
    apply_memory_lifecycle, apply_memory_outcome, apply_memory_pin, apply_memory_promote,
    apply_memory_put, validate_pins_on_commit,
};
use crate::store::ledger::SnapshotHeader;
use crate::store::ledger_read::{query_memory_fts_relaxed_ids, unicode61_tokens};
use crate::store::ledger_sets::{
    BucketHashes, IdSetKind, load_id_set_buckets, load_id_set_map, load_single_id_bucket,
    lookup_id_in_set_bucket, persist_id_set_updates,
};
use crate::store::map_sqlite_read_err;

/// Stored puts of one commit that get an `applied.similar` check, and the ids reported for each.
const SIMILAR_PUTS: u32 = 8;
const SIMILAR_IDS: usize = 3;
/// SQLite `IN (...)` batch size matching `rev_store::MEMORY_REV_BATCH`.
const REV_TEXT_BATCH: usize = 900;

/// Result of validating and persisting CoW bucket updates for one commit.
pub struct AppliedCommit {
    pub active_root: [u8; 32],
    pub archived_root: [u8; 32],
    pub ticket_root: [u8; 32],
    pub edge_root: [u8; 32],
    pub applied: CommitAppliedSummary,
}

/// Lazily loads only archive buckets touched by `memory.archive` / `memory.restore` so ordinary
/// commits and touches never walk the archive (`ARCHITECTURE.md:103`).
pub(crate) struct LazyArchiveBuckets {
    buckets: BucketHashes,
    loaded: BTreeMap<u8, BTreeMap<String, [u8; 32]>>,
}

impl LazyArchiveBuckets {
    fn new(buckets: BucketHashes) -> Self {
        Self {
            buckets,
            loaded: BTreeMap::new(),
        }
    }

    pub(crate) fn contains(&self, tx: &Transaction<'_>, id: &str) -> Result<bool, DomainError> {
        let bidx = bucket_index(id);
        if let Some(bucket_map) = self.loaded.get(&bidx) {
            return Ok(bucket_map.contains_key(id));
        }
        Ok(lookup_id_in_set_bucket(tx, IdSetKind::ArchivedMemory, &self.buckets, id)?.is_some())
    }

    pub(crate) fn ensure_bucket_mut(
        &mut self,
        tx: &Transaction<'_>,
        bidx: u8,
    ) -> Result<&mut BTreeMap<String, [u8; 32]>, DomainError> {
        if !self.loaded.contains_key(&bidx) {
            let bhash = &self.buckets[usize::from(bidx)];
            let rows = load_single_id_bucket(tx, IdSetKind::ArchivedMemory, bhash)?;
            self.loaded.insert(bidx, rows);
        }
        self.loaded
            .get_mut(&bidx)
            .ok_or_else(|| DomainError::new(ErrorCode::InternalError, "archive bucket missing"))
    }

    fn flattened_touched(&self, touched: &BTreeSet<u8>) -> BTreeMap<String, [u8; 32]> {
        let mut flat = BTreeMap::new();
        for bidx in touched {
            let Some(rows) = self.loaded.get(bidx) else {
                continue;
            };
            flat.extend(rows.iter().map(|(id, rev)| (id.clone(), *rev)));
        }
        flat
    }
}

/// Applies ordered `changes[]` onto `head`, validates caps/pins, and persists only touched
/// memory buckets while carrying `head.ticket_set` and `head.edge_set` unchanged for v6 parity.
pub fn apply_commit_changes(
    tx: &Transaction<'_>,
    head: &SnapshotHeader,
    changes: &[ChangeOp],
    now_secs: i64,
) -> Result<AppliedCommit, DomainError> {
    let (mut active_map, active_buckets) =
        load_id_set_map(tx, IdSetKind::ActiveMemory, &head.active_memory_set)?;
    let archived_buckets =
        load_id_set_buckets(tx, IdSetKind::ArchivedMemory, &head.archived_memory_set)?;
    let mut archived = LazyArchiveBuckets::new(archived_buckets);

    let mut st = CommitMutState {
        active_map: &mut active_map,
        archived: &mut archived,
        touched_active: BTreeSet::new(),
        touched_archived: BTreeSet::new(),
        applied: CommitAppliedSummary::default(),
    };
    for op in changes {
        apply_single_change(tx, op, now_secs, &mut st)?;
    }
    let CommitMutState {
        touched_active,
        touched_archived,
        applied: summary,
        ..
    } = st;

    if active_map.len() > MAX_ACTIVE_MEMORIES {
        return Err(DomainError::new(
            ErrorCode::CapacityLimit,
            "active memory count exceeds 4096 limit",
        ));
    }
    validate_pins_on_commit(tx, &head.active_memory_set, &active_map)?;

    let active_root = if touched_active.is_empty() {
        head.active_memory_set
    } else {
        persist_id_set_updates(
            tx,
            IdSetKind::ActiveMemory,
            &active_buckets,
            &active_map,
            &touched_active,
        )?
    };
    let archived_root = if touched_archived.is_empty() {
        head.archived_memory_set
    } else {
        let flat = archived.flattened_touched(&touched_archived);
        persist_id_set_updates(
            tx,
            IdSetKind::ArchivedMemory,
            &archived_buckets,
            &flat,
            &touched_archived,
        )?
    };

    Ok(AppliedCommit {
        active_root,
        archived_root,
        ticket_root: head.ticket_set,
        edge_root: head.edge_set,
        applied: summary,
    })
}

pub(crate) struct CommitMutState<'a> {
    pub(crate) active_map: &'a mut BTreeMap<String, [u8; 32]>,
    pub(crate) archived: &'a mut LazyArchiveBuckets,
    pub(crate) touched_active: BTreeSet<u8>,
    pub(crate) touched_archived: BTreeSet<u8>,
    pub(crate) applied: CommitAppliedSummary,
}

fn apply_single_change(
    tx: &Transaction<'_>,
    op: &ChangeOp,
    now_secs: i64,
    st: &mut CommitMutState<'_>,
) -> Result<(), DomainError> {
    match op {
        ChangeOp::MemoryPut { .. } => apply_memory_put(tx, op, now_secs, st),
        ChangeOp::MemoryTouch { .. }
        | ChangeOp::MemoryArchive { .. }
        | ChangeOp::MemoryRestore { .. } => apply_memory_lifecycle(tx, op, now_secs, st),
        ChangeOp::MemoryPin { .. } => apply_memory_pin(tx, op, now_secs, st),
        ChangeOp::MemoryOutcomeOp { .. } => apply_memory_outcome(tx, op, st),
        ChangeOp::MemoryPromote { .. } => apply_memory_promote(tx, op, st),
    }
}

/// Extracts normalized non-stopword alphanumeric tokens from memory text.
fn normalized_content_tokens(text: &str) -> BTreeSet<String> {
    unicode61_tokens(text)
        .into_iter()
        .filter(|w| !STOP_WORDS.contains(&w.as_str()))
        .collect()
}

/// Records `applied.similar` for a just-stored put `(id, text)`: up to three other active
/// memories whose normalized non-stopword token set reaches Jaccard similarity >= 0.5, in id order.
pub(crate) fn report_similar(
    conn: &Connection,
    active: &BTreeMap<String, [u8; 32]>,
    applied: &mut CommitAppliedSummary,
    (id, text): (&str, &str),
) -> Result<(), DomainError> {
    if applied.memories_put > SIMILAR_PUTS {
        return Ok(());
    }
    let query_set = normalized_content_tokens(text);
    if query_set.is_empty() {
        return Ok(());
    }
    let active_by_text = load_active_text_holders(conn, active, id)?;
    if active_by_text.is_empty() {
        return Ok(());
    }

    // By pigeonhole, any candidate with Jaccard >= 0.5 shares at least ceil(|Q|/2) tokens with Q,
    // so probing floor(|Q|/2) + 1 terms guarantees 100% recall while cutting FTS work on long text.
    let mut query_terms: Vec<String> = query_set.iter().cloned().collect();
    query_terms.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    query_terms.truncate(query_set.len() / 2 + 1);

    let matched_text_ids = query_memory_fts_relaxed_ids(conn, &query_terms)?;
    let read_err = |e| map_sqlite_read_err(&e, "failed reading candidate memory text");
    let mut text_stmt = conn
        .prepare_cached("SELECT text FROM memory_text WHERE text_id = ?1")
        .map_err(read_err)?;

    let mut ids = BTreeSet::new();
    for text_id in matched_text_ids {
        let Some(holders) = active_by_text.get(&text_id) else {
            continue;
        };
        let cand_text: String = text_stmt
            .query_row([text_id], |r| r.get(0))
            .map_err(read_err)?;
        let cand_set = normalized_content_tokens(&cand_text);
        if cand_set.is_empty() {
            continue;
        }
        let inter = query_set.intersection(&cand_set).count();
        let union = query_set.len() + cand_set.len() - inter;
        if inter.saturating_mul(2) >= union {
            ids.extend(holders.iter().map(|other| (*other).to_owned()));
        }
    }
    applied.similar.retain(|row| row.id != id);
    if !ids.is_empty() {
        applied.similar.push(SimilarPut {
            id: id.to_owned(),
            similar_ids: ids.into_iter().take(SIMILAR_IDS).collect(),
        });
    }
    Ok(())
}

/// Maps `text_id` to active logical IDs (excluding `exclude_id`) using bounded `IN (...)` queries.
fn load_active_text_holders<'a>(
    conn: &Connection,
    active: &'a BTreeMap<String, [u8; 32]>,
    exclude_id: &str,
) -> Result<BTreeMap<i64, Vec<&'a str>>, DomainError> {
    let mut rev_to_ids: BTreeMap<[u8; 32], Vec<&'a str>> = BTreeMap::new();
    for (logical_id, rev) in active {
        if logical_id != exclude_id {
            rev_to_ids
                .entry(*rev)
                .or_default()
                .push(logical_id.as_str());
        }
    }
    if rev_to_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let ordered: Vec<[u8; 32]> = rev_to_ids.keys().copied().collect();
    let mut by_text: BTreeMap<i64, Vec<&'a str>> = BTreeMap::new();
    let read_err = |e| map_sqlite_read_err(&e, "failed reading active memory text_ids");
    for chunk in ordered.chunks(REV_TEXT_BATCH) {
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT rev, text_id FROM memory_rev WHERE rev IN ({placeholders})");
        let mut stmt = conn.prepare(&sql).map_err(read_err)?;
        let rows = stmt
            .query_map(
                params_from_iter(chunk.iter().map(|rev| rev.as_slice())),
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)),
            )
            .map_err(read_err)?;
        for row in rows {
            let (rev_bytes, text_id) = row.map_err(read_err)?;
            let rev = crate::store::ledger_sets::blob_to_hash(&rev_bytes)?;
            if let Some(holders) = rev_to_ids.get(&rev) {
                by_text
                    .entry(text_id)
                    .or_default()
                    .extend(holders.iter().copied());
            }
        }
    }
    Ok(by_text)
}
