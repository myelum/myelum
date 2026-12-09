//! Worktree `cache.db` single-file and batched publishing (monotonic non-reused `file_gen`,
//! per-row fencing, and LRU payload eviction).

use std::collections::{BTreeSet, HashSet};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::contract::{DomainError, ErrorCode};
use crate::store::cache::{
    CachedFileRow, CachedSymbolRow, MAX_CACHE_DISK_BYTES, MAX_CACHE_PAYLOAD_BYTES, RowRestamp,
    WorktreeCache, is_sqlite_busy,
};
use crate::store::cache_bulk::{
    COLD_BULK_MIN_FILES, bulk_insert_cold_batch_tx, insert_calls_batched_tx, insert_file_row,
    insert_symbols_batched_tx, preallocate_symbol_vecs, push_file_symbols, read_next_cache_gens_tx,
    write_next_cache_gens_tx,
};
pub use crate::store::cache_rows::{CompactRecallCursorKey, RecallRankKey};
pub use crate::store::cache_search::{RecallSearchSnapshot, build_escaped_fts_query};
use crate::store::file_size_or_zero;
use crate::store::ledger_init::sidecar_path;

/// One pre-parsed file ready for fenced publication inside a batched `cache.db` transaction.
#[derive(Debug, Clone)]
pub struct PendingFilePublish {
    pub expected_file_gen: Option<u64>,
    pub file: CachedFileRow,
    pub symbols: Vec<CachedSymbolRow>,
}

/// Outcome counters for one batched `cache.db` publication transaction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchPublishOutcome {
    pub published: u32,
    pub busy_or_raced: u32,
    pub root_generation: Option<u64>,
}

pub(super) struct PendingFileRef<'a> {
    pub(super) expected_file_gen: Option<u64>,
    pub(super) file: &'a CachedFileRow,
    pub(super) symbols: &'a [CachedSymbolRow],
}

impl WorktreeCache {
    /// Publishes one parsed file atomically against `expected_file_gen` (observed BEFORE source I/O).
    /// Assigns a monotonic never-reused `file_gen` from `cache_meta.next_file_gen`.
    pub fn publish_file_symbols(
        &mut self,
        expected_file_gen: Option<u64>,
        file: &CachedFileRow,
        symbols: &[CachedSymbolRow],
    ) -> Result<Option<u64>, DomainError> {
        let single = [PendingFileRef {
            expected_file_gen,
            file,
            symbols,
        }];
        Ok(self.publish_batch_refs(&single)?.root_generation)
    }

    /// Publishes a batch of pre-parsed files inside ONE `BEGIN IMMEDIATE` transaction, checking
    /// disk cap, per-row `expected_file_gen`, LRU payload budget, and `cache_meta` update once.
    pub fn publish_file_symbols_batch(
        &mut self,
        batch: &[PendingFilePublish],
    ) -> Result<BatchPublishOutcome, DomainError> {
        let refs: Vec<PendingFileRef<'_>> = batch
            .iter()
            .map(|item| PendingFileRef {
                expected_file_gen: item.expected_file_gen,
                file: &item.file,
                symbols: &item.symbols,
            })
            .collect();
        self.publish_batch_refs(&refs)
    }

    fn publish_batch_refs(
        &mut self,
        batch: &[PendingFileRef<'_>],
    ) -> Result<BatchPublishOutcome, DomainError> {
        if batch.is_empty() {
            return Ok(BatchPublishOutcome::default());
        }
        let batch_count = u32::try_from(batch.len()).unwrap_or(u32::MAX);
        let wal = sidecar_path(&self.db_path, "-wal");
        let total_disk = file_size_or_zero(&self.db_path) + file_size_or_zero(&wal);
        if total_disk >= MAX_CACHE_DISK_BYTES {
            return Ok(BatchPublishOutcome {
                published: 0,
                busy_or_raced: batch_count,
                root_generation: None,
            });
        }

        let tx = match self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        {
            Ok(tx) => tx,
            Err(err) if is_sqlite_busy(&err) => {
                return Ok(BatchPublishOutcome {
                    published: 0,
                    busy_or_raced: batch_count,
                    root_generation: None,
                });
            }
            Err(_) => {
                return Err(DomainError::new(
                    ErrorCode::IoError,
                    "cache publish transaction failed",
                ));
            }
        };

        let cache_empty = batch.len() >= COLD_BULK_MIN_FILES && is_files_table_empty_tx(&tx)?;
        let fenced = if cache_empty {
            filter_fenced_empty_batch(batch)
        } else {
            filter_fenced_batch_tx(&tx, batch)?
        };
        if fenced.accepted.is_empty() {
            return Ok(BatchPublishOutcome {
                published: 0,
                busy_or_raced: fenced.busy_or_raced,
                root_generation: None,
            });
        }

        let next_root_gen = if cache_empty && fenced.accepted.len() >= COLD_BULK_MIN_FILES {
            bulk_insert_cold_batch_tx(&tx, &fenced.accepted)?
        } else {
            if !cache_empty {
                evict_lru_for_batch_tx(
                    &tx,
                    &fenced.accepted_paths,
                    fenced.replaced_bytes,
                    fenced.incoming_bytes,
                )?;
            }
            upsert_batch_files_and_symbols_tx(&tx, &fenced.accepted)?
        };
        let published = u32::try_from(fenced.accepted.len()).unwrap_or(u32::MAX);

        match tx.commit() {
            Ok(()) => Ok(BatchPublishOutcome {
                published,
                busy_or_raced: fenced.busy_or_raced,
                root_generation: Some(u64::try_from(next_root_gen).unwrap_or(1)),
            }),
            Err(err) if is_sqlite_busy(&err) => Ok(BatchPublishOutcome {
                published: 0,
                busy_or_raced: batch_count,
                root_generation: None,
            }),
            Err(_) => Err(DomainError::new(
                ErrorCode::IoError,
                "failed committing cache publish",
            )),
        }
    }

    /// Writes one `restamp` in its own commit, for callers with no watermark commit to carry it.
    /// A busy writer skips the stamp silently: it is an optimisation, not a correctness write.
    pub fn restamp_indexed_at_fenced(&mut self, restamp: &RowRestamp) -> Result<bool, DomainError> {
        match restamp_row(&self.conn, restamp) {
            Ok(n) => Ok(n > 0),
            Err(err) if is_sqlite_busy(&err) => Ok(false),
            Err(_) => Err(DomainError::new(
                ErrorCode::IoError,
                "failed restamping cached indexed_at",
            )),
        }
    }
}

/// Stamps one row: never backwards, and only while `file_gen` still names the verified publish.
/// `file_gen` and the root generation stay stable, so cursors survive.
pub(super) fn restamp_row(conn: &Connection, restamp: &RowRestamp) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE files SET indexed_at = MAX(indexed_at, ?1) WHERE path_key = ?2 AND file_gen = ?3",
        params![
            restamp.now_secs,
            restamp.path_key,
            i64::try_from(restamp.file_gen).unwrap_or(i64::MAX)
        ],
    )
}

struct FencedBatch<'a> {
    accepted: Vec<&'a PendingFileRef<'a>>,
    accepted_paths: BTreeSet<&'a str>,
    replaced_bytes: i64,
    incoming_bytes: i64,
    busy_or_raced: u32,
}

fn is_files_table_empty_tx(tx: &rusqlite::Transaction<'_>) -> Result<bool, DomainError> {
    let exists: i64 = tx
        .query_row("SELECT EXISTS(SELECT 1 FROM files)", [], |r| r.get(0))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed checking empty files table"))?;
    Ok(exists == 0)
}

fn filter_fenced_empty_batch<'a>(batch: &'a [PendingFileRef<'a>]) -> FencedBatch<'a> {
    let mut accepted = Vec::with_capacity(batch.len());
    let mut seen_paths: HashSet<&'a str> = HashSet::with_capacity(batch.len());
    let mut incoming_bytes = 0i64;
    let mut busy_or_raced = 0u32;

    for item in batch {
        if !seen_paths.insert(item.file.path_key.as_str()) || item.expected_file_gen.is_some() {
            busy_or_raced = busy_or_raced.saturating_add(1);
            continue;
        }
        incoming_bytes = incoming_bytes.saturating_add(item.file.payload_bytes);
        accepted.push(item);
    }

    FencedBatch {
        accepted,
        accepted_paths: BTreeSet::new(),
        replaced_bytes: 0,
        incoming_bytes,
        busy_or_raced,
    }
}

fn filter_fenced_batch_tx<'a>(
    tx: &rusqlite::Transaction<'_>,
    batch: &'a [PendingFileRef<'a>],
) -> Result<FencedBatch<'a>, DomainError> {
    let mut stmt = tx
        .prepare_cached("SELECT file_gen, payload_bytes FROM files WHERE path_key = ?1")
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed preparing file_gen check"))?;
    let mut accepted = Vec::with_capacity(batch.len());
    let mut accepted_paths: BTreeSet<&'a str> = BTreeSet::new();
    let mut seen_paths: BTreeSet<&'a str> = BTreeSet::new();
    let mut replaced_bytes = 0i64;
    let mut incoming_bytes = 0i64;
    let mut busy_or_raced = 0u32;

    for item in batch {
        if !seen_paths.insert(item.file.path_key.as_str()) {
            busy_or_raced = busy_or_raced.saturating_add(1);
            continue;
        }
        let existing: Option<(i64, i64)> = stmt
            .query_row(params![item.file.path_key], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed checking file_gen"))?;
        let current_fg = existing.map(|(fg, _)| u64::try_from(fg).unwrap_or(0));
        if current_fg != item.expected_file_gen {
            busy_or_raced = busy_or_raced.saturating_add(1);
            continue;
        }
        if let Some((_, old_bytes)) = existing {
            replaced_bytes = replaced_bytes.saturating_add(old_bytes);
        }
        incoming_bytes = incoming_bytes.saturating_add(item.file.payload_bytes);
        accepted_paths.insert(item.file.path_key.as_str());
        accepted.push(item);
    }

    Ok(FencedBatch {
        accepted,
        accepted_paths,
        replaced_bytes,
        incoming_bytes,
        busy_or_raced,
    })
}

fn upsert_batch_files_and_symbols_tx(
    tx: &rusqlite::Transaction<'_>,
    accepted: &[&PendingFileRef<'_>],
) -> Result<i64, DomainError> {
    let (next_root_gen, mut next_fg) = read_next_cache_gens_tx(tx)?;
    let (mut decls, mut calls) = preallocate_symbol_vecs(accepted);

    let mut upsert_file = tx
        .prepare_cached(
            "INSERT INTO files (path_key, display_path, handle_identity, size, mtime_ns, index_oid, blob_id, parser_version, state, file_gen, indexed_at, payload_bytes, path_parts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(path_key) DO UPDATE SET
                display_path = excluded.display_path,
                handle_identity = excluded.handle_identity,
                size = excluded.size,
                mtime_ns = excluded.mtime_ns,
                index_oid = excluded.index_oid,
                blob_id = excluded.blob_id,
                parser_version = excluded.parser_version,
                state = excluded.state,
                file_gen = excluded.file_gen,
                indexed_at = excluded.indexed_at,
                payload_bytes = excluded.payload_bytes,
                path_parts = excluded.path_parts
             RETURNING file_id",
        )
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed preparing cached file upsert"))?;
    let mut del_symbols = tx
        .prepare_cached("DELETE FROM symbols WHERE file_id = ?1")
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed preparing symbol clear"))?;
    let mut del_calls = tx
        .prepare_cached("DELETE FROM call_sites WHERE file_id = ?1")
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed preparing call_site clear"))?;

    for item in accepted {
        let assigned_fg = next_fg;
        next_fg = next_fg.saturating_add(1);
        let file_id = insert_file_row(&mut upsert_file, item.file, assigned_fg)?;
        if item.expected_file_gen.is_some() {
            del_symbols
                .execute(params![file_id])
                .map_err(|_| DomainError::new(ErrorCode::IoError, "failed clearing old symbols"))?;
            del_calls.execute(params![file_id]).map_err(|_| {
                DomainError::new(ErrorCode::IoError, "failed clearing old call_sites")
            })?;
        }
        push_file_symbols(file_id, item.symbols, &mut decls, &mut calls);
    }
    drop((upsert_file, del_symbols, del_calls));

    insert_symbols_batched_tx(tx, &decls)?;
    insert_calls_batched_tx(tx, &calls)?;
    write_next_cache_gens_tx(tx, next_root_gen, next_fg)?;
    Ok(next_root_gen)
}

fn evict_lru_for_batch_tx(
    tx: &rusqlite::Transaction<'_>,
    accepted_paths: &BTreeSet<&str>,
    replaced_bytes: i64,
    incoming_bytes: i64,
) -> Result<(), DomainError> {
    let existing_total: i64 = tx
        .query_row(
            "SELECT COALESCE(SUM(payload_bytes), 0) FROM files",
            [],
            |r| r.get(0),
        )
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed summing cache payload"))?;
    let mut total = existing_total
        .saturating_sub(replaced_bytes)
        .saturating_add(incoming_bytes);
    if total <= MAX_CACHE_PAYLOAD_BYTES {
        return Ok(());
    }
    let mut victims: Vec<String> = Vec::new();
    {
        let mut stmt = tx
            .prepare(
                "SELECT path_key, payload_bytes FROM files ORDER BY indexed_at ASC, path_key ASC",
            )
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed preparing LRU scan"))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed running LRU scan"))?;
        for row in rows {
            let (pk, bytes) =
                row.map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed reading LRU row"))?;
            if accepted_paths.contains(pk.as_str()) {
                continue;
            }
            victims.push(pk);
            total -= bytes;
            if total <= MAX_CACHE_PAYLOAD_BYTES {
                break;
            }
        }
    }
    for pk in victims {
        tx.execute("DELETE FROM files WHERE path_key = ?1", params![pk])
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed evicting LRU file"))?;
    }
    Ok(())
}
