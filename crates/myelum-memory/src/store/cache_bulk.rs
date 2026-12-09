//! Atomic cold-bulk SQLite publishing and multi-row batched `symbols` / `call_sites` writers for
//! worktree `cache.db`.
//!
//! When publishing `>= COLD_BULK_MIN_FILES` into an empty `files` table, drops secondary indexes
//! and `AFTER INSERT` FTS triggers inside the same `BEGIN IMMEDIATE` transaction, loads all rows
//! with multi-row `INSERT` chunks (`<= 900` bind params per statement), recreates the exact
//! indexes/triggers from `cache_rows`, and runs FTS5 `'rebuild'` atomically before commit.

use rusqlite::{Transaction, params};

use crate::contract::{DomainError, ErrorCode};
use crate::core::ident::{identifier_parts_text, path_parts_text};
use crate::store::cache::{CachedFileRow, CachedSymbolRow};
use crate::store::cache_ops::PendingFileRef;
use crate::store::cache_rows::{
    CACHE_BULK_INDEX_TRIGGER_SQL, COLD_BULK_DROP_SQL, COLD_BULK_FTS_REBUILD_SQL,
    multi_row_insert_sql,
};

/// Minimum accepted files in an empty `cache.db` before running the cold bulk drop/rebuild path.
pub(super) const COLD_BULK_MIN_FILES: usize = 16;

/// Multi-row INSERT batch size for `symbols` (10 columns -> 800 SQLite bind params <= 999).
const SYMBOL_INSERT_CHUNK: usize = 80;

/// Multi-row INSERT batch size for `call_sites` (6 columns -> 900 SQLite bind params <= 999).
const CALL_INSERT_CHUNK: usize = 150;

struct BulkInsertSpec {
    header: &'static str,
    cols: usize,
    chunk_size: usize,
    prep_err: &'static str,
}

const SYMBOL_INSERT_SPEC: BulkInsertSpec = BulkInsertSpec {
    header: "INSERT INTO symbols (file_id, kind, name, parts, enclosing_symbol, signature, first_line, last_line, ordinal, span_hash) VALUES ",
    cols: 10,
    chunk_size: SYMBOL_INSERT_CHUNK,
    prep_err: "failed preparing symbol insert",
};

const CALL_INSERT_SPEC: BulkInsertSpec = BulkInsertSpec {
    header: "INSERT INTO call_sites (file_id, name, enclosing_symbol, first_line, last_line, ordinal) VALUES ",
    cols: 6,
    chunk_size: CALL_INSERT_CHUNK,
    prep_err: "failed preparing call_site insert",
};

pub(super) fn read_next_cache_gens_tx(tx: &Transaction<'_>) -> Result<(i64, i64), DomainError> {
    let (cur_root_gen, cur_next_fg): (i64, i64) = tx
        .query_row(
            "SELECT generation, next_file_gen FROM cache_meta WHERE singleton = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "missing cache_meta"))?;
    Ok((cur_root_gen.saturating_add(1), cur_next_fg.max(1)))
}

pub(super) fn write_next_cache_gens_tx(
    tx: &Transaction<'_>,
    next_root_gen: i64,
    next_fg: i64,
) -> Result<(), DomainError> {
    tx.execute(
        "UPDATE cache_meta SET generation = ?1, next_file_gen = ?2 WHERE singleton = 1",
        params![next_root_gen, next_fg],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed advancing cache generation"))?;
    Ok(())
}

pub(super) fn insert_file_row(
    stmt: &mut rusqlite::Statement<'_>,
    file: &CachedFileRow,
    assigned_fg: i64,
) -> Result<i64, DomainError> {
    stmt.query_row(
        params![
            file.path_key,
            file.display_path,
            file.handle_identity,
            file.size,
            file.mtime_ns,
            file.index_oid,
            file.blob_id,
            file.parser_version,
            file.state,
            assigned_fg,
            file.indexed_at,
            file.payload_bytes,
            path_parts_text(&file.path_key),
        ],
        |r| r.get(0),
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed upserting cached file"))
}

pub(super) type FileSymbolRef<'a> = (i64, &'a CachedSymbolRow);

pub(super) fn preallocate_symbol_vecs<'a>(
    accepted: &[&'a PendingFileRef<'a>],
) -> (Vec<FileSymbolRef<'a>>, Vec<FileSymbolRef<'a>>) {
    let (mut decl_count, mut call_count) = (0usize, 0usize);
    for item in accepted {
        for sym in item.symbols {
            if sym.is_call {
                call_count += 1;
            } else {
                decl_count += 1;
            }
        }
    }
    (
        Vec::with_capacity(decl_count),
        Vec::with_capacity(call_count),
    )
}

pub(super) fn push_file_symbols<'a>(
    file_id: i64,
    symbols: &'a [CachedSymbolRow],
    decls: &mut Vec<FileSymbolRef<'a>>,
    calls: &mut Vec<FileSymbolRef<'a>>,
) {
    for sym in symbols {
        if sym.is_call {
            calls.push((file_id, sym));
        } else {
            decls.push((file_id, sym));
        }
    }
}

/// Bulk-inserts a cold batch into an empty `cache.db` inside the caller's atomic transaction.
pub(super) fn bulk_insert_cold_batch_tx(
    tx: &Transaction<'_>,
    accepted: &[&PendingFileRef<'_>],
) -> Result<i64, DomainError> {
    let (next_root_gen, mut next_fg) = read_next_cache_gens_tx(tx)?;
    tx.execute_batch(COLD_BULK_DROP_SQL)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed dropping bulk cache indexes"))?;

    let (mut decls, mut calls) = preallocate_symbol_vecs(accepted);
    {
        let mut ins_file = tx
            .prepare(
                "INSERT INTO files (path_key, display_path, handle_identity, size, mtime_ns, index_oid, blob_id, parser_version, state, file_gen, indexed_at, payload_bytes, path_parts)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 RETURNING file_id",
            )
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed preparing bulk file insert"))?;
        for item in accepted {
            let assigned_fg = next_fg;
            next_fg = next_fg.saturating_add(1);
            let file_id = insert_file_row(&mut ins_file, item.file, assigned_fg)?;
            push_file_symbols(file_id, item.symbols, &mut decls, &mut calls);
        }
    }

    insert_symbols_batched_tx(tx, &decls)?;
    insert_calls_batched_tx(tx, &calls)?;

    tx.execute_batch(CACHE_BULK_INDEX_TRIGGER_SQL)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed restoring bulk cache indexes"))?;
    tx.execute_batch(COLD_BULK_FTS_REBUILD_SQL)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed rebuilding bulk FTS indexes"))?;
    write_next_cache_gens_tx(tx, next_root_gen, next_fg)?;
    Ok(next_root_gen)
}

pub(super) fn insert_symbols_batched_tx(
    tx: &Transaction<'_>,
    decls: &[(i64, &CachedSymbolRow)],
) -> Result<(), DomainError> {
    exec_chunked_insert(tx, &SYMBOL_INSERT_SPEC, decls, exec_symbol_chunk)
}

pub(super) fn insert_calls_batched_tx(
    tx: &Transaction<'_>,
    calls: &[(i64, &CachedSymbolRow)],
) -> Result<(), DomainError> {
    exec_chunked_insert(tx, &CALL_INSERT_SPEC, calls, exec_call_chunk)
}

fn exec_chunked_insert<F>(
    tx: &Transaction<'_>,
    spec: &BulkInsertSpec,
    rows: &[(i64, &CachedSymbolRow)],
    mut exec_chunk: F,
) -> Result<(), DomainError>
where
    F: FnMut(&mut rusqlite::Statement<'_>, &[(i64, &CachedSymbolRow)]) -> Result<(), DomainError>,
{
    if rows.is_empty() {
        return Ok(());
    }
    let full = rows.len() / spec.chunk_size;
    if full > 0 {
        let sql = multi_row_insert_sql(spec.header, spec.cols, spec.chunk_size);
        let mut stmt = tx
            .prepare(&sql)
            .map_err(|_| DomainError::new(ErrorCode::IoError, spec.prep_err))?;
        for chunk in rows[..full * spec.chunk_size].chunks_exact(spec.chunk_size) {
            exec_chunk(&mut stmt, chunk)?;
        }
    }
    let rem = &rows[full * spec.chunk_size..];
    if !rem.is_empty() {
        let sql = multi_row_insert_sql(spec.header, spec.cols, rem.len());
        let mut stmt = tx
            .prepare(&sql)
            .map_err(|_| DomainError::new(ErrorCode::IoError, spec.prep_err))?;
        exec_chunk(&mut stmt, rem)?;
    }
    Ok(())
}

fn exec_symbol_chunk(
    stmt: &mut rusqlite::Statement<'_>,
    chunk: &[(i64, &CachedSymbolRow)],
) -> Result<(), DomainError> {
    let mut idx = 1usize;
    let bind_err = |_| DomainError::new(ErrorCode::IoError, "failed binding symbol row");
    for &(file_id, sym) in chunk {
        let parts = identifier_parts_text(&sym.name);
        stmt.raw_bind_parameter(idx, file_id).map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 1, sym.kind.as_str())
            .map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 2, sym.name.as_str())
            .map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 3, parts.as_str())
            .map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 4, sym.enclosing_symbol.as_deref())
            .map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 5, sym.signature.as_str())
            .map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 6, sym.first_line)
            .map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 7, sym.last_line)
            .map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 8, sym.ordinal)
            .map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 9, sym.span_hash.as_deref())
            .map_err(bind_err)?;
        idx += 10;
    }
    stmt.raw_execute()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed inserting symbol row"))?;
    Ok(())
}

fn exec_call_chunk(
    stmt: &mut rusqlite::Statement<'_>,
    chunk: &[(i64, &CachedSymbolRow)],
) -> Result<(), DomainError> {
    let mut idx = 1usize;
    let bind_err = |_| DomainError::new(ErrorCode::IoError, "failed binding call_site row");
    for &(file_id, sym) in chunk {
        stmt.raw_bind_parameter(idx, file_id).map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 1, sym.name.as_str())
            .map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 2, sym.enclosing_symbol.as_deref())
            .map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 3, sym.first_line)
            .map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 4, sym.last_line)
            .map_err(bind_err)?;
        stmt.raw_bind_parameter(idx + 5, sym.ordinal)
            .map_err(bind_err)?;
        idx += 6;
    }
    stmt.raw_execute()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed inserting call_site row"))?;
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "unit test fixture setup"
)]
mod tests {
    use super::*;
    use crate::store::cache::{CacheOpenResult, WorktreeCache};
    use crate::store::cache_ops::PendingFilePublish;
    use crate::store::ensure_private_dir;

    fn make_cache(tmp: &tempfile::TempDir, name: &str) -> WorktreeCache {
        let dir = tmp.path().join(name);
        ensure_private_dir(&dir).unwrap();
        let db = dir.join("cache.db");
        let CacheOpenResult::Ready(cache) =
            WorktreeCache::open_or_rebuild_quiesced(&db, "proj", "root").unwrap()
        else {
            panic!("expected ready cache");
        };
        cache
    }

    fn make_pending(i: usize, expected_file_gen: Option<u64>) -> PendingFilePublish {
        let path = format!("src/module_{i:02}/worker_service_{i:02}.rs");
        let mut symbols = Vec::new();
        // 5 decls + 10 calls per file -> across 20 files = 100 decls (>80 chunk) and 200 calls (>150 chunk)
        for d in 0..5u32 {
            let name = format!("handle_request_{i}_{d}");
            symbols.push(CachedSymbolRow {
                rowid: 0,
                path_key: String::new(),
                blob_id: String::new(),
                parser_version: 4,
                kind: "fn".to_owned(),
                is_call: false,
                name: name.clone(),
                enclosing_symbol: None,
                signature: format!("pub fn {name}(ctx: &Context) -> Result<(), Error>"),
                first_line: d * 10 + 1,
                last_line: d * 10 + 8,
                ordinal: 0,
                span_hash: Some(format!("span_{i}_{d}")),
            });
            for c in 0..2u32 {
                symbols.push(CachedSymbolRow {
                    rowid: 0,
                    path_key: String::new(),
                    blob_id: String::new(),
                    parser_version: 4,
                    kind: "call".to_owned(),
                    is_call: true,
                    name: format!("helper_call_{c}"),
                    enclosing_symbol: Some(name.clone()),
                    signature: format!("helper_call_{c}"),
                    first_line: d * 10 + 2 + c,
                    last_line: d * 10 + 2 + c,
                    ordinal: 0,
                    span_hash: None,
                });
            }
        }
        PendingFilePublish {
            expected_file_gen,
            file: CachedFileRow {
                path_key: path.clone(),
                display_path: path,
                handle_identity: format!("dev:1:ino:{i}"),
                size: 512,
                mtime_ns: 1_800_000_000_000_000_000,
                index_oid: Some(format!("oid_{i:02}")),
                blob_id: format!("sha256:blob_{i:02}"),
                parser_version: 4,
                state: "ok".to_owned(),
                file_gen: expected_file_gen.unwrap_or(0),
                indexed_at: 1_800_000_100,
                payload_bytes: 512,
            },
            symbols,
        }
    }

    fn dump_table(cache: &WorktreeCache, sql: &str) -> Vec<String> {
        let mut stmt = cache.conn.prepare(sql).unwrap();
        let cols = stmt.column_count();
        stmt.query_map([], |r| {
            let mut parts = Vec::with_capacity(cols);
            for i in 0..cols {
                let val: rusqlite::types::Value = r.get(i)?;
                parts.push(format!("{val:?}"));
            }
            Ok(parts.join("|"))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }

    fn assert_fts_integrity(cache: &WorktreeCache) {
        cache
            .conn
            .execute(
                "INSERT INTO file_path_fts(file_path_fts, rank) VALUES('integrity-check', 1)",
                [],
            )
            .expect("file_path_fts integrity-check must pass");
        cache
            .conn
            .execute(
                "INSERT INTO symbol_fts(symbol_fts, rank) VALUES('integrity-check', 1)",
                [],
            )
            .expect("symbol_fts integrity-check must pass");
    }

    #[test]
    fn cold_bulk_publish_matches_incremental_rows_schema_and_passes_fts_integrity() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut bulk_cache = make_cache(&tmp, "bulk");
        let mut inc_cache = make_cache(&tmp, "inc");

        let mut batch: Vec<PendingFilePublish> = (0..20).map(|i| make_pending(i, None)).collect();
        // Include a stale fence and an intra-batch duplicate to verify identical fence handling.
        batch.push(make_pending(99, Some(7)));
        batch.push(make_pending(3, None));

        let bulk_out = bulk_cache.publish_file_symbols_batch(&batch).unwrap();
        assert_eq!(bulk_out.published, 20);
        assert_eq!(bulk_out.busy_or_raced, 2);

        // Incremental reference: publish the same 20 valid files in small batches (<16) so the
        // cold bulk path never fires, verifying byte-for-byte identical rows, schema, and FTS.
        for chunk in batch[..20].chunks(5) {
            let out = inc_cache.publish_file_symbols_batch(chunk).unwrap();
            assert_eq!(out.published, 5);
        }

        assert_fts_integrity(&bulk_cache);
        assert_fts_integrity(&inc_cache);

        let schema_sql = "SELECT type, name, tbl_name, sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY type, name";
        assert_eq!(
            dump_table(&bulk_cache, schema_sql),
            dump_table(&inc_cache, schema_sql),
            "cold bulk restore must leave identical sqlite_schema DDL"
        );
        let files_sql =
            "SELECT file_id, path_key, blob_id, file_gen, path_parts FROM files ORDER BY file_id";
        assert_eq!(
            dump_table(&bulk_cache, files_sql),
            dump_table(&inc_cache, files_sql)
        );
        let syms_sql = "SELECT rowid, file_id, kind, name, parts, enclosing_symbol, signature, first_line, last_line, ordinal, span_hash FROM symbols ORDER BY rowid";
        assert_eq!(
            dump_table(&bulk_cache, syms_sql),
            dump_table(&inc_cache, syms_sql)
        );
        let calls_sql = "SELECT rowid, file_id, name, enclosing_symbol, first_line, last_line, ordinal FROM call_sites ORDER BY rowid";
        assert_eq!(
            dump_table(&bulk_cache, calls_sql),
            dump_table(&inc_cache, calls_sql)
        );

        let bulk_hits = bulk_cache
            .search_relaxed_snapshot(&["worker".to_owned(), "request".to_owned()], 50)
            .unwrap();
        let inc_hits = inc_cache
            .search_relaxed_snapshot(&["worker".to_owned(), "request".to_owned()], 50)
            .unwrap();
        assert_eq!(bulk_hits.candidates.len(), inc_hits.candidates.len());
        assert!(!bulk_hits.candidates.is_empty());

        // Follow-up incremental update and fenced delete must fire restored triggers cleanly.
        let fg0 = bulk_cache
            .get_file("src/module_00/worker_service_00.rs")
            .unwrap()
            .unwrap()
            .file_gen;
        let mut updated = make_pending(0, Some(fg0));
        updated.file.blob_id = "sha256:updated_00".to_owned();
        let up_out = bulk_cache.publish_file_symbols_batch(&[updated]).unwrap();
        assert_eq!(up_out.published, 1);

        let fg1 = bulk_cache
            .get_file("src/module_01/worker_service_01.rs")
            .unwrap()
            .unwrap()
            .file_gen;
        assert!(
            bulk_cache
                .remove_file_fenced("src/module_01/worker_service_01.rs", fg1)
                .unwrap()
        );
        assert_fts_integrity(&bulk_cache);
    }

    #[test]
    fn cold_batch_with_fewer_than_threshold_accepted_still_publishes_cleanly() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut cache = make_cache(&tmp, "partial_cold");
        let mut batch: Vec<PendingFilePublish> =
            (0..18).map(|i| make_pending(i, Some(1))).collect();
        batch[0].expected_file_gen = None;
        batch[1].expected_file_gen = None;

        let out = cache.publish_file_symbols_batch(&batch).unwrap();
        assert_eq!(out.published, 2);
        assert_eq!(out.busy_or_raced, 16);
        assert_eq!(cache.indexed_file_count().unwrap(), 2);
        assert_fts_integrity(&cache);
    }
}
