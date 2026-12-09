//! Per-worktree disposable code cache (`cache.db`): row types, metadata watermarks,
//! verified blob-scoped symbol reads, and generation-fenced removal. `cache_open` opens it.

use std::collections::HashMap;
use std::fs::File;
use std::path::PathBuf;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::contract::{DomainError, ErrorCode};
pub use crate::store::cache_open::CacheOpenResult;
#[cfg(test)]
pub(crate) use crate::store::cache_open::TEST_OPEN_DELAY;
use crate::store::cache_ops::restamp_row;
use crate::store::cache_rows::{decode_call_for_file, decode_decl_for_file};
use crate::store::ledger::SidecarConnection;

/// SQLite `PRAGMA application_id` identifying a disposable worktree `cache.db` (`"ECAC"`).
pub const CACHE_APPLICATION_ID: i32 = 0x4543_4143;

/// Current cache schema format version; mismatch triggers a clean rebuild.
pub const CACHE_FORMAT_VERSION: i32 = 5;

/// Maximum outline payload budget per worktree cache (256 MiB, `ARCHITECTURE.md:163`).
pub const MAX_CACHE_PAYLOAD_BYTES: i64 = 256 * 1024 * 1024;

/// Maximum total DB + WAL file bytes before skipping cache writes under disk pressure.
pub const MAX_CACHE_DISK_BYTES: u64 = 384 * 1024 * 1024;

/// Read-only L2 cache readiness snapshot reported by `engram status` (v1.6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheReadiness {
    pub indexed_files: u64,
    pub full_index_at: Option<i64>,
    pub baseline_id: String,
}

/// Metadata snapshot of a worktree `cache.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheMeta {
    pub project_id: String,
    pub root_id: String,
    pub incarnation: String,
    pub generation: u64,
    pub discovery_phase: String,
    pub discovery_cursor: String,
    pub baseline_id: String,
    pub full_index_at: Option<i64>,
}

/// Cached metadata for one indexed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedFileRow {
    pub path_key: String,
    pub display_path: String,
    pub handle_identity: String,
    pub size: i64,
    pub mtime_ns: i64,
    pub index_oid: Option<String>,
    pub blob_id: String,
    pub parser_version: i64,
    pub state: String,
    pub file_gen: u64,
    pub indexed_at: i64,
    pub payload_bytes: i64,
}

/// One symbol row to publish or read from `cache.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedSymbolRow {
    pub rowid: i64,
    pub path_key: String,
    pub blob_id: String,
    pub parser_version: i64,
    pub kind: String,
    pub is_call: bool,
    pub name: String,
    pub enclosing_symbol: Option<String>,
    pub signature: String,
    pub first_line: u32,
    pub last_line: u32,
    pub ordinal: u32,
    pub span_hash: Option<String>,
}

/// New `indexed_at` for a row just verified unchanged, fenced on the `file_gen` that was verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowRestamp {
    pub path_key: String,
    pub file_gen: u64,
    pub now_secs: i64,
}

/// Candidate returned by exact/FTS lookup in `cache.db`.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchCandidate {
    pub exact_match: bool,
    pub bm25_score: f64,
    pub symbol: CachedSymbolRow,
}

/// Isolated connection owning only one worktree's disposable `cache.db` and its shared lifecycle lock.
pub struct WorktreeCache {
    pub(super) conn: SidecarConnection,
    pub(super) db_path: PathBuf,
    // Drop order: `conn` closes + restores sidecars under `.close.lock`, then `_lifecycle_lock` releases.
    pub(super) _lifecycle_lock: File,
}

impl WorktreeCache {
    /// Reads the current `cache_meta` row.
    pub fn read_meta(&self) -> Result<CacheMeta, DomainError> {
        read_meta_conn(&self.conn)
    }

    /// Updates the persisted discovery watermark and writes the pass's `restamps` in the same
    /// commit, so they cost no fsync of their own; skips both cleanly if DB is busy. A failing
    /// restamp drops them all, and the watermark is still written.
    pub fn update_discovery_watermark(
        &mut self,
        phase: &str,
        cursor: &str,
        baseline_id: &str,
        restamps: &[RowRestamp],
    ) -> Result<bool, DomainError> {
        let tx = match self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        {
            Ok(tx) => tx,
            Err(err) if is_sqlite_busy(&err) => return Ok(false),
            Err(_) => {
                return Err(DomainError::new(
                    ErrorCode::IoError,
                    "cache watermark tx failed",
                ));
            }
        };
        // A restamp is only an optimisation. On failure, dropping `tx` rolls back (SQLite may
        // already have ended it) and the watermark is written alone; that call cannot recurse.
        if restamps
            .iter()
            .try_for_each(|restamp| restamp_row(&tx, restamp).map(drop))
            .is_err()
        {
            drop(tx);
            return self.update_discovery_watermark(phase, cursor, baseline_id, &[]);
        }
        // If the worktree baseline drifted since the last `index --all`, clear `full_index_at` so
        // advancing `baseline_id` for bounded discovery never makes an unindexed baseline look fresh.
        tx.execute(
            "UPDATE cache_meta
             SET discovery_phase = ?1,
                 discovery_cursor = ?2,
                 full_index_at = CASE WHEN baseline_id != ?3 THEN NULL ELSE full_index_at END,
                 baseline_id = ?3
             WHERE singleton = 1",
            params![phase, cursor, baseline_id],
        )
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed updating watermark"))?;
        tx.commit()
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed committing watermark"))?;
        Ok(true)
    }

    /// Reads the completed `index --all` clock second; `None` until a full index finishes.
    pub fn read_full_index_at(&self) -> Result<Option<i64>, DomainError> {
        self.conn
            .query_row(
                "SELECT full_index_at FROM cache_meta WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed reading full_index_at"))
    }

    /// Records `index --all` completion at `now_secs` and its worktree `baseline_id`; skips cleanly if DB is busy.
    pub fn mark_full_index_completed(
        &mut self,
        now_secs: i64,
        baseline_id: &str,
    ) -> Result<bool, DomainError> {
        let tx = match self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        {
            Ok(tx) => tx,
            Err(err) if is_sqlite_busy(&err) => return Ok(false),
            Err(_) => {
                return Err(DomainError::new(
                    ErrorCode::IoError,
                    "cache full-index tx failed",
                ));
            }
        };
        tx.execute(
            "UPDATE cache_meta SET full_index_at = ?1, baseline_id = ?2 WHERE singleton = 1",
            params![now_secs, baseline_id],
        )
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed marking full index"))?;
        tx.commit()
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed committing full index"))?;
        Ok(true)
    }

    /// Invalidates any prior `index --all` completion marker when a full sweep was incomplete;
    /// skips cleanly if DB is busy.
    pub fn clear_full_index_completed(&mut self) -> Result<bool, DomainError> {
        let tx = match self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        {
            Ok(tx) => tx,
            Err(err) if is_sqlite_busy(&err) => return Ok(false),
            Err(_) => {
                return Err(DomainError::new(
                    ErrorCode::IoError,
                    "cache full-index clear tx failed",
                ));
            }
        };
        tx.execute(
            "UPDATE cache_meta SET full_index_at = NULL WHERE singleton = 1",
            [],
        )
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed clearing full index marker"))?;
        tx.commit().map_err(|_| {
            DomainError::new(ErrorCode::IoError, "failed committing full index clear")
        })?;
        Ok(true)
    }

    /// Counts indexed source files currently stored in `cache.db`.
    pub fn indexed_file_count(&self) -> Result<u64, DomainError> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed counting cached files"))?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    /// Read-only probe of `cache.db` readiness for `engram status` (never creates or mutates cache).
    #[must_use]
    pub fn read_status_readiness(
        cache_db: &std::path::Path,
        project_id: &str,
        root_id: &str,
    ) -> Option<CacheReadiness> {
        let Ok(CacheOpenResult::Ready(cache)) =
            Self::open_existing(cache_db, project_id, root_id, true)
        else {
            return None;
        };
        let indexed_files = cache.indexed_file_count().ok()?;
        let meta = cache.read_meta().ok()?;
        Some(CacheReadiness {
            indexed_files,
            full_index_at: meta.full_index_at,
            baseline_id: meta.baseline_id,
        })
    }

    /// Reads cached file metadata for one `path_key`.
    pub fn get_file(&self, path_key: &str) -> Result<Option<CachedFileRow>, DomainError> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT path_key, display_path, handle_identity, size, mtime_ns, index_oid, blob_id, parser_version, state, file_gen, indexed_at, payload_bytes
                 FROM files WHERE path_key = ?1",
            )
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed preparing cached file read"))?;
        stmt.query_row(params![path_key], map_cached_file_row)
            .optional()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed reading cached file row"))
    }

    /// Reads all cached file metadata rows keyed by `path_key` in a single query.
    pub fn get_all_files(&self) -> Result<HashMap<String, CachedFileRow>, DomainError> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT path_key, display_path, handle_identity, size, mtime_ns, index_oid, blob_id, parser_version, state, file_gen, indexed_at, payload_bytes
                 FROM files",
            )
            .map_err(|_| {
                DomainError::new(ErrorCode::Corrupt, "failed preparing cached files scan")
            })?;
        let rows = stmt
            .query_map([], map_cached_file_row)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed scanning cached files"))?;
        let mut map = HashMap::new();
        for row in rows {
            let item = row
                .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed decoding cached file"))?;
            map.insert(item.path_key.clone(), item);
        }
        Ok(map)
    }

    /// Lists symbols for `(path_key, blob_id, parser_version)` atomically inside one deferred
    /// snapshot transaction, returning `Ok(None)` if the file row does not match `(blob_id, parser_version)`.
    pub fn list_verified_file_symbols(
        &mut self,
        path_key: &str,
        blob_id: &str,
        parser_version: i64,
        include_calls: bool,
    ) -> Result<Option<Vec<CachedSymbolRow>>, DomainError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed starting cache read tx"))?;
        let file_id: Option<i64> = tx
            .query_row(
                "SELECT file_id FROM files WHERE path_key = ?1 AND blob_id = ?2 AND parser_version = ?3",
                params![path_key, blob_id, parser_version],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed verifying cached file"))?;
        let Some(fid) = file_id else {
            return Ok(None);
        };
        let mut rows: Vec<CachedSymbolRow> = {
            let mut stmt = tx
                .prepare(
                    "SELECT rowid, kind, name, enclosing_symbol, signature, first_line, last_line, ordinal, span_hash
                     FROM symbols WHERE file_id = ?1
                     ORDER BY first_line ASC, ordinal ASC, rowid ASC",
                )
                .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed preparing symbol list"))?;
            stmt.query_map(params![fid], |r| {
                decode_decl_for_file(r, path_key, blob_id, parser_version)
            })
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed querying symbols"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed decoding symbols"))?
        };
        if include_calls {
            let mut cstmt = tx
                .prepare(
                    "SELECT rowid, name, enclosing_symbol, first_line, last_line, ordinal
                     FROM call_sites WHERE file_id = ?1
                     ORDER BY first_line ASC, ordinal ASC, rowid ASC",
                )
                .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed preparing call list"))?;
            let calls = cstmt
                .query_map(params![fid], |r| {
                    decode_call_for_file(r, path_key, blob_id, parser_version)
                })
                .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed querying call sites"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed decoding call sites"))?;
            rows.extend(calls);
            rows.sort_by(|a, b| {
                a.first_line
                    .cmp(&b.first_line)
                    .then_with(|| a.ordinal.cmp(&b.ordinal))
                    .then_with(|| a.is_call.cmp(&b.is_call))
                    .then_with(|| a.rowid.cmp(&b.rowid))
            });
        }
        Ok(Some(rows))
    }

    /// Removes a file from cache ONLY if its current `file_gen` matches `expected_file_gen`,
    /// preventing a stale worker from deleting a newer writer's publish.
    pub fn remove_file_fenced(
        &mut self,
        path_key: &str,
        expected_file_gen: u64,
    ) -> Result<bool, DomainError> {
        let tx = match self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
        {
            Ok(tx) => tx,
            Err(err) if is_sqlite_busy(&err) => return Ok(false),
            Err(_) => {
                return Err(DomainError::new(
                    ErrorCode::IoError,
                    "cache remove tx failed",
                ));
            }
        };
        let deleted = tx
            .execute(
                "DELETE FROM files WHERE path_key = ?1 AND file_gen = ?2",
                params![
                    path_key,
                    i64::try_from(expected_file_gen).unwrap_or(i64::MAX)
                ],
            )
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed fenced file delete"))?;
        if deleted > 0 {
            tx.execute(
                "UPDATE cache_meta SET generation = generation + 1, next_file_gen = next_file_gen + 1 WHERE singleton = 1",
                [],
            )
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed bumping cache generation"))?;
        }
        tx.commit()
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed committing cache remove"))?;
        Ok(deleted > 0)
    }

    /// Lists all cached `(path_key, file_gen)` pairs for fenced cleanup of deleted files.
    pub fn list_cached_path_gens(&self) -> Result<Vec<(String, u64)>, DomainError> {
        let mut stmt = self
            .conn
            .prepare("SELECT path_key, file_gen FROM files ORDER BY path_key ASC")
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed preparing cached paths"))?;
        let rows = stmt
            .query_map([], |r| {
                let p: String = r.get(0)?;
                let fg: i64 = r.get(1)?;
                Ok((p, u64::try_from(fg).unwrap_or(0)))
            })
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed querying cached paths"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed decoding cached paths"))?;
        Ok(rows)
    }
}

pub(super) fn read_meta_conn(conn: &Connection) -> Result<CacheMeta, DomainError> {
    conn.query_row(
        "SELECT project_id, root_id, incarnation, generation, discovery_phase, discovery_cursor, baseline_id, full_index_at
         FROM cache_meta WHERE singleton = 1",
        [],
        |r| {
            let gen_i64: i64 = r.get(3)?;
            Ok(CacheMeta {
                project_id: r.get(0)?,
                root_id: r.get(1)?,
                incarnation: r.get(2)?,
                generation: u64::try_from(gen_i64).unwrap_or(1),
                discovery_phase: r.get(4)?,
                discovery_cursor: r.get(5)?,
                baseline_id: r.get(6)?,
                full_index_at: r.get(7)?,
            })
        },
    )
    .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed reading cache_meta"))
}

pub use crate::store::cache_ops::build_escaped_fts_query;

fn map_cached_file_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CachedFileRow> {
    let fg: i64 = r.get(9)?;
    Ok(CachedFileRow {
        path_key: r.get(0)?,
        display_path: r.get(1)?,
        handle_identity: r.get(2)?,
        size: r.get(3)?,
        mtime_ns: r.get(4)?,
        index_oid: r.get(5)?,
        blob_id: r.get(6)?,
        parser_version: r.get(7)?,
        state: r.get(8)?,
        file_gen: u64::try_from(fg).unwrap_or(0),
        indexed_at: r.get(10)?,
        payload_bytes: r.get(11)?,
    })
}

/// Returns true when a rusqlite error is SQLite `BUSY` or `LOCKED`.
#[must_use]
pub fn is_sqlite_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}
