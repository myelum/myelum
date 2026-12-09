//! Bounded one-hop graph queries (callers, test callers, test declarations, and siblings)
//! over the worktree `cache.db` (v1.6 RT1).

use rusqlite::{Connection, OptionalExtension, params};

use crate::contract::{DomainError, ErrorCode, SymbolHit};
use crate::core::impact_heat::{FileGraphInput, GraphCall, GraphDecl, GraphFile};
use crate::store::cache::{CachedSymbolRow, WorktreeCache};
use crate::store::cache_rows::{
    decode_decl_for_file, decode_joined_call_row, decode_joined_decl_row,
};

/// SQL superset of the RT1 test-path rule (`source::graph::is_test_path` re-filters precisely):
/// a `tests`/`test`/`__tests__` directory component, or a `*_test.*`, `*.test.*`, `*.spec.*` or
/// `test_*.py` file name. Underscores are LIKE wildcards and must be escaped.
const TEST_PATH_FILTER: &str = "(f.path_key LIKE 'tests/%' OR f.path_key LIKE '%/tests/%' \
     OR f.path_key LIKE 'test/%' OR f.path_key LIKE '%/test/%' \
     OR f.path_key LIKE '\\_\\_tests\\_\\_/%' ESCAPE '\\' \
     OR f.path_key LIKE '%/\\_\\_tests\\_\\_/%' ESCAPE '\\' \
     OR f.path_key LIKE '%\\_test.%' ESCAPE '\\' \
     OR f.path_key LIKE '%.test.%' OR f.path_key LIKE '%.spec.%' \
     OR (f.path_key LIKE '%test\\_%' ESCAPE '\\' AND f.path_key LIKE '%.py'))";

impl WorktreeCache {
    /// Call-site rows whose called name equals `name`, ordered by (path, line, rowid) and
    /// bounded (RT1 graph callers/tests). Rows carry blob and parser version so the source
    /// layer can live-validate them; no snapshot transaction is needed for these reads.
    pub fn graph_call_sites(
        &self,
        name: &str,
        limit: usize,
    ) -> Result<Vec<CachedSymbolRow>, DomainError> {
        let sql = "SELECT cs.rowid, f.path_key, f.blob_id, f.parser_version, cs.name, cs.enclosing_symbol, cs.first_line, cs.last_line, cs.ordinal
             FROM call_sites cs JOIN files f ON f.file_id = cs.file_id
             WHERE cs.name = ?1
             ORDER BY f.path_key ASC, cs.first_line ASC, cs.rowid ASC LIMIT ?2";
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        graph_rows(&self.conn, sql, params![name, cap], decode_joined_call_row)
    }

    /// Cross-file call-site rows whose called name equals `name` and whose file is NOT
    /// `exclude_path`, ordered by `(path, line, rowid)` and bounded by `limit`.
    /// Excluding self-calls in SQL ensures self-calls never consume the cross-file fetch quota.
    pub fn graph_call_sites_excluding(
        &self,
        name: &str,
        exclude_path: &str,
        limit: usize,
    ) -> Result<Vec<CachedSymbolRow>, DomainError> {
        let sql = "SELECT cs.rowid, f.path_key, f.blob_id, f.parser_version, cs.name, cs.enclosing_symbol, cs.first_line, cs.last_line, cs.ordinal
             FROM call_sites cs JOIN files f ON f.file_id = cs.file_id
             WHERE cs.name = ?1 AND f.path_key != ?2
             ORDER BY f.path_key ASC, cs.first_line ASC, cs.rowid ASC LIMIT ?3";
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        graph_rows(
            &self.conn,
            sql,
            params![name, exclude_path, cap],
            decode_joined_call_row,
        )
    }

    /// Declaration rows named `name` under test paths, ordered by (path, line, rowid) and
    /// bounded (RT1 test-path symbols). The SQL filter is a superset; the source layer
    /// re-filters with its precise test-path rule.
    pub fn graph_test_symbols(
        &self,
        name: &str,
        limit: usize,
    ) -> Result<Vec<CachedSymbolRow>, DomainError> {
        let sql = format!(
            "SELECT s.rowid, f.path_key, f.blob_id, f.parser_version, s.kind, s.name, s.enclosing_symbol, s.signature, s.first_line, s.last_line, s.ordinal
             FROM symbols s JOIN files f ON f.file_id = s.file_id
             WHERE s.name = ?1 AND {TEST_PATH_FILTER}
             ORDER BY f.path_key ASC, s.first_line ASC, s.rowid ASC LIMIT ?2"
        );
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        graph_rows(&self.conn, &sql, params![name, cap], decode_joined_decl_row)
    }

    /// Call-site rows named `name` under test paths, with their own bounded fetch so a wall
    /// of non-test callers cannot hide the test caller (RT1, review fix 4).
    pub fn graph_test_call_sites(
        &self,
        name: &str,
        limit: usize,
    ) -> Result<Vec<CachedSymbolRow>, DomainError> {
        let sql = format!(
            "SELECT cs.rowid, f.path_key, f.blob_id, f.parser_version, cs.name, cs.enclosing_symbol, cs.first_line, cs.last_line, cs.ordinal
             FROM call_sites cs JOIN files f ON f.file_id = cs.file_id
             WHERE cs.name = ?1 AND {TEST_PATH_FILTER}
             ORDER BY f.path_key ASC, cs.first_line ASC, cs.rowid ASC LIMIT ?2"
        );
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        graph_rows(&self.conn, &sql, params![name, cap], decode_joined_call_row)
    }

    /// Nearest declaration siblings of `hit` in its own file by span gap (0 for overlapping
    /// spans), excluding the hit's own name+span; ties break by first line then rowid (RT1).
    pub fn graph_siblings(
        &self,
        hit: &SymbolHit,
        limit: usize,
    ) -> Result<Vec<CachedSymbolRow>, DomainError> {
        let sql = "SELECT s.rowid, f.path_key, f.blob_id, f.parser_version, s.kind, s.name, s.enclosing_symbol, s.signature, s.first_line, s.last_line, s.ordinal
             FROM symbols s JOIN files f ON f.file_id = s.file_id
             WHERE f.path_key = ?1 AND NOT (s.name = ?2 AND s.first_line = ?3 AND s.last_line = ?4)
             ORDER BY MAX(0, MAX(s.first_line - ?4, ?3 - s.last_line)) ASC, s.first_line ASC, s.rowid ASC LIMIT ?5";
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        graph_rows(
            &self.conn,
            sql,
            params![hit.path, hit.name, hit.first_line, hit.last_line, cap],
            decode_joined_decl_row,
        )
    }

    /// Bounded declared symbols for one verified `(path_key, blob_id, parser_version)` file row
    /// using `idx_symbols_file` (`&self`, strictly read-only). Returns `Ok(None)` when absent or stale.
    pub fn list_file_symbols(
        &self,
        path_key: &str,
        blob_id: &str,
        parser_version: i64,
        limit: usize,
    ) -> Result<Option<Vec<CachedSymbolRow>>, DomainError> {
        let file_id: Option<i64> = self
            .conn
            .query_row(
                "SELECT file_id FROM files WHERE path_key = ?1 AND blob_id = ?2 AND parser_version = ?3",
                params![path_key, blob_id, parser_version],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph file lookup failed"))?;
        let Some(fid) = file_id else {
            return Ok(None);
        };
        let cap = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT rowid, kind, name, enclosing_symbol, signature, first_line, last_line, ordinal, span_hash
                 FROM symbols WHERE file_id = ?1
                 ORDER BY first_line ASC, ordinal ASC, rowid ASC LIMIT ?2",
            )
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph symbols prepare failed"))?;
        let rows = stmt
            .query_map(params![fid, cap], |r| {
                decode_decl_for_file(r, path_key, blob_id, parser_version)
            })
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph symbols query failed"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph symbols decode failed"))?;
        Ok(Some(rows))
    }

    /// Loads a bounded repo-wide file/symbol/call snapshot from read-only `cache.db` for Q16
    /// directed heat-kernel ranking and reverse fault localization.
    pub fn load_file_graph(
        &self,
        max_files: usize,
        max_decls: usize,
        max_calls: usize,
    ) -> Result<FileGraphInput, DomainError> {
        let mut fstmt = self
            .conn
            .prepare_cached("SELECT file_id, path_key FROM files ORDER BY file_id ASC LIMIT ?1")
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph files prepare failed"))?;
        let files = fstmt
            .query_map(params![i64::try_from(max_files).unwrap_or(i64::MAX)], |r| {
                Ok(GraphFile {
                    file_id: r.get(0)?,
                    path_key: r.get(1)?,
                })
            })
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph files query failed"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph files decode failed"))?;

        let mut dstmt = self
            .conn
            .prepare_cached(
                "SELECT file_id, name, signature FROM symbols ORDER BY file_id ASC, rowid ASC LIMIT ?1",
            )
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph decls prepare failed"))?;
        let decls = dstmt
            .query_map(params![i64::try_from(max_decls).unwrap_or(i64::MAX)], |r| {
                Ok(GraphDecl {
                    file_id: r.get(0)?,
                    name: r.get(1)?,
                    signature: r.get(2)?,
                })
            })
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph decls query failed"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph decls decode failed"))?;

        let mut cstmt = self
            .conn
            .prepare_cached(
                "SELECT DISTINCT file_id, name FROM call_sites ORDER BY file_id ASC, name ASC LIMIT ?1",
            )
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph calls prepare failed"))?;
        let calls = cstmt
            .query_map(params![i64::try_from(max_calls).unwrap_or(i64::MAX)], |r| {
                Ok(GraphCall {
                    file_id: r.get(0)?,
                    name: r.get(1)?,
                })
            })
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph calls query failed"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph calls decode failed"))?;

        Ok(FileGraphInput {
            files,
            decls,
            calls,
        })
    }
}

/// Streams one bounded graph query through a shared row decoder.
fn graph_rows<P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
    decode: fn(&rusqlite::Row<'_>) -> rusqlite::Result<CachedSymbolRow>,
) -> Result<Vec<CachedSymbolRow>, DomainError> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph query prepare failed"))?;
    let mut rows = stmt
        .query(params)
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph query failed"))?;
    let mut out = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph row decode failed"))?
    {
        out.push(
            decode(row)
                .map_err(|_| DomainError::new(ErrorCode::Corrupt, "graph row decode failed"))?,
        );
    }
    Ok(out)
}
