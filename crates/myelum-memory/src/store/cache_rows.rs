//! Schema SQL, keyset rank keys, and row decoders for normalized v5 `cache.db`.

use std::path::Path;
use std::time::Duration;

use rusqlite::{OpenFlags, TransactionBehavior, params};
use uuid::Uuid;

use crate::contract::{DomainError, ErrorCode};
use crate::store::cache::{
    CACHE_APPLICATION_ID, CACHE_FORMAT_VERSION, CachedSymbolRow, SearchCandidate,
};
use crate::store::ledger::SidecarConnection;

/// Writes the schema and `cache_meta` into the empty file at `db_path`. The caller holds the
/// exclusive `cache.lock`.
///
/// Everything after the connection pragmas commits once: an interrupted creation leaves a file
/// without an application id, which the next open rebuilds. One commit per statement also cost an
/// fsync each (about 180 ms on btrfs).
pub(super) fn create_cache_db(
    db_path: &Path,
    project_id: &str,
    root_id: &str,
) -> Result<(), DomainError> {
    // `SidecarConnection` fences writable close + WAL sidecar restoration under `.close.lock`.
    let mut conn = SidecarConnection::open_writable(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        "failed creating worktree cache.db",
    )?;
    conn.busy_timeout(Duration::from_millis(0))
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed setting cache timeout"))?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;\
         PRAGMA journal_mode = WAL;\
         PRAGMA synchronous = NORMAL;\
         PRAGMA wal_autocheckpoint = 1000;\
         PRAGMA cache_size = -16384;\
         PRAGMA temp_store = MEMORY;",
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed setting cache PRAGMAs"))?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting cache setup"))?;
    tx.execute_batch(CACHE_SCHEMA_SQL)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed initializing cache schema"))?;
    tx.execute_batch(CACHE_BULK_INDEX_TRIGGER_SQL)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed initializing cache indexes"))?;
    tx.pragma_update(None, "application_id", CACHE_APPLICATION_ID)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed setting cache app_id"))?;
    tx.pragma_update(None, "user_version", CACHE_FORMAT_VERSION)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed setting cache user_version"))?;

    let incarnation = Uuid::new_v4().hyphenated().to_string();
    tx.execute(
        "INSERT INTO cache_meta (singleton, project_id, root_id, format_version, incarnation, generation, next_file_gen, discovery_phase, discovery_cursor, baseline_id)
         VALUES (1, ?1, ?2, ?3, ?4, 1, 1, 'tracked', '', '')",
        params![project_id, root_id, CACHE_FORMAT_VERSION, incarnation],
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed inserting cache_meta"))?;
    tx.commit()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed committing cache setup"))
}

/// Normalized v5 `cache.db` schema: integer `file_id`, `files.path_parts` + `file_path_fts`,
/// declarations-only `symbols` (with `span_hash`) + `symbol_fts`, `cache_meta.full_index_at`,
/// and lean FTS-free `call_sites`.
pub(super) const CACHE_SCHEMA_SQL: &str = r#"
CREATE TABLE cache_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    project_id TEXT NOT NULL,
    root_id TEXT NOT NULL,
    format_version INTEGER NOT NULL,
    incarnation TEXT NOT NULL,
    generation INTEGER NOT NULL,
    next_file_gen INTEGER NOT NULL,
    discovery_phase TEXT NOT NULL,
    discovery_cursor TEXT NOT NULL,
    baseline_id TEXT NOT NULL,
    full_index_at INTEGER
) STRICT;

CREATE TABLE files (
    file_id INTEGER PRIMARY KEY,
    path_key TEXT NOT NULL UNIQUE,
    display_path TEXT NOT NULL,
    handle_identity TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    index_oid TEXT,
    blob_id TEXT NOT NULL,
    parser_version INTEGER NOT NULL,
    state TEXT NOT NULL,
    file_gen INTEGER NOT NULL,
    indexed_at INTEGER NOT NULL,
    payload_bytes INTEGER NOT NULL,
    path_parts TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE INDEX idx_files_lru ON files(indexed_at ASC, path_key ASC);

CREATE VIRTUAL TABLE file_path_fts USING fts5(
    path_parts,
    content='files',
    content_rowid='rowid',
    tokenize='unicode61'
);

CREATE TRIGGER files_path_ad AFTER DELETE ON files BEGIN
    INSERT INTO file_path_fts(file_path_fts, rowid, path_parts)
    VALUES ('delete', old.rowid, old.path_parts);
END;

CREATE TRIGGER files_path_au AFTER UPDATE ON files
WHEN old.path_parts != new.path_parts OR old.rowid != new.rowid BEGIN
    INSERT INTO file_path_fts(file_path_fts, rowid, path_parts)
    VALUES ('delete', old.rowid, old.path_parts);
    INSERT INTO file_path_fts(rowid, path_parts)
    VALUES (new.rowid, new.path_parts);
END;

CREATE TABLE symbols (
    rowid INTEGER PRIMARY KEY,
    file_id INTEGER NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    parts TEXT NOT NULL,
    enclosing_symbol TEXT,
    signature TEXT NOT NULL,
    first_line INTEGER NOT NULL,
    last_line INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,
    span_hash TEXT
) STRICT;

CREATE VIRTUAL TABLE symbol_fts USING fts5(
    name,
    parts,
    signature,
    content='symbols',
    content_rowid='rowid',
    tokenize="unicode61 tokenchars '_'"
);

CREATE TRIGGER symbols_ad AFTER DELETE ON symbols BEGIN
    INSERT INTO symbol_fts(symbol_fts, rowid, name, parts, signature)
    VALUES ('delete', old.rowid, old.name, old.parts, old.signature);
END;

CREATE TRIGGER symbols_au AFTER UPDATE ON symbols BEGIN
    INSERT INTO symbol_fts(symbol_fts, rowid, name, parts, signature)
    VALUES ('delete', old.rowid, old.name, old.parts, old.signature);
    INSERT INTO symbol_fts(rowid, name, parts, signature)
    VALUES (new.rowid, new.name, new.parts, new.signature);
END;

CREATE TABLE call_sites (
    rowid INTEGER PRIMARY KEY,
    file_id INTEGER NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    enclosing_symbol TEXT,
    first_line INTEGER NOT NULL,
    last_line INTEGER NOT NULL,
    ordinal INTEGER NOT NULL
) STRICT;
"#;

/// Secondary indexes and `AFTER INSERT` FTS triggers shared by initial schema creation and the
/// atomic cold bulk publish restore step so DDL can never drift between the two.
///
/// Uniqueness on `(file_id, kind, name, first_line, ordinal)` and `(file_id, name, first_line,
/// ordinal)` is enforced directly by the named `idx_*_name` unique indexes so cold bulk loads
/// avoid duplicate random-order autoindex B-trees while keeping identical leading query columns.
pub(super) const CACHE_BULK_INDEX_TRIGGER_SQL: &str = r#"
CREATE TRIGGER files_path_ai AFTER INSERT ON files BEGIN
    INSERT INTO file_path_fts(rowid, path_parts)
    VALUES (new.rowid, new.path_parts);
END;

CREATE INDEX idx_symbols_file ON symbols(file_id, first_line, ordinal);
CREATE UNIQUE INDEX idx_symbols_name ON symbols(name, file_id, first_line, kind, ordinal);

CREATE TRIGGER symbols_ai AFTER INSERT ON symbols BEGIN
    INSERT INTO symbol_fts(rowid, name, parts, signature)
    VALUES (new.rowid, new.name, new.parts, new.signature);
END;

CREATE INDEX idx_call_sites_file ON call_sites(file_id, first_line);
CREATE UNIQUE INDEX idx_call_sites_name ON call_sites(name, file_id, first_line, ordinal);
"#;

/// Drops secondary indexes and `AFTER INSERT` FTS triggers inside an atomic cold bulk transaction.
pub(super) const COLD_BULK_DROP_SQL: &str = r#"
DROP TRIGGER symbols_ai;
DROP TRIGGER files_path_ai;
DROP INDEX idx_symbols_file;
DROP INDEX idx_symbols_name;
DROP INDEX idx_call_sites_file;
DROP INDEX idx_call_sites_name;
"#;

/// Rebuilds both external-content FTS5 tables in one streaming merge after a cold bulk load.
pub(super) const COLD_BULK_FTS_REBUILD_SQL: &str = r#"
INSERT INTO file_path_fts(file_path_fts) VALUES('rebuild');
INSERT INTO symbol_fts(symbol_fts) VALUES('rebuild');
"#;

/// Builds a multi-row `INSERT ... VALUES (?,...),(?,...)` SQL statement for `rows` tuples of
/// `cols` unnamed bind parameters.
pub(super) fn multi_row_insert_sql(header: &str, cols: usize, rows: usize) -> String {
    let mut sql = String::with_capacity(header.len() + rows * (cols * 2 + 3));
    sql.push_str(header);
    for r in 0..rows {
        if r > 0 {
            sql.push(',');
        }
        sql.push('(');
        for c in 0..cols {
            if c > 0 {
                sql.push(',');
            }
            sql.push('?');
        }
        sql.push(')');
    }
    sql
}

/// Compact bounded cursor key referencing a symbol or call-site row within a validated
/// `(incarnation, generation)` snapshot without embedding arbitrary-length paths (<= 48 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactRecallCursorKey {
    pub is_call: u8,
    pub not_exact: u8,
    pub bm25_ord: u64,
    pub first_line: u32,
    pub rowid: i64,
}

impl CompactRecallCursorKey {
    /// Parses a compact rank key (`is_call:not_exact:bm25_hex:first_line:rowid`).
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let mut parts = raw.split(':');
        let is_call: u8 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| DomainError::new(ErrorCode::StaleCursor, "invalid recall cursor"))?;
        let not_exact: u8 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| DomainError::new(ErrorCode::StaleCursor, "invalid recall cursor"))?;
        let bm25_ord = parts
            .next()
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .ok_or_else(|| DomainError::new(ErrorCode::StaleCursor, "invalid recall cursor"))?;
        let first_line: u32 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| DomainError::new(ErrorCode::StaleCursor, "invalid recall cursor"))?;
        let rowid: i64 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| DomainError::new(ErrorCode::StaleCursor, "invalid recall cursor"))?;
        if parts.next().is_some() {
            return Err(DomainError::new(
                ErrorCode::StaleCursor,
                "invalid recall cursor",
            ));
        }
        Ok(Self {
            is_call,
            not_exact,
            bm25_ord,
            first_line,
            rowid,
        })
    }
}

/// Canonical rank tuple used for deterministic keyset pagination of global `recall`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecallRankKey {
    pub is_call: u8,
    pub not_exact: u8,
    pub bm25_ord: u64,
    pub path_key: String,
    pub first_line: u32,
    pub rowid: i64,
}

impl RecallRankKey {
    /// Builds the total-order rank tuple for one candidate.
    #[must_use]
    pub fn from_candidate(c: &SearchCandidate) -> Self {
        Self {
            is_call: u8::from(c.symbol.is_call),
            not_exact: u8::from(!c.exact_match),
            bm25_ord: f64_total_order_key(c.bm25_score),
            path_key: c.symbol.path_key.clone(),
            first_line: c.symbol.first_line,
            rowid: c.symbol.rowid,
        }
    }

    /// Encodes the bounded scalar rank key (<= 48 bytes; path resolved inside validated snapshot).
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{}:{}:{:016x}:{}:{}",
            self.is_call, self.not_exact, self.bm25_ord, self.first_line, self.rowid
        )
    }
}

fn f64_total_order_key(v: f64) -> u64 {
    let bits = v.to_bits();
    let mask = if (bits >> 63) != 0 {
        u64::MAX
    } else {
        1u64 << 63
    };
    bits ^ mask
}

/// Decodes a declaration row queried for one known `(path_key, blob_id, parser_version)`.
pub(super) fn decode_decl_for_file(
    r: &rusqlite::Row<'_>,
    path_key: &str,
    blob_id: &str,
    parser_version: i64,
) -> rusqlite::Result<CachedSymbolRow> {
    let first: i64 = r.get(5)?;
    let last: i64 = r.get(6)?;
    let ord: i64 = r.get(7)?;
    Ok(CachedSymbolRow {
        rowid: r.get(0)?,
        path_key: path_key.to_owned(),
        blob_id: blob_id.to_owned(),
        parser_version,
        kind: r.get(1)?,
        is_call: false,
        name: r.get(2)?,
        enclosing_symbol: r.get(3)?,
        signature: r.get(4)?,
        first_line: u32::try_from(first).unwrap_or(1),
        last_line: u32::try_from(last).unwrap_or(1),
        ordinal: u32::try_from(ord).unwrap_or(0),
        span_hash: r.get(8)?,
    })
}

/// Decodes a call-site row queried for one known `(path_key, blob_id, parser_version)`.
pub(super) fn decode_call_for_file(
    r: &rusqlite::Row<'_>,
    path_key: &str,
    blob_id: &str,
    parser_version: i64,
) -> rusqlite::Result<CachedSymbolRow> {
    let name: String = r.get(1)?;
    let first: i64 = r.get(3)?;
    let last: i64 = r.get(4)?;
    let ord: i64 = r.get(5)?;
    Ok(CachedSymbolRow {
        rowid: r.get(0)?,
        path_key: path_key.to_owned(),
        blob_id: blob_id.to_owned(),
        parser_version,
        kind: "call".to_owned(),
        is_call: true,
        signature: name.clone(),
        name,
        enclosing_symbol: r.get(2)?,
        first_line: u32::try_from(first).unwrap_or(1),
        last_line: u32::try_from(last).unwrap_or(1),
        ordinal: u32::try_from(ord).unwrap_or(0),
        span_hash: None,
    })
}

/// Decodes a `symbols JOIN files` row (`rowid, path_key, blob_id, parser_version, kind, name, enclosing_symbol, signature, first_line, last_line, ordinal`).
pub(super) fn decode_joined_decl_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CachedSymbolRow> {
    let first: i64 = r.get(8)?;
    let last: i64 = r.get(9)?;
    let ord: i64 = r.get(10)?;
    Ok(CachedSymbolRow {
        rowid: r.get(0)?,
        path_key: r.get(1)?,
        blob_id: r.get(2)?,
        parser_version: r.get(3)?,
        kind: r.get(4)?,
        is_call: false,
        name: r.get(5)?,
        enclosing_symbol: r.get(6)?,
        signature: r.get(7)?,
        first_line: u32::try_from(first).unwrap_or(1),
        last_line: u32::try_from(last).unwrap_or(1),
        ordinal: u32::try_from(ord).unwrap_or(0),
        span_hash: None,
    })
}

/// Decodes a `call_sites JOIN files` row (`rowid, path_key, blob_id, parser_version, name, enclosing_symbol, first_line, last_line, ordinal`).
pub(super) fn decode_joined_call_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CachedSymbolRow> {
    let name: String = r.get(4)?;
    let first: i64 = r.get(6)?;
    let last: i64 = r.get(7)?;
    let ord: i64 = r.get(8)?;
    Ok(CachedSymbolRow {
        rowid: r.get(0)?,
        path_key: r.get(1)?,
        blob_id: r.get(2)?,
        parser_version: r.get(3)?,
        kind: "call".to_owned(),
        is_call: true,
        signature: name.clone(),
        name,
        enclosing_symbol: r.get(5)?,
        first_line: u32::try_from(first).unwrap_or(1),
        last_line: u32::try_from(last).unwrap_or(1),
        ordinal: u32::try_from(ord).unwrap_or(0),
        span_hash: None,
    })
}
