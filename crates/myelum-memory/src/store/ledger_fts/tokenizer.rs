//! SQLite FTS5 `memory_fts` tokenizer alignment (`unicode61 remove_diacritics 2`) and
//! transactional in-place rebuild for pre-v3.1 ledgers.

use std::time::Instant;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};

use crate::contract::{DomainError, ErrorCode};
use crate::store::map_sqlite_read_err;
use crate::store::sqlite_deadline::{MutDeadlineProgressGuard, map_sqlite_write_err};

const REBUILD_MEMORY_FTS_RD2_SQL: &str = r#"
DROP TRIGGER IF EXISTS memory_text_ai;
DROP TABLE memory_fts;
CREATE VIRTUAL TABLE memory_fts USING fts5(
    text,
    content='memory_text',
    content_rowid='text_id',
    tokenize='unicode61 remove_diacritics 2'
);
CREATE TRIGGER memory_text_ai AFTER INSERT ON memory_text BEGIN
    INSERT INTO memory_fts(rowid, text) VALUES (new.text_id, new.text);
END;
INSERT INTO memory_fts(memory_fts) VALUES('rebuild');
"#;

/// Returns `true` when `memory_fts` is configured with `unicode61 remove_diacritics 2`.
pub(crate) fn memory_fts_uses_remove_diacritics_2(conn: &Connection) -> Result<bool, DomainError> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'memory_fts'",
        )
        .map_err(|e| map_sqlite_read_err(&e, "memory_fts schema probe prepare failed"))?;
    let ddl: Option<String> = stmt
        .query_row([], |r| r.get(0))
        .optional()
        .map_err(|e| map_sqlite_read_err(&e, "memory_fts schema probe failed"))?;
    Ok(ddl.is_some_and(|s| s.to_ascii_lowercase().contains("remove_diacritics 2")))
}

/// Upgrades `memory_fts` inside an active write transaction to `unicode61 remove_diacritics 2`
/// and rebuilds its external-content index from `memory_text`. Returns `true` if rebuilt.
pub(crate) fn upgrade_memory_fts_tokenizer_in_tx(
    tx: &Transaction<'_>,
) -> Result<bool, DomainError> {
    if memory_fts_uses_remove_diacritics_2(tx)? {
        return Ok(false);
    }
    tx.execute_batch(REBUILD_MEMORY_FTS_RD2_SQL)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "memory_fts tokenizer rebuild failed"))?;
    Ok(true)
}

/// Ensures a writable ledger connection uses `unicode61 remove_diacritics 2`, rebuilding
/// `memory_fts` inside a single deadline-bounded `IMMEDIATE` transaction when needed.
pub(crate) fn ensure_fts_tokenizer_on_open(
    conn: &mut Connection,
    deadline: Option<Instant>,
) -> Result<(), DomainError> {
    if memory_fts_uses_remove_diacritics_2(conn)? {
        return Ok(());
    }
    let mut guarded = MutDeadlineProgressGuard::install(conn, deadline);
    let tx = guarded
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_write_err)?;
    upgrade_memory_fts_tokenizer_in_tx(&tx)?;
    tx.commit().map_err(map_sqlite_write_err)
}
