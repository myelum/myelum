//! Embedded versioned SQL migrations, checksums, and open-time ledger verification.

use std::time::Duration;

use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};

use crate::contract::{DomainError, ErrorCode};
pub use crate::store::backup_restore::{
    online_backup_ledger, run_operator_migrate, run_operator_restore,
};

/// SQLite `PRAGMA application_id` identifying an authoritative `engram.db` ledger (`"ENGR"`).
pub const LEDGER_APPLICATION_ID: i32 = 0x454E_4752;

/// Current supported ledger schema `PRAGMA user_version`.
pub const LEDGER_USER_VERSION: i32 = 6;

/// One embedded SQL schema migration.
pub struct Migration {
    pub version: i32,
    pub sql: &'static str,
}

/// Ordered embedded migrations for `engram.db`.
pub const LEDGER_MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        sql: MIGRATION_V1_SQL,
    },
    Migration {
        version: 2,
        sql: MIGRATION_V2_SQL,
    },
    Migration {
        version: 3,
        sql: MIGRATION_V3_SQL,
    },
    Migration {
        version: 4,
        sql: MIGRATION_V4_SQL,
    },
    Migration {
        version: 5,
        sql: MIGRATION_V5_SQL,
    },
    Migration {
        version: 6,
        sql: LEDGER_V6_SQL,
    },
];

const MIGRATION_V1_SQL: &str = r#"
CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    checksum BLOB NOT NULL,
    applied_at INTEGER NOT NULL
) STRICT;

CREATE TABLE project (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    project_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    storage_cap_bytes INTEGER NOT NULL
) STRICT;

CREATE TABLE roots (
    root_id TEXT PRIMARY KEY,
    root_path TEXT NOT NULL UNIQUE,
    fs_identity TEXT NOT NULL,
    registered_at INTEGER NOT NULL
) STRICT;

CREATE TABLE memory_text (
    text_id INTEGER PRIMARY KEY,
    text_hash BLOB NOT NULL UNIQUE,
    text TEXT NOT NULL
) STRICT;

CREATE VIRTUAL TABLE memory_fts USING fts5(
    text,
    content='memory_text',
    content_rowid='text_id',
    tokenize='unicode61'
);

CREATE TRIGGER memory_text_ai AFTER INSERT ON memory_text BEGIN
    INSERT INTO memory_fts(rowid, text) VALUES (new.text_id, new.text);
END;

CREATE TABLE memory_rev (
    rev BLOB PRIMARY KEY,
    logical_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    text_id INTEGER NOT NULL REFERENCES memory_text(text_id),
    story TEXT,
    archived INTEGER NOT NULL CHECK (archived IN (0, 1)),
    pinned INTEGER NOT NULL CHECK (pinned IN (0, 1)),
    last_touch INTEGER NOT NULL,
    origin TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    evidence_path TEXT,
    evidence_symbol TEXT,
    evidence_blob TEXT,
    supersedes_json TEXT NOT NULL,
    contradicts_json TEXT NOT NULL
) STRICT;

CREATE INDEX idx_memory_rev_text_id ON memory_rev(text_id);

CREATE TABLE ticket_rev (
    rev BLOB PRIMARY KEY,
    logical_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    epic TEXT,
    title TEXT NOT NULL,
    priority INTEGER,
    owner TEXT,
    acceptance TEXT,
    status TEXT
) STRICT;

CREATE TABLE active_memory_set_roots (
    root_hash BLOB PRIMARY KEY,
    buckets BLOB NOT NULL CHECK (length(buckets) = 1024)
) STRICT;

CREATE TABLE active_memory_buckets (
    bucket_hash BLOB PRIMARY KEY,
    bucket_idx INTEGER NOT NULL CHECK (bucket_idx BETWEEN 0 AND 31)
) STRICT;

CREATE TABLE active_memory_bucket_members (
    bucket_hash BLOB NOT NULL REFERENCES active_memory_buckets(bucket_hash),
    logical_id TEXT NOT NULL,
    rev BLOB NOT NULL REFERENCES memory_rev(rev),
    PRIMARY KEY (bucket_hash, logical_id)
) STRICT;

CREATE TABLE archived_memory_set_roots (
    root_hash BLOB PRIMARY KEY,
    buckets BLOB NOT NULL CHECK (length(buckets) = 1024)
) STRICT;

CREATE TABLE archived_memory_buckets (
    bucket_hash BLOB PRIMARY KEY,
    bucket_idx INTEGER NOT NULL CHECK (bucket_idx BETWEEN 0 AND 31)
) STRICT;

CREATE TABLE archived_memory_bucket_members (
    bucket_hash BLOB NOT NULL REFERENCES archived_memory_buckets(bucket_hash),
    logical_id TEXT NOT NULL,
    rev BLOB NOT NULL REFERENCES memory_rev(rev),
    PRIMARY KEY (bucket_hash, logical_id)
) STRICT;

CREATE TABLE ticket_set_roots (
    root_hash BLOB PRIMARY KEY,
    buckets BLOB NOT NULL CHECK (length(buckets) = 1024)
) STRICT;

CREATE TABLE ticket_buckets (
    bucket_hash BLOB PRIMARY KEY,
    bucket_idx INTEGER NOT NULL CHECK (bucket_idx BETWEEN 0 AND 31)
) STRICT;

CREATE TABLE ticket_bucket_members (
    bucket_hash BLOB NOT NULL REFERENCES ticket_buckets(bucket_hash),
    logical_id TEXT NOT NULL,
    rev BLOB NOT NULL REFERENCES ticket_rev(rev),
    PRIMARY KEY (bucket_hash, logical_id)
) STRICT;

CREATE TABLE edge_set_roots (
    root_hash BLOB PRIMARY KEY,
    buckets BLOB NOT NULL CHECK (length(buckets) = 1024)
) STRICT;

CREATE TABLE edge_buckets (
    bucket_hash BLOB PRIMARY KEY,
    bucket_idx INTEGER NOT NULL CHECK (bucket_idx BETWEEN 0 AND 31)
) STRICT;

CREATE TABLE edge_bucket_members (
    bucket_hash BLOB NOT NULL REFERENCES edge_buckets(bucket_hash),
    story TEXT NOT NULL,
    requires TEXT NOT NULL,
    PRIMARY KEY (bucket_hash, story, requires)
) STRICT;

CREATE INDEX idx_edge_bucket_reverse ON edge_bucket_members(bucket_hash, requires, story);

CREATE TABLE blocked_stories (
    ticket_set BLOB NOT NULL REFERENCES ticket_set_roots(root_hash),
    edge_set BLOB NOT NULL REFERENCES edge_set_roots(root_hash),
    story TEXT NOT NULL,
    PRIMARY KEY (ticket_set, edge_set, story)
) STRICT;

CREATE TABLE archived_ticket_ids (
    logical_id TEXT PRIMARY KEY,
    first_archived_at INTEGER NOT NULL
) STRICT;

CREATE TABLE snapshots (
    hash BLOB PRIMARY KEY,
    seq INTEGER NOT NULL UNIQUE,
    parent BLOB REFERENCES snapshots(hash),
    restored_from BLOB REFERENCES snapshots(hash),
    at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    message TEXT NOT NULL,
    active_memory_set BLOB NOT NULL REFERENCES active_memory_set_roots(root_hash),
    archived_memory_set BLOB NOT NULL REFERENCES archived_memory_set_roots(root_hash),
    ticket_set BLOB NOT NULL REFERENCES ticket_set_roots(root_hash),
    edge_set BLOB NOT NULL REFERENCES edge_set_roots(root_hash),
    changes_digest BLOB NOT NULL
) STRICT;

CREATE TABLE lease_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    current_epoch INTEGER NOT NULL
) STRICT;

CREATE TABLE activity_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    at INTEGER NOT NULL,
    snapshot BLOB NOT NULL REFERENCES snapshots(hash),
    story TEXT,
    epoch INTEGER NOT NULL,
    claim_id INTEGER,
    run TEXT,
    turn TEXT,
    session TEXT,
    harness TEXT,
    model TEXT,
    worktree TEXT,
    expires_at INTEGER,
    request_id TEXT,
    request_digest BLOB
) STRICT;

CREATE INDEX idx_activity_story_event ON activity_events(story, event_id);
CREATE UNIQUE INDEX idx_activity_request_id
    ON activity_events(request_id) WHERE request_id IS NOT NULL;

CREATE TABLE claim_heads (
    epoch INTEGER NOT NULL,
    story TEXT NOT NULL,
    claim_id INTEGER NOT NULL REFERENCES activity_events(event_id),
    run TEXT NOT NULL,
    turn TEXT NOT NULL,
    session TEXT NOT NULL,
    harness TEXT NOT NULL,
    model TEXT NOT NULL,
    worktree TEXT NOT NULL,
    lease_mode TEXT NOT NULL,
    last_heartbeat_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    beat_seq INTEGER NOT NULL,
    last_beat_model TEXT,
    PRIMARY KEY (epoch, story)
) STRICT;

CREATE TABLE requests (
    request_id TEXT PRIMARY KEY,
    request_digest BLOB NOT NULL,
    op TEXT NOT NULL,
    result_snapshot BLOB REFERENCES snapshots(hash),
    released_event_id INTEGER REFERENCES activity_events(event_id),
    receipt_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;
"#;

const MIGRATION_V2_SQL: &str = r#"
ALTER TABLE activity_events ADD COLUMN last_heartbeat_at INTEGER;
ALTER TABLE activity_events ADD COLUMN beat_count INTEGER;

CREATE TABLE handoffs (
    handoff_id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    snapshot BLOB NOT NULL REFERENCES snapshots(hash),
    epoch INTEGER NOT NULL,
    story TEXT,
    branch TEXT,
    session TEXT,
    model TEXT,
    harness TEXT,
    token_count INTEGER,
    summary TEXT NOT NULL,
    completed_json TEXT NOT NULL,
    next_steps_json TEXT NOT NULL,
    touched_files_json TEXT NOT NULL,
    open_questions_json TEXT NOT NULL,
    verification TEXT,
    supersedes_id INTEGER REFERENCES handoffs(handoff_id),
    resolved_at INTEGER,
    request_id TEXT,
    request_digest BLOB
) STRICT;

CREATE INDEX idx_handoffs_epoch_id ON handoffs(epoch, handoff_id DESC);
CREATE INDEX idx_handoffs_epoch_story ON handoffs(epoch, story, handoff_id DESC);
CREATE UNIQUE INDEX idx_handoffs_request_id
    ON handoffs(request_id) WHERE request_id IS NOT NULL;
"#;

const MIGRATION_V3_SQL: &str = r#"
ALTER TABLE handoffs ADD COLUMN notes TEXT;
"#;

const MIGRATION_V4_SQL: &str = r#"
ALTER TABLE handoffs ADD COLUMN git_head TEXT;
ALTER TABLE handoffs ADD COLUMN tracked_files_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE handoffs ADD COLUMN checks_json TEXT NOT NULL DEFAULT '[]';
"#;

const MIGRATION_V5_SQL: &str = r#"
ALTER TABLE memory_rev ADD COLUMN scope_paths_json TEXT NOT NULL DEFAULT '[]';
"#;

const LEDGER_V6_SQL: &str = r#"
ALTER TABLE memory_rev ADD COLUMN title TEXT;
ALTER TABLE memory_rev ADD COLUMN evidence_span_json TEXT;
ALTER TABLE memory_rev ADD COLUMN extra_evidence_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE memory_rev ADD COLUMN draft INTEGER NOT NULL DEFAULT 0 CHECK (draft IN (0, 1));
ALTER TABLE memory_rev ADD COLUMN expires_at INTEGER;
ALTER TABLE memory_rev ADD COLUMN session TEXT;
ALTER TABLE memory_rev ADD COLUMN outcomes_json TEXT;
ALTER TABLE memory_rev ADD COLUMN predicate_json TEXT;
CREATE INDEX idx_memory_rev_session ON memory_rev(session) WHERE session IS NOT NULL;
ALTER TABLE handoffs ADD COLUMN tier TEXT NOT NULL DEFAULT 'rich' CHECK (tier IN ('rich', 'auto'));
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL) STRICT;
"#;

/// Computes SHA-256 checksum for an embedded SQL migration script.
#[must_use]
pub fn migration_checksum(sql: &str) -> [u8; 32] {
    let out = Sha256::digest(sql.as_bytes());
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

/// Applies common safety PRAGMAs on a writable ledger connection (`engram.db`).
pub fn configure_ledger_connection(conn: &Connection) -> Result<(), DomainError> {
    conn.busy_timeout(Duration::from_millis(250))
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed to set busy_timeout"))?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;\
         PRAGMA journal_mode = WAL;\
         PRAGMA synchronous = FULL;\
         PRAGMA wal_autocheckpoint = 1000;",
    )
    .map_err(|_| DomainError::new(ErrorCode::IoError, "failed to configure SQLite PRAGMAs"))?;
    Ok(())
}

/// Applies non-mutating PRAGMAs on a read-only ledger connection without touching journal mode.
pub fn configure_ledger_readonly(conn: &Connection) -> Result<(), DomainError> {
    conn.busy_timeout(Duration::from_millis(250))
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed to set busy_timeout"))?;
    conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA query_only = ON;")
        .map_err(|_| {
            DomainError::new(ErrorCode::IoError, "failed to configure read-only PRAGMAs")
        })?;
    Ok(())
}

/// Verifies `application_id`, `user_version`, FTS5 availability, `PRAGMA quick_check`,
/// and recorded migration checksums on every ledger open (`ARCHITECTURE.md:171`).
pub fn verify_ledger_on_open(conn: &Connection) -> Result<(), DomainError> {
    verify_ledger_at_version(conn, None)
}

/// Verifies ledger header, FTS5 support, `quick_check`, and migration checksums up to
/// `expected_user_version` (when `None`, requires exact current `LEDGER_USER_VERSION`).
pub fn verify_ledger_at_version(
    conn: &Connection,
    expected_user_version: Option<i32>,
) -> Result<(), DomainError> {
    verify_ledger_with(conn, expected_user_version, run_quick_check)
}

/// [`verify_ledger_at_version`] with the page-level integrity step chosen by the caller: the
/// header, FTS5 and migration-checksum checks always run, in the same order around it.
pub(crate) fn verify_ledger_with<F>(
    conn: &Connection,
    expected_user_version: Option<i32>,
    integrity: F,
) -> Result<(), DomainError>
where
    F: FnOnce(&Connection) -> Result<(), DomainError>,
{
    let user_ver = verify_ledger_header(conn, expected_user_version)?;
    integrity(conn)?;
    verify_migration_checksums_up_to(conn, user_ver)
}

/// Checks `application_id`, `user_version` and FTS5 support; returns the stored `user_version`.
fn verify_ledger_header(
    conn: &Connection,
    expected_user_version: Option<i32>,
) -> Result<i32, DomainError> {
    let app_id: i32 = conn
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "failed reading application_id"))?;
    if app_id != LEDGER_APPLICATION_ID {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "database application_id does not match engram ledger",
        ));
    }

    let user_ver: i32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "failed reading user_version"))?;
    match expected_user_version {
        Some(expected) => {
            if user_ver != expected {
                return Err(DomainError::new(
                    ErrorCode::Corrupt,
                    "backup schema version does not match source ledger version",
                ));
            }
        }
        None => {
            if user_ver > LEDGER_USER_VERSION {
                return Err(DomainError::new(
                    ErrorCode::UnsupportedVersion,
                    "ledger schema version is newer than this engram binary",
                ));
            }
            if user_ver < LEDGER_USER_VERSION {
                return Err(DomainError::new(
                    ErrorCode::MigrationRequired,
                    "ledger schema version requires `engram migrate`",
                ));
            }
        }
    }

    let fts5_ok: i32 = conn
        .query_row("SELECT sqlite_compileoption_used('ENABLE_FTS5')", [], |r| {
            r.get(0)
        })
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "SQLite FTS5 probe failed"))?;
    if fts5_ok != 1 {
        return Err(DomainError::new(
            ErrorCode::InternalError,
            "bundled SQLite lacks FTS5 support",
        ));
    }
    Ok(user_ver)
}

/// Runs `PRAGMA quick_check` and requires exactly one row `"ok"`.
pub fn run_quick_check(conn: &Connection) -> Result<(), DomainError> {
    #[cfg(test)]
    crate::store::quick_check_stamp::note_real_quick_check();
    let mut stmt = conn
        .prepare("PRAGMA quick_check")
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "quick_check prepare failed"))?;
    let rows: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "quick_check execution failed"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "quick_check row decode failed"))?;
    if rows.len() != 1 || rows[0] != "ok" {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "SQLite quick_check detected ledger corruption",
        ));
    }
    Ok(())
}

/// Verifies applied migration checksums in `schema_migrations` up to `max_version`.
pub fn verify_migration_checksums_up_to(
    conn: &Connection,
    max_version: i32,
) -> Result<(), DomainError> {
    for mig in LEDGER_MIGRATIONS {
        if mig.version > max_version {
            continue;
        }
        let expected = migration_checksum(mig.sql);
        let stored: Vec<u8> = conn
            .query_row(
                "SELECT checksum FROM schema_migrations WHERE version = ?1",
                params![mig.version],
                |r| r.get(0),
            )
            .map_err(|e| {
                crate::store::map_sqlite_read_err(&e, "missing schema_migrations checksum row")
            })?;
        if stored.as_slice() != expected.as_slice() {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "schema_migrations checksum mismatch",
            ));
        }
    }
    Ok(())
}

/// Applies all embedded migrations as ONE atomic rollback unit, validating FKs, `quick_check`,
/// and (when upgrading an existing ledger) full logical invariants BEFORE bumping `user_version`.
pub fn apply_pending_migrations(
    conn: &mut Connection,
    now_secs: i64,
) -> Result<usize, DomainError> {
    let current_ver: i32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "failed reading user_version"))?;
    if current_ver > LEDGER_USER_VERSION {
        return Err(DomainError::new(
            ErrorCode::UnsupportedVersion,
            "cannot migrate a database from a newer engram version",
        ));
    }
    let pending: Vec<&Migration> = LEDGER_MIGRATIONS
        .iter()
        .filter(|m| m.version > current_ver)
        .collect();
    if pending.is_empty() {
        return Ok(0);
    }
    let tx = conn
        .transaction()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting migration tx"))?;
    let mut final_ver = current_ver;
    for mig in &pending {
        tx.execute_batch(mig.sql)
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "migration SQL execution failed"))?;
        let checksum = migration_checksum(mig.sql);
        tx.execute(
            "INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (?1, ?2, ?3)",
            params![mig.version, checksum.as_slice(), now_secs],
        )
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed recording migration row"))?;
        final_ver = mig.version;
    }
    crate::store::ledger_fts::upgrade_memory_fts_tokenizer_in_tx(&tx)?;
    let fk_issues: i64 = tx
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "migration FK check failed"))?;
    if fk_issues != 0 {
        return Err(DomainError::new(
            ErrorCode::Corrupt,
            "migration left foreign-key violations",
        ));
    }
    run_quick_check(&tx)?;
    if current_ver > 0 {
        let project_id: String = tx
            .query_row(
                "SELECT project_id FROM project WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "missing project singleton"))?;
        crate::store::ledger_check::deep_check_conn(&tx, &project_id)?;
    }
    tx.pragma_update(None, "application_id", LEDGER_APPLICATION_ID)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed setting application_id"))?;
    tx.pragma_update(None, "user_version", final_ver)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed updating user_version"))?;
    tx.commit()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed committing migration"))?;
    Ok(pending.len())
}
