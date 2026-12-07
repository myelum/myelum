//! AW2a: project settings rows (unsealed, `D5`) and `policy` activity events.
//! Missing keys load as v1.5 defaults; every effective change logs one event at the current head.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use crate::contract::{DomainError, ErrorCode, SettingKey, SettingValue, Settings};
use crate::store::ledger::{enforce_storage_cap, load_current_epoch_tx, load_head_snapshot_tx};
use crate::store::{map_sqlite_read_err, map_sqlite_stmt_err};

/// Loads effective project settings; missing keys keep their v1.5 defaults (`D5`).
/// Unknown keys are ignored (forward-compatible); a known key with an invalid stored value is
/// `Corrupt`, so a hand-edited policy never silently falls back to a default.
pub fn load_settings_tx(conn: &Connection) -> Result<Settings, DomainError> {
    let mut settings = Settings::default();
    let mut stmt = conn
        .prepare("SELECT key, value FROM settings")
        .map_err(|e| map_sqlite_read_err(&e, "failed reading settings table"))?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| map_sqlite_read_err(&e, "failed reading settings rows"))?;
    for row in rows {
        let (key, raw) = row.map_err(|e| map_sqlite_read_err(&e, "failed reading settings row"))?;
        let Ok(key) = SettingKey::parse_str(&key) else {
            continue;
        };
        let value = Settings::parse_value(key, &raw).map_err(|_| {
            DomainError::new(
                ErrorCode::Corrupt,
                format!("stored setting {} is invalid", key.as_str()),
            )
        })?;
        settings.apply(value);
    }
    Ok(settings)
}

/// Canonical wire string of a key's v1.5 default (`D5`), used to treat an absent key set to its
/// default as a no-op.
fn default_wire_string(key: SettingKey) -> String {
    let d = Settings::default();
    match key {
        SettingKey::AgentWrites => d.agent_writes.as_str().to_owned(),
        SettingKey::PinPolicy => d.pin_policy.as_str().to_owned(),
        SettingKey::SessionWriteCap => d.session_write_cap.to_string(),
        SettingKey::BootAgentRows => d.boot_agent_rows.to_string(),
        SettingKey::DraftTtlDays => d.draft_ttl_days.to_string(),
        SettingKey::MachineQuirks => d.machine_quirks.as_str().to_owned(),
    }
}

/// Upserts one setting and inserts a `policy` activity event at the current head with
/// `request_id`; returns whether the effective value changed. A value equal to the effective
/// current value (stored, else the `D5` default) writes nothing and skips the storage cap, so a
/// no-op stays successful. A `request_id` already used by another ledger write is a `Conflict`;
/// reusing one for a different policy value is also a `Conflict` (unique `activity_events` index).
pub fn set_setting_tx(
    conn: &Connection,
    key: SettingKey,
    value: SettingValue,
    now: i64,
    request_id: &str,
    ledger_db: &Path,
) -> Result<bool, DomainError> {
    let used_by_other_write: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM requests WHERE request_id = ?1",
            params![request_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_sqlite_read_err(&e, "failed checking request receipt"))?;
    if used_by_other_write.is_some() {
        return Err(DomainError::new(
            ErrorCode::Conflict,
            "requestId already used by another ledger write",
        ));
    }
    let wire = value.to_wire_string();
    let current: Option<String> = conn
        .query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![key.as_str()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_sqlite_read_err(&e, "failed reading current setting"))?;
    let effective = current.unwrap_or_else(|| default_wire_string(key));
    if effective == wire {
        return Ok(false);
    }
    enforce_storage_cap(conn, ledger_db)?;
    conn.execute(
        "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![key.as_str(), wire, now],
    )
    .map_err(|e| map_sqlite_stmt_err(&e, "failed writing setting"))?;
    let head = load_head_snapshot_tx(conn)?;
    let epoch = load_current_epoch_tx(conn)?;
    conn.execute(
        "INSERT INTO activity_events (kind, at, snapshot, epoch, request_id)
         VALUES ('policy', ?1, ?2, ?3, ?4)",
        params![now, head.hash.as_slice(), epoch, request_id],
    )
    .map_err(|e| {
        if e.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) {
            DomainError::new(
                ErrorCode::Conflict,
                "requestId already used for a policy change",
            )
        } else {
            map_sqlite_stmt_err(&e, "failed logging policy event")
        }
    })?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{AgentWritesPolicy, PinPolicy};
    use crate::store::ledger::LedgerStore;
    use crate::store::{build_project_paths, compute_project_key, compute_root_id};
    use tempfile::TempDir;

    const NOW: i64 = 1_795_700_000;
    const R1: &str = "aaaa0000-0000-4000-8000-000000000001";
    const R2: &str = "aaaa0000-0000-4000-8000-000000000002";
    const R3: &str = "aaaa0000-0000-4000-8000-000000000003";

    fn open_ledger() -> (TempDir, LedgerStore) {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        std::fs::create_dir_all(&root).unwrap();
        let canonical = std::fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canonical),
            compute_root_id(&canonical),
            canonical,
        );
        LedgerStore::init_or_register_root(&paths, NOW).unwrap();
        let store = LedgerStore::open(paths).unwrap();
        (tmp, store)
    }

    fn policy_event_count(conn: &Connection) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM activity_events WHERE kind = 'policy'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    }

    #[test]
    fn load_defaults_when_table_empty() {
        let (_tmp, store) = open_ledger();
        assert_eq!(load_settings_tx(&store.conn).unwrap(), Settings::default());
    }

    #[test]
    fn set_writes_row_and_policy_event_at_head() {
        let (_tmp, store) = open_ledger();
        let head = load_head_snapshot_tx(&store.conn).unwrap();
        let epoch = load_current_epoch_tx(&store.conn).unwrap();
        let changed = set_setting_tx(
            &store.conn,
            SettingKey::PinPolicy,
            SettingValue::PinPolicy(PinPolicy::Owner),
            NOW + 5,
            R1,
            &store.paths.ledger_db,
        )
        .unwrap();
        assert!(changed, "first set must report a change");
        let loaded = load_settings_tx(&store.conn).unwrap();
        assert_eq!(loaded.pin_policy, PinPolicy::Owner);
        let (kind, at, snapshot, row_epoch, request_id, story): (
            String,
            i64,
            Vec<u8>,
            i64,
            String,
            Option<String>,
        ) = store
            .conn
            .query_row(
                "SELECT kind, at, snapshot, epoch, request_id, story FROM activity_events
                 WHERE kind = 'policy'",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(kind, "policy");
        assert_eq!(at, NOW + 5);
        assert_eq!(snapshot, head.hash.as_slice());
        assert_eq!(row_epoch, epoch);
        assert_eq!(request_id, R1);
        assert_eq!(story, None, "policy events are project-wide");
        let updated_at: i64 = store
            .conn
            .query_row(
                "SELECT updated_at FROM settings WHERE key = 'pinPolicy'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(updated_at, NOW + 5);
    }

    #[test]
    fn unchanged_value_is_idempotent_without_event() {
        let (_tmp, store) = open_ledger();
        let owner = SettingValue::PinPolicy(PinPolicy::Owner);
        assert!(
            set_setting_tx(
                &store.conn,
                SettingKey::PinPolicy,
                owner,
                NOW + 5,
                R1,
                &store.paths.ledger_db
            )
            .unwrap()
        );
        assert!(
            !set_setting_tx(
                &store.conn,
                SettingKey::PinPolicy,
                owner,
                NOW + 9,
                R2,
                &store.paths.ledger_db
            )
            .unwrap(),
            "same value must report changed=false"
        );
        assert_eq!(policy_event_count(&store.conn), 1);
        let updated_at: i64 = store
            .conn
            .query_row(
                "SELECT updated_at FROM settings WHERE key = 'pinPolicy'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(updated_at, NOW + 5, "unchanged set must not touch the row");
    }

    #[test]
    fn reused_request_id_with_different_value_conflicts_and_rolls_back() {
        let (_tmp, mut store) = open_ledger();
        let ledger_path = store.paths.ledger_db.clone();
        assert!(
            set_setting_tx(
                &store.conn,
                SettingKey::AgentWrites,
                SettingValue::AgentWrites(AgentWritesPolicy::Provisional),
                NOW + 1,
                R1,
                &store.paths.ledger_db,
            )
            .unwrap()
        );
        let err = store
            .run_write_tx(
                || NOW + 2,
                |tx, now| {
                    set_setting_tx(
                        tx,
                        SettingKey::AgentWrites,
                        SettingValue::AgentWrites(AgentWritesPolicy::Legacy),
                        now,
                        R1,
                        &ledger_path,
                    )
                },
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Conflict);
        let loaded = load_settings_tx(&store.conn).unwrap();
        assert_eq!(
            loaded.agent_writes,
            AgentWritesPolicy::Provisional,
            "failed event insert must roll back the upsert"
        );
        assert_eq!(policy_event_count(&store.conn), 1);
    }

    #[test]
    fn invalid_stored_value_is_corrupt() {
        let (_tmp, store) = open_ledger();
        store
            .conn
            .execute(
                "INSERT INTO settings (key, value, updated_at) VALUES ('pinPolicy', 'bogus', ?1)",
                params![NOW],
            )
            .unwrap();
        let err = load_settings_tx(&store.conn).unwrap_err();
        assert_eq!(err.code, ErrorCode::Corrupt);
    }

    #[test]
    fn unknown_key_is_ignored() {
        let (_tmp, store) = open_ledger();
        store
            .conn
            .execute(
                "INSERT INTO settings (key, value, updated_at) VALUES ('futureKey', 'x', ?1)",
                params![NOW],
            )
            .unwrap();
        assert_eq!(load_settings_tx(&store.conn).unwrap(), Settings::default());
    }

    #[test]
    fn settings_write_enforces_storage_cap_but_noop_succeeds() {
        let (_tmp, store) = open_ledger();
        assert!(
            set_setting_tx(
                &store.conn,
                SettingKey::PinPolicy,
                SettingValue::PinPolicy(PinPolicy::Owner),
                NOW + 1,
                R1,
                &store.paths.ledger_db,
            )
            .unwrap()
        );
        store
            .conn
            .execute(
                "UPDATE project SET storage_cap_bytes = 1 WHERE singleton = 1",
                [],
            )
            .unwrap();
        let res = set_setting_tx(
            &store.conn,
            SettingKey::PinPolicy,
            SettingValue::PinPolicy(PinPolicy::Open),
            NOW + 2,
            R2,
            &store.paths.ledger_db,
        );
        assert!(
            res.is_err(),
            "storage cap must block a changing settings write"
        );
        assert_eq!(res.unwrap_err().code, ErrorCode::DiskFull);
        let noop = set_setting_tx(
            &store.conn,
            SettingKey::PinPolicy,
            SettingValue::PinPolicy(PinPolicy::Owner),
            NOW + 3,
            R3,
            &store.paths.ledger_db,
        )
        .unwrap();
        assert!(
            !noop,
            "a no-op must stay successful even over the storage cap"
        );
    }

    #[test]
    fn request_id_used_by_other_write_conflicts() {
        let (_tmp, store) = open_ledger();
        store
            .conn
            .execute(
                "INSERT INTO requests (request_id, request_digest, op, receipt_json, created_at)
                 VALUES (?1, ?2, 'commit', '{}', ?3)",
                params![R1, vec![0u8; 32], NOW],
            )
            .unwrap();
        let res = set_setting_tx(
            &store.conn,
            SettingKey::PinPolicy,
            SettingValue::PinPolicy(PinPolicy::Owner),
            NOW + 1,
            R1,
            &store.paths.ledger_db,
        );
        assert!(
            res.is_err(),
            "requestId used by another write must conflict"
        );
        assert_eq!(res.unwrap_err().code, ErrorCode::Conflict);
    }

    #[test]
    fn absent_key_set_to_default_is_noop() {
        let (_tmp, store) = open_ledger();
        let changed = set_setting_tx(
            &store.conn,
            SettingKey::PinPolicy,
            SettingValue::PinPolicy(PinPolicy::Open),
            NOW + 1,
            R1,
            &store.paths.ledger_db,
        )
        .unwrap();
        assert!(
            !changed,
            "setting an absent key to its default must be a no-op"
        );
        assert_eq!(policy_event_count(&store.conn), 0);
        let rows: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM settings", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0, "a default no-op must not write a settings row");
    }
}
