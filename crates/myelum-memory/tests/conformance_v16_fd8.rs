//! Conformance tests for FD8: ledger migration v6 (v5 -> v6) and v1.6 memory revision preimages.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests may panic on assertion failure and run multi-step migration flows"
)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tempfile::TempDir;

use engram::contract::{
    CommitArgs, ErrorCode, EvidenceRef, MemoryKind, OperationV1, OutcomeCounts, Predicate,
    PredicateKind, VerificationStatus, decode_and_validate_request, detect_secret,
};
use engram::core::ledger::{MemoryRevPreimage, hash_commit_request, hash_memory_rev};
use engram::store::ledger_check::deep_check_conn;
use engram::store::ledger_commit::preimage_from_stored;
use engram::store::ledger_sets::{insert_memory_rev, intern_memory_text, load_memory_rev};
use engram::store::migrations::{
    LEDGER_APPLICATION_ID, LEDGER_MIGRATIONS, LEDGER_USER_VERSION, migration_checksum,
};
use engram::store::{build_project_paths, compute_project_key, compute_root_id};

fn engram_bin() -> &'static str {
    env!("CARGO_BIN_EXE_engram")
}

fn run_cli(root: &Path, data: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> (Value, i32) {
    let mut cmd = Command::new(engram_bin());
    cmd.env("ENGRAM_DATA_DIR", data)
        .args(["--root", root.to_str().unwrap()])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(bytes) = stdin_bytes {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap_or(-1);
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "CLI non-JSON ({e}): stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (parsed, code)
}

fn load_all_memory_revs(conn: &Connection) -> Vec<(String, String)> {
    let mut stmt = conn
        .prepare("SELECT logical_id, rev FROM memory_rev ORDER BY logical_id ASC, rev ASC")
        .unwrap();
    stmt.query_map([], |r| {
        let id: String = r.get(0)?;
        let rev: Vec<u8> = r.get(1)?;
        Ok((id, hex::encode(rev)))
    })
    .unwrap()
    .map(|r| r.unwrap())
    .collect()
}

fn load_head_hex(conn: &Connection) -> String {
    let head: Vec<u8> = conn
        .query_row(
            "SELECT hash FROM snapshots ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    hex::encode(head)
}

fn assert_sidecars(db: &Path, expected: bool) {
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db.as_os_str().to_owned();
        sidecar.push(suffix);
        assert_eq!(
            Path::new(&sidecar).exists(),
            expected,
            "engram.db{suffix} existence"
        );
    }
}

#[test]
fn v16_v5_to_v6_migrate_keeps_hashes() {
    assert_eq!(LEDGER_USER_VERSION, 6);
    assert_eq!(LEDGER_MIGRATIONS.len(), 6);

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("v5proj");
    let data = tmp.path().join("v5data");
    let backup_dir = tmp.path().join("backups");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"hello\"\n}\n",
    )
    .unwrap();

    let (init_v, rc) = run_cli(&root, &data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");

    let (idx_v, rc) = run_cli(&root, &data, &["index"], None);
    assert_eq!(rc, 0, "{idx_v}");

    // Seed diverse pre-v6 memories: scoped pinned invariant, decision with blob-only evidence,
    // finding with symbol evidence + supersedes link, and an archived blocker.
    let (st0, rc) = run_cli(&root, &data, &["status"], None);
    assert_eq!(rc, 0, "{st0}");
    let head0 = st0["data"]["head"].as_str().unwrap().to_owned();

    let blob = "sha1:0123456789abcdef0123456789abcdef01234567";
    let changes1 = json!([
        {
            "type": "memory.put",
            "id": "INV-1",
            "kind": "invariant",
            "text": "Keep ledger hashes deterministic.",
            "pinned": true,
            "scopePaths": ["src/"]
        },
        {
            "type": "memory.put",
            "id": "DEC-1",
            "kind": "decision",
            "text": "Use RFC 8785 canonical JSON for revisions.",
            "evidence": {
                "path": "src/lib.rs",
                "blob": blob
            }
        },
        {
            "type": "memory.put",
            "id": "BLK-1",
            "kind": "blocker",
            "text": "Legacy blocker to be archived."
        }
    ]);
    let changes1_bytes = serde_json::to_vec(&changes1).unwrap();
    let (c1, rc) = run_cli(
        &root,
        &data,
        &[
            "commit",
            "--expect-head",
            &head0,
            "--request-id",
            "16000000-0000-4000-8000-000000000001",
            "--message",
            "seed pre-v6 memories",
        ],
        Some(&changes1_bytes),
    );
    assert_eq!(rc, 0, "{c1}");
    let head1 = c1["data"]["snapshot"].as_str().unwrap().to_owned();

    let (insp_dec, rc) = run_cli(
        &root,
        &data,
        &["inspect", "--kind", "memory", "--id", "DEC-1"],
        None,
    );
    assert_eq!(rc, 0, "{insp_dec}");
    let dec1_rev = insp_dec["data"]["item"]["rev"].as_str().unwrap().to_owned();

    let changes2 = json!([
        {
            "type": "memory.put",
            "id": "FND-1",
            "kind": "finding",
            "text": "greet symbol is anchored in src/lib.rs.",
            "evidence": {
                "path": "src/lib.rs",
                "symbol": "greet",
                "blob": blob
            },
            "supersedes": [dec1_rev]
        },
        {
            "type": "memory.archive",
            "id": "BLK-1"
        }
    ]);
    let changes2_bytes = serde_json::to_vec(&changes2).unwrap();
    let (c2, rc) = run_cli(
        &root,
        &data,
        &[
            "commit",
            "--expect-head",
            &head1,
            "--request-id",
            "16000000-0000-4000-8000-000000000002",
            "--message",
            "add symbol evidence and archive blocker",
        ],
        Some(&changes2_bytes),
    );
    assert_eq!(rc, 0, "{c2}");

    let (ho_save, rc) = run_cli(
        &root,
        &data,
        &[
            "handoff-save",
            "--request-id",
            "16000000-0000-4000-8000-000000000003",
            "--summary",
            "Pre-v6 handoff checkpoint",
            "--next-step",
            "Migrate v5 to v6",
            "--verification",
            "check green",
        ],
        None,
    );
    assert_eq!(rc, 0, "{ho_save}");

    let canon = fs::canonicalize(&root).unwrap();
    let paths = build_project_paths(
        data.clone(),
        compute_project_key(None, &canon),
        compute_root_id(&canon),
        canon,
    );

    // Record every rev hash and HEAD before downgrading to v5.
    let (pre_revs, pre_head) = {
        let conn = Connection::open(&paths.ledger_db).unwrap();
        let revs = load_all_memory_revs(&conn);
        assert_eq!(
            revs.len(),
            5,
            "expected 4 active + 1 archived memory_rev rows"
        );
        (revs, load_head_hex(&conn))
    };

    // Downgrade DB to genuine v5 schema.
    {
        let conn = Connection::open(&paths.ledger_db).unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
             DROP TABLE settings;
             DROP INDEX idx_memory_rev_session;
             ALTER TABLE handoffs DROP COLUMN tier;
             ALTER TABLE memory_rev DROP COLUMN predicate_json;
             ALTER TABLE memory_rev DROP COLUMN outcomes_json;
             ALTER TABLE memory_rev DROP COLUMN session;
             ALTER TABLE memory_rev DROP COLUMN expires_at;
             ALTER TABLE memory_rev DROP COLUMN draft;
             ALTER TABLE memory_rev DROP COLUMN extra_evidence_json;
             ALTER TABLE memory_rev DROP COLUMN evidence_span_json;
             ALTER TABLE memory_rev DROP COLUMN title;
             DELETE FROM schema_migrations WHERE version > 5;",
        )
        .unwrap();
        conn.pragma_update(None, "application_id", LEDGER_APPLICATION_ID)
            .unwrap();
        conn.pragma_update(None, "user_version", 5).unwrap();
    }

    // Opening a v5 ledger directly must fail with `migration_required` (exit 2).
    let (need_mig, rc) = run_cli(&root, &data, &["status"], None);
    assert_eq!(rc, 2, "{need_mig}");
    assert_eq!(need_mig["error"]["code"], "migration_required");

    // Migrate v5 -> v6 with backup.
    let (mig, rc) = run_cli(
        &root,
        &data,
        &["migrate", "--backup-dir", backup_dir.to_str().unwrap()],
        None,
    );
    assert_eq!(rc, 0, "{mig}");
    assert_eq!(mig["data"]["appliedMigrations"], 1);
    assert!(Path::new(mig["data"]["backupPath"].as_str().unwrap()).exists());

    // Deep check passes and every rev hash + HEAD stays byte-identical.
    let (chk, rc) = run_cli(&root, &data, &["check"], None);
    assert_eq!(rc, 0, "{chk}");
    assert_eq!(chk["data"]["integrity"], "ok");

    let (st_after, rc) = run_cli(&root, &data, &["status"], None);
    assert_eq!(rc, 0, "{st_after}");
    assert_eq!(st_after["data"]["head"].as_str().unwrap(), pre_head);

    let (ho_after, rc) = run_cli(&root, &data, &["handoff", "--id", "1"], None);
    assert_eq!(rc, 0, "{ho_after}");

    {
        let conn = Connection::open(&paths.ledger_db).unwrap();
        let ver: i32 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 6);

        let v6_stored_cs: Vec<u8> = conn
            .query_row(
                "SELECT checksum FROM schema_migrations WHERE version = 6",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            v6_stored_cs.as_slice(),
            migration_checksum(LEDGER_MIGRATIONS[5].sql).as_slice()
        );

        let post_revs = load_all_memory_revs(&conn);
        assert_eq!(
            post_revs, pre_revs,
            "v5 -> v6 migration must not change rev hashes"
        );
        assert_eq!(load_head_hex(&conn), pre_head);

        let tier: String = conn
            .query_row("SELECT tier FROM handoffs WHERE handoff_id = 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(tier, "rich");

        let idx_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_memory_rev_session'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(idx_count, 1);

        // Verify hydrated rows default cleanly and re-hash to exact stored revisions.
        for (_, rev_hex) in &post_revs {
            let rev_bytes = hex::decode(rev_hex).unwrap();
            let rev: [u8; 32] = rev_bytes.try_into().unwrap();
            let m = load_memory_rev(&conn, &rev).unwrap();
            assert_eq!(m.title, None);
            assert!(m.extra_evidence.is_empty());
            assert!(!m.draft);
            assert_eq!(m.expires_at, None);
            assert_eq!(m.session, None);
            assert_eq!(m.outcomes, OutcomeCounts::default());
            assert_eq!(m.predicate, None);
            if let Some(ev) = &m.evidence {
                assert_eq!(ev.first_line, None);
                assert_eq!(ev.last_line, None);
                assert_eq!(ev.span_hash, None);
            }
            let recomputed = hash_memory_rev(&preimage_from_stored(&m, m.archived, m.last_touch));
            assert_eq!(recomputed, rev);
        }

        // Probe v6 STRICT & CHECK constraints inside a rolled-back savepoint.
        conn.execute_batch("SAVEPOINT probe_v6_constraints;")
            .unwrap();
        conn.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)",
            params!["agentWrites", "legacy", 1_795_700_000_i64],
        )
        .unwrap();
        assert!(
            conn.execute(
                "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["pinPolicy", "open", "not-an-int"],
            )
            .is_err(),
            "settings must enforce STRICT integer typing on updated_at"
        );
        assert!(
            conn.execute(
                "UPDATE handoffs SET tier = 'bogus' WHERE handoff_id = 1",
                []
            )
            .is_err(),
            "handoffs.tier CHECK constraint must reject values outside rich/auto"
        );
        assert!(
            conn.execute("UPDATE memory_rev SET draft = 2", []).is_err(),
            "memory_rev.draft CHECK constraint must reject values outside 0/1"
        );
        conn.execute_batch(
            "ROLLBACK TO SAVEPOINT probe_v6_constraints; RELEASE SAVEPOINT probe_v6_constraints;",
        )
        .unwrap();
    }
}

#[test]
fn v16_memory_rev_roundtrips_all_v6_columns_and_rejects_corrupt_json() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let (init_v, rc) = run_cli(&root, &data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");

    let canon = fs::canonicalize(&root).unwrap();
    let paths = build_project_paths(
        data,
        compute_project_key(None, &canon),
        compute_root_id(&canon),
        canon,
    );
    let mut conn = Connection::open(&paths.ledger_db).unwrap();
    let project_id: String = conn
        .query_row(
            "SELECT project_id FROM project WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();

    let blob = "sha1:0123456789abcdef0123456789abcdef01234567";
    let span_hash = "c".repeat(64);
    let (rev_full, rev_default, expected_full) = {
        let tx = conn.transaction().unwrap();
        let (text_id_full, text_hash_full) =
            intern_memory_text(&tx, "Invariant backed by v1.6 columns.").unwrap();
        let full_preimage = MemoryRevPreimage {
            id: "INV-V6".to_owned(),
            kind: MemoryKind::Invariant,
            text_hash: text_hash_full,
            story: Some("S9".to_owned()),
            archived: false,
            pinned: false,
            last_touch: 1_795_700_123,
            origin: "agent".to_owned(),
            verification_status: VerificationStatus::Verified,
            evidence: Some(EvidenceRef {
                path: "src/lib.rs".to_owned(),
                symbol: Some("run".to_owned()),
                blob: blob.to_owned(),
                first_line: Some(12),
                last_line: Some(40),
                span_hash: Some(span_hash.clone()),
            }),
            supersedes: vec![],
            contradicts: vec![],
            scope_paths: vec!["src".to_owned()],
            title: Some("Check span and predicate".to_owned()),
            extra_evidence: vec![
                EvidenceRef {
                    path: "src/main.rs".to_owned(),
                    symbol: Some("main".to_owned()),
                    blob: blob.to_owned(),
                    first_line: None,
                    last_line: None,
                    span_hash: None,
                },
                EvidenceRef {
                    path: "src/app.rs".to_owned(),
                    symbol: None,
                    blob: blob.to_owned(),
                    first_line: Some(5),
                    last_line: Some(9),
                    span_hash: None,
                },
            ],
            draft: true,
            expires_at: Some(1_796_900_000),
            session: Some("sess-v6".to_owned()),
            outcomes: OutcomeCounts {
                used: 4,
                ignored: 1,
                contradicted: 2,
            },
            predicate: Some(Predicate {
                kind: PredicateKind::SymbolExists,
                path: "src/lib.rs".to_owned(),
                symbol: Some("run".to_owned()),
                literal: None,
            }),
        };
        let rev_full = insert_memory_rev(&tx, &full_preimage, text_id_full).unwrap();

        let (text_id_def, text_hash_def) = intern_memory_text(&tx, "Default v6 columns.").unwrap();
        let default_preimage = MemoryRevPreimage {
            id: "DEC-DEF".to_owned(),
            kind: MemoryKind::Decision,
            text_hash: text_hash_def,
            story: None,
            archived: false,
            pinned: false,
            last_touch: 1_795_700_124,
            origin: "agent".to_owned(),
            verification_status: VerificationStatus::Unverified,
            evidence: Some(EvidenceRef {
                path: "src/lib.rs".to_owned(),
                symbol: None,
                blob: blob.to_owned(),
                first_line: None,
                last_line: None,
                span_hash: None,
            }),
            supersedes: vec![],
            contradicts: vec![],
            scope_paths: vec![],
            title: None,
            extra_evidence: vec![],
            draft: false,
            expires_at: None,
            session: None,
            outcomes: OutcomeCounts::default(),
            predicate: None,
        };
        let rev_default = insert_memory_rev(&tx, &default_preimage, text_id_def).unwrap();
        tx.commit().unwrap();
        (rev_full, rev_default, full_preimage)
    };

    // Hydrate full v6 revision and verify exact round-trip + deep_check.
    let loaded_full = load_memory_rev(&conn, &rev_full).unwrap();
    assert_eq!(loaded_full.title, expected_full.title);
    assert_eq!(loaded_full.evidence, expected_full.evidence);
    assert_eq!(loaded_full.extra_evidence, expected_full.extra_evidence);
    assert_eq!(loaded_full.draft, expected_full.draft);
    assert_eq!(loaded_full.expires_at, expected_full.expires_at);
    assert_eq!(loaded_full.session, expected_full.session);
    assert_eq!(loaded_full.outcomes, expected_full.outcomes);
    assert_eq!(loaded_full.predicate, expected_full.predicate);
    assert_eq!(
        preimage_from_stored(&loaded_full, loaded_full.archived, loaded_full.last_touch),
        expected_full
    );
    assert_eq!(
        hash_memory_rev(&preimage_from_stored(
            &loaded_full,
            loaded_full.archived,
            loaded_full.last_touch
        )),
        rev_full
    );

    // Default v6 row must store NULL / '[]' / 0 cleanly.
    struct DefaultV6Cols {
        title: Option<String>,
        span: Option<String>,
        extra: String,
        draft: i64,
        expires_at: Option<i64>,
        session: Option<String>,
        outcomes: Option<String>,
        predicate: Option<String>,
    }
    let def_cols = conn
        .query_row(
            "SELECT title, evidence_span_json, extra_evidence_json, draft, expires_at, session,
                    outcomes_json, predicate_json
             FROM memory_rev WHERE rev = ?1",
            params![rev_default.as_slice()],
            |r| {
                Ok(DefaultV6Cols {
                    title: r.get(0)?,
                    span: r.get(1)?,
                    extra: r.get(2)?,
                    draft: r.get(3)?,
                    expires_at: r.get(4)?,
                    session: r.get(5)?,
                    outcomes: r.get(6)?,
                    predicate: r.get(7)?,
                })
            },
        )
        .unwrap();
    assert_eq!(def_cols.title, None);
    assert_eq!(def_cols.span, None);
    assert_eq!(def_cols.extra, "[]");
    assert_eq!(def_cols.draft, 0);
    assert_eq!(def_cols.expires_at, None);
    assert_eq!(def_cols.session, None);
    assert_eq!(def_cols.outcomes, None);
    assert_eq!(def_cols.predicate, None);

    // Full deep_check_conn verifies every memory_rev row including the v6 one.
    deep_check_conn(&conn, &project_id).unwrap();

    // Corrupt JSON, orphan span JSON and rule-breaking values must fail closed with Corrupt.
    for sql in [
        r#"UPDATE memory_rev SET evidence_span_json = '{"firstLine":0}' WHERE rev = ?1"#,
        r#"UPDATE memory_rev SET evidence_span_json = '{"firstLine":9,"lastLine":3}' WHERE rev = ?1"#,
        "UPDATE memory_rev SET evidence_path = '../escape' WHERE rev = ?1",
        r#"UPDATE memory_rev SET extra_evidence_json = '[{"path":"src/a.rs","blob":"sha1:xyz"}]' WHERE rev = ?1"#,
        r#"UPDATE memory_rev SET predicate_json = '{"type":"symbol_exists","path":"src/lib.rs"}' WHERE rev = ?1"#,
        "UPDATE memory_rev SET evidence_span_json = '{bad' WHERE rev = ?1",
        "UPDATE memory_rev SET extra_evidence_json = '{bad' WHERE rev = ?1",
        "UPDATE memory_rev SET outcomes_json = '{bad' WHERE rev = ?1",
        "UPDATE memory_rev SET predicate_json = '{bad' WHERE rev = ?1",
        "UPDATE memory_rev SET evidence_path = NULL, evidence_blob = NULL WHERE rev = ?1",
    ] {
        conn.execute_batch("SAVEPOINT corrupt_probe;").unwrap();
        conn.execute(sql, params![rev_full.as_slice()]).unwrap();
        let Err(err) = load_memory_rev(&conn, &rev_full) else {
            panic!("corrupt row loaded after {sql}");
        };
        assert_eq!(err.code, ErrorCode::Corrupt, "expected Corrupt for {sql}");
        conn.execute_batch("ROLLBACK TO SAVEPOINT corrupt_probe; RELEASE SAVEPOINT corrupt_probe;")
            .unwrap();
    }
}

#[test]
fn v16_v5_to_v6_migration_rolls_back_atomically_on_post_ddl_failure() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("rb6proj");
    let data = tmp.path().join("rb6data");
    let backup_dir = tmp.path().join("rb6backups");
    fs::create_dir_all(&root).unwrap();

    let (init_v, rc) = run_cli(&root, &data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");

    let canon = fs::canonicalize(&root).unwrap();
    let paths = build_project_paths(
        data.clone(),
        compute_project_key(None, &canon),
        compute_root_id(&canon),
        canon,
    );

    {
        let conn = Connection::open(&paths.ledger_db).unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
             DROP TABLE settings;
             DROP INDEX idx_memory_rev_session;
             ALTER TABLE handoffs DROP COLUMN tier;
             ALTER TABLE memory_rev DROP COLUMN predicate_json;
             ALTER TABLE memory_rev DROP COLUMN outcomes_json;
             ALTER TABLE memory_rev DROP COLUMN session;
             ALTER TABLE memory_rev DROP COLUMN expires_at;
             ALTER TABLE memory_rev DROP COLUMN draft;
             ALTER TABLE memory_rev DROP COLUMN extra_evidence_json;
             ALTER TABLE memory_rev DROP COLUMN evidence_span_json;
             ALTER TABLE memory_rev DROP COLUMN title;
             DELETE FROM schema_migrations WHERE version > 5;
             CREATE TRIGGER fail_v6_insert BEFORE INSERT ON schema_migrations
             WHEN NEW.version = 6 BEGIN
                 SELECT RAISE(ABORT, 'injected post-DDL v6 failure');
             END;",
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 5).unwrap();
    }
    assert_sidecars(&paths.ledger_db, false);

    let (mig_fail, rc) = run_cli(
        &root,
        &data,
        &["migrate", "--backup-dir", backup_dir.to_str().unwrap()],
        None,
    );
    assert_eq!(rc, 5, "{mig_fail}");
    assert_eq!(mig_fail["error"]["code"], "io_error");
    // Checked before the next writable open, which would hide a missing sidecar.
    assert_sidecars(&paths.ledger_db, true);

    {
        let conn = Connection::open(&paths.ledger_db).unwrap();
        let ver: i32 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(
            ver, 5,
            "failed v6 migration must roll back user_version to 5"
        );
        let settings_tbl: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'settings'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(settings_tbl, 0, "settings table must roll back");
        let title_col: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('memory_rev') WHERE name = 'title'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(title_col, 0, "memory_rev.title column must roll back");
        conn.execute_batch("DROP TRIGGER fail_v6_insert;").unwrap();
    }
    assert_sidecars(&paths.ledger_db, false);

    let (mig_ok, rc) = run_cli(
        &root,
        &data,
        &["migrate", "--backup-dir", backup_dir.to_str().unwrap()],
        None,
    );
    assert_eq!(rc, 0, "{mig_ok}");
    assert_eq!(mig_ok["data"]["appliedMigrations"], 1);
    assert_sidecars(&paths.ledger_db, true);

    let (chk, rc) = run_cli(&root, &data, &["check"], None);
    assert_eq!(rc, 0, "{chk}");
    assert_eq!(chk["data"]["integrity"], "ok");
}

/// Ledger written by the released 1.5.0 binary, and its requests with the 1.5.0 responses.
const V15_LEDGER_SQL: &str = include_str!("fixtures/v15_ledger/ledger.sql");
const V15_REQUESTS: &str = include_str!("fixtures/v15_ledger/requests.jsonl");
/// `requests.request_digest` that 1.5.0 stored for the second fixture commit (memory-only).
const V15_COMMIT2_DIGEST: &str = "d31818f9b2f4c7007536d3584105d18d07dc68ce129f5507b44ed6e3b3cd9587";

fn v15_requests() -> Vec<Value> {
    V15_REQUESTS
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn commit_args(request: &Value) -> CommitArgs {
    let bytes = serde_json::to_vec(request).unwrap();
    match decode_and_validate_request(&bytes).unwrap().op {
        OperationV1::Commit(args) => args,
        other => panic!("expected commit, got {}", other.op_name()),
    }
}

#[test]
fn v16_span_keys_change_request_digest_and_keep_15_golden() {
    let golden = v15_requests()[1]["request"].clone();
    assert!(V15_LEDGER_SQL.contains(V15_COMMIT2_DIGEST));
    let digest = |request: &Value| hex::encode(hash_commit_request(&commit_args(request), "admin"));
    assert_eq!(digest(&golden), V15_COMMIT2_DIGEST);

    let with_span = |span: Value| {
        let mut request = golden.clone();
        let mut ev = json!({
            "path": "src/lib.rs",
            "blob": "sha1:e2a8528226822a27bef2c609ed98b3c3d787db84"
        });
        ev.as_object_mut()
            .unwrap()
            .extend(span.as_object().unwrap().clone());
        request["args"]["changes"][0]["evidence"] = ev;
        digest(&request)
    };
    let no_span = with_span(json!({}));
    let base = with_span(json!({"firstLine": 10, "lastLine": 20}));
    assert_ne!(base, no_span, "span must enter the digest");
    assert_ne!(
        base,
        with_span(json!({"firstLine": 10, "lastLine": 25})),
        "lastLine must enter the digest"
    );
    assert_ne!(
        base,
        with_span(json!({"firstLine": 11, "lastLine": 20})),
        "firstLine must enter the digest"
    );
    assert_ne!(
        base,
        with_span(json!({"firstLine": 10, "lastLine": 20, "spanHash": "a".repeat(64)})),
        "spanHash must enter the digest"
    );
}

#[test]
fn v16_replay_with_a_different_span_is_rejected() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let (init_v, rc) = run_cli(&root, &data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");
    let (status, rc) = run_cli(&root, &data, &["status"], None);
    assert_eq!(rc, 0, "{status}");

    let commit = |last_line: u32| {
        let request = json!({"v": 1, "op": "commit", "args": {
            "expectHead": status["data"]["head"],
            "requestId": "16000000-0000-4000-8000-000000000010",
            "message": "span commit",
            "changes": [{"type": "memory.put", "id": "DEC-SPAN", "kind": "decision",
                "text": "Span evidence.",
                "evidence": {"path": "src/lib.rs",
                    "blob": "sha1:0123456789abcdef0123456789abcdef01234567",
                    "firstLine": 10, "lastLine": last_line}}]
        }});
        let bytes = serde_json::to_vec(&request).unwrap();
        run_cli(&root, &data, &["request"], Some(&bytes))
    };
    let (first, rc) = commit(20);
    assert_eq!(rc, 0, "{first}");
    let (same, rc) = commit(20);
    assert_eq!(rc, 0, "{same}");
    assert_eq!(same["data"], first["data"]);
    let (other, rc) = commit(25);
    assert_ne!(rc, 0, "{other}");
    assert_eq!(other["error"]["code"], "idempotency_mismatch");
}

/// A temp root whose ledger is the frozen 1.5.0 dump, registered in the data dir but not migrated.
struct V15Project {
    tmp: TempDir,
    root: PathBuf,
    data: PathBuf,
    db: PathBuf,
}

impl V15Project {
    fn restore() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("proj");
        let data = tmp.path().join("data");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub fn greet() -> &'static str {\n    \"hello\"\n}\n",
        )
        .unwrap();
        // `init` creates the data-dir registry entry; the dump then replaces its genesis ledger.
        let (init_v, rc) = run_cli(&root, &data, &["init"], None);
        assert_eq!(rc, 0, "{init_v}");
        let canon = fs::canonicalize(&root).unwrap();
        let db = build_project_paths(
            data.clone(),
            compute_project_key(None, &canon),
            compute_root_id(&canon),
            canon,
        )
        .ledger_db;
        for suffix in ["", "-wal", "-shm"] {
            let mut file = db.as_os_str().to_owned();
            file.push(suffix);
            if Path::new(&file).exists() {
                fs::remove_file(&file).unwrap();
            }
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        drop(options.open(&db).unwrap());
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(V15_LEDGER_SQL).unwrap();
        }
        {
            let conn = Connection::open(&db).unwrap();
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        }
        Self {
            tmp,
            root,
            data,
            db,
        }
    }

    fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> (Value, i32) {
        run_cli(&self.root, &self.data, args, stdin)
    }

    fn migrate(&self) -> (Value, i32) {
        let backups = self.tmp.path().join("backups");
        self.run(
            &["migrate", "--backup-dir", backups.to_str().unwrap()],
            None,
        )
    }
}

/// Every value of every v5 column (hashes, digests and receipts included), per table.
type TableDump = Vec<(String, String, Vec<Vec<SqlValue>>)>;

fn column_lists(conn: &Connection) -> Vec<(String, String)> {
    let mut stmt = conn
        .prepare(
            "SELECT m.name, group_concat(p.name, ',' ORDER BY p.cid)
             FROM sqlite_schema m JOIN pragma_table_info(m.name) p
             WHERE m.type = 'table' AND m.name NOT LIKE 'memory_fts%'
             GROUP BY m.name ORDER BY m.name",
        )
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn dump_tables(conn: &Connection, tables: &[(String, String)]) -> TableDump {
    tables
        .iter()
        .map(|(table, columns)| {
            let filter = if table == "schema_migrations" {
                "WHERE version <= 5"
            } else {
                ""
            };
            let count = columns.split(',').count();
            let order: Vec<String> = (1..=count).map(|i| i.to_string()).collect();
            let sql = format!(
                "SELECT {columns} FROM {table} {filter} ORDER BY {}",
                order.join(",")
            );
            let mut stmt = conn.prepare(&sql).unwrap();
            let rows = stmt
                .query_map([], |r| (0..count).map(|i| r.get(i)).collect())
                .unwrap()
                .map(Result::unwrap)
                .collect();
            (table.clone(), columns.clone(), rows)
        })
        .collect()
}

#[test]
fn v16_frozen_15_ledger_migrates_replays_and_checks() {
    let project = V15Project::restore();
    let (tables, before) = {
        let conn = Connection::open(&project.db).unwrap();
        let tables = column_lists(&conn);
        let before = dump_tables(&conn, &tables);
        (tables, before)
    };
    for table in ["memory_rev", "handoffs", "requests", "activity_events"] {
        let rows = &before.iter().find(|t| t.0 == table).unwrap().2;
        assert!(!rows.is_empty(), "fixture must hold {table} rows");
    }
    assert_sidecars(&project.db, false);

    let (migrated, rc) = project.migrate();
    assert_eq!(rc, 0, "{migrated}");
    assert_eq!(migrated["data"]["appliedMigrations"], 1);
    assert_sidecars(&project.db, true);

    let (again, rc) = project.migrate();
    assert_eq!(rc, 0, "{again}");
    assert_eq!(again["data"]["appliedMigrations"], 0);

    {
        let conn = Connection::open(&project.db).unwrap();
        assert_eq!(dump_tables(&conn, &tables), before);
        for (id, rev_hex) in load_all_memory_revs(&conn) {
            let rev: [u8; 32] = hex::decode(rev_hex).unwrap().try_into().unwrap();
            let m = load_memory_rev(&conn, &rev).unwrap();
            let preimage = preimage_from_stored(&m, m.archived, m.last_touch);
            assert_eq!(hash_memory_rev(&preimage), rev, "rev hash of {id}");
        }
    }

    // Registers the temp root in the restored ledger; the dump only knows its own root.
    let (init_v, rc) = project.run(&["init"], None);
    assert_eq!(rc, 0, "{init_v}");

    let (head_before, rc) = project.run(&["status"], None);
    assert_eq!(rc, 0, "{head_before}");
    for case in v15_requests() {
        if case["name"] == "commit1" {
            // Historical v1.5 seed commit included ticket.put changes removed in v2.
            continue;
        }
        let bytes = serde_json::to_vec(&case["request"]).unwrap();
        let (replayed, rc) = project.run(&["request"], Some(&bytes));
        assert_eq!(rc, 0, "{}: {replayed}", case["name"]);
        assert_eq!(replayed, case["response"], "receipt of {}", case["name"]);
    }
    let (head_after, rc) = project.run(&["status"], None);
    assert_eq!(rc, 0, "{head_after}");
    assert_eq!(head_after["data"]["head"], head_before["data"]["head"]);

    let (chk, rc) = project.run(&["check"], None);
    assert_eq!(rc, 0, "{chk}");
    assert_eq!(chk["data"]["integrity"], "ok");
}

#[test]
fn v16_tampered_migration_checksum_is_rejected() {
    let project = V15Project::restore();
    let tamper = |version: i64| {
        let conn = Connection::open(&project.db).unwrap();
        let original: Vec<u8> = conn
            .query_row(
                "SELECT checksum FROM schema_migrations WHERE version = ?1",
                params![version],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE schema_migrations SET checksum = zeroblob(32) WHERE version = ?1",
            params![version],
        )
        .unwrap();
        original
    };

    let original = tamper(5);
    let (rejected, rc) = project.migrate();
    assert_ne!(rc, 0, "{rejected}");
    assert_eq!(rejected["error"]["code"], "corrupt");
    {
        let conn = Connection::open(&project.db).unwrap();
        let ver: i32 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 5, "rejected migrate must not change the schema");
        conn.execute(
            "UPDATE schema_migrations SET checksum = ?1 WHERE version = 5",
            params![original],
        )
        .unwrap();
    }

    let (migrated, rc) = project.migrate();
    assert_eq!(rc, 0, "{migrated}");
    tamper(6);
    let (rejected, rc) = project.run(&["status"], None);
    assert_ne!(rc, 0, "{rejected}");
    assert_eq!(rejected["error"]["code"], "corrupt");
    let (rejected, rc) = project.migrate();
    assert_ne!(rc, 0, "{rejected}");
    assert_eq!(rejected["error"]["code"], "corrupt");
}

/// A stricter detector must never turn old rows into `Corrupt`: screening is for input only.
#[test]
fn v16_stored_rows_load_despite_secret_screening() {
    // Assembled at run time: synthetic, shaped to trip the detector, never a real credential.
    let marker = format!("ghp_{}", "0".repeat(20));
    assert!(detect_secret(&marker).is_some());
    let marked_path = format!("src/{marker}.rs");

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let (init_v, rc) = run_cli(&root, &data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");
    let canon = fs::canonicalize(&root).unwrap();
    let paths = build_project_paths(
        data,
        compute_project_key(None, &canon),
        compute_root_id(&canon),
        canon,
    );
    let conn = Connection::open(&paths.ledger_db).unwrap();
    let project_id: String = conn
        .query_row(
            "SELECT project_id FROM project WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();

    let blob = "sha1:0123456789abcdef0123456789abcdef01234567";
    let plain = json!({"path": "src/lib.rs", "symbol": "run", "blob": blob});
    let marked_symbol = json!({"path": "src/lib.rs", "symbol": marker, "blob": blob});
    let marked_file = json!({"path": marked_path, "blob": blob});
    let cases = [
        ("primary symbol", &marked_symbol, None, None),
        ("primary path", &marked_file, None, None),
        ("extra symbol", &plain, Some(&marked_symbol), None),
        ("extra path", &plain, Some(&marked_file), None),
        (
            "predicate literal",
            &plain,
            None,
            Some(json!({"type": "literal_absent", "path": "src/lib.rs", "literal": marker})),
        ),
        (
            "predicate symbol",
            &plain,
            None,
            Some(json!({"type": "symbol_exists", "path": "src/lib.rs", "symbol": marker})),
        ),
        (
            "predicate path",
            &plain,
            None,
            Some(json!({"type": "path_absent", "path": marked_path})),
        ),
    ];
    for (index, (name, primary, extra, predicate)) in cases.into_iter().enumerate() {
        let tx = conn.unchecked_transaction().unwrap();
        let (text_id, text_hash) = intern_memory_text(&tx, "Row written directly.").unwrap();
        let preimage = MemoryRevPreimage {
            id: format!("INV-{index}"),
            kind: MemoryKind::Invariant,
            text_hash,
            story: None,
            archived: false,
            pinned: false,
            last_touch: 1_795_700_200,
            origin: "agent".to_owned(),
            verification_status: VerificationStatus::Unverified,
            evidence: Some(serde_json::from_value(primary.clone()).unwrap()),
            supersedes: vec![],
            contradicts: vec![],
            scope_paths: vec![],
            title: None,
            extra_evidence: extra
                .map(|e| serde_json::from_value(e.clone()).unwrap())
                .into_iter()
                .collect(),
            draft: false,
            expires_at: None,
            session: None,
            outcomes: OutcomeCounts::default(),
            predicate: predicate.map(|p| serde_json::from_value(p).unwrap()),
        };
        let rev = insert_memory_rev(&tx, &preimage, text_id).unwrap();
        tx.commit().unwrap();
        let loaded = load_memory_rev(&conn, &rev)
            .unwrap_or_else(|e| panic!("stored {name} must load: {:?} {}", e.code, e.message));
        assert_eq!(loaded.evidence, preimage.evidence, "{name}");
        assert_eq!(loaded.extra_evidence, preimage.extra_evidence, "{name}");
        assert_eq!(loaded.predicate, preimage.predicate, "{name}");
    }
    deep_check_conn(&conn, &project_id).unwrap();

    // Input screening is unchanged: the same values are still refused on the way in.
    let input: Predicate = serde_json::from_value(
        json!({"type": "literal_absent", "path": "src/lib.rs", "literal": marker}),
    )
    .unwrap();
    assert_eq!(input.validate().unwrap_err().code, ErrorCode::SecretBlocked);
    for evidence in [&marked_symbol, &marked_file] {
        let request = json!({"v": 1, "op": "commit", "args": {
            "expectHead": "0".repeat(64),
            "requestId": "16000000-0000-4000-8000-000000000020",
            "message": "blocked input",
            "changes": [{"type": "memory.put", "id": "DEC-1", "kind": "decision",
                "text": "Blocked.", "evidence": evidence}]
        }});
        let bytes = serde_json::to_vec(&request).unwrap();
        let err = decode_and_validate_request(&bytes).unwrap_err();
        assert_eq!(err.code, ErrorCode::SecretBlocked);
    }
}
