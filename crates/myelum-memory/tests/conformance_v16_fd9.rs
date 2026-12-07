//! Conformance tests for FD9: v1.6 `memory.put` fields, the new memory change ops, and the
//! request-digest rules that keep every 1.5 golden byte-identical.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests may panic on assertion failure and run multi-step commit flows"
)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tempfile::TempDir;

use engram::contract::{
    ChangeOp, CommitArgs, EvidenceRef, MemoryKind, OperationV1, OutcomeCounts, Predicate,
    PredicateKind, VerificationStatus, decode_and_validate_request, parse_utc_timestamp,
};
use engram::core::ledger::{
    MemoryRevPreimage, hash_changes, hash_commit_request, hash_memory_rev, hash_memory_text,
};
use engram::store::ledger_commit::preimage_from_stored;
use engram::store::ledger_sets::load_memory_rev;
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

struct Project {
    _tmp: TempDir,
    root: PathBuf,
    data: PathBuf,
    db: PathBuf,
}

impl Project {
    fn init() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("proj");
        let data = tmp.path().join("data");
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
        Self {
            _tmp: tmp,
            root,
            data,
            db: paths.ledger_db,
        }
    }

    fn head(&self) -> String {
        let (status, rc) = run_cli(&self.root, &self.data, &["status"], None);
        assert_eq!(rc, 0, "{status}");
        status["data"]["head"].as_str().unwrap().to_owned()
    }

    fn request(&self, request: &Value) -> (Value, i32) {
        let bytes = serde_json::to_vec(request).unwrap();
        run_cli(&self.root, &self.data, &["request"], Some(&bytes))
    }
}

const BLOB: &str = "sha1:0123456789abcdef0123456789abcdef01234567";
const EXPIRES: &str = "2099-01-01T00:00:00Z";
const TEXT: &str = "FD9 invariant text.";

fn put_change() -> Value {
    json!({"type": "memory.put", "id": "INV-FD9", "kind": "invariant", "text": TEXT,
        "title": "FD9 title",
        "extraEvidence": [
            {"path": "src/a.rs", "blob": BLOB},
            {"path": "src/b.rs", "blob": BLOB, "firstLine": 2, "lastLine": 9}
        ],
        "draft": true,
        "expiresAt": EXPIRES,
        "session": "sess-fd9.1:a_b",
        "predicate": {"type": "symbol_exists", "path": "src/a.rs", "symbol": "fd9_symbol"}
    })
}

fn commit_request(head: &str, request_id: &str, change: Value) -> Value {
    json!({"v": 1, "op": "commit", "args": {
        "expectHead": head, "requestId": request_id, "message": "fd9 commit",
        "changes": [change]
    }})
}

fn commit_args(request: &Value) -> CommitArgs {
    let bytes = serde_json::to_vec(request).unwrap();
    match decode_and_validate_request(&bytes).unwrap().op {
        OperationV1::Commit(args) => args,
        other => panic!("expected commit, got {}", other.op_name()),
    }
}

fn digest(request: &Value) -> String {
    hex::encode(hash_commit_request(&commit_args(request), "admin"))
}

#[test]
fn v16_memory_put_new_fields_roundtrip() {
    let proj = Project::init();
    let head = proj.head();
    let request = commit_request(&head, "16000000-0000-4000-8000-000000000090", put_change());

    let (receipt, rc) = proj.request(&request);
    assert_eq!(rc, 0, "put with v1.6 fields must commit: {receipt}");
    // Emits: none — the successful commit envelope keeps its 1.5 key set.
    let mut keys: Vec<&str> = receipt["data"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["applied", "parent", "snapshot"]);

    // The stored revision carries every new field and re-hashes to the exact preimage.
    let conn = Connection::open(&proj.db).unwrap();
    let rev_bytes: Vec<u8> = conn
        .query_row(
            "SELECT rev FROM memory_rev WHERE logical_id = ?1",
            params!["INV-FD9"],
            |r| r.get(0),
        )
        .unwrap();
    let rev: [u8; 32] = rev_bytes.try_into().unwrap();
    let m = load_memory_rev(&conn, &rev).unwrap();
    assert_eq!(m.title.as_deref(), Some("FD9 title"));
    assert_eq!(m.extra_evidence.len(), 2);
    assert_eq!(m.extra_evidence[1].first_line, Some(2));
    assert_eq!(m.extra_evidence[1].last_line, Some(9));
    assert!(m.draft);
    assert_eq!(
        m.expires_at,
        Some(parse_utc_timestamp(EXPIRES, "expiresAt").unwrap())
    );
    assert_eq!(m.session.as_deref(), Some("sess-fd9.1:a_b"));
    assert_eq!(m.outcomes, OutcomeCounts::default());
    let predicate = m.predicate.clone().unwrap();
    assert_eq!(predicate.kind, PredicateKind::SymbolExists);
    assert_eq!(predicate.path, "src/a.rs");
    assert_eq!(predicate.symbol.as_deref(), Some("fd9_symbol"));
    assert_eq!(
        hash_memory_rev(&preimage_from_stored(&m, m.archived, m.last_touch)),
        rev,
        "stored row must re-hash to its revision"
    );

    // The wire fields land in the preimage exactly as supplied (not just self-consistent).
    let expected = MemoryRevPreimage {
        id: "INV-FD9".to_owned(),
        kind: MemoryKind::Invariant,
        text_hash: hash_memory_text(TEXT),
        story: None,
        archived: false,
        pinned: false,
        last_touch: m.last_touch,
        origin: "agent".to_owned(),
        verification_status: VerificationStatus::default(),
        evidence: None,
        supersedes: Vec::new(),
        contradicts: Vec::new(),
        scope_paths: Vec::new(),
        title: Some("FD9 title".to_owned()),
        extra_evidence: vec![
            EvidenceRef {
                path: "src/a.rs".to_owned(),
                symbol: None,
                blob: BLOB.to_owned(),
                first_line: None,
                last_line: None,
                span_hash: None,
            },
            EvidenceRef {
                path: "src/b.rs".to_owned(),
                symbol: None,
                blob: BLOB.to_owned(),
                first_line: Some(2),
                last_line: Some(9),
                span_hash: None,
            },
        ],
        draft: true,
        expires_at: Some(parse_utc_timestamp(EXPIRES, "expiresAt").unwrap()),
        session: Some("sess-fd9.1:a_b".to_owned()),
        outcomes: OutcomeCounts::default(),
        predicate: Some(Predicate {
            kind: PredicateKind::SymbolExists,
            path: "src/a.rs".to_owned(),
            symbol: Some("fd9_symbol".to_owned()),
            literal: None,
        }),
    };
    assert_eq!(
        hash_memory_rev(&expected),
        rev,
        "wire fields must enter the rev preimage"
    );
    drop(conn);

    // Idempotent replay returns the identical receipt.
    let (replay, rc) = proj.request(&request);
    assert_eq!(rc, 0, "{replay}");
    assert_eq!(replay["data"], receipt["data"]);

    // Every new key enters the request digest: same requestId + changed value = mismatch.
    let mutations = [
        json!({"title": "Other title"}),
        json!({"extraEvidence": []}),
        json!({"extraEvidence": [
            {"path": "src/a.rs", "blob": BLOB},
            {"path": "src/b.rs", "blob": BLOB, "firstLine": 3, "lastLine": 9}
        ]}),
        json!({"draft": false}),
        json!({"expiresAt": "2098-01-01T00:00:00Z"}),
        json!({"session": "other-session"}),
        json!({"predicate": null}),
    ];
    for mutation in mutations {
        let mut changed = put_change();
        changed
            .as_object_mut()
            .unwrap()
            .extend(mutation.as_object().unwrap().clone());
        let other = commit_request(&head, "16000000-0000-4000-8000-000000000090", changed);
        assert_ne!(
            digest(&other),
            digest(&request),
            "mutation must change the digest: {mutation}"
        );
        let (rejected, rc) = proj.request(&other);
        assert_ne!(rc, 0, "{rejected}");
        assert_eq!(rejected["error"]["code"], "idempotency_mismatch");
    }

    // Explicit defaults digest exactly like the bare 1.5-shaped put (D2: non-default only).
    let bare = json!({"type": "memory.put", "id": "INV-FD9", "kind": "invariant", "text": TEXT});
    let mut defaulted = bare.clone();
    defaulted.as_object_mut().unwrap().extend(
        json!({"title": null, "extraEvidence": [], "draft": false,
               "expiresAt": null, "session": null, "predicate": null})
        .as_object()
        .unwrap()
        .clone(),
    );
    let bare_req = commit_request(&head, "16000000-0000-4000-8000-000000000091", bare);
    let default_req = commit_request(&head, "16000000-0000-4000-8000-000000000091", defaulted);
    assert_eq!(digest(&bare_req), digest(&default_req));
}

#[test]
fn v16_new_memory_change_ops_decode() {
    let proj = Project::init();
    let ops = [
        json!({"type": "memory.pin", "id": "INV-FD9", "pinned": true}),
        json!({"type": "memory.outcome", "id": "INV-FD9", "outcome": "used"}),
        json!({"type": "memory.promote", "id": "INV-FD9"}),
    ];
    let mut digests = Vec::new();
    for (i, op) in ops.iter().enumerate() {
        let request = commit_request(
            &proj.head(),
            &format!("16000000-0000-4000-8000-0000000000a{i}"),
            op.clone(),
        );
        // Decode + validation accept the new change types.
        let args = commit_args(&request);
        digests.push(hex::encode(hash_changes(&args.changes)));
        // All three apply (AW3a, AW6a); this project has no such memory.
        let (rejected, rc) = proj.request(&request);
        assert_ne!(rc, 0, "{rejected}");
        assert_eq!(rejected["error"]["code"], "not_found", "{rejected}");
        assert_eq!(rejected["error"]["message"], "active memory not found");
    }
    // Canonicals are distinct per type and per pinned flag.
    digests.push(hex::encode(hash_changes(&[ChangeOp::MemoryTouch {
        id: "INV-FD9".to_owned(),
    }])));
    let mut sorted = digests.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        digests.len(),
        "change canonicals must be distinct"
    );
    let pin_false = commit_request(
        &proj.head(),
        "16000000-0000-4000-8000-0000000000b0",
        json!({"type": "memory.pin", "id": "INV-FD9", "pinned": false}),
    );
    let pin_true = commit_request(
        &proj.head(),
        "16000000-0000-4000-8000-0000000000b2",
        json!({"type": "memory.pin", "id": "INV-FD9", "pinned": true}),
    );
    // Same hash function on both sides: fails when `pinned` is left out of the canonical.
    assert_ne!(
        digest(&pin_false),
        digest(&pin_true),
        "pinned must enter the digest"
    );

    // Invalid ids and outcomes are rejected at decode/validation time.
    for bad in [
        json!({"type": "memory.pin", "id": "bad id", "pinned": true}),
        json!({"type": "memory.outcome", "id": "INV-FD9", "outcome": "bogus"}),
        json!({"type": "memory.promote", "id": ""}),
    ] {
        let request = commit_request(&proj.head(), "16000000-0000-4000-8000-0000000000b1", bad);
        let bytes = serde_json::to_vec(&request).unwrap();
        let err = decode_and_validate_request(&bytes).unwrap_err();
        assert_eq!(err.code, engram::contract::ErrorCode::InvalidInput);
    }
}

#[test]
fn v16_memory_put_expiry_in_the_past_is_rejected() {
    let proj = Project::init();
    let mut change = put_change();
    change["expiresAt"] = json!("2020-01-01T00:00:00Z");
    let request = commit_request(&proj.head(), "16000000-0000-4000-8000-0000000000c0", change);
    let (rejected, rc) = proj.request(&request);
    assert_ne!(rc, 0, "{rejected}");
    assert_eq!(rejected["error"]["code"], "invalid_input");
    assert_eq!(rejected["error"]["message"], "expiresAt is in the past");
}

#[test]
fn v16_expires_at_leap_spelling_replays_one_expiry() {
    let proj = Project::init();
    let head = proj.head();
    let mut change = put_change();
    change["expiresAt"] = json!("2099-01-01T23:59:59Z");
    let request = commit_request(&head, "16000000-0000-4000-8000-0000000000d0", change);
    let (receipt, rc) = proj.request(&request);
    assert_eq!(rc, 0, "{receipt}");

    // Jiff clamps a :60 leap second to :59, so both spellings store one expiry.
    let conn = Connection::open(&proj.db).unwrap();
    let stored: i64 = conn
        .query_row(
            "SELECT expires_at FROM memory_rev WHERE logical_id = ?1",
            params!["INV-FD9"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        stored,
        parse_utc_timestamp("2099-01-01T23:59:59Z", "expiresAt").unwrap()
    );
    drop(conn);

    let mut respelled = put_change();
    respelled["expiresAt"] = json!("2099-01-01T23:59:60Z");
    let retry = commit_request(&head, "16000000-0000-4000-8000-0000000000d0", respelled);
    assert_eq!(
        digest(&retry),
        digest(&request),
        "validation must normalize expiresAt before hashing"
    );
    let (replay, rc) = proj.request(&retry);
    assert_eq!(rc, 0, "second spelling of one expiry must replay: {replay}");
    assert_eq!(replay["data"], receipt["data"]);
}
