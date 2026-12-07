//! Engram v1.6 RM1 conformance: `engram remember` accepts `--session`, `--outcome`,
//! `--anchor` and `--predicate`, and `span_for` reports a parse error on a syntax-error file.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "end-to-end CLI conformance tests"
)]

use std::cell::Cell;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{
    ErrorCode, Predicate, PredicateKind, VerificationStatus, decode_and_validate_request,
};
use engram::source::SourceEngine;
use engram::source::git::{BlobHashAlg, hash_working_blob};
use engram::source::span::span_hash;
use engram::store::ledger::load_head_snapshot_tx;
use engram::store::ledger_sets::{IdSetKind, StoredMemoryRev, load_id_set_map, load_memory_rev};
use engram::store::{
    ProjectPaths, build_project_paths, compute_project_key, compute_root_id, path_fs_identity,
};

const UNIQ: &str = "pub fn solo_fn() {}\n";
const DUP: &str = "pub fn dup() {}\npub fn dup() {}\n";
const EXTRA: &str = "pub const EXTRA: u32 = 1;\n";
const BAD: &str = "pub fn broken( {\n";
const NOW: i64 = 1_795_700_000;

struct TestClock;
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        NOW
    }
}

struct Project {
    _tmp: TempDir,
    root: PathBuf,
    data: PathBuf,
    paths: ProjectPaths,
    requests: Cell<u32>,
}

impl Project {
    fn init(files: &[(&str, &str)]) -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("proj");
        let data = tmp.path().join("data");
        fs::create_dir_all(root.join("src")).unwrap();
        for (rel, text) in files {
            fs::write(root.join(rel), text).unwrap();
        }
        let canon = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            data.clone(),
            compute_project_key(None, &canon),
            compute_root_id(&canon),
            canon,
        );
        let project = Self {
            _tmp: tmp,
            root,
            data,
            paths,
            requests: Cell::new(0),
        };
        project.ok(&["init"]);
        project
    }

    fn cli(&self, args: &[&str], extra_env: &[(&str, &str)]) -> (Value, i32) {
        let out = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", &self.data)
            .env_remove("ENGRAM_SESSION")
            .envs(extra_env.iter().copied())
            .args(["--root", self.root.to_str().unwrap()])
            .args(args)
            .output()
            .unwrap();
        let parsed = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "CLI non-JSON ({e}): args={args:?} stderr={}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (parsed, out.status.code().unwrap_or(-1))
    }

    fn ok(&self, args: &[&str]) -> Value {
        let (value, code) = self.cli(args, &[]);
        assert_eq!(code, 0, "{args:?}: {value}");
        value
    }

    /// `remember --kind finding --id ID --title T --text X` plus `flags`.
    fn put(&self, id: &str, flags: &[&str], env: &[(&str, &str)]) -> (Value, i32) {
        let mut args = vec![
            "remember", "--kind", "finding", "--id", id, "--title", "T", "--text", "X",
        ];
        args.extend_from_slice(flags);
        self.cli(&args, env)
    }

    fn set_setting(&self, key: &str, value: &str) {
        let mut app = AppDispatcher::open(
            self.paths.clone(),
            Capabilities::operator(),
            Arc::new(TestClock),
        )
        .unwrap();
        self.requests.set(self.requests.get() + 1);
        let request_id = format!("a1000000-0000-4000-8000-{:012}", self.requests.get());
        let req = json!({"v": 1, "op": "settings_set", "args": {
            "requestId": request_id, "key": key, "value": value
        }});
        let req = decode_and_validate_request(&serde_json::to_vec(&req).unwrap()).unwrap();
        let res = app.dispatch(req);
        assert_eq!(res.exit_code, 0, "{}", res.json_with_lf);
    }

    fn find(&self, id: &str) -> Option<StoredMemoryRev> {
        let conn = Connection::open(&self.paths.ledger_db).unwrap();
        let head = load_head_snapshot_tx(&conn).unwrap();
        let (map, _) =
            load_id_set_map(&conn, IdSetKind::ActiveMemory, &head.active_memory_set).unwrap();
        let rev = map.get(id).copied()?;
        Some(load_memory_rev(&conn, &rev).unwrap())
    }

    fn current(&self, id: &str) -> StoredMemoryRev {
        self.find(id).unwrap()
    }
}

fn assert_error(result: &(Value, i32), code: ErrorCode, wire: &str) -> String {
    let (value, exit) = result;
    assert_eq!(*exit, i32::from(code.exit_code()), "{value}");
    assert_eq!(value["error"]["code"], wire, "{value}");
    value["error"]["message"].as_str().unwrap().to_owned()
}

fn assert_invalid(result: &(Value, i32)) -> String {
    assert_error(result, ErrorCode::InvalidInput, "invalid_input")
}

#[test]
fn v16_remember_outcome_anchor_predicate_session() {
    let proj = Project::init(&[("src/uniq.rs", UNIQ), ("src/extra.rs", EXTRA)]);

    // The anchor is the primary evidence with a span; --evidence becomes extra; session and
    // predicate are stored on the invariant.
    proj.ok(&[
        "remember",
        "--kind",
        "invariant",
        "--id",
        "INV-RM1",
        "--title",
        "Solo anchor",
        "--text",
        "Anchored invariant.",
        "--session",
        "sess-1",
        "--anchor",
        "src/uniq.rs#solo_fn",
        "--predicate",
        "symbol_exists:src/uniq.rs#solo_fn",
        "--evidence",
        "src/extra.rs:1-1",
    ]);

    let m = proj.current("INV-RM1");
    assert_eq!(m.session.as_deref(), Some("sess-1"));
    assert_eq!(
        m.predicate,
        Some(Predicate {
            kind: PredicateKind::SymbolExists,
            path: "src/uniq.rs".to_owned(),
            symbol: Some("solo_fn".to_owned()),
            literal: None,
        })
    );
    assert_eq!(m.verification_status, VerificationStatus::Verified);
    let ev = m.evidence.expect("anchor must become primary evidence");
    assert_eq!(ev.path, "src/uniq.rs");
    assert_eq!(ev.symbol.as_deref(), Some("solo_fn"));
    assert_eq!((ev.first_line, ev.last_line), (Some(1), Some(1)));
    assert_eq!(
        ev.blob,
        hash_working_blob(BlobHashAlg::Sha256, UNIQ.as_bytes())
    );
    assert_eq!(ev.span_hash, span_hash(UNIQ.as_bytes(), 1, 1));
    assert_eq!(m.extra_evidence.len(), 1, "--evidence must become extra");
    assert_eq!(m.extra_evidence[0].path, "src/extra.rs");

    // Explicit outcomes steer the same memory without content flags.
    proj.ok(&["remember", "--outcome", "used", "--id", "INV-RM1"]);
    proj.ok(&["remember", "--outcome", "ignored", "--id", "INV-RM1"]);
    let m = proj.current("INV-RM1");
    assert_eq!((m.outcomes.used, m.outcomes.ignored), (1, 1));
    proj.ok(&["remember", "--outcome", "contradicted", "--id", "INV-RM1"]);
    let m = proj.current("INV-RM1");
    assert_eq!(m.outcomes.contradicted, 1);
    assert_eq!(m.verification_status, VerificationStatus::Disputed);
}

#[test]
fn v16_remember_session_flag_and_env() {
    let proj = Project::init(&[]);
    let session_of = |id: &str, flags: &[&str], env: &str| {
        let (value, code) = proj.put(id, flags, &[("ENGRAM_SESSION", env)]);
        assert_eq!(code, 0, "{value}");
        proj.current(id).session
    };

    let (value, code) = proj.put("F-NONE", &[], &[]);
    assert_eq!(code, 0, "{value}");
    assert_eq!(proj.current("F-NONE").session, None);
    assert_eq!(
        session_of("F-ENV", &[], "env-sess").as_deref(),
        Some("env-sess")
    );
    assert_eq!(
        session_of("F-FLAG", &["--session", "flag-sess"], "env-sess").as_deref(),
        Some("flag-sess")
    );
    // An exported but empty variable means "no session", not an error.
    assert_eq!(session_of("F-EMPTY", &[], ""), None);

    // A bad value fails the write instead of silently dropping the session (and its cap).
    assert_invalid(&proj.put("F-BAD", &[], &[("ENGRAM_SESSION", "bad session!")]));
    assert!(proj.find("F-BAD").is_none());
}

#[test]
fn v16_remember_outcome_needs_id_and_rejects_put_flags() {
    let proj = Project::init(&[("src/uniq.rs", UNIQ)]);
    let (value, code) = proj.put("F-OUT", &[], &[]);
    assert_eq!(code, 0, "{value}");
    let outcome = ["remember", "--outcome", "used", "--id", "F-OUT"];

    let (value, code) = proj.cli(&["remember", "--outcome", "used"], &[]);
    assert_ne!(code, 0, "{value}");

    // A put-only flag, `--session` included, is refused, never dropped in silence.
    for flags in [
        &["--kind", "finding"][..],
        &["--title", "T"],
        &["--text", "X"],
        &["--text-file", "src/uniq.rs"],
        &["--pin"],
        &["--story", "S-1"],
        &["--scope", "src"],
        &["--tags", "a"],
        &["--evidence", "src/uniq.rs:1-1"],
        &["--anchor", "src/uniq.rs#solo_fn"],
        &["--predicate", "path_exists:src/uniq.rs"],
        &["--session", "flag-sess"],
    ] {
        let args: Vec<&str> = outcome.iter().chain(flags).copied().collect();
        let (value, code) = proj.cli(&args, &[]);
        assert_ne!(code, 0, "{flags:?}: {value}");
    }
    assert_eq!(proj.current("F-OUT").outcomes.used, 0);

    // An exported session must not get in the way of an outcome.
    let (value, code) = proj.cli(&outcome, &[("ENGRAM_SESSION", "env-sess")]);
    assert_eq!(code, 0, "{value}");
    assert_eq!(proj.current("F-OUT").outcomes.used, 1);
}

#[test]
fn v16_remember_anchor_ambiguous_missing_and_line_selection() {
    let proj = Project::init(&[("src/dup.rs", DUP), ("src/uniq.rs", UNIQ)]);
    let anchor = |id: &str, spec: &str| proj.put(id, &["--anchor", spec], &[]);

    // Several same-name spans without @LINE: invalid_input listing their first lines.
    let msg = assert_invalid(&anchor("F-AMB", "src/dup.rs#dup"));
    assert!(msg.contains("1, 2"), "must list candidate lines: {msg}");

    // @LINE selects the span containing that line.
    let (value, code) = anchor("F-LINE", "src/dup.rs#dup@2");
    assert_eq!(code, 0, "{value}");
    let ev = proj.current("F-LINE").evidence.unwrap();
    assert_eq!((ev.first_line, ev.last_line), (Some(2), Some(2)));

    // No same-name declaration: not_found.
    assert_error(
        &anchor("F-NONE", "src/uniq.rs#absent"),
        ErrorCode::NotFound,
        "not_found",
    );

    for spec in [
        "src/uniq.rs",
        "src/uniq.rs#",
        "src/uniq.rs#solo_fn@0",
        "src/uniq.rs#solo_fn@x",
        "../uniq.rs#solo_fn",
    ] {
        assert_invalid(&anchor("F-SPEC", spec));
    }
    assert!(proj.find("F-SPEC").is_none());
}

#[test]
fn v16_remember_anchor_leaves_seven_evidence_slots() {
    let proj = Project::init(&[("src/uniq.rs", UNIQ), ("src/extra.rs", EXTRA)]);
    let with_evidence = |id: &str, count: usize| {
        let mut flags = vec!["--anchor", "src/uniq.rs#solo_fn"];
        for _ in 0..count {
            flags.extend(["--evidence", "src/extra.rs:1-1"]);
        }
        proj.put(id, &flags, &[])
    };

    let (value, code) = with_evidence("F-SEVEN", 7);
    assert_eq!(code, 0, "{value}");
    assert_eq!(proj.current("F-SEVEN").extra_evidence.len(), 7);
    assert_invalid(&with_evidence("F-EIGHT", 8));
    assert!(proj.find("F-EIGHT").is_none());
}

#[test]
fn v16_remember_predicate_forms() {
    let proj = Project::init(&[("src/uniq.rs", UNIQ)]);
    let invariant = |id: &str, predicate: &str| {
        proj.cli(
            &[
                "remember",
                "--kind",
                "invariant",
                "--id",
                id,
                "--title",
                "T",
                "--text",
                "X",
                "--predicate",
                predicate,
            ],
            &[],
        )
    };

    // The literal keeps every `=` after the first one.
    let (value, code) = invariant("INV-LIT", "literal_absent:src/uniq.rs=a=b");
    assert_eq!(code, 0, "{value}");
    let predicate = proj.current("INV-LIT").predicate.unwrap();
    assert_eq!(predicate.kind, PredicateKind::LiteralAbsent);
    assert_eq!(predicate.path, "src/uniq.rs");
    assert_eq!(predicate.literal.as_deref(), Some("a=b"));
    let (value, code) = invariant("INV-PATH", "path_exists:src/uniq.rs");
    assert_eq!(code, 0, "{value}");

    for bad in [
        "path_exists",
        "nope:src/uniq.rs",
        "symbol_exists:src/uniq.rs",
        "path_exists:src/uniq.rs#solo_fn",
        "literal_absent:src/uniq.rs",
    ] {
        assert_invalid(&invariant("INV-BAD", bad));
    }
    assert!(proj.find("INV-BAD").is_none());
}

#[test]
fn v16_remember_pin_hint_only_for_owner_pin_policy() {
    let proj = Project::init(&[]);
    let (value, code) = proj.put("F-OLD", &[], &[]);
    assert_eq!(code, 0, "{value}");

    // Another permission refusal on a `--pin` put must not blame the pin policy.
    proj.set_setting("agentWrites", "provisional");
    let refused = proj.put("F-OLD", &["--pin"], &[]);
    assert_error(&refused, ErrorCode::PermissionDenied, "permission_denied");
    assert_eq!(
        refused.0["error"]["details"]["hint"],
        Value::Null,
        "{}",
        refused.0
    );

    proj.set_setting("agentWrites", "legacy");
    proj.set_setting("pinPolicy", "owner");
    let refused = proj.put("F-PIN", &["--pin"], &[]);
    assert_error(&refused, ErrorCode::PermissionDenied, "permission_denied");
    assert_eq!(
        refused.0["error"]["details"]["hint"],
        "pins need the owner: rerun without --pin, then the owner runs engram admin pin F-PIN",
        "{}",
        refused.0
    );
}

#[test]
fn v16_span_for_syntax_error_is_not_missing_symbol() {
    let proj = Project::init(&[("src/bad.rs", BAD)]);
    let engine = SourceEngine::new(
        proj.paths.root_path.clone(),
        proj.paths.cache_db.clone(),
        proj.paths.project_key.clone(),
        proj.paths.root_id.clone(),
        path_fs_identity(&proj.paths.root_path).unwrap(),
    )
    .unwrap();

    // Both symbol paths: in-memory parse (read-only) and cache publish.
    for allow_cache_refresh in [false, true] {
        let err = engine
            .span_for("src/bad.rs", "broken", None, allow_cache_refresh, NOW)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput, "{}", err.message);
        assert!(err.message.contains("syntax error"), "{}", err.message);
    }
}
