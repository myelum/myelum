//! v1.6 RT2a conformance: span-anchored evidence relocates after line shifts, and
//! `resolve_anchor` resolves PATH#SYMBOL[@LINE] against the verified outline.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

mod support;

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::ErrorCode;
use engram::source::git::{BlobHashAlg, hash_working_blob};
use engram::source::span::span_hash;
use engram::store::ledger::LedgerStore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};
use serde_json::{Value, json};
use support::run_json;
use tempfile::TempDir;

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

const DEMO: &str = "fn rt2a_demo() {\n    42\n}\n";

fn setup(files: &[(&str, &str)], caps: Capabilities) -> (TempDir, AppDispatcher) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("src-repo");
    for (rel, text) in files {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let canonical = fs::canonicalize(&root).unwrap();
    let pkey = compute_project_key(None, &canonical);
    let rid = compute_root_id(&canonical);
    let paths = build_project_paths(tmp.path().join("data"), pkey, rid, canonical);
    LedgerStore::init_or_register_root(&paths, 1_795_700_000).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(1_795_700_000)));
    let app = AppDispatcher::open(paths, caps, clock).unwrap();
    (tmp, app)
}

fn put_with_evidence(app: &mut AppDispatcher, id: &str, request_id: &str, evidence: Value) {
    let req = json!({"v": 1, "op": "commit", "args": {
        "expectHead": app.head_hash().unwrap(),
        "requestId": request_id,
        "message": "rt2a commit",
        "changes": [{"type": "memory.put", "id": id, "kind": "invariant",
                     "text": "RT2a anchored invariant.", "evidence": evidence}]
    }});
    let (receipt, rc) = run_json(app, req);
    assert_eq!(rc, 0, "commit must succeed: {receipt}");
}

fn inspect(app: &mut AppDispatcher, id: &str, verify: bool) -> Value {
    let (env, rc) = run_json(
        app,
        json!({"v": 1, "op": "inspect", "args": {
            "kind": "memory", "id": id, "verifyEvidence": verify}}),
    );
    assert_eq!(rc, 0, "inspect must succeed: {env}");
    env["data"]["item"].clone()
}

fn span_evidence(path: &str, symbol: &str, bytes: &[u8], first: u32, last: u32) -> Value {
    json!({
        "path": path, "symbol": symbol,
        "blob": hash_working_blob(BlobHashAlg::Sha256, bytes),
        "firstLine": first, "lastLine": last,
        "spanHash": span_hash(bytes, first, last).unwrap(),
    })
}

#[test]
fn v16_anchor_relocates_after_lines_shift() {
    let (tmp, mut app) = setup(&[("src/a.rs", DEMO)], Capabilities::full());
    put_with_evidence(
        &mut app,
        "INV-RT2A",
        "16000000-0000-4000-8000-0000000000a1",
        span_evidence("src/a.rs", "rt2a_demo", DEMO.as_bytes(), 1, 3),
    );

    let item = inspect(&mut app, "INV-RT2A", true);
    assert_eq!(item["evidenceStatus"], "matching");
    assert!(item.get("relocatedTo").is_none(), "{item}");

    // Two header lines shift the unchanged span from 1-3 to 3-5.
    let shifted = format!("// header one\n// header two\n{DEMO}");
    fs::write(tmp.path().join("src-repo/src/a.rs"), &shifted).unwrap();

    let item = inspect(&mut app, "INV-RT2A", true);
    assert_eq!(item["evidenceStatus"], "relocated", "{item}");
    assert_eq!(item["relocatedTo"], json!([3, 5]), "{item}");

    // Default inspect stays offline: no live verdict keys (1.5 key set).
    let item = inspect(&mut app, "INV-RT2A", false);
    assert!(item.get("evidenceStatus").is_none(), "{item}");
    assert!(item.get("relocatedTo").is_none(), "{item}");
}

#[test]
fn v16_anchor_changed_missing_and_blob_equality_wins() {
    let (tmp, mut app) = setup(&[("src/a.rs", DEMO)], Capabilities::full());
    let root = tmp.path().join("src-repo");
    put_with_evidence(
        &mut app,
        "INV-SPAN",
        "16000000-0000-4000-8000-0000000000a2",
        span_evidence("src/a.rs", "rt2a_demo", DEMO.as_bytes(), 1, 3),
    );
    put_with_evidence(
        &mut app,
        "INV-BLOB",
        "16000000-0000-4000-8000-0000000000a3",
        json!({"path": "src/a.rs",
               "blob": hash_working_blob(BlobHashAlg::Sha256, DEMO.as_bytes())}),
    );
    put_with_evidence(
        &mut app,
        "INV-GONE",
        "16000000-0000-4000-8000-0000000000a4",
        span_evidence("src/gone.rs", "rt2a_demo", DEMO.as_bytes(), 1, 3),
    );
    // Blob equality wins even when the stored spanHash is wrong.
    let mut wrong = span_evidence("src/a.rs", "rt2a_demo", DEMO.as_bytes(), 1, 3);
    wrong["spanHash"] = json!("0".repeat(64));
    put_with_evidence(
        &mut app,
        "INV-WIN",
        "16000000-0000-4000-8000-0000000000a5",
        wrong,
    );

    assert_eq!(
        inspect(&mut app, "INV-GONE", true)["evidenceStatus"],
        "missing"
    );
    assert_eq!(
        inspect(&mut app, "INV-WIN", true)["evidenceStatus"],
        "matching"
    );

    // Same-name symbol with an edited body: changed, no relocation.
    fs::write(root.join("src/a.rs"), "fn rt2a_demo() {\n    43\n}\n").unwrap();
    let item = inspect(&mut app, "INV-SPAN", true);
    assert_eq!(item["evidenceStatus"], "changed", "{item}");
    assert!(item.get("relocatedTo").is_none(), "{item}");
    assert_eq!(
        inspect(&mut app, "INV-BLOB", true)["evidenceStatus"],
        "changed"
    );

    // Symbol renamed away: missing.
    fs::write(root.join("src/a.rs"), "fn rt2a_renamed() {\n    43\n}\n").unwrap();
    assert_eq!(
        inspect(&mut app, "INV-SPAN", true)["evidenceStatus"],
        "missing"
    );
}

#[test]
fn v16_anchor_identical_spans_relocate_to_first_source_match() {
    let src = "pub fn rt2a_dup() {}\n\npub fn rt2a_dup() {}\n";
    let (tmp, mut app) = setup(&[("src/a.rs", src)], Capabilities::full());
    put_with_evidence(
        &mut app,
        "INV-FIRST",
        "16000000-0000-4000-8000-0000000000a6",
        span_evidence("src/a.rs", "rt2a_dup", src.as_bytes(), 1, 1),
    );
    put_with_evidence(
        &mut app,
        "INV-SECOND",
        "16000000-0000-4000-8000-0000000000a7",
        span_evidence("src/a.rs", "rt2a_dup", src.as_bytes(), 3, 3),
    );

    // Blob changes elsewhere; both identical spans still hash equal. First in source order wins.
    fs::write(
        tmp.path().join("src-repo/src/a.rs"),
        format!("{src}// tail\n"),
    )
    .unwrap();
    for id in ["INV-FIRST", "INV-SECOND"] {
        let item = inspect(&mut app, id, true);
        assert_eq!(item["evidenceStatus"], "relocated", "{id}: {item}");
        assert_eq!(item["relocatedTo"], json!([1, 1]), "{id}: {item}");
    }
}

const IMPLS: &str = concat!(
    "pub struct Alpha;\n",
    "pub struct Beta;\n",
    "impl Alpha {\n",
    "    pub fn new() -> Self { Alpha }\n",
    "}\n",
    "impl Beta {\n",
    "    pub fn new() -> Self { Beta }\n",
    "}\n",
    "pub fn solo_fn() {}\n",
);

#[test]
fn v16_resolve_anchor_unique_ambiguous_and_line_selection() {
    let (_tmp, mut app) = setup(&[("src/a.rs", IMPLS)], Capabilities::full());
    let (idx, rc) = run_json(&mut app, json!({"v": 1, "op": "index", "args": {}}));
    assert_eq!(rc, 0, "{idx}");

    // Unique declaration: verified span evidence with live blob and FD10 span hash.
    let ev = app.resolve_anchor("src/a.rs", "solo_fn", None).unwrap();
    assert_eq!(ev.path, "src/a.rs");
    assert_eq!(ev.symbol.as_deref(), Some("solo_fn"));
    assert_eq!((ev.first_line, ev.last_line), (Some(9), Some(9)));
    assert_eq!(
        ev.blob,
        hash_working_blob(BlobHashAlg::Sha256, IMPLS.as_bytes())
    );
    assert_eq!(ev.span_hash, span_hash(IMPLS.as_bytes(), 9, 9));

    // Several same-name spans without @LINE: invalid_input listing the candidate lines.
    let err = app.resolve_anchor("src/a.rs", "new", None).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert!(
        err.message.contains('4') && err.message.contains('7'),
        "{err:?}"
    );

    // @LINE picks the span containing that line (impl Alpha spans 3-5, first line is 3).
    let ev = app.resolve_anchor("src/a.rs", "Alpha", Some(4)).unwrap();
    assert_eq!((ev.first_line, ev.last_line), (Some(3), Some(5)));
    let ev = app.resolve_anchor("src/a.rs", "new", Some(7)).unwrap();
    assert_eq!((ev.first_line, ev.last_line), (Some(7), Some(7)));
    assert_eq!(ev.span_hash, span_hash(IMPLS.as_bytes(), 7, 7));

    // No such symbol or no span containing the line: not_found.
    for (sym, line) in [("nope", None), ("new", Some(2))] {
        let err = app.resolve_anchor("src/a.rs", sym, line).unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound, "{sym} {line:?}: {err:?}");
    }
    let err = app.resolve_anchor("src/none.rs", "new", None).unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);

    // Invalid inputs: zero line, empty symbol, unsupported extension.
    for (path, sym, line) in [
        ("src/a.rs", "new", Some(0)),
        ("src/a.rs", "", None),
        ("src/a.txt", "new", None),
    ] {
        let err = app.resolve_anchor(path, sym, line).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput, "{path} {sym} {line:?}");
    }
}

#[test]
fn v16_resolve_anchor_works_read_only_without_cache() {
    let (_tmp, app) = setup(&[("src/a.rs", IMPLS)], Capabilities::read_only());
    let ev = app.resolve_anchor("src/a.rs", "solo_fn", None).unwrap();
    assert_eq!((ev.first_line, ev.last_line), (Some(9), Some(9)));
    assert_eq!(ev.span_hash, span_hash(IMPLS.as_bytes(), 9, 9));
}

/// Anchoring serves a write, so a resolution slower than the 50 ms read deadline still succeeds,
/// with and without publishing to a cold cache.
#[test]
fn v16_resolve_anchor_outlasts_the_interactive_read_deadline() {
    // About 210 KB: a test build needs well over 50 ms, and far less than the anchor budget.
    let big: String = (0..2_500)
        .map(|i| format!("pub fn filler_{i}(a: u32, b: u32) -> u32 {{\n    a.wrapping_add(b).wrapping_mul({i})\n}}\n"))
        .collect();
    for caps in [Capabilities::read_only(), Capabilities::full()] {
        let (_tmp, app) = setup(&[("src/big.rs", &big)], caps);
        let ev = app
            .resolve_anchor("src/big.rs", "filler_7", None)
            .unwrap_or_else(|e| panic!("unchanged file, {caps:?}: {e:?}"));
        assert_eq!((ev.first_line, ev.last_line), (Some(22), Some(24)));
    }
}
