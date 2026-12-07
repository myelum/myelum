//! Conformance tests for RT3a: built-in invariant predicates evaluate against live
//! confined facts (holds/violated/unknown) and never execute stored text.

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

use serde_json::{Value, json};
use tempfile::TempDir;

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
}

impl Project {
    fn init() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("proj");
        let data = tmp.path().join("data");
        fs::create_dir_all(&root).unwrap();
        let (init_v, rc) = run_cli(&root, &data, &["init"], None);
        assert_eq!(rc, 0, "{init_v}");
        Self {
            _tmp: tmp,
            root,
            data,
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

    fn put_invariant(&self, request_id: &str, id: &str, predicate: Value) {
        let req = json!({"v": 1, "op": "commit", "args": {
            "expectHead": self.head(), "requestId": request_id,
            "message": "rt3a commit",
            "changes": [{"type": "memory.put", "id": id, "kind": "invariant",
                "text": "RT3a predicate invariant.", "predicate": predicate}]
        }});
        let (receipt, rc) = self.request(&req);
        assert_eq!(rc, 0, "commit must succeed: {receipt}");
    }

    fn inspect(&self, id: &str, verify: bool) -> Value {
        let req = json!({"v": 1, "op": "inspect", "args": {
            "kind": "memory", "id": id, "verifyEvidence": verify
        }});
        let (env, rc) = self.request(&req);
        assert_eq!(rc, 0, "inspect must succeed: {env}");
        env["data"]["item"].clone()
    }

    fn predicate_status(&self, id: &str) -> Value {
        self.inspect(id, true)["predicateStatus"].clone()
    }
}

#[test]
fn v16_predicate_violated_after_symbol_removed() {
    let proj = Project::init();
    fs::create_dir_all(proj.root.join("src")).unwrap();
    fs::write(proj.root.join("src/p.rs"), "fn rt3a_guard() {}\n").unwrap();
    proj.put_invariant(
        "16000000-0000-4000-8000-0000000000d1",
        "INV-RT3A",
        json!({"type": "symbol_exists", "path": "src/p.rs", "symbol": "rt3a_guard"}),
    );
    assert_eq!(proj.predicate_status("INV-RT3A"), "holds");

    // Remove the symbol from the live file; the predicate must flip to violated
    // without any reindex (facts come from live confined bytes).
    fs::write(proj.root.join("src/p.rs"), "fn rt3a_other() {}\n").unwrap();
    assert_eq!(proj.predicate_status("INV-RT3A"), "violated");
}

#[test]
fn v16_predicate_symbol_absent_and_missing_file() {
    let proj = Project::init();
    fs::create_dir_all(proj.root.join("src")).unwrap();
    fs::write(proj.root.join("src/p.rs"), "fn rt3a_guard() {}\n").unwrap();
    proj.put_invariant(
        "16000000-0000-4000-8000-0000000000d2",
        "INV-ABSENT",
        json!({"type": "symbol_absent", "path": "src/p.rs", "symbol": "rt3a_guard"}),
    );
    assert_eq!(proj.predicate_status("INV-ABSENT"), "violated");
    fs::write(proj.root.join("src/p.rs"), "fn rt3a_other() {}\n").unwrap();
    assert_eq!(proj.predicate_status("INV-ABSENT"), "holds");

    // A missing file cannot contain the symbol: exists violated, absent holds.
    proj.put_invariant(
        "16000000-0000-4000-8000-0000000000d3",
        "INV-GONE",
        json!({"type": "symbol_exists", "path": "src/gone.rs", "symbol": "rt3a_guard"}),
    );
    assert_eq!(proj.predicate_status("INV-GONE"), "violated");
}

#[test]
fn v16_predicate_path_and_literal_kinds() {
    let proj = Project::init();
    fs::create_dir_all(proj.root.join("src")).unwrap();
    fs::write(proj.root.join("src/p.rs"), "fn rt3a_guard() {}\n").unwrap();
    proj.put_invariant(
        "16000000-0000-4000-8000-0000000000d4",
        "INV-PATH",
        json!({"type": "path_exists", "path": "src/p.rs"}),
    );
    proj.put_invariant(
        "16000000-0000-4000-8000-0000000000d5",
        "INV-NOPATH",
        json!({"type": "path_absent", "path": "src/gone.rs"}),
    );
    proj.put_invariant(
        "16000000-0000-4000-8000-0000000000d6",
        "INV-LIT",
        json!({"type": "literal_absent", "path": "src/p.rs", "literal": "RT3A_FORBIDDEN"}),
    );
    assert_eq!(proj.predicate_status("INV-PATH"), "holds");
    assert_eq!(proj.predicate_status("INV-NOPATH"), "holds");
    assert_eq!(proj.predicate_status("INV-LIT"), "holds");

    fs::write(
        proj.root.join("src/p.rs"),
        "fn rt3a_guard() {} // RT3A_FORBIDDEN\n",
    )
    .unwrap();
    assert_eq!(proj.predicate_status("INV-LIT"), "violated");
    fs::remove_file(proj.root.join("src/p.rs")).unwrap();
    assert_eq!(proj.predicate_status("INV-PATH"), "violated");
    // A missing file cannot contain the literal either.
    assert_eq!(proj.predicate_status("INV-LIT"), "holds");
}

#[test]
fn v16_predicate_unknown_when_unverifiable() {
    let proj = Project::init();
    fs::create_dir_all(proj.root.join("src")).unwrap();
    // Oversize file (> 1 MiB): the literal scan refuses, verdict unknown.
    fs::write(proj.root.join("src/big.rs"), "a".repeat(1_048_577)).unwrap();
    // Unsupported language: no outline facts for a plain text file.
    fs::write(proj.root.join("src/notes.txt"), "rt3a_guard\n").unwrap();
    proj.put_invariant(
        "16000000-0000-4000-8000-0000000000d7",
        "INV-BIG",
        json!({"type": "literal_absent", "path": "src/big.rs", "literal": "RT3A_FORBIDDEN"}),
    );
    proj.put_invariant(
        "16000000-0000-4000-8000-0000000000d8",
        "INV-TXT",
        json!({"type": "symbol_exists", "path": "src/notes.txt", "symbol": "rt3a_guard"}),
    );
    proj.put_invariant(
        "16000000-0000-4000-8000-0000000000d9",
        "INV-EXCL",
        json!({"type": "path_exists", "path": "node_modules/pkg/index.js"}),
    );
    assert_eq!(proj.predicate_status("INV-BIG"), "unknown");
    assert_eq!(proj.predicate_status("INV-TXT"), "unknown");
    assert_eq!(proj.predicate_status("INV-EXCL"), "unknown");

    // Without verifyEvidence no live verdict is emitted at all.
    let item = proj.inspect("INV-BIG", false);
    assert!(item.get("predicateStatus").is_none(), "{item}");
}
