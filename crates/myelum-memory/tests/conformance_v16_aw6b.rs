//! Conformance test for AW6b: explicit outcomes scale heat in boot, decay and resume
//! (base × (2+used) / (2+used+ignored), integer floor); pins and invariants never scale;
//! reads never record outcomes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests may panic on assertion failure"
)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

fn run_cli(root: &Path, data: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> (Value, i32) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram"));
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
    requests: u32,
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
            requests: 0,
        }
    }

    fn head(&self) -> String {
        let (status, rc) = run_cli(&self.root, &self.data, &["status"], None);
        assert_eq!(rc, 0, "{status}");
        status["data"]["head"].as_str().unwrap().to_owned()
    }

    fn commit(&mut self, changes: Value) {
        self.requests += 1;
        let req = json!({"v": 1, "op": "commit", "args": {
            "expectHead": self.head(),
            "requestId": format!("6b000000-0000-4000-8000-{:012}", self.requests),
            "message": "aw6b commit", "changes": changes
        }});
        let bytes = serde_json::to_vec(&req).unwrap();
        let (receipt, rc) = run_cli(&self.root, &self.data, &["request"], Some(&bytes));
        assert_eq!(rc, 0, "commit must succeed: {receipt}");
    }

    fn request(&self, op: &str, args: Value) -> Value {
        let req = json!({"v": 1, "op": op, "args": args});
        let bytes = serde_json::to_vec(&req).unwrap();
        let (env, rc) = run_cli(&self.root, &self.data, &["request"], Some(&bytes));
        assert_eq!(rc, 0, "{op} must succeed: {env}");
        env["data"].clone()
    }

    fn boot_heat(&self, id: &str) -> u64 {
        let data = self.request("boot", json!({}));
        let row = data["hot"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap_or_else(|| panic!("boot hot must contain {id}: {data}"));
        row["heat"].as_u64().unwrap()
    }
}

fn outcome(id: &str, value: &str) -> Value {
    json!({"type": "memory.outcome", "id": id, "outcome": value})
}

#[test]
fn v16_outcomes_scale_heat() {
    let mut proj = Project::init();
    proj.commit(json!([
        {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Outcome heat"},
        {"type": "ticket.put", "id": "S1", "kind": "story", "epic": "E1",
         "title": "Scale heat", "status": "doing", "priority": 2, "owner": "admin"},
        {"type": "memory.put", "id": "DEC-A", "kind": "decision", "text": "Scaled decision."},
        {"type": "memory.put", "id": "DEC-FLOOR", "kind": "decision", "text": "Floor decision."},
        {"type": "memory.put", "id": "DEC-CONTRA", "kind": "decision", "text": "Disputed only."},
        {"type": "memory.put", "id": "INV-PIN", "kind": "invariant", "pinned": true,
         "text": "Pinned invariant."},
        {"type": "memory.put", "id": "INV-PLAIN", "kind": "invariant", "text": "Plain invariant."},
        {"type": "memory.put", "id": "FND-STORY", "kind": "finding", "story": "S1",
         "text": "Story finding."}
    ]));
    assert_eq!(proj.boot_heat("DEC-A"), 950, "fresh decision baseline");

    // Two ignored: 950 × 2/4 = 475, in boot and decay alike.
    proj.commit(json!([
        outcome("DEC-A", "ignored"),
        outcome("DEC-A", "ignored")
    ]));
    assert_eq!(proj.boot_heat("DEC-A"), 475);
    let decay = proj.request("decay", json!({}));
    let row = decay["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "DEC-A")
        .unwrap();
    assert_eq!(row["heat"], 475, "decay must scale like boot: {row}");

    // One more used: 950 × 3/5 = 570.
    proj.commit(json!([outcome("DEC-A", "used")]));
    assert_eq!(proj.boot_heat("DEC-A"), 570);

    // Integer floor: 950 × 2/3 = 633.33… → 633.
    proj.commit(json!([outcome("DEC-FLOOR", "ignored")]));
    assert_eq!(proj.boot_heat("DEC-FLOOR"), 633);

    // Contradicted alone marks disputed but never scales heat.
    proj.commit(json!([outcome("DEC-CONTRA", "contradicted")]));
    assert_eq!(proj.boot_heat("DEC-CONTRA"), 950);

    // Pins and invariants never scale, however many outcomes they carry.
    proj.commit(json!([
        outcome("INV-PIN", "ignored"),
        outcome("INV-PIN", "ignored"),
        outcome("INV-PLAIN", "ignored"),
        outcome("INV-PLAIN", "ignored")
    ]));
    assert_eq!(proj.boot_heat("INV-PIN"), 1000);
    assert_eq!(proj.boot_heat("INV-PLAIN"), 1000);

    // Resume scales story memories: 800 × 2/3 = 533.33… → 533.
    proj.commit(json!([outcome("FND-STORY", "ignored")]));
    let resume = proj.request("resume", json!({"story": "S1"}));
    let row = resume["memories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "FND-STORY")
        .unwrap_or_else(|| panic!("resume memories must contain FND-STORY: {resume}"));
    assert_eq!(row["heat"], 533, "resume must scale like boot: {row}");

    // Reads never record outcomes: no read above may move the head.
    let head = proj.head();
    proj.request("boot", json!({}));
    proj.request("decay", json!({}));
    proj.request("resume", json!({"story": "S1"}));
    assert_eq!(proj.head(), head, "reads must stay side-effect free");
}
