//! Conformance tests for AW1a: boot rows expose title/pinned/origin/verificationStatus,
//! global boot omits scoped pins (`scopedOmitted`), story and epic boots keep 1.5 demotion.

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

    fn commit(&self, request_id: &str, changes: Value) {
        let req = json!({"v": 1, "op": "commit", "args": {
            "expectHead": self.head(), "requestId": request_id,
            "message": "aw1a commit", "changes": changes
        }});
        let bytes = serde_json::to_vec(&req).unwrap();
        let (receipt, rc) = run_cli(&self.root, &self.data, &["request"], Some(&bytes));
        assert_eq!(rc, 0, "commit must succeed: {receipt}");
    }

    fn boot(&self, args: Value) -> Value {
        let req = json!({"v": 1, "op": "boot", "args": args});
        let bytes = serde_json::to_vec(&req).unwrap();
        let (env, rc) = run_cli(&self.root, &self.data, &["request"], Some(&bytes));
        assert_eq!(rc, 0, "boot must succeed: {env}");
        env["data"].clone()
    }
}

fn sorted_keys(item: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = item
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

fn hot_row<'a>(data: &'a Value, id: &str) -> &'a Value {
    data["hot"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap_or_else(|| panic!("boot hot must contain {id}: {data}"))
}

#[test]
fn v16_boot_rows_expose_title_pinned_origin() {
    let proj = Project::init();
    proj.commit(
        "16000000-0000-4000-8000-0000000000a1",
        json!([
            {"type": "memory.put", "id": "INV-RICH", "kind": "invariant",
             "pinned": true, "title": "Rich row title",
             "text": "Rich row title\nBody line stays.",
             "origin": "owner", "verificationStatus": "verified"},
            {"type": "memory.put", "id": "INV-ODD", "kind": "invariant",
             "pinned": true, "title": "Odd title", "text": "Different body."},
            {"type": "memory.put", "id": "INV-PLAIN", "kind": "invariant",
             "pinned": true, "text": "Plain pin body."},
            {"type": "memory.put", "id": "FND-AGENT", "kind": "finding",
             "text": "aw1a agent finding."},
            {"type": "memory.put", "id": "DEC-OWNER", "kind": "decision",
             "text": "aw1a owner decision.", "origin": "owner",
             "verificationStatus": "disputed"}
        ]),
    );

    let data = proj.boot(json!({}));
    assert!(data.get("scopedOmitted").is_none(), "{data}");
    assert!(data.get("agentRowsOmitted").is_none(), "{data}");

    // Title prefix is stripped from text only when text starts with title + "\n".
    let rich = hot_row(&data, "INV-RICH");
    assert_eq!(rich["title"], "Rich row title");
    assert_eq!(rich["text"], "Body line stays.");
    assert_eq!(rich["pinned"], true);
    assert_eq!(rich["origin"], "owner");
    assert_eq!(rich["verificationStatus"], "verified");
    assert_eq!(rich["heat"], 1000);
    assert!(rich.get("contradictedBy").is_none(), "{rich}");

    let odd = hot_row(&data, "INV-ODD");
    assert_eq!(odd["title"], "Odd title");
    assert_eq!(odd["text"], "Different body.");

    // Plain 1.5 pin keeps its key set plus the pinned marker; defaults stay omitted.
    let plain = hot_row(&data, "INV-PLAIN");
    assert_eq!(sorted_keys(plain), ["heat", "id", "kind", "pinned", "text"]);
    assert_eq!(plain["pinned"], true);

    let agent = hot_row(&data, "FND-AGENT");
    assert!(agent.get("pinned").is_none(), "{agent}");
    assert!(agent.get("origin").is_none(), "{agent}");
    assert!(agent.get("verificationStatus").is_none(), "{agent}");
    assert!(agent.get("title").is_none(), "{agent}");

    let owner = hot_row(&data, "DEC-OWNER");
    assert_eq!(owner["origin"], "owner");
    assert_eq!(owner["verificationStatus"], "disputed");
    assert!(owner.get("pinned").is_none(), "{owner}");
}

#[test]
fn v16_scoped_pins_not_in_global_boot() {
    let proj = Project::init();
    proj.commit(
        "16000000-0000-4000-8000-0000000000a2",
        json!([
            {"type": "ticket.put", "id": "E-AW1A", "kind": "epic", "title": "AW1a epic"},
            {"type": "ticket.put", "id": "S-AW1A", "kind": "story", "epic": "E-AW1A",
             "title": "AW1a story", "status": "todo", "priority": 2},
            {"type": "memory.put", "id": "INV-GLOBAL", "kind": "invariant",
             "pinned": true, "text": "aw1a global pin."},
            {"type": "memory.put", "id": "DEC-SCOPED", "kind": "decision",
             "pinned": true, "scopePaths": ["src/"], "story": "S-AW1A",
             "text": "aw1a scoped pin."},
            {"type": "memory.put", "id": "FND-SCOPED-PLAIN", "kind": "finding",
             "scopePaths": ["src/"], "text": "aw1a scoped unpinned finding."}
        ]),
    );

    // Global boot: the scoped pin is dropped and counted; scoped unpinned rows stay.
    let global = proj.boot(json!({}));
    assert_eq!(global["scopedOmitted"], 1);
    assert!(global.get("agentRowsOmitted").is_none(), "{global}");
    let ids: Vec<&str> = global["hot"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"INV-GLOBAL"), "{global}");
    assert!(ids.contains(&"FND-SCOPED-PLAIN"), "{global}");
    assert!(!ids.contains(&"DEC-SCOPED"), "{global}");
    assert_eq!(hot_row(&global, "INV-GLOBAL")["pinned"], true);

    // Story boot keeps 1.5 behaviour: the scoped pin is demoted to an ordinary row.
    let story = proj.boot(json!({"story": "S-AW1A"}));
    assert!(story.get("scopedOmitted").is_none(), "{story}");
    let demoted = hot_row(&story, "DEC-SCOPED");
    assert_eq!(sorted_keys(demoted), ["heat", "id", "kind", "text"]);
    assert_eq!(
        demoted["heat"], 950,
        "fresh decision heat, not PIN_HEAT: {demoted}"
    );
    assert_eq!(hot_row(&story, "INV-GLOBAL")["pinned"], true);

    // Epic boot keeps 1.5 behaviour as well.
    let epic = proj.boot(json!({"epic": "E-AW1A"}));
    assert!(epic.get("scopedOmitted").is_none(), "{epic}");
    let demoted = hot_row(&epic, "DEC-SCOPED");
    assert_eq!(sorted_keys(demoted), ["heat", "id", "kind", "text"]);
    assert_eq!(demoted["heat"], 950);
}
