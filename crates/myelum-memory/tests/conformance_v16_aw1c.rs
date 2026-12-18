//! Conformance tests for AW1c: inspect title/extraEvidence/predicateStatus and
//! memory_search title/draft/expired labels; plain 1.5 rows keep their exact key sets.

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
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tempfile::TempDir;

use engram::contract::format_utc_timestamp;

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

    fn commit(&self, request_id: &str, changes: Value) {
        let req = json!({"v": 1, "op": "commit", "args": {
            "expectHead": self.head(), "requestId": request_id,
            "message": "aw1c commit", "changes": changes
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

    fn search_with_status(&self, query: &str, status: Option<&str>) -> Vec<Value> {
        let mut args = json!({"query": query});
        if let Some(st) = status {
            args["status"] = json!(st);
        }
        let req = json!({"v": 1, "op": "memory_search", "args": args});
        let (env, rc) = self.request(&req);
        assert_eq!(rc, 0, "search must succeed: {env}");
        env["data"]["items"].as_array().unwrap().clone()
    }

    fn search(&self, query: &str) -> Vec<Value> {
        self.search_with_status(query, None)
    }
}

const BLOB: &str = "sha1:0123456789abcdef0123456789abcdef01234567";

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

#[test]
fn v16_inspect_shows_extra_evidence_and_title() {
    let proj = Project::init();
    fs::create_dir_all(proj.root.join("src")).unwrap();
    fs::write(proj.root.join("src/a.rs"), "fn aw1c_sym() {}\n").unwrap();
    proj.commit(
        "16000000-0000-4000-8000-0000000000c1",
        json!([{"type": "memory.put", "id": "INV-AW1C", "kind": "invariant",
            "text": "AW1c inspect invariant.",
            "title": "AW1c title",
            "evidence": {"path": "src/a.rs", "blob": BLOB},
            "extraEvidence": [
                {"path": "src/a.rs", "blob": BLOB},
                {"path": "src/b.rs", "blob": BLOB, "symbol": "aw1c_sym",
                 "firstLine": 2, "lastLine": 9}
            ]
        }]),
    );

    // Default inspect: stored pointers shown with unknown status, no live verdicts.
    let item = proj.inspect("INV-AW1C", false);
    assert_eq!(item["title"], "AW1c title");
    let extra = item["extraEvidence"].as_array().unwrap();
    assert_eq!(extra.len(), 2);
    assert_eq!(sorted_keys(&extra[0]), ["blob", "path", "status"]);
    assert_eq!(extra[0]["status"], "unknown");
    assert_eq!(
        sorted_keys(&extra[1]),
        ["blob", "firstLine", "lastLine", "path", "status", "symbol"]
    );
    assert_eq!(extra[1]["symbol"], "aw1c_sym");
    assert_eq!(extra[1]["firstLine"], 2);
    assert_eq!(extra[1]["lastLine"], 9);
    assert_eq!(extra[1]["status"], "unknown");
    assert!(item.get("evidenceStatus").is_none(), "{item}");
    assert!(item.get("relocatedTo").is_none(), "{item}");

    // verifyEvidence: live probe per pointer.
    let item = proj.inspect("INV-AW1C", true);
    assert_eq!(item["evidenceStatus"], "changed");
    let extra = item["extraEvidence"].as_array().unwrap();
    assert_eq!(extra[0]["status"], "changed");
    assert_eq!(extra[1]["status"], "missing");
    assert!(item.get("relocatedTo").is_none(), "{item}");
}

#[test]
fn v16_inspect_plain_memory_keeps_15_key_set() {
    let proj = Project::init();
    proj.commit(
        "16000000-0000-4000-8000-0000000000c2",
        json!([{"type": "memory.put", "id": "FND-PLAIN", "kind": "finding",
            "text": "Plain 1.5 finding."}]),
    );
    for verify in [false, true] {
        let item = proj.inspect("FND-PLAIN", verify);
        assert_eq!(
            sorted_keys(&item),
            [
                "archived",
                "id",
                "kind",
                "lastTouch",
                "origin",
                "pinned",
                "rev",
                "text",
                "verificationStatus"
            ],
            "verifyEvidence={verify}: {item}"
        );
    }
}

#[test]
fn v16_search_shows_title_draft_and_expired() {
    let proj = Project::init();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let soon = format_utc_timestamp(i64::try_from(now).unwrap() + 2);
    proj.commit(
        "16000000-0000-4000-8000-0000000000c3",
        json!([
            {"type": "memory.put", "id": "FND-PLAIN", "kind": "finding",
             "text": "aw1c plain finding."},
            {"type": "memory.put", "id": "FND-DRAFT", "kind": "finding",
             "text": "aw1c far draft.", "title": "Draft title",
             "draft": true, "expiresAt": "2099-01-01T00:00:00Z"},
            {"type": "memory.put", "id": "FND-SOON", "kind": "finding",
             "text": "aw1c soon draft.", "draft": true, "expiresAt": soon}
        ]),
    );

    // Default active search excludes draft and expired rows.
    let active_items = proj.search("aw1c");
    assert_eq!(active_items.len(), 1, "{active_items:?}");
    assert_eq!(active_items[0]["id"], "FND-PLAIN");
    assert_eq!(
        sorted_keys(&active_items[0]),
        ["id", "kind", "rev", "text", "verificationStatus"]
    );

    // Explicit status="all" returns draft and expired rows with their labels.
    let items = proj.search_with_status("aw1c", Some("all"));
    assert_eq!(items.len(), 3);
    let plain = items.iter().find(|i| i["id"] == "FND-PLAIN").unwrap();
    assert_eq!(
        sorted_keys(plain),
        ["id", "kind", "rev", "text", "verificationStatus"]
    );
    let draft = items.iter().find(|i| i["id"] == "FND-DRAFT").unwrap();
    assert_eq!(draft["title"], "Draft title");
    assert_eq!(draft["draft"], true);
    assert!(draft.get("expired").is_none(), "{draft}");

    // The near expiry crosses while we poll; expired must flip to true (skipped when false).
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let items = proj.search_with_status("aw1c", Some("all"));
        let soon_item = items.iter().find(|i| i["id"] == "FND-SOON").unwrap();
        if soon_item["expired"] == true {
            assert_eq!(soon_item["draft"], true);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "expired never became true: {soon_item}"
        );
        sleep(Duration::from_millis(200));
    }
}
