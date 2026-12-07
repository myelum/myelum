//! Conformance tests for RT10a: owner-maintained machine quirks ops and their store (B5).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::decode_and_validate_request;
use engram::store::{ProjectPaths, resolve_registered_root};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const T0: i64 = 1_795_700_000;
const T0_UTC: &str = "2026-11-26T13:33:20Z";
const REQ: &str = "aaaa0000-0000-4000-8000-000000000001";
const ZSH: &str = "Quote every glob in zsh.";
const RG: &str = "Give rg a path.";

struct TestClock;
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        T0
    }
}

/// One `ENGRAM_DATA_DIR` shared by every project initialised under the same temp folder.
struct Machine {
    tmp: TempDir,
    data: PathBuf,
}

impl Machine {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        Self { tmp, data }
    }

    fn project(&self, name: &str) -> ProjectPaths {
        let root = self.tmp.path().join(name);
        fs::create_dir_all(&root).unwrap();
        let (init, code) = run_cli(&root, &self.data, &["init"], None);
        assert_eq!(code, 0, "{init}");
        resolve_registered_root(&self.data, &root).unwrap()
    }

    fn quirks_file(&self) -> PathBuf {
        self.data.join("machine-quirks.json")
    }
}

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
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    (parsed, out.status.code().unwrap_or(-1))
}

/// `engram [flags] request` with one JSON request on stdin.
fn cli_request(paths: &ProjectPaths, flags: &[&str], req: &Value) -> Value {
    let args: Vec<&str> = flags.iter().copied().chain(["request"]).collect();
    let bytes = req.to_string().into_bytes();
    run_cli(&paths.root_path, &paths.data_dir, &args, Some(&bytes)).0
}

fn open_app(paths: &ProjectPaths, caps: Capabilities) -> AppDispatcher {
    AppDispatcher::open(paths.clone(), caps, Arc::new(TestClock)).unwrap()
}

fn run(app: &mut AppDispatcher, req: &Value) -> Value {
    let raw = serde_json::to_vec(req).unwrap();
    let res = app.dispatch(decode_and_validate_request(&raw).unwrap());
    serde_json::from_str(&res.json_with_lf).unwrap()
}

fn add_req(text: &str, tags: &[&str]) -> Value {
    json!({ "v": 1, "op": "quirk_add", "args": { "requestId": REQ, "text": text, "tags": tags } })
}

fn remove_req(id: &str) -> Value {
    json!({ "v": 1, "op": "quirk_remove", "args": { "requestId": REQ, "id": id } })
}

fn list_req() -> Value {
    json!({ "v": 1, "op": "quirk_list", "args": {} })
}

fn quirk_id(text: &str) -> String {
    format!("Q-{}", hex::encode(&Sha256::digest(text.as_bytes())[..4]))
}

fn listed_texts(response: &Value) -> Vec<String> {
    assert_eq!(response["ok"], true, "{response}");
    response["data"]["items"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|i| i["text"].as_str().unwrap().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn v16_quirks_add_list_remove() {
    let machine = Machine::new();
    let paths = machine.project("repo");
    let mut op = open_app(&paths, Capabilities::operator());
    assert_eq!(listed_texts(&run(&mut op, &list_req())), [""; 0]);
    assert!(!machine.quirks_file().exists(), "a read must not create");

    let added = run(&mut op, &add_req(ZSH, &["zsh", "shell"]));
    let expected = json!({
        "id": quirk_id(ZSH), "text": ZSH, "tags": ["zsh", "shell"], "addedAt": T0_UTC
    });
    assert_eq!(added["ok"], true, "{added}");
    assert_eq!(added["data"], expected, "{added}");
    assert_eq!(run(&mut op, &add_req(RG, &[]))["ok"], true);

    let stored: Value = serde_json::from_slice(&fs::read(machine.quirks_file()).unwrap()).unwrap();
    assert_eq!(stored["version"], 1, "{stored}");
    assert_eq!(stored["items"][0], expected, "{stored}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(machine.quirks_file()).unwrap().permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
    }

    // The read op works through the real binary, including under --read-only.
    for flags in [&[][..], &["--read-only"][..]] {
        let listed = cli_request(&paths, flags, &list_req());
        assert_eq!(listed_texts(&listed), [ZSH, RG], "{listed}");
        assert_eq!(listed["data"]["items"][0], expected, "{listed}");
    }

    // Idempotent by value: same text and tags rewrite nothing; other tags are a conflict.
    let before = fs::read(machine.quirks_file()).unwrap();
    let again = run(&mut op, &add_req(ZSH, &["zsh", "shell"]));
    assert_eq!(again["data"], expected, "{again}");
    let retagged = run(&mut op, &add_req(ZSH, &["other"]));
    assert_eq!(retagged["error"]["code"], "conflict", "{retagged}");
    assert_eq!(fs::read(machine.quirks_file()).unwrap(), before);

    // Remove returns the deleted record, so the owner can add it back.
    let removed = run(&mut op, &remove_req(&quirk_id(ZSH)));
    assert_eq!(removed["data"], expected, "{removed}");
    assert_eq!(listed_texts(&run(&mut op, &list_req())), [RG]);
    let missing = run(&mut op, &remove_req(&quirk_id(ZSH)));
    assert_eq!(missing["error"]["code"], "not_found", "{missing}");
}

#[test]
fn v16_quirk_writes_require_operator() {
    let machine = Machine::new();
    let paths = machine.project("repo");

    // `engram request` has full caps but is never the operator channel (D4).
    for (req, message) in [
        (
            add_req(ZSH, &[]),
            "quirk_add requires the operator channel; run engram admin quirk add TEXT in a terminal"
                .to_owned(),
        ),
        (
            remove_req("Q-0123abcd"),
            "quirk_remove requires the operator channel; run engram admin quirk remove Q-0123abcd in a terminal"
                .to_owned(),
        ),
    ] {
        let denied = cli_request(&paths, &[], &req);
        assert_eq!(denied["error"]["code"], "permission_denied", "{denied}");
        assert_eq!(denied["error"]["message"], message.as_str(), "{denied}");
        let read_only = cli_request(&paths, &["--read-only"], &req);
        assert_eq!(
            read_only["error"]["code"], "permission_denied",
            "{read_only}"
        );
    }
    assert!(!machine.quirks_file().exists());
}

#[test]
fn v16_quirks_are_global_across_projects() {
    let machine = Machine::new();
    let first = machine.project("first");
    let second = machine.project("second");
    let added = run(
        &mut open_app(&first, Capabilities::operator()),
        &add_req(ZSH, &[]),
    );
    assert_eq!(added["ok"], true, "{added}");
    let mut other = open_app(&second, Capabilities::full());
    assert_eq!(listed_texts(&run(&mut other, &list_req())), [ZSH]);
}

#[test]
fn v16_quirks_refuse_secrets_and_a_65th_item() {
    let machine = Machine::new();
    let paths = machine.project("repo");
    let mut op = open_app(&paths, Capabilities::operator());

    // Tags are not screened at the wire boundary; the store blocks them.
    let secret = run(&mut op, &add_req(ZSH, &["npm_abcdefghijklmnop"]));
    assert_eq!(secret["error"]["code"], "secret_blocked", "{secret}");
    assert_eq!(
        secret["error"]["message"].as_str().unwrap().find("npm_"),
        None
    );
    assert!(!machine.quirks_file().exists());

    for n in 0..64 {
        let added = run(&mut op, &add_req(&format!("quirk number {n}"), &[]));
        assert_eq!(added["ok"], true, "n={n} {added}");
    }
    let before = fs::read(machine.quirks_file()).unwrap();
    let full = run(&mut op, &add_req("one too many", &[]));
    assert_eq!(full["error"]["code"], "capacity_limit", "{full}");
    assert_eq!(fs::read(machine.quirks_file()).unwrap(), before);
    let existing = run(&mut op, &add_req("quirk number 0", &[]));
    assert_eq!(
        existing["ok"], true,
        "re-adding at capacity succeeds: {existing}"
    );
}

#[test]
fn v16_quirks_respect_the_output_budget() {
    let machine = Machine::new();
    let paths = machine.project("repo");
    let mut op = open_app(&paths, Capabilities::operator());

    // An over-budget receipt must leave the file untouched.
    let mut long = add_req(&"zq9 ".repeat(75), &[]);
    long["budget"] = json!({ "tokens": 128 });
    let over = run(&mut op, &long);
    assert_eq!(over["error"]["code"], "budget_too_small", "{over}");
    assert!(!machine.quirks_file().exists());

    for n in 0..8 {
        let text = format!("quirk {n}: {}", "padding words ".repeat(12));
        assert_eq!(run(&mut op, &add_req(&text, &[]))["ok"], true);
    }
    let mut small = list_req();
    small["budget"] = json!({ "tokens": 200 });
    let page = run(&mut op, &small);
    assert_eq!(page["truncated"], true, "{page}");
    let shown = listed_texts(&page);
    assert!(!shown.is_empty() && shown.len() < 8, "{page}");
    assert!(shown[0].starts_with("quirk 0:"), "oldest first: {page}");

    let all = run(&mut op, &list_req());
    assert_eq!(all["truncated"], false, "{all}");
    assert_eq!(listed_texts(&all).len(), 8);
}

#[test]
fn v16_corrupt_quirks_file_fails_closed_and_keeps_the_ledger_open() {
    let machine = Machine::new();
    let paths = machine.project("repo");
    let mut op = open_app(&paths, Capabilities::operator());
    let settings = json!({ "v": 1, "op": "settings", "args": {} });

    fs::write(machine.quirks_file(), b"{\"version\":1,\"items\":[").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(machine.quirks_file(), fs::Permissions::from_mode(0o600)).unwrap();
    }
    for req in [list_req(), add_req(ZSH, &[]), remove_req("Q-0123abcd")] {
        let failed = run(&mut op, &req);
        assert_eq!(failed["error"]["code"], "corrupt", "{failed}");
        let ledger = run(&mut op, &settings);
        assert_eq!(ledger["ok"], true, "ledger handle was dropped: {ledger}");
    }
    assert_eq!(
        fs::read(machine.quirks_file()).unwrap(),
        b"{\"version\":1,\"items\":["
    );
}

/// Ledger recovery would reopen the (moved) ledger and report that failure instead.
#[cfg(unix)]
#[test]
fn v16_quirks_io_error_stays_a_quirks_error() {
    let machine = Machine::new();
    let paths = machine.project("repo");
    let mut op = open_app(&paths, Capabilities::operator());
    fs::create_dir(machine.data.join("quirks.lock")).unwrap();
    let moved = paths.ledger_db.with_extension("moved");
    fs::rename(&paths.ledger_db, &moved).unwrap();

    let failed = run(&mut op, &add_req(ZSH, &[]));
    assert_eq!(failed["error"]["code"], "io_error", "{failed}");
    let message = failed["error"]["message"].as_str().unwrap();
    assert!(message.contains("lock"), "{failed}");
    fs::rename(&moved, &paths.ledger_db).unwrap();
}
