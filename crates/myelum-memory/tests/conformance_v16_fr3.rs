//! Conformance tests for v1.6 FR3: MCP `engram_inspect` kind/view enums and aliases,
//! redacted unknown-field errors, unbound directory naming and params validation (-32602).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use engram::contract::{
    ErrorCode, InspectKind, InspectView, OperationV1, decode_and_validate_request,
};
use serde_json::{Value, json};
use tempfile::TempDir;

const INITIALIZE: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"fr3-test\"}}}\n";
const INITIALIZED: &[u8] = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";

const EXPECTED_KIND_ERR: &str = "kind must be one of: memory, ticket (aliases: story, epic, invariant, decision, blocker, finding, file, dead_end)";
const EXPECTED_VIEW_ERR: &str = "view must be one of: default, story";

struct Mcp {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    _tmp: TempDir,
}

impl Mcp {
    fn start(mut cmd: Command, tmp: TempDir) -> Self {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
            _tmp: tmp,
        }
    }

    fn write(&mut self, raw: &[u8]) {
        self.stdin.write_all(raw).unwrap();
        self.stdin.flush().unwrap();
    }

    fn request(&mut self, raw: &[u8]) -> Value {
        self.write(raw);
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("reply is not JSON ({e}): {line:?}"))
    }

    fn call(&mut self, payload: &Value) -> Value {
        let mut raw = serde_json::to_vec(payload).unwrap();
        raw.push(b'\n');
        self.request(&raw)
    }

    fn close(self) {
        drop(self.stdin);
        let mut child = self.child;
        assert!(
            child.wait().unwrap().success(),
            "mcp must exit cleanly on EOF"
        );
    }
}

fn engram(root: &Path, data: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram"));
    cmd.env("ENGRAM_DATA_DIR", data)
        .arg("--root")
        .arg(root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn registered_root(tmp: &TempDir) -> (PathBuf, PathBuf) {
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&root).unwrap();
    let init = engram(&root, &data).arg("init").output().unwrap();
    assert!(init.status.success(), "init must succeed: {init:?}");
    (root, data)
}

fn seed_memory_and_tickets(root: &Path, data: &Path) {
    let boot = engram(root, data).arg("boot").output().unwrap();
    assert!(boot.status.success(), "boot must succeed: {boot:?}");
    let boot_json: Value = serde_json::from_slice(&boot.stdout).unwrap();
    let head = boot_json["data"]["snapshot"].as_str().unwrap();

    let changes = json!([
        {
            "type": "memory.put",
            "id": "M1",
            "kind": "finding",
            "text": "Sample finding body"
        },
        {
            "type": "ticket.put",
            "id": "E1",
            "kind": "epic",
            "title": "Sample epic"
        },
        {
            "type": "ticket.put",
            "id": "S1",
            "kind": "story",
            "epic": "E1",
            "title": "Sample story",
            "status": "todo",
            "priority": 1
        }
    ]);
    let mut commit = engram(root, data)
        .args(["commit", "--expect-head", head, "--message", "seed"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    commit
        .stdin
        .take()
        .unwrap()
        .write_all(changes.to_string().as_bytes())
        .unwrap();
    let out = commit.wait_with_output().unwrap();
    assert!(out.status.success(), "seed commit must succeed: {out:?}");
}

fn assert_wire_inspect_decoding(secret: &str) {
    for (raw_kind, expected) in [
        ("memory", InspectKind::Memory),
        ("invariant", InspectKind::Memory),
        ("decision", InspectKind::Memory),
        ("blocker", InspectKind::Memory),
        ("finding", InspectKind::Memory),
        ("file", InspectKind::Memory),
        ("dead_end", InspectKind::Memory),
        ("ticket", InspectKind::Ticket),
        ("story", InspectKind::Ticket),
        ("epic", InspectKind::Ticket),
    ] {
        let req_bytes =
            json!({"v": 1, "op": "inspect", "args": {"kind": raw_kind, "id": "X1"}}).to_string();
        let req = decode_and_validate_request(req_bytes.as_bytes())
            .unwrap_or_else(|e| panic!("kind={raw_kind} must decode: {e:?}"));
        let OperationV1::Inspect(args) = req.op else {
            panic!("expected inspect op");
        };
        assert_eq!(args.kind, expected, "kind={raw_kind}");
        assert_eq!(args.view, InspectView::Default);
    }

    for bad_kind in [json!("bogus"), json!(123), json!(secret)] {
        let raw =
            json!({"v": 1, "op": "inspect", "args": {"kind": bad_kind, "id": "M1"}}).to_string();
        let err = decode_and_validate_request(raw.as_bytes()).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(err.message, EXPECTED_KIND_ERR);
    }

    for bad_view in [json!("bogus"), json!(42)] {
        let raw = json!({
            "v": 1,
            "op": "inspect",
            "args": {"kind": "ticket", "id": "S1", "view": bad_view}
        })
        .to_string();
        let err = decode_and_validate_request(raw.as_bytes()).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(err.message, EXPECTED_VIEW_ERR);
    }

    let extra_raw = json!({
        "v": 1,
        "op": "inspect",
        "args": {"kind": "memory", "id": "M1", "secretToken": secret}
    })
    .to_string();
    let extra_err = decode_and_validate_request(extra_raw.as_bytes()).unwrap_err();
    assert_eq!(extra_err.code, ErrorCode::InvalidInput);
    assert_eq!(
        extra_err.message,
        "invalid or unknown fields in inspect args"
    );
    assert!(!extra_err.message.contains(secret));
    assert!(!extra_err.message.contains("secretToken"));
}

fn assert_mcp_inspect_schema_and_aliases(mcp: &mut Mcp) {
    let list = mcp.request(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n");
    let inspect_tool = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "engram_inspect")
        .expect("engram_inspect must be listed");
    let props = &inspect_tool["inputSchema"]["properties"]["args"]["properties"];
    assert_eq!(
        props["kind"]["enum"],
        json!([
            "memory",
            "ticket",
            "story",
            "epic",
            "invariant",
            "decision",
            "blocker",
            "finding",
            "file",
            "dead_end"
        ])
    );
    assert_eq!(props["view"]["enum"], json!(["default", "story"]));

    for (i, kind) in [
        "memory",
        "invariant",
        "decision",
        "blocker",
        "finding",
        "file",
        "dead_end",
    ]
    .iter()
    .enumerate()
    {
        let reply = mcp.call(&json!({
            "jsonrpc": "2.0",
            "id": 10 + i,
            "method": "tools/call",
            "params": {
                "name": "engram_inspect",
                "arguments": {"args": {"kind": kind, "id": "M1"}}
            }
        }));
        assert_eq!(reply["result"]["isError"], false, "kind={kind}: {reply}");
    }

    for (i, (kind, id, view)) in [
        ("ticket", "S1", "default"),
        ("story", "S1", "story"),
        ("epic", "E1", "default"),
    ]
    .iter()
    .enumerate()
    {
        let reply = mcp.call(&json!({
            "jsonrpc": "2.0",
            "id": 30 + i,
            "method": "tools/call",
            "params": {
                "name": "engram_inspect",
                "arguments": {"args": {"kind": kind, "id": id, "view": view}}
            }
        }));
        assert_eq!(
            reply["result"]["isError"], false,
            "kind={kind} view={view}: {reply}"
        );
    }
}

fn assert_mcp_inspect_errors(mcp: &mut Mcp, secret: &str) {
    let bad_kind_reply = mcp.call(&json!({
        "jsonrpc": "2.0",
        "id": 40,
        "method": "tools/call",
        "params": {
            "name": "engram_inspect",
            "arguments": {"args": {"kind": "bogus", "id": "M1"}}
        }
    }));
    assert_eq!(bad_kind_reply["error"]["code"], -32602, "{bad_kind_reply}");
    assert_eq!(
        bad_kind_reply["error"]["message"], EXPECTED_KIND_ERR,
        "{bad_kind_reply}"
    );

    let bad_view_reply = mcp.call(&json!({
        "jsonrpc": "2.0",
        "id": 41,
        "method": "tools/call",
        "params": {
            "name": "engram_inspect",
            "arguments": {"args": {"kind": "ticket", "id": "S1", "view": "bogus"}}
        }
    }));
    assert_eq!(bad_view_reply["error"]["code"], -32602, "{bad_view_reply}");
    assert_eq!(
        bad_view_reply["error"]["message"], EXPECTED_VIEW_ERR,
        "{bad_view_reply}"
    );

    let extra_secret_reply = mcp.call(&json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "engram_inspect",
            "arguments": {"args": {"kind": "memory", "id": "M1", "apiKey": secret}}
        }
    }));
    assert_eq!(
        extra_secret_reply["error"]["code"], -32602,
        "{extra_secret_reply}"
    );
    assert_eq!(
        extra_secret_reply["error"]["message"], "invalid or unknown fields in inspect args",
        "{extra_secret_reply}"
    );

    let bad_bound_args = mcp.call(&json!({
        "jsonrpc": "2.0",
        "id": 43,
        "method": "tools/call",
        "params": {"name": "no_such_tool", "arguments": []}
    }));
    assert_eq!(bad_bound_args["error"]["code"], -32602, "{bad_bound_args}");
}

#[test]
fn v16_inspect_kind_aliases_and_error_lists_values() {
    let secret = "ghp_1234567890abcdef1234567890abcdef1234";
    assert_wire_inspect_decoding(secret);

    let tmp = TempDir::new().unwrap();
    let (root, data) = registered_root(&tmp);
    seed_memory_and_tickets(&root, &data);
    let mut cmd = engram(&root, &data);
    cmd.arg("mcp");
    let mut mcp = Mcp::start(cmd, tmp);
    assert!(mcp.request(INITIALIZE)["result"].is_object());
    mcp.write(INITIALIZED);

    assert_mcp_inspect_schema_and_aliases(&mut mcp);
    assert_mcp_inspect_errors(&mut mcp, secret);
    mcp.close();
}

fn assert_unbound_params_and_calls(mcp: &mut Mcp) {
    for (i, payload) in [
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {"_meta": {}}}),
    ]
    .iter()
    .enumerate()
    {
        let reply = mcp.call(payload);
        assert_eq!(reply["result"]["tools"], json!([]), "case {i}: {reply}");
    }

    for (i, bad_params) in [json!([]), json!("bad"), json!(123), json!(null)]
        .iter()
        .enumerate()
    {
        let reply = mcp.call(&json!({
            "jsonrpc": "2.0",
            "id": 10 + i,
            "method": "tools/list",
            "params": bad_params
        }));
        assert_eq!(reply["error"]["code"], -32602, "list case {i}: {reply}");
    }

    for (i, payload) in [
        json!({"jsonrpc": "2.0", "id": 20, "method": "tools/call"}),
        json!({"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": []}),
        json!({"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 23, "method": "tools/call", "params": {"name": 123}}),
        json!({"jsonrpc": "2.0", "id": 24, "method": "tools/call", "params": {"name": null}}),
        json!({"jsonrpc": "2.0", "id": 25, "method": "tools/call", "params": {"name": "engram_boot", "arguments": []}}),
        json!({"jsonrpc": "2.0", "id": 26, "method": "tools/call", "params": {"name": "engram_boot", "arguments": "bad"}}),
        json!({"jsonrpc": "2.0", "id": 27, "method": "tools/call", "params": {"name": "engram_boot", "arguments": null}}),
        json!({"jsonrpc": "2.0", "id": 28, "method": "tools/call", "params": {"name": "engram_boot", "arguments": {}, "extra": 1}}),
    ]
    .iter()
    .enumerate()
    {
        let reply = mcp.call(payload);
        assert_eq!(reply["error"]["code"], -32602, "call case {i}: {reply}");
    }

    for (i, payload) in [
        json!({"jsonrpc": "2.0", "id": 30, "method": "tools/call", "params": {"name": "engram_boot", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 31, "method": "tools/call", "params": {"name": "engram_boot"}}),
        json!({"jsonrpc": "2.0", "id": 32, "method": "tools/call", "params": {"name": "engram_boot", "arguments": {}, "_meta": {}}}),
    ]
    .iter()
    .enumerate()
    {
        let reply = mcp.call(payload);
        assert_eq!(reply["result"]["isError"], true, "ok case {i}: {reply}");
        let env: Value =
            serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(env["error"]["code"], "unregistered_root", "{env}");
    }
}

#[test]
fn v16_mcp_unbound_names_dir_and_validates_params() {
    let tmp = TempDir::new().unwrap();
    let cwd = tmp.path().join("my-unregistered-proj");
    std::fs::create_dir_all(&cwd).unwrap();
    let mut from_cwd = Command::new(env!("CARGO_BIN_EXE_engram"));
    from_cwd
        .env("ENGRAM_DATA_DIR", tmp.path().join("data"))
        .current_dir(&cwd)
        .arg("mcp");
    let mut mcp = Mcp::start(from_cwd, tmp);

    let init = mcp.request(INITIALIZE);
    let instr = init["result"]["instructions"].as_str().unwrap_or_default();
    let expected_cmd = format!("engram init --root {}", expected_shell_arg(&cwd));
    assert!(
        instr.contains(&expected_cmd),
        "expected {expected_cmd:?} in instructions: {instr:?}"
    );
    mcp.write(INITIALIZED);
    assert_unbound_params_and_calls(&mut mcp);
    mcp.close();

    let tmp = TempDir::new().unwrap();
    let explicit_root = tmp.path().join("explicit-unregistered");
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&explicit_root).unwrap();
    let mut explicit = engram(&explicit_root, &data);
    explicit.arg("mcp");
    let mut mcp = Mcp::start(explicit, tmp);

    let init = mcp.request(INITIALIZE);
    let instr = init["result"]["instructions"].as_str().unwrap_or_default();
    let expected_explicit = format!("engram init --root {}", expected_shell_arg(&explicit_root));
    assert!(
        instr.contains(&expected_explicit),
        "expected {expected_explicit:?} in instructions: {instr:?}"
    );
    mcp.close();
}

/// Mirrors the quoting contract: bare only for `[A-Za-z0-9._/+:-]`, otherwise single
/// quotes with Unix `'\''` (PowerShell `''` on Windows) escaping of embedded quotes.
fn expected_shell_arg(path: &Path) -> String {
    let text = path.to_string_lossy();
    let bare_safe =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '+' | ':' | '-');
    if text.chars().all(bare_safe) {
        return text.into_owned();
    }
    #[cfg(windows)]
    let escaped = text.replace('\'', "''");
    #[cfg(not(windows))]
    let escaped = text.replace('\'', r"'\''");
    format!("'{escaped}'")
}

#[test]
fn v16_mcp_unbound_quotes_shell_unsafe_dirs() {
    for name in ["my project", "it's", "$(id)", "a`id`b"] {
        let tmp = TempDir::new().unwrap();
        let cwd = tmp.path().join(name);
        std::fs::create_dir_all(&cwd).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram"));
        cmd.env("ENGRAM_DATA_DIR", tmp.path().join("data"))
            .current_dir(&cwd)
            .arg("mcp");
        let mut mcp = Mcp::start(cmd, tmp);
        let init = mcp.request(INITIALIZE);
        let instr = init["result"]["instructions"].as_str().unwrap_or_default();
        let expected = format!("engram init --root {}", expected_shell_arg(&cwd));
        assert!(
            instr.contains(&expected),
            "dir={name:?}: expected {expected:?} in {instr:?}"
        );
        let unquoted = format!("engram init --root {}", cwd.display());
        assert!(
            !instr.contains(&unquoted),
            "dir={name:?}: unquoted form leaked: {instr:?}"
        );
        mcp.close();
    }
}
