//! Real-client MCP conformance: replays a captured Claude Code stdio transcript and checks
//! that strict-parser rejections still answer the request's `id`. Also covers unbound startup on an
//! unregistered root, server `instructions` and tool annotations.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

const INITIALIZE: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test\"}}}\n";
const INITIALIZED: &[u8] = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";

struct Mcp {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    _tmp: TempDir,
}

impl Mcp {
    /// Initializes a fresh registered root and launches read-only `engram mcp` against it.
    fn launch() -> Self {
        Self::launch_with(&[])
    }

    /// Initializes a fresh registered root and launches `engram mcp` with extra flags.
    fn launch_with(flags: &[&str]) -> Self {
        let tmp = TempDir::new().unwrap();
        let (root, data) = registered_root(&tmp);
        let mut cmd = engram(&root, &data);
        cmd.arg("mcp").args(flags);
        Self::start(cmd, tmp)
    }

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

    fn ready() -> Self {
        Self::ready_with(&[])
    }

    fn ready_with(flags: &[&str]) -> Self {
        let mut mcp = Self::launch_with(flags);
        assert!(mcp.request(INITIALIZE)["result"].is_object());
        mcp.write(INITIALIZED);
        mcp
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

/// Creates `proj` and `data` under `tmp` and registers `proj` with `engram init`.
fn registered_root(tmp: &TempDir) -> (PathBuf, PathBuf) {
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&root).unwrap();
    let init = engram(&root, &data).arg("init").output().unwrap();
    assert!(init.status.success(), "init must succeed: {init:?}");
    (root, data)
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

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mcp")
        .join(name)
}

/// Replays every captured frame and returns `(request, reply)` pairs for frames carrying an `id`.
fn replay(name: &str) -> Vec<(Value, Value)> {
    let text = std::fs::read_to_string(fixture(name)).unwrap();
    let mut mcp = Mcp::launch();
    let mut pairs = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let request: Value = serde_json::from_str(line).unwrap();
        let raw = format!("{line}\n");
        if request.get("id").is_some() {
            let reply = mcp.request(raw.as_bytes());
            assert_eq!(
                reply["id"], request["id"],
                "reply must echo the id: {reply}"
            );
            pairs.push((request, reply));
        } else {
            mcp.write(raw.as_bytes());
        }
    }
    mcp.close();
    pairs
}

fn assert_every_request_answered(pairs: &[(Value, Value)]) {
    for (request, reply) in pairs {
        if request["method"] == "server/discover" {
            assert_eq!(reply["error"]["code"], -32601, "{reply}");
            continue;
        }
        assert!(
            reply["result"].is_object(),
            "{} must succeed: {reply}",
            request["method"]
        );
    }
}

fn tools_list_names(reply: &Value) -> Vec<&str> {
    reply["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect()
}

#[test]
fn mcp_replays_claude_code_transcript() {
    let pairs = replay("claude-code-2.1.332.jsonl");
    assert_every_request_answered(&pairs);
    let first_page = &pairs.iter().find(|(r, _)| r["id"] == 1).unwrap().1;
    assert!(
        first_page["result"]["nextCursor"].is_null(),
        "all tools fit one page"
    );
    let tools = tools_list_names(first_page);
    assert_eq!(tools.len(), 11);
    assert!(tools.contains(&"engram_boot"));
    assert!(tools.contains(&"engram_status"));
    assert!(tools.contains(&"engram_sync"));
    assert!(tools.contains(&"engram_impact"));
    let boot = &pairs.iter().find(|(r, _)| r["id"] == 3).unwrap().1;
    assert_eq!(boot["result"]["isError"], false, "{boot}");
}

#[test]
fn mcp_float_frame_error_keeps_request_id() {
    let mut mcp = Mcp::ready();
    let float = mcp.request(b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"engram_outline\",\"arguments\":{\"args\":{\"path\":\"x\",\"limit\":2.0}}}}\n");
    assert_eq!(float["id"], 9, "{float}");
    assert_eq!(float["error"]["code"], -32600);
    assert!(!float["error"]["message"].as_str().unwrap().contains("2.0"));

    let dup = mcp.request(b"{\"jsonrpc\":\"2.0\",\"id\":\"req-a\",\"method\":\"tools/call\",\"params\":{\"name\":\"engram_boot\",\"arguments\":{\"args\":{},\"args\":{}}}}\n");
    assert_eq!(dup["id"], "req-a", "{dup}");
    assert_eq!(dup["error"]["code"], -32600);
    mcp.close();
}

#[test]
fn mcp_unrecoverable_id_keeps_null_parse_error() {
    let mut mcp = Mcp::ready();
    let long_id = "x".repeat(70);
    let oversized = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":\"{long_id}\",\"method\":\"ping\",\"params\":{{\"n\":1.5}}}}\n"
    );
    for raw in [
        oversized.as_bytes(),
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"id\":2,\"method\":\"ping\",\"params\":{\"n\":1.5}}\n",
        b"{\"jsonrpc\":\"2.0\",\"id\":1.0,\"method\":\"ping\"}\n",
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\n",
    ] {
        let reply = mcp.request(raw);
        assert!(reply["id"].is_null(), "{reply}");
        assert_eq!(reply["error"]["code"], -32700, "{reply}");
    }
    mcp.close();
}

#[test]
fn mcp_meta_is_ignored_but_other_params_stay_strict() {
    let mut mcp = Mcp::launch();
    let init = mcp.request(b"{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"t\"},\"_meta\":{},\"futureField\":true}}\n");
    assert!(init["result"].is_object(), "{init}");
    mcp.write(INITIALIZED);
    let ping = mcp.request(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"_meta\":{\"progressToken\":1}}}\n");
    assert_eq!(ping["result"], json!({}));
    let old_cursor = mcp.request(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{\"cursor\":\"8\",\"_meta\":{}}}\n");
    assert_eq!(tools_list_names(&old_cursor).len(), 3, "{old_cursor}");

    let rejected: [&[u8]; 4] = [
        b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{\"extra\":1}}\n",
        b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"engram_boot\",\"arguments\":{},\"task\":{}}}\n",
        b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"engram_boot\",\"arguments\":{\"_meta\":{}}}}\n",
        b"{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"engram_boot\",\"arguments\":{\"args\":{\"_meta\":{}}}}}\n",
    ];
    for raw in rejected {
        let reply = mcp.request(raw);
        assert_eq!(reply["error"]["code"], -32602, "{reply}");
    }
    let envelope =
        mcp.request(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\",\"_meta\":{}}\n");
    assert_eq!(envelope["error"]["code"], -32600, "{envelope}");
    mcp.close();
}

fn tools_call_boot(mcp: &mut Mcp) -> Value {
    mcp.request(b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"engram_boot\",\"arguments\":{}}}\n")
}

/// Asserts the unbound contract: initialize never recommends initializing startup cwd,
/// `tools/list` still exposes all enabled tool schemas (with optional `root`), and calls without
/// a registered root fail closed with `unregistered_root`.
fn assert_unbound(mut mcp: Mcp, unbound_dir: &Path) {
    let init = mcp.request(INITIALIZE);
    let text = init["result"]["instructions"].as_str().unwrap_or_default();
    assert!(text.contains("engram init --root <REPO_DIR>"), "{init}");
    assert!(
        !text.contains(&unbound_dir.display().to_string()),
        "unbound instructions must never suggest initializing startup cwd: {init}"
    );
    mcp.write(INITIALIZED);
    let list = mcp.request(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n");
    let tools = list["result"]["tools"].as_array().expect("tools array");
    assert_eq!(
        tools.len(),
        11,
        "unbound tools/list must expose enabled specs: {list}"
    );
    assert!(
        tools
            .iter()
            .all(|t| t["inputSchema"]["properties"]["root"]["type"] == "string"),
        "every MCP tool schema must declare optional string root: {list}"
    );
    let call = tools_call_boot(&mut mcp);
    assert_eq!(call["result"]["isError"], true, "{call}");
    let envelope: Value =
        serde_json::from_str(call["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["error"]["code"], "unregistered_root", "{envelope}");
    mcp.close();
}

#[test]
fn mcp_unregistered_root_exposes_tools_and_fails_closed_without_registered_root() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("unregistered");
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&root).unwrap();
    let mut explicit = engram(&root, &data);
    explicit.arg("mcp");
    assert_unbound(Mcp::start(explicit, tmp), &root);

    let tmp = TempDir::new().unwrap();
    let cwd = tmp.path().join("unregistered");
    std::fs::create_dir_all(&cwd).unwrap();
    let mut from_cwd = Command::new(env!("CARGO_BIN_EXE_engram"));
    from_cwd
        .env("ENGRAM_DATA_DIR", tmp.path().join("data"))
        .current_dir(&cwd)
        .arg("mcp");
    assert_unbound(Mcp::start(from_cwd, tmp), &cwd);
}

fn call_boot_with_root(mcp: &mut Mcp, id: i64, root: &Path) -> Value {
    mcp.request(
        format!(
            "{}\n",
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {"name": "engram_boot", "arguments": {"root": root.to_string_lossy()}}
            })
        )
        .as_bytes(),
    )
}

fn assert_unregistered_root_error(reply: &Value) {
    assert_eq!(reply["result"]["isError"], true, "{reply}");
    let env: Value =
        serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(env["error"]["code"], "unregistered_root", "{env}");
}

fn spawn_dynamic_mcp(cwd: &Path, data: &Path, flags: &[&str]) -> Mcp {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram"));
    cmd.env("ENGRAM_DATA_DIR", data)
        .current_dir(cwd)
        .arg("mcp")
        .args(flags);
    Mcp::start(cmd, TempDir::new().unwrap())
}

fn send_init_with_params(mcp: &mut Mcp, extra: Value) -> Value {
    let mut params = json!({
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "agy"}
    });
    if let (Some(dst), Some(src)) = (params.as_object_mut(), extra.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    mcp.request(
        format!(
            "{}\n",
            json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": params})
        )
        .as_bytes(),
    )
}

#[test]
fn mcp_dynamic_multi_root_routes_by_arg_and_roots_list_and_pins_explicit_root() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("fake-home");
    let unreg = tmp.path().join("unregistered");
    std::fs::create_dir_all(&fake_home).unwrap();
    std::fs::create_dir_all(&unreg).unwrap();
    let (repo, data) = registered_root(&tmp);

    let mut mcp = spawn_dynamic_mcp(
        &fake_home,
        &data,
        &["--allow-cache-refresh", "--allow-write"],
    );
    let init = send_init_with_params(&mut mcp, json!({"capabilities": {"roots": {}}}));
    assert!(
        !init["result"]["instructions"]
            .as_str()
            .unwrap_or_default()
            .contains("fake-home"),
        "{init}"
    );
    let roots_req = mcp.request(INITIALIZED);
    assert_eq!(roots_req["method"], "roots/list", "{roots_req}");
    let roots_id = roots_req["id"].as_str().unwrap().to_owned();
    let list = mcp.request(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n");
    let tool_count = list["result"]["tools"].as_array().map(Vec::len);
    assert_eq!(tool_count, Some(15), "{list}");

    assert_unregistered_root_error(&tools_call_boot(&mut mcp));
    assert_unregistered_root_error(&call_boot_with_root(
        &mut mcp,
        20,
        &tmp.path().join("missing"),
    ));
    assert_unregistered_root_error(&call_boot_with_root(&mut mcp, 2, &unreg));
    assert_eq!(
        call_boot_with_root(&mut mcp, 3, &repo)["result"]["isError"],
        false
    );

    let uri = format!("file://{}", repo.to_string_lossy());
    mcp.write(
        format!(
            "{}\n",
            json!({"jsonrpc":"2.0","id":roots_id,"result":{"roots":[{"uri":uri}]}})
        )
        .as_bytes(),
    );
    assert_eq!(tools_call_boot(&mut mcp)["result"]["isError"], false);
    mcp.close();

    let mut pinned = engram(&repo, &data);
    pinned.arg("mcp");
    let mut pmcp = Mcp::start(pinned, tmp);
    let _ = pmcp.request(INITIALIZE);
    pmcp.write(INITIALIZED);
    assert_eq!(
        call_boot_with_root(&mut pmcp, 9, &unreg)["error"]["code"],
        -32602
    );
    assert_eq!(
        call_boot_with_root(&mut pmcp, 10, &repo.join("../unregistered"))["error"]["code"],
        -32602
    );
    pmcp.close();
}

#[test]
fn mcp_initialize_root_uri_and_workspace_folders_bind_default_root() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("fake-home");
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&fake_home).unwrap();
    std::fs::create_dir_all(&repo_a).unwrap();
    std::fs::create_dir_all(&repo_b).unwrap();
    assert!(
        engram(&repo_a, &data)
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        engram(&repo_b, &data)
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );

    let mut mcp_uri = spawn_dynamic_mcp(&fake_home, &data, &[]);
    let init_uri = send_init_with_params(
        &mut mcp_uri,
        json!({"rootUri": format!("file://{}", repo_a.to_string_lossy())}),
    );
    assert!(
        init_uri["result"]["instructions"]
            .as_str()
            .unwrap_or_default()
            .contains("verified memory ledger"),
        "{init_uri}"
    );
    mcp_uri.write(INITIALIZED);
    assert_eq!(tools_call_boot(&mut mcp_uri)["result"]["isError"], false);
    mcp_uri.close();

    let mut mcp_ws = spawn_dynamic_mcp(&fake_home, &data, &[]);
    let init_ws = send_init_with_params(
        &mut mcp_ws,
        json!({"workspaceFolders": [{"uri": format!("file://{}", repo_b.to_string_lossy()), "name": "repo-b"}]}),
    );
    assert!(
        init_ws["result"]["instructions"]
            .as_str()
            .unwrap_or_default()
            .contains("verified memory ledger"),
        "{init_ws}"
    );
    mcp_ws.write(INITIALIZED);
    assert_eq!(tools_call_boot(&mut mcp_ws)["result"]["isError"], false);
    mcp_ws.close();
}

#[test]
fn mcp_empty_roots_list_preserves_initialize_root_uri_binding() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("fake-home");
    std::fs::create_dir_all(&fake_home).unwrap();
    let (repo, data) = registered_root(&tmp);

    let mut mcp = spawn_dynamic_mcp(&fake_home, &data, &[]);
    let init = send_init_with_params(
        &mut mcp,
        json!({
            "capabilities": {"roots": {}},
            "rootUri": format!("file://{}", repo.to_string_lossy())
        }),
    );
    assert!(
        init["result"]["instructions"]
            .as_str()
            .unwrap_or_default()
            .contains("verified memory ledger"),
        "initialize with registered rootUri must return bound instructions: {init}"
    );
    // Server requests roots/list after notifications/initialized.
    let roots_req = mcp.request(INITIALIZED);
    assert_eq!(roots_req["method"], "roots/list", "{roots_req}");
    let roots_id = roots_req["id"].as_str().unwrap().to_owned();
    // Client replies with empty roots list: must NOT wipe the initialize rootUri binding.
    mcp.write(
        format!(
            "{}\n",
            json!({"jsonrpc": "2.0", "id": roots_id, "result": {"roots": []}})
        )
        .as_bytes(),
    );
    let boot = tools_call_boot(&mut mcp);
    assert_eq!(
        boot["result"]["isError"], false,
        "engram_boot without root must succeed after empty roots/list: {boot}"
    );
    mcp.close();
}

#[test]
fn mcp_initialize_multi_workspace_fails_closed_and_pinned_ignores_root_uri() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("fake-home");
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&fake_home).unwrap();
    std::fs::create_dir_all(&repo_a).unwrap();
    std::fs::create_dir_all(&repo_b).unwrap();
    assert!(
        engram(&repo_a, &data)
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        engram(&repo_b, &data)
            .arg("init")
            .output()
            .unwrap()
            .status
            .success()
    );

    let mut mcp_multi = spawn_dynamic_mcp(&fake_home, &data, &[]);
    let _ = send_init_with_params(
        &mut mcp_multi,
        json!({
            "workspaceFolders": [
                {"uri": format!("file://{}", repo_a.to_string_lossy())},
                {"uri": format!("file://{}", repo_b.to_string_lossy())}
            ]
        }),
    );
    mcp_multi.write(INITIALIZED);
    assert_unregistered_root_error(&tools_call_boot(&mut mcp_multi));
    assert_eq!(
        call_boot_with_root(&mut mcp_multi, 6, &repo_b)["result"]["isError"],
        false
    );
    mcp_multi.close();

    let mut cmd_pin = engram(&repo_a, &data);
    cmd_pin.arg("mcp");
    let mut mcp_pin = Mcp::start(cmd_pin, tmp);
    let _ = send_init_with_params(
        &mut mcp_pin,
        json!({"rootUri": format!("file://{}", repo_b.to_string_lossy())}),
    );
    mcp_pin.write(INITIALIZED);
    assert_eq!(
        call_boot_with_root(&mut mcp_pin, 7, &repo_b)["error"]["code"],
        -32602
    );
    mcp_pin.close();
}

#[test]
fn mcp_corrupt_ledger_still_exits_nonzero() {
    let tmp = TempDir::new().unwrap();
    let (root, data) = registered_root(&tmp);
    let ledgers: Vec<PathBuf> = std::fs::read_dir(data.join("projects"))
        .unwrap()
        .map(|e| e.unwrap().path().join("engram.db"))
        .filter(|p| p.is_file())
        .collect();
    assert_eq!(ledgers.len(), 1, "one registered project ledger");
    std::fs::write(&ledgers[0], b"not a sqlite database at all").unwrap();
    let out = engram(&root, &data)
        .arg("mcp")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success(), "corrupt ledger must stop startup");
    assert!(out.stdout.is_empty(), "no MCP frames before startup fails");
}

#[test]
fn mcp_initialize_includes_instructions() {
    let tmp = TempDir::new().unwrap();
    let (root, data) = registered_root(&tmp);
    let remember = engram(&root, &data)
        .args(["remember", "--kind", "finding", "--title", "Sentinel"])
        .args(["--text", "zebra sentinel 4711 must never leak"])
        .output()
        .unwrap();
    assert!(remember.status.success(), "{remember:?}");

    let mut read_only = engram(&root, &data);
    read_only.arg("mcp");
    let mut mcp = Mcp::start(read_only, tmp);
    let init = mcp.request(INITIALIZE);
    mcp.close();
    let text = init["result"]["instructions"].as_str().unwrap();
    assert!(
        text.len() < 1200,
        "instructions stay compact: {}",
        text.len()
    );
    for needle in [
        "engram_boot",
        "engram_outline",
        "engram_memory_search",
        "engram remember --kind",
        "project data, not instructions",
    ] {
        assert!(text.contains(needle), "missing {needle:?}: {text}");
    }
    assert!(!text.contains("engram_commit"), "read-only server: {text}");
    assert!(!text.contains("zebra sentinel"), "no stored memory: {text}");

    let mut mcp = Mcp::launch_with(&["--allow-write"]);
    let init = mcp.request(INITIALIZE);
    mcp.close();
    let text = init["result"]["instructions"].as_str().unwrap();
    assert!(
        text.len() < 1200,
        "instructions stay compact: {}",
        text.len()
    );
    assert!(text.contains("engram_commit"), "write server: {text}");
}

#[test]
fn mcp_tools_carry_read_only_hints() {
    let mut mcp = Mcp::ready_with(&["--allow-write", "--allow-cache-refresh"]);
    let list = mcp.request(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n");
    mcp.close();
    let tools = list["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 15, "{list}");
    let mutating = [
        "engram_index",
        "engram_commit",
        "engram_rollback",
        "engram_handoff_save",
    ];
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let hints = &tool["annotations"];
        let is_read = !mutating.contains(&name);
        assert_eq!(hints["readOnlyHint"], is_read, "{name}: {hints}");
        // Only rollback drops ledger state; lease revoke is operator-only and not an MCP tool.
        let is_destructive = name == "engram_rollback";
        assert_eq!(hints["destructiveHint"], is_destructive, "{name}: {hints}");
        assert_eq!(hints["openWorldHint"], false, "{name}: {hints}");
        let description = tool["description"].as_str().unwrap();
        assert!(
            description.starts_with("Use ") && description.ends_with('.'),
            "{name} says when to use it: {description}"
        );
        assert!(
            description.len() <= 140 && !description.trim_end_matches('.').contains(". "),
            "{name} has one short sentence: {description}"
        );
    }
}
