//! End-to-end transport conformance tests: byte-identical CLI vs stdio MCP envelopes,
//! MCP capability filtering, malformed/oversize frame rejection, and multi-process writer contention.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::thread;

use serde_json::{Value, json};
use tempfile::TempDir;

fn engram_bin() -> &'static str {
    env!("CARGO_BIN_EXE_engram")
}

fn run_cli(
    root: &std::path::Path,
    data: &std::path::Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> (Value, i32) {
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
            "CLI did not emit valid JSON ({e}): stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (parsed, code)
}

struct McpSession {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
}

impl McpSession {
    fn spawn(root: &std::path::Path, data: &std::path::Path, extra_args: &[&str]) -> Self {
        let mut child = Command::new(engram_bin())
            .env("ENGRAM_DATA_DIR", data)
            .args(["--root", root.to_str().unwrap(), "mcp"])
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn send(&mut self, msg: Value) -> Value {
        let mut line = serde_json::to_string(&msg).unwrap();
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.flush().unwrap();
        let mut resp = String::new();
        self.stdout.read_line(&mut resp).unwrap();
        serde_json::from_str(&resp).unwrap()
    }

    fn send_raw_expect_reply(&mut self, raw: &[u8]) -> Value {
        self.stdin.write_all(raw).unwrap();
        self.stdin.flush().unwrap();
        let mut resp = String::new();
        self.stdout.read_line(&mut resp).unwrap();
        serde_json::from_str(&resp).unwrap()
    }

    fn send_notification(&mut self, raw: &[u8]) {
        self.stdin.write_all(raw).unwrap();
        self.stdin.flush().unwrap();
    }

    fn close(self) -> std::process::ExitStatus {
        drop(self.stdin);
        let mut child = self.child;
        child.wait().unwrap()
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end golden CLI vs MCP byte equivalence and capability matrix verification"
)]
fn golden_cli_and_mcp_yield_byte_identical_envelopes_and_enforce_capabilities() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/app.rs"),
        "pub fn run_server(port: u16) -> u16 { port }\n",
    )
    .unwrap();

    let (init_v, rc) = run_cli(&root, &data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");
    let genesis = init_v["data"]["head"].as_str().unwrap().to_owned();

    let changes = serde_json::to_vec(&json!([
        { "type": "memory.put", "id": "INV1", "kind": "invariant", "text": "Always verify bytes.", "pinned": true }
    ]))
    .unwrap();
    let (cm_v, rc) = run_cli(
        &root,
        &data,
        &[
            "commit",
            "-m",
            "seed invariant",
            "--expect-head",
            &genesis,
            "--request-id",
            "77770000-0000-4000-8000-000000000001",
        ],
        Some(&changes),
    );
    assert_eq!(rc, 0, "{cm_v}");

    let boot_req = json!({
        "v": 1, "op": "boot",
        "args": { "asOf": "2026-11-27T12:00:00Z" },
        "budget": { "tokens": 499, "bytes": 2048 }
    });
    let mut cli_out = Command::new(engram_bin())
        .env("ENGRAM_DATA_DIR", &data)
        .args(["--root", root.to_str().unwrap(), "request"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    cli_out
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&boot_req).unwrap())
        .unwrap();
    let cli_res = cli_out.wait_with_output().unwrap();
    assert_eq!(cli_res.status.code(), Some(0));
    let cli_envelope = String::from_utf8(cli_res.stdout).unwrap();
    assert!(cli_envelope.ends_with('\n'));
    let cli_envelope_no_lf = cli_envelope.trim_end_matches('\n');

    // Launch real `engram mcp` in default STRICT READ-ONLY mode!
    let mut mcp = McpSession::spawn(&root, &data, &[]);
    // Calls before `initialize` must be rejected with -32002.
    let pre_init = mcp.send(json!({"jsonrpc":"2.0","id":0,"method":"tools/list"}));
    assert_eq!(pre_init["error"]["code"], -32002);

    let init_r = mcp.send(json!({
        "jsonrpc":"2.0","id":1,"method":"initialize",
        "params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}
    }));
    assert_eq!(init_r["result"]["protocolVersion"], "2025-06-18");

    // Calls between initialize and notifications/initialized must still fail with -32002!
    let pre_ready = mcp.send(json!({"jsonrpc":"2.0","id":11,"method":"tools/list"}));
    assert_eq!(pre_ready["error"]["code"], -32002);
    // Duplicate initialize must fail with -32600!
    let dup_init = mcp.send(json!({
        "jsonrpc":"2.0","id":12,"method":"initialize",
        "params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}
    }));
    assert_eq!(dup_init["error"]["code"], -32600);

    // Null JSON-RPC id must be rejected with -32600.
    let null_id = mcp.send(json!({"jsonrpc":"2.0","id":null,"method":"ping"}));
    assert_eq!(null_id["error"]["code"], -32600);

    mcp.send_notification(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n");
    let ping_r = mcp.send(json!({"jsonrpc":"2.0","id":2,"method":"ping"}));
    assert_eq!(ping_r["result"], json!({}));

    let tools_r = mcp.send(json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}));
    let names: Vec<&str> = tools_r["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 14);
    assert!(names.contains(&"engram_boot"));
    assert!(names.contains(&"engram_resume"));
    assert!(names.contains(&"engram_brief"));
    assert!(names.contains(&"engram_handoff"));
    assert!(!names.contains(&"engram_commit"));
    assert!(!names.contains(&"engram_handoff_save"));
    assert!(!names.contains(&"engram_index"));

    let denied_r = mcp.send(json!({
        "jsonrpc":"2.0","id":4,"method":"tools/call",
        "params":{"name":"engram_commit","arguments":{"args":{}}}
    }));
    assert!(denied_r["error"].is_object());

    let boot_r = mcp.send(json!({
        "jsonrpc":"2.0","id":5,"method":"tools/call",
        "params":{
            "name":"engram_boot",
            "arguments":{
                "args":{"asOf":"2026-11-27T12:00:00Z"},
                "budget":{"tokens":499,"bytes":2048}
            }
        }
    }));
    assert_eq!(boot_r["result"]["isError"], false);
    assert_eq!(boot_r["result"]["content"].as_array().unwrap().len(), 1);
    assert_eq!(boot_r["result"]["content"][0]["text"], cli_envelope_no_lf);

    let out_r = mcp.send(json!({
        "jsonrpc":"2.0","id":6,"method":"tools/call",
        "params":{"name":"engram_outline","arguments":{"args":{"path":"src/app.rs"}}}
    }));
    let out_env: Value =
        serde_json::from_str(out_r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(out_env["ok"], true);
    assert_eq!(out_env["data"]["items"][0]["name"], "run_server");

    let dup_v =
        mcp.send_raw_expect_reply(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"id\":8,\"method\":\"ping\"}\n");
    assert!(dup_v["error"].is_object());
    assert!(mcp.close().success());

    // Launch MCP with --allow-cache-refresh ONLY: exposes engram_index (15 tools in one page), still blocks commit!
    let mut mcp_cache = McpSession::spawn(&root, &data, &["--allow-cache-refresh"]);
    let _ = mcp_cache.send(json!({
        "jsonrpc":"2.0","id":0,"method":"initialize",
        "params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}
    }));
    mcp_cache
        .send_notification(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n");
    let tools_c1 = mcp_cache.send(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}));
    assert!(tools_c1["result"]["nextCursor"].is_null(), "{tools_c1}");
    let names_c: Vec<String> = tools_c1["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names_c.len(), 15);
    assert!(names_c.contains(&"engram_index".to_owned()));
    assert!(!names_c.contains(&"engram_commit".to_owned()));
    assert!(!names_c.contains(&"engram_handoff_save".to_owned()));
    assert!(mcp_cache.close().success());

    // Launch MCP with --allow-write ONLY: exposes 20 tools in one page, blocks index!
    let mut mcp_write = McpSession::spawn(&root, &data, &["--allow-write"]);
    let _ = mcp_write.send(json!({
        "jsonrpc":"2.0","id":0,"method":"initialize",
        "params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}
    }));
    mcp_write
        .send_notification(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n");
    let p1 = mcp_write.send(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}));
    assert!(p1["result"]["nextCursor"].is_null(), "{p1}");
    let mut all_w: Vec<String> = p1["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    all_w.sort();
    assert_eq!(all_w.len(), 20);
    assert!(all_w.contains(&"engram_commit".to_owned()));
    assert!(all_w.contains(&"engram_handoff_save".to_owned()));
    assert!(!all_w.contains(&"engram_index".to_owned()));

    // Domain error (self-edge cycle_detected) must return CallToolResult with isError:true, not -32602!
    let head = {
        let b = mcp_write.send(json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"engram_boot","arguments":{"args":{}}}}));
        let env: Value =
            serde_json::from_str(b["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        env["data"]["snapshot"].as_str().unwrap().to_owned()
    };
    let cyc = mcp_write.send(json!({
        "jsonrpc":"2.0","id":4,"method":"tools/call",
        "params":{
            "name":"engram_commit",
            "arguments":{
                "args":{
                    "expectHead": head,
                    "requestId":"dddd0000-0000-4000-8000-000000000099",
                    "message":"self edge",
                    "changes":[{"type":"edge.add","story":"S1","requires":"S1"}]
                }
            }
        }
    }));
    assert!(
        cyc["error"].is_null(),
        "domain error leaked as RPC error: {cyc}"
    );
    assert_eq!(cyc["result"]["isError"], true);
    let cyc_env: Value =
        serde_json::from_str(cyc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(cyc_env["error"]["code"], "cycle_detected");
    assert!(mcp_write.close().success());

    let (st_v, rc) = run_cli(&root, &data, &["status"], None);
    assert_eq!(rc, 0, "{st_v}");
    assert_eq!(st_v["data"]["activeMemories"], 1);
    let (chk_v, rc) = run_cli(&root, &data, &["check"], None);
    assert_eq!(rc, 0, "{chk_v}");
    assert_eq!(chk_v["data"]["integrity"], "ok");
}

#[test]
fn concurrent_two_writers_on_head_exactly_one_wins_and_check_passes() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("race");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();

    let (init_v, rc) = run_cli(&root, &data, &["init"], None);
    assert_eq!(rc, 0);
    let head = init_v["data"]["head"].as_str().unwrap().to_owned();

    let r1 = root.clone();
    let d1 = data.clone();
    let h1 = head.clone();
    let t1 = thread::spawn(move || {
        let ch = serde_json::to_vec(&json!([
            { "type": "memory.put", "id": "W1", "kind": "finding", "text": "writer one" }
        ]))
        .unwrap();
        run_cli(
            &r1,
            &d1,
            &[
                "commit",
                "-m",
                "w1",
                "--expect-head",
                &h1,
                "--request-id",
                "88880000-0000-4000-8000-000000000001",
            ],
            Some(&ch),
        )
    });

    let r2 = root.clone();
    let d2 = data.clone();
    let h2 = head;
    let t2 = thread::spawn(move || {
        let ch = serde_json::to_vec(&json!([
            { "type": "memory.put", "id": "W2", "kind": "finding", "text": "writer two" }
        ]))
        .unwrap();
        run_cli(
            &r2,
            &d2,
            &[
                "commit",
                "-m",
                "w2",
                "--expect-head",
                &h2,
                "--request-id",
                "88880000-0000-4000-8000-000000000002",
            ],
            Some(&ch),
        )
    });

    let (v1, rc1) = t1.join().unwrap();
    let (v2, rc2) = t2.join().unwrap();
    let winners = usize::from(rc1 == 0) + usize::from(rc2 == 0);
    let conflicts = usize::from(rc1 == 3) + usize::from(rc2 == 3);
    assert_eq!(
        winners, 1,
        "expected exactly 1 winner: r1=({rc1},{v1}) r2=({rc2},{v2})"
    );
    assert_eq!(
        conflicts, 1,
        "expected exactly 1 CAS conflict: r1=({rc1},{v1}) r2=({rc2},{v2})"
    );

    let (chk, rc) = run_cli(&root, &data, &["check"], None);
    assert_eq!(rc, 0, "{chk}");
}

#[test]
fn cli_ergonomics_flags_and_error_hints() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn greet<'a>(name: &'a str) -> Result<String, ()> { Ok(name.to_owned()) }\n",
    )
    .unwrap();

    let (init_v, rc) = run_cli(&root, &data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");
    let head = init_v["data"]["head"].as_str().unwrap().to_owned();

    let changes = serde_json::to_vec(&json!([
        { "type": "ticket.put", "id": "E1", "kind": "epic", "title": "CLI UX" },
        { "type": "ticket.put", "id": "S1", "kind": "story", "epic": "E1", "title": "Inspect alias", "status": "todo", "priority": 1 },
        { "type": "memory.put", "id": "D1", "kind": "decision", "text": "Use Result types cleanly", "origin": "agent" }
    ]))
    .unwrap();
    let (c_v, rc) = run_cli(
        &root,
        &data,
        &[
            "commit",
            "-m",
            "seed",
            "--expect-head",
            &head,
            "--request-id",
            "99990000-0000-4000-8000-000000000001",
        ],
        Some(&changes),
    );
    assert_eq!(rc, 0, "{c_v}");

    let (ins, rc) = run_cli(
        &root,
        &data,
        &["inspect", "--kind", "story", "--id", "S1"],
        None,
    );
    assert_eq!(rc, 0, "{ins}");
    assert_eq!(ins["data"]["item"]["id"], "S1");

    let (out, rc) = run_cli(&root, &data, &["outline", "--path", "src/lib.rs"], None);
    assert_eq!(rc, 0, "{out}");
    assert_eq!(
        out["data"]["items"][0]["signature"],
        "pub fn greet<'a>(name: &'a str) -> Result<String, ()>"
    );

    let (rec, rc) = run_cli(
        &root,
        &data,
        &["recall", "--query", "greet", "--path", "src/lib.rs"],
        None,
    );
    assert_eq!(rc, 0, "{rec}");
    assert_eq!(rec["data"]["items"][0]["name"], "greet");

    let (ms, rc) = run_cli(&root, &data, &["memory-search", "--query", "Result"], None);
    assert_eq!(rc, 0, "{ms}");
    assert_eq!(ms["data"]["items"][0]["id"], "D1");

    let (bad, rc) = run_cli(&root, &data, &["outline", "--bogus-flag"], None);
    assert_eq!(rc, 2, "{bad}");
    assert!(
        bad["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--bogus-flag"),
        "expected offending flag hint in error: {bad}"
    );
}

#[test]
fn bare_relative_backup_restore_and_readonly_flags() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    let work = tmp.path().join("work");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&work).unwrap();

    let (init_v, rc) = run_cli(&root, &data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");

    let (st_ro, rc) = run_cli(&root, &data, &["--read-only", "status"], None);
    assert_eq!(rc, 0, "{st_ro}");
    let (chk_ro, rc) = run_cli(&root, &data, &["--read-only", "check"], None);
    assert_eq!(rc, 0, "{chk_ro}");
    assert_eq!(chk_ro["data"]["integrity"], "ok");
    assert_eq!(chk_ro["data"]["ftsCheckSkipped"], true);

    let bk_out = Command::new(engram_bin())
        .current_dir(&work)
        .env("ENGRAM_DATA_DIR", &data)
        .args([
            "--root",
            root.to_str().unwrap(),
            "--read-only",
            "backup",
            "--out",
            "bare.db",
        ])
        .output()
        .unwrap();
    assert!(
        bk_out.status.success(),
        "bare backup failed: {}",
        String::from_utf8_lossy(&bk_out.stdout)
    );
    assert!(work.join("bare.db").is_file());

    let rs_out = Command::new(engram_bin())
        .current_dir(&work)
        .env("ENGRAM_DATA_DIR", &data)
        .args([
            "restore",
            "--from",
            "bare.db",
            "--dest-dir",
            "restored_bare",
        ])
        .output()
        .unwrap();
    assert!(
        rs_out.status.success(),
        "bare restore failed: {}",
        String::from_utf8_lossy(&rs_out.stdout)
    );
    assert!(work.join("restored_bare/engram.db").is_file());
}
