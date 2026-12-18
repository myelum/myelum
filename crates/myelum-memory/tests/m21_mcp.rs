//! M21 MCP conformance tests: unbound startup fail-closed routing, pinned root mismatch,
//! multi-root workspace isolation, lean `tools/list` YAGNI enforcement, and `impact` tool parity.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration test assertions may panic on failure"
)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

const INITIALIZED: &[u8] = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";

struct McpProc {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl McpProc {
    fn spawn(mut cmd: Command) -> Self {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mcp");
        let stdin = child.stdin.take().expect("mcp stdin");
        let stdout = BufReader::new(child.stdout.take().expect("mcp stdout"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn write_raw(&mut self, raw: &[u8]) {
        self.stdin.write_all(raw).expect("write mcp stdin");
        self.stdin.flush().expect("flush mcp stdin");
    }

    fn send(&mut self, payload: &Value) -> Value {
        let mut line = serde_json::to_string(payload).expect("encode rpc");
        line.push('\n');
        self.write_raw(line.as_bytes());
        let mut reply = String::new();
        self.stdout.read_line(&mut reply).expect("read mcp stdout");
        serde_json::from_str(&reply).unwrap_or_else(|e| panic!("invalid JSON ({e}): {reply:?}"))
    }

    fn init(&mut self, extra: Value) -> Value {
        let mut params = json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "m21-test"}
        });
        if let (Some(dst), Some(src)) = (params.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        self.send(&json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": params}))
    }

    fn close(self) {
        drop(self.stdin);
        let mut child = self.child;
        assert!(
            child.wait().expect("wait mcp").success(),
            "mcp exited non-zero"
        );
    }
}

fn engram_cmd(data: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram"));
    cmd.env("ENGRAM_DATA_DIR", data)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn init_rust_repo(dir: &Path, data: &Path, mem_id: &str, mem_text: &str, fn_name: &str) {
    fs::create_dir_all(dir.join("src")).expect("mkdir src");
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        dir.join("src/lib.rs"),
        format!(
            "pub fn {fn_name}(v: i32) -> i32 {{\n    v + 1\n}}\n\npub fn caller(v: i32) -> i32 {{\n    {fn_name}(v) * 2\n}}\n"
        ),
    )
    .expect("write src/lib.rs");
    fs::write(
        dir.join("src/consumer.rs"),
        format!(
            "use crate::{fn_name};\n\npub fn consume(x: i32) -> i32 {{\n    {fn_name}(x)\n}}\n"
        ),
    )
    .expect("write src/consumer.rs");

    let init = engram_cmd(data)
        .args(["--root", &dir.to_string_lossy(), "init"])
        .output()
        .expect("init");
    assert!(init.status.success(), "init failed: {init:?}");

    let idx = engram_cmd(data)
        .args(["--root", &dir.to_string_lossy(), "index", "--all"])
        .output()
        .expect("index");
    assert!(idx.status.success(), "index failed: {idx:?}");

    let rem = engram_cmd(data)
        .args([
            "--root",
            &dir.to_string_lossy(),
            "remember",
            "--kind",
            "decision",
            "--id",
            mem_id,
            "--title",
            mem_id,
            "--text",
            mem_text,
        ])
        .output()
        .expect("remember");
    assert!(rem.status.success(), "remember failed: {rem:?}");
}

fn parse_tool_envelope(reply: &Value) -> Value {
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing tool text content: {reply}"));
    serde_json::from_str(text).unwrap_or_else(|e| panic!("invalid tool JSON ({e}): {text:?}"))
}

#[test]
fn m21_unbound_startup_and_unregistered_abs_path_never_fall_through() {
    let tmp = TempDir::new().expect("tempdir");
    let data = tmp.path().join("data");
    let repo_a = tmp.path().join("repo-a");
    let unreg = tmp.path().join("unregistered-proj");
    fs::create_dir_all(unreg.join("src")).expect("mkdir unreg");
    fs::write(unreg.join("src/secret.rs"), "pub fn secret_fn() {}\n").expect("write secret.rs");
    init_rust_repo(&repo_a, &data, "DEC-00000001", "repo a memory", "alpha_fn");

    // 1) Dynamic server started in REGISTERED repo_a, client advertises UNREGISTERED rootUri:
    //    must report unbound instructions and fail closed instead of leaking repo_a.
    let mut cmd = engram_cmd(&data);
    cmd.current_dir(&repo_a).arg("mcp");
    let mut mcp = McpProc::spawn(cmd);
    let init = mcp.init(json!({"rootUri": format!("file://{}", unreg.to_string_lossy())}));
    let instr = init["result"]["instructions"].as_str().unwrap_or_default();
    assert!(
        instr.contains("multi-root mode"),
        "unregistered rootUri must not appear bound to startup cwd: {init}"
    );
    mcp.write_raw(INITIALIZED);

    let ping = mcp.send(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}));
    assert_eq!(ping["result"], json!({}));

    let boot = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "engram_boot", "arguments": {}}
    }));
    assert_eq!(boot["result"]["isError"], true, "{boot}");
    assert_eq!(
        parse_tool_envelope(&boot)["error"]["code"],
        "unregistered_root"
    );
    mcp.close();

    // 2) Dynamic server bound to repo_a via startup cwd AND initialize rootUri:
    //    explicit absolute path into unregistered project MUST fail closed (Bug 5 fallthrough fix).
    let mut cmd2 = engram_cmd(&data);
    cmd2.current_dir(&repo_a).arg("mcp");
    let mut mcp2 = McpProc::spawn(cmd2);
    let _ = mcp2.init(json!({"rootUri": format!("file://{}", repo_a.to_string_lossy())}));
    mcp2.write_raw(INITIALIZED);

    let unreg_file = unreg.join("src/secret.rs");
    let outline_unreg = mcp2.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "engram_outline",
            "arguments": {"args": {"path": unreg_file.to_string_lossy()}}
        }
    }));
    assert_eq!(outline_unreg["result"]["isError"], true, "{outline_unreg}");
    assert_eq!(
        parse_tool_envelope(&outline_unreg)["error"]["code"],
        "unregistered_root",
        "unregistered absolute path must fail closed, not fall through to repo_a: {outline_unreg}"
    );

    let impact_unreg = mcp2.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "engram_impact",
            "arguments": {"args": {"paths": [unreg_file.to_string_lossy()]}}
        }
    }));
    assert_eq!(impact_unreg["result"]["isError"], true, "{impact_unreg}");
    assert_eq!(
        parse_tool_envelope(&impact_unreg)["error"]["code"],
        "unregistered_root",
        "impact on unregistered absolute path must fail closed: {impact_unreg}"
    );
    mcp2.close();
}

#[test]
fn m21_pinned_root_rejects_mismatched_root_and_abs_paths() {
    let tmp = TempDir::new().expect("tempdir");
    let data = tmp.path().join("data");
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    init_rust_repo(&repo_a, &data, "DEC-00000011", "pinned repo a", "pinned_fn");
    init_rust_repo(&repo_b, &data, "DEC-00000022", "other repo b", "other_fn");

    // Create a nested git repo inside repo_a to confirm boundary isolation.
    let nested = repo_a.join("nested-subrepo");
    fs::create_dir_all(nested.join(".git")).expect("mkdir nested .git");
    fs::create_dir_all(nested.join("src")).expect("mkdir nested src");
    fs::write(nested.join("src/lib.rs"), "pub fn nested_fn() {}\n").expect("write nested");

    let mut cmd = engram_cmd(&data);
    cmd.args(["--root", &repo_a.to_string_lossy(), "mcp"]);
    let mut mcp = McpProc::spawn(cmd);
    let _ = mcp.init(json!({"rootUri": format!("file://{}", repo_b.to_string_lossy())}));
    mcp.write_raw(INITIALIZED);

    // Mismatched arguments.root -> -32602
    let bad_root = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "engram_boot", "arguments": {"root": repo_b.to_string_lossy()}}
    }));
    assert_eq!(bad_root["error"]["code"], -32602, "{bad_root}");

    // Mismatched absolute args.path on outline -> -32602
    let bad_outline = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "engram_outline",
            "arguments": {"args": {"path": repo_b.join("src/lib.rs").to_string_lossy()}}
        }
    }));
    assert_eq!(bad_outline["error"]["code"], -32602, "{bad_outline}");

    // Mismatched absolute args.paths on impact -> -32602
    let bad_impact = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "engram_impact",
            "arguments": {"args": {"paths": [repo_b.join("src/lib.rs").to_string_lossy()]}}
        }
    }));
    assert_eq!(bad_impact["error"]["code"], -32602, "{bad_impact}");

    // Nested git repo inside pinned root -> -32602
    let bad_nested = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "engram_outline",
            "arguments": {"args": {"path": nested.join("src/lib.rs").to_string_lossy()}}
        }
    }));
    assert_eq!(bad_nested["error"]["code"], -32602, "{bad_nested}");

    // Matching absolute path inside pinned repo_a -> succeeds!
    let ok_outline = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "engram_outline",
            "arguments": {"args": {"path": repo_a.join("src/lib.rs").to_string_lossy()}}
        }
    }));
    assert_eq!(ok_outline["result"]["isError"], false, "{ok_outline}");
    let env = parse_tool_envelope(&ok_outline);
    assert_eq!(env["data"]["items"][0]["name"], "pinned_fn");

    mcp.close();
}

#[test]
fn m21_multi_root_workspace_isolation_and_roots_list_updates() {
    let tmp = TempDir::new().expect("tempdir");
    let data = tmp.path().join("data");
    let fake_home = tmp.path().join("home");
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    fs::create_dir_all(&fake_home).expect("mkdir home");
    init_rust_repo(
        &repo_a,
        &data,
        "DEC-000000aa",
        "only in repo alpha",
        "alpha_only",
    );
    init_rust_repo(
        &repo_b,
        &data,
        "DEC-000000bb",
        "only in repo beta",
        "beta_only",
    );

    let mut cmd = engram_cmd(&data);
    cmd.current_dir(&fake_home).arg("mcp");
    let mut mcp = McpProc::spawn(cmd);
    let _ = mcp.init(json!({
        "capabilities": {"roots": {"listChanged": true}},
        "workspaceFolders": [
            {"uri": format!("file://{}", repo_a.to_string_lossy())},
            {"uri": format!("file://{}", repo_b.to_string_lossy())}
        ]
    }));
    // Server requests roots/list after notifications/initialized.
    let mut line = String::new();
    mcp.write_raw(INITIALIZED);
    mcp.stdout
        .read_line(&mut line)
        .expect("read roots/list req");
    let roots_req: Value = serde_json::from_str(&line).expect("parse roots/list req");
    assert_eq!(roots_req["method"], "roots/list");
    let roots_id = roots_req["id"].as_str().expect("roots req id").to_owned();
    let reply_both = format!(
        "{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": roots_id,
            "result": {
                "roots": [
                    {"uri": format!("file://{}", repo_a.to_string_lossy())},
                    {"uri": format!("file://{}", repo_b.to_string_lossy())}
                ]
            }
        })
    );
    mcp.write_raw(reply_both.as_bytes());

    // Ambiguous boot without root -> fails closed
    let ambig = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "engram_boot", "arguments": {}}
    }));
    assert_eq!(ambig["result"]["isError"], true, "{ambig}");
    assert_eq!(
        parse_tool_envelope(&ambig)["error"]["code"],
        "unregistered_root"
    );

    // Explicit root isolates memories strictly per workspace
    let boot_a = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "engram_boot", "arguments": {"root": repo_a.to_string_lossy()}}
    }));
    let env_a = parse_tool_envelope(&boot_a);
    let text_a = env_a.to_string();
    assert!(
        text_a.contains("DEC-000000aa") && !text_a.contains("DEC-000000bb"),
        "{env_a}"
    );

    let boot_b = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "engram_boot", "arguments": {"root": repo_b.to_string_lossy()}}
    }));
    let env_b = parse_tool_envelope(&boot_b);
    let text_b = env_b.to_string();
    assert!(
        text_b.contains("DEC-000000bb") && !text_b.contains("DEC-000000aa"),
        "{env_b}"
    );

    // Absolute file path routes strictly to its owning workspace
    let out_a = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "engram_outline", "arguments": {"args": {"path": repo_a.join("src/lib.rs").to_string_lossy()}}}
    }));
    assert_eq!(
        parse_tool_envelope(&out_a)["data"]["items"][0]["name"],
        "alpha_only"
    );

    let out_b = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {"name": "engram_outline", "arguments": {"args": {"path": repo_b.join("src/lib.rs").to_string_lossy()}}}
    }));
    assert_eq!(
        parse_tool_envelope(&out_b)["data"]["items"][0]["name"],
        "beta_only"
    );

    // Mixed cross-root impact paths rejected fail-closed with -32602
    let mixed = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "engram_impact",
            "arguments": {
                "args": {
                    "paths": [
                        repo_a.join("src/lib.rs").to_string_lossy(),
                        repo_b.join("src/lib.rs").to_string_lossy()
                    ]
                }
            }
        }
    }));
    assert_eq!(mixed["error"]["code"], -32602, "{mixed}");

    // Narrow roots/list to repo_b only via notifications/roots/list_changed
    let mut line2 = String::new();
    mcp.write_raw(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/roots/list_changed\"}\n");
    mcp.stdout
        .read_line(&mut line2)
        .expect("read second roots/list");
    let roots_req2: Value = serde_json::from_str(&line2).expect("parse second roots/list");
    let roots_id2 = roots_req2["id"]
        .as_str()
        .expect("roots req 2 id")
        .to_owned();
    let reply_b = format!(
        "{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": roots_id2,
            "result": {"roots": [{"uri": format!("file://{}", repo_b.to_string_lossy())}]}
        })
    );
    mcp.write_raw(reply_b.as_bytes());

    let boot_default = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "engram_boot", "arguments": {}}
    }));
    assert_eq!(boot_default["result"]["isError"], false, "{boot_default}");
    let env_def = parse_tool_envelope(&boot_default).to_string();
    assert!(
        env_def.contains("DEC-000000bb") && !env_def.contains("DEC-000000aa"),
        "{env_def}"
    );

    mcp.close();
}

#[test]
fn m21_impact_tool_parity_strict_readonly_schema_and_yagni_lean_tools_list() {
    let tmp = TempDir::new().expect("tempdir");
    let data = tmp.path().join("data");
    let repo: PathBuf = tmp.path().join("repo");
    init_rust_repo(
        &repo,
        &data,
        "DEC-000000cc",
        "impact test repo",
        "compute_score",
    );

    let mut cmd = engram_cmd(&data);
    cmd.args(["--root", &repo.to_string_lossy(), "mcp"]);
    let mut mcp = McpProc::spawn(cmd);
    let _ = mcp.init(json!({}));
    mcp.write_raw(INITIALIZED);

    // 1) tools/list exposes 11 read-only tools (including engram_status), stays lean (< 8 KiB)
    let list = mcp.send(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}));
    let serialized_bytes = serde_json::to_vec(&list)
        .expect("serialize tools/list")
        .len();
    assert!(
        serialized_bytes < 9_000,
        "tools/list must stay lean (<9000B for 11 read-only tools), got {serialized_bytes}B"
    );
    let tools = list["result"]["tools"].as_array().expect("tools array");
    assert_eq!(
        tools.len(),
        11,
        "expected exactly 11 read-only MCP tools: {list}"
    );
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert!(names.contains(&"engram_impact"), "{names:?}");
    assert!(names.contains(&"engram_status"), "{names:?}");
    for forbidden in [
        "myelum_diagnose",
        "myelum_context",
        "myelum_check",
        "myelum_prove",
        "myelum_progress",
        "myelum_radar",
        "myelum_savings",
    ] {
        assert!(
            !names.contains(&forbidden),
            "YAGNI violation: {forbidden} must not be exposed"
        );
        let denied = mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": forbidden, "arguments": {}}
        }));
        assert_eq!(denied["error"]["code"], -32601, "{forbidden}: {denied}");
    }

    // Strict read-only schema check on engram_impact
    let impact_spec = tools
        .iter()
        .find(|t| t["name"] == "engram_impact")
        .expect("engram_impact spec");
    assert_eq!(impact_spec["annotations"]["readOnlyHint"], true);
    assert_eq!(impact_spec["annotations"]["destructiveHint"], false);
    assert_eq!(impact_spec["annotations"]["openWorldHint"], false);
    assert_eq!(impact_spec["inputSchema"]["additionalProperties"], false);
    assert_eq!(
        impact_spec["inputSchema"]["properties"]["args"]["additionalProperties"],
        false
    );
    assert_eq!(
        impact_spec["inputSchema"]["properties"]["args"]["required"],
        json!(["paths"])
    );

    // 2) Invoke engram_impact with blast=true on relative path and verify blast callers
    let blast = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "engram_impact",
            "arguments": {"args": {"paths": ["src/lib.rs"], "blast": true}}
        }
    }));
    assert_eq!(blast["result"]["isError"], false, "{blast}");
    let blast_env = parse_tool_envelope(&blast);
    assert_eq!(blast_env["ok"], true, "{blast_env}");
    let blast_str = blast_env.to_string();
    assert!(
        blast_str.contains("src/consumer.rs"),
        "expected caller consumer.rs in blast: {blast_env}"
    );

    // 3) Invoke via myelum_impact alias with absolute path:symbol target
    let alias_call = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "myelum_impact",
            "arguments": {
                "args": {
                    "paths": [format!("{}:compute_score", repo.join("src/lib.rs").to_string_lossy())],
                    "blast": true
                }
            }
        }
    }));
    assert_eq!(alias_call["result"]["isError"], false, "{alias_call}");
    let alias_env = parse_tool_envelope(&alias_call);
    assert_eq!(alias_env["ok"], true, "{alias_env}");

    // 4) Strict schema rejects unknown args fields with -32602
    let unknown = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "engram_impact",
            "arguments": {"args": {"paths": ["src/lib.rs"], "rogue": true}}
        }
    }));
    assert_eq!(unknown["error"]["code"], -32602, "{unknown}");

    mcp.close();
}

#[test]
fn m21_invalid_advertised_root_uris_forbid_startup_cwd_fallback() {
    let tmp = TempDir::new().expect("tempdir");
    let data = tmp.path().join("data");
    let repo_a = tmp.path().join("repo-a");
    init_rust_repo(
        &repo_a,
        &data,
        "DEC-000000dd",
        "startup cwd secret repo",
        "cwd_fn",
    );

    // 1) Dynamic server launched in REGISTERED repo_a, client advertises invalid `rootUri`:
    //    must report unbound instructions and fail closed (NEVER serve repo_a via startup cwd).
    for bad_init in [
        json!({"rootUri": "https://example.com/repo"}),
        json!({"rootUri": "file://remote-host/share/repo"}),
        json!({"rootUri": "file:///tmp/bad%00path"}),
        json!({"workspaceFolders": [{"uri": "vscode-remote://ssh+host/workspace"}]}),
        json!({"workspaceFolders": [
            {"uri": format!("file://{}", repo_a.to_string_lossy())},
            {"uri": "https://invalid.example/repo"}
        ]}),
    ] {
        let mut cmd = engram_cmd(&data);
        cmd.current_dir(&repo_a).arg("mcp");
        let mut mcp = McpProc::spawn(cmd);
        let init = mcp.init(bad_init.clone());
        let instr = init["result"]["instructions"].as_str().unwrap_or_default();
        assert!(
            instr.contains("multi-root mode"),
            "invalid advertised root must not appear bound to startup cwd ({bad_init}): {init}"
        );
        mcp.write_raw(INITIALIZED);

        let boot = mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "engram_boot", "arguments": {}}
        }));
        assert_eq!(
            boot["result"]["isError"], true,
            "must fail closed for {bad_init}: {boot}"
        );
        assert_eq!(
            parse_tool_envelope(&boot)["error"]["code"],
            "unregistered_root",
            "must return unregistered_root for {bad_init}: {boot}"
        );

        // Explicit valid `arguments.root` routing still succeeds.
        let explicit = mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "engram_boot",
                "arguments": {"root": repo_a.to_string_lossy()}
            }
        }));
        assert_eq!(explicit["result"]["isError"], false, "{explicit}");
        assert!(
            parse_tool_envelope(&explicit)
                .to_string()
                .contains("DEC-000000dd")
        );
        mcp.close();
    }

    // 2) Dynamic server launched in REGISTERED repo_a, client advertises invalid URI via `roots/list`:
    //    must fail closed and forbid startup cwd fallback.
    let mut cmd = engram_cmd(&data);
    cmd.current_dir(&repo_a).arg("mcp");
    let mut mcp = McpProc::spawn(cmd);
    let _ = mcp.init(json!({"capabilities": {"roots": {"listChanged": true}}}));
    let mut line = String::new();
    mcp.write_raw(INITIALIZED);
    mcp.stdout
        .read_line(&mut line)
        .expect("read roots/list req");
    let roots_req: Value = serde_json::from_str(&line).expect("parse roots/list req");
    let roots_id = roots_req["id"].as_str().expect("roots id").to_owned();
    let bad_reply = format!(
        "{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": roots_id,
            "result": {"roots": [{"uri": "vscode-remote://ssh+box/repo"}]}
        })
    );
    mcp.write_raw(bad_reply.as_bytes());

    let boot_after_bad_list = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "engram_boot", "arguments": {}}
    }));
    assert_eq!(
        boot_after_bad_list["result"]["isError"], true,
        "invalid roots/list must forbid startup cwd fallback: {boot_after_bad_list}"
    );
    assert_eq!(
        parse_tool_envelope(&boot_after_bad_list)["error"]["code"],
        "unregistered_root"
    );
    mcp.close();

    // 3) Malformed `roots/list` responses (missing/non-object `result`, missing/non-array `roots`,
    //    or JSON-RPC error) must ALSO preserve unresolved state and forbid startup cwd fallback.
    for bad_shape in [
        json!({"result": {}}),
        json!({"result": null}),
        json!({"result": {"roots": "file:///not-an-array"}}),
        json!({"error": {"code": -32603, "message": "roots unavailable"}}),
    ] {
        let mut cmd = engram_cmd(&data);
        cmd.current_dir(&repo_a).arg("mcp");
        let mut mcp = McpProc::spawn(cmd);
        let _ = mcp.init(json!({"capabilities": {"roots": {"listChanged": true}}}));
        let mut line = String::new();
        mcp.write_raw(INITIALIZED);
        mcp.stdout
            .read_line(&mut line)
            .expect("read roots/list req");
        let roots_req: Value = serde_json::from_str(&line).expect("parse roots/list req");
        let roots_id = roots_req["id"].as_str().expect("roots id").to_owned();
        let mut msg = bad_shape.as_object().expect("object").clone();
        msg.insert("jsonrpc".to_owned(), json!("2.0"));
        msg.insert("id".to_owned(), json!(roots_id));
        let raw_reply = format!("{}\n", Value::Object(msg));
        mcp.write_raw(raw_reply.as_bytes());

        let boot = mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "engram_boot", "arguments": {}}
        }));
        assert_eq!(
            boot["result"]["isError"], true,
            "malformed roots/list ({bad_shape}) must forbid startup cwd fallback: {boot}"
        );
        assert_eq!(
            parse_tool_envelope(&boot)["error"]["code"],
            "unregistered_root",
            "expected unregistered_root for {bad_shape}: {boot}"
        );

        let explicit = mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "engram_boot",
                "arguments": {"root": repo_a.to_string_lossy()}
            }
        }));
        assert_eq!(explicit["result"]["isError"], false, "{explicit}");
        mcp.close();
    }

    // 4) Strict-JSON-rejected `roots/list` response (e.g. floating-point `roots: 1.5`) must STILL
    //    keep roots unresolved and forbid startup cwd fallback until a valid response arrives.
    let mut cmd = engram_cmd(&data);
    cmd.current_dir(&repo_a).arg("mcp");
    let mut mcp = McpProc::spawn(cmd);
    let _ = mcp.init(json!({"capabilities": {"roots": {"listChanged": true}}}));
    let mut line = String::new();
    mcp.write_raw(INITIALIZED);
    mcp.stdout
        .read_line(&mut line)
        .expect("read roots/list req");
    let roots_req: Value = serde_json::from_str(&line).expect("parse roots/list req");
    let roots_id = roots_req["id"].as_str().expect("roots id").to_owned();
    let float_reply =
        format!("{{\"jsonrpc\":\"2.0\",\"id\":\"{roots_id}\",\"result\":{{\"roots\":1.5}}}}\n");
    mcp.write_raw(float_reply.as_bytes());
    let mut err_line = String::new();
    mcp.stdout
        .read_line(&mut err_line)
        .expect("read strict json error");
    let strict_err: Value = serde_json::from_str(&err_line).expect("parse strict err");
    assert_eq!(strict_err["error"]["code"], -32600, "{strict_err}");

    let boot_after_float = mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {"name": "engram_boot", "arguments": {}}
    }));
    assert_eq!(
        boot_after_float["result"]["isError"], true,
        "strict-JSON rejected roots/list must keep startup cwd fallback forbidden: {boot_after_float}"
    );
    assert_eq!(
        parse_tool_envelope(&boot_after_float)["error"]["code"],
        "unregistered_root"
    );
    mcp.close();
}

#[test]
fn mcp_read_budget_tokenizer_is_scoped_and_rejects_unknown_names() {
    use myelum_core::tokens::Tokenizer;
    let tmp = TempDir::new().expect("tempdir");
    let data = tmp.path().join("data");
    let repo = tmp.path().join("repo");
    init_rust_repo(
        &repo,
        &data,
        "DEC-000000cc",
        "memorie cu diacritice",
        "compute_score",
    );
    let mut cmd = engram_cmd(&data);
    cmd.args(["--root", &repo.to_string_lossy(), "mcp"]);
    let mut mcp = McpProc::spawn(cmd);
    let _ = mcp.init(json!({}));
    mcp.write_raw(INITIALIZED);
    let mut call = json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{
        "name":"engram_outline","arguments":{"args":{"path":"src/lib.rs"},"budget":{"tokens":240,"tokenizer":"o200k_base"}}
    }});
    let reply = mcp.send(&call);
    let env = parse_tool_envelope(&reply);
    assert_eq!(env["ok"], true, "{env}");
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .expect("envelope");
    assert!(Tokenizer::O200kBase.count(&format!("{text}\n")) <= 240);
    call["params"]["arguments"]["budget"]["tokenizer"] = json!("unsupported");
    assert_eq!(mcp.send(&call)["error"]["code"], -32602);
    call["params"]["arguments"]["budget"] = json!({"tokens":240});
    let after = mcp.send(&call);
    assert_eq!(parse_tool_envelope(&after)["ok"], true);
    mcp.close();
}

#[test]
fn sync_observes_another_writer_in_an_open_read_only_mcp_session() {
    let tmp = TempDir::new().expect("tempdir");
    let data = tmp.path().join("data");
    let repo = tmp.path().join("source");
    init_rust_repo(&repo, &data, "D-BOOT", "old note", "init_score");
    let mut cmd = engram_cmd(&data);
    cmd.arg("--root").arg(&repo).args(["mcp", "--read-only"]);
    let mut mcp = McpProc::spawn(cmd);
    mcp.init(json!({}));
    mcp.write_raw(INITIALIZED);
    let mut sync = |id, args: Value| {
        parse_tool_envelope(&mcp.send(&json!({
            "jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":"engram_sync","arguments":{"args":args}}
        })))
    };
    let base = sync(1, json!({}));
    assert_eq!(base["data"]["items"], json!([]));
    let writer = engram_cmd(&data)
        .arg("--root")
        .arg(&repo)
        .args([
            "remember", "--kind", "decision", "--id", "D-NOW", "--title", "New", "--text",
            "new note",
        ])
        .output()
        .expect("writer");
    assert!(writer.status.success());
    let page = sync(2, json!({"since":base["data"]["snapshot"]}));
    assert_eq!(page["data"]["items"][0]["id"], "D-NOW");
    assert_eq!(page["data"]["items"].as_array().expect("items").len(), 1);
    let empty = sync(3, json!({"since":page["data"]["snapshot"]}));
    assert_eq!(empty["data"]["items"], json!([]));
    mcp.close();
    assert!(!data.join("sync-v1").exists());
}
