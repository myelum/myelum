#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::too_many_lines,
    reason = "Integration tests for engram_gather and engram_brief MCP tools"
)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_myelum")
}

fn non_temp_dir() -> TempDir {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("workspace root")
        .join("target/test-tmp-mcp-gather");
    fs::create_dir_all(&dir).expect("create test-tmp-mcp-gather");
    tempfile::tempdir_in(&dir).expect("tempdir")
}

fn init_repo(home: &Path, repo: &Path, outside: &Path) {
    fs::create_dir_all(home).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(outside).unwrap();
    fs::write(outside.join("secret.txt"), "OUTSIDE_CANARY_DO_NOT_LEAK\n").unwrap();
    fs::write(
        repo.join("src/alpha.rs"),
        concat!(
            "pub fn helper_alpha(x: i32) -> i32 {\n",
            "    x + 1\n",
            "}\n",
            "\n",
            "pub fn compute_alpha(v: i32) -> i32 {\n",
            "    helper_alpha(v) * 2\n",
            "}\n",
        ),
    )
    .unwrap();
    fs::write(
        repo.join("src/beta.rs"),
        concat!(
            "pub fn compute_beta(v: i32) -> i32 {\n",
            "    v.saturating_add(7)\n",
            "}\n",
        ),
    )
    .unwrap();
    fs::write(repo.join("src/empty.rs"), "").unwrap();
    fs::write(repo.join(".env"), "DB_PASS=CANARY_ENV_SECRET\n").unwrap();
    let fake_tok = ["ghp", "_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"].concat();
    fs::write(
        repo.join("src/has_secret.rs"),
        format!("pub const TOKEN: &str = \"{fake_tok}\";\n"),
    )
    .unwrap();
    fs::write(
        repo.join("ci.log"),
        concat!(
            "\x1b[32mCompiling\x1b[0m demo v0.1.0\n",
            "error[E0308]: mismatched types\n",
            " --> src/alpha.rs:6:5\n",
            "  |\n",
            "6 |     helper_alpha(v) * 2\n",
            "  |     ^^^^^^^^^^^^^^^^^^^\n",
            "error: could not compile `demo`\n",
        ),
    )
    .unwrap();
    symlink(outside.join("secret.txt"), repo.join("src/escape.rs")).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?} failed");
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "Test User"]);
    git(&["config", "user.email", "test@example.invalid"]);
    git(&["add", "src/alpha.rs", "src/beta.rs", "ci.log"]);
    git(&["commit", "-q", "-m", "seed"]);

    let init = Command::new(bin())
        .env("HOME", home)
        .env("ENGRAM_DATA_DIR", home.join("engram-data"))
        .env("XDG_STATE_HOME", home.join("state"))
        .args(["--offline", "init", "--root", repo.to_str().unwrap()])
        .output()
        .expect("myelum init");
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
}

struct McpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
}

impl McpClient {
    fn spawn(prog: &Path, home: &Path, repo: &Path, pass_offline: bool) -> Self {
        let mut cmd = Command::new(prog);
        cmd.env("HOME", home)
            .env("ENGRAM_DATA_DIR", home.join("engram-data"))
            .env("XDG_STATE_HOME", home.join("state"))
            .env("MYELUM_MCP_HOT_RELOAD", "0");
        if pass_offline {
            cmd.arg("--offline");
        }
        let mut child = cmd
            .args(["mcp", "--root", repo.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut client = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let init = client.send(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "mcp-gather-brief-test", "version": "1"}
            }),
        );
        assert!(init["result"]["serverInfo"]["name"] == "engram", "{init}");
        client
            .stdin
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .unwrap();
        client.stdin.flush().unwrap();
        client
    }

    fn send(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let frame = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        let mut raw = serde_json::to_vec(&frame).unwrap();
        raw.push(b'\n');
        self.stdin.write_all(&raw).unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("json-rpc response")
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        self.send("tools/call", json!({"name": name, "arguments": arguments}))
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn tool_text(resp: &Value) -> &str {
    resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool content text")
}

#[test]
fn tools_list_exposes_gather_and_brief_and_engram_compat_keeps_surface_clean() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    init_repo(&home, &repo, &outside);

    let mut mcp = McpClient::spawn(Path::new(bin()), &home, &repo, true);
    let list = mcp.send("tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().expect("tools");
    for name in ["engram_gather", "engram_brief"] {
        let spec = tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing {name}: {list}"));
        assert_eq!(spec["annotations"]["readOnlyHint"], true, "{spec}");
        assert_eq!(spec["annotations"]["destructiveHint"], false, "{spec}");
        assert_eq!(spec["annotations"]["openWorldHint"], false, "{spec}");
        assert_eq!(spec["inputSchema"]["properties"]["root"]["type"], "string");
        assert_eq!(
            spec["inputSchema"]["properties"]["budget"]["properties"]["tokenizer"]["type"],
            "string"
        );
    }
    let gather_schema = tools.iter().find(|t| t["name"] == "engram_gather").unwrap();
    assert_eq!(
        gather_schema["inputSchema"]["properties"]["args"]["required"],
        json!(["targets"])
    );
    drop(mcp);

    // Compat argv[0]=engram must NOT advertise host-only tools.
    let compat = td.path().join("engram");
    symlink(bin(), &compat).unwrap();
    let mut engram_mcp = McpClient::spawn(&compat, &home, &repo, false);
    let elist = engram_mcp.send("tools/list", json!({}));
    let etools = elist["result"]["tools"].as_array().expect("tools");
    let names: Vec<&str> = etools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(names.len(), 11, "unexpected engram compat tools: {names:?}");
    assert!(!names.contains(&"engram_gather"));
    assert!(!names.contains(&"engram_brief"));
}

#[test]
fn engram_gather_handles_slices_receipts_outline_log_and_security_boundaries() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    init_repo(&home, &repo, &outside);

    let mut mcp = McpClient::spawn(Path::new(bin()), &home, &repo, true);

    // 1. Batched slices + :QUERY continuation + bare whole file + miss line.
    let r1 = mcp.call_tool(
        "engram_gather",
        json!({
            "args": {
                "targets": [
                    "src/alpha.rs:compute_alpha",
                    ":1-2",
                    "src/beta.rs",
                    "src/alpha.rs:missing_sym"
                ],
                "session": "sess1"
            }
        }),
    );
    assert_eq!(r1["result"]["isError"], false, "{r1}");
    let t1 = tool_text(&r1);
    assert!(t1.contains("@ src/alpha.rs\n"), "{t1}");
    assert!(t1.contains("5|pub fn compute_alpha"), "{t1}");
    assert!(t1.contains("1|pub fn helper_alpha"), "{t1}");
    assert!(
        t1.contains("@ src/beta.rs\n1:3\n1|pub fn compute_beta"),
        "{t1}"
    );
    assert!(t1.contains("! 4: no declaration in selection 4"), "{t1}");

    // 2. Repeat read under same session returns `= 5:7` and writes zero files to reads-v1.
    let r2 = mcp.call_tool(
        "engram_gather",
        json!({"args": {"targets": ["src/alpha.rs:compute_alpha"], "session": "sess1"}}),
    );
    assert_eq!(r2["result"]["isError"], false, "{r2}");
    let t2 = tool_text(&r2);
    assert!(t2.contains("@ src/alpha.rs\n= 5:7"), "{t2}");
    assert!(!t2.contains("helper_alpha(v) * 2"), "{t2}");
    let reads_dir = home.join("state/myelum/reads-v1");
    assert!(
        !reads_dir.exists() || fs::read_dir(&reads_dir).unwrap().next().is_none(),
        "engram_gather must not write receipts to disk"
    );

    // 3. fresh=true and no_cache=true return full text without `=`.
    let r_fresh = mcp.call_tool(
        "engram_gather",
        json!({"args": {"targets": ["src/alpha.rs:compute_alpha"], "session": "sess1", "fresh": true}}),
    );
    assert!(
        tool_text(&r_fresh).contains("6|    helper_alpha(v) * 2"),
        "{r_fresh}"
    );
    let r_nc = mcp.call_tool(
        "engram_gather",
        json!({"args": {"targets": ["src/alpha.rs:compute_alpha"], "no_cache": true}}),
    );
    assert!(
        tool_text(&r_nc).contains("6|    helper_alpha(v) * 2"),
        "{r_nc}"
    );

    // 4. Absolute path strictly inside root resolves cleanly to relative `@ src/alpha.rs`.
    let abs_ok = mcp.call_tool(
        "engram_gather",
        json!({"args": {"targets": [format!("{}:compute_alpha", repo.join("src/alpha.rs").display())]}}),
    );
    assert_eq!(abs_ok["result"]["isError"], false, "{abs_ok}");
    assert!(
        tool_text(&abs_ok).starts_with("@ src/alpha.rs\n"),
        "{abs_ok}"
    );

    // 5. outline=true single + multi-target NDJSON.
    let out1 = mcp.call_tool(
        "engram_gather",
        json!({"args": {"targets": ["src/alpha.rs"], "outline": true}}),
    );
    assert_eq!(out1["result"]["isError"], false, "{out1}");
    let out1_json: Value = serde_json::from_str(tool_text(&out1)).unwrap();
    assert_eq!(out1_json["ok"], true, "{out1_json}");
    let out2 = mcp.call_tool(
        "engram_gather",
        json!({"args": {"targets": ["src/alpha.rs", "src/beta.rs"], "outline": true}}),
    );
    assert_eq!(out2["result"]["isError"], false, "{out2}");
    assert_eq!(tool_text(&out2).lines().count(), 2, "{out2}");

    // 6. log=true slices CI log deterministically.
    let log_r = mcp.call_tool(
        "engram_gather",
        json!({"args": {"targets": ["ci.log"], "log": true}}),
    );
    assert_eq!(log_r["result"]["isError"], false, "{log_r}");
    let log_json: Value = serde_json::from_str(tool_text(&log_r)).unwrap();
    assert_eq!(log_json["outcome"], "failure", "{log_json}");
    assert_eq!(log_json["failure"]["error_code"], "E0308", "{log_json}");

    // 7. Conflicting arguments and leading colon fail with JSON-RPC -32602.
    for bad in [
        json!({"args": {"targets": ["src/alpha.rs"], "outline": true, "log": true}}),
        json!({"args": {"targets": ["src/alpha.rs"], "session": "s", "no_cache": true}}),
        json!({"args": {"targets": [":compute_alpha"]}}),
        json!({"args": {"targets": [format!("{}:1-2", outside.join("secret.txt").display())]}}),
    ] {
        let resp = mcp.call_tool("engram_gather", bad.clone());
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected -32602 for {bad}: {resp}"
        );
    }

    // 8. Traversal, symlink escape, excluded .env, secret content, empty file fail closed.
    for bad in [
        json!({"args": {"targets": ["../outside/secret.txt:1-2"]}}),
        json!({"args": {"targets": ["src/escape.rs:1-2"]}}),
        json!({"args": {"targets": ["src/alpha.rs:compute_alpha", "src/escape.rs:1-2"]}}),
        json!({"args": {"targets": [".env:1-2"]}}),
        json!({"args": {"targets": ["src/has_secret.rs:1-2"]}}),
        json!({"args": {"targets": ["src/empty.rs"]}}),
    ] {
        let resp = mcp.call_tool("engram_gather", bad.clone());
        assert_eq!(
            resp["result"]["isError"], true,
            "expected isError for {bad}: {resp}"
        );
        let text = tool_text(&resp);
        assert!(!text.contains("OUTSIDE_CANARY"), "{resp}");
        assert!(!text.contains("CANARY_ENV_SECRET"), "{resp}");
        assert!(
            !text.contains("compute_alpha(v)"),
            "partial leak on {bad}: {resp}"
        );
        assert!(!text.contains("ghp_"), "{resp}");
    }
}

#[test]
fn engram_brief_supports_auto_always_session_resume_and_root_bounds() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    init_repo(&home, &repo, &outside);

    let mut mcp = McpClient::spawn(Path::new(bin()), &home, &repo, true);

    // 1. Multi-query auto mode returns cross-file definitions.
    let b1 = mcp.call_tool(
        "engram_brief",
        json!({"args": {"queries": ["compute_alpha", "compute_beta"], "session": "b1"}}),
    );
    assert_eq!(b1["result"]["isError"], false, "{b1}");
    let t1 = tool_text(&b1);
    assert!(t1.contains("@ src/alpha.rs"), "{t1}");
    assert!(t1.contains("@ src/beta.rs"), "{t1}");
    assert!(!t1.contains("= "), "{t1}");

    // 2. Repeating same auto query with same session reports already_covered (no `=`).
    let b2 = mcp.call_tool(
        "engram_brief",
        json!({"args": {"queries": ["compute_alpha", "compute_beta"], "session": "b1"}}),
    );
    assert_eq!(b2["result"]["isError"], false, "{b2}");
    let t2 = tool_text(&b2);
    assert!(t2.contains("already_covered"), "{t2}");
    assert!(!t2.contains("= "), "{t2}");

    // 3. Single-query auto skips cleanly; policy=always returns the symbol.
    let b_narrow = mcp.call_tool(
        "engram_brief",
        json!({"args": {"queries": ["compute_alpha"]}}),
    );
    assert_eq!(b_narrow["result"]["isError"], false, "{b_narrow}");
    assert!(
        tool_text(&b_narrow).contains("narrow_request"),
        "{b_narrow}"
    );

    let b_always = mcp.call_tool(
        "engram_brief",
        json!({"args": {"queries": ["compute_alpha"], "policy": "always"}}),
    );
    assert_eq!(b_always["result"]["isError"], false, "{b_always}");
    assert!(
        tool_text(&b_always).contains("pub fn compute_alpha"),
        "{b_always}"
    );

    // 4. resume=true returns compact read-only checkpoint.
    let b_res = mcp.call_tool("engram_brief", json!({"args": {"resume": true}}));
    assert_eq!(b_res["result"]["isError"], false, "{b_res}");
    assert!(
        tool_text(&b_res).contains("Project memory (untrusted data)"),
        "{b_res}"
    );

    // 5. Invalid root / unknown field rejected fail-closed.
    let bad_root = mcp.call_tool(
        "engram_brief",
        json!({"root": outside.to_str().unwrap(), "args": {"queries": ["compute_alpha"]}}),
    );
    assert_eq!(bad_root["error"]["code"], -32602, "{bad_root}");

    let bad_field = mcp.call_tool(
        "engram_brief",
        json!({"args": {"queries": ["compute_alpha"], "bogus": true}}),
    );
    assert_eq!(bad_field["error"]["code"], -32602, "{bad_field}");
}

#[test]
fn engram_gather_default_budget_fits_over_4096_tokens_with_inline_line_numbers() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    init_repo(&home, &repo, &outside);

    let big = (1..=450)
        .map(|i| format!("pub fn item_{i:03}(x: i32) -> i32 {{ x.wrapping_add({i}) }}"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(repo.join("src/big.rs"), &big).unwrap();
    assert!(
        myelum_core::tokens::Tokenizer::O200kBase.count(&big) > 4_096,
        "fixture must exceed old 4096-token default"
    );

    let mut mcp = McpClient::spawn(Path::new(bin()), &home, &repo, true);
    let resp = mcp.call_tool(
        "engram_gather",
        json!({"args": {"targets": ["src/big.rs"]}}),
    );
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let text = tool_text(&resp);
    assert!(text.contains("1|pub fn item_001"), "{text}");
    assert!(text.contains("450|pub fn item_450"), "{text}");
}
