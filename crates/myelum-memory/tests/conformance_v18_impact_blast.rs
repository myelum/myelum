//! Conformance tests for D923 (v1.8): deterministic sub-50ms `engram impact --blast`
//! pre-flight blast-radius & gate radar.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on assertion failure"
)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime};

use serde_json::{Value, json};
use tempfile::TempDir;

fn engram_bin() -> &'static str {
    env!("CARGO_BIN_EXE_engram")
}

fn write_file(root: &Path, rel: &str, contents: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn run_cli_with_cmdlog(
    root: &Path,
    data: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    cmdlog: &str,
) -> (String, i32) {
    let mut cmd = Command::new(engram_bin());
    cmd.env("ENGRAM_DATA_DIR", data)
        .env("ENGRAM_CMDLOG", cmdlog)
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
    (String::from_utf8_lossy(&out.stdout).into_owned(), code)
}

fn run_cli(root: &Path, data: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> (String, i32) {
    run_cli_with_cmdlog(root, data, args, stdin_bytes, "off")
}

fn run_json_with_cmdlog(
    root: &Path,
    data: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    cmdlog: &str,
) -> (Value, i32) {
    let (stdout, code) = run_cli_with_cmdlog(root, data, args, stdin_bytes, cmdlog);
    let parsed: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("invalid JSON ({e}): stdout={stdout:?}");
    });
    (parsed, code)
}

fn run_json(root: &Path, data: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> (Value, i32) {
    let (stdout, code) = run_cli(root, data, args, stdin_bytes);
    let parsed: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("invalid JSON ({e}): stdout={stdout:?}");
    });
    (parsed, code)
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir)
        .args(["-c", "user.name=admin"])
        .args(["-c", "user.email=admin@example.invalid"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn snapshot_tree_mode(dir: &Path, ignore_shm_mtime: bool) -> BTreeMap<PathBuf, (u64, SystemTime)> {
    fn record_file(
        base: &Path,
        path: &Path,
        meta: &fs::Metadata,
        ignore_shm_mtime: bool,
        out: &mut BTreeMap<PathBuf, (u64, SystemTime)>,
    ) {
        let rel = path.strip_prefix(base).unwrap().to_path_buf();
        let is_shm = ignore_shm_mtime
            && rel
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("-shm"));
        let mtime = if is_shm {
            SystemTime::UNIX_EPOCH
        } else {
            meta.modified().unwrap()
        };
        out.insert(rel, (meta.len(), mtime));
    }
    fn walk(
        base: &Path,
        cur: &Path,
        ignore_shm_mtime: bool,
        out: &mut BTreeMap<PathBuf, (u64, SystemTime)>,
    ) {
        if !cur.exists() {
            return;
        }
        for entry in fs::read_dir(cur).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                walk(base, &path, ignore_shm_mtime, out);
            } else {
                record_file(base, &path, &meta, ignore_shm_mtime, out);
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(dir, dir, ignore_shm_mtime, &mut map);
    map
}

/// Snapshot tree for writable dirs (SQLite WAL readers take read-marks in writable `-shm`).
fn snapshot_tree(dir: &Path) -> BTreeMap<PathBuf, (u64, SystemTime)> {
    snapshot_tree_mode(dir, true)
}

#[cfg(unix)]
fn snapshot_tree_strict(dir: &Path) -> BTreeMap<PathBuf, (u64, SystemTime)> {
    snapshot_tree_mode(dir, false)
}

fn init_project(root: &Path, data: &Path) -> String {
    let (resp, code) = run_json(root, data, &["init"], None);
    assert_eq!(code, 0, "init failed: {resp}");
    let (status, code) = run_json(root, data, &["status"], None);
    assert_eq!(code, 0, "status failed: {status}");
    status["data"]["head"].as_str().unwrap().to_owned()
}

fn seed_memories(root: &Path, data: &Path, head: &str) {
    let changes = json!([
        {
            "type": "memory.put",
            "id": "D923",
            "kind": "decision",
            "title": "Keep compute_score deterministic",
            "text": "Keep compute_score deterministic and zero-egress.",
            "scopePaths": ["src/core.rs"]
        },
        {
            "type": "memory.put",
            "id": "INV-BLAST-1",
            "kind": "invariant",
            "title": "compute_score symbol must exist",
            "text": "compute_score must remain exported in src/core.rs",
            "scopePaths": ["src/core.rs"]
        }
    ]);
    let (resp, code) = run_json(
        root,
        data,
        &["commit", "--expect-head", head, "--message", "seed d923"],
        Some(changes.to_string().as_bytes()),
    );
    assert_eq!(code, 0, "commit failed: {resp}");
}

fn commit_coupled_history(root: &Path) {
    git(root, &["init", "-q"]);
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "initial"]);

    write_file(
        root,
        "src/core.rs",
        "pub fn compute_score(x: i32) -> i32 {\n    x + 2\n}\n\npub fn helper_rank() -> i32 {\n    compute_score(41)\n}\n",
    );
    write_file(
        root,
        "tests/core_test.rs",
        "#[test]\nfn verifies_score() {\n    let _ = radar::core::compute_score(2);\n}\n",
    );
    git(root, &["add", "src/core.rs", "tests/core_test.rs"]);
    git(root, &["commit", "-q", "-m", "couple test 1"]);

    write_file(
        root,
        "src/core.rs",
        "pub fn compute_score(x: i32) -> i32 {\n    x + 3\n}\n\npub fn helper_rank() -> i32 {\n    compute_score(41)\n}\n",
    );
    write_file(
        root,
        "src/caller.rs",
        "use crate::core::compute_score;\n\npub fn run_pipeline() -> i32 {\n    compute_score(12)\n}\n",
    );
    write_file(
        root,
        "tests/core_test.rs",
        "#[test]\nfn verifies_score() {\n    let _ = radar::core::compute_score(3);\n}\n",
    );
    git(
        root,
        &["add", "src/core.rs", "src/caller.rs", "tests/core_test.rs"],
    );
    git(root, &["commit", "-q", "-m", "couple test and caller 2"]);
}

fn build_git_fixture() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();

    write_file(
        &root,
        "Cargo.toml",
        "[package]\nname = \"radar\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&root, ".config/nextest.toml", "[profile.default]\n");
    write_file(&root, "deny.toml", "[advisories]\n");
    write_file(&root, ".engram/no-egress", "offline\n");
    write_file(&root, "wincheck.sh", "#!/bin/sh\nexit 0\n");
    write_file(
        &root,
        "src/core.rs",
        "pub fn compute_score(x: i32) -> i32 {\n    x + 1\n}\n\npub fn helper_rank() -> i32 {\n    compute_score(41)\n}\n",
    );
    write_file(
        &root,
        "src/caller.rs",
        "use crate::core::compute_score;\n\npub fn run_pipeline() -> i32 {\n    compute_score(10)\n}\n",
    );
    write_file(
        &root,
        "tests/core_test.rs",
        "#[test]\nfn verifies_score() {\n    let _ = radar::core::compute_score(1);\n}\n",
    );
    write_file(
        &root,
        "src/lib.rs",
        "pub mod caller;\npub mod core;\npub mod durable_replace_windows;\n",
    );
    write_file(
        &root,
        "src/durable_replace_windows.rs",
        "pub fn replace_win() {}\n",
    );
    write_file(
        &root,
        ".github/workflows/ci.yml",
        "name: ci\non: [push]\njobs: {}\n",
    );

    commit_coupled_history(&root);
    let head = init_project(&root, &data);
    seed_memories(&root, &data, &head);
    (tmp, root, data)
}

#[test]
fn v18_impact_default_preserves_rt4b_byte_for_byte() {
    let (_tmp, root, data) = build_git_fixture();
    let (cli_out, cli_code) = run_cli(&root, &data, &["impact", "src/core.rs", "README.md"], None);
    let req = json!({"v": 1, "op": "impact", "args": {"paths": ["src/core.rs", "README.md"]}});
    let (wire_out, wire_code) =
        run_cli(&root, &data, &["request"], Some(req.to_string().as_bytes()));
    assert_eq!(cli_code, 0, "stdout={cli_out}");
    assert_eq!(wire_code, 0, "stdout={wire_out}");
    assert_eq!(cli_out, wire_out, "RT4b byte-for-byte parity broken");
    let parsed: Value = serde_json::from_str(cli_out.trim()).unwrap();
    let item = &parsed["data"]["items"][0];
    for forbidden in [
        "lineBudget",
        "cacheStatus",
        "symbols",
        "callers",
        "coChanged",
        "memories",
        "gates",
    ] {
        assert!(
            item.get(forbidden).is_none(),
            "default impact must omit {forbidden}: {item}"
        );
    }
}

#[test]
fn v18_impact_blast_read_only_missing_cache_writes_zero_files() {
    let (_tmp, root, data) = build_git_fixture();
    let data_before = snapshot_tree(&data);
    let repo_before = snapshot_tree(&root);

    let (resp, code) = run_json(
        &root,
        &data,
        &["--read-only", "impact", "--blast", "--json", "src/core.rs"],
        None,
    );
    assert_eq!(code, 0, "resp={resp}");
    assert_eq!(resp["ok"], true);
    let item = &resp["data"]["items"][0];
    assert_eq!(item["path"], "src/core.rs");
    assert_eq!(item["cacheStatus"], "missing");
    assert_eq!(item["lineBudget"]["status"], "OK");
    assert_eq!(item["lineBudget"]["softLimit"], 450);
    assert_eq!(item["lineBudget"]["hardLimit"], 600);

    assert_eq!(
        snapshot_tree(&data),
        data_before,
        "--read-only impact --blast mutated ENGRAM_DATA_DIR"
    );
    assert_eq!(
        snapshot_tree(&root),
        repo_before,
        "--read-only impact --blast mutated repo"
    );
}

fn assert_full_radar_item(item: &Value) {
    assert_eq!(item["cacheStatus"], "fresh");
    let syms: Vec<&str> = item["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert!(syms.contains(&"compute_score"), "syms={syms:?}");
    assert!(syms.contains(&"helper_rank"), "syms={syms:?}");

    let callers = item["callers"].as_array().unwrap();
    assert!(
        callers
            .iter()
            .any(|c| c["path"] == "src/caller.rs" && c["symbol"] == "compute_score"),
        "callers={callers:?}"
    );
    assert!(
        callers.iter().any(|c| c["path"] == "tests/core_test.rs"
            && c["symbol"] == "compute_score"
            && c["isTest"] == true),
        "callers={callers:?}"
    );
    assert!(
        callers.iter().all(|c| c["path"] != "src/core.rs"),
        "self calls must be excluded: {callers:?}"
    );

    let co_changed = item["coChanged"].as_array().unwrap();
    assert!(
        co_changed
            .iter()
            .any(|c| c["path"] == "tests/core_test.rs" && c["isTest"] == true),
        "coChanged={co_changed:?}"
    );
    assert!(
        co_changed.iter().any(|c| c["path"] == "src/caller.rs"),
        "coChanged={co_changed:?}"
    );

    let mem_ids: Vec<&str> = item["memories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert!(mem_ids.contains(&"INV-BLAST-1"), "memories={mem_ids:?}");
    assert!(mem_ids.contains(&"D923"), "memories={mem_ids:?}");

    let gate_ids: Vec<&str> = item["gates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["id"].as_str().unwrap())
        .collect();
    for expected in [
        "tests",
        "cargo-fmt",
        "cargo-clippy",
        "cargo-nextest",
        "cargo-deny",
        "no-egress",
    ] {
        assert!(gate_ids.contains(&expected), "gates={gate_ids:?}");
    }
}

#[test]
fn v18_impact_blast_full_radar_symbols_callers_cochange_memories_and_latency() {
    let (_tmp, root, data) = build_git_fixture();

    let (idx, code) = run_json(&root, &data, &["index", "--all"], None);
    assert_eq!(code, 0, "index failed: {idx}");
    let data_before = snapshot_tree(&data);

    let (warm, warm_code) = run_json(
        &root,
        &data,
        &["--read-only", "impact", "--blast", "src/core.rs"],
        None,
    );
    assert_eq!(warm_code, 0, "warm={warm}");

    let t0 = Instant::now();
    let (resp, code) = run_json(
        &root,
        &data,
        &["--read-only", "impact", "--blast", "src/core.rs"],
        None,
    );
    let elapsed_ms = t0.elapsed().as_millis();
    assert_eq!(code, 0, "resp={resp}");
    assert!(
        elapsed_ms < 50,
        "impact --blast took {elapsed_ms}ms (limit 50ms)"
    );
    assert_eq!(
        snapshot_tree(&data),
        data_before,
        "--read-only impact --blast with cache must write zero files"
    );
    assert_full_radar_item(&resp["data"]["items"][0]);

    write_file(
        &root,
        "src/core.rs",
        "pub fn compute_score(x: i32) -> i32 {\n    x + 99\n}\n",
    );
    let (stale_resp, stale_code) = run_json(
        &root,
        &data,
        &["--read-only", "impact", "--blast", "src/core.rs"],
        None,
    );
    assert_eq!(stale_code, 0, "stale_resp={stale_resp}");
    assert_eq!(stale_resp["data"]["items"][0]["cacheStatus"], "stale");
}

fn seed_line_budget_files(root: &Path) {
    let big: String = (0..560)
        .map(|i| format!("pub const C_{i}: usize = {i};\n"))
        .collect();
    write_file(root, "src/big_module.rs", &big);

    let mut mixed: String = (0..300)
        .map(|i| format!("pub const P_{i}: usize = {i};\n"))
        .collect();
    mixed.push_str("#[cfg(test)]\nmod tests {\n");
    for i in 0..298 {
        mixed.push_str(&format!("    const T_{i}: usize = {i};\n"));
    }
    mixed.push_str("}\n");
    write_file(root, "src/mixed_tests.rs", &mixed);

    let mut after_tests: String = (0..250)
        .map(|i| format!("pub const B_{i}: usize = {i};\n"))
        .collect();
    after_tests.push_str(
        "#[cfg(test)]\nmod tests {\n    const S: &str = \"}}\";\n    /* }} */\n    #[test]\n    fn ok() {}\n}\n",
    );
    for i in 0..220 {
        after_tests.push_str(&format!("pub const A_{i}: usize = {i};\n"));
    }
    write_file(root, "src/after_tests.rs", &after_tests);
}

#[test]
fn v18_impact_blast_line_budget_and_path_gates() {
    let (_tmp, root, data) = build_git_fixture();
    seed_line_budget_files(&root);

    let (resp, code) = run_json(
        &root,
        &data,
        &[
            "--read-only",
            "impact",
            "--blast",
            "src/big_module.rs",
            "src/mixed_tests.rs",
            "src/after_tests.rs",
            "src/durable_replace_windows.rs",
            ".github/workflows/ci.yml",
        ],
        None,
    );
    assert_eq!(code, 0, "resp={resp}");
    let items = resp["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 5, "resp={resp}");

    // 1. big_module.rs -> advisory WATCH + file-size-watch warning (no default hard-coded blocker).
    let big_item = &items[0];
    assert_eq!(big_item["lineBudget"]["totalLines"], 560);
    assert_eq!(big_item["lineBudget"]["productLines"], 560);
    assert_eq!(big_item["lineBudget"]["headroomToHard"], 40);
    assert_eq!(big_item["lineBudget"]["status"], "WATCH");
    let big_gates = big_item["gates"].as_array().expect("big_item gates array");
    assert!(
        big_gates
            .iter()
            .any(|g| g["id"] == "file-size-watch" && g["severity"] == "warning"),
        "big_item={big_item}"
    );
    assert!(
        !big_gates
            .iter()
            .any(|g| g["severity"] == "blocker" || g["id"] == "file-size-split"),
        "big_item must not emit a default file-size blocker: {big_item}"
    );

    // 2. mixed_tests.rs -> productLines == 300, totalLines == 601, status == OK (no false blocker).
    let mixed_item = &items[1];
    assert_eq!(mixed_item["lineBudget"]["productLines"], 300);
    assert_eq!(mixed_item["lineBudget"]["totalLines"], 601);
    assert_eq!(mixed_item["lineBudget"]["status"], "OK");
    assert!(
        !mixed_item["gates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["id"] == "file-size-split" || g["id"] == "file-size-watch"),
        "mixed_item={mixed_item}"
    );

    // 3. after_tests.rs -> productLines == 470 (250 before + 220 after inline test mod), WATCH.
    let after_item = &items[2];
    assert_eq!(after_item["lineBudget"]["productLines"], 470);
    assert_eq!(after_item["lineBudget"]["status"], "WATCH");

    // 4. durable_replace_windows.rs -> wincheck gate pointing to ./wincheck.sh.
    let win_item = &items[3];
    let win_gate = win_item["gates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == "wincheck")
        .expect("wincheck gate");
    assert_eq!(win_gate["command"], "./wincheck.sh");

    // 5. .github/workflows/ci.yml -> workflow-40-sha gate.
    let wf_item = &items[4];
    assert!(
        wf_item["gates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["id"] == "workflow-40-sha"),
        "wf_item={wf_item}"
    );
    assert_scripts_wincheck_discovery(&root, &data);
}

#[test]
fn v21_impact_blast_large_external_go_and_python_files_have_no_default_blocker() {
    let (_tmp, root, data) = build_git_fixture();
    let gin_go = "func handle() {}\n".repeat(861);
    let flask_py = "def view():\n    return None\n".repeat(843);
    write_file(&root, "gin.go", &gin_go);
    write_file(&root, "src/flask/app.py", &flask_py);

    let (resp, code) = run_json(
        &root,
        &data,
        &[
            "--read-only",
            "impact",
            "--blast",
            "gin.go",
            "src/flask/app.py",
        ],
        None,
    );
    assert_eq!(code, 0, "resp={resp}");
    let items = resp["data"]["items"].as_array().expect("items array");
    assert_eq!(items.len(), 2, "resp={resp}");
    for (item, expected_lines) in [(&items[0], 861_u64), (&items[1], 1_686_u64)] {
        assert_eq!(item["lineBudget"]["totalLines"], expected_lines);
        assert_eq!(item["lineBudget"]["productLines"], expected_lines);
        assert_eq!(item["lineBudget"]["status"], "WATCH");
        let gates = item["gates"].as_array().expect("item gates array");
        assert!(
            !gates.iter().any(|g| g["severity"] == "blocker"),
            "large external file must not trigger default blocker: {item}"
        );
    }
}

fn assert_scripts_wincheck_discovery(root: &Path, data: &Path) {
    fs::remove_file(root.join("wincheck.sh")).unwrap();
    write_file(root, "scripts/wincheck.sh", "#!/bin/sh\nexit 0\n");
    let (resp2, code2) = run_json(
        root,
        data,
        &["impact", "--blast", "src/durable_replace_windows.rs"],
        None,
    );
    assert_eq!(code2, 0, "resp2={resp2}");
    let win_gate2 = resp2["data"]["items"][0]["gates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == "wincheck")
        .expect("scripts wincheck gate");
    assert_eq!(win_gate2["command"], "scripts/wincheck.sh");
}

#[cfg(unix)]
fn set_tree_modes(dir: &Path, dir_mode: u32, file_mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    if dir_mode & 0o200 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(dir_mode)).unwrap();
    }
    for entry in fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            set_tree_modes(&p, dir_mode, file_mode);
        } else {
            fs::set_permissions(&p, fs::Permissions::from_mode(file_mode)).unwrap();
        }
    }
    if dir_mode & 0o200 == 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(dir_mode)).unwrap();
    }
}

fn remove_db_sidecars(db: &Path) {
    for suffix in ["-wal", "-shm"] {
        let sc = PathBuf::from(format!("{}{suffix}", db.display()));
        if sc.exists() {
            fs::remove_file(sc).unwrap();
        }
    }
}

#[test]
fn v18_impact_blast_zero_writes_with_cmdlog_on_and_sidecars_present_or_absent() {
    let (_tmp, root, data) = build_git_fixture();
    let (idx, code) = run_json(&root, &data, &["index", "--all"], None);
    assert_eq!(code, 0, "index failed: {idx}");

    // 1. Writable dir: zero new files, zero .db/-wal/.lock/roots mutations, zero cmdlog (incl. parse errors).
    let data_before = snapshot_tree(&data);
    let (resp_def, code_def) = run_json_with_cmdlog(
        &root,
        &data,
        &["impact", "--blast", "src/core.rs"],
        None,
        "on",
    );
    assert_eq!(code_def, 0, "resp_def={resp_def}");
    let (resp_ro, code_ro) = run_json_with_cmdlog(
        &root,
        &data,
        &["--read-only", "impact", "--blast", "src/core.rs"],
        None,
        "on",
    );
    assert_eq!(code_ro, 0, "resp_ro={resp_ro}");
    let req = json!({"v": 1, "op": "impact", "args": {"paths": ["src/core.rs"], "blast": true}});
    let (resp_req, code_req) = run_json_with_cmdlog(
        &root,
        &data,
        &["request"],
        Some(req.to_string().as_bytes()),
        "on",
    );
    assert_eq!(code_req, 0, "resp_req={resp_req}");
    let (_bad, bad_code) = run_json_with_cmdlog(
        &root,
        &data,
        &["impact", "--blast", "--bogus-flag"],
        None,
        "on",
    );
    assert_ne!(bad_code, 0);
    assert!(
        !data.join("logs").exists(),
        "blast (including parse errors) must suppress ENGRAM_CMDLOG=on"
    );
    assert_eq!(
        snapshot_tree(&data),
        data_before,
        "writable dir must have zero new files or .db/-wal mutations"
    );

    #[cfg(unix)]
    assert_frozen_blast_zero_writes(&root, &data);
    assert_missing_sidecars_not_recreated(&root, &data);
}

#[cfg(unix)]
fn assert_frozen_blast_zero_writes(root: &Path, data: &Path) {
    set_tree_modes(data, 0o500, 0o400);
    let strict_before = snapshot_tree_strict(data);
    let frozen_res = run_json_with_cmdlog(
        root,
        data,
        &["impact", "--blast", "src/core.rs"],
        None,
        "on",
    );
    let strict_after = snapshot_tree_strict(data);
    set_tree_modes(data, 0o700, 0o600);
    assert_eq!(
        frozen_res.1, 0,
        "default blast on frozen data dir failed: {}",
        frozen_res.0
    );
    assert_eq!(
        strict_after, strict_before,
        "frozen data dir must have zero mtime/size mutations including -shm"
    );
}

fn assert_missing_sidecars_not_recreated(root: &Path, data: &Path) {
    // 1. Missing cache.db WAL sidecars on writable dir: degrades to stale without recreating them.
    let cache_db = find_file_named(data, "cache.db").expect("cache.db");
    remove_db_sidecars(&cache_db);
    let before_cache_absent = snapshot_tree(data);
    let (resp_nc, code_nc) = run_json_with_cmdlog(
        root,
        data,
        &["impact", "--blast", "src/core.rs"],
        None,
        "on",
    );
    assert_eq!(code_nc, 0, "resp={resp_nc}");
    assert_eq!(resp_nc["data"]["items"][0]["cacheStatus"], "stale");
    assert_eq!(resp_nc["truncated"], true);
    assert_eq!(
        snapshot_tree(data),
        before_cache_absent,
        "blast recreated missing cache.db WAL sidecars or logs"
    );

    // 2. Missing engram.db WAL sidecars on writable dir: refuses without recreating them.
    let ledger_db = find_file_named(data, "engram.db").expect("engram.db");
    remove_db_sidecars(&ledger_db);
    let before_ledger_absent = snapshot_tree(data);
    let (resp_nl, code_nl) = run_json_with_cmdlog(
        root,
        data,
        &["impact", "--blast", "src/core.rs"],
        None,
        "on",
    );
    assert_ne!(code_nl, 0, "resp={resp_nl}");
    assert_eq!(
        snapshot_tree(data),
        before_ledger_absent,
        "blast recreated missing engram.db WAL sidecars or logs"
    );
}

fn find_file_named(dir: &Path, name: &str) -> Option<PathBuf> {
    for entry in fs::read_dir(dir).ok()? {
        let p = entry.ok()?.path();
        if p.is_dir() {
            if let Some(found) = find_file_named(&p, name) {
                return Some(found);
            }
        } else if p.file_name().and_then(|n| n.to_str()) == Some(name) {
            return Some(p);
        }
    }
    None
}

#[test]
fn v18_impact_blast_validates_callers_after_edit_or_delete() {
    let (_tmp, root, data) = build_git_fixture();
    let (idx, code) = run_json(&root, &data, &["index", "--all"], None);
    assert_eq!(code, 0, "index failed: {idx}");

    // Baseline: both callers verified fresh.
    let (fresh, code) = run_json(&root, &data, &["impact", "--blast", "src/core.rs"], None);
    assert_eq!(code, 0, "fresh={fresh}");
    assert_eq!(fresh["data"]["items"][0]["cacheStatus"], "fresh");
    assert_eq!(fresh["truncated"], false);

    // Edit src/caller.rs without reindexing -> obsolete caller dropped, cacheStatus degraded to stale, truncated=true.
    write_file(
        &root,
        "src/caller.rs",
        "pub fn run_pipeline() -> i32 { 0 }\n",
    );
    let (after_edit, code) = run_json(&root, &data, &["impact", "--blast", "src/core.rs"], None);
    assert_eq!(code, 0, "after_edit={after_edit}");
    let item = &after_edit["data"]["items"][0];
    assert_eq!(item["cacheStatus"], "stale");
    assert_eq!(after_edit["truncated"], true);
    let callers = item["callers"].as_array().unwrap();
    assert!(
        callers.iter().all(|c| c["path"] != "src/caller.rs"),
        "edited caller must be excluded: {callers:?}"
    );
    assert!(
        callers.iter().any(|c| c["path"] == "tests/core_test.rs"),
        "untouched caller should still verify: {callers:?}"
    );

    // Delete tests/core_test.rs without reindexing -> deleted caller dropped, still stale + truncated.
    fs::remove_file(root.join("tests/core_test.rs")).unwrap();
    let (after_del, code) = run_json(&root, &data, &["impact", "--blast", "src/core.rs"], None);
    assert_eq!(code, 0, "after_del={after_del}");
    let item_del = &after_del["data"]["items"][0];
    assert_eq!(item_del["cacheStatus"], "stale");
    assert_eq!(after_del["truncated"], true);
    assert_eq!(item_del["callers"], json!([]));
}

#[test]
fn v18_impact_blast_cochange_utf8_spaces_rename_delete_and_shallow() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();

    write_file(
        &root,
        "Cargo.toml",
        "[package]\nname = \"u\"\nversion = \"0.1.0\"\n",
    );
    write_file(&root, "src/café.rs", "pub fn a() {}\n");
    write_file(&root, "src/ lead.rs", "pub fn b() {}\n");
    write_file(&root, "src/trail.rs ", "pub fn c() {}\n");
    write_file(&root, "src/old.rs", "pub fn d() {}\n");
    git(&root, &["init", "-q"]);
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "c1"]);

    // Couple non-ASCII + space-padded + rename + delete.
    write_file(&root, "src/café.rs", "pub fn a() -> u8 { 1 }\n");
    write_file(&root, "src/ lead.rs", "pub fn b() -> u8 { 1 }\n");
    write_file(&root, "src/trail.rs ", "pub fn c() -> u8 { 1 }\n");
    git(&root, &["mv", "src/old.rs", "src/renamed.rs"]);
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "c2"]);

    write_file(&root, "src/café.rs", "pub fn a() -> u8 { 2 }\n");
    git(&root, &["rm", "-q", "src/renamed.rs"]);
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "c3"]);

    init_project(&root, &data);
    let (resp, code) = run_json(&root, &data, &["impact", "--blast", "src/café.rs"], None);
    assert_eq!(code, 0, "resp={resp}");
    let co: Vec<&str> = resp["data"]["items"][0]["coChanged"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["path"].as_str().unwrap())
        .collect();
    assert!(co.contains(&"src/ lead.rs"), "co={co:?}");
    assert!(co.contains(&"src/trail.rs "), "co={co:?}");
    assert!(co.contains(&"src/renamed.rs"), "co={co:?}");

    // Shallow clone (--depth 1) works cleanly without errors.
    let shallow = tmp.path().join("shallow");
    let shallow_data = tmp.path().join("shallow_data");
    let url = format!("file://{}", root.display());
    git(
        tmp.path(),
        &[
            "clone",
            "--depth",
            "1",
            "-q",
            &url,
            shallow.to_str().unwrap(),
        ],
    );
    init_project(&shallow, &shallow_data);
    let (sh_resp, sh_code) = run_json(
        &shallow,
        &shallow_data,
        &["impact", "--blast", "src/café.rs"],
        None,
    );
    assert_eq!(sh_code, 0, "sh_resp={sh_resp}");
    assert_eq!(sh_resp["ok"], true);
}

#[test]
fn v18_impact_blast_self_calls_never_hide_cross_file_callers_and_overflow_marks_truncated() {
    let (_tmp, root, data) = build_git_fixture();

    // 1. Add 20 self-calls in src/core.rs (>16 fetch cap): cross-file callers MUST still appear
    //    and coverage stays complete (`truncated == false`).
    let mut self_heavy = String::from("pub fn compute_score(x: i32) -> i32 {\n    x + 1\n}\n");
    for i in 0..20 {
        self_heavy.push_str(&format!(
            "fn self_call_{i}() -> i32 {{ compute_score({i}) }}\n"
        ));
    }
    write_file(&root, "src/core.rs", &self_heavy);
    let (idx, code) = run_json(&root, &data, &["index", "--all"], None);
    assert_eq!(code, 0, "index failed: {idx}");

    let (resp, code) = run_json(&root, &data, &["impact", "--blast", "src/core.rs"], None);
    assert_eq!(code, 0, "resp={resp}");
    assert_eq!(
        resp["truncated"], false,
        "self-calls must not cause truncation: {resp}"
    );
    let item = &resp["data"]["items"][0];
    assert_eq!(item["cacheStatus"], "fresh");
    let callers = item["callers"].as_array().unwrap();
    assert!(
        callers.iter().any(|c| c["path"] == "src/caller.rs"),
        "src/caller.rs hidden by self-calls: {callers:?}"
    );
    assert!(
        callers.iter().any(|c| c["path"] == "tests/core_test.rs"),
        "tests/core_test.rs hidden by self-calls: {callers:?}"
    );

    // 2. Add 18 cross-file callers (>16 per-symbol fetch cap): MUST set `truncated == true`
    //    and still surface cross-file callers.
    for i in 0..18 {
        write_file(
            &root,
            &format!("src/xcaller_{i:02}.rs"),
            &format!("pub fn call_{i:02}() -> i32 {{ crate::core::compute_score({i}) }}\n"),
        );
    }
    let (idx2, code2) = run_json(&root, &data, &["index", "--all"], None);
    assert_eq!(code2, 0, "index 2 failed: {idx2}");
    let (resp2, code2) = run_json(&root, &data, &["impact", "--blast", "src/core.rs"], None);
    assert_eq!(code2, 0, "resp2={resp2}");
    assert_eq!(
        resp2["truncated"], true,
        ">16 cross-file callers must mark truncated: {resp2}"
    );
    assert!(
        !resp2["data"]["items"][0]["callers"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn v18_impact_blast_non_git_repo_gracefully_empty_cochanged() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("nongit");
    let data = tmp.path().join("data");
    write_file(&root, "Cargo.toml", "[package]\nname = \"plain\"\n");
    write_file(&root, "src/lib.rs", "pub fn plain() {}\n");
    init_project(&root, &data);

    let (resp, code) = run_json(
        &root,
        &data,
        &["--read-only", "impact", "--blast", "src/lib.rs"],
        None,
    );
    assert_eq!(code, 0, "resp={resp}");
    let item = &resp["data"]["items"][0];
    assert_eq!(item["coChanged"], json!([]));
    assert_eq!(item["lineBudget"]["status"], "OK");
}

#[test]
fn v18_impact_blast_symbol_scoped_callers_and_targeted_tests() {
    let (_tmp, root, data) = build_git_fixture();
    write_file(
        &root,
        "src/core.rs",
        "pub fn compute_score(x: i32) -> i32 {\n    x + 1\n}\n\n\
         pub fn other_metric(x: i32) -> i32 {\n    x * 2\n}\n\n\
         #[cfg(test)]\nmod tests {\n    use super::compute_score;\n\n\
         \x20   #[test]\n    fn inline_score_test() {\n        let _ = compute_score(5);\n    }\n}\n",
    );
    write_file(
        &root,
        "src/other_caller.rs",
        "use crate::core::other_metric;\n\npub fn use_other() -> i32 {\n    other_metric(7)\n}\n",
    );
    let (idx, idx_code) = run_json(&root, &data, &["index", "--all"], None);
    assert_eq!(idx_code, 0, "index failed: {idx}");

    let (resp, code) = run_json(
        &root,
        &data,
        &[
            "--read-only",
            "impact",
            "--blast",
            "src/core.rs:compute_score",
        ],
        None,
    );
    assert_eq!(code, 0, "resp={resp}");
    let item = &resp["data"]["items"][0];
    assert_eq!(item["path"], "src/core.rs");
    let callers = item["callers"].as_array().expect("callers");
    assert!(callers.iter().any(|c| c["path"] == "src/caller.rs"));
    assert!(callers.iter().any(|c| c["path"] == "tests/core_test.rs"));
    assert!(
        callers
            .iter()
            .any(|c| c["path"] == "src/core.rs" && c["isTest"] == true),
        "expected inline #[cfg(test)] same-file caller: {callers:?}"
    );
    assert!(
        !callers.iter().any(|c| c["path"] == "src/other_caller.rs"),
        "symbol-scoped blast must exclude other_metric callers: {callers:?}"
    );

    let targeted = item["targetedTests"].as_array().expect("targetedTests");
    assert!(
        targeted.iter().any(|t| {
            t.as_str().is_some_and(|s| {
                s.contains("cargo nextest run -p radar --test core_test -E 'test(verifies_score)'")
            })
        }),
        "expected nextest targeted command for core_test: {targeted:?}"
    );
    assert!(
        targeted.iter().any(|t| {
            t.as_str()
                .is_some_and(|s| s.contains("--lib -E 'test(inline_score_test)'"))
        }),
        "expected nextest --lib targeted command for inline_score_test: {targeted:?}"
    );
}

#[test]
fn v18_impact_blast_cfg_gates_and_colon_literal_precedence() {
    let (_tmp, root, data) = build_git_fixture();
    write_file(
        &root,
        "src/durable_replace_windows.rs",
        "#[cfg(windows)]\npub fn replace_win() -> i32 {\n    1\n}\n",
    );
    let (win_resp, win_code) = run_json(
        &root,
        &data,
        &[
            "--read-only",
            "impact",
            "--blast",
            "src/durable_replace_windows.rs",
        ],
        None,
    );
    assert_eq!(win_code, 0, "win_resp={win_resp}");
    let cfg_gates = win_resp["data"]["items"][0]["cfgGates"]
        .as_array()
        .expect("cfgGates");
    assert!(
        cfg_gates.iter().any(|g| {
            g["targetPlatform"] == "windows"
                && g["gate"].as_str().is_some_and(|s| s.contains("windows"))
                && g["activeOnHost"] == cfg!(windows)
        }),
        "expected windows cfgGate: {cfg_gates:?}"
    );

    #[cfg(unix)]
    {
        write_file(&root, "a", "pub fn foo() {}\n");
        write_file(&root, "a:foo", "literal colon file\n");
        let (lit_resp, lit_code) = run_json(
            &root,
            &data,
            &["--read-only", "impact", "--blast", "a:foo"],
            None,
        );
        assert_eq!(lit_code, 0, "lit_resp={lit_resp}");
        assert!(
            lit_resp["data"].get("items").is_none(),
            "literal colon file must not be resolved as a split item: {lit_resp}"
        );
        assert_eq!(lit_resp["data"]["unknown"], json!(["a:foo"]));
    }

    let (def_resp, def_code) =
        run_json(&root, &data, &["impact", "src/core.rs:compute_score"], None);
    assert_ne!(
        def_code, 0,
        "default impact must reject path:symbol: {def_resp}"
    );
    assert_eq!(def_resp["error"]["code"], "invalid_input");
}
