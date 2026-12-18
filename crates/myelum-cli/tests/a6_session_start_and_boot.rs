#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "Integration tests for A6 SessionStart early-exit, env scrubbing, and in-process rerank-engram boot loading"
)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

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
        .join("target/test-tmp-a6");
    fs::create_dir_all(&dir).expect("create test-tmp-a6");
    tempfile::tempdir_in(&dir).expect("tempdir")
}

fn git_init_with_files(repo: &Path, files: &[(&str, &str)]) {
    fs::create_dir_all(repo).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "admin"]);
    git(&["config", "user.email", "admin@localhost"]);
    for (rel, body) in files {
        let p = repo.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
    }
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "init"]);
}

fn run_cli(home: &Path, cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.current_dir(cwd)
        .env("HOME", home)
        .env("ENGRAM_DATA_DIR", home.join("engram-data"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_DATA_HOME", home.join("share"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("PLUGIN_DATA", home.join("plugin-data"))
        .env("DECIDE_OFFLINE", "1")
        .arg("--offline")
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run myelum cli")
}

fn run_session_start(home: &Path, repo: &Path, conv_id: &str, extra_env: &[(&str, &str)]) -> Value {
    let payload = json!({
        "cwd": repo.to_string_lossy(),
        "conversationId": conv_id,
    });
    let mut cmd = Command::new(bin());
    cmd.current_dir(repo)
        .env("HOME", home)
        .env("ENGRAM_DATA_DIR", home.join("engram-data"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_DATA_HOME", home.join("share"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("PLUGIN_DATA", home.join("plugin-data"))
        .env("DECIDE_OFFLINE", "1")
        .env_remove("ENGRAM_AUTOPILOT_DISABLE")
        .env_remove("ENGRAM_RERANK_DISABLE")
        .args(["--offline", "hook", "antigravity", "session-start"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn session-start");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.to_string().as_bytes())
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert!(
        out.status.success(),
        "session-start failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON stdout")
}

fn remember(home: &Path, repo: &Path, id: &str, title: &str, body: &str) {
    let ensure = run_cli(
        home,
        repo,
        &["ensure", "--wait", repo.to_str().unwrap()],
        &[],
    );
    assert!(
        ensure.status.success(),
        "ensure failed: {}",
        String::from_utf8_lossy(&ensure.stderr)
    );
    let out = run_cli(
        home,
        repo,
        &[
            "memory",
            "--root",
            repo.to_str().unwrap(),
            "remember",
            "--kind",
            "decision",
            "--id",
            id,
            "--title",
            title,
            "--text",
            body,
            "--message",
            title,
        ],
        &[],
    );
    assert!(
        out.status.success(),
        "remember failed: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn session_start_early_exit_skips_git_when_untagged() {
    let tmp = non_temp_dir();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let marker = tmp.path().join("fsmonitor-hit");
    fs::create_dir_all(&home).unwrap();
    git_init_with_files(
        &repo,
        &[("alpha.rs", "fn a() {}\n"), ("beta.rs", "fn b() {}\n")],
    );

    remember(
        &home,
        &repo,
        "DEC-UNTAGGED",
        "Plain decision",
        "Plain untagged decision without project scope.",
    );
    fs::write(repo.join("alpha.rs"), "fn a() { let x = 1; }\n").unwrap();
    let fsmon = format!("'core.fsmonitor=touch {}'", marker.display());
    let s1 = run_session_start(
        &home,
        &repo,
        "conv-untagged-1",
        &[
            ("ENGRAM_RERANK_DISABLE", "1"),
            ("GIT_CONFIG_PARAMETERS", &fsmon),
            ("GIT_OBJECT_DIRECTORY", "/nonexistent-git-objects"),
        ],
    );
    let msg1 = s1["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("systemMessage");
    assert!(msg1.contains("DEC-UNTAGGED"), "msg1={msg1}");
    assert!(!marker.exists(), "GIT_CONFIG_PARAMETERS must never execute");
    let cache_dir = home.join("plugin-data/state/git-dirty-cache");
    assert!(
        !cache_dir.exists(),
        "early-exit must avoid git_dirty_context when no project-tagged unpinned memories exist"
    );
}

#[test]
fn session_start_respects_project_tags_and_caches_identically() {
    let tmp = non_temp_dir();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let marker = tmp.path().join("fsmonitor-hit");
    fs::create_dir_all(&home).unwrap();
    git_init_with_files(
        &repo,
        &[("alpha.rs", "fn a() {}\n"), ("beta.rs", "fn b() {}\n")],
    );
    remember(
        &home,
        &repo,
        "DEC-ALPHA",
        "Alpha note",
        "Alpha subsystem detail. [tags: alpha]",
    );
    remember(
        &home,
        &repo,
        "DEC-BETA",
        "Beta note",
        "Beta subsystem detail. [tags: beta]",
    );
    fs::write(repo.join("alpha.rs"), "fn a() { let x = 1; }\n").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(130));
    let fsmon = format!("'core.fsmonitor=touch {}'", marker.display());
    let s2 = run_session_start(
        &home,
        &repo,
        "conv-tagged-1",
        &[
            ("ENGRAM_RERANK_DISABLE", "1"),
            ("GIT_CONFIG_PARAMETERS", &fsmon),
        ],
    );
    let msg2 = s2["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("systemMessage");
    assert!(
        msg2.contains("DEC-ALPHA"),
        "dirty alpha.rs should match DEC-ALPHA: {msg2}"
    );
    assert!(
        !msg2.contains("DEC-BETA"),
        "unrelated DEC-BETA should be dropped: {msg2}"
    );
    assert!(!marker.exists(), "GIT_CONFIG_PARAMETERS must never execute");
    let cache_dir = home.join("plugin-data/state/git-dirty-cache");
    assert!(
        cache_dir.exists(),
        "focus-sensitive repo should populate git-dirty-cache"
    );

    let s3 = run_session_start(
        &home,
        &repo,
        "conv-tagged-1",
        &[("ENGRAM_RERANK_DISABLE", "1")],
    );
    assert_eq!(s2, s3, "cached SessionStart must be byte-identical");
}

#[cfg(feature = "reflex")]
#[test]
fn rerank_engram_loads_boot_in_process_matching_memory_boot() {
    let tmp = non_temp_dir();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    git_init_with_files(&repo, &[("src/lib.rs", "pub fn ok() {}\n")]);
    remember(
        &home,
        &repo,
        "DEC-BOOT1",
        "Boot parity",
        "Verify in-process BootLoader matches myelum memory boot.",
    );

    let mem_out = run_cli(
        &home,
        &repo,
        &[
            "memory",
            "--root",
            repo.to_str().unwrap(),
            "--read-only",
            "boot",
            "--max-tokens",
            "4096",
        ],
        &[],
    );
    assert!(
        mem_out.status.success(),
        "memory boot failed: {}",
        String::from_utf8_lossy(&mem_out.stderr)
    );
    let mem_json: Value = serde_json::from_slice(&mem_out.stdout).expect("mem boot json");

    let rr_out = run_cli(
        &home,
        &repo,
        &[
            "rerank-engram",
            "--root",
            repo.to_str().unwrap(),
            "--task",
            "Boot parity check",
            "--max-tokens",
            "4096",
            "--local",
            "--packet-only",
            "--no-cache",
        ],
        &[],
    );
    assert!(
        rr_out.status.success(),
        "rerank-engram failed: {}\n{}",
        String::from_utf8_lossy(&rr_out.stdout),
        String::from_utf8_lossy(&rr_out.stderr)
    );
    let rr_json: Value = serde_json::from_slice(&rr_out.stdout).expect("rerank packet json");
    assert_eq!(rr_json["data"]["hot"], mem_json["data"]["hot"]);
}

fn run_ag_hook_json(home: &Path, cwd: &Path, event: &str, payload: &Value, off: bool) -> Value {
    let mut cmd = Command::new(bin());
    cmd.current_dir(cwd)
        .env("HOME", home)
        .env("ENGRAM_DATA_DIR", home.join("engram-data"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_DATA_HOME", home.join("share"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("PLUGIN_DATA", home.join("plugin-data"))
        .env("DECIDE_OFFLINE", "1")
        .env_remove("ENGRAM_READ_NUDGE")
        .args(["--offline", "hook", "antigravity", event])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if off {
        cmd.env("ENGRAM_READ_NUDGE", "off");
    }
    let mut child = cmd.spawn().expect("spawn hook");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.to_string().as_bytes())
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert!(out.status.success());
    serde_json::from_slice(&out.stdout).expect("json")
}

#[test]
fn ag_read_nudge_fires_once_and_respects_disable_env() {
    let tmp = non_temp_dir();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let read_ev = |id: &str| {
        json!({
            "conversationId": id,
            "toolCall": { "name": "read_file", "args": { "Path": "/tmp/x.rs" } }
        })
    };
    let pre_ev = |id: &str| json!({ "conversationId": id, "workspacePaths": [] });

    for _ in 0..3 {
        run_ag_hook_json(&home, &repo, "post-tool-use", &read_ev("nudge-on"), false);
    }
    let out1 = run_ag_hook_json(&home, &repo, "pre-invocation", &pre_ev("nudge-on"), false);
    let txt = out1.to_string();
    assert!(
        txt.contains("myelum --offline gather --batch"),
        "expected read nudge: {txt}"
    );
    run_ag_hook_json(&home, &repo, "post-tool-use", &read_ev("nudge-on"), false);
    let out2 = run_ag_hook_json(&home, &repo, "pre-invocation", &pre_ev("nudge-on"), false);
    assert!(!out2.to_string().contains("Read tip:"), "must fire once");

    for _ in 0..3 {
        run_ag_hook_json(&home, &repo, "post-tool-use", &read_ev("nudge-off"), true);
    }
    let out_off = run_ag_hook_json(&home, &repo, "pre-invocation", &pre_ev("nudge-off"), true);
    assert!(
        !out_off.to_string().contains("Read tip:"),
        "off must stay silent"
    );
}
