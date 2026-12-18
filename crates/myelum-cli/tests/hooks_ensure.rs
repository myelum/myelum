#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::too_many_lines,
    reason = "Integration tests for myelum ensure and hook wire contracts"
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

fn non_temp_parent() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("workspace root")
        .join("target/test-tmp-hooks");
    fs::create_dir_all(&dir).expect("create test-tmp-hooks");
    dir
}

fn non_temp_dir() -> TempDir {
    tempfile::tempdir_in(non_temp_parent()).expect("tempdir in target")
}

fn git_init(dir: &Path) {
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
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
    run_git(&["init", "-q"]);
    run_git(&["config", "user.name", "Test User"]);
    run_git(&["config", "user.email", "test@example.invalid"]);
    fs::write(dir.join("README.md"), "hello\n").expect("write readme");
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-q", "-m", "init"]);
}

fn run_ensure(
    env_home: &Path,
    data_dir: &Path,
    state_dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(bin());
    cmd.env("HOME", env_home)
        .env("ENGRAM_DATA_DIR", data_dir)
        .env("XDG_STATE_HOME", state_dir)
        .env("XDG_CACHE_HOME", env_home.join(".cache"))
        .env("DECIDE_OFFLINE", "1")
        .env_remove("ENGRAM_AUTO_INIT")
        .env_remove("MYELUM_AUTO_INIT")
        .arg("ensure")
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run myelum ensure")
}

fn run_hook_raw(
    env_home: &Path,
    cwd: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(bin());
    cmd.current_dir(cwd)
        .env("HOME", env_home)
        .env("ENGRAM_DATA_DIR", env_home.join("engram-data"))
        .env("XDG_STATE_HOME", env_home.join("state"))
        .env("XDG_DATA_HOME", env_home.join("share"))
        .env("XDG_CACHE_HOME", env_home.join("cache"))
        .env("ENGRAM_PLUGIN_DATA", env_home.join("plugin-data"))
        .env("DECIDE_OFFLINE", "1")
        .env_remove("MYELUM_GUARD")
        .env_remove("ENGRAM_GUARD")
        .env_remove("MYELUM_GUARD_MODE")
        .env_remove("MYELUM_GUARD_ON_ERROR")
        .env_remove("ENGRAM_AUTOPILOT_DISABLE")
        .env_remove("MYELUM_BRIEF_DISABLE")
        .arg("--offline")
        .arg("hook")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn hook");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    child.wait_with_output().expect("wait hook")
}

#[test]
fn ensure_disabled_bad_args_and_invalid_paths() {
    let env_dir = non_temp_dir();
    let home = env_dir.path().join("home");
    let data = env_dir.path().join("data");
    let state = env_dir.path().join("state");
    fs::create_dir_all(&home).unwrap();

    // ENGRAM_AUTO_INIT=off & MYELUM_AUTO_INIT=off
    for var in ["ENGRAM_AUTO_INIT", "MYELUM_AUTO_INIT"] {
        let out = run_ensure(&home, &data, &state, &["/tmp"], &[(var, "off")]);
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "disabled");
    }

    // Bad args -> exit 2
    let bad_flag = run_ensure(&home, &data, &state, &["--bogus"], &[]);
    assert_eq!(bad_flag.status.code(), Some(2));
    let two_paths = run_ensure(&home, &data, &state, &["/tmp", "/var/tmp"], &[]);
    assert_eq!(two_paths.status.code(), Some(2));

    // Help allowed for `myelum ensure --help` -> exit 0
    let help = run_ensure(&home, &data, &state, &["--help"], &[]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("myelum ensure"));

    // Relative path -> invalid (exit 1)
    let rel = run_ensure(&home, &data, &state, &["relative/path"], &[]);
    assert_eq!(rel.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&rel.stdout).trim(), "invalid");

    // Regular file -> invalid (exit 1)
    let file_p = env_dir.path().join("plain.txt");
    fs::write(&file_p, "x").unwrap();
    let file_out = run_ensure(&home, &data, &state, &[file_p.to_str().unwrap()], &[]);
    assert_eq!(file_out.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&file_out.stdout).trim(), "invalid");

    // Missing absolute path -> failed (exit 1)
    let missing = env_dir.path().join("does-not-exist-xyz");
    let miss_out = run_ensure(&home, &data, &state, &[missing.to_str().unwrap()], &[]);
    assert_eq!(miss_out.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&miss_out.stdout).trim(), "failed");

    // --quiet suppresses stdout while keeping exit code
    let quiet = run_ensure(&home, &data, &state, &["--quiet", "relative/path"], &[]);
    assert_eq!(quiet.status.code(), Some(1));
    assert!(quiet.stdout.is_empty());
}

#[test]
fn ensure_blocked_dirs_and_opt_outs() {
    let env_dir = non_temp_dir();
    let home = env_dir.path().join("home");
    let data = env_dir.path().join("data");
    let state = env_dir.path().join("state");
    fs::create_dir_all(&home).unwrap();

    // /tmp non-git (even with Cargo.toml) -> no_project
    let tmp_nongit = TempDir::new().unwrap();
    fs::write(
        tmp_nongit.path().join("Cargo.toml"),
        "[package]\nname=\"x\"\n",
    )
    .unwrap();
    let out = run_ensure(
        &home,
        &data,
        &state,
        &[tmp_nongit.path().to_str().unwrap()],
        &[],
    );
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "no_project");

    // /tmp git -> temp
    let tmp_git = TempDir::new().unwrap();
    git_init(tmp_git.path());
    let out = run_ensure(
        &home,
        &data,
        &state,
        &[tmp_git.path().to_str().unwrap()],
        &[],
    );
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "temp");

    // $HOME git -> home
    git_init(&home);
    let out = run_ensure(&home, &data, &state, &[home.to_str().unwrap()], &[]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "home");

    // scratch/repo -> scratch
    let scratch_repo = env_dir.path().join("scratch/demo");
    fs::create_dir_all(&scratch_repo).unwrap();
    git_init(&scratch_repo);
    let out = run_ensure(&home, &data, &state, &[scratch_repo.to_str().unwrap()], &[]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "scratch");

    // node_modules/repo -> skipped
    let nm_repo = env_dir.path().join("node_modules/pkg");
    fs::create_dir_all(&nm_repo).unwrap();
    git_init(&nm_repo);
    let out = run_ensure(&home, &data, &state, &[nm_repo.to_str().unwrap()], &[]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "skipped");

    // .engram/no-auto-init -> opted_out
    let opt1 = env_dir.path().join("repo-opt1");
    fs::create_dir_all(opt1.join(".engram")).unwrap();
    git_init(&opt1);
    fs::write(opt1.join(".engram/no-auto-init"), "").unwrap();
    let out = run_ensure(&home, &data, &state, &[opt1.to_str().unwrap()], &[]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "opted_out");

    // .myelum/no-auto-init -> opted_out
    let opt2 = env_dir.path().join("repo-opt2");
    fs::create_dir_all(opt2.join(".myelum")).unwrap();
    git_init(&opt2);
    fs::write(opt2.join(".myelum/no-auto-init"), "").unwrap();
    let out = run_ensure(&home, &data, &state, &[opt2.to_str().unwrap()], &[]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "opted_out");

    // Symlinked .engram directory -> opted_out (fail-closed O_NOFOLLOW)
    #[cfg(unix)]
    {
        let opt3 = env_dir.path().join("repo-opt3");
        let decoy = env_dir.path().join("decoy-dir");
        fs::create_dir_all(&opt3).unwrap();
        fs::create_dir_all(&decoy).unwrap();
        git_init(&opt3);
        std::os::unix::fs::symlink(&decoy, opt3.join(".engram")).unwrap();
        let out = run_ensure(&home, &data, &state, &[opt3.to_str().unwrap()], &[]);
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "opted_out");
    }
}

#[test]
fn ensure_git_init_registered_corrupt_db_busy_lock_and_multicall() {
    let env_dir = non_temp_dir();
    let home = env_dir.path().join("home");
    let data = env_dir.path().join("data");
    let state = env_dir.path().join("state");
    fs::create_dir_all(&home).unwrap();

    let repo = env_dir.path().join("alpha-repo");
    fs::create_dir_all(&repo).unwrap();
    git_init(&repo);

    // 1. First ensure --wait -> initialized (exit 0)
    let init_out = run_ensure(
        &home,
        &data,
        &state,
        &["--wait", repo.to_str().unwrap()],
        &[],
    );
    assert!(
        init_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&init_out.stdout).trim(),
        "initialized"
    );

    // 2. Second ensure -> registered (exit 0)
    let reg_out = run_ensure(&home, &data, &state, &[repo.to_str().unwrap()], &[]);
    assert!(reg_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&reg_out.stdout).trim(),
        "registered"
    );

    // 3. Multicall argv[0] == "myelum-ensure"
    #[cfg(unix)]
    {
        let link_path = env_dir.path().join("myelum-ensure");
        std::os::unix::fs::symlink(bin(), &link_path).unwrap();
        let mc_out = Command::new(&link_path)
            .env("HOME", &home)
            .env("ENGRAM_DATA_DIR", &data)
            .env("XDG_STATE_HOME", &state)
            .env("DECIDE_OFFLINE", "1")
            .arg(repo.to_str().unwrap())
            .output()
            .expect("run multicall myelum-ensure");
        assert!(mc_out.status.success());
        assert_eq!(String::from_utf8_lossy(&mc_out.stdout).trim(), "registered");

        // Multicall `myelum-ensure --help` matches original strict arg parser (exit 2)
        let mc_help = Command::new(&link_path)
            .env("HOME", &home)
            .env("ENGRAM_DATA_DIR", &data)
            .env("XDG_STATE_HOME", &state)
            .arg("--help")
            .output()
            .expect("multicall --help");
        assert_eq!(mc_help.status.code(), Some(2));
    }

    // 4. Busy lock test: hold exclusive flock on ~/.local/state/myelum/startup.lock -> busy (exit 1)
    let lock_path = home.join(".local/state/myelum/startup.lock");
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .expect("open lock");
    lock_file.try_lock().expect("acquire exclusive lock");
    let busy_out = run_ensure(&home, &data, &state, &[repo.to_str().unwrap()], &[]);
    assert_eq!(busy_out.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&busy_out.stdout).trim(), "busy");
    drop(lock_file);

    // 5. Corrupt the SQLite DB -> ensure MUST NOT report "registered", must report "failed" (exit 1)!
    let projects_dir = data.join("projects");
    let mut corrupted = false;
    for entry in fs::read_dir(&projects_dir).expect("projects dir").flatten() {
        let db = entry.path().join("engram.db");
        if db.is_file() {
            fs::write(&db, b"not-a-valid-sqlite-database-file").unwrap();
            corrupted = true;
        }
    }
    assert!(corrupted, "expected an engram.db to corrupt");
    let bad_out = run_ensure(&home, &data, &state, &[repo.to_str().unwrap()], &[]);
    assert_eq!(bad_out.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&bad_out.stdout).trim(), "failed");
}

#[test]
fn wire_contracts_all_8_hooks_malformed_oversized_and_no_secret_leak() {
    let env_dir = non_temp_dir();
    let home = env_dir.path().join("home");
    let ws = env_dir.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // Non-guard hooks emit `{}` exit 0 on valid no-op AND malformed JSON
    let non_guard_hooks: &[&[&str]] = &[
        &["antigravity", "session-start"],
        &["antigravity", "pre-invocation"],
        &["antigravity", "post-tool-use"],
        &["antigravity", "stop"],
        &["codex", "user-prompt-submit"],
        &["codex", "post-tool-use"],
    ];
    for hook in non_guard_hooks {
        for input in [b"{}" as &[u8], b"{malformed-json", b""] {
            let out = run_hook_raw(&home, &ws, hook, input, &[]);
            assert!(
                out.status.success(),
                "hook {:?} failed on {:?}",
                hook,
                String::from_utf8_lossy(input)
            );
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                "{}",
                "hook {:?} must emit {{}}",
                hook
            );
        }
    }

    // PreToolUse allow emits EMPTY stdout (AG treats `{}` on PreToolUse as DENY!)
    let ag_allow = run_hook_raw(
        &home,
        &ws,
        &["antigravity", "pre-tool-use"],
        br#"{"toolCall":{"name":"run_command","args":{"CommandLine":"ls"}}}"#,
        &[],
    );
    assert!(ag_allow.status.success());
    assert!(
        ag_allow.stdout.is_empty(),
        "AG PreToolUse allow must emit empty stdout, got: {:?}",
        String::from_utf8_lossy(&ag_allow.stdout)
    );

    let codex_allow = run_hook_raw(
        &home,
        &ws,
        &["codex", "pre-tool-use"],
        br#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#,
        &[],
    );
    assert!(codex_allow.status.success());
    assert!(codex_allow.stdout.is_empty());

    // PreToolUse malformed stdin honors MYELUM_GUARD_ON_ERROR=closed|warn|open and guard-strict
    let ag_closed = run_hook_raw(
        &home,
        &ws,
        &["antigravity", "pre-tool-use"],
        b"{not-json",
        &[("MYELUM_GUARD_ON_ERROR", "closed")],
    );
    let ag_closed_val: Value = serde_json::from_slice(&ag_closed.stdout).expect("json");
    assert_eq!(ag_closed_val["decision"], "deny");

    let ag_warn = run_hook_raw(
        &home,
        &ws,
        &["antigravity", "pre-tool-use"],
        b"{not-json",
        &[("MYELUM_GUARD_ON_ERROR", "warn")],
    );
    let ag_warn_val: Value = serde_json::from_slice(&ag_warn.stdout).expect("json");
    assert_eq!(ag_warn_val["decision"], "ask");

    let ag_open = run_hook_raw(
        &home,
        &ws,
        &["antigravity", "pre-tool-use"],
        b"{not-json",
        &[("MYELUM_GUARD_ON_ERROR", "open")],
    );
    assert!(ag_open.stdout.is_empty());

    // guard-strict sentinel forces fail-closed on malformed stdin even without MYELUM_GUARD_ON_ERROR!
    fs::create_dir_all(ws.join(".myelum")).unwrap();
    fs::write(ws.join(".myelum/guard-strict"), "").unwrap();
    let codex_strict = run_hook_raw(&home, &ws, &["codex", "pre-tool-use"], b"{not-json", &[]);
    let codex_val: Value = serde_json::from_slice(&codex_strict.stdout).expect("json");
    assert_eq!(
        codex_val["hookSpecificOutput"]["hookEventName"],
        "PreToolUse"
    );
    assert_eq!(
        codex_val["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );

    // Oversized (> 16 MiB) stdin on strict pre-tool-use fails closed!
    let huge = vec![b' '; 16 * 1024 * 1024 + 64];
    let ag_huge = run_hook_raw(&home, &ws, &["antigravity", "pre-tool-use"], &huge, &[]);
    let ag_huge_val: Value = serde_json::from_slice(&ag_huge.stdout).expect("json");
    assert_eq!(ag_huge_val["decision"], "deny");

    // Secret prompt never leaks to stderr or plugin-data/state files
    let secret = "MY_SUPER_SECRET_TOKEN_DO_NOT_LEAK_987654321";
    let secret_payload = json!({
        "hook_event_name": "UserPromptSubmit",
        "session_id": "sess-secret-test",
        "cwd": ws.to_str().unwrap(),
        "prompt": format!("check {secret}"),
    });
    let sec_out = run_hook_raw(
        &home,
        &ws,
        &["codex", "user-prompt-submit"],
        secret_payload.to_string().as_bytes(),
        &[],
    );
    assert!(sec_out.status.success());
    assert!(!String::from_utf8_lossy(&sec_out.stderr).contains(secret));
    assert!(!String::from_utf8_lossy(&sec_out.stdout).contains(secret));
}
