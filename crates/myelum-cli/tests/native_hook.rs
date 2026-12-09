#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines
)]
//! Integration tests for native in-process `myelum hook <event>`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

fn make_data_dir(tmp: &TempDir) -> PathBuf {
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }
    data_dir
}

fn myelum_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_myelum"))
}

fn run_myelum(cwd: &Path, data_dir: &Path, args: &[&str]) -> Output {
    Command::new(myelum_bin())
        .current_dir(cwd)
        .args(args)
        .env("ENGRAM_DATA_DIR", data_dir)
        .env("HOME", data_dir)
        .env_remove("XDG_STATE_HOME")
        .env_remove("MYELUM_OFFLINE")
        .env_remove("DECIDE_OFFLINE")
        .env_remove("ENGRAM_STORY")
        .env_remove("ENGRAM_MATCH")
        .env_remove("ENGRAM_AUTO_CHECKPOINT")
        .env_remove("ENGRAM_ROOT")
        .env_remove("OPENROUTER_API_KEY")
        .stdin(Stdio::null())
        .output()
        .expect("spawn myelum")
}

fn run_hook(
    cwd: &Path,
    data_dir: &Path,
    extra_args: &[&str],
    extra_env: &[(&str, &str)],
    stdin_bytes: &[u8],
) -> Output {
    let mut cmd = Command::new(myelum_bin());
    cmd.current_dir(cwd)
        .args(extra_args)
        .env("ENGRAM_DATA_DIR", data_dir)
        .env("HOME", data_dir)
        .env("XDG_STATE_HOME", data_dir.join("state"))
        .env_remove("MYELUM_OFFLINE")
        .env_remove("DECIDE_OFFLINE")
        .env_remove("ENGRAM_STORY")
        .env_remove("ENGRAM_MATCH")
        .env_remove("ENGRAM_AUTO_CHECKPOINT")
        .env_remove("ENGRAM_ROOT")
        .env_remove("CLAUDE_SESSION_ID")
        .env_remove("ENGRAM_SESSION")
        .env_remove("OPENROUTER_API_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn myelum hook");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    child.wait_with_output().expect("wait hook")
}

fn parse_json(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text).unwrap_or_else(|err| {
        panic!(
            "expected valid JSON stdout ({err}):\nstdout: {text}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn git(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["-c", "user.name=admin", "-c", "user.email=admin@localhost"])
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?} failed");
}

fn init_registered_repo(tmp: &TempDir, data_dir: &Path) -> PathBuf {
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    git(&repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("src/lib.rs"), "pub fn ping() -> u8 { 1 }\n").expect("write lib.rs");
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "seed"]);

    let init = run_myelum(&repo, data_dir, &["memory", "init"]);
    assert!(init.status.success());
    repo
}

#[test]
fn hook_fails_open_safely_on_malformed_stdin_and_unregistered_roots() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let unreg = tmp.path().join("unregistered");
    fs::create_dir_all(&unreg).expect("mkdir unreg");

    for event in [
        "session-start",
        "pre-tool-use",
        "post-tool-use",
        "user-prompt-submit",
        "stop",
        "stop-failure",
        "session-end",
        "match",
        "preflight",
    ] {
        // Malformed JSON stdin must exit 0 and emit `{}`.
        let bad = run_hook(
            &unreg,
            &data_dir,
            &["hook", event],
            &[("ENGRAM_STORY", "S-1")],
            b"{not valid json",
        );
        assert!(
            bad.status.success(),
            "hook {event} broke session on malformed stdin: {}",
            String::from_utf8_lossy(&bad.stderr)
        );
        assert_eq!(parse_json(&bad), json!({}), "hook {event} malformed stdin");

        // Unregistered root with valid JSON must also fail open to `{}`.
        let payload = json!({
            "session_id": "sess-unreg",
            "cwd": unreg,
            "tool_input": { "file_path": "missing.rs" }
        })
        .to_string();
        let out = run_hook(
            &unreg,
            &data_dir,
            &["hook", event],
            &[("ENGRAM_STORY", "S-1")],
            payload.as_bytes(),
        );
        assert!(
            out.status.success(),
            "hook {event} broke session on unregistered root: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(parse_json(&out), json!({}), "hook {event} unregistered");
    }
}

#[test]
fn hook_lifecycle_manages_story_lease_and_auto_checkpoint() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_registered_repo(&tmp, &data_dir);

    let epic = run_myelum(
        &repo,
        &data_dir,
        &["ticket", "new", "E1", "--kind", "epic", "--title", "Epic 1"],
    );
    assert!(
        epic.status.success(),
        "epic failed: {}",
        String::from_utf8_lossy(&epic.stdout)
    );
    let story = run_myelum(
        &repo,
        &data_dir,
        &[
            "ticket",
            "new",
            "S-HOOK",
            "--kind",
            "story",
            "--epic",
            "E1",
            "--status",
            "todo",
            "--priority",
            "1",
            "--title",
            "Native hook test",
        ],
    );
    assert!(
        story.status.success(),
        "story failed: {}",
        String::from_utf8_lossy(&story.stdout)
    );

    let env = [("ENGRAM_STORY", "S-HOOK")];
    let base_payload = json!({
        "session_id": "sess-lease-1",
        "cwd": repo,
        "model": "test-model-1"
    })
    .to_string();

    // SessionStart saves state, emits `{}`.
    let s_start = run_hook(
        &repo,
        &data_dir,
        &["hook", "session-start"],
        &env,
        base_payload.as_bytes(),
    );
    assert!(s_start.status.success());
    assert_eq!(parse_json(&s_start), json!({}));

    // UserPromptSubmit acquires the story lease.
    let ups = run_hook(
        &repo,
        &data_dir,
        &["hook", "user-prompt-submit"],
        &env,
        base_payload.as_bytes(),
    );
    assert!(ups.status.success());
    assert_eq!(parse_json(&ups), json!({}));

    let claims_active = run_myelum(&repo, &data_dir, &["memory", "claims", "--active"]);
    assert!(claims_active.status.success());
    let active_json = parse_json(&claims_active);
    let items = active_json["data"]["items"]
        .as_array()
        .expect("claims items");
    assert_eq!(items.len(), 1, "expected 1 active claim: {active_json}");
    assert_eq!(items[0]["story"], "S-HOOK");
    assert_eq!(items[0]["session"], "sess-lease-1");

    // PreToolUse, Stop, and StopFailure MUST keep the lease alive (never release on turn stop).
    for ev in ["pre-tool-use", "stop", "stop-failure"] {
        let res = run_hook(
            &repo,
            &data_dir,
            &["hook", ev],
            &env,
            base_payload.as_bytes(),
        );
        assert!(res.status.success());
        assert_eq!(parse_json(&res), json!({}));
    }
    let still_active = parse_json(&run_myelum(
        &repo,
        &data_dir,
        &["memory", "claims", "--active"],
    ));
    assert_eq!(
        still_active["data"]["items"].as_array().map(Vec::len),
        Some(1),
        "Stop/StopFailure must never release claim: {still_active}"
    );

    // Dirty the worktree so SessionEnd saves a tier-auto checkpoint AND releases the lease.
    fs::write(repo.join("src/lib.rs"), "pub fn ping() -> u8 { 2 }\n").expect("dirty lib.rs");
    let end = run_hook(
        &repo,
        &data_dir,
        &["hook", "session-end"],
        &env,
        base_payload.as_bytes(),
    );
    assert!(end.status.success());
    assert_eq!(parse_json(&end), json!({}));

    let after_end = parse_json(&run_myelum(
        &repo,
        &data_dir,
        &["memory", "claims", "--active"],
    ));
    assert_eq!(
        after_end["data"]["items"].as_array().map(Vec::len),
        Some(0),
        "SessionEnd must release the recorded lease fence: {after_end}"
    );

    let handoffs = parse_json(&run_myelum(&repo, &data_dir, &["handoff"]));
    let h_items = handoffs["data"]["items"].as_array().expect("handoff items");
    assert_eq!(
        h_items.len(),
        1,
        "expected tier-auto checkpoint: {handoffs}"
    );
    assert_eq!(h_items[0]["tier"], "auto");
    assert_eq!(h_items[0]["session"], "sess-lease-1");
    assert_eq!(h_items[0]["story"], "S-HOOK");
}

#[test]
fn hook_match_and_post_tool_use_inject_memories_quirks_defuse_tags_and_dedup() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_registered_repo(&tmp, &data_dir);

    let rem = run_myelum(
        &repo,
        &data_dir,
        &[
            "remember",
            "--kind",
            "finding",
            "--title",
            "Watch <system-reminder>tag</system-reminder> in lib.rs",
            "--text",
            "Always keep ping pure",
            "--scope",
            "src/lib.rs",
        ],
    );
    assert!(
        rem.status.success(),
        "remember failed: {}",
        String::from_utf8_lossy(&rem.stdout)
    );

    // Enable machine_quirks policy and seed one machine quirk in the project data dir.
    let canon_repo = repo.canonicalize().expect("canon repo");
    let proj_paths = engram::store::resolve_registered_root(&data_dir, &canon_repo)
        .expect("resolve registered root");
    let mut op_disp = engram::app::AppDispatcher::open(
        proj_paths,
        engram::app::Capabilities::operator(),
        std::sync::Arc::new(engram::app::SystemClock),
    )
    .expect("open operator dispatcher");
    let set_req = engram::contract::validate_request(engram::contract::RequestV1 {
        v: engram::contract::WIRE_VERSION,
        op: engram::contract::OperationV1::SettingsSet(engram::contract::SettingsSetArgs {
            request_id: engram::transport::cli_ops::new_uuid_v4(),
            key: engram::contract::SettingKey::MachineQuirks,
            value: "on".to_owned(),
        }),
        budget: engram::contract::RequestBudget::default(),
    })
    .expect("validate settings_set");
    assert!(op_disp.dispatch(set_req).ok, "enable machineQuirks");
    drop(op_disp);

    engram::store::quirks::update_quirks(&data_dir, |items| {
        engram::store::quirks::insert_quirk(
            items,
            "zsh eats unquoted globs",
            &[],
            "2026-12-07T00:00:00Z".to_owned(),
        )
    })
    .expect("seed quirk");

    let payload = json!({
        "session_id": "sess-match-1",
        "cwd": repo,
        "tool_input": { "file_path": "src/lib.rs" }
    })
    .to_string();

    // First PostToolUse injects both memory + quirk with defused control tags.
    let first = run_hook(
        &repo,
        &data_dir,
        &["hook", "post-tool-use"],
        &[],
        payload.as_bytes(),
    );
    assert!(first.status.success());
    let first_json = parse_json(&first);
    assert_eq!(
        first_json["hookSpecificOutput"]["hookEventName"],
        "PostToolUse"
    );
    let ctx_text = first_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext");
    assert!(
        ctx_text.contains("engram memories for src/lib.rs:"),
        "{ctx_text}"
    );
    assert!(
        ctx_text.contains("[quirk] Q-"),
        "quirk missing:\n{ctx_text}"
    );
    assert!(ctx_text.contains("zsh eats unquoted globs"), "{ctx_text}");
    assert!(
        !ctx_text.contains("<system-reminder>") && !ctx_text.contains("</system-reminder>"),
        "control tag was not defused:\n{ctx_text}"
    );
    assert!(ctx_text.contains("\u{2039}system-reminder>"), "{ctx_text}");

    // Second invocation in the same session is deduped via seen-state -> `{}`.
    let second = run_hook(
        &repo,
        &data_dir,
        &["hook", "match"],
        &[],
        payload.as_bytes(),
    );
    assert!(second.status.success());
    assert_eq!(parse_json(&second), json!({}));

    // Opt-out via ENGRAM_MATCH=off yields `{}` even for a fresh session.
    let fresh_payload = json!({
        "session_id": "sess-match-off",
        "cwd": repo,
        "tool_input": { "file_path": "src/lib.rs" }
    })
    .to_string();
    let opted_out = run_hook(
        &repo,
        &data_dir,
        &["hook", "match"],
        &[("ENGRAM_MATCH", "off")],
        fresh_payload.as_bytes(),
    );
    assert!(opted_out.status.success());
    assert_eq!(parse_json(&opted_out), json!({}));
}

#[test]
fn hook_preflight_enforces_fail_closed_zero_egress_under_no_egress_sentinel() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_registered_repo(&tmp, &data_dir);

    let rem = run_myelum(
        &repo,
        &data_dir,
        &[
            "remember",
            "--kind",
            "decision",
            "--title",
            "Offline invariant",
            "--text",
            "Never dial network under no-egress",
            "--pin",
        ],
    );
    assert!(rem.status.success());

    // Place `.engram/no-egress` sentinel AND point config at a dead/unreachable URL.
    fs::create_dir_all(repo.join(".engram")).expect("mkdir .engram");
    fs::write(repo.join(".engram/no-egress"), "").expect("write sentinel");
    let cfg = repo.join("myelum.toml");
    fs::write(
        &cfg,
        "[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:1/v1\"\ndecision_model = \"test-model\"\n",
    )
    .expect("write config");

    let payload = json!({
        "session_id": "sess-pf-1",
        "cwd": repo,
        "prompt": "check offline preflight"
    })
    .to_string();

    let out = run_hook(
        &repo,
        &data_dir,
        &["--config", cfg.to_str().unwrap(), "hook", "preflight"],
        &[],
        payload.as_bytes(),
    );
    assert!(out.status.success());
    let body = parse_json(&out);
    assert_eq!(body["hookSpecificOutput"]["hookEventName"], "SessionStart");
    let additional = body["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext");
    assert!(
        additional.contains("Never dial network under no-egress"),
        "expected pinned memory in offline preflight hook context:\n{additional}"
    );
    assert!(
        additional.contains("offline=true") && additional.contains("sockets_dialed=0"),
        "expected zero-egress confirmation:\n{additional}"
    );
}

fn spawn_hook_with_timeout(
    cwd: &Path,
    data_dir: &Path,
    extra_args: &[&str],
    extra_env: &[(&str, &str)],
    stdin_bytes: &[u8],
    timeout: std::time::Duration,
) -> Result<Output, String> {
    let mut cmd = Command::new(myelum_bin());
    cmd.current_dir(cwd)
        .args(extra_args)
        .env("ENGRAM_DATA_DIR", data_dir)
        .env("HOME", data_dir)
        .env("XDG_STATE_HOME", data_dir.join("state"))
        .env_remove("MYELUM_OFFLINE")
        .env_remove("DECIDE_OFFLINE")
        .env_remove("ENGRAM_STORY")
        .env_remove("ENGRAM_MATCH")
        .env_remove("ENGRAM_AUTO_CHECKPOINT")
        .env_remove("ENGRAM_ROOT")
        .env_remove("CLAUDE_SESSION_ID")
        .env_remove("ENGRAM_SESSION")
        .env_remove("OPENROUTER_API_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn myelum hook");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            return Ok(child.wait_with_output().expect("wait_with_output"));
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("hook {extra_args:?} hung past {timeout:?}"));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn seed_story(repo: &Path, data_dir: &Path, story_id: &str) {
    let epic = run_myelum(
        repo,
        data_dir,
        &["ticket", "new", "E1", "--kind", "epic", "--title", "Epic 1"],
    );
    assert!(epic.status.success());
    let story = run_myelum(
        repo,
        data_dir,
        &[
            "ticket",
            "new",
            story_id,
            "--kind",
            "story",
            "--epic",
            "E1",
            "--status",
            "todo",
            "--priority",
            "1",
            "--title",
            "Story test",
        ],
    );
    assert!(story.status.success());
}

#[test]
fn hook_session_end_finishes_within_deadline_and_checkpoints_when_close_lock_is_held() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_registered_repo(&tmp, &data_dir);
    seed_story(&repo, &data_dir, "S-LOCK");

    let env = [("ENGRAM_STORY", "S-LOCK")];
    let payload = json!({
        "session_id": "sess-close-lock",
        "cwd": repo,
        "model": "test-model"
    })
    .to_string();

    assert!(
        run_hook(
            &repo,
            &data_dir,
            &["hook", "session-start"],
            &env,
            payload.as_bytes()
        )
        .status
        .success()
    );
    assert!(
        run_hook(
            &repo,
            &data_dir,
            &["hook", "user-prompt-submit"],
            &env,
            payload.as_bytes()
        )
        .status
        .success()
    );

    // Dirty the worktree so SessionEnd also executes auto-checkpoint.
    fs::write(repo.join("src/lib.rs"), "pub fn ping() -> u8 { 9 }\n").expect("dirty lib.rs");

    // Hold LOCK_EX on `<ledger>.close.lock` while SessionEnd runs.
    let canon = repo.canonicalize().expect("canon");
    let paths = engram::store::resolve_registered_root(&data_dir, &canon).expect("paths");
    let mut close_lock_os = paths.ledger_db.as_os_str().to_os_string();
    close_lock_os.push(".close.lock");
    let close_lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(PathBuf::from(close_lock_os))
        .expect("open close.lock");
    close_lock.lock().expect("acquire close.lock");

    let started = std::time::Instant::now();
    let res = spawn_hook_with_timeout(
        &repo,
        &data_dir,
        &["hook", "session-end"],
        &env,
        payload.as_bytes(),
        std::time::Duration::from_secs(3),
    );
    let elapsed = started.elapsed();
    drop(close_lock);

    let out = res.expect("session-end must finish promptly even while close.lock is held");
    assert!(out.status.success());
    assert_eq!(parse_json(&out), json!({}));
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "session-end took too long: {elapsed:?}"
    );

    // Verify lease release and auto-checkpoint both succeeded despite close-lock contention.
    let active_claims = parse_json(&run_myelum(
        &repo,
        &data_dir,
        &["memory", "claims", "--active"],
    ));
    assert_eq!(
        active_claims["data"]["items"].as_array().map(Vec::len),
        Some(0),
        "SessionEnd must still release the lease under close-lock contention: {active_claims}"
    );
    let handoffs = parse_json(&run_myelum(&repo, &data_dir, &["handoff"]));
    let h_items = handoffs["data"]["items"].as_array().expect("handoff items");
    assert_eq!(
        h_items.len(),
        1,
        "SessionEnd must still save auto-checkpoint under close-lock contention: {handoffs}"
    );
    assert_eq!(h_items[0]["tier"], "auto");
}

#[test]
fn hook_lease_isolates_distinct_roots_and_colon_delimiter_boundaries() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);

    // 1. Two distinct repos with identical (session_id, story) MUST NOT share lease state.
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    for repo in [&repo_a, &repo_b] {
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        git(repo, &["init", "-q", "-b", "main"]);
        fs::write(repo.join("src/lib.rs"), "pub fn ping() -> u8 { 1 }\n").expect("write");
        git(repo, &["add", "."]);
        git(repo, &["commit", "-q", "-m", "seed"]);
        assert!(
            run_myelum(repo, &data_dir, &["memory", "init"])
                .status
                .success()
        );
        seed_story(repo, &data_dir, "S-SHARED");
    }

    let env = [("ENGRAM_STORY", "S-SHARED")];
    let pay_a = json!({"session_id": "same-sess", "cwd": repo_a}).to_string();
    let pay_b = json!({"session_id": "same-sess", "cwd": repo_b}).to_string();

    assert!(
        run_hook(
            &repo_a,
            &data_dir,
            &["hook", "user-prompt-submit"],
            &env,
            pay_a.as_bytes()
        )
        .status
        .success()
    );
    assert!(
        run_hook(
            &repo_b,
            &data_dir,
            &["hook", "user-prompt-submit"],
            &env,
            pay_b.as_bytes()
        )
        .status
        .success()
    );

    // Ending session in repo_b MUST NOT release repo_a's lease or overwrite repo_a's state.
    assert!(
        run_hook(
            &repo_b,
            &data_dir,
            &["hook", "session-end"],
            &env,
            pay_b.as_bytes()
        )
        .status
        .success()
    );

    let claims_a = parse_json(&run_myelum(
        &repo_a,
        &data_dir,
        &["memory", "claims", "--active"],
    ));
    let claims_b = parse_json(&run_myelum(
        &repo_b,
        &data_dir,
        &["memory", "claims", "--active"],
    ));
    assert_eq!(
        claims_a["data"]["items"].as_array().map(Vec::len),
        Some(1),
        "repo_a lease must stay active when repo_b ends: {claims_a}"
    );
    assert_eq!(
        claims_b["data"]["items"].as_array().map(Vec::len),
        Some(0),
        "repo_b lease must be released: {claims_b}"
    );

    // 2. Session/story delimiter collision: ("s:t", "u") vs ("s", "t:u") MUST stay distinct.
    let story_u = run_myelum(
        &repo_a,
        &data_dir,
        &[
            "ticket",
            "new",
            "U-1",
            "--kind",
            "story",
            "--epic",
            "E1",
            "--status",
            "todo",
            "--priority",
            "1",
            "--title",
            "Story U",
        ],
    );
    assert!(story_u.status.success());
    let story_tu = run_myelum(
        &repo_a,
        &data_dir,
        &[
            "ticket",
            "new",
            "T:U-1",
            "--kind",
            "story",
            "--epic",
            "E1",
            "--status",
            "todo",
            "--priority",
            "1",
            "--title",
            "Story TU",
        ],
    );
    // Note: even if story IDs forbid ':', state key creation in SessionStart must not collide!
    let _ = story_tu;
    let p1 = json!({"session_id": "s:T", "cwd": repo_a, "model": "model-one"}).to_string();
    let p2 = json!({"session_id": "s", "cwd": repo_a, "model": "model-two"}).to_string();
    assert!(
        run_hook(
            &repo_a,
            &data_dir,
            &["hook", "session-start"],
            &[("ENGRAM_STORY", "U-1")],
            p1.as_bytes()
        )
        .status
        .success()
    );
    assert!(
        run_hook(
            &repo_a,
            &data_dir,
            &["hook", "session-start"],
            &[("ENGRAM_STORY", "T:U-1")],
            p2.as_bytes()
        )
        .status
        .success()
    );
    let state_dir = data_dir.join("adapter-state");
    let json_files: Vec<_> = fs::read_dir(&state_dir)
        .expect("read adapter-state")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    // Expect 3 live JSON files: repo_a/same-sess/S-SHARED + ("s:T","U-1") + ("s","T:U-1").
    assert!(
        json_files.len() >= 3,
        "expected distinct state files for ('s:T','U-1') and ('s','T:U-1'), found {}",
        json_files.len()
    );
}

#[cfg(feature = "reflex")]
#[test]
fn hook_preflight_detects_nested_target_no_egress_sentinel_from_external_cwd() {
    use std::io::Read as _;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_registered_repo(&tmp, &data_dir);
    let outside_cwd = tmp.path().join("outside");
    fs::create_dir_all(&outside_cwd).expect("mkdir outside");

    // Seed a non-pinned candidate memory so reflex would actually dial if online.
    let rem = run_myelum(
        &repo,
        &data_dir,
        &[
            "remember",
            "--kind",
            "finding",
            "--title",
            "Nested secret invariant",
            "--text",
            "Must stay strictly offline when nested target has no-egress sentinel",
        ],
    );
    assert!(rem.status.success());

    // Place `.engram/no-egress` ONLY inside nested `repo/restricted/`, NOT at repo root or outside_cwd.
    let restricted = repo.join("restricted");
    fs::create_dir_all(restricted.join(".engram")).expect("mkdir restricted/.engram");
    fs::write(restricted.join(".engram/no-egress"), "").expect("write nested sentinel");
    fs::write(restricted.join("secret.rs"), "pub fn secret() {}\n").expect("write secret.rs");

    // Bind a local 127.0.0.1 mock HTTP server to detect ANY accidental outbound dial.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1");
    let port = listener.local_addr().expect("local_addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let srv = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    let body = r#"{"choices":[{"message":{"content":"{}"}}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let cfg = tmp.path().join("myelum.toml");
    fs::write(
        &cfg,
        format!(
            "[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\ndecision_model = \"test-model\"\ntimeout_ms = 1000\n"
        ),
    )
    .expect("write config");

    // Run from `outside_cwd` while payload sets `cwd` to `repo` and relative `file_path` inside `restricted/`.
    let payload = json!({
        "session_id": "sess-nested-sentinel",
        "cwd": repo,
        "tool_input": { "file_path": "restricted/secret.rs" },
        "prompt": "inspect restricted secret"
    })
    .to_string();

    let out = run_hook(
        &outside_cwd,
        &data_dir,
        &["--config", cfg.to_str().unwrap(), "hook", "preflight"],
        &[("OPENROUTER_API_KEY", "sk-test-local-mock")],
        payload.as_bytes(),
    );
    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();

    assert!(out.status.success());
    let body = parse_json(&out);
    let additional = body["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "hook preflight MUST NOT dial network when nested target has .engram/no-egress:\n{additional}"
    );
    assert!(
        additional.contains("offline=true") && additional.contains("sockets_dialed=0"),
        "expected offline=true and sockets_dialed=0:\n{additional}"
    );
}

#[test]
fn hook_session_end_preserves_lease_state_file_on_busy_release_failure() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_registered_repo(&tmp, &data_dir);
    seed_story(&repo, &data_dir, "S-BUSY");

    let env = [("ENGRAM_STORY", "S-BUSY")];
    let payload = json!({
        "session_id": "sess-busy-preserve",
        "cwd": repo,
        "model": "test-model"
    })
    .to_string();

    assert!(
        run_hook(
            &repo,
            &data_dir,
            &["hook", "session-start"],
            &env,
            payload.as_bytes()
        )
        .status
        .success()
    );
    assert!(
        run_hook(
            &repo,
            &data_dir,
            &["hook", "user-prompt-submit"],
            &env,
            payload.as_bytes()
        )
        .status
        .success()
    );

    let state_dir = data_dir.join("adapter-state");
    let state_files: Vec<PathBuf> = fs::read_dir(&state_dir)
        .expect("read adapter-state")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    assert_eq!(state_files.len(), 1, "expected 1 lease state file");
    let state_file = state_files[0].clone();
    let before_state: Value =
        serde_json::from_slice(&fs::read(&state_file).expect("read state")).expect("parse state");
    assert!(
        !before_state["claimId"].as_str().unwrap_or("").is_empty(),
        "claimId must be recorded before session-end: {before_state}"
    );

    // Hold exclusive maintenance lock so release fails due to busy contention.
    let canon = repo.canonicalize().expect("canon");
    let paths = engram::store::resolve_registered_root(&data_dir, &canon).expect("paths");
    let maint_lock =
        engram::store::MaintenanceLockGuard::acquire_exclusive(&paths.maintenance_lock)
            .expect("acquire exclusive maintenance lock");

    let started = std::time::Instant::now();
    let res = spawn_hook_with_timeout(
        &repo,
        &data_dir,
        &["hook", "session-end"],
        &env,
        payload.as_bytes(),
        std::time::Duration::from_secs(3),
    );
    let elapsed = started.elapsed();
    let out = res.expect("session-end must complete within timeout under maintenance contention");
    assert!(out.status.success());
    assert_eq!(parse_json(&out), json!({}));
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "session-end took too long under busy contention: {elapsed:?}"
    );

    // Lease state file MUST be preserved while the claim remains active.
    assert!(
        state_file.exists(),
        "session-end MUST preserve lease state file when release fails due to busy/timeout contention"
    );
    let preserved: Value =
        serde_json::from_slice(&fs::read(&state_file).expect("read preserved")).expect("json");
    assert_eq!(preserved["claimId"], before_state["claimId"]);
    assert_eq!(preserved["run"], before_state["run"]);

    drop(maint_lock);

    // Claim must still be active in the ledger before retry.
    let active_before_retry = parse_json(&run_myelum(
        &repo,
        &data_dir,
        &["memory", "claims", "--active"],
    ));
    assert_eq!(
        active_before_retry["data"]["items"]
            .as_array()
            .map(Vec::len),
        Some(1),
        "claim should still be active after failed session-end release: {active_before_retry}"
    );

    // Once contention clears, a retry of session-end uses the preserved state to release and clean up.
    let retry = run_hook(
        &repo,
        &data_dir,
        &["hook", "session-end"],
        &env,
        payload.as_bytes(),
    );
    assert!(retry.status.success());
    assert!(
        !state_file.exists(),
        "state file should be deleted once release actually succeeds"
    );
    let active_after_retry = parse_json(&run_myelum(
        &repo,
        &data_dir,
        &["memory", "claims", "--active"],
    ));
    assert_eq!(
        active_after_retry["data"]["items"].as_array().map(Vec::len),
        Some(0),
        "claim must be released on retry: {active_after_retry}"
    );
}

#[cfg(feature = "reflex")]
#[test]
fn hook_preflight_screens_secret_prompt_and_file_path_before_outbound_http() {
    use std::io::Read as _;
    use std::net::TcpListener;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_registered_repo(&tmp, &data_dir);
    assert!(
        run_myelum(
            &repo,
            &data_dir,
            &[
                "remember",
                "--kind",
                "finding",
                "--title",
                "Secret screening candidate",
                "--text",
                "Non-pinned candidate ensures reflex would dial when online",
            ],
        )
        .status
        .success()
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1");
    let port = listener.local_addr().expect("local_addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let seen_bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (hits_srv, bodies_srv, stop_srv) = (
        Arc::clone(&hits),
        Arc::clone(&seen_bodies),
        Arc::clone(&stop),
    );
    let srv = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            if let Ok(mut guard) = bodies_srv.lock() {
                guard.push(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
            let body = r#"{"choices":[{"message":{"content":"{}"}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let cfg = tmp.path().join("myelum.toml");
    fs::write(
        &cfg,
        format!(
            "[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\ndecision_model = \"test-model\"\ntimeout_ms = 1000\n"
        ),
    )
    .expect("write config");

    let secret = "ghp_0123456789abcdef0123456789abcdef0123";
    // Case 1: Secret in prompt must not dial reflex.
    let prompt_payload = json!({
        "session_id": "sess-secret-prompt",
        "cwd": repo,
        "prompt": format!("debug token {secret} in auth"),
    })
    .to_string();
    let out1 = run_hook(
        &repo,
        &data_dir,
        &["--config", cfg.to_str().unwrap(), "hook", "preflight"],
        &[("OPENROUTER_API_KEY", "sk-test-local-mock")],
        prompt_payload.as_bytes(),
    );
    assert!(out1.status.success());

    // Case 2: Secret in file_path must not dial reflex.
    let path_payload = json!({
        "session_id": "sess-secret-path",
        "cwd": repo,
        "tool_input": { "file_path": format!("src/{secret}.rs") },
        "prompt": "review auth module",
    })
    .to_string();
    let out2 = run_hook(
        &repo,
        &data_dir,
        &["--config", cfg.to_str().unwrap(), "hook", "preflight"],
        &[("OPENROUTER_API_KEY", "sk-test-local-mock")],
        path_payload.as_bytes(),
    );
    assert!(out2.status.success());

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();

    let all_bodies = seen_bodies.lock().expect("bodies").join("\n");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "hook preflight MUST NOT dial reflex when prompt or file_path contains a secret; bodies:\n{all_bodies}"
    );
    assert!(
        !all_bodies.contains(secret),
        "secret leaked over HTTP:\n{all_bodies}"
    );
}

#[cfg(feature = "reflex")]
#[test]
fn hook_preflight_loads_target_repo_config_and_trust_from_external_cwd() {
    use std::io::Read as _;
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let outside_cwd = tmp.path().join("outside");
    fs::create_dir_all(&outside_cwd).expect("mkdir outside");

    // Bind a local mock server; user-level ~/.config/myelum/config.toml enables online reflex!
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1");
    let port = listener.local_addr().expect("local_addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (hits_srv, stop_srv) = (Arc::clone(&hits), Arc::clone(&stop));
    let srv = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let body = r#"{"choices":[{"message":{"content":"{}"}}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // User config enables online reflex pointing at local mock server.
    let user_cfg_dir = data_dir.join(".config/myelum");
    fs::create_dir_all(&user_cfg_dir).expect("mkdir user config");
    fs::write(
        user_cfg_dir.join("config.toml"),
        format!(
            "offline = false\n[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\ndecision_model = \"test-model\"\ntimeout_ms = 1000\n"
        ),
    )
    .expect("write user config");

    // Prepare target repo with non-pinned memory so reflex would dial unless blocked by repo config.
    let repo = init_registered_repo(&tmp, &data_dir);
    assert!(
        run_myelum(
            &repo,
            &data_dir,
            &[
                "remember",
                "--kind",
                "finding",
                "--title",
                "Repo policy candidate",
                "--text",
                "Target repo myelum.toml must be honored from any external CWD",
            ],
        )
        .status
        .success()
    );

    let payload = json!({
        "session_id": "sess-target-cfg",
        "cwd": repo,
        "prompt": "check target repo config enforcement",
    })
    .to_string();

    // 1. Target repo sets `offline = true`.
    fs::write(repo.join("myelum.toml"), "offline = true\n").expect("write offline repo toml");
    let out_off = run_hook(
        &outside_cwd,
        &data_dir,
        &["hook", "preflight"],
        &[("OPENROUTER_API_KEY", "sk-test-local-mock")],
        payload.as_bytes(),
    );
    assert!(out_off.status.success());
    let ctx_off = parse_json(&out_off)["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext")
        .to_owned();
    assert!(
        ctx_off.contains("offline=true") && ctx_off.contains("sockets_dialed=0"),
        "target repo offline=true was ignored from external CWD:\n{ctx_off}"
    );

    // 2. Target repo sets `[reflex] enabled = false`.
    fs::write(repo.join("myelum.toml"), "[reflex]\nenabled = false\n")
        .expect("write reflex disabled repo toml");
    let out_dis = run_hook(
        &outside_cwd,
        &data_dir,
        &["hook", "preflight"],
        &[("OPENROUTER_API_KEY", "sk-test-local-mock")],
        payload.as_bytes(),
    );
    assert!(out_dis.status.success());
    let ctx_dis = parse_json(&out_dis)["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext")
        .to_owned();
    assert!(
        ctx_dis.contains("offline=true") && ctx_dis.contains("sockets_dialed=0"),
        "target repo reflex.enabled=false was ignored from external CWD:\n{ctx_dis}"
    );

    // 3. Target repo sets UNTRUSTED sensitive `base_url`: must fail closed with 0 sockets dialed!
    fs::write(
        repo.join("myelum.toml"),
        format!(
            "[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\n"
        ),
    )
    .expect("write untrusted repo toml");
    let out_untrusted = run_hook(
        &outside_cwd,
        &data_dir,
        &["hook", "preflight"],
        &[("OPENROUTER_API_KEY", "sk-test-local-mock")],
        payload.as_bytes(),
    );
    assert!(out_untrusted.status.success());
    let ctx_untrusted = parse_json(&out_untrusted)["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext")
        .to_owned();
    assert!(
        ctx_untrusted.contains("offline=true") && ctx_untrusted.contains("sockets_dialed=0"),
        "untrusted target repo myelum.toml MUST fail closed on egress:\n{ctx_untrusted}"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "hook preflight dialed network despite target repo myelum.toml policy"
    );
}
