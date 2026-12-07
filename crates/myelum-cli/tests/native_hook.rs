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
