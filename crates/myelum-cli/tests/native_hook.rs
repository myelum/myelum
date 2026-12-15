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

#[cfg(feature = "reflex")]
mod common;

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
fn hook_lifecycle_fail_open_and_session_end_auto_checkpoint() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_registered_repo(&tmp, &data_dir);

    let env = [("ENGRAM_STORY", "S-HOOK")];
    let base_payload = json!({
        "session_id": "sess-lease-1",
        "cwd": repo,
        "model": "test-model-1"
    })
    .to_string();

    // Non-matching lifecycle hooks stay recognized and fail open to `{}`.
    for ev in [
        "session-start",
        "user-prompt-submit",
        "pre-tool-use",
        "stop",
        "stop-failure",
    ] {
        let res = run_hook(
            &repo,
            &data_dir,
            &["hook", ev],
            &env,
            base_payload.as_bytes(),
        );
        assert!(res.status.success(), "hook {ev} failed");
        assert_eq!(parse_json(&res), json!({}), "hook {ev} output");
    }

    // Dirty the worktree so SessionEnd saves a tier-auto checkpoint.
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

    let payload = json!({
        "session_id": "sess-match-1",
        "cwd": repo,
        "tool_input": { "file_path": "src/lib.rs" }
    })
    .to_string();

    // First PostToolUse injects matching memory with defused control tags.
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
        &[
            "--config",
            cfg.to_str().expect("utf8 cfg"),
            "--reflex=local",
            "hook",
            "preflight",
        ],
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

#[test]
fn hook_session_end_finishes_within_deadline_and_checkpoints_when_close_lock_is_held() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_registered_repo(&tmp, &data_dir);

    let env = [("ENGRAM_STORY", "S-LOCK")];
    let payload = json!({
        "session_id": "sess-close-lock",
        "cwd": repo,
        "model": "test-model"
    })
    .to_string();

    // Dirty the worktree so SessionEnd executes auto-checkpoint.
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

    // Verify auto-checkpoint succeeded despite close-lock contention.
    let handoffs = parse_json(&run_myelum(&repo, &data_dir, &["handoff"]));
    let h_items = handoffs["data"]["items"].as_array().expect("handoff items");
    assert_eq!(
        h_items.len(),
        1,
        "SessionEnd must still save auto-checkpoint under close-lock contention: {handoffs}"
    );
    assert_eq!(h_items[0]["tier"], "auto");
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
        &[
            "--config",
            cfg.to_str().expect("utf8 cfg"),
            "--reflex=local",
            "hook",
            "preflight",
        ],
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

#[cfg(feature = "reflex")]
#[test]
fn hook_preflight_screens_secret_prompt_and_file_path_before_outbound_http() {
    use std::io::BufReader;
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
            stream.set_nonblocking(false).expect("blocking stream");
            let timeout = Some(std::time::Duration::from_secs(2));
            stream.set_read_timeout(timeout).expect("read timeout");
            stream.set_write_timeout(timeout).expect("write timeout");
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut request = BufReader::new(&mut stream);
            let req = common::read_http_request(&mut request);
            bodies_srv.lock().expect("bodies").push(req.raw_lossy());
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
        &[
            "--config",
            cfg.to_str().expect("utf8 cfg"),
            "--reflex=local",
            "hook",
            "preflight",
        ],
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
        &[
            "--config",
            cfg.to_str().expect("utf8 cfg"),
            "--reflex=local",
            "hook",
            "preflight",
        ],
        &[("OPENROUTER_API_KEY", "sk-test-local-mock")],
        path_payload.as_bytes(),
    );
    assert!(out2.status.success());

    stop.store(true, Ordering::Relaxed);
    srv.join().expect("secret screen HTTP fixture");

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
        &["--reflex=local", "hook", "preflight"],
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
        &["--reflex=local", "hook", "preflight"],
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
        &["--reflex=local", "hook", "preflight"],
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

#[cfg(feature = "reflex")]
#[test]
fn min_score_fixture_reads_fragmented_request_in_either_candidate_order() {
    for (first, second, first_score, second_score) in [
        ("HOOK_KEEP_SCORE_ONE", "HOOK_DROP_SCORE_ZERO", 1.0, 0.0),
        ("HOOK_DROP_SCORE_ZERO", "HOOK_KEEP_SCORE_ONE", 0.0, 1.0),
    ] {
        let body = json!({"messages": [
            {"role": "system", "content": "not the input"},
            {"role": "user", "content": format!(
                "Input:\nCandidate project memories:\n[m_0] id=first | {first}\n[m_1] id=second | {second}\n\nQuestions:\nm_0 is mentioned here too"
            )}
        ]})
        .to_string();
        let request = format!(
            "POST /v1/chat/completions HTTP/1.1\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut reader = std::io::BufReader::new(common::ShortReads(request.as_bytes()));
        assert_eq!(
            common::read_min_score_fixture_answers(
                &mut reader,
                "HOOK_KEEP_SCORE_ONE",
                "HOOK_DROP_SCORE_ZERO",
            ),
            json!({"answers": [
                {"id": "m_0", "score": first_score},
                {"id": "m_1", "score": second_score}
            ]})
        );
    }
}

#[cfg(feature = "reflex")]
#[test]
fn hook_preflight_retains_score_one_memories_and_drops_below_one() {
    use std::io::BufReader;
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1");
    let port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (hits_bg, stop_bg) = (Arc::clone(&hits), Arc::clone(&stop));

    let srv = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            stream.set_nonblocking(false).expect("blocking stream");
            let timeout = Some(std::time::Duration::from_secs(2));
            stream.set_read_timeout(timeout).expect("read timeout");
            stream.set_write_timeout(timeout).expect("write timeout");
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut request = BufReader::new(&mut stream);
            let inner = common::read_min_score_fixture_answers(
                &mut request,
                "HOOK_KEEP_SCORE_ONE",
                "HOOK_DROP_SCORE_ZERO",
            )
            .to_string();
            let body = json!({
                "id": "chatcmpl-hook-min-score",
                "object": "chat.completion",
                "model": "test-model",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": inner },
                    "finish_reason": "stop"
                }],
                "usage": { "prompt_tokens": 64, "completion_tokens": 24, "total_tokens": 88 }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream
                .write_all(resp.as_bytes())
                .expect("write HTTP response");
        }
    });

    let cfg = tmp.path().join("myelum.toml");
    fs::write(
        &cfg,
        format!(
            "offline = false\n[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\ndecision_model = \"test-model\"\napi_key_env = \"MYELUM_TEST_HOOK_MIN_SCORE_KEY\"\ntimeout_ms = 2000\n"
        ),
    )
    .expect("write cfg");

    let repo = init_registered_repo(&tmp, &data_dir);
    for (title, text) in [
        ("Hook keep candidate", "HOOK_KEEP_SCORE_ONE recall fix"),
        (
            "Hook drop candidate",
            "HOOK_DROP_SCORE_ZERO unrelated noise",
        ),
    ] {
        assert!(
            run_myelum(
                &repo,
                &data_dir,
                &[
                    "remember", "--kind", "finding", "--title", title, "--text", text
                ],
            )
            .status
            .success()
        );
    }

    let payload = json!({
        "session_id": "sess-min-score",
        "cwd": repo,
        "prompt": "check hook preflight min_score=1.0 threshold",
    })
    .to_string();
    let out = run_hook(
        &repo,
        &data_dir,
        &[
            "--config",
            cfg.to_str().expect("utf8 cfg"),
            "--reflex=local",
            "hook",
            "preflight",
        ],
        &[("MYELUM_TEST_HOOK_MIN_SCORE_KEY", "sk-test-local-mock")],
        payload.as_bytes(),
    );

    stop.store(true, Ordering::Relaxed);
    srv.join().expect("min-score HTTP fixture");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1, "expected 1 reflex call");
    let ctx = parse_json(&out)["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext")
        .to_owned();
    assert!(
        ctx.contains("offline=false") && ctx.contains("sockets_dialed=1"),
        "expected online reflex call:\n{ctx}"
    );
    assert!(
        ctx.contains("Hook keep candidate") || ctx.contains("HOOK_KEEP_SCORE_ONE"),
        "hook preflight min_score=1.0 MUST retain score==1.0 memory:\n{ctx}"
    );
    assert!(
        !ctx.contains("Hook drop candidate") && !ctx.contains("HOOK_DROP_SCORE_ZERO"),
        "hook preflight min_score=1.0 MUST drop score==0.0 memory:\n{ctx}"
    );
}

#[test]
fn hook_preflight_prompt_focus_surfaces_spinor_cpu_despite_valence_handoff() {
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
                "invariant",
                "--id",
                "INV-SPINOR-CPU",
                "--title",
                "Spinor Romanian reporting style",
                "--text",
                "Report Spinor benchmark progress in plain Romanian on the 7-step scale.",
                "--tags",
                "spinor-cpu,prefs,style",
            ],
        )
        .status
        .success()
    );
    assert!(
        run_myelum(
            &repo,
            &data_dir,
            &[
                "remember",
                "--kind",
                "invariant",
                "--id",
                "INV-WINVM-NAVO",
                "--title",
                "Win11 DPI harness",
                "--text",
                "Bounce console session to restore 96 DPI cleanly. [tags: winvm, dpi, testing, navo]",
            ],
        )
        .status
        .success()
    );
    assert!(
        run_myelum(
            &repo,
            &data_dir,
            &[
                "remember",
                "--kind",
                "decision",
                "--id",
                "DEC-VALENCE-M3",
                "--title",
                "VALENCE R6 M3 sweep",
                "--text",
                "Gemma-4 calibration sweep on A100 GPU.",
                "--tags",
                "valence,r6,m3",
            ],
        )
        .status
        .success()
    );
    assert!(
        run_myelum(
            &repo,
            &data_dir,
            &[
                "handoff-save",
                "--summary",
                "VALENCE R6 M3 Gemma-4 calibration sweep on A100 GPU",
            ],
        )
        .status
        .success()
    );

    let payload = json!({
        "session_id": "sess-spinor-focus",
        "cwd": repo,
        "prompt": "update the spinor-cpu report in Romanian",
    })
    .to_string();
    let out = run_hook(
        &repo,
        &data_dir,
        &["--offline", "hook", "preflight"],
        &[],
        payload.as_bytes(),
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ctx = parse_json(&out)["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext")
        .to_owned();
    assert!(
        ctx.contains("INV-SPINOR-CPU"),
        "hook preflight prompt MUST pass focus into boot so INV-SPINOR-CPU survives VALENCE handoff:\n{ctx}"
    );
    assert!(
        !ctx.contains("INV-WINVM-NAVO"),
        "unrelated winvm/navo invariant must stay filtered out:\n{ctx}"
    );
}

#[test]
fn hook_preflight_solo_repo_unmatched_prompt_does_not_drop_tagged_memory_before_rerank() {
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
                "invariant",
                "--id",
                "INV-LEXER",
                "--title",
                "Lexer empty input handling",
                "--text",
                "Return EOF cleanly without panicking on empty source buffers.",
                "--tags",
                "lexer,parser",
            ],
        )
        .status
        .success()
    );
    assert!(
        run_myelum(
            &repo,
            &data_dir,
            &[
                "remember",
                "--kind",
                "invariant",
                "--id",
                "INV-UNTAGGED",
                "--title",
                "General repo invariant",
                "--text",
                "Keep deterministic diagnostics across all compiler stages.",
            ],
        )
        .status
        .success()
    );

    // No handoff exists; prompt uses synonym "tokenizer" instead of literal tag "lexer".
    let payload = json!({
        "session_id": "sess-solo-lexer",
        "cwd": repo,
        "prompt": "fix tokenizer crash on empty input",
    })
    .to_string();
    let out = run_hook(
        &repo,
        &data_dir,
        &["--offline", "hook", "preflight"],
        &[],
        payload.as_bytes(),
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ctx = parse_json(&out)["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext")
        .to_owned();
    assert!(
        ctx.contains("INV-UNTAGGED"),
        "expected INV-UNTAGGED in solo-repo hook preflight:\n{ctx}"
    );
    assert!(
        ctx.contains("INV-LEXER"),
        "unmatched free-text prompt in solo repo must NOT drop INV-LEXER before reranking:\n{ctx}"
    );
}
