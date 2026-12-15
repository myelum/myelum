#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines
)]
//! Property-based invariant suite for `myelum-cli`.
//!
//! Covers:
//! - INV-CLI-1: `myelum context` budget ledger exactness across randomized files & budgets.
//! - INV-CLI-2: `myelum preflight --brief` & `myelum hook preflight` secret screening pre-egress.
//! - INV-CLI-3: `myelum hook preflight` target-repo `myelum.toml` & trust enforcement from any CWD.
//! - INV-CLI-4: Secret-bearing targets/paths never leak into `myelum context` stdout/stderr.
//! - INV-CLI-5: Air-gapped `--no-default-features` blocks `lens http`/`http-probe` & `decide`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use engram_lens::estimate_tokens;
use proptest::prelude::*;
use serde_json::Value;
use tempfile::TempDir;

#[cfg(feature = "reflex")]
mod common;

fn myelum_bin() -> &'static str {
    env!("CARGO_BIN_EXE_myelum")
}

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

fn run_myelum(cwd: &Path, data_dir: &Path, args: &[&str]) -> Output {
    Command::new(myelum_bin())
        .current_dir(cwd)
        .args(args)
        .env("ENGRAM_DATA_DIR", data_dir)
        .env("HOME", data_dir)
        .env_remove("MYELUM_OFFLINE")
        .env_remove("DECIDE_OFFLINE")
        .env_remove("ENGRAM_RERANK_OFFLINE")
        .env_remove("ENGRAM_ROOT")
        .output()
        .expect("run myelum")
}

fn init_repo(tmp: &TempDir, data_dir: &Path) -> PathBuf {
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(repo.join(".git")).expect("mkdir .git");
    assert!(
        run_myelum(&repo, data_dir, &["admin", "init"])
            .status
            .success(),
        "admin init failed"
    );
    repo
}

#[cfg(feature = "reflex")]
fn secret_sample_strategy() -> impl Strategy<Value = (String, String)> {
    prop_oneof![
        "[A-Za-z0-9]{24,36}".prop_map(|t| {
            let s = format!("ghp_{t}");
            (s.clone(), s)
        }),
        "[A-Za-z0-9]{24,36}".prop_map(|t| {
            let s = format!("sk-proj-{t}");
            (s.clone(), s)
        }),
        "[A-Z0-9]{18,22}".prop_map(|t| {
            let s = format!("ASIA{t}");
            (s.clone(), s)
        }),
        "[A-Za-z0-9]{16,24}".prop_map(|pass| {
            let uri = format!("postgres://admin:{pass}@db.internal:5432/app");
            (uri, pass)
        }),
        "[A-Za-z0-9]{20,28}".prop_map(|tok| {
            let hdr = format!("Bearer {tok}");
            (hdr, tok)
        }),
        "[A-Za-z0-9]{16,24}".prop_map(|val| {
            let assign = format!("OPENAI_API_KEY=\"{val}\"");
            (assign, val)
        }),
    ]
}

#[test]
fn prop_context_budget_ledger_exactness() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_repo(&tmp, &data_dir);
    assert!(
        run_myelum(
            &repo,
            &data_dir,
            &[
                "remember",
                "--kind",
                "invariant",
                "--title",
                "Pinned budget rule",
                "--text",
                "Context output must never exceed requested token budget.",
                "--pin",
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
                "finding",
                "--title",
                "Volatile note",
                "--text",
                "Hot memories sit in dynamic tail.",
            ],
        )
        .status
        .success()
    );

    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(24));
    let strat = (1usize..=20, 4usize..=1200, any::<bool>(), "[a-z]{3,10}");
    runner
        .run(&strat, |(fn_count, budget, line_numbers, ident)| {
            let mut src = String::new();
            for i in 0..fn_count {
                src.push_str(&format!(
                    "pub fn {ident}_{i}(x: u64) -> u64 {{\n    let a = x.wrapping_add({i});\n    a.wrapping_mul(3)\n}}\n\n"
                ));
            }
            fs::write(repo.join("src/lib.rs"), &src).expect("write src/lib.rs");

            let budget_s = budget.to_string();
            let mut args = vec![
                "context",
                "--json",
                "--path",
                "src/lib.rs",
                "--budget",
                &budget_s,
            ];
            if line_numbers {
                args.push("--line-numbers");
            }
            let out = run_myelum(&repo, &data_dir, &args);
            prop_assert!(
                out.status.success(),
                "context failed (budget={budget}): stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let body: Value = serde_json::from_slice(&out.stdout).expect("valid json");
            let text = body["text"].as_str().expect("text");
            let ledger = &body["budget_ledger"];
            let req = ledger["requested_tokens"].as_u64().expect("req") as usize;
            let emitted = ledger["emitted_tokens"].as_u64().expect("emitted") as usize;
            let headroom = ledger["headroom_tokens"].as_u64().expect("headroom") as usize;

            prop_assert_eq!(req, budget);
            prop_assert_eq!(emitted, estimate_tokens(text));
            prop_assert!(emitted <= req, "emitted {emitted} > req {req}");
            prop_assert_eq!(emitted + headroom, req);

            let mut sum_alloc = 0usize;
            let mut sum_used = 0usize;
            for key in [
                "pinned_memories",
                "code_skeletons",
                "packed_code",
                "hot_memories",
                "blast_radius",
            ] {
                let sec = &ledger["sections"][key];
                let alloc = sec["allocated"].as_u64().expect("alloc") as usize;
                let used = sec["used"].as_u64().expect("used") as usize;
                prop_assert!(used <= alloc, "{key}: used {used} > alloc {alloc}");
                sum_alloc += alloc;
                sum_used += used;
            }
            let framing = ledger["sections"]["framing_overhead"]["used"]
                .as_u64()
                .expect("framing") as usize;
            prop_assert!(
                sum_alloc <= req,
                "sum_alloc {sum_alloc} > req {req}: {ledger}"
            );
            prop_assert_eq!(sum_used + framing, emitted);
            Ok(())
        })
        .expect("context budget ledger proptest failed");
}

#[test]
fn prop_context_never_leaks_secret_target_paths() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_repo(&tmp, &data_dir);

    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(16));
    let strat = prop_oneof![
        "[A-Za-z0-9]{24,36}".prop_map(|t| format!("ghp_{t}")),
        "[A-Za-z0-9]{24,36}".prop_map(|t| format!("sk-proj-{t}")),
        "[A-Z0-9]{18,22}".prop_map(|t| format!("AKIA{t}")),
    ];
    runner
        .run(&strat, |secret| {
            let rel = format!("src/{secret}.rs");
            fs::write(repo.join(&rel), "pub fn s() -> u32 { 1 }\n").expect("write secret file");
            let out = run_myelum(&repo, &data_dir, &["context", "--path", &rel]);
            let _ = fs::remove_file(repo.join(&rel));
            prop_assert!(!out.status.success(), "secret target must fail closed");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            prop_assert!(!stdout.contains(&secret), "leaked to stdout: {stdout}");
            prop_assert!(!stderr.contains(&secret), "leaked to stderr: {stderr}");
            Ok(())
        })
        .expect("secret path redaction proptest failed");
}

#[cfg(feature = "reflex")]
#[test]
fn prop_preflight_and_hook_preflight_never_egress_secrets() {
    use std::io::{BufReader, Write as _};
    use std::net::TcpListener;
    use std::process::Stdio;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local_addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (hits_srv, bodies_srv, stop_srv) =
        (Arc::clone(&hits), Arc::clone(&bodies), Arc::clone(&stop));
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

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_repo(&tmp, &data_dir);
    assert!(
        run_myelum(
            &repo,
            &data_dir,
            &[
                "remember",
                "--kind",
                "finding",
                "--title",
                "Candidate memory",
                "--text",
                "Triggers reflex unless secret screening blocks egress.",
            ],
        )
        .status
        .success()
    );
    let cfg = tmp.path().join("myelum.toml");
    fs::write(
        &cfg,
        format!(
            "offline = false\n[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\ndecision_model = \"test-model\"\napi_key_env = \"MYELUM_PROP_TEST_KEY\"\ntimeout_ms = 1000\n"
        ),
    )
    .expect("write cfg");
    let cfg_str = cfg.to_str().expect("utf8 cfg");

    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(16));
    let strat = (secret_sample_strategy(), any::<bool>());
    let res = runner.run(&strat, |((secret, needle), pad_past_1024)| {
        // 1. `myelum preflight --brief <secret>`
        let pre = Command::new(myelum_bin())
            .current_dir(&repo)
            .args(["--config", cfg_str, "preflight", "--brief"])
            .arg(format!("investigate {secret} failure"))
            .env("ENGRAM_DATA_DIR", &data_dir)
            .env("HOME", &data_dir)
            .env("MYELUM_PROP_TEST_KEY", "mock-key")
            .env_remove("MYELUM_OFFLINE")
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .output()
            .expect("run preflight");
        let pre_out = String::from_utf8_lossy(&pre.stdout);
        let pre_err = String::from_utf8_lossy(&pre.stderr);
        prop_assert!(!pre_out.contains(&needle), "leaked to preflight stdout");
        prop_assert!(!pre_err.contains(&needle), "leaked to preflight stderr");
        let pre_json: Value = serde_json::from_slice(&pre.stdout).expect("preflight json");
        prop_assert_eq!(pre_json["offline"].as_bool(), Some(true));
        prop_assert_eq!(pre_json["sockets_dialed"].as_u64(), Some(0));

        // 2. `myelum hook preflight` with secret in prompt (optionally beyond char 1024).
        let prompt = if pad_past_1024 {
            format!("{} {secret}", "a".repeat(1030))
        } else {
            format!("debug {secret} auth")
        };
        let payload = serde_json::json!({
            "session_id": "sess-prop-secret",
            "cwd": repo,
            "prompt": prompt,
        })
        .to_string();
        let mut child = Command::new(myelum_bin())
            .current_dir(&repo)
            .args(["--config", cfg_str, "hook", "preflight"])
            .env("ENGRAM_DATA_DIR", &data_dir)
            .env("HOME", &data_dir)
            .env("MYELUM_PROP_TEST_KEY", "mock-key")
            .env_remove("MYELUM_OFFLINE")
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hook");
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload.as_bytes());
        }
        let hook_out = child.wait_with_output().expect("wait hook");
        prop_assert!(hook_out.status.success());
        let hook_json: Value = serde_json::from_slice(&hook_out.stdout).expect("hook json");
        let add_ctx = hook_json["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap_or("");
        prop_assert!(add_ctx.contains("offline=true"), "{add_ctx}");
        prop_assert!(add_ctx.contains("sockets_dialed=0"), "{add_ctx}");
        prop_assert!(!add_ctx.contains(&needle));
        Ok(())
    });

    stop.store(true, Ordering::Relaxed);
    srv.join().expect("secret screening HTTP fixture");
    res.expect("secret screening proptest failed");
    let seen = bodies.lock().expect("bodies").join("\n");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "secret-bearing preflight/hook dialed reflex; bodies:\n{seen}"
    );
}

#[cfg(feature = "reflex")]
#[test]
fn prop_hook_preflight_honors_target_repo_config_from_external_cwd() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::process::Stdio;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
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

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let outside = tmp.path().join("outside_cwd");
    fs::create_dir_all(&outside).expect("mkdir outside");
    let user_cfg_dir = data_dir.join(".config/myelum");
    fs::create_dir_all(&user_cfg_dir).expect("mkdir user cfg");
    fs::write(
        user_cfg_dir.join("config.toml"),
        format!(
            "offline = false\n[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\ndecision_model = \"test-model\"\napi_key_env = \"MYELUM_PROP_CFG_KEY\"\ntimeout_ms = 1000\n"
        ),
    )
    .expect("write user cfg");

    let repo = init_repo(&tmp, &data_dir);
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
                "Repo myelum.toml governs hook preflight from external CWDs.",
            ],
        )
        .status
        .success()
    );

    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(16));
    let strat = (0u8..4, "[a-z]{3,8}", any::<bool>());
    let res = runner.run(&strat, |(policy_kind, subdir, place_in_subdir)| {
        let sub_path = repo.join(&subdir);
        fs::create_dir_all(&sub_path).expect("mkdir subdir");
        let _ = fs::remove_file(repo.join("myelum.toml"));
        let _ = fs::remove_file(sub_path.join("myelum.toml"));

        let cfg_text = match policy_kind {
            0 => "offline = true\n".to_owned(),
            1 => "[reflex]\nenabled = false\n".to_owned(),
            2 => format!(
                "[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\n"
            ),
            _ => "offline = [broken toml\n".to_owned(),
        };
        if place_in_subdir {
            fs::write(sub_path.join("myelum.toml"), &cfg_text).expect("write subdir toml");
        } else {
            fs::write(repo.join("myelum.toml"), &cfg_text).expect("write repo toml");
        }

        let payload = serde_json::json!({
            "session_id": "sess-prop-cfg",
            "cwd": repo,
            "tool_input": { "file_path": format!("{subdir}/new_file.rs") },
            "prompt": "inspect target module",
        })
        .to_string();
        let mut child = Command::new(myelum_bin())
            .current_dir(&outside)
            .args(["hook", "preflight"])
            .env("ENGRAM_DATA_DIR", &data_dir)
            .env("HOME", &data_dir)
            .env("MYELUM_PROP_CFG_KEY", "mock-key")
            .env_remove("MYELUM_OFFLINE")
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .env_remove("ENGRAM_ROOT")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hook");
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload.as_bytes());
        }
        let out = child.wait_with_output().expect("wait hook");
        let _ = fs::remove_file(repo.join("myelum.toml"));
        let _ = fs::remove_file(sub_path.join("myelum.toml"));

        prop_assert!(out.status.success());
        let body: Value = serde_json::from_slice(&out.stdout).expect("hook json");
        let add_ctx = body["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap_or("");
        prop_assert!(
            add_ctx.contains("offline=true") && add_ctx.contains("sockets_dialed=0"),
            "policy_kind={policy_kind} subdir={place_in_subdir} escaped:\n{add_ctx}"
        );
        Ok(())
    });

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
    res.expect("target repo config proptest failed");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "hook preflight dialed network despite target repo policy"
    );
}

#[cfg(not(feature = "reflex"))]
#[test]
fn prop_airgapped_build_blocks_lens_http_and_decide() {
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local_addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (hits_srv, stop_srv) = (Arc::clone(&hits), Arc::clone(&stop));
    let srv = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok(_) => {
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(tmp.path().join(".git")).expect("mkdir .git");
    let url = format!("http://127.0.0.1:{port}/");

    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(16));
    let strat = (100u64..=10_000, 10u32..=500, any::<bool>(), any::<bool>());
    let res = runner.run(&strat, |(timeout_ms, max_lines, use_alias, eq_form)| {
        let cmd_name = if use_alias { "http" } else { "http-probe" };
        let t_flag = format!("--timeout-ms={timeout_ms}");
        let l_flag = format!("--max-lines={max_lines}");
        let t_str = timeout_ms.to_string();
        let l_str = max_lines.to_string();
        let args: Vec<&str> = if eq_form {
            vec!["lens", &t_flag, &l_flag, cmd_name, "--loopback", &url]
        } else {
            vec![
                "lens",
                "--timeout-ms",
                &t_str,
                "--max-lines",
                &l_str,
                cmd_name,
                "--loopback",
                &url,
            ]
        };
        let out = run_myelum(tmp.path(), &data_dir, &args);
        prop_assert_eq!(out.status.code(), Some(2));
        prop_assert!(
            !out.status.success(),
            "removed lens http subcommand must fail closed"
        );
        Ok(())
    });

    // Also verify air-gapped `decide` / `rerank` fails closed with JSON error & zero sockets.
    let decide_out = run_myelum(
        tmp.path(),
        &data_dir,
        &["rerank", "--task", "test", "--boot-json", "-"],
    );
    assert_eq!(decide_out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&decide_out.stderr).expect("decide stderr json");
    assert_eq!(err["ok"].as_bool(), Some(false));
    assert!(
        err["error"].as_str().unwrap_or("").contains("air-gapped"),
        "unexpected air-gapped decide error: {err}"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
    res.expect("airgapped lens http proptest failed");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "air-gapped build dialed loopback server"
    );
}
