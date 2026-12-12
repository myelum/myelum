#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
//! End-to-end Section 11.2 egress consent, ambient key (env + disk `ai-keys.env`),
//! dual-sentinel (`.engram/no-egress` + `.myelum/no-egress`), linked worktree,
//! explicit `decide` / `myelum reflex` per-call consent, and v2.0.x config
//! compatibility tests.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};
use tempfile::TempDir;

fn myelum_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_myelum"))
}

struct TestEnv {
    _tmp: TempDir,
    root: PathBuf,
    home: PathBuf,
    data_dir: PathBuf,
    repo: PathBuf,
    user_cfg: PathBuf,
    bin: PathBuf,
}

impl TestEnv {
    fn new(port: u16) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path().to_path_buf();
        let home = root.join("home");
        let data_dir = root.join("data");
        let repo = root.join("repo");
        fs::create_dir_all(home.join(".config/myelum")).expect("mkdir .config/myelum");
        fs::create_dir_all(home.join(".config/secrets")).expect("mkdir secrets");
        fs::create_dir_all(&data_dir).expect("mkdir data");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        }
        fs::write(
            home.join(".config/secrets/ai-keys.env"),
            "OPENROUTER_API_KEY=sk-or-ambient-disk\nOPENAI_API_KEY=sk-oa-ambient-disk\nGEMINI_API_KEY=gm-ambient-disk\n",
        )
        .expect("write ai-keys.env");

        let user_cfg = home.join(".config/myelum/config.toml");
        fs::write(
            &user_cfg,
            format!(
                "offline = false\n[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\ndecision_model = \"local-mock\"\napi_key_env = \"OPENAI_API_KEY\"\ntimeout_ms = 2000\n"
            ),
        )
        .expect("write user config.toml");

        let env = Self {
            _tmp: tmp,
            root,
            home,
            data_dir,
            repo: repo.clone(),
            user_cfg,
            bin: myelum_bin(),
        };
        env.init_repo_at(&repo);
        env
    }

    fn init_repo_at(&self, dir: &Path) {
        fs::create_dir_all(dir.join("src")).expect("mkdir src");
        let git_ok = Command::new("git")
            .current_dir(dir)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .args(["init", "-q", "-b", "main"])
            .status()
            .expect("git init")
            .success();
        assert!(git_ok, "git init failed");
        fs::write(dir.join("src/lib.rs"), "pub fn alpha() -> u32 { 7 }\n").expect("write lib.rs");
        let init = self.run_in(dir, &["admin", "init"], &[]);
        assert!(
            init.status.success(),
            "admin init failed: stdout={} stderr={}",
            String::from_utf8_lossy(&init.stdout),
            String::from_utf8_lossy(&init.stderr)
        );
        assert!(
            self.run_in(
                dir,
                &[
                    "remember",
                    "--kind",
                    "finding",
                    "--title",
                    "Egress invariant",
                    "--text",
                    "Ambient keys must never trigger remote calls without explicit consent."
                ],
                &[],
            )
            .status
            .success()
        );
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_in(&self.repo, args, &[])
    }

    fn run_in(&self, cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
        self.exec((&self.bin, cwd, &self.home), args, extra_env, None)
    }

    fn exec(
        &self,
        (bin, cwd, home): (&Path, &Path, &Path),
        args: &[&str],
        extra_env: &[(&str, &str)],
        stdin_bytes: Option<&[u8]>,
    ) -> Output {
        let mut cmd = Command::new(bin);
        cmd.current_dir(cwd)
            .env_clear()
            .args(args)
            .env("HOME", home)
            .env("ENGRAM_DATA_DIR", &self.data_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        if let Some(tmp) = std::env::var_os("TMPDIR") {
            cmd.env("TMPDIR", tmp);
        }
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        if let Some(bytes) = stdin_bytes {
            cmd.stdin(Stdio::piped());
            let mut child = cmd.spawn().expect("spawn cmd");
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(bytes).expect("write stdin");
            }
            child.wait_with_output().expect("wait output")
        } else {
            cmd.stdin(Stdio::null());
            cmd.output().expect("run cmd")
        }
    }
}

fn spawn_mock_chat_server() -> (u16, Arc<AtomicU64>, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1");
    let port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (hits_bg, stop_bg) = (Arc::clone(&hits), Arc::clone(&stop));

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 32768];
            let _ = stream.read(&mut buf);
            let inner = json!({
                "answers": [{ "id": "m_0", "score": 2.5 }]
            })
            .to_string();
            let body = json!({
                "id": "chatcmpl-egress-test",
                "object": "chat.completion",
                "model": "local-mock",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": inner },
                    "finish_reason": "stop"
                }]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    (port, hits, stop, handle)
}

fn parse_stdout(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).expect("valid JSON stdout")
}

#[test]
fn no_consent_with_ambient_env_and_disk_secrets_makes_zero_dials() {
    let (port, hits, stop, handle) = spawn_mock_chat_server();
    let env = TestEnv::new(port);
    let ambient = [
        ("OPENAI_API_KEY", "sk-ambient-env-openai"),
        ("OPENROUTER_API_KEY", "sk-ambient-env-openrouter"),
        ("GEMINI_API_KEY", "gm-ambient-env-gemini"),
    ];

    let pf = env.run_in(&env.repo, &["preflight", "--brief", "zero dials"], &ambient);
    assert!(pf.status.success());
    let pf_json = parse_stdout(&pf);
    assert_eq!(pf_json["sockets_dialed"], 0, "{pf_json}");
    assert_eq!(pf_json["offline"], true, "{pf_json}");

    let payload = json!({
        "session_id": "sess-no-consent",
        "cwd": env.repo,
        "prompt": "check hook zero dials"
    })
    .to_string();
    let hk = env.exec(
        (&env.bin, &env.repo, &env.home),
        &["hook", "preflight"],
        &ambient,
        Some(payload.as_bytes()),
    );
    assert!(hk.status.success());
    let hk_ctx = parse_stdout(&hk)["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext")
        .to_owned();
    assert!(hk_ctx.contains("offline=true") && hk_ctx.contains("sockets_dialed=0"));

    assert!(env.run_in(&env.repo, &["boot"], &ambient).status.success());
    assert!(
        env.run_in(&env.repo, &["context", "--path", "src/lib.rs"], &ambient)
            .status
            .success()
    );

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "reflex")]
#[test]
fn saved_local_consent_allows_127_0_0_1_rejects_localhost_and_keeps_v20_config_untouched() {
    let (port, hits, stop, handle) = spawn_mock_chat_server();
    let env = TestEnv::new(port);
    let cfg_before = fs::read_to_string(&env.user_cfg).expect("read config.toml");

    let set_out = env.run(&["consent", "set", "local"]);
    assert!(set_out.status.success());
    let set_json = parse_stdout(&set_out);
    assert_eq!(set_json["mode"], "local");
    assert_eq!(set_json["v2_0_compatible"], true);

    let cfg_after = fs::read_to_string(&env.user_cfg).expect("read config.toml after");
    assert_eq!(cfg_before, cfg_after, "config.toml must NOT be modified");
    assert!(myelum_core::parse_config_toml(&cfg_after).is_ok());
    assert!(
        env.home
            .join(".config/myelum/reflex-consent.toml")
            .is_file()
    );

    let pf_ok = env.run(&["preflight", "--brief", "literal ipv4 loopback ok"]);
    assert!(pf_ok.status.success());
    assert_eq!(parse_stdout(&pf_ok)["sockets_dialed"], 1);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let localhost_cfg = env.root.join("localhost.toml");
    fs::write(
        &localhost_cfg,
        format!(
            "offline = false\n[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://localhost:{port}/v1\"\ndecision_model = \"local-mock\"\ntimeout_ms = 2000\n"
        ),
    )
    .expect("write localhost cfg");
    let pf_lh = env.run(&[
        "--config",
        localhost_cfg.to_str().expect("utf8"),
        "preflight",
        "--brief",
        "localhost must be rejected under local consent",
    ]);
    assert!(pf_lh.status.success());
    assert_eq!(parse_stdout(&pf_lh)["sockets_dialed"], 0);
    assert_eq!(parse_stdout(&pf_lh)["offline"], true);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    assert!(env.run(&["consent", "revoke"]).status.success());
    let pf_revoked = env.run(&["preflight", "--brief", "revoked consent"]);
    assert!(pf_revoked.status.success());
    assert_eq!(parse_stdout(&pf_revoked)["sockets_dialed"], 0);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[cfg(feature = "reflex")]
#[test]
fn hard_flags_env_and_project_restrictions_unconditionally_override_remote_consent() {
    let (port, hits, stop, handle) = spawn_mock_chat_server();
    let env = TestEnv::new(port);
    assert!(env.run(&["consent", "set", "remote"]).status.success());

    for (args, env_pairs) in [
        (
            &["--offline", "--reflex=remote", "preflight", "--brief", "x"][..],
            &[][..],
        ),
        (
            &[
                "--no-reflex",
                "--reflex=remote",
                "preflight",
                "--brief",
                "x",
            ][..],
            &[][..],
        ),
        (&["--reflex=off", "preflight", "--brief", "x"][..], &[][..]),
        (
            &["--reflex=remote", "preflight", "--brief", "x"][..],
            &[("DECIDE_OFFLINE", "1")][..],
        ),
        (
            &["--reflex=remote", "preflight", "--brief", "x"][..],
            &[("MYELUM_OFFLINE", "1")][..],
        ),
        (
            &["--reflex=remote", "preflight", "--brief", "x"][..],
            &[("MYELUM_NO_REFLEX", "1")][..],
        ),
    ] {
        let out = env.run_in(&env.repo, args, env_pairs);
        assert!(out.status.success());
        assert_eq!(parse_stdout(&out)["sockets_dialed"], 0);
    }

    // Project `offline = true` blocks monotonically even when `--config` sets offline=false.
    let offline_repo = env.root.join("offline-repo");
    env.init_repo_at(&offline_repo);
    fs::write(offline_repo.join("myelum.toml"), "offline = true\n").expect("write offline");
    let mono = env.run_in(
        &offline_repo,
        &[
            "--config",
            env.user_cfg.to_str().expect("utf8"),
            "--reflex=remote",
            "preflight",
            "--brief",
            "project offline beats --config",
        ],
        &[],
    );
    assert!(mono.status.success());
    assert_eq!(parse_stdout(&mono)["sockets_dialed"], 0);

    // Legacy `reflex.enabled = false` in project myelum.toml overrides saved remote consent.
    let disabled_repo = env.root.join("disabled-repo");
    env.init_repo_at(&disabled_repo);
    fs::write(
        disabled_repo.join("myelum.toml"),
        "reflex.enabled = false\n",
    )
    .expect("write disabled");
    let legacy = env.run_in(
        &disabled_repo,
        &["--reflex=remote", "preflight", "--brief", "legacy disable"],
        &[],
    );
    assert!(legacy.status.success());
    assert_eq!(parse_stdout(&legacy)["sockets_dialed"], 0);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "reflex")]
#[test]
fn dual_sentinels_and_linked_worktree_parent_unconditionally_override_remote_consent() {
    let (port, hits, stop, handle) = spawn_mock_chat_server();
    let env = TestEnv::new(port);
    assert!(env.run(&["consent", "set", "remote"]).status.success());

    // 1. `.myelum/no-egress` and linked worktree parent `.myelum/no-egress` block with 0 dials.
    fs::create_dir_all(env.repo.join(".myelum")).expect("mkdir .myelum");
    fs::write(env.repo.join(".myelum/no-egress"), "").expect("write .myelum/no-egress");
    let my_out = env.run(&["--reflex=remote", "preflight", "--brief", "myelum sentinel"]);
    assert!(my_out.status.success());
    assert_eq!(parse_stdout(&my_out)["sockets_dialed"], 0);

    let git_wt = env.repo.join(".git/worktrees/feature-egress");
    fs::create_dir_all(&git_wt).expect("mkdir git wt");
    fs::write(git_wt.join("commondir"), "../..\n").expect("commondir");
    let wt = env.root.join("linked-wt");
    fs::create_dir_all(&wt).expect("mkdir wt");
    fs::write(wt.join(".git"), format!("gitdir: {}\n", git_wt.display())).expect("wt .git");
    let wt_pf = env.run_in(
        &wt,
        &[
            "--reflex=remote",
            "preflight",
            "--root",
            env.repo.to_str().expect("utf8"),
            "--brief",
            "linked wt",
        ],
        &[],
    );
    assert!(wt_pf.status.success());
    assert_eq!(parse_stdout(&wt_pf)["sockets_dialed"], 0);

    // 2. `.engram/no-egress` blocks identically in a separate repo.
    let repo_engram = env.root.join("repo-engram");
    env.init_repo_at(&repo_engram);
    fs::create_dir_all(repo_engram.join(".engram")).expect("mkdir .engram");
    fs::write(repo_engram.join(".engram/no-egress"), "").expect("write .engram/no-egress");
    let en_out = env.run_in(
        &repo_engram,
        &["--reflex=remote", "preflight", "--brief", "engram sentinel"],
        &[],
    );
    assert!(en_out.status.success());
    assert_eq!(parse_stdout(&en_out)["sockets_dialed"], 0);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "reflex")]
#[test]
fn explicit_decide_and_reflex_subcommands_consent_once_and_respect_dual_sentinels() {
    let (port, hits, stop, handle) = spawn_mock_chat_server();
    let env = TestEnv::new(port);
    fs::write(
        env.repo.join("boot.json"),
        r#"{"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"Check decide consent"}]},"truncated":false}"#,
    )
    .expect("write boot.json");

    let d1 = env.run(&[
        "decide",
        "rerank-engram",
        "--boot-json",
        "boot.json",
        "--task",
        "explicit decide call",
    ]);
    assert!(d1.status.success());
    assert_eq!(parse_stdout(&d1)["stats"]["offline"], false);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let d2 = env.run(&[
        "reflex",
        "rerank-engram",
        "--boot-json",
        "boot.json",
        "--task",
        "explicit reflex call",
    ]);
    assert!(d2.status.success());
    assert_eq!(parse_stdout(&d2)["stats"]["offline"], false);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(
        !env.home.join(".config/myelum/reflex-consent.toml").exists(),
        "explicit decide/reflex calls MUST NOT persist consent file"
    );

    fs::create_dir_all(env.repo.join(".myelum")).expect("mkdir .myelum");
    fs::write(env.repo.join(".myelum/no-egress"), "").expect("write .myelum/no-egress");
    let blocked = env.run(&[
        "decide",
        "rerank-engram",
        "--boot-json",
        "boot.json",
        "--task",
        "blocked by myelum sentinel",
    ]);
    assert!(blocked.status.success());
    assert_eq!(parse_stdout(&blocked)["stats"]["offline"], true);
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn doctor_and_consent_cli_surface_status_and_corrupt_consent_fails_closed() {
    let env = TestEnv::new(1);

    let doc = env.run(&["doctor", "--explain-egress", "--json"]);
    assert!(doc.status.success());
    let doc_json = parse_stdout(&doc);
    assert_eq!(doc_json["egress"]["consent"]["saved_mode"], "off");
    assert_eq!(doc_json["egress"]["consent"]["effective_permit"], "denied");
    assert_eq!(
        doc_json["egress"]["sentinel_paths"],
        json!([".engram/no-egress", ".myelum/no-egress"])
    );
    assert_eq!(doc_json["egress_explain"]["effective_permit"], "denied");

    let doc_human = env.run(&["doctor"]);
    assert!(doc_human.status.success());
    let human_text = String::from_utf8_lossy(&doc_human.stdout);
    assert!(human_text.contains("consent:") && human_text.contains("myelum consent set"));

    fs::write(
        env.home.join(".config/myelum/reflex-consent.toml"),
        "mode = \"remote\"\nbad_key = true\n",
    )
    .expect("write corrupt consent");
    let doc_bad = env.run(&["doctor", "--json"]);
    assert!(!doc_bad.status.success());
    let bad_json = parse_stdout(&doc_bad);
    assert_eq!(bad_json["ok"], false);
    assert_eq!(bad_json["egress"]["consent"]["saved_trusted"], false);
    assert_eq!(bad_json["egress"]["consent"]["effective_permit"], "denied");

    let clean_home = env.root.join("clean-home");
    fs::create_dir_all(&clean_home).expect("mkdir clean home");
    fs::create_dir_all(env.repo.join(".myelum")).expect("mkdir .myelum");
    fs::write(env.repo.join(".myelum/no-egress"), "").expect("write .myelum/no-egress");
    let doc_sent = env.exec(
        (&env.bin, &env.repo, &clean_home),
        &["doctor", "--json"],
        &[],
        None,
    );
    assert!(doc_sent.status.success());
    let sent_json = parse_stdout(&doc_sent);
    assert_eq!(sent_json["egress"]["sentinel"]["status"], "blocked");
    assert!(
        sent_json["egress"]["sentinel"]["path"]
            .as_str()
            .unwrap_or("")
            .ends_with(".myelum/no-egress")
    );
}

#[cfg(all(unix, feature = "reflex"))]
#[test]
fn unreadable_myelum_sentinel_ancestor_and_decide_symlink_honor_fail_closed_policy() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let (port, hits, stop, handle) = spawn_mock_chat_server();
    let env = TestEnv::new(port);

    let bin_dir = env.root.join("bin");
    fs::create_dir_all(&bin_dir).expect("mkdir bin");
    let decide_link = bin_dir.join("decide");
    symlink(&env.bin, &decide_link).expect("symlink decide");
    fs::write(
        env.repo.join("boot.json"),
        r#"{"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"Check decide symlink"}]},"truncated":false}"#,
    )
    .expect("write boot");
    let sym_ok = env.exec(
        (&decide_link, &env.repo, &env.home),
        &[
            "rerank-engram",
            "--boot-json",
            "boot.json",
            "--task",
            "decide symlink call",
        ],
        &[],
        None,
    );
    assert!(sym_ok.status.success());
    assert_eq!(parse_stdout(&sym_ok)["stats"]["offline"], false);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let locked_repo = env.root.join("locked-repo");
    env.init_repo_at(&locked_repo);
    let locked_myelum = locked_repo.join(".myelum");
    fs::create_dir_all(&locked_myelum).expect("mkdir locked .myelum");
    fs::set_permissions(&locked_myelum, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    let unreadable = fs::symlink_metadata(locked_myelum.join("probe"))
        .err()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
    if unreadable {
        let locked_pf = env.run_in(
            &locked_repo,
            &[
                "--reflex=remote",
                "preflight",
                "--brief",
                "unreadable ancestor must fail closed",
            ],
            &[],
        );
        assert!(locked_pf.status.success());
        assert_eq!(parse_stdout(&locked_pf)["sockets_dialed"], 0);
        assert_eq!(parse_stdout(&locked_pf)["offline"], true);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
    let _ = fs::set_permissions(&locked_myelum, fs::Permissions::from_mode(0o700));

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[cfg(not(feature = "reflex"))]
#[test]
fn offline_build_denies_reflex_consent_even_when_saved_and_blocks_decide_and_reflex() {
    let env = TestEnv::new(1);
    assert!(env.user_cfg.is_file());
    assert!(env.run(&["consent", "set", "remote"]).status.success());
    let doc = env.run(&["--reflex=remote", "doctor", "--json"]);
    assert!(doc.status.success());
    let doc_json = parse_stdout(&doc);
    assert_eq!(doc_json["features"]["reflex"], false);
    assert_eq!(doc_json["egress"]["consent"]["effective_permit"], "denied");

    for sub in ["decide", "reflex"] {
        let out = env.run(&[sub, "rerank-engram"]);
        assert_eq!(out.status.code(), Some(2));
    }
}

#[cfg(feature = "reflex")]
fn write_sample_boot(repo: &Path) {
    fs::write(
        repo.join("boot.json"),
        r#"{"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"Check hook stored consent"}]},"truncated":false}"#,
    )
    .expect("write boot");
}

#[cfg(feature = "reflex")]
fn run_rerank(env: &TestEnv, top: &[&str], hook_flag: bool, extra_env: &[(&str, &str)]) -> Value {
    let mut args = top.to_vec();
    args.extend(["decide", "rerank-engram"]);
    if hook_flag {
        args.push("--require-stored-consent");
    }
    args.extend(["--boot-json", "boot.json", "--task", "check consent"]);
    let out = env.run_in(&env.repo, &args, extra_env);
    assert!(
        out.status.success(),
        "args={args:?} stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    parse_stdout(&out)
}

#[cfg(feature = "reflex")]
#[test]
fn hook_rerank_require_stored_consent_respects_absent_local_and_revoked_consent() {
    let (port, hits, stop, handle) = spawn_mock_chat_server();
    let env = TestEnv::new(port);
    write_sample_boot(&env.repo);
    let ambient = [("OPENAI_API_KEY", "sk-ambient-hook-test")];
    let hook_env = [
        ("OPENAI_API_KEY", "sk-ambient-hook-test"),
        ("MYELUM_HOOK_CONTEXT", "1"),
    ];

    // 1. Absent consent: `--require-stored-consent` AND `MYELUM_HOOK_CONTEXT=1` MUST make 0 dials.
    assert_eq!(
        run_rerank(&env, &[], true, &ambient)["stats"]["offline"],
        true
    );
    assert_eq!(
        run_rerank(&env, &[], false, &hook_env)["stats"]["offline"],
        true
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2. Saved local consent allows literal 127.0.0.1, rejects localhost (no override!).
    assert!(env.run(&["consent", "set", "local"]).status.success());
    assert_eq!(
        run_rerank(&env, &[], true, &ambient)["stats"]["offline"],
        false
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let localhost_cfg = env.root.join("hook-localhost.toml");
    fs::write(
        &localhost_cfg,
        format!(
            "offline = false\n[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://localhost:{port}/v1\"\ndecision_model = \"local-mock\"\ntimeout_ms = 2000\n"
        ),
    )
    .expect("write localhost cfg");
    let cfg_str = localhost_cfg.to_str().expect("utf8");
    assert_eq!(
        run_rerank(&env, &["--config", cfg_str], true, &ambient)["stats"]["offline"],
        true
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. Revoked consent returns to 0 dials; direct human `decide` still retains per-call consent.
    assert!(env.run(&["consent", "revoke"]).status.success());
    assert_eq!(
        run_rerank(&env, &[], true, &ambient)["stats"]["offline"],
        true
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    assert_eq!(
        run_rerank(&env, &[], false, &ambient)["stats"]["offline"],
        false
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn diagnostics_do_not_inspect_credentials_when_denied_offline_or_unauthorized() {
    let env = TestEnv::new(19999);
    let ambient = [("OPENAI_API_KEY", "sk-canary-never-inspect-under-denial")];

    // 1. Default off consent: `config show` and `doctor` report uninspected (null) despite env + ai-keys.env.
    let show = env.run_in(&env.repo, &["config", "show"], &ambient);
    assert!(show.status.success());
    let show_json = parse_stdout(&show);
    assert_eq!(
        show_json["effective"]["reflex"]["api_key_present"],
        Value::Null
    );
    assert_eq!(
        show_json["effective"]["reflex"]["api_key_status"],
        "uninspected_egress_denied"
    );

    let doc = env.run_in(
        &env.repo,
        &["doctor", "--explain-egress", "--json"],
        &ambient,
    );
    assert!(doc.status.success());
    let doc_json = parse_stdout(&doc);
    assert_eq!(doc_json["reflex"]["api_key_present"], Value::Null);
    assert_eq!(
        doc_json["reflex"]["api_key_status"],
        "uninspected_egress_denied"
    );

    // 2. Even with saved remote consent, `--offline` and `.myelum/no-egress` suppress inspection.
    assert!(env.run(&["consent", "set", "remote"]).status.success());
    let doc_off = env.run_in(&env.repo, &["--offline", "doctor", "--json"], &ambient);
    assert!(doc_off.status.success());
    let off_json = parse_stdout(&doc_off);
    assert_eq!(off_json["reflex"]["api_key_present"], Value::Null);
    assert_eq!(
        off_json["reflex"]["api_key_status"],
        "uninspected_egress_denied"
    );

    let sentinel_repo = env.root.join("sentinel-diag-repo");
    env.init_repo_at(&sentinel_repo);
    fs::create_dir_all(sentinel_repo.join(".myelum")).expect("mkdir .myelum");
    fs::write(sentinel_repo.join(".myelum/no-egress"), "").expect("write sentinel");
    let doc_sent = env.run_in(&sentinel_repo, &["doctor", "--json"], &ambient);
    assert!(doc_sent.status.success());
    assert_eq!(
        parse_stdout(&doc_sent)["reflex"]["api_key_present"],
        Value::Null
    );

    // 3. When permitted (`local` for literal 127.0.0.1), standard build inspects cleanly.
    assert!(env.run(&["consent", "set", "local"]).status.success());
    let doc_ok = env.run_in(&env.repo, &["doctor", "--json"], &ambient);
    assert!(doc_ok.status.success());
    let ok_json = parse_stdout(&doc_ok);
    if cfg!(feature = "reflex") {
        assert_eq!(ok_json["reflex"]["api_key_present"], true);
        assert_eq!(ok_json["reflex"]["api_key_status"], "present");
    } else {
        assert_eq!(ok_json["reflex"]["api_key_present"], Value::Null);
    }
}

#[cfg(all(unix, feature = "reflex"))]
#[test]
fn hard_blocks_preserved_across_multicall_and_explicit_config() {
    use std::os::unix::fs::symlink;

    let (port, hits, stop, handle) = spawn_mock_chat_server();
    let env = TestEnv::new(port);
    write_sample_boot(&env.repo);

    let bin_dir = env.root.join("compat-bin");
    fs::create_dir_all(&bin_dir).expect("mkdir bin");
    let decide_link = bin_dir.join("decide");
    symlink(&env.bin, &decide_link).expect("symlink decide");

    let explicit_enabling = env.root.join("explicit-enable.toml");
    fs::write(
        &explicit_enabling,
        format!(
            "offline = false\n[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\ndecision_model = \"local-mock\"\ntimeout_ms = 2000\n"
        ),
    )
    .expect("write explicit");

    // 1. User `reflex.enabled = false` blocks unified, multicall `decide`, AND explicit `--config`.
    fs::write(
        &env.user_cfg,
        "offline = false\n[reflex]\nenabled = false\n",
    )
    .expect("disable user");
    for (bin, args) in [
        (
            env.bin.as_path(),
            &[
                "decide",
                "rerank-engram",
                "--boot-json",
                "boot.json",
                "--task",
                "blocked",
            ][..],
        ),
        (
            decide_link.as_path(),
            &[
                "rerank-engram",
                "--boot-json",
                "boot.json",
                "--task",
                "blocked",
            ][..],
        ),
        (
            env.bin.as_path(),
            &[
                "--config",
                explicit_enabling.to_str().expect("utf8"),
                "decide",
                "rerank-engram",
                "--boot-json",
                "boot.json",
                "--task",
                "blocked",
            ][..],
        ),
    ] {
        let out = env.exec((bin, &env.repo, &env.home), args, &[], None);
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {args:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    // 2. User `offline = true` survives explicit `--config` with `--reflex=remote`.
    fs::write(&env.user_cfg, "offline = true\n[reflex]\nenabled = true\n").expect("offline user");
    let off_exp = env.run(&[
        "--config",
        explicit_enabling.to_str().expect("utf8"),
        "--reflex=remote",
        "preflight",
        "--brief",
        "user offline beats explicit config",
    ]);
    assert!(off_exp.status.success());
    assert_eq!(parse_stdout(&off_exp)["sockets_dialed"], 0);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[cfg(all(unix, feature = "reflex"))]
#[test]
fn unset_home_denies_cwd_consent_and_root_rerank_works_with_myelum_only_path() {
    use std::os::unix::fs::symlink;

    let (port, hits, stop, handle) = spawn_mock_chat_server();
    let env = TestEnv::new(port);
    let explicit_enabling = env.root.join("explicit-enable.toml");
    fs::write(
        &explicit_enabling,
        format!(
            "offline = false\n[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\ndecision_model = \"local-mock\"\ntimeout_ms = 2000\n"
        ),
    )
    .expect("write explicit");

    // 1. Unset HOME/USERPROFILE/XDG_CONFIG_HOME CANNOT read a CWD-relative `~/...` consent file.
    let decoy_consent = env.repo.join("~/.config/myelum/reflex-consent.toml");
    fs::create_dir_all(decoy_consent.parent().expect("parent")).expect("mkdir decoy");
    fs::write(&decoy_consent, "mode = \"remote\"\n").expect("write decoy consent");

    let mut cmd = Command::new(&env.bin);
    cmd.current_dir(&env.repo)
        .env_clear()
        .env("ENGRAM_DATA_DIR", &env.data_dir)
        .args([
            "--config",
            explicit_enabling.to_str().expect("utf8"),
            "preflight",
            "--brief",
            "unset home",
        ])
        .stdin(Stdio::null());
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    let unset_pf = cmd.output().expect("run unset home preflight");
    assert!(unset_pf.status.success());
    let unset_json = parse_stdout(&unset_pf);
    assert_eq!(unset_json["sockets_dialed"], 0, "{unset_json}");
    assert_eq!(unset_json["offline"], true, "{unset_json}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2. P1 Bonus: root-based reranking works on an isolated PATH containing ONLY `myelum`.
    let iso_bin = env.root.join("myelum-only-path");
    fs::create_dir_all(&iso_bin).expect("mkdir iso_bin");
    symlink(&env.bin, iso_bin.join("myelum")).expect("symlink myelum");
    let rr = env.run_in(
        &env.repo,
        &[
            "--offline",
            "--config",
            explicit_enabling.to_str().expect("utf8"),
            "decide",
            "rerank-engram",
            "--root",
            env.repo.to_str().expect("utf8"),
            "--task",
            "root based rerank with myelum only path",
        ],
        &[("PATH", iso_bin.to_str().expect("utf8"))],
    );
    assert!(
        rr.status.success(),
        "root-based rerank failed on myelum-only PATH: stderr={} stdout={}",
        String::from_utf8_lossy(&rr.stderr),
        String::from_utf8_lossy(&rr.stdout)
    );
    let rr_json = parse_stdout(&rr);
    assert_eq!(rr_json["ok"], true, "{rr_json}");
    assert_eq!(rr_json["packet"]["ok"], true, "{rr_json}");

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[cfg(feature = "reflex")]
#[test]
fn blocked_project_trust_suppresses_diagnostic_credential_inspection_even_with_saved_consent() {
    let (port, hits, stop, handle) = spawn_mock_chat_server();
    let env = TestEnv::new(port);

    // Save remote consent AND put an untrusted sensitive project config in env.repo.
    let set = env.run(&["consent", "set", "remote"]);
    assert!(set.status.success());
    fs::write(
        env.repo.join("myelum.toml"),
        format!(
            "offline = true\n[reflex]\nenabled = false\nbase_url = \"http://127.0.0.1:{port}/v1\"\n"
        ),
    )
    .expect("write untrusted project myelum.toml");

    // Even with saved remote consent AND ambient API keys, doctor must treat blocked
    // project trust as an unconditional uninspected diagnostic state (never reading credentials).
    let doc = env.run_in(
        &env.repo,
        &["doctor", "--json", "--explain-egress"],
        &[
            ("OPENAI_API_KEY", "sk-must-never-be-inspected"),
            ("OPENROUTER_API_KEY", "sk-or-v1-must-never-be-inspected"),
        ],
    );
    assert!(!doc.status.success(), "blocked trust doctor must fail");
    let doc_json = parse_stdout(&doc);
    assert_eq!(doc_json["ok"], false, "{doc_json}");
    assert_eq!(
        doc_json["egress_explain"]["project_config_trust"]["blocked"], true,
        "{doc_json}"
    );
    assert!(
        doc_json["reflex"]["api_key_present"].is_null(),
        "blocked trust must NOT inspect credentials: {doc_json}"
    );
    assert_eq!(
        doc_json["reflex"]["api_key_status"], "uninspected_project_trust_blocked",
        "{doc_json}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[cfg(all(unix, feature = "reflex"))]
fn invoking_project_entrypoints<'a>(
    env: &'a TestEnv,
    decide_link: &'a Path,
    explicit_str: &'a str,
    ext_boot_str: &'a str,
    task: &'a str,
) -> [(&'a Path, Vec<&'a str>); 3] {
    [
        (
            env.bin.as_path(),
            vec![
                "decide",
                "rerank-engram",
                "--boot-json",
                ext_boot_str,
                "--task",
                task,
            ],
        ),
        (
            decide_link,
            vec!["rerank-engram", "--boot-json", ext_boot_str, "--task", task],
        ),
        (
            env.bin.as_path(),
            vec![
                "--config",
                explicit_str,
                "decide",
                "rerank-engram",
                "--boot-json",
                ext_boot_str,
                "--task",
                task,
            ],
        ),
    ]
}

#[cfg(all(unix, feature = "reflex"))]
#[test]
fn external_boot_json_preserves_invoking_project_restrictions_across_all_entrypoints() {
    use std::os::unix::fs::symlink;

    let (port, hits, stop, handle) = spawn_mock_chat_server();
    let env = TestEnv::new(port);
    assert!(env.run(&["consent", "set", "remote"]).status.success());

    let external_dir = env.root.join("external-payload");
    fs::create_dir_all(&external_dir).expect("mkdir external");
    let ext_boot = external_dir.join("boot.json");
    fs::write(
        &ext_boot,
        r#"{"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","heat":900,"title":"A","text":"alpha"},{"id":"DEC-2","kind":"decision","heat":800,"title":"B","text":"beta"}]}}"#,
    )
    .expect("write ext boot");

    let decide_link = env.root.join("decide-invoking-check");
    symlink(&env.bin, &decide_link).expect("symlink decide");
    let explicit_enabling = env.root.join("explicit-allow-invoking.toml");
    fs::write(
        &explicit_enabling,
        format!(
            "offline = false\n[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\ndecision_model = \"local-mock\"\ntimeout_ms = 2000\n"
        ),
    )
    .expect("write explicit allow");
    let explicit_str = explicit_enabling.to_str().expect("utf8");
    let ext_boot_str = ext_boot.to_str().expect("utf8");

    // 1. Invoking project `reflex.enabled = false` survives external --boot-json everywhere.
    fs::write(
        env.repo.join("myelum.toml"),
        "offline = false\n[reflex]\nenabled = false\n",
    )
    .expect("write invoking reflex disabled");
    for (bin, args) in invoking_project_entrypoints(
        &env,
        &decide_link,
        explicit_str,
        ext_boot_str,
        "invoking disabled",
    ) {
        let out = env.exec((bin, &env.repo, &env.home), &args, &[], None);
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {args:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    // 2. Invoking project `offline = true` survives external --boot-json everywhere (0 dials).
    fs::write(
        env.repo.join("myelum.toml"),
        "offline = true\n[reflex]\nenabled = true\n",
    )
    .expect("write invoking offline");
    for (bin, args) in invoking_project_entrypoints(
        &env,
        &decide_link,
        explicit_str,
        ext_boot_str,
        "invoking offline",
    ) {
        let out = env.exec((bin, &env.repo, &env.home), &args, &[], None);
        assert!(
            out.status.success(),
            "expected offline fallback for {args:?}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(parse_stdout(&out)["stats"]["offline"], true);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}
