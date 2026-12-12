#![forbid(unsafe_code)]
//! Egress permit, ambient key gating (env + disk `ai-keys.env`), literal IPv4 loopback
//! enforcement, dual-sentinel (`.engram/no-egress` + `.myelum/no-egress`), and explicit
//! `decide` CLI consent tests using counting mock transports.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use engram_reflex::{
    Client, Config, DECIDE_OFFLINE_ENV, DecisionRequest, DecisionTransport,
    ENGRAM_RERANK_OFFLINE_ENV, EgressPermit, Provider, Question, RerankResult, SecretString,
    WorkflowOptions, rerank_engram,
};
use serde_json::{Value, json};
use tempfile::TempDir;

#[derive(Debug)]
struct CountingMockTransport {
    calls: AtomicU64,
    urls: Mutex<Vec<String>>,
    reply_status: u16,
    reply_body: Vec<u8>,
}

impl CountingMockTransport {
    fn ok_openrouter() -> Arc<Self> {
        let body = json!({
            "model": "mock/decider",
            "answers": {
                "m_0": { "type": "score", "score": 2.5, "confidence": 0.95 }
            },
            "usage": { "input_tokens": 42, "cost": 0.0 }
        })
        .to_string()
        .into_bytes();
        Arc::new(Self {
            calls: AtomicU64::new(0),
            urls: Mutex::new(Vec::new()),
            reply_status: 200,
            reply_body: body,
        })
    }

    fn ok_openai_compat() -> Arc<Self> {
        let inner = json!({
            "answers": [{ "id": "m_0", "score": 2.5 }]
        })
        .to_string();
        let body = json!({
            "id": "chatcmpl-mock",
            "object": "chat.completion",
            "model": "local-mock",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": inner },
                "finish_reason": "stop"
            }]
        })
        .to_string()
        .into_bytes();
        Arc::new(Self {
            calls: AtomicU64::new(0),
            urls: Mutex::new(Vec::new()),
            reply_status: 200,
            reply_body: body,
        })
    }

    fn call_count(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
}

impl DecisionTransport for CountingMockTransport {
    fn post_json(
        &self,
        url: &str,
        _auth_header: Option<(&'static str, &str)>,
        _body: &[u8],
        _timeout: Duration,
    ) -> Result<(u16, Vec<u8>), (bool, String)> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut urls) = self.urls.lock() {
            urls.push(url.to_owned());
        }
        Ok((self.reply_status, self.reply_body.clone()))
    }
}

fn sample_request() -> DecisionRequest {
    let mut questions = BTreeMap::new();
    questions.insert(
        "m_0".to_owned(),
        Question::score("Relevant?", ["0: no", "1: low", "2: med", "3: high"]),
    );
    DecisionRequest {
        text: "Check egress enforcement".to_owned(),
        questions,
        ..DecisionRequest::default()
    }
}

fn sample_boot_packet() -> Value {
    json!({
        "v": 1,
        "ok": true,
        "data": {
            "hot": [
                { "id": "DEC-1", "kind": "decision", "text": "Enforce explicit egress consent." }
            ]
        },
        "truncated": false
    })
}

fn spawn_loopback_chat_server() -> (u16, Arc<AtomicU64>, Arc<AtomicBool>, thread::JoinHandle<()>) {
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
            let mut buf = [0u8; 16384];
            let _ = stream.read(&mut buf);
            let inner = json!({
                "answers": [{ "id": "m_0", "score": 2.5 }]
            })
            .to_string();
            let body = json!({
                "id": "chatcmpl-test",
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

#[test]
fn denied_permit_blocks_ambient_env_and_disk_secrets_with_zero_dials_and_zero_fallbacks() {
    let tmp = TempDir::new().expect("tempdir");
    let secrets_path = tmp.path().join("ai-keys.env");
    fs::write(
        &secrets_path,
        "OPENROUTER_API_KEY=sk-or-disk-key-123\nOPENAI_API_KEY=sk-oa-disk-key-456\nGEMINI_API_KEY=gm-disk-key-789\n",
    )
    .expect("write ai-keys.env");

    let transport = CountingMockTransport::ok_openrouter();
    let cfg = Config {
        secrets_file: secrets_path.to_string_lossy().into_owned(),
        ..Config::default()
    };
    // Default Config has EgressPermit::Denied even with explicit api_key override + on-disk ai-keys.env.
    let client = Client::new(cfg)
        .expect("client")
        .with_api_key(Provider::OpenRouter, SecretString::new("sk-or-override"))
        .with_transport(Arc::clone(&transport) as Arc<dyn DecisionTransport>);

    assert_eq!(client.egress_permit(), EgressPermit::Denied);

    let resp = client.decide(&sample_request());
    assert!(!resp.ok);
    assert!(resp.offline, "denied permit must report offline=true");
    assert_eq!(
        transport.call_count(),
        0,
        "denied permit MUST make 0 transport calls"
    );
    assert_eq!(client.sockets_dialed(), 0);

    // Failover path MUST make 0 primary dials AND 0 fallback dials.
    let dl = Instant::now() + Duration::from_secs(5);
    let failover = client.decide_with_failover_deadline(
        &sample_request(),
        "primary/model",
        "fallback/model",
        dl,
    );
    assert!(!failover.response.ok);
    assert!(failover.response.offline);
    assert!(!failover.failover_used);
    assert_eq!(
        failover.attempts, 0,
        "denied permit MUST attempt 0 provider failovers"
    );
    assert_eq!(transport.call_count(), 0);

    // `rerank_engram` falls back locally with 0 transport calls.
    let rerank = rerank_engram(
        &client,
        &sample_boot_packet(),
        "enforce egress",
        10,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("offline rerank fallback");
    let RerankResult::Filtered { stats, .. } = rerank else {
        panic!("expected filtered result");
    };
    assert!(stats.offline);
    assert!(stats.fallback_used);
    assert_eq!(transport.call_count(), 0);
}

#[test]
fn loopback_permit_allows_literal_ipv4_127_0_0_1_only_and_gates_disk_secrets() {
    let tmp = TempDir::new().expect("tempdir");
    let secrets_path = tmp.path().join("ai-keys.env");
    fs::write(
        &secrets_path,
        "OPENROUTER_API_KEY=sk-or-disk-key-123\nOPENAI_API_KEY=sk-oa-disk-key-456\n",
    )
    .expect("write ai-keys.env");
    let secrets_str = secrets_path.to_string_lossy().into_owned();

    // 1. Literal 127.0.0.1 is permitted under EgressPermit::Loopback.
    let ok_transport = CountingMockTransport::ok_openai_compat();
    let ipv4_client = Client::new(Config {
        default_text_provider: Provider::OpenAiCompatible,
        default_text_model: "local-mock".to_owned(),
        base_url: Some("http://127.0.0.1:11434/v1".to_owned()),
        secrets_file: secrets_str.clone(),
        ..Config::default()
    })
    .expect("ipv4 client")
    .with_egress_permit(EgressPermit::Loopback)
    .with_transport(Arc::clone(&ok_transport) as Arc<dyn DecisionTransport>);
    let ok_resp = ipv4_client.decide(&sample_request());
    assert!(
        ok_resp.ok,
        "127.0.0.1 must succeed under Loopback: {:?}",
        ok_resp.error
    );
    assert_eq!(ok_transport.call_count(), 1);

    // 2. `localhost`, `[::1]`, and remote endpoints MUST be denied with 0 dials & 0 fallbacks.
    for (provider, url) in [
        (Provider::OpenAiCompatible, "http://localhost:11434/v1"),
        (Provider::OpenAiCompatible, "http://[::1]:11434/v1"),
        (Provider::OpenAiCompatible, "https://api.openai.com/v1"),
        (
            Provider::OpenRouter,
            "https://openrouter.ai/api/alpha/decisions",
        ),
    ] {
        let blocked_transport = CountingMockTransport::ok_openai_compat();
        let client = Client::new(Config {
            default_text_provider: provider,
            default_text_model: "local-mock".to_owned(),
            base_url: Some(url.to_owned()),
            secrets_file: secrets_str.clone(),
            ..Config::default()
        })
        .expect("client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_transport(Arc::clone(&blocked_transport) as Arc<dyn DecisionTransport>);

        let dl = Instant::now() + Duration::from_secs(5);
        let res =
            client.decide_with_failover_deadline(&sample_request(), "primary/m", "fallback/m", dl);
        assert!(!res.response.ok, "Loopback permit MUST deny {url}");
        assert!(
            res.response.offline,
            "Loopback denial must mark offline=true for {url}"
        );
        assert_eq!(
            res.attempts, 0,
            "Loopback denial must have 0 failover attempts for {url}"
        );
        assert_eq!(
            blocked_transport.call_count(),
            0,
            "Loopback denial must make 0 dials for {url}"
        );
        assert_eq!(client.sockets_dialed(), 0);
    }

    // 3. Remote permit allows validated remote endpoint (mock transport proves dispatch path).
    let remote_transport = CountingMockTransport::ok_openrouter();
    let remote_client = Client::new(Config {
        default_text_provider: Provider::OpenRouter,
        secrets_file: secrets_str,
        ..Config::default()
    })
    .expect("remote client")
    .with_egress_permit(EgressPermit::Remote)
    .with_transport(Arc::clone(&remote_transport) as Arc<dyn DecisionTransport>);
    let remote_resp = remote_client.decide(&sample_request());
    assert!(
        remote_resp.ok,
        "Remote permit must allow OpenRouter: {:?}",
        remote_resp.error
    );
    assert_eq!(remote_transport.call_count(), 1);
}

fn setup_decide_test_env(port: u16) -> (TempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(home.join(".config/secrets")).expect("mkdir secrets");
    fs::create_dir_all(repo.join(".git")).expect("mkdir .git");

    let secrets_file = home.join(".config/secrets/ai-keys.env");
    fs::write(&secrets_file, "OPENAI_API_KEY=sk-disk-decide-test\n").expect("write ai-keys.env");

    let cfg_path = tmp.path().join("decide.json");
    fs::write(
        &cfg_path,
        json!({
            "default_text_provider": "openai-compatible",
            "default_text_model": "local-mock",
            "base_url": format!("http://127.0.0.1:{port}/v1"),
            "secrets_file": secrets_file.to_string_lossy(),
            "timeout_ms": 2000
        })
        .to_string(),
    )
    .expect("write decide.json");
    let boot_path = repo.join("boot.json");
    fs::write(&boot_path, sample_boot_packet().to_string()).expect("write boot.json");
    (tmp, home, repo, cfg_path, boot_path)
}

fn run_decide_bin(
    cwd: &std::path::Path,
    home: &std::path::Path,
    cfg_path: &std::path::Path,
    boot_path: &std::path::Path,
    extra_args: &[&str],
    extra_env: &[(&str, &str)],
) -> std::process::Output {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let mut cmd = Command::new(&bin);
    cmd.current_dir(cwd)
        .args(["--config", cfg_path.to_str().expect("utf8")])
        .args(extra_args)
        .args([
            "rerank-engram",
            "--boot-json",
            boot_path.to_str().expect("utf8"),
            "--task",
            "check decide consent",
        ])
        .env("HOME", home)
        .env_remove("MYELUM_OFFLINE")
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .env_remove("MYELUM_NO_REFLEX")
        .stdin(Stdio::null());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run decide")
}

#[test]
fn decide_cli_explicit_call_consents_for_that_call_unless_offline_or_no_reflex() {
    let (port, hits, stop, handle) = spawn_loopback_chat_server();
    let (_tmp, home, repo, cfg_path, boot_path) = setup_decide_test_env(port);

    let ok_out = run_decide_bin(&repo, &home, &cfg_path, &boot_path, &[], &[]);
    assert!(
        ok_out.status.success(),
        "explicit decide failed: stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).expect("parse json");
    assert_eq!(ok_json["stats"]["offline"], false);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(
        !home.join(".config/myelum/reflex-consent.toml").exists(),
        "explicit decide consent must be for that call only, never persisting consent file"
    );

    for (args, env_pairs, expect_fail) in [
        (&["--offline"][..], &[][..], false),
        (&["--reflex=off"][..], &[][..], false),
        (&[][..], &[("DECIDE_OFFLINE", "1")][..], false),
        (&[][..], &[("MYELUM_OFFLINE", "1")][..], false),
        (&["--no-reflex"][..], &[][..], true),
        (&[][..], &[("MYELUM_NO_REFLEX", "1")][..], true),
    ] {
        let before = hits.load(Ordering::SeqCst);
        let out = run_decide_bin(&repo, &home, &cfg_path, &boot_path, args, env_pairs);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            before,
            "decide MUST make 0 dials for args={args:?} env={env_pairs:?}"
        );
        if expect_fail {
            assert!(
                !out.status.success(),
                "expected non-zero exit for {args:?}/{env_pairs:?}"
            );
        } else {
            assert!(out.status.success());
            let parsed: Value = serde_json::from_slice(&out.stdout).expect("json");
            assert_eq!(parsed["stats"]["offline"], true);
        }
    }

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn decide_cli_dual_sentinels_and_linked_worktree_parent_unconditionally_block() {
    let (port, hits, stop, handle) = spawn_loopback_chat_server();
    let (tmp, home, repo, cfg_path, boot_path) = setup_decide_test_env(port);

    // `.myelum/no-egress` blocks explicit `decide` even with `--reflex=remote`.
    fs::create_dir_all(repo.join(".myelum")).expect("mkdir .myelum");
    fs::write(repo.join(".myelum/no-egress"), "").expect("write .myelum/no-egress");
    let blocked_myelum = run_decide_bin(
        &repo,
        &home,
        &cfg_path,
        &boot_path,
        &["--reflex=remote"],
        &[],
    );
    assert!(blocked_myelum.status.success());
    let parsed_myelum: Value = serde_json::from_slice(&blocked_myelum.stdout).expect("json");
    assert_eq!(parsed_myelum["stats"]["offline"], true);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // Linked worktree parent `.myelum/no-egress` also blocks explicit `decide`.
    let git_wt = repo.join(".git/worktrees/wt1");
    fs::create_dir_all(&git_wt).expect("mkdir git wt");
    fs::write(git_wt.join("commondir"), "../..\n").expect("commondir");
    let wt = tmp.path().join("linked-wt");
    fs::create_dir_all(&wt).expect("mkdir wt");
    fs::write(wt.join(".git"), format!("gitdir: {}\n", git_wt.display())).expect("wt .git");
    let wt_boot = wt.join("boot.json");
    fs::write(&wt_boot, sample_boot_packet().to_string()).expect("wt boot");
    let wt_out = run_decide_bin(&wt, &home, &cfg_path, &wt_boot, &["--reflex=remote"], &[]);
    assert!(wt_out.status.success());
    let wt_json: Value = serde_json::from_slice(&wt_out.stdout).expect("wt json");
    assert_eq!(wt_json["stats"]["offline"], true);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // `.engram/no-egress` blocks identically.
    fs::remove_file(repo.join(".myelum/no-egress")).expect("rm .myelum/no-egress");
    fs::create_dir_all(repo.join(".engram")).expect("mkdir .engram");
    fs::write(repo.join(".engram/no-egress"), "").expect("write .engram/no-egress");
    let blocked_engram = run_decide_bin(
        &repo,
        &home,
        &cfg_path,
        &boot_path,
        &["--reflex=remote"],
        &[],
    );
    assert!(blocked_engram.status.success());
    let parsed_engram: Value = serde_json::from_slice(&blocked_engram.stdout).expect("json");
    assert_eq!(parsed_engram["stats"]["offline"], true);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn standalone_decide_enforces_myelum_hard_blocks_and_require_stored_consent() {
    let (port, hits, stop, handle) = spawn_loopback_chat_server();
    let (tmp, home, repo, cfg_path, boot_path) = setup_decide_test_env(port);
    fs::create_dir_all(home.join(".config/myelum")).expect("mkdir .config/myelum");

    // 1. Project `reflex.enabled = false` blocks standalone `decide` even with explicit `--config`.
    fs::write(repo.join("myelum.toml"), "reflex.enabled = false\n").expect("write proj disable");
    let proj_disabled = run_decide_bin(&repo, &home, &cfg_path, &boot_path, &[], &[]);
    assert!(!proj_disabled.status.success());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    fs::remove_file(repo.join("myelum.toml")).expect("rm proj myelum.toml");

    // 2. User `~/.config/myelum/config.toml` `reflex.enabled = false` blocks standalone `decide`.
    let user_cfg = home.join(".config/myelum/config.toml");
    fs::write(&user_cfg, "[reflex]\nenabled = false\n").expect("write user disable");
    let user_disabled = run_decide_bin(&repo, &home, &cfg_path, &boot_path, &[], &[]);
    assert!(!user_disabled.status.success());
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 3. User `offline = true` forces standalone `decide` offline (0 dials).
    fs::write(&user_cfg, "offline = true\n").expect("write user offline");
    let user_off = run_decide_bin(&repo, &home, &cfg_path, &boot_path, &[], &[]);
    assert!(user_off.status.success());
    let off_json: Value = serde_json::from_slice(&user_off.stdout).expect("json");
    assert_eq!(off_json["stats"]["offline"], true);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    fs::remove_file(&user_cfg).expect("rm user cfg");

    // 4. Standalone `decide --require-stored-consent` & `MYELUM_HOOK_CONTEXT=1`:
    //    absent consent -> 0 dials; saved `local` consent -> allows 127.0.0.1; revoked -> 0 dials.
    let hook_absent = run_decide_bin(
        &repo,
        &home,
        &cfg_path,
        &boot_path,
        &["--require-stored-consent"],
        &[],
    );
    assert!(hook_absent.status.success());
    let absent_json: Value = serde_json::from_slice(&hook_absent.stdout).expect("json");
    assert_eq!(absent_json["stats"]["offline"], true);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let hook_env_absent = run_decide_bin(
        &repo,
        &home,
        &cfg_path,
        &boot_path,
        &[],
        &[("MYELUM_HOOK_CONTEXT", "1")],
    );
    assert!(hook_env_absent.status.success());
    let env_absent_json: Value = serde_json::from_slice(&hook_env_absent.stdout).expect("json");
    assert_eq!(env_absent_json["stats"]["offline"], true);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let consent_path = home.join(".config/myelum/reflex-consent.toml");
    myelum_core::save_reflex_consent(&consent_path, myelum_core::ReflexMode::Local)
        .expect("save local consent");
    let hook_local = run_decide_bin(
        &repo,
        &home,
        &cfg_path,
        &boot_path,
        &["--require-stored-consent"],
        &[],
    );
    assert!(hook_local.status.success());
    let local_json: Value = serde_json::from_slice(&hook_local.stdout).expect("json");
    assert_eq!(local_json["stats"]["offline"], false);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    myelum_core::revoke_reflex_consent(&consent_path).expect("revoke consent");
    let hook_revoked = run_decide_bin(
        &repo,
        &home,
        &cfg_path,
        &boot_path,
        &["--require-stored-consent"],
        &[],
    );
    assert!(hook_revoked.status.success());
    let revoked_json: Value = serde_json::from_slice(&hook_revoked.stdout).expect("json");
    assert_eq!(revoked_json["stats"]["offline"], true);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 5. External --boot-json outside invoking `repo` MUST still enforce invoking `repo/myelum.toml`
    //    `reflex.enabled = false` and `offline = true` locks!
    let external_dir = tmp.path().join("external-boot-dir");
    fs::create_dir_all(&external_dir).expect("mkdir external");
    let ext_boot = external_dir.join("boot.json");
    fs::write(&ext_boot, sample_boot_packet().to_string()).expect("write external boot");

    fs::write(repo.join("myelum.toml"), "[reflex]\nenabled = false\n")
        .expect("write invoking reflex disabled");
    let ext_disabled = run_decide_bin(&repo, &home, &cfg_path, &ext_boot, &[], &[]);
    assert!(
        !ext_disabled.status.success(),
        "external boot-json must honor invoking project reflex.enabled=false"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    fs::write(repo.join("myelum.toml"), "offline = true\n").expect("write invoking offline");
    let ext_offline = run_decide_bin(&repo, &home, &cfg_path, &ext_boot, &[], &[]);
    assert!(ext_offline.status.success());
    let ext_off_json: Value = serde_json::from_slice(&ext_offline.stdout).expect("json");
    assert_eq!(ext_off_json["stats"]["offline"], true, "{ext_off_json}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}
