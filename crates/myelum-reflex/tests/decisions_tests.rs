#![forbid(unsafe_code)]
//! Comprehensive offline unit + local loopback HTTP mock server integration tests.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

use engram_reflex::secret::{expand_tilde_with_env, load_api_key_with_env, parse_env_file};
use engram_reflex::{
    Client, Config, DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, DECIDE_BASE_URL_ENV,
    DECIDE_CUSTOM_API_KEY_ENV, DECIDE_OFFLINE_ENV, DEFAULT_RERANK_FALLBACK_MODEL,
    DEFAULT_RERANK_MODEL, DecisionRequest, ENGRAM_RERANK_OFFLINE_ENV, EgressPermit, Provider,
    Question, RerankResult, SecretString, SentinelCheck, WorkflowOptions, check_no_egress_sentinel,
    find_no_egress_sentinel, rerank_engram, validate_base_url, validate_base_url_with_policy,
};

#[derive(Debug, Clone)]
struct CapturedRequest {
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

struct MockReply {
    status: u16,
    body: String,
    delay: Duration,
}

impl MockReply {
    fn ok_json(val: Value) -> Self {
        Self {
            status: 200,
            body: val.to_string(),
            delay: Duration::ZERO,
        }
    }

    fn status_json(status: u16, val: Value) -> Self {
        Self {
            status,
            body: val.to_string(),
            delay: Duration::ZERO,
        }
    }
}

struct MockServer {
    addr: SocketAddr,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start<F>(expected_requests: usize, handler: F) -> Self
    where
        F: Fn(&CapturedRequest) -> MockReply + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        let handle = thread::spawn(move || {
            for _ in 0..expected_requests {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let req = read_http_request(&mut stream);
                captured_clone.lock().expect("lock").push(req.clone());
                let reply = handler(&req);
                if !reply.delay.is_zero() {
                    thread::sleep(reply.delay);
                }
                let reason = match reply.status {
                    200 => "OK",
                    401 => "Unauthorized",
                    500 => "Internal Server Error",
                    _ => "Error",
                };
                let raw = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.status,
                    reason,
                    reply.body.len(),
                    reply.body
                );
                let _ = stream.write_all(raw.as_bytes());
                let _ = stream.flush();
            }
        });

        Self {
            addr,
            captured,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn captured(&self) -> Vec<CapturedRequest> {
        self.captured.lock().expect("lock").clone()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> CapturedRequest {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;

    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&buf[..pos]);
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && buf.len() >= end + content_length
        {
            break;
        }
    }

    let end = header_end.unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..end]);
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_owned();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let body_bytes = if end <= buf.len() {
        &buf[end..buf.len().min(end + content_length)]
    } else {
        &[]
    };
    CapturedRequest {
        path,
        headers,
        body: String::from_utf8_lossy(body_bytes).into_owned(),
    }
}

fn sample_boot_packet() -> Value {
    json!({
        "v": 1,
        "ok": true,
        "data": {
            "snapshot": "abc123",
            "asOf": "2026-12-06T08:00:00Z",
            "hot": [
                {
                    "id": "INV-pinned",
                    "kind": "invariant",
                    "pinned": true,
                    "heat": 1000,
                    "text": "Always run cargo fmt, clippy, nextest, deny."
                },
                {
                    "id": "INV-wal",
                    "kind": "invariant",
                    "heat": 950,
                    "text": "Writable SQLite closes must keep WAL sidecars with SidecarKeeper."
                },
                {
                    "id": "DEC-web-1",
                    "kind": "decision",
                    "heat": 850,
                    "title": "Keep old React sources in web/",
                    "text": "Owner chose to keep unused React sources in web/."
                },
                {
                    "id": "DEC-web-2",
                    "kind": "decision",
                    "heat": 840,
                    "title": "Prototype v4 shelf-life chart",
                    "text": "Replace half-life curves with shelf-life chart on product site."
                },
                {
                    "id": "F-lease",
                    "kind": "finding",
                    "heat": 780,
                    "title": "Rust lease replay edge case",
                    "text": "Lease fencing tokens must reject stale replay after TTL expiry."
                }
            ],
            "ready": [{"id": "T-1", "title": "Fix WAL locking"}],
            "latestHandoff": {"id": "84", "summary": "Completed audits."}
        },
        "truncated": false
    })
}

#[test]
fn secret_string_always_redacts_in_debug_and_display() {
    let secret = SecretString::new("sk-or-v1-never-print-this-123456");
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert!(!format!("{secret:?}").contains("never-print"));
}

#[test]
fn config_defaults_validation_and_anthropic_env_refusal() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = Config::load(Some(&tmp.path().join("missing.json"))).expect("defaults");
    assert_eq!(cfg.default_text_provider, Provider::OpenRouter);
    assert_eq!(cfg.default_multimodal_provider, Provider::Gemini);
    assert_eq!(cfg.timeout_ms, 5000);

    let bad_provider = tmp.path().join("bad-provider.json");
    std::fs::write(&bad_provider, r#"{"default_text_provider":"bogus"}"#).expect("write");
    assert!(Config::load(Some(&bad_provider)).is_err());

    let bad_anthropic = tmp.path().join("bad-anthropic.json");
    std::fs::write(
        &bad_anthropic,
        r#"{"secrets_file":"~/.config/secrets/anthropic.env"}"#,
    )
    .expect("write");
    let err = Config::load(Some(&bad_anthropic)).expect_err("must refuse anthropic.env");
    assert!(err.contains("anthropic.env"));
}

#[test]
fn api_key_prefers_env_over_file_and_forbids_anthropic_env() {
    let tmp = TempDir::new().expect("tempdir");
    let secrets = tmp.path().join("ai-keys.env");
    std::fs::write(
        &secrets,
        "export OPENROUTER_API_KEY=\"or-file-secret-999\"\n\
         GEMINI_API_KEY='gm-file-secret-888'\n\
         ANTHROPIC_API_KEY=sk-ant-must-be-ignored\n",
    )
    .expect("write");

    let parsed = parse_env_file(&secrets).expect("parse env file");
    assert!(!parsed.contains_key("ANTHROPIC_API_KEY"));
    assert_eq!(parsed.len(), 2);

    let or_from_file = load_api_key_with_env(
        Provider::OpenRouter,
        secrets.to_str().expect("utf8"),
        |_| None,
    )
    .expect("from file");
    assert_eq!(or_from_file.expose(), "or-file-secret-999");

    let gm_from_file =
        load_api_key_with_env(Provider::Gemini, secrets.to_str().expect("utf8"), |_| None)
            .expect("from file");
    assert_eq!(gm_from_file.expose(), "gm-file-secret-888");

    let or_from_env =
        load_api_key_with_env(Provider::OpenRouter, secrets.to_str().expect("utf8"), |k| {
            if k == "OPENROUTER_API_KEY" {
                Some("or-env-secret-777".to_owned())
            } else {
                None
            }
        })
        .expect("from env");
    assert_eq!(or_from_env.expose(), "or-env-secret-777");

    let anthropic = tmp.path().join("anthropic.env");
    std::fs::write(&anthropic, "OPENROUTER_API_KEY=must-never-be-read\n").expect("write");
    let err = load_api_key_with_env(
        Provider::OpenRouter,
        anthropic.to_str().expect("utf8"),
        |_| None,
    )
    .expect_err("must refuse anthropic.env");
    assert!(err.contains("anthropic.env"));
}

#[test]
fn openrouter_schema_criteria_normalization_and_noul_confidence_synthesis() {
    let server = MockServer::start(1, |_req| {
        MockReply::ok_json(json!({
            "model": "perplexity/pplx-decider-v1.3-20261112",
            "answers": {
                "urgent": { "type": "noul", "noul": 0.92 },
                "team": {
                    "type": "choice",
                    "choice": "infra",
                    "probabilities": { "infra": 0.9, "billing": 0.1 },
                    "confidence": 0.8
                },
                "sev": {
                    "type": "score",
                    "score": 1.85,
                    "legend": { "0": "low", "1": "med", "2": "high" },
                    "probabilities": { "0": 0.05, "1": 0.05, "2": 0.9 },
                    "confidence": 0.85
                }
            },
            "usage": { "input_tokens": 111, "cost": 0 }
        }))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-123456"),
        );

    // Verify legacy `options` and `levels` normalize into canonical `criteria`
    let raw_questions: BTreeMap<String, Question> = serde_json::from_value(json!({
        "urgent": { "type": "noul", "instructions": "Urgent?" },
        "team": { "type": "choice", "instructions": "Team?", "options": ["infra", "billing"] },
        "sev": { "type": "score", "instructions": "Severity?", "levels": ["low", "med", "high"] }
    }))
    .expect("deserialize questions");

    let req = DecisionRequest {
        text: "503 outage".to_owned(),
        questions: raw_questions,
        ..Default::default()
    };

    let out = client.decide(&req);
    assert!(out.ok);
    assert_eq!(out.provider, Provider::OpenRouter);
    assert_eq!(out.model, "perplexity/pplx-decider-v1.3-20261112");
    assert_eq!(out.cost_usd, Some(0.0));
    assert_eq!(out.input_tokens, Some(111));

    let urgent = &out.answers["urgent"];
    assert_eq!(urgent.as_bool(), Some(true));
    assert!((urgent.confidence - 0.92).abs() < 1e-6);
    assert!((urgent.probabilities["false"] - 0.08).abs() < 1e-6);
    assert_eq!(out.answers["team"].as_str(), Some("infra"));
    assert!((out.answers["sev"].as_score().expect("score") - 1.85).abs() < 1e-6);
    assert_eq!(
        out.answers["sev"].legend.as_ref().expect("legend")["2"],
        "high"
    );

    let captured = server.captured();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].path, "/openrouter");
    assert_eq!(
        captured[0].headers.get("authorization").map(String::as_str),
        Some("Bearer or-test-key-123456")
    );
    let sent: Value = serde_json::from_str(&captured[0].body).expect("json body");
    assert_eq!(sent["state"], "503 outage");
    assert_eq!(
        sent["questions"]["team"]["criteria"],
        json!({ "infra": "", "billing": "" })
    );
    assert_eq!(
        sent["questions"]["sev"]["criteria"],
        json!(["low", "med", "high"])
    );
}

#[test]
fn gemini_direct_routing_usage_and_block_reason() {
    let server = MockServer::start(2, |req| {
        let payload: Value = serde_json::from_str(&req.body).expect("json");
        if payload["input"].as_str() == Some("Check status") {
            MockReply::ok_json(json!({
                "answers": {
                    "blank": { "type": "noul", "noul": 0.04, "confidence": 0.96 }
                },
                "usage": { "total_input_tokens": 320 }
            }))
        } else {
            MockReply::ok_json(json!({
                "prompt_feedback": {
                    "block_reason": "SAFETY",
                    "block_reason_message": "policy"
                }
            }))
        }
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(Provider::Gemini, SecretString::new("gm-test-key-123456"));

    let mut q = BTreeMap::new();
    q.insert("blank".to_owned(), Question::noul("Is it blank?"));
    let req = DecisionRequest {
        text: "Check status".to_owned(),
        provider: Some(Provider::Gemini),
        questions: q,
        ..Default::default()
    };

    let out = client.decide(&req);
    assert!(out.ok);
    assert_eq!(out.provider, Provider::Gemini);
    assert_eq!(out.model, "gemini-decision-1");
    assert_eq!(out.input_tokens, Some(320));
    assert_eq!(out.answers["blank"].as_bool(), Some(false));
    assert!((out.answers["blank"].confidence - 0.96).abs() < 1e-6);

    let mut q2 = BTreeMap::new();
    q2.insert("q".to_owned(), Question::noul("ok?"));
    let blocked = client.decide(&DecisionRequest {
        text: "blocked-case".to_owned(),
        provider: Some(Provider::Gemini),
        questions: q2,
        ..Default::default()
    });
    assert!(!blocked.ok);
    assert!(blocked.error.as_deref().unwrap_or("").contains("SAFETY"));

    let captured = server.captured();
    assert_eq!(captured[0].path, "/gemini");
    assert_eq!(
        captured[0]
            .headers
            .get("x-goog-api-key")
            .map(String::as_str),
        Some("gm-test-key-123456")
    );
    let sent: Value = serde_json::from_str(&captured[0].body).expect("json");
    assert_eq!(sent["input"], "Check status");
}

#[test]
fn secret_redaction_in_http_error_responses() {
    let secret = "sk-or-v1-supersecretkeyvalue12345";
    let secret_clone = secret.to_owned();
    let server = MockServer::start(1, move |_req| {
        MockReply::status_json(
            401,
            json!({ "error": { "message": format!("invalid bearer {secret_clone}") } }),
        )
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(Provider::OpenRouter, SecretString::new(secret));

    let mut q = BTreeMap::new();
    q.insert("q1".to_owned(), Question::noul("Yes or no?"));
    let res = client.decide(&DecisionRequest {
        text: "hello".to_owned(),
        questions: q,
        ..Default::default()
    });

    assert!(!res.ok);
    let err = res.error.as_deref().unwrap_or("");
    assert_eq!(err, "provider rejected credentials");
    assert!(
        !err.contains("401"),
        "status code must not be interpolated: {err}"
    );
    assert!(!err.contains(secret));
    assert!(!err.contains(&secret[..8]));
    assert!(!err.contains(&secret[secret.len() - 8..]));
    assert!(!err.contains("invalid bearer"));
}

#[test]
fn rerank_engram_preserves_pinned_ranks_in_single_batch_and_filters() {
    let server = MockServer::start(1, |req| {
        let payload: Value = serde_json::from_str(&req.body).expect("json");
        let q_keys: Vec<&str> = payload["questions"]
            .as_object()
            .expect("questions")
            .keys()
            .map(String::as_str)
            .collect();
        // INV-pinned (pinned=true) and INV-wal (kind="invariant") are both protected;
        // only DEC-web-1, DEC-web-2, and F-lease are sent as candidates.
        assert_eq!(q_keys, vec!["m_0", "m_1", "m_2"]);
        MockReply::ok_json(json!({
            "model": "test-free",
            "answers": {
                "m_0": { "type": "score", "score": 0.1, "probabilities": { "0": 0.9, "1": 0.1 }, "confidence": 0.9 },
                "m_1": { "type": "score", "score": 0.2, "probabilities": { "0": 0.8, "1": 0.2 }, "confidence": 0.8 },
                "m_2": { "type": "score", "score": 2.4, "probabilities": { "2": 0.6, "3": 0.4 }, "confidence": 0.6 }
            },
            "usage": { "input_tokens": 200, "cost": 0 }
        }))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-123456"),
        );

    let boot = sample_boot_packet();
    let res = rerank_engram(
        &client,
        &boot,
        "Fix SQLite WAL locking and Rust lease replay",
        10,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("rerank");

    assert_eq!(server.captured().len(), 1);
    let RerankResult::Filtered { ok, packet, stats } = res else {
        panic!("expected filtered result");
    };
    assert!(ok);
    assert!(!stats.fallback_used);
    assert_eq!(stats.pinned, 2);
    assert_eq!(stats.kept, 3);
    assert_eq!(stats.dropped, 2);
    assert!(stats.est_tokens_saved > 0);

    let kept_ids: Vec<&str> = packet["data"]["hot"]
        .as_array()
        .expect("hot")
        .iter()
        .map(|item| item["id"].as_str().expect("id"))
        .collect();
    assert_eq!(kept_ids, vec!["INV-pinned", "INV-wal", "F-lease"]);
    assert_eq!(packet["data"]["ready"], boot["data"]["ready"]);
    assert_eq!(
        packet["data"]["latestHandoff"],
        boot["data"]["latestHandoff"]
    );
}

#[test]
fn rerank_engram_fails_open_on_real_http_timeout() {
    let server = MockServer::start(1, |_req| MockReply {
        status: 200,
        body: "{}".to_owned(),
        delay: Duration::from_millis(400),
    });

    let cfg = Config {
        timeout_ms: 100,
        ..Config::default()
    };
    let client = Client::new(cfg)
        .expect("client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-123456"),
        );

    let boot = sample_boot_packet();
    let res = rerank_engram(
        &client,
        &boot,
        "Fix SQLite WAL locking",
        10,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("rerank fail-open");

    let RerankResult::Filtered { ok, packet, stats } = res else {
        panic!("expected filtered fallback");
    };
    assert!(ok);
    assert!(stats.fallback_used);
    assert_eq!(stats.dropped, 0);
    assert_eq!(packet, boot);
    assert!(stats.error.as_deref().unwrap_or("").contains("timed out"));
}

#[test]
fn rerank_engram_dry_run_makes_zero_http_calls() {
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(
            "http://127.0.0.1:1/unreachable",
            "http://127.0.0.1:1/unreachable",
        );

    let res = rerank_engram(
        &client,
        &sample_boot_packet(),
        "Fix WAL",
        10,
        1.0,
        &WorkflowOptions {
            dry_run: true,
            ..WorkflowOptions::default()
        },
    )
    .expect("dry run");

    let RerankResult::DryRun {
        ok, dry_run, stats, ..
    } = res
    else {
        panic!("expected dry run");
    };
    assert!(ok);
    assert!(dry_run);
    assert_eq!(stats.pinned, 2);
    assert_eq!(stats.question_count, 3);
}

#[test]
fn decide_binary_dry_run_and_bad_config_refusal() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");

    let boot_path = tmp.path().join("boot.json");
    std::fs::write(&boot_path, sample_boot_packet().to_string()).expect("write boot");

    let output = std::process::Command::new(&bin)
        .args([
            "--compact",
            "rerank-engram",
            "--boot-json",
            boot_path.to_str().expect("utf8"),
            "--task",
            "Fix SQLite WAL",
            "--dry-run",
        ])
        .output()
        .expect("run decide");
    assert!(output.status.success());
    let parsed: Value = serde_json::from_slice(&output.stdout).expect("parse stdout");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["dry_run"], true);
    assert_eq!(parsed["stats"]["question_count"], 3);

    let bad_cfg = tmp.path().join("bad.json");
    std::fs::write(&bad_cfg, r#"{"secrets_file":"/tmp/anthropic.env"}"#).expect("write");
    let bad_out = std::process::Command::new(&bin)
        .args([
            "--config",
            bad_cfg.to_str().expect("utf8"),
            "rerank-engram",
            "--boot-json",
            boot_path.to_str().expect("utf8"),
            "--task",
            "Fix SQLite WAL",
            "--dry-run",
        ])
        .output()
        .expect("run decide bad config");
    assert!(!bad_out.status.success());
    assert!(
        bad_out.stdout.is_empty(),
        "fail-closed error must emit zero stdout"
    );
    let bad_json: Value =
        serde_json::from_slice(&bad_out.stderr).expect("parse err json on stderr");
    assert_eq!(bad_json["ok"], false);
    assert!(
        bad_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("anthropic.env")
    );
}

#[test]
fn rerank_incomplete_answer_fails_open_and_empty_candidates_skips_http() {
    let server = MockServer::start(1, |_req| {
        MockReply::ok_json(json!({
            "model": "test-free",
            "answers": {
                "m_0": { "type": "score", "score": 2.9, "probabilities": { "3": 0.9 }, "confidence": 0.9 }
            },
            "usage": { "input_tokens": 100, "cost": 0 }
        }))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-123456"),
        );

    let boot = sample_boot_packet();
    let incomplete = rerank_engram(
        &client,
        &boot,
        "Fix WAL",
        10,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("incomplete fallback");
    let RerankResult::Filtered { ok, packet, stats } = incomplete else {
        panic!("expected filtered");
    };
    assert!(ok);
    assert!(stats.fallback_used);
    assert_eq!(packet, boot);
    assert!(
        stats
            .error
            .as_deref()
            .unwrap_or("")
            .contains("missing answer m_1")
    );

    let pinned_only = json!({
        "v": 1,
        "ok": true,
        "data": {
            "hot": [{ "id": "INV-1", "kind": "invariant", "pinned": true, "text": "keep" }]
        }
    });
    let empty_res = rerank_engram(
        &client,
        &pinned_only,
        "Fix WAL",
        10,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("empty candidates");
    let RerankResult::Filtered { stats, .. } = empty_res else {
        panic!("expected filtered");
    };
    assert!(!stats.fallback_used);
    assert_eq!(stats.candidates, 0);
    assert_eq!(stats.pinned, 1);
    assert_eq!(server.captured().len(), 1);
}

fn heavy_noise_boot_packet() -> Value {
    let mut hot = Vec::with_capacity(106);
    for idx in 0..100 {
        hot.push(json!({
            "id": format!("DEC-noise-{idx:03}"),
            "kind": "decision",
            "heat": 500 - idx,
            "title": format!("Noise item {idx}"),
            "text": format!("Unrelated theme spacing tweak #{idx}\n[tags: ui, themes]")
        }));
    }
    hot.extend([
        json!({
            "id": "DEC-sec-arr",
            "kind": "decision",
            "heat": 10,
            "tags": ["  Security  ", "ops"],
            "text": "Opaque unrelated constraint A"
        }),
        json!({
            "id": "DEC-ds-arr",
            "kind": "decision",
            "heat": 9,
            "tags": ["data-safety"],
            "text": "Opaque unrelated constraint B"
        }),
        json!({
            "id": "DEC-inv-arr",
            "kind": "decision",
            "heat": 8,
            "tags": ["INVARIANT"],
            "text": "Opaque unrelated constraint C"
        }),
        json!({
            "id": "DEC-sec-footer",
            "kind": "decision",
            "heat": 7,
            "text": "Opaque unrelated constraint D\n[tags: navo, security, windows]"
        }),
        json!({
            "id": "DEC-ds-footer",
            "kind": "decision",
            "heat": 6,
            "text": "Opaque unrelated constraint E\n[tags: ntfs, DATA-SAFETY]"
        }),
        json!({
            "id": "INV-unpinned",
            "kind": "invariant",
            "heat": 5,
            "text": "Opaque unrelated constraint F without tags"
        }),
    ]);

    json!({
        "v": 1,
        "ok": true,
        "data": {
            "snapshot": "heavy-noise",
            "hot": hot
        }
    })
}

#[test]
fn rerank_engram_protects_safety_tags_and_invariants_under_heavy_noise() {
    let boot = heavy_noise_boot_packet();

    let server = MockServer::start(1, |req| {
        let payload: Value = serde_json::from_str(&req.body).expect("json");
        let q_map = payload["questions"].as_object().expect("questions");
        let mut answers = serde_json::Map::new();
        for key in q_map.keys() {
            answers.insert(
                key.clone(),
                json!({
                    "type": "score",
                    "score": 0.0,
                    "probabilities": { "0": 1.0 },
                    "confidence": 1.0
                }),
            );
        }
        MockReply::ok_json(json!({
            "model": "test-free",
            "answers": Value::Object(answers),
            "usage": { "input_tokens": 500, "cost": 0 }
        }))
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(server.url("/openrouter"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-123456"),
        );

    // Aggressive pruning: top_k = 2 (far below 30% and below protected count 6), min_score = 2.0
    let res = rerank_engram(
        &client,
        &boot,
        "Adjust button padding in navbar",
        2,
        2.0,
        &WorkflowOptions::default(),
    )
    .expect("rerank");

    let RerankResult::Filtered { ok, packet, stats } = res else {
        panic!("expected filtered result");
    };
    assert!(ok);
    assert!(!stats.fallback_used);
    assert_eq!(stats.total_hot, 106);
    assert_eq!(stats.pinned, 6);
    assert_eq!(stats.candidates, 100);
    assert_eq!(stats.kept, 6);
    assert_eq!(stats.dropped, 100);

    let kept_ids: Vec<&str> = packet["data"]["hot"]
        .as_array()
        .expect("hot")
        .iter()
        .map(|item| item["id"].as_str().expect("id"))
        .collect();
    assert_eq!(
        kept_ids,
        vec![
            "DEC-sec-arr",
            "DEC-ds-arr",
            "DEC-inv-arr",
            "DEC-sec-footer",
            "DEC-ds-footer",
            "INV-unpinned",
        ]
    );
}

#[test]
fn rerank_engram_fails_closed_on_invalid_envelopes() {
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(
            "http://127.0.0.1:1/unreachable",
            "http://127.0.0.1:1/unreachable",
        );

    let bad_envelopes = [
        ("v=2", json!({ "v": 2, "ok": true, "data": { "hot": [] } })),
        (
            "v=99",
            json!({ "v": 99, "ok": true, "data": { "hot": [] } }),
        ),
        (
            "v=str",
            json!({ "v": "1", "ok": true, "data": { "hot": [] } }),
        ),
        ("missing v", json!({ "ok": true, "data": { "hot": [] } })),
        (
            "ok=false",
            json!({ "v": 1, "ok": false, "data": { "hot": [] } }),
        ),
        ("missing ok", json!({ "v": 1, "data": { "hot": [] } })),
        ("missing data", json!({ "v": 1, "ok": true, "hot": [] })),
        (
            "non-object hot item",
            json!({ "v": 1, "ok": true, "data": { "hot": ["not-an-object"] } }),
        ),
        (
            "mixed non-object hot item",
            json!({ "v": 1, "ok": true, "data": { "hot": [{ "id": "DEC-1", "text": "ok" }, 42] } }),
        ),
    ];

    for (label, envelope) in bad_envelopes {
        let res = rerank_engram(
            &client,
            &envelope,
            "Fix bug",
            5,
            1.0,
            &WorkflowOptions {
                dry_run: true,
                ..WorkflowOptions::default()
            },
        );
        assert!(res.is_err(), "expected Err for invalid envelope: {label}");
    }
}

#[test]
fn decide_binary_rerank_fails_closed_with_zero_stdout_on_invalid_envelopes() {
    use std::process::{Command, Stdio};

    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let cases = [
        r#"{"v":2,"ok":true,"data":{"hot":[]}}"#,
        r#"{"v":99,"ok":true,"data":{"hot":[]}}"#,
        r#"{"ok":true,"data":{"hot":[]}}"#,
        r#"{"v":1,"ok":false,"data":{"hot":[]}}"#,
        r#"{"v":1,"ok":true,"data":{"hot":[123]}}"#,
    ];

    for payload in cases {
        let mut child = Command::new(&bin)
            .args([
                "--compact",
                "rerank-engram",
                "--boot-json",
                "-",
                "--task",
                "Fix bug",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn decide");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(payload.as_bytes())
            .expect("write stdin");
        let out = child.wait_with_output().expect("wait decide");
        assert!(
            !out.status.success(),
            "expected non-zero exit for payload {payload}"
        );
        assert!(
            out.stdout.is_empty(),
            "expected zero stdout for payload {payload}, got: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            !out.stderr.is_empty(),
            "expected diagnostic on stderr for payload {payload}"
        );
    }
}

#[test]
fn decide_binary_emits_stderr_warning_when_protected_exceed_top_k() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    let boot_path = tmp.path().join("protected-heavy.json");
    let boot = json!({
        "v": 1,
        "ok": true,
        "data": {
            "hot": [
                { "id": "INV-1", "kind": "invariant", "text": "inv 1" },
                { "id": "DEC-sec", "kind": "decision", "text": "sec\n[tags: security]" },
                { "id": "DEC-ds", "kind": "decision", "tags": ["data-safety"], "text": "ds" }
            ]
        }
    });
    std::fs::write(&boot_path, boot.to_string()).expect("write boot");

    let output = std::process::Command::new(&bin)
        .args([
            "--compact",
            "rerank-engram",
            "--boot-json",
            boot_path.to_str().expect("utf8"),
            "--task",
            "Fix bug",
            "--top-k",
            "1",
        ])
        .output()
        .expect("run decide");

    assert!(output.status.success());
    let parsed: Value = serde_json::from_slice(&output.stdout).expect("parse stdout");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["stats"]["kept"], 3);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("protected memories") && stderr.contains("top_k"),
        "expected stderr budget warning, got: {stderr:?}"
    );
}

fn assert_zero_tcp_connections(listener: &TcpListener) {
    listener
        .set_nonblocking(true)
        .expect("set nonblocking listener");
    match listener.accept() {
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(_) => panic!("unexpected outbound HTTP connection made during zero-egress mode"),
        Err(err) => panic!("unexpected listener accept error: {err}"),
    }
}

#[test]
fn secret_expand_tilde_falls_back_to_windows_userprofile() {
    let win_profile = r"C:\Users\admin";
    let expanded = expand_tilde_with_env("~/.config/decide/config.json", |var| match var {
        "USERPROFILE" => Some(win_profile.to_owned()),
        _ => None,
    });
    assert_eq!(
        expanded,
        PathBuf::from(win_profile).join(".config/decide/config.json")
    );

    let bare = expand_tilde_with_env("~", |var| match var {
        "HOME" => Some("   ".to_owned()),
        "USERPROFILE" => Some(win_profile.to_owned()),
        _ => None,
    });
    assert_eq!(bare, PathBuf::from(win_profile));

    let backslash = expand_tilde_with_env(r"~\secrets\ai-keys.env", |var| match var {
        "USERPROFILE" => Some(win_profile.to_owned()),
        _ => None,
    });
    assert_eq!(
        backslash,
        PathBuf::from(win_profile).join(r"secrets\ai-keys.env")
    );

    let prefers_home = expand_tilde_with_env("~/cfg.json", |var| match var {
        "HOME" => Some("/home/admin".to_owned()),
        "USERPROFILE" => Some(win_profile.to_owned()),
        _ => None,
    });
    assert_eq!(prefers_home, PathBuf::from("/home/admin/cfg.json"));

    // Verify load_api_key_with_env resolves ~/secrets via USERPROFILE when HOME is unset.
    let tmp = TempDir::new().expect("tempdir");
    let secrets_dir = tmp.path().join(".config/secrets");
    std::fs::create_dir_all(&secrets_dir).expect("mkdir");
    std::fs::write(
        secrets_dir.join("ai-keys.env"),
        "OPENROUTER_API_KEY=win-profile-key-42\n",
    )
    .expect("write env");

    let profile_dir = tmp.path().to_str().expect("utf8").to_owned();
    let loaded = load_api_key_with_env(
        Provider::OpenRouter,
        "~/.config/secrets/ai-keys.env",
        move |var| match var {
            "USERPROFILE" => Some(profile_dir.clone()),
            _ => None,
        },
    )
    .expect("load via USERPROFILE");
    assert_eq!(loaded.expose(), "win-profile-key-42");
}

#[test]
fn config_base_url_and_offline_env_overrides_and_validation() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg_path = tmp.path().join("config.json");
    // Custom non-OpenRouter gateway requires explicit opt-in (`allow_custom_base_url: true`).
    std::fs::write(
        &cfg_path,
        r#"{"base_url":"https://gw.corp.example/v1/decisions","allow_custom_base_url":true,"offline":false}"#,
    )
    .expect("write config");

    let loaded = Config::load_with_env(Some(&cfg_path), |_| None).expect("load config");
    assert_eq!(
        loaded.base_url.as_deref(),
        Some("https://gw.corp.example/v1/decisions")
    );
    assert!(loaded.allow_custom_base_url);
    assert!(!loaded.offline);

    let client = Client::new(loaded).expect("client from config");
    assert_eq!(
        client.openrouter_url(),
        "https://gw.corp.example/v1/decisions"
    );

    // DECIDE_BASE_URL overrides config.json base_url; DECIDE_OFFLINE / ENGRAM_RERANK_OFFLINE force offline.
    let env_overridden = Config::load_with_env(Some(&cfg_path), |var| match var {
        v if v == DECIDE_BASE_URL_ENV => Some("http://127.0.0.1:8080/decisions".to_owned()),
        v if v == DECIDE_ALLOW_CUSTOM_BASE_URL_ENV => Some("1".to_owned()),
        v if v == DECIDE_OFFLINE_ENV => Some("1".to_owned()),
        _ => None,
    })
    .expect("env override");
    assert_eq!(
        env_overridden.base_url.as_deref(),
        Some("http://127.0.0.1:8080/decisions")
    );
    assert!(env_overridden.offline);

    let alias_offline = Config::load_with_env(Some(&cfg_path), |var| match var {
        v if v == ENGRAM_RERANK_OFFLINE_ENV => Some("true".to_owned()),
        _ => None,
    })
    .expect("alias offline");
    assert!(alias_offline.offline);

    // Default policy rejects untrusted hosts and plaintext HTTP.
    assert!(validate_base_url("https://openrouter.ai/api/alpha/decisions").is_ok());
    assert!(validate_base_url("https://evil.example/v1").is_err());
    assert!(validate_base_url("http://127.0.0.1:8080/v1").is_err());
    assert!(validate_base_url("ftp://bad.example/v1").is_err());
    assert!(validate_base_url("   ").is_err());
    assert!(validate_base_url("https://").is_err());
    assert!(validate_base_url_with_policy("http://evil.example/v1", true).is_err());
    assert!(validate_base_url_with_policy("http://127.0.0.1:8080/v1", true).is_ok());
    assert!(
        Config::load_with_env(Some(&cfg_path), |var| {
            (var == DECIDE_BASE_URL_ENV).then(|| "file:///etc/passwd".to_owned())
        })
        .is_err()
    );
}

#[test]
fn find_no_egress_sentinel_walks_to_git_root_and_respects_boundaries() {
    let tmp = TempDir::new().expect("tempdir");
    let outer = tmp.path().join("outer");
    let nested = outer.join("crates/sub");
    std::fs::create_dir_all(outer.join(".git")).expect("outer .git");
    std::fs::create_dir_all(outer.join(".engram")).expect("outer .engram");
    std::fs::write(outer.join(".engram/no-egress"), "").expect("sentinel");
    std::fs::create_dir_all(&nested).expect("nested");

    let found = find_no_egress_sentinel(&nested).expect("must find ancestor sentinel");
    assert!(found.ends_with(".engram/no-egress"));

    // Separate child git repo without its own sentinel must stop at its own .git root.
    let child_repo = outer.join("independent-repo");
    let child_sub = child_repo.join("src");
    std::fs::create_dir_all(child_repo.join(".git")).expect("child .git");
    std::fs::create_dir_all(&child_sub).expect("child src");
    assert!(find_no_egress_sentinel(&child_sub).is_none());
}

#[test]
fn offline_client_makes_zero_http_calls_and_preserves_fail_closed_envelope() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let addr = listener.local_addr().expect("addr");
    let endpoint = format!("http://{addr}/decisions");

    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(&endpoint, &endpoint)
        .with_api_key(Provider::OpenRouter, SecretString::new("or-secret-key-999"))
        .with_offline_reason("offline mode enabled via test");

    let boot = sample_boot_packet();
    let res = rerank_engram(
        &client,
        &boot,
        "Fix WAL locking",
        10,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("offline rerank pass-through");

    let RerankResult::Filtered { ok, packet, stats } = res else {
        panic!("expected filtered pass-through");
    };
    assert!(ok);
    assert_eq!(packet, boot);
    assert!(stats.fallback_used);
    assert!(stats.offline);
    assert_eq!(stats.dropped, 0);
    assert_eq!(stats.kept, stats.total_hot);
    assert!(
        stats
            .error
            .as_deref()
            .unwrap_or("")
            .contains("offline mode")
    );

    // Fail-closed envelope invariants still hold in offline mode.
    let bad_env = json!({ "v": 2, "ok": true, "data": { "hot": [] } });
    assert!(
        rerank_engram(
            &client,
            &bad_env,
            "Fix WAL",
            5,
            1.0,
            &WorkflowOptions::default()
        )
        .is_err()
    );

    // Direct Client::decide also refuses outbound HTTP cleanly.
    let mut q = BTreeMap::new();
    q.insert("safe".to_owned(), Question::noul("Safe?"));
    let dec = client.decide(&DecisionRequest {
        text: "proprietary code".to_owned(),
        questions: q,
        ..Default::default()
    });
    assert!(!dec.ok);
    assert!(dec.offline);
    assert!(dec.error.as_deref().unwrap_or("").contains("offline mode"));

    assert_zero_tcp_connections(&listener);
}

#[test]
fn decide_binary_offline_flag_and_env_block_egress() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    let boot = sample_boot_packet();
    let boot_path = tmp.path().join("boot.json");
    std::fs::write(&boot_path, boot.to_string()).expect("write boot");
    let empty_cfg = tmp.path().join("empty.json");
    std::fs::write(&empty_cfg, "{}").expect("write empty cfg");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let gw_url = format!(
        "http://{}/v1/decisions",
        listener.local_addr().expect("addr")
    );

    let cfg_str = empty_cfg.to_str().expect("utf8");
    let boot_str = boot_path.to_str().expect("utf8");

    // 1. --offline flag with API key and DECIDE_BASE_URL set -> zero HTTP calls.
    let flag_out = std::process::Command::new(&bin)
        .env("OPENROUTER_API_KEY", "or-live-key-should-not-be-used")
        .env(DECIDE_BASE_URL_ENV, &gw_url)
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .current_dir(tmp.path())
        .args([
            "--compact",
            "--config",
            cfg_str,
            "--offline",
            "rerank-engram",
            "--boot-json",
            boot_str,
            "--task",
            "Fix WAL",
        ])
        .output()
        .expect("run decide --offline");
    assert!(flag_out.status.success());
    let flag_json: Value = serde_json::from_slice(&flag_out.stdout).expect("parse flag json");
    assert_eq!(flag_json["ok"], true);
    assert_eq!(flag_json["packet"], boot);
    assert_eq!(flag_json["stats"]["fallback_used"], true);
    assert_eq!(flag_json["stats"]["offline"], true);

    // 2. DECIDE_OFFLINE=1 and ENGRAM_RERANK_OFFLINE=1 envs -> zero HTTP calls.
    for env_key in [DECIDE_OFFLINE_ENV, ENGRAM_RERANK_OFFLINE_ENV] {
        let env_out = std::process::Command::new(&bin)
            .env("OPENROUTER_API_KEY", "or-live-key-should-not-be-used")
            .env(DECIDE_BASE_URL_ENV, &gw_url)
            .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
            .env_remove(DECIDE_OFFLINE_ENV)
            .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
            .env(env_key, "1")
            .current_dir(tmp.path())
            .args([
                "--compact",
                "--config",
                cfg_str,
                "rerank-engram",
                "--boot-json",
                boot_str,
                "--task",
                "Fix WAL",
            ])
            .output()
            .expect("run decide offline env");
        assert!(env_out.status.success());
        let env_json: Value = serde_json::from_slice(&env_out.stdout).expect("parse env json");
        assert_eq!(env_json["stats"]["fallback_used"], true);
        assert_eq!(env_json["stats"]["offline"], true);
    }

    assert_zero_tcp_connections(&listener);
}

#[test]
fn decide_binary_no_egress_sentinel_and_offline_fail_closed() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    let boot = sample_boot_packet();
    let boot_path = tmp.path().join("boot.json");
    std::fs::write(&boot_path, boot.to_string()).expect("write boot");
    let empty_cfg = tmp.path().join("empty.json");
    std::fs::write(&empty_cfg, "{}").expect("write empty cfg");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let gw_url = format!(
        "http://{}/v1/decisions",
        listener.local_addr().expect("addr")
    );

    let cfg_str = empty_cfg.to_str().expect("utf8");
    let boot_str = boot_path.to_str().expect("utf8");

    // Per-repo .engram/no-egress sentinel in ancestor git root blocks both rerank & ask.
    let work_repo = tmp.path().join("corp-repo");
    let work_sub = work_repo.join("services/billing");
    std::fs::create_dir_all(work_repo.join(".git")).expect("mkdir .git");
    std::fs::create_dir_all(work_repo.join(".engram")).expect("mkdir .engram");
    std::fs::write(work_repo.join(".engram/no-egress"), "").expect("write sentinel");
    std::fs::create_dir_all(&work_sub).expect("mkdir sub");

    let sentinel_rr = std::process::Command::new(&bin)
        .env("OPENROUTER_API_KEY", "or-live-key-should-not-be-used")
        .env(DECIDE_BASE_URL_ENV, &gw_url)
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .current_dir(&work_sub)
        .args([
            "--compact",
            "--config",
            cfg_str,
            "rerank-engram",
            "--boot-json",
            boot_str,
            "--task",
            "Fix billing bug",
        ])
        .output()
        .expect("run decide in sentinel repo");
    assert!(sentinel_rr.status.success());
    let srr_json: Value = serde_json::from_slice(&sentinel_rr.stdout).expect("parse sentinel json");
    assert_eq!(srr_json["ok"], true);
    assert_eq!(srr_json["packet"], boot);
    assert_eq!(srr_json["stats"]["fallback_used"], true);
    assert_eq!(srr_json["stats"]["offline"], true);
    assert!(
        srr_json["stats"]["error"]
            .as_str()
            .unwrap_or("")
            .contains("no-egress")
    );

    // Also verify --boot-json inside sentinel repo blocks egress even from an external CWD.
    let ext_cwd = tmp.path().join("outside-repo");
    std::fs::create_dir_all(ext_cwd.join(".git")).expect("mkdir outside .git");
    let protected_boot = work_sub.join("boot.json");
    std::fs::write(&protected_boot, boot.to_string()).expect("write protected boot");
    let sentinel_boot = std::process::Command::new(&bin)
        .env("OPENROUTER_API_KEY", "or-live-key-should-not-be-used")
        .env(DECIDE_BASE_URL_ENV, &gw_url)
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .current_dir(&ext_cwd)
        .args([
            "--compact",
            "--config",
            cfg_str,
            "rerank-engram",
            "--boot-json",
            protected_boot.to_str().expect("utf8"),
            "--task",
            "Fix billing bug",
        ])
        .output()
        .expect("run decide with sentinel boot_json");
    assert!(sentinel_boot.status.success());
    let sb_json: Value =
        serde_json::from_slice(&sentinel_boot.stdout).expect("parse sentinel json");
    assert_eq!(sb_json["stats"]["offline"], true);
    assert_eq!(sb_json["stats"]["fallback_used"], true);

    assert_zero_tcp_connections(&listener);
}

#[test]
fn decide_binary_offline_invalid_envelope_still_fails_closed() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    let empty_cfg = tmp.path().join("empty.json");
    std::fs::write(&empty_cfg, "{}").expect("write empty cfg");
    let bad_boot_path = tmp.path().join("bad-boot.json");
    std::fs::write(&bad_boot_path, r#"{"v":1,"ok":false,"data":{"hot":[]}}"#).expect("write bad");

    let bad_offline = std::process::Command::new(&bin)
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .current_dir(tmp.path())
        .args([
            "--compact",
            "--config",
            empty_cfg.to_str().expect("utf8"),
            "--offline",
            "rerank-engram",
            "--boot-json",
            bad_boot_path.to_str().expect("utf8"),
            "--task",
            "Fix bug",
        ])
        .output()
        .expect("run decide --offline bad envelope");
    assert!(!bad_offline.status.success());
    assert!(bad_offline.stdout.is_empty());
    let bad_err: Value = serde_json::from_slice(&bad_offline.stderr).expect("parse stderr json");
    assert_eq!(bad_err["ok"], false);
}

#[test]
fn decide_binary_routes_to_custom_decide_base_url_gateway() {
    let server = MockServer::start(1, |_req| {
        MockReply::ok_json(json!({
            "model": "corp/decider-internal",
            "answers": {
                "m_0": { "type": "score", "score": 0.2, "confidence": 0.9 },
                "m_1": { "type": "score", "score": 0.1, "confidence": 0.9 },
                "m_2": { "type": "score", "score": 2.8, "confidence": 0.95 }
            },
            "usage": { "input_tokens": 42, "cost": 0.0 }
        }))
    });

    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    // Isolate from any outer .git / .engram directory by making tmp its own git root.
    std::fs::create_dir_all(tmp.path().join(".git")).expect("mkdir .git");
    let empty_cfg = tmp.path().join("empty.json");
    std::fs::write(&empty_cfg, "{}").expect("write cfg");
    let boot_path = tmp.path().join("boot.json");
    std::fs::write(&boot_path, sample_boot_packet().to_string()).expect("write boot");

    let output = std::process::Command::new(&bin)
        .env(DECIDE_CUSTOM_API_KEY_ENV, "corp-gw-token-123456")
        .env(DECIDE_BASE_URL_ENV, server.url("/corp/v1/decisions"))
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .current_dir(tmp.path())
        .args([
            "--compact",
            "--config",
            empty_cfg.to_str().expect("utf8"),
            "rerank-engram",
            "--boot-json",
            boot_path.to_str().expect("utf8"),
            "--task",
            "Fix WAL locking",
        ])
        .output()
        .expect("run decide against custom gateway");

    assert!(
        output.status.success(),
        "stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: Value = serde_json::from_slice(&output.stdout).expect("parse stdout");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["stats"]["model"], "corp/decider-internal");
    assert_eq!(parsed["stats"]["fallback_used"], false);
    assert_eq!(parsed["stats"]["dropped"], 2);

    let captured = server.captured();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].path, "/corp/v1/decisions");
    assert_eq!(
        captured[0].headers.get("authorization").map(String::as_str),
        Some("Bearer corp-gw-token-123456")
    );
}

#[test]
fn rerank_429_and_505_failover_chains_report_fallback_used_true() {
    for status in [429u16, 505u16] {
        let server = MockServer::start(2, move |req| {
            let body: Value = serde_json::from_str(&req.body).expect("json");
            if body["model"] == DEFAULT_RERANK_MODEL {
                MockReply::status_json(status, json!({"error": {"message": "transient upstream"}}))
            } else {
                assert_eq!(body["model"], DEFAULT_RERANK_FALLBACK_MODEL);
                MockReply::ok_json(json!({
                    "model": DEFAULT_RERANK_FALLBACK_MODEL,
                    "answers": {
                        "m_0": { "type": "score", "score": 2.5, "confidence": 0.9 }
                    }
                }))
            }
        });
        let client = Client::new(Config::default())
            .expect("client")
            .with_egress_permit(EgressPermit::Loopback)
            .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gemini"))
            .with_api_key(
                Provider::OpenRouter,
                SecretString::new("or-test-key-abcdef"),
            );

        let boot = json!({"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"WAL","heat":500}]}});
        let res = rerank_engram(&client, &boot, "WAL", 5, 1.0, &WorkflowOptions::default())
            .expect("rerank failover");
        let RerankResult::Filtered { ok, stats, .. } = res else {
            panic!("expected filtered");
        };
        assert!(ok);
        assert!(
            stats.fallback_used,
            "HTTP {status} failover must set fallback_used"
        );
        assert_eq!(stats.model.as_deref(), Some(DEFAULT_RERANK_FALLBACK_MODEL));
        assert_eq!(server.captured().len(), 2);
    }
}

#[test]
fn shared_wall_clock_deadline_skips_failover_when_budget_exhausted() {
    let server = MockServer::start(1, |_req| MockReply {
        status: 503,
        body: json!({"error": {"message": "slow 503"}}).to_string(),
        delay: Duration::from_millis(160),
    });
    let client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gemini"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-abcdef"),
        );

    let boot = json!({"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"WAL","heat":500}]}});
    let started = Instant::now();
    let res = rerank_engram(
        &client,
        &boot,
        "Fix WAL",
        5,
        1.0,
        &WorkflowOptions {
            timeout_ms: Some(100),
            ..WorkflowOptions::default()
        },
    )
    .expect("fail-open after deadline");
    assert!(started.elapsed() < Duration::from_millis(300));
    assert_eq!(
        server.captured().len(),
        1,
        "must skip failover once deadline is exhausted"
    );
    let RerankResult::Filtered { ok, stats, .. } = res else {
        panic!("expected filtered");
    };
    assert!(ok && stats.fallback_used);
}

#[test]
fn custom_gateway_refuses_openrouter_api_key_without_decide_custom_api_key() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let gw_url = format!(
        "http://{}/api/alpha/decisions",
        listener.local_addr().expect("addr")
    );
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    std::fs::create_dir_all(tmp.path().join(".git")).expect("git");
    let boot_path = tmp.path().join("boot.json");
    std::fs::write(&boot_path, sample_boot_packet().to_string()).expect("write boot");
    let empty_cfg = tmp.path().join("empty.json");
    std::fs::write(&empty_cfg, "{}").expect("write cfg");

    let out = std::process::Command::new(&bin)
        .current_dir(tmp.path())
        .env(DECIDE_BASE_URL_ENV, &gw_url)
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env("OPENROUTER_API_KEY", "sk-or-must-not-leak-123456")
        .env_remove(DECIDE_CUSTOM_API_KEY_ENV)
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .args([
            "--compact",
            "--config",
            empty_cfg.to_str().expect("utf8"),
            "rerank-engram",
            "--boot-json",
            boot_path.to_str().expect("utf8"),
            "--task",
            "Check custom key isolation",
        ])
        .output()
        .expect("run decide custom gw");
    assert!(out.status.success());
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(parsed["stats"]["fallback_used"], true);
    assert!(
        parsed["stats"]["error"]
            .as_str()
            .unwrap_or("")
            .contains("DECIDE_CUSTOM_API_KEY")
    );
    assert_zero_tcp_connections(&listener);
}

#[test]
fn library_client_enforces_env_and_sentinel_even_after_with_offline_false() {
    let root = TempDir::new().expect("tempdir");
    let protected = root.path().join("prot");
    std::fs::create_dir_all(protected.join(".git")).expect("git");
    std::fs::create_dir_all(protected.join(".engram")).expect("engram");
    std::fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");

    let client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Remote)
        .with_offline(false);

    let env_reason = client.effective_offline_reason_with(
        |name| (name == DECIDE_OFFLINE_ENV).then(|| "1".to_owned()),
        Some(root.path()),
    );
    assert!(
        env_reason
            .as_deref()
            .is_some_and(|r| r.contains(DECIDE_OFFLINE_ENV))
    );

    let cwd_reason = client.effective_offline_reason_with(|_| None, Some(&protected));
    assert!(
        cwd_reason
            .as_deref()
            .is_some_and(|r| r.contains("no-egress"))
    );
}

#[test]
fn http_redirects_disabled_for_openrouter_and_gemini() {
    let target_listener = TcpListener::bind("127.0.0.1:0").expect("bind target");
    let target_url = format!(
        "http://{}/steal",
        target_listener.local_addr().expect("addr")
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind redirector");
    let addr = listener.local_addr().expect("addr");
    let redirect_handle = thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = read_http_request(&mut stream);
            let raw = format!(
                "HTTP/1.1 302 Found\r\nLocation: {target_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(raw.as_bytes());
            let _ = stream.flush();
        }
    });

    let client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(
            format!("http://{addr}/api/alpha/decisions"),
            format!("http://{addr}/gemini"),
        )
        .with_api_key(Provider::OpenRouter, SecretString::new("or-key-123456"))
        .with_api_key(Provider::Gemini, SecretString::new("gem-key-123456"));

    let mut questions = BTreeMap::new();
    questions.insert("ok".to_owned(), Question::noul("Ok?"));
    let or_resp = client.decide(&DecisionRequest {
        text: "hello".to_owned(),
        questions: questions.clone(),
        provider: Some(Provider::OpenRouter),
        ..DecisionRequest::default()
    });
    assert!(!or_resp.ok);
    assert_eq!(
        or_resp.error.as_deref(),
        Some("provider returned unexpected redirect")
    );
    assert!(
        !or_resp.error.as_deref().unwrap_or("").contains("302"),
        "redirect diagnostic must not interpolate status code"
    );

    let gem_resp = client.decide(&DecisionRequest {
        text: "hello".to_owned(),
        questions,
        provider: Some(Provider::Gemini),
        ..DecisionRequest::default()
    });
    assert!(!gem_resp.ok);
    assert_eq!(
        gem_resp.error.as_deref(),
        Some("provider returned unexpected redirect")
    );

    let _ = redirect_handle.join();
    assert_zero_tcp_connections(&target_listener);
}

#[cfg(unix)]
#[test]
fn symlink_before_dotdot_resolves_through_protected_repo() {
    use std::os::unix::fs::symlink;
    let root = TempDir::new().expect("tempdir");
    let outside = root.path().join("outside");
    let protected = root.path().join("protected");
    let protected_sub = protected.join("subdir");
    std::fs::create_dir_all(outside.join(".git")).expect("outside git");
    std::fs::create_dir_all(protected.join(".git")).expect("prot git");
    std::fs::create_dir_all(protected.join(".engram")).expect("engram");
    std::fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");
    std::fs::create_dir_all(&protected_sub).expect("subdir");
    std::fs::write(protected.join("secret.txt"), "top-secret").expect("secret");

    let link = outside.join("link");
    symlink(&protected_sub, &link).expect("symlink");
    let tricky = link.join("..").join("secret.txt");
    assert!(
        matches!(check_no_egress_sentinel(&tricky), SentinelCheck::Found(_)),
        "symlink-before-.. must detect protected sentinel: {}",
        tricky.display()
    );
}

#[test]
fn paid_fallback_can_be_disabled_via_config_or_env_and_never_fires_on_gemini() {
    // 1. OpenRouter with allow_paid_fallback = false (loaded via DECIDE_NO_PAID_FALLBACK=1)
    // must dial only the primary free model and never fail over to liquid/d1.3-ultra.
    let tmp = TempDir::new().expect("tempdir");
    let missing_cfg = tmp.path().join("missing.json");
    let cfg = Config::load_with_env(Some(&missing_cfg), |k| {
        (k == engram_reflex::DECIDE_NO_PAID_FALLBACK_ENV).then(|| "1".to_owned())
    })
    .expect("load config");
    assert!(!cfg.allow_paid_fallback);

    let or_server = MockServer::start(1, |_req| {
        MockReply::status_json(429, json!({"error": {"message": "rate limited"}}))
    });
    let or_client = Client::new(cfg)
        .expect("client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(or_server.url("/api/alpha/decisions"), or_server.url("/gem"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-abcdef"),
        );
    let boot = json!({"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"WAL","heat":500}]}});
    let res = rerank_engram(
        &or_client,
        &boot,
        "WAL",
        5,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("rerank no-paid-fallback");
    let RerankResult::Filtered { ok, stats, .. } = res else {
        panic!("expected filtered");
    };
    assert!(ok);
    assert!(stats.fallback_used);
    assert_eq!(
        or_server.captured().len(),
        1,
        "allow_paid_fallback=false must never dial paid fallback model"
    );

    // 2. Provider::Gemini must never send OpenRouter slug liquid/d1.3-ultra on 429.
    let gem_server = MockServer::start(1, |_req| {
        MockReply::status_json(429, json!({"error": {"message": "quota"}}))
    });
    let gem_client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(gem_server.url("/or"), gem_server.url("/v1beta/decisions"))
        .with_api_key(Provider::Gemini, SecretString::new("gem-test-key-abcdef"));
    let gem_opts = WorkflowOptions {
        provider: Some(Provider::Gemini),
        ..WorkflowOptions::default()
    };
    let gem_res = rerank_engram(&gem_client, &boot, "WAL", 5, 1.0, &gem_opts).expect("gemini");
    assert!(matches!(gem_res, RerankResult::Filtered { ok: true, .. }));
    assert_eq!(
        gem_server.captured().len(),
        1,
        "Provider::Gemini must never fail over to OpenRouter liquid/d1.3-ultra"
    );
}

fn run_programmatic_no_paid_child(mode: &str) {
    if mode == "injectable" {
        let default_client = Client::new(Config::default()).expect("default client");
        assert!(default_client.config().allow_paid_fallback);
        assert!(default_client.effective_allow_paid_fallback_with(|_| None));
        assert!(default_client.effective_allow_paid_fallback_with(|k| {
            (k == engram_reflex::DECIDE_NO_PAID_FALLBACK_ENV).then(|| "0".to_owned())
        }));
        assert!(!default_client.effective_allow_paid_fallback_with(|k| {
            (k == engram_reflex::DECIDE_NO_PAID_FALLBACK_ENV).then(|| "1".to_owned())
        }));
        assert!(!default_client.effective_allow_paid_fallback_with(|k| {
            (k == engram_reflex::DECIDE_NO_PAID_FALLBACK_ENV).then(|| "true".to_owned())
        }));
        return;
    }
    let server = MockServer::start(1, |_req| {
        MockReply::status_json(429, json!({"error": {"message": "rate limited"}}))
    });
    let client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(server.url("/api/alpha/decisions"), server.url("/gem"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-abcdef"),
        );
    assert!(
        !client.config().allow_paid_fallback,
        "Client::new(Config::default()) must enforce DECIDE_NO_PAID_FALLBACK"
    );
    assert!(!client.effective_allow_paid_fallback());
    let boot = json!({"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"WAL","heat":500}]}});
    let res =
        rerank_engram(&client, &boot, "WAL", 5, 1.0, &WorkflowOptions::default()).expect("rerank");
    let RerankResult::Filtered { ok, stats, .. } = res else {
        panic!("expected filtered result");
    };
    assert!(ok);
    assert!(stats.fallback_used);
    assert_eq!(
        server.captured().len(),
        1,
        "programmatic Config::default() client with DECIDE_NO_PAID_FALLBACK must never dial paid fallback"
    );
}

#[test]
fn programmatic_default_client_honors_decide_no_paid_fallback_env() {
    const CHILD_FLAG: &str = "MYELUM_TEST_PROGRAMMATIC_NO_PAID_CHILD";
    if let Ok(mode) = std::env::var(CHILD_FLAG) {
        run_programmatic_no_paid_child(&mode);
        return;
    }
    let exe = std::env::current_exe().expect("current test exe");
    let spawn = |mode: &str, val: Option<&std::ffi::OsStr>| {
        let mut cmd = std::process::Command::new(&exe);
        cmd.env(CHILD_FLAG, mode)
            .env_remove(DECIDE_OFFLINE_ENV)
            .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
            .env_remove(myelum_core::MYELUM_OFFLINE_ENV);
        match val {
            Some(v) => cmd.env(engram_reflex::DECIDE_NO_PAID_FALLBACK_ENV, v),
            None => cmd.env_remove(engram_reflex::DECIDE_NO_PAID_FALLBACK_ENV),
        };
        let out = cmd
            .args([
                "--exact",
                "programmatic_default_client_honors_decide_no_paid_fallback_env",
                "--nocapture",
            ])
            .output()
            .expect("spawn child test");
        assert!(
            out.status.success(),
            "child ({mode}) failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    spawn("injectable", None);
    spawn("block", Some(std::ffi::OsStr::new("1")));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        spawn("block", Some(std::ffi::OsStr::from_bytes(b"\xff")));
    }
}

#[derive(Debug)]
struct CountingRetryableTransport {
    calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl engram_reflex::DecisionTransport for CountingRetryableTransport {
    fn post_json(
        &self,
        _url: &str,
        _auth: Option<(&'static str, &str)>,
        _body: &[u8],
        _timeout: std::time::Duration,
    ) -> Result<(u16, Vec<u8>), (bool, String)> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok((429, br#"{"error":{"message":"rate limited"}}"#.to_vec()))
    }
}

fn assert_blocked_failovers(questions: &BTreeMap<String, Question>, dl: std::time::Instant) {
    let or_req = DecisionRequest {
        text: "check failover".to_owned(),
        questions: questions.clone(),
        provider: Some(Provider::OpenRouter),
        model: None,
        timeout_ms: Some(2000),
    };
    // 1. OpenRouter paid fallback (no `:free`) MUST be refused under DECIDE_NO_PAID_FALLBACK=1.
    for (status, via_deadline) in [(429u16, true), (503u16, false)] {
        let srv = MockServer::start(1, move |_req| {
            MockReply::status_json(status, json!({"error": {"message": "retryable"}}))
        });
        let client = Client::new(Config::default())
            .expect("default client")
            .with_egress_permit(EgressPermit::Loopback)
            .with_endpoints(srv.url("/api/alpha/decisions"), srv.url("/gem"))
            .with_api_key(
                Provider::OpenRouter,
                SecretString::new("or-test-key-abcdef"),
            );
        if via_deadline {
            let out = client.decide_with_failover_deadline(
                &or_req,
                "perplexity/pplx-decider-v1.3:free",
                DEFAULT_RERANK_FALLBACK_MODEL,
                dl,
            );
            assert!(!out.response.ok && !out.failover_used && out.attempts == 1);
        } else {
            let resp = client.decide_with_failover(
                &or_req,
                "perplexity/pplx-decider-v1.3:free",
                DEFAULT_RERANK_FALLBACK_MODEL,
            );
            assert!(!resp.ok);
        }
        assert_eq!(srv.captured().len(), 1);
    }

    // 2. Gemini fallback MUST also be refused under DECIDE_NO_PAID_FALLBACK=1 (billable).
    let gem_srv = MockServer::start(1, |_req| {
        MockReply::status_json(503, json!({"error": {"message": "busy"}}))
    });
    let gem_client = Client::new(Config::default())
        .expect("gem client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(gem_srv.url("/or"), gem_srv.url("/v1beta/decisions"))
        .with_api_key(Provider::Gemini, SecretString::new("gem-test-key-abcdef"));
    let gem_req = DecisionRequest {
        text: "check gemini failover".to_owned(),
        questions: questions.clone(),
        provider: Some(Provider::Gemini),
        model: None,
        timeout_ms: Some(2000),
    };
    let gem_out = gem_client.decide_with_failover_deadline(
        &gem_req,
        "gemini-decision-1",
        "gemini-decision-2",
        dl,
    );
    assert!(!gem_out.response.ok && !gem_out.failover_used && gem_out.attempts == 1);
    assert_eq!(gem_srv.captured().len(), 1);

    // 3. Remote OpenAI-compatible fallback MUST be refused even with `:free` suffix.
    let remote_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let remote_cfg = Config {
        default_text_provider: Provider::OpenAiCompatible,
        base_url: Some("https://api.example.com/v1".to_owned()),
        allow_custom_base_url: true,
        ..Config::default()
    };
    let remote_client = Client::new(remote_cfg)
        .expect("remote client")
        .with_egress_permit(EgressPermit::Remote)
        .with_api_key(
            Provider::OpenAiCompatible,
            SecretString::new("oa-remote-key-1234"),
        )
        .with_transport(Arc::new(CountingRetryableTransport {
            calls: Arc::clone(&remote_calls),
        }));
    let oa_req = DecisionRequest {
        text: "check remote oa failover".to_owned(),
        questions: questions.clone(),
        provider: Some(Provider::OpenAiCompatible),
        model: None,
        timeout_ms: Some(2000),
    };
    let remote_out = remote_client.decide_with_failover_deadline(
        &oa_req,
        "primary-model",
        "remote-vendor/backup:free",
        dl,
    );
    assert!(!remote_out.response.ok && !remote_out.failover_used && remote_out.attempts == 1);
    assert_eq!(remote_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_blocked_custom_openrouter_failover(questions, dl);
}

fn assert_blocked_custom_openrouter_failover(
    questions: &BTreeMap<String, Question>,
    dl: std::time::Instant,
) {
    // 3b. Custom remote OpenRouter gateway MUST refuse `:free` fallback under DECIDE_NO_PAID_FALLBACK=1.
    let custom_or_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let custom_or_cfg = Config {
        default_text_provider: Provider::OpenRouter,
        base_url: Some("https://custom-gateway.example.com/api/alpha/decisions".to_owned()),
        allow_custom_base_url: true,
        ..Config::default()
    };
    let custom_or_client = Client::new(custom_or_cfg)
        .expect("custom openrouter client")
        .with_egress_permit(EgressPermit::Remote)
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("custom-gw-key-123456"),
        )
        .with_transport(Arc::new(CountingRetryableTransport {
            calls: Arc::clone(&custom_or_calls),
        }));
    let custom_or_req = DecisionRequest {
        text: "check custom openrouter gateway failover".to_owned(),
        questions: questions.clone(),
        provider: Some(Provider::OpenRouter),
        model: None,
        timeout_ms: Some(2000),
    };
    let custom_or_out = custom_or_client.decide_with_failover_deadline(
        &custom_or_req,
        "vendor/primary:free",
        "vendor/backup:free",
        dl,
    );
    assert!(
        !custom_or_out.response.ok && !custom_or_out.failover_used && custom_or_out.attempts == 1
    );
    assert_eq!(custom_or_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

fn assert_allowed_free_failovers(questions: &BTreeMap<String, Question>, dl: std::time::Instant) {
    let ok_ans = json!({"answers": {"q": {"type": "noul", "noul": 0.9}}});

    // 4. OpenRouter `:free` fallback IS allowed under DECIDE_NO_PAID_FALLBACK=1.
    let free_srv = MockServer::start(2, move |req| {
        let body: Value = serde_json::from_str(&req.body).expect("json body");
        if body["model"] == "backup/decider:free" {
            MockReply::ok_json(ok_ans.clone())
        } else {
            MockReply::status_json(429, json!({"error": {"message": "rate limited"}}))
        }
    });
    let free_client = Client::new(Config::default())
        .expect("free client")
        .with_egress_permit(EgressPermit::Loopback)
        .with_endpoints(free_srv.url("/api/alpha/decisions"), free_srv.url("/gem"))
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-abcdef"),
        );
    let or_req = DecisionRequest {
        text: "check free or failover".to_owned(),
        questions: questions.clone(),
        provider: Some(Provider::OpenRouter),
        model: None,
        timeout_ms: Some(2000),
    };
    let free_out = free_client.decide_with_failover_deadline(
        &or_req,
        "perplexity/pplx-decider-v1.3:free",
        "backup/decider:free",
        dl,
    );
    assert!(free_out.response.ok && free_out.failover_used && free_out.attempts == 2);
    assert_eq!(free_srv.captured().len(), 2);

    // 5. Loopback OpenAI-compatible fallback IS allowed under DECIDE_NO_PAID_FALLBACK=1.
    let local_srv = MockServer::start(2, |req| {
        let body: Value = serde_json::from_str(&req.body).expect("json body");
        if body["model"] == "local-backup" {
            MockReply::ok_json(json!({
                "model": "local-backup",
                "choices": [{
                    "message": {
                        "content": "{\"answers\":[{\"id\":\"q\",\"yes\":true,\"prob\":0.9}]}"
                    }
                }]
            }))
        } else {
            MockReply::status_json(503, json!({"error": {"message": "loading"}}))
        }
    });
    let local_cfg = Config {
        default_text_provider: Provider::OpenAiCompatible,
        base_url: Some(local_srv.url("/v1")),
        ..Config::default()
    };
    let local_client = Client::new(local_cfg)
        .expect("local client")
        .with_egress_permit(EgressPermit::Loopback);
    let local_req = DecisionRequest {
        text: "check local failover".to_owned(),
        questions: questions.clone(),
        provider: Some(Provider::OpenAiCompatible),
        model: None,
        timeout_ms: Some(2000),
    };
    let local_out =
        local_client.decide_with_failover_deadline(&local_req, "local-primary", "local-backup", dl);
    assert!(local_out.response.ok && local_out.failover_used && local_out.attempts == 2);
    assert_eq!(local_srv.captured().len(), 2);
}

#[test]
fn decide_with_failover_enforces_decide_no_paid_fallback_strict_fail_closed() {
    const CHILD_FLAG: &str = "MYELUM_TEST_FAILOVER_NO_PAID_CHILD";
    if std::env::var_os(CHILD_FLAG).is_some() {
        let mut questions = BTreeMap::new();
        questions.insert("q".to_owned(), Question::noul("ok?"));
        let dl = std::time::Instant::now() + std::time::Duration::from_secs(5);
        assert_blocked_failovers(&questions, dl);
        assert_allowed_free_failovers(&questions, dl);
        return;
    }
    let exe = std::env::current_exe().expect("current test exe");
    let out = std::process::Command::new(&exe)
        .env(CHILD_FLAG, "1")
        .env(engram_reflex::DECIDE_NO_PAID_FALLBACK_ENV, "1")
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .env_remove(myelum_core::MYELUM_OFFLINE_ENV)
        .args([
            "--exact",
            "decide_with_failover_enforces_decide_no_paid_fallback_strict_fail_closed",
            "--nocapture",
        ])
        .output()
        .expect("spawn failover child test");
    assert!(
        out.status.success(),
        "failover child failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[derive(Debug)]
struct SlowPrimaryThenFastFallbackTransport {
    calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl engram_reflex::DecisionTransport for SlowPrimaryThenFastFallbackTransport {
    fn post_json(
        &self,
        _url: &str,
        _auth: Option<(&'static str, &str)>,
        body: &[u8],
        _timeout: Duration,
    ) -> Result<(u16, Vec<u8>), (bool, String)> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let parsed: Value = serde_json::from_slice(body).expect("json");
        if parsed["model"] == DEFAULT_RERANK_MODEL {
            thread::sleep(Duration::from_millis(90));
            Ok((503, br#"{"error":{"message":"slow primary 503"}}"#.to_vec()))
        } else {
            thread::sleep(Duration::from_millis(10));
            let ok = json!({
                "model": DEFAULT_RERANK_FALLBACK_MODEL,
                "answers": {
                    "q": { "type": "noul", "noul": 0.9 }
                }
            });
            Ok((200, ok.to_string().into_bytes()))
        }
    }
}

#[test]
fn failover_latency_includes_primary_attempt_wall_clock_time() {
    const CHILD_FLAG: &str = "MYELUM_TEST_FAILOVER_LATENCY_CHILD";
    if std::env::var_os(CHILD_FLAG).is_none() {
        let exe = std::env::current_exe().expect("current test exe");
        let tmp = TempDir::new().expect("tempdir");
        std::fs::create_dir_all(tmp.path().join(".git")).expect("mkdir .git");
        let out = std::process::Command::new(&exe)
            .current_dir(tmp.path())
            .env(CHILD_FLAG, "1")
            .env_remove(DECIDE_OFFLINE_ENV)
            .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
            .env_remove(myelum_core::MYELUM_OFFLINE_ENV)
            .env_remove(engram_reflex::DECIDE_NO_PAID_FALLBACK_ENV)
            .args([
                "--exact",
                "failover_latency_includes_primary_attempt_wall_clock_time",
                "--nocapture",
            ])
            .output()
            .expect("spawn failover latency child");
        assert!(
            out.status.success(),
            "failover latency child failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Remote)
        .with_api_key(
            Provider::OpenRouter,
            SecretString::new("or-test-key-abcdef"),
        )
        .with_transport(Arc::new(SlowPrimaryThenFastFallbackTransport {
            calls: Arc::clone(&calls),
        }));

    let mut questions = BTreeMap::new();
    questions.insert("q".to_owned(), Question::noul("ok?"));
    let req = DecisionRequest {
        text: "check failover latency".to_owned(),
        questions,
        provider: Some(Provider::OpenRouter),
        model: None,
        timeout_ms: Some(2000),
    };
    let dl = Instant::now() + Duration::from_secs(2);
    let out = client.decide_with_failover_deadline(
        &req,
        DEFAULT_RERANK_MODEL,
        DEFAULT_RERANK_FALLBACK_MODEL,
        dl,
    );
    assert!(out.response.ok, "unexpected err: {:?}", out.response.error);
    assert!(out.failover_used);
    assert_eq!(out.attempts, 2);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(
        out.response.latency_ms >= 90,
        "failover latency_ms ({}) must include primary attempt delay (~90ms), not only fallback",
        out.response.latency_ms
    );
}
