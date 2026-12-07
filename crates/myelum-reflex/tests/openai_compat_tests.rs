//! Real loopback HTTP integration tests for `Provider::OpenAiCompatible`, BYOK `api_key_env`,
//! keyless local servers, strict response validation, fail-closed fallbacks, and zero-egress.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use engram_reflex::{
    BatchPreflightOptions, Client, Config, DecisionRequest, ExtractBackend, ExtractOptions,
    ExtractSchema, Provider, Question, RerankResult, RolesCatalog, RouteBackend, RouteOptions,
    WorkflowOptions, apply_myelum_reflex_overrides, batch_preflight, extract, parse_http_url,
    rerank_engram, route_with_catalogs, validate_openai_compat_base_url,
};
use myelum_core::ReflexConfig;
use serde_json::{Value, json};
use tempfile::TempDir;

struct CapturedRequest {
    path: String,
    auth_header: Option<String>,
    goog_key_header: Option<String>,
    body: Value,
}

struct MockServer {
    base_url: String,
    hits: Arc<AtomicUsize>,
    requests: Arc<std::sync::Mutex<Vec<CapturedRequest>>>,
    _handle: thread::JoinHandle<()>,
}

fn spawn_mock_server<F>(max_requests: usize, responder: F) -> MockServer
where
    F: Fn(&CapturedRequest) -> (u16, String) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    listener.set_nonblocking(false).expect("blocking listener");
    let hits = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hits_bg = Arc::clone(&hits);
    let reqs_bg = Arc::clone(&requests);

    let handle = thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let captured = read_http_request(&mut stream);
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let (status, body) = responder(&captured);
            if let Ok(mut guard) = reqs_bg.lock() {
                guard.push(captured);
            }
            let reason = match status {
                200 => "OK",
                500 => "Internal Server Error",
                _ => "Error",
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    MockServer {
        base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
        hits,
        requests,
        _handle: handle,
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> CapturedRequest {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;

    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let headers_str = String::from_utf8_lossy(&buf[..pos]);
                    for line in headers_str.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && buf.len() >= end + content_len
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let end = header_end.unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..end]);
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_owned();
    let mut auth_header = None;
    let mut goog_key_header = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("x-goog-api-key") {
                goog_key_header = Some(v.trim().to_owned());
            }
        }
    }
    let body_bytes = &buf[end..buf.len().min(end + content_len)];
    let body = serde_json::from_slice(body_bytes).unwrap_or(Value::Null);
    CapturedRequest {
        path,
        auth_header,
        goog_key_header,
        body,
    }
}

fn sample_boot_packet() -> Value {
    json!({
        "v": 1,
        "ok": true,
        "data": {
            "hot": [
                {
                    "id": "INV-1",
                    "kind": "invariant",
                    "pinned": true,
                    "heat": 1000,
                    "text": "Always keep SQLite WAL sidecars on writable close."
                },
                {
                    "id": "DEC-DB",
                    "kind": "decision",
                    "heat": 800,
                    "title": "SQLite locking",
                    "text": "Use close.lock flock around SQLite drop."
                },
                {
                    "id": "NOTE-CSS",
                    "kind": "note",
                    "heat": 600,
                    "title": "Navbar colors",
                    "text": "Update landing page CSS palette."
                }
            ]
        },
        "truncated": false
    })
}

fn chat_completion_envelope(model: &str, content: &str) -> String {
    json!({
        "id": "chatcmpl-test",
        "model": model,
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": content },
            "finish_reason": "stop"
        }],
        "usage": { "prompt_tokens": 120, "completion_tokens": 25 }
    })
    .to_string()
}

fn spawn_workflow_mock_server(max_requests: usize) -> MockServer {
    spawn_mock_server(max_requests, |req| {
        let user_msg = req.body["messages"][1]["content"].as_str().unwrap_or("");
        if req.body["response_format"]["type"] == "json_schema" {
            let content = json!({
                "error_code": "E0596",
                "primary_file": "src/store.rs",
                "line_number": 42,
                "failing_test": "tests::lock_check"
            })
            .to_string();
            return (200, chat_completion_envelope("qwen2.5:7b", &content));
        }

        let q_json = user_msg.split("Questions:\n").nth(1).unwrap_or("[]");
        let specs: Vec<Value> = serde_json::from_str(q_json).unwrap_or_default();
        let answers: Vec<Value> = specs
            .iter()
            .map(|q| {
                let id = q["id"].as_str().unwrap_or("");
                match q["kind"].as_str().unwrap_or("") {
                    "yes_no" => {
                        let yes = id == "elevated_safety_risk" || id == "is_safe";
                        json!({ "id": id, "yes": yes, "prob": 0.94 })
                    }
                    "choice" => {
                        let first_opt = q["options"][0].as_str().unwrap_or("low");
                        json!({ "id": id, "choice": first_opt, "prob": 0.88 })
                    }
                    "score" => {
                        let score = if id == "m_1" { 0.2 } else { 2.6 };
                        json!({ "id": id, "score": score })
                    }
                    _ => json!({ "id": id }),
                }
            })
            .collect();
        let wrapped = format!("```json\n{}\n```", json!({ "answers": answers }));
        (200, chat_completion_envelope("qwen2.5:7b", &wrapped))
    })
}

#[test]
fn openai_compat_keyless_loopback_handles_all_question_types_and_workflows() {
    let server = spawn_workflow_mock_server(5);

    let cfg = Config {
        default_text_provider: Provider::OpenAiCompatible,
        default_text_model: "qwen2.5:7b".to_owned(),
        base_url: Some(server.base_url.clone()),
        timeout_ms: 4000,
        ..Config::default()
    };
    let client = Client::new(cfg).expect("loopback openai-compat client");

    // 1. Direct `decide` with yes_no, choice, and score questions (markdown fenced JSON).
    let mut questions = BTreeMap::new();
    questions.insert("is_safe".to_owned(), Question::noul("Is change safe?"));
    questions.insert(
        "tier".to_owned(),
        Question::choice_options("Select tier", ["low", "high"]),
    );
    questions.insert(
        "rel".to_owned(),
        Question::score("Relevance", ["0: none", "1: low", "2: med", "3: high"]),
    );
    let ask_resp = client.decide(&DecisionRequest {
        text: "Update SQLite lock".to_owned(),
        questions,
        ..DecisionRequest::default()
    });
    assert!(ask_resp.ok, "ask failed: {:?}", ask_resp.error);
    assert_eq!(ask_resp.provider, Provider::OpenAiCompatible);
    assert_eq!(ask_resp.answers["is_safe"].as_bool(), Some(true));
    assert_eq!(ask_resp.answers["tier"].as_str(), Some("high"));
    assert_eq!(ask_resp.answers["rel"].as_score(), Some(2.6));

    // 2. `route`
    let route_res = route_with_catalogs(
        &client,
        "Fix SQLite WAL locking",
        &engram_reflex::builtin_playbooks(),
        &RolesCatalog::absent(),
        &RouteOptions::default(),
        std::time::Instant::now(),
    )
    .expect("route");
    assert_eq!(route_res.backend, RouteBackend::OpenaiCompatible);
    assert_eq!(route_res.model.as_deref(), Some("qwen2.5:7b"));
    assert!(
        route_res
            .risk_flags
            .iter()
            .any(|f| f == "elevated_safety_risk")
    );

    // 3. `rerank`
    let rerank_res = rerank_engram(
        &client,
        &sample_boot_packet(),
        "Fix SQLite WAL locking",
        10,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("rerank");
    let RerankResult::Filtered { stats, .. } = rerank_res else {
        panic!("expected filtered rerank");
    };
    assert_eq!(stats.provider, Some(Provider::OpenAiCompatible));
    assert!(!stats.fallback_used);
    assert_eq!(stats.dropped, 1);

    // 4. `batch-preflight`
    let bp_res = batch_preflight(
        &client,
        &sample_boot_packet(),
        "Fix SQLite WAL locking",
        &BatchPreflightOptions::default(),
    )
    .expect("batch_preflight");
    assert_eq!(bp_res.backend, RouteBackend::OpenaiCompatible);
    assert_eq!(bp_res.http_requests, 1);
    assert_eq!(bp_res.rerank.stats.dropped, 1);

    // 5. `extract`
    let ext_res = extract(
        &client,
        ExtractSchema::FailureV1,
        "error[E0596]: cannot borrow as mutable at src/store.rs:42",
        &ExtractOptions::default(),
    )
    .expect("extract");
    assert_eq!(ext_res.backend, ExtractBackend::OpenaiCompatible);
    assert_eq!(ext_res.model.as_deref(), Some("qwen2.5:7b"));
    assert!(!ext_res.fallback_used);

    // Verify all 5 requests hit `/v1/chat/completions`, omitted `Authorization` (keyless loopback),
    // omitted OpenRouter-only `provider`/`reasoning`, and sent `temperature: 0` for `qwen2.5:7b`.
    let captured = server.requests.lock().expect("lock");
    assert_eq!(captured.len(), 5);
    for req in captured.iter() {
        assert_eq!(req.path, "/v1/chat/completions");
        assert!(req.auth_header.is_none(), "expected keyless loopback");
        assert!(
            req.body.get("provider").is_none(),
            "must omit OpenRouter provider"
        );
        assert!(
            req.body.get("reasoning").is_none(),
            "must omit OpenRouter reasoning"
        );
        assert_eq!(req.body["temperature"], json!(0));
    }
}

#[test]
fn openai_compat_sends_byok_bearer_header_and_omits_temperature_for_gpt_6_luna() {
    use std::process::{Command, Stdio};

    let tmp = TempDir::new().expect("tempdir");
    let server = spawn_mock_server(1, |_req| {
        let content = json!({
            "answers": [{ "id": "q", "yes": false, "prob": 0.92 }]
        })
        .to_string();
        (200, chat_completion_envelope("openai/gpt-6-luna", &content))
    });

    let cfg_path = tmp.path().join("decide.json");
    fs::write(
        &cfg_path,
        json!({
            "default_text_provider": "openai-compatible",
            "default_text_model": "openai/gpt-6-luna",
            "base_url": server.base_url,
            "api_key_env": "WORK_AI_KEY",
            "timeout_ms": 4000
        })
        .to_string(),
    )
    .expect("write cfg");

    let out = Command::new(env!("CARGO_BIN_EXE_decide"))
        .current_dir(tmp.path())
        .args([
            "--config",
            cfg_path.to_str().expect("utf8"),
            "ask",
            "--input",
            "Update README typo",
            "--noul",
            "q=Is risky?",
        ])
        .env("HOME", tmp.path())
        .env("WORK_AI_KEY", "test-work-bearer-token-42")
        .env_remove("OPENAI_API_KEY")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove("DECIDE_OFFLINE")
        .env_remove("MYELUM_OFFLINE")
        .env_remove("ENGRAM_RERANK_OFFLINE")
        .stdin(Stdio::null())
        .output()
        .expect("run decide");
    assert!(
        out.status.success(),
        "decide failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let resp: Value = serde_json::from_slice(&out.stdout).expect("parse response");
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["answers"]["q"]["value"], false);
    let p_true = resp["answers"]["q"]["probabilities"]["true"]
        .as_f64()
        .expect("p_true");
    assert!((p_true - 0.08).abs() < 1e-6);

    let captured = server.requests.lock().expect("lock");
    assert_eq!(captured.len(), 1);
    assert_eq!(
        captured[0].auth_header.as_deref(),
        Some("Bearer test-work-bearer-token-42")
    );
    assert!(
        captured[0].body.get("temperature").is_none(),
        "gpt-6-luna must omit temperature"
    );
}

#[test]
fn openai_compat_malformed_out_of_range_invalid_choice_and_http_500_fail_closed() {
    let cases: [(&str, u16, String); 4] = [
        (
            "malformed_json",
            200,
            chat_completion_envelope("m", "{not json"),
        ),
        (
            "out_of_range_score",
            200,
            chat_completion_envelope(
                "m",
                &json!({"answers":[{"id":"m_0","score":9.5}]}).to_string(),
            ),
        ),
        (
            "invalid_choice",
            200,
            chat_completion_envelope(
                "m",
                &json!({"answers":[{"id":"c","choice":"bogus_label","prob":0.9}]}).to_string(),
            ),
        ),
        ("http_500", 500, r#"{"error":"upstream crash"}"#.to_owned()),
    ];

    for (label, status, body) in cases {
        let server = spawn_mock_server(1, move |_| (status, body.clone()));
        let cfg = Config {
            default_text_provider: Provider::OpenAiCompatible,
            default_text_model: "local-test".to_owned(),
            base_url: Some(server.base_url.clone()),
            timeout_ms: 3000,
            ..Config::default()
        };
        let client = Client::new(cfg).expect("client");

        if label == "invalid_choice" {
            let mut qs = BTreeMap::new();
            qs.insert("c".to_owned(), Question::choice_options("Pick", ["a", "b"]));
            let resp = client.decide(&DecisionRequest {
                text: "test".to_owned(),
                questions: qs,
                ..DecisionRequest::default()
            });
            assert!(!resp.ok, "invalid choice must fail closed");
            assert_eq!(client.sockets_dialed(), 1);
            continue;
        }

        let bp = batch_preflight(
            &client,
            &sample_boot_packet(),
            "Fix bug",
            &BatchPreflightOptions::default(),
        )
        .expect("batch_preflight fallback");
        assert_eq!(client.sockets_dialed(), 1, "dial count for {label}");
        assert_eq!(
            bp.backend,
            RouteBackend::OfflineRust,
            "case {label} must fall back to OfflineRust"
        );
        assert!(bp.fallback_used, "case {label} must set fallback_used");
        assert!(bp.route.risk_flags.iter().any(|f| f == "safety_unverified"));
    }
}

#[test]
fn no_egress_and_offline_make_zero_requests_to_loopback_server() {
    let server = spawn_mock_server(2, |_| (200, chat_completion_envelope("m", "{}")));
    let cfg = Config {
        default_text_provider: Provider::OpenAiCompatible,
        default_text_model: "local-test".to_owned(),
        base_url: Some(server.base_url.clone()),
        timeout_ms: 3000,
        ..Config::default()
    };

    // 1. Explicit offline client makes 0 requests.
    let offline_client = Client::new(cfg.clone()).expect("client").with_offline(true);
    let bp = batch_preflight(
        &offline_client,
        &sample_boot_packet(),
        "Check offline",
        &BatchPreflightOptions::default(),
    )
    .expect("offline batch_preflight");
    assert!(bp.offline);
    assert_eq!(bp.http_requests, 0);
    assert_eq!(server.hits.load(Ordering::SeqCst), 0);

    // 2. `.engram/no-egress` on target path blocks even an online client with 0 requests!
    let tmp = TempDir::new().expect("tempdir");
    fs::create_dir_all(tmp.path().join(".git")).expect(".git");
    fs::create_dir_all(tmp.path().join(".engram")).expect(".engram");
    fs::write(tmp.path().join(".engram/no-egress"), "").expect("sentinel");
    let target_file = tmp.path().join("src.rs");
    fs::write(&target_file, "fn main() {}\n").expect("write src");

    let online_client = Client::new(cfg).expect("online client");
    let opts = BatchPreflightOptions {
        paths: vec![target_file.to_string_lossy().into_owned()],
        ..BatchPreflightOptions::default()
    };
    let sentinel_bp = batch_preflight(
        &online_client,
        &sample_boot_packet(),
        "Check sentinel",
        &opts,
    )
    .expect("sentinel batch_preflight");
    assert!(sentinel_bp.offline);
    assert_eq!(sentinel_bp.http_requests, 0);
    assert_eq!(server.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn validates_url_policy_secret_names_and_override_precedence() {
    // Remote plaintext http:// is ALWAYS rejected even with allow_custom_base_url = true.
    let bad_http = Config {
        default_text_provider: Provider::OpenAiCompatible,
        base_url: Some("http://llm.corp.example/v1".to_owned()),
        allow_custom_base_url: true,
        ..Config::default()
    };
    assert!(bad_http.validate().is_err());

    // Untrusted remote https:// requires allow_custom_base_url = true.
    let untrusted_https = Config {
        default_text_provider: Provider::OpenAiCompatible,
        base_url: Some("https://llm.corp.example/v1".to_owned()),
        allow_custom_base_url: false,
        ..Config::default()
    };
    assert!(untrusted_https.validate().is_err());
    let trusted_custom = Config {
        allow_custom_base_url: true,
        ..untrusted_https
    };
    assert!(trusted_custom.validate().is_ok());

    // Official OpenAI + OpenRouter Chat + loopback allowed without allow_custom_base_url.
    for ok_url in [
        "https://api.openai.com/v1",
        "https://openrouter.ai/api/v1",
        "http://127.0.0.1:11434/v1",
        "http://localhost:8080/v1",
        "http://[::1]:8000/v1",
    ] {
        let cfg = Config {
            default_text_provider: Provider::OpenAiCompatible,
            base_url: Some(ok_url.to_owned()),
            allow_custom_base_url: false,
            ..Config::default()
        };
        assert!(cfg.validate().is_ok(), "expected {ok_url} to validate");
    }

    // Pasted secret in api_key_env rejected.
    let pasted_secret = Config {
        default_text_provider: Provider::OpenAiCompatible,
        api_key_env: Some("sk-proj-secret123".to_owned()),
        ..Config::default()
    };
    assert!(pasted_secret.validate().is_err());

    // URL with user:pass@ rejected.
    let userinfo = Config {
        default_text_provider: Provider::OpenAiCompatible,
        base_url: Some("https://user:pass@api.openai.com/v1".to_owned()),
        ..Config::default()
    };
    assert!(userinfo.validate().is_err());

    // Precedence: DECIDE_BASE_URL > myelum.toml [reflex] > config.json > defaults.
    let tmp = TempDir::new().expect("tempdir");
    let json_cfg = tmp.path().join("decide.json");
    fs::write(
        &json_cfg,
        r#"{"default_text_provider":"openrouter","default_text_model":"from-json","timeout_ms":2000}"#,
    )
    .expect("write json");
    let reflex_ov = ReflexConfig {
        provider: Some("openai-compatible".to_owned()),
        base_url: Some("http://127.0.0.1:11434/v1".to_owned()),
        allow_custom_base_url: false,
        decision_model: Some("from-toml".to_owned()),
        extract_model: Some("extract-toml".to_owned()),
        api_key_env: Some("MY_KEY".to_owned()),
        timeout_ms: Some(4500),
    };
    let mut applied = Config::default();
    apply_myelum_reflex_overrides(&mut applied, &reflex_ov).expect("apply overrides");
    assert_eq!(applied.default_text_provider, Provider::OpenAiCompatible);
    assert_eq!(applied.default_text_model, "from-toml");
    assert_eq!(applied.extract_model.as_deref(), Some("extract-toml"));
    assert_eq!(applied.api_key_env.as_deref(), Some("MY_KEY"));
    assert_eq!(applied.timeout_ms, 4500);

    // Explicit DECIDE_BASE_URL overrides myelum.toml base_url.
    let loaded =
        Config::load_with_os_env_and_overrides(None, Some(&reflex_ov), |name| match name {
            "DECIDE_CONFIG" => Some(json_cfg.as_os_str().to_os_string()),
            "DECIDE_BASE_URL" => Some("http://127.0.0.1:9999/v1".into()),
            _ => None,
        })
        .expect("load precedence");
    assert_eq!(loaded.default_text_provider, Provider::OpenAiCompatible);
    assert_eq!(loaded.default_text_model, "from-toml");
    assert_eq!(loaded.base_url.as_deref(), Some("http://127.0.0.1:9999/v1"));

    // Explicit `decide --config <json>` takes precedence over myelum.toml [reflex].
    let explicit =
        Config::load_with_os_env_and_overrides(Some(&json_cfg), Some(&reflex_ov), |_| None)
            .expect("explicit config");
    assert_eq!(explicit.default_text_provider, Provider::OpenRouter);
    assert_eq!(explicit.default_text_model, "from-json");
}

#[test]
fn p1_1_error_diagnostics_never_echo_untrusted_upstream_values() {
    let secret_id = "SECRET_ECHO_ID_TOKEN_999999";
    let secret_choice = "SECRET_CHOICE_LEAK_888888";
    let server = spawn_mock_server(3, move |req| {
        let user = req.body["messages"][1]["content"].as_str().unwrap_or("");
        let content = if user.contains("case_bad_id") {
            json!({ "answers": [{ "id": secret_id, "yes": true, "prob": 0.9 }] }).to_string()
        } else if user.contains("case_bad_choice") {
            json!({ "answers": [{ "id": "c", "choice": secret_choice, "prob": 0.9 }] }).to_string()
        } else {
            json!({ "answers": [{ "id": "s", "score": 987654.321 }] }).to_string()
        };
        (200, chat_completion_envelope("local-m", &content))
    });

    let client = Client::new(Config {
        default_text_provider: Provider::OpenAiCompatible,
        default_text_model: "local-m".to_owned(),
        base_url: Some(server.base_url.clone()),
        timeout_ms: 3000,
        ..Config::default()
    })
    .expect("client");

    let mut q_id = BTreeMap::new();
    q_id.insert("q".to_owned(), Question::noul("Is safe?"));
    let r1 = client.decide(&DecisionRequest {
        text: "case_bad_id".to_owned(),
        questions: q_id,
        ..DecisionRequest::default()
    });
    assert!(!r1.ok);
    let e1 = r1.error.unwrap_or_default();
    assert_eq!(e1, "unknown answer id in model response");
    assert!(!e1.contains(secret_id));

    let mut q_choice = BTreeMap::new();
    q_choice.insert("c".to_owned(), Question::choice_options("Pick", ["a", "b"]));
    let r2 = client.decide(&DecisionRequest {
        text: "case_bad_choice".to_owned(),
        questions: q_choice,
        ..DecisionRequest::default()
    });
    assert!(!r2.ok);
    let e2 = r2.error.unwrap_or_default();
    assert_eq!(e2, "choice answer is not a valid option");
    assert!(!e2.contains(secret_choice));

    let mut q_score = BTreeMap::new();
    q_score.insert(
        "s".to_owned(),
        Question::score("Rate", ["0: a", "1: b", "2: c", "3: d"]),
    );
    let r3 = client.decide(&DecisionRequest {
        text: "case_bad_score".to_owned(),
        questions: q_score,
        ..DecisionRequest::default()
    });
    assert!(!r3.ok);
    let e3 = r3.error.unwrap_or_default();
    assert_eq!(e3, "score answer outside finite 0.0..=3 range");
    assert!(!e3.contains("987654"));
}

#[test]
fn p1_2_duplicate_json_keys_in_outer_or_inner_response_fail_closed() {
    let cases = [
        chat_completion_envelope("m", r#"{"answers":[{"id":"q","yes":true,"yes":false,"prob":0.95}]}"#),
        chat_completion_envelope(
            "m",
            r#"{"answers":[{"id":"q","yes":true,"prob":0.95}],"answers":[{"id":"q","yes":false,"prob":0.95}]}"#,
        ),
        r#"{"id":"x","model":"m","choices":[{"message":{"content":"{\"answers\":[{\"id\":\"q\",\"yes\":true,\"prob\":0.95}]}"}}],"choices":[]}"#.to_owned(),
    ];

    for raw_resp in cases {
        let server = spawn_mock_server(1, move |_| (200, raw_resp.clone()));
        let client = Client::new(Config {
            default_text_provider: Provider::OpenAiCompatible,
            default_text_model: "m".to_owned(),
            base_url: Some(server.base_url.clone()),
            timeout_ms: 3000,
            ..Config::default()
        })
        .expect("client");

        let mut qs = BTreeMap::new();
        qs.insert("q".to_owned(), Question::noul("Safe?"));
        let resp = client.decide(&DecisionRequest {
            text: "test".to_owned(),
            questions: qs,
            ..DecisionRequest::default()
        });
        assert!(!resp.ok, "duplicate JSON keys must fail closed");
    }
}

fn assert_env_file_allowlist_and_custom_env_override(
    secrets_str: &str,
) -> engram_reflex::secret::SecretString {
    assert_eq!(
        engram_reflex::secret::load_named_api_key_with_env(
            "OPENROUTER_API_KEY",
            secrets_str,
            |_| { None }
        )
        .expect("allowlisted openrouter file key")
        .expose(),
        "or-file-token-123"
    );
    assert_eq!(
        engram_reflex::secret::load_named_api_key_with_env("GEMINI_API_KEY", secrets_str, |_| None)
            .expect("allowlisted gemini file key")
            .expose(),
        "gem-file-token-456"
    );
    assert!(
        engram_reflex::secret::load_named_api_key_with_env("CUSTOM_OR_KEY", secrets_str, |_| None)
            .is_err(),
        "non-allowlisted keys must never be loaded from .env fallback"
    );
    let gem_env_key =
        engram_reflex::secret::load_named_api_key_with_env("CUSTOM_GEM_KEY", secrets_str, |name| {
            (name == "CUSTOM_GEM_KEY").then(|| "gem-custom-token-456".to_owned())
        })
        .expect("custom gemini key from process env");
    assert_eq!(gem_env_key.expose(), "gem-custom-token-456");
    gem_env_key
}

fn run_openrouter_custom_key_cli(tmp_dir: &std::path::Path, endpoint: &str, secrets_str: &str) {
    use std::process::{Command, Stdio};

    let or_cfg = tmp_dir.join("or.json");
    fs::write(
        &or_cfg,
        json!({
            "default_text_provider": "openrouter",
            "base_url": endpoint,
            "allow_custom_base_url": true,
            "api_key_env": "CUSTOM_OR_KEY",
            "secrets_file": secrets_str,
            "timeout_ms": 4000
        })
        .to_string(),
    )
    .expect("write or cfg");
    let or_out = Command::new(env!("CARGO_BIN_EXE_decide"))
        .current_dir(tmp_dir)
        .args([
            "--config",
            or_cfg.to_str().expect("utf8"),
            "ask",
            "--input",
            "hi",
            "--noul",
            "q=Check?",
        ])
        .env("HOME", tmp_dir)
        .env("CUSTOM_OR_KEY", "or-custom-token-123")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove("DECIDE_OFFLINE")
        .env_remove("MYELUM_OFFLINE")
        .env_remove("ENGRAM_RERANK_OFFLINE")
        .stdin(Stdio::null())
        .output()
        .expect("run openrouter decide");
    assert!(
        or_out.status.success(),
        "or failed: stdout={} stderr={}",
        String::from_utf8_lossy(&or_out.stdout),
        String::from_utf8_lossy(&or_out.stderr)
    );
}

#[test]
fn p1_3_and_p1_4_api_key_env_honored_all_providers_and_loopback_errors_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let secrets = tmp.path().join("keys.env");
    fs::write(
        &secrets,
        "OPENROUTER_API_KEY=or-file-token-123\nGEMINI_API_KEY=gem-file-token-456\nCUSTOM_OR_KEY=must-not-read-from-file\n",
    )
    .expect("write keys");
    let secrets_str = secrets.to_string_lossy().into_owned();
    let gem_env_key = assert_env_file_allowlist_and_custom_env_override(&secrets_str);

    let server = spawn_mock_server(2, |_| {
        let ok_body = json!({
            "model": "test-model",
            "answers": { "q": { "type": "noul", "noul": 0.9, "confidence": 0.9 } }
        })
        .to_string();
        (200, ok_body)
    });
    let endpoint = server.base_url.clone();

    // 1. OpenRouter honors custom `api_key_env` from process env cleanly (immune to host OPENROUTER_API_KEY).
    run_openrouter_custom_key_cli(tmp.path(), &endpoint, &secrets_str);

    // 2. Gemini honors `api_key_env` (fails closed on missing custom var instead of reading host GEMINI_API_KEY)
    // and transmits the resolved key in `x-goog-api-key`.
    let mut qs = BTreeMap::new();
    qs.insert("q".to_owned(), Question::noul("Check?"));
    let gem_missing = Client::new(Config {
        default_text_provider: Provider::Gemini,
        api_key_env: Some("MISSING_CUSTOM_GEM_KEY_999".to_owned()),
        secrets_file: secrets_str.clone(),
        ..Config::default()
    })
    .expect("gem missing client")
    .with_endpoints(endpoint.clone(), endpoint.clone());
    let gem_missing_resp = gem_missing.decide(&DecisionRequest {
        text: "hi".to_owned(),
        questions: qs.clone(),
        provider: Some(Provider::Gemini),
        ..DecisionRequest::default()
    });
    assert!(!gem_missing_resp.ok);
    assert!(
        gem_missing_resp
            .error
            .as_deref()
            .unwrap_or("")
            .contains("MISSING_CUSTOM_GEM_KEY_999")
    );

    let gem_client = Client::new(Config {
        default_text_provider: Provider::Gemini,
        secrets_file: secrets_str,
        ..Config::default()
    })
    .expect("gem client")
    .with_endpoints(endpoint.clone(), endpoint)
    .with_api_key(Provider::Gemini, gem_env_key);
    let gem_resp = gem_client.decide(&DecisionRequest {
        text: "hi".to_owned(),
        questions: qs,
        provider: Some(Provider::Gemini),
        ..DecisionRequest::default()
    });
    assert!(gem_resp.ok, "gem failed: {:?}", gem_resp.error);

    let captured = server.requests.lock().expect("lock");
    assert_eq!(captured.len(), 2);
    assert_eq!(
        captured[0].auth_header.as_deref(),
        Some("Bearer or-custom-token-123")
    );
    assert_eq!(
        captured[1].goog_key_header.as_deref(),
        Some("gem-custom-token-456")
    );
}

#[test]
fn p1_3_empty_and_p1_4_missing_api_key_env_fail_closed_without_dialing() {
    let tmp = TempDir::new().expect("tempdir");
    let secrets = tmp.path().join("keys.env");
    fs::write(&secrets, "OTHER_KEY=unused\n").expect("write keys");
    let secrets_str = secrets.to_string_lossy().into_owned();

    let server = spawn_mock_server(1, |_| (200, "{}".to_owned()));
    let endpoint = server.base_url.clone();
    let mut qs = BTreeMap::new();
    qs.insert("q".to_owned(), Question::noul("Check?"));

    // P1-3: Empty `api_key_env = ""` on OpenRouter fails closed (0 dials).
    let empty_or = Client::new(Config {
        default_text_provider: Provider::OpenRouter,
        api_key_env: Some(String::new()),
        secrets_file: secrets_str.clone(),
        ..Config::default()
    })
    .expect("empty or")
    .with_endpoints(endpoint.clone(), endpoint.clone());
    let r_empty = empty_or.decide(&DecisionRequest {
        text: "hi".to_owned(),
        questions: qs.clone(),
        provider: Some(Provider::OpenRouter),
        ..DecisionRequest::default()
    });
    assert!(!r_empty.ok);
    assert!(
        r_empty
            .error
            .as_deref()
            .unwrap_or("")
            .contains("api_key_env is empty")
    );
    assert_eq!(server.hits.load(Ordering::SeqCst), 0);

    // P1-4: Explicit missing `api_key_env` on loopback fails closed (0 dials).
    let missing_local = Client::new(Config {
        default_text_provider: Provider::OpenAiCompatible,
        default_text_model: "local-vllm".to_owned(),
        base_url: Some(endpoint),
        api_key_env: Some("MISSING_LOCAL_VLLM_KEY_999".to_owned()),
        secrets_file: secrets_str,
        ..Config::default()
    })
    .expect("missing local");
    let r_missing = missing_local.decide(&DecisionRequest {
        text: "hi".to_owned(),
        questions: qs,
        ..DecisionRequest::default()
    });
    assert!(!r_missing.ok);
    assert!(
        r_missing
            .error
            .as_deref()
            .unwrap_or("")
            .contains("MISSING_LOCAL_VLLM_KEY_999")
    );
    assert_eq!(server.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn p2_1_and_p2_2_reject_query_urls_bad_ipv6_and_whitespace_model_slugs() {
    // P2-1: Reject `?` query strings and invalid IPv6 literals.
    for bad in [
        "https://api.openai.com/v1?api_key=abc",
        "http://127.0.0.1:11434/v1?x=1",
        "http://[not-ipv6]:8080/v1",
        "http://[::1%eth0]:8080/v1",
        "http://[127.0.0.1]:8080/v1",
        "http://[]:8080/v1",
    ] {
        assert!(
            parse_http_url(bad).is_err(),
            "parse_http_url must reject {bad}"
        );
        assert!(
            validate_openai_compat_base_url(bad, true).is_err(),
            "validate_openai_compat_base_url must reject {bad}"
        );
    }

    // P2-2: Reject whitespace / control characters in all Config model fields.
    assert!(
        Config {
            default_text_model: "bad model".to_owned(),
            ..Config::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        Config {
            paid_text_model: "bad\nmodel".to_owned(),
            ..Config::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        Config {
            long_context_model: "bad\tmodel".to_owned(),
            ..Config::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        Config {
            default_multimodal_model: "bad\rmodel".to_owned(),
            ..Config::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        Config {
            extract_model: Some("bad model".to_owned()),
            ..Config::default()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn p2_3_explicit_openrouter_decision_model_and_timeout_honored() {
    let server = spawn_mock_server(2, |req| {
        if req.path.ends_with("/chat/completions") {
            return (200, json!({ "model": "m", "choices": [] }).to_string());
        }
        let mut answers = serde_json::Map::new();
        if let Some(qs) = req.body["questions"].as_object() {
            for (qid, spec) in qs {
                if spec["type"] == "score" {
                    answers.insert(qid.clone(), json!({ "type": "score", "score": 2.0 }));
                } else {
                    answers.insert(
                        qid.clone(),
                        json!({ "type": "noul", "noul": 0.1, "confidence": 0.9 }),
                    );
                }
            }
        }
        (
            200,
            json!({ "model": req.body["model"], "answers": answers }).to_string(),
        )
    });

    let mut cfg = Config::default();
    let reflex = ReflexConfig {
        provider: Some("openrouter".to_owned()),
        decision_model: Some("perplexity/pplx-decider-v1.3:free".to_owned()),
        timeout_ms: Some(3200),
        ..ReflexConfig::default()
    };
    apply_myelum_reflex_overrides(&mut cfg, &reflex).expect("apply");
    assert!(cfg.explicit_decision_model);
    assert!(cfg.explicit_timeout_ms);

    let client = Client::new(cfg)
        .expect("client")
        .with_endpoints(
            format!("{}/decisions", server.base_url),
            format!("{}/gemini", server.base_url),
        )
        .with_api_key(
            Provider::OpenRouter,
            engram_reflex::SecretString::new("test-or-key"),
        );

    let routed = route_with_catalogs(
        &client,
        "Fix bug",
        &engram_reflex::builtin_playbooks(),
        &RolesCatalog::absent(),
        &RouteOptions::default(),
        std::time::Instant::now(),
    )
    .expect("route");
    assert_eq!(routed.backend, RouteBackend::OpenrouterDecisions);
    assert_eq!(
        routed.model.as_deref(),
        Some("perplexity/pplx-decider-v1.3:free")
    );

    let ext_err = extract(
        &client,
        ExtractSchema::FailureV1,
        "error[E0308]: mismatch",
        &ExtractOptions::default(),
    )
    .unwrap_err();
    assert_eq!(
        ext_err,
        "chat completion response missing choices[0].message.content string"
    );
}

#[test]
fn openai_compat_uses_exact_string_keys_caps_max_tokens_and_hoists_rubric() {
    // 1. Positional integer IDs must be REJECTED fail-closed so m_10 vs m_2 can never mis-score.
    let int_server = spawn_mock_server(1, |_req| {
        let content = json!({
            "answers": [
                { "id": 0, "score": 3.0 },
                { "id": 1, "score": 2.0 },
                { "id": 2, "score": 1.0 }
            ]
        })
        .to_string();
        (200, chat_completion_envelope("local-qwen", &content))
    });
    let int_client = Client::new(Config {
        default_text_provider: Provider::OpenAiCompatible,
        default_text_model: "local-qwen".to_owned(),
        base_url: Some(int_server.base_url.clone()),
        timeout_ms: 3000,
        ..Config::default()
    })
    .expect("client");

    let rubric = [
        "0: irrelevant to the task",
        "1: tangential background",
        "2: directly relevant context or constraint",
        "3: critical invariant, bug, or requirement for the task",
    ];
    let mut qs = BTreeMap::new();
    for key in ["m_0", "m_2", "m_10"] {
        qs.insert(
            key.to_owned(),
            Question::score(format!("Rate {key}"), rubric),
        );
    }
    let rejected = int_client.decide(&DecisionRequest {
        text: "Check ordering".to_owned(),
        questions: qs.clone(),
        ..DecisionRequest::default()
    });
    assert!(
        !rejected.ok,
        "positional integer IDs must be rejected fail-closed"
    );

    // 2. Verify request shape: exact string id, max_tokens cap, hoisted 4-line rubric in system prompt!
    let req_server = spawn_mock_server(2, |req| {
        if req.body["response_format"]["type"] == "json_schema" {
            let content = json!({
                "error_code": "E0308",
                "primary_file": "src/lib.rs",
                "line_number": 1,
                "failing_test": null
            })
            .to_string();
            return (200, chat_completion_envelope("local-qwen", &content));
        }
        let content = json!({
            "answers": [
                { "id": "m_10", "score": 2.5 },
                { "id": "m_2", "score": 0.5 },
                { "id": "m_0", "score": 1.5 }
            ]
        })
        .to_string();
        (200, chat_completion_envelope("local-qwen", &content))
    });
    let client = Client::new(Config {
        default_text_provider: Provider::OpenAiCompatible,
        default_text_model: "local-qwen".to_owned(),
        base_url: Some(req_server.base_url.clone()),
        timeout_ms: 3000,
        ..Config::default()
    })
    .expect("client");

    let resp = client.decide(&DecisionRequest {
        text: "Check exact keys".to_owned(),
        questions: qs,
        ..DecisionRequest::default()
    });
    assert!(resp.ok, "exact string keys must succeed: {:?}", resp.error);
    assert_eq!(resp.answers["m_10"].as_score(), Some(2.5));
    assert_eq!(resp.answers["m_2"].as_score(), Some(0.5));
    assert_eq!(resp.answers["m_0"].as_score(), Some(1.5));

    let ext = extract(
        &client,
        ExtractSchema::FailureV1,
        "error[E0308]: mismatch in src/lib.rs:1",
        &ExtractOptions::default(),
    )
    .expect("extract");
    assert_eq!(ext.backend, ExtractBackend::OpenaiCompatible);

    let captured = req_server.requests.lock().expect("lock");
    assert_eq!(captured.len(), 2);
    assert_exact_keys_max_tokens_and_hoisted_rubric(&captured[0].body, &captured[1].body);
}

fn assert_exact_keys_max_tokens_and_hoisted_rubric(dec_body: &Value, ext_body: &Value) {
    let dec_max = dec_body["max_tokens"]
        .as_u64()
        .expect("decision request must set explicit max_tokens cap");
    assert!((128..=2048).contains(&dec_max), "got max_tokens={dec_max}");

    let sys_msg = dec_body["messages"][0]["content"].as_str().unwrap_or("");
    let usr_msg = dec_body["messages"][1]["content"].as_str().unwrap_or("");
    assert!(
        sys_msg.contains("irrelevant to the task")
            && sys_msg.contains("critical invariant, bug, or requirement"),
        "4-line rubric must be hoisted into static system prefix: {sys_msg}"
    );
    assert!(
        !usr_msg.contains("irrelevant to the task"),
        "hoisted 4-line rubric must not be repeated per question in user prompt: {usr_msg}"
    );
    let q_json = usr_msg.split("Questions:\n").nth(1).unwrap_or("[]");
    let specs: Vec<Value> = serde_json::from_str(q_json).expect("questions array");
    for q in &specs {
        assert!(
            q["id"].is_string(),
            "question id must be exact string key, got: {q}"
        );
        assert!(
            q.get("key").is_none(),
            "must not emit duplicate positional id + key: {q}"
        );
    }

    let ext_max = ext_body["max_tokens"]
        .as_u64()
        .expect("extract request must set explicit max_tokens cap");
    assert!((256..=2048).contains(&ext_max), "got max_tokens={ext_max}");
}

#[test]
fn loopback_client_ignores_http_proxy_and_all_proxy_env_vars() {
    use std::process::{Command, Stdio};

    let trap_listener = TcpListener::bind("127.0.0.1:0").expect("bind trap proxy");
    let trap_port = trap_listener.local_addr().expect("trap addr").port();
    trap_listener.set_nonblocking(true).expect("nonblocking");
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_stop = Arc::new(AtomicUsize::new(0));
    let th_bg = Arc::clone(&trap_hits);
    let ts_bg = Arc::clone(&trap_stop);
    let trap_handle = thread::spawn(move || {
        while ts_bg.load(Ordering::SeqCst) == 0 {
            if let Ok((mut s, _)) = trap_listener.accept() {
                th_bg.fetch_add(1, Ordering::SeqCst);
                let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            }
            thread::sleep(Duration::from_millis(2));
        }
    });

    let real_server = spawn_mock_server(1, |req| {
        let user_msg = req.body["messages"][1]["content"].as_str().unwrap_or("");
        let q_json = user_msg.split("Questions:\n").nth(1).unwrap_or("[]");
        let specs: Vec<Value> = serde_json::from_str(q_json).unwrap_or_default();
        let answers: Vec<Value> = specs
            .iter()
            .map(|q| {
                let id = q["id"].as_str().unwrap_or("");
                match q["kind"].as_str().unwrap_or("") {
                    "yes_no" => json!({ "id": id, "yes": false, "prob": 0.95 }),
                    "score" => json!({ "id": id, "score": 1.0 }),
                    _ => json!({ "id": id }),
                }
            })
            .collect();
        (
            200,
            chat_completion_envelope("local-qwen", &json!({ "answers": answers }).to_string()),
        )
    });

    let tmp = TempDir::new().expect("tmp");
    let cfg_path = tmp.path().join("decide.json");
    fs::write(
        &cfg_path,
        json!({
            "default_text_provider": "openai-compatible",
            "default_text_model": "local-qwen",
            "base_url": real_server.base_url,
            "timeout_ms": 4000
        })
        .to_string(),
    )
    .expect("write cfg");

    let proxy_url = format!("http://127.0.0.1:{trap_port}");
    let out = Command::new(env!("CARGO_BIN_EXE_decide"))
        .current_dir(tmp.path())
        .args([
            "--config",
            cfg_path.to_str().expect("utf8"),
            "route",
            "--brief",
            "test proxy immunity",
        ])
        .env("HOME", tmp.path())
        .env("HTTP_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env_remove("DECIDE_OFFLINE")
        .env_remove("MYELUM_OFFLINE")
        .env_remove("ENGRAM_RERANK_OFFLINE")
        .stdin(Stdio::null())
        .output()
        .expect("run decide");

    trap_stop.store(1, Ordering::SeqCst);
    let _ = trap_handle.join();

    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "HTTP_PROXY/ALL_PROXY must NEVER hijack loopback traffic"
    );
    assert_eq!(
        real_server.hits.load(Ordering::SeqCst),
        1,
        "real loopback server must receive the request directly; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(parsed["backend"], "openai_compatible");
}
