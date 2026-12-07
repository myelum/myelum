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
    WorkflowOptions, apply_myelum_reflex_overrides, batch_preflight, extract, rerank_engram,
    route_with_catalogs,
};
use myelum_core::ReflexConfig;
use serde_json::{Value, json};
use tempfile::TempDir;

struct CapturedRequest {
    path: String,
    auth_header: Option<String>,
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
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("authorization")
        {
            auth_header = Some(v.trim().to_owned());
        }
    }
    let body_bytes = &buf[end..buf.len().min(end + content_len)];
    let body = serde_json::from_slice(body_bytes).unwrap_or(Value::Null);
    CapturedRequest {
        path,
        auth_header,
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
                let id = q["id"].as_u64().unwrap_or(0);
                let key = q["key"].as_str().unwrap_or("");
                match q["kind"].as_str().unwrap_or("") {
                    "yes_no" => {
                        let yes = key == "elevated_safety_risk" || key == "is_safe";
                        json!({ "id": id, "yes": yes, "prob": 0.94 })
                    }
                    "choice" => {
                        let first_opt = q["options"][0].as_str().unwrap_or("low");
                        json!({ "id": id, "choice": first_opt, "prob": 0.88 })
                    }
                    "score" => {
                        let score = if key == "m_1" { 0.2 } else { 2.6 };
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
    let tmp = TempDir::new().expect("tempdir");
    let secrets_path = tmp.path().join("custom-keys.env");
    fs::write(&secrets_path, "WORK_AI_KEY=test-work-bearer-token-42\n").expect("write secrets");

    let server = spawn_mock_server(1, |_req| {
        let content = json!({
            "answers": [{ "id": 0, "yes": false, "prob": 0.92 }]
        })
        .to_string();
        (200, chat_completion_envelope("openai/gpt-6-luna", &content))
    });

    let cfg = Config {
        default_text_provider: Provider::OpenAiCompatible,
        default_text_model: "openai/gpt-6-luna".to_owned(),
        base_url: Some(server.base_url.clone()),
        api_key_env: Some("WORK_AI_KEY".to_owned()),
        secrets_file: secrets_path.to_string_lossy().into_owned(),
        timeout_ms: 4000,
        ..Config::default()
    };
    let client = Client::new(cfg).expect("client");
    let mut questions = BTreeMap::new();
    questions.insert("q".to_owned(), Question::noul("Is risky?"));
    let resp = client.decide(&DecisionRequest {
        text: "Update README typo".to_owned(),
        questions,
        ..DecisionRequest::default()
    });
    assert!(resp.ok, "expected ok: {:?}", resp.error);
    assert_eq!(resp.answers["q"].as_bool(), Some(false));
    assert!((resp.answers["q"].probabilities["true"] - 0.08).abs() < 1e-6);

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
            chat_completion_envelope("m", &json!({"answers":[{"id":0,"score":9.5}]}).to_string()),
        ),
        (
            "invalid_choice",
            200,
            chat_completion_envelope(
                "m",
                &json!({"answers":[{"id":0,"choice":"bogus_label","prob":0.9}]}).to_string(),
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
            continue;
        }

        let bp = batch_preflight(
            &client,
            &sample_boot_packet(),
            "Fix bug",
            &BatchPreflightOptions::default(),
        )
        .expect("batch_preflight fallback");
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
