//! Property-based and regression invariant suite for `myelum-reflex` (`engram_reflex`).
//!
//! Covers live-audit counterexamples and historical regression families:
//! - Tier A2 / INV-CORE-5: `parse_http_url` IPv6 validation via `myelum-core`
//! - INV-REFLEX-2: `Provider::Gemini` custom `gemini_url` rejects plaintext non-loopback HTTP & creds
//! - INV-REFLEX-4: multi-bracket `[tags: security]` protection & finite `0.0..=3.0` `min_score` guard

use std::collections::BTreeMap;

use engram_reflex::egress::{
    parse_http_url, validate_base_url_with_policy, validate_gemini_base_url,
    validate_openai_compat_base_url,
};
use engram_reflex::envelope::is_protected_memory;
use engram_reflex::{
    Client, Config, DecisionRequest, EgressPermit, Provider, Question, SecretString,
    WorkflowOptions, rerank_engram,
};
use proptest::prelude::*;
use serde_json::json;

#[test]
fn tier_a2_reflex_parse_http_url_validates_ipv6_strictly() {
    assert!(
        parse_http_url("https://[:::::]/v1").is_err(),
        "Tier A2: malformed IPv6 [:::::] must be rejected"
    );
    assert!(
        parse_http_url("https://[::ffff:127.0.0.1]/v1").is_ok(),
        "Tier A2: valid IPv4-mapped IPv6 must be accepted"
    );
}

#[test]
fn inv_reflex_2_gemini_rejects_plaintext_non_loopback_without_dialing() {
    let cfg = Config {
        default_text_provider: Provider::Gemini,
        ..Config::default()
    };
    let client = Client::new(cfg)
        .expect("client")
        .with_egress_permit(EgressPermit::Remote)
        .with_endpoints(
            "https://openrouter.ai/api/alpha/decisions",
            "http://evil.example/v1beta/decisions",
        )
        .with_api_key(Provider::Gemini, SecretString::new("AIzaSyFakeKey123456"));

    let mut questions = BTreeMap::new();
    questions.insert("q1".to_owned(), Question::noul("safe?"));
    let req = DecisionRequest {
        text: "check".to_owned(),
        questions,
        provider: Some(Provider::Gemini),
        model: Some("gemini-decision-1".to_owned()),
        timeout_ms: Some(1_000),
    };
    let resp = client.decide(&req);
    assert!(
        !resp.ok,
        "INV-REFLEX-2: Gemini must reject plaintext non-loopback http:// URL"
    );
    assert_eq!(
        client.sockets_dialed(),
        0,
        "INV-REFLEX-2: Gemini URL validation must reject BEFORE dialing any socket"
    );
    let err = resp.error.unwrap_or_default();
    assert!(
        err.contains("plaintext") || err.contains("loopback") || err.contains("base_url"),
        "INV-REFLEX-2: expected URL policy rejection error, got: {err}"
    );
}

#[test]
fn inv_reflex_4_multi_bracket_footer_tag_and_nan_min_score() {
    let item = json!({
        "id": "DEC-SEC1",
        "kind": "decision",
        "text": "Keep TLS strict.\n[meta: v1] [tags: security]"
    });
    assert!(
        is_protected_memory(&item),
        "INV-REFLEX-4: [meta: v1] [tags: security] must be recognized as protected"
    );

    let client = Client::new(Config::default())
        .expect("client")
        .with_offline(true);
    let boot = json!({
        "v": 1,
        "ok": true,
        "data": {
            "hot": [{ "id": "DEC-1", "kind": "decision", "text": "note", "heat": 500 }]
        }
    });
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1, 3.5] {
        let res = rerank_engram(
            &client,
            &boot,
            "fix bug",
            5,
            bad,
            &WorkflowOptions::default(),
        );
        assert!(
            res.is_err(),
            "INV-REFLEX-4: min_score={bad:?} must be rejected"
        );
    }
}

#[test]
fn egress_validation_errors_redact_secret_path_tokens() {
    let secret = "tok_live_secret_987654321";
    let https_evil = format!("https://evil.example/{secret}/v1");
    let http_evil = format!("http://evil.example/{secret}/v1");

    for (err, expected_kind) in [
        (
            validate_base_url_with_policy(&https_evil, false).expect_err("untrusted openrouter"),
            "untrusted",
        ),
        (
            validate_base_url_with_policy(&http_evil, true).expect_err("non-loopback http"),
            "plaintext",
        ),
        (
            validate_openai_compat_base_url(&https_evil, false)
                .expect_err("untrusted openai-compat"),
            "untrusted",
        ),
        (
            validate_openai_compat_base_url(&http_evil, true).expect_err("http openai-compat"),
            "plaintext",
        ),
        (
            validate_gemini_base_url(&https_evil, false).expect_err("untrusted gemini"),
            "untrusted",
        ),
        (
            validate_gemini_base_url(&http_evil, true).expect_err("http gemini"),
            "plaintext",
        ),
    ] {
        assert!(
            err.contains(expected_kind),
            "expected {expected_kind} policy error, got: {err}"
        );
        assert!(
            !err.contains(secret),
            "egress validation error leaked secret URL path: {err}"
        );
    }

    let query_err = validate_base_url_with_policy(
        &format!("https://evil.example/{secret}/v1?api_key=leak_query_123"),
        false,
    )
    .expect_err("query string rejected by parser");
    assert!(
        !query_err.contains(secret) && !query_err.contains("leak_query_123"),
        "parse_http_url error leaked secret path/query: {query_err}"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn protected_tags_always_detected_after_arbitrary_brackets(
        prefix in "[a-z0-9: _-]{0,20}",
        tag in prop_oneof![
            Just("security"),
            Just("SECURITY"),
            Just("data-safety"),
            Just("DATA-SAFETY"),
            Just("invariant"),
        ],
    ) {
        let text = format!("Body line\n[{prefix}] [tags: misc, {tag}]");
        let item = json!({ "id": "DEC-P", "kind": "decision", "text": text });
        prop_assert!(is_protected_memory(&item));
    }

    #[test]
    fn invalid_min_score_always_rejected(
        bad in prop_oneof![
            Just(f64::NAN),
            Just(f64::INFINITY),
            Just(f64::NEG_INFINITY),
            -100.0f64..-0.0001f64,
            3.0001f64..100.0f64,
        ]
    ) {
        let client = Client::new(Config::default()).expect("client").with_offline(true);
        let boot = json!({
            "v": 1,
            "ok": true,
            "data": { "hot": [{ "id": "DEC-1", "kind": "decision", "text": "x" }] }
        });
        prop_assert!(rerank_engram(&client, &boot, "task", 5, bad, &WorkflowOptions::default()).is_err());
    }
}
