#![forbid(unsafe_code)]
//! Integration tests for the deterministic pure-integer offline BM25+struct reranker.

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::Duration;

use engram_reflex::{
    Client, Config, DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, DECIDE_BASE_URL_ENV, DECIDE_OFFLINE_ENV,
    ENGRAM_RERANK_OFFLINE_ENV, OFFLINE_RANKER_MODEL, Provider, RerankResult, SecretString,
    WorkflowOptions, rerank_engram,
};
use serde_json::{Value, json};
use tempfile::TempDir;

fn assert_zero_tcp_connections(listener: &TcpListener) {
    listener.set_nonblocking(true).expect("nonblocking");
    thread::sleep(Duration::from_millis(20));
    assert!(
        listener.accept().is_err(),
        "expected zero outbound TCP connections in offline/no-egress mode"
    );
}

fn realistic_boot_packet() -> Value {
    json!({
        "v": 1,
        "ok": true,
        "data": {
            "snapshot": "snap-offline-1",
            "asOf": "2026-12-10T09:00:00Z",
            "hot": [
                {
                    "id": "INV-pinned",
                    "kind": "decision",
                    "pinned": true,
                    "heat": 1000,
                    "text": "Always run fmt, clippy, nextest, deny."
                },
                {
                    "id": "DEC-sec",
                    "kind": "decision",
                    "heat": 950,
                    "text": "Never egress secrets.\n[tags: security]"
                },
                {
                    "id": "DEC-noise-1",
                    "kind": "decision",
                    "heat": 920,
                    "title": "Landing page hero gradient",
                    "text": "Adjust CSS button radius and typography spacing for marketing hero."
                },
                {
                    "id": "DEC-noise-2",
                    "kind": "decision",
                    "heat": 910,
                    "title": "Blog RSS feed pagination",
                    "text": "Keep twenty posts per RSS page on static marketing site."
                },
                {
                    "id": "DEC-target-path",
                    "kind": "decision",
                    "heat": 450,
                    "path": "crates/myelum-reflex/src/rerank.rs",
                    "title": "Offline BM25 fallback ranker",
                    "text": "Wire offline_rank into rerank_engram while keeping WorkflowOptions stable.\n[tags: reflex, offline]"
                },
                {
                    "id": "FND-target-sym",
                    "kind": "finding",
                    "heat": 400,
                    "title": "Subword matching for RerankStats",
                    "text": "Ensure select_and_pack_rerank keeps protected items intact in crates/myelum-reflex/src/rerank.rs."
                },
                {
                    "id": "DEC-noise-3",
                    "kind": "decision",
                    "heat": 880,
                    "title": "Dark mode icon palette",
                    "text": "Use muted slate tokens for sidebar icons."
                },
                {
                    "id": "DEC-noise-4",
                    "kind": "finding",
                    "heat": 860,
                    "title": "Footer newsletter copy",
                    "text": "Shorten footer subscribe CTA copy on docs portal."
                }
            ],
            "ready": []
        },
        "truncated": false
    })
}

#[test]
fn offline_rerank_promotes_relevant_memories_truncates_to_top_k_and_emits_scores() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let endpoint = format!("http://{}/decisions", listener.local_addr().expect("addr"));
    let client = Client::new(Config::default())
        .expect("client")
        .with_endpoints(&endpoint, &endpoint)
        .with_api_key(Provider::OpenRouter, SecretString::new("or-secret-unused"))
        .with_offline_reason("offline mode enabled via test");

    let boot = realistic_boot_packet();
    let res = rerank_engram(
        &client,
        &boot,
        "Upgrade offline rerank_engram in crates/myelum-reflex/src/rerank.rs with reflex tags",
        2,
        1.5,
        &WorkflowOptions::default(),
    )
    .expect("offline rerank");

    let RerankResult::Filtered { ok, packet, stats } = res else {
        panic!("expected filtered offline result");
    };
    assert!(ok);
    assert!(stats.offline);
    assert!(stats.fallback_used);
    assert_eq!(stats.provider, None);
    assert_eq!(stats.model.as_deref(), Some(OFFLINE_RANKER_MODEL));
    assert_eq!(stats.cost_usd, Some(0.0));
    assert_eq!(stats.input_tokens, Some(0));
    assert_eq!(stats.total_hot, 8);
    assert_eq!(stats.pinned, 2);
    assert_eq!(stats.candidates, 6);
    assert_eq!(stats.kept, 4);
    assert_eq!(stats.kept_candidates, 2);
    assert_eq!(stats.dropped, 4);
    assert!(stats.bytes_after < stats.bytes_before);
    assert!(stats.est_tokens_saved > 0);
    assert!(
        stats
            .error
            .as_deref()
            .unwrap_or("")
            .contains("offline mode")
    );

    let hot_ids: Vec<&str> = packet["data"]["hot"]
        .as_array()
        .expect("hot array")
        .iter()
        .filter_map(|v| v.get("id").and_then(Value::as_str))
        .collect();
    assert_eq!(
        hot_ids,
        vec!["INV-pinned", "DEC-sec", "DEC-target-path", "FND-target-sym"]
    );

    let kept_scores = stats.kept_scores.as_ref().expect("kept_scores");
    let dropped_scores = stats.dropped_scores.as_ref().expect("dropped_scores");
    assert_eq!(kept_scores.len(), 2);
    assert_eq!(dropped_scores.len(), 4);
    assert_eq!(kept_scores[0].id, "DEC-target-path");
    assert_eq!(kept_scores[1].id, "FND-target-sym");
    assert!(kept_scores[0].score > kept_scores[1].score && kept_scores[1].score > 0.0);
    assert!(dropped_scores.iter().all(|s| s.score == 0.0));

    assert_eq!(client.sockets_dialed(), 0);
    assert_zero_tcp_connections(&listener);
}

#[test]
fn offline_rerank_retains_all_protected_memories_even_when_top_k_is_zero() {
    let client = Client::new(Config::default())
        .expect("client")
        .with_offline(true);
    let boot = json!({
        "v": 1,
        "ok": true,
        "data": {
            "hot": [
                {"id": "P-1", "kind": "decision", "pinned": true, "heat": 100, "text": "alpha"},
                {"id": "P-2", "kind": "invariant", "heat": 100, "text": "beta"},
                {"id": "P-3", "kind": "decision", "tags": ["security"], "heat": 100, "text": "gamma"},
                {"id": "P-4", "kind": "decision", "tags": ["data-safety"], "heat": 100, "text": "delta"},
                {"id": "P-5", "kind": "finding", "heat": 100, "text": "eps\n[tags: invariant]"},
                {"id": "C-1", "kind": "decision", "heat": 900, "text": "exact match sqlite wal"},
                {"id": "C-2", "kind": "decision", "heat": 800, "text": "another sqlite wal hit"}
            ]
        }
    });

    let res = rerank_engram(
        &client,
        &boot,
        "sqlite wal",
        0,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("offline rerank top_k=0");
    let RerankResult::Filtered { ok, packet, stats } = res else {
        panic!("expected filtered");
    };
    assert!(ok && stats.offline && stats.fallback_used);
    assert_eq!(stats.pinned, 5);
    assert_eq!(stats.kept, 5);
    assert_eq!(stats.kept_candidates, 0);
    assert_eq!(stats.dropped, 2);
    assert_eq!(stats.kept_scores.as_ref().map(Vec::len), Some(0));
    assert_eq!(stats.dropped_scores.as_ref().map(Vec::len), Some(2));
    let ids: Vec<&str> = packet["data"]["hot"]
        .as_array()
        .expect("hot")
        .iter()
        .filter_map(|v| v["id"].as_str())
        .collect();
    assert_eq!(ids, vec!["P-1", "P-2", "P-3", "P-4", "P-5"]);
}

#[test]
fn offline_rerank_tie_breaks_by_b2_heat_then_original_index_and_handles_empty_candidates() {
    let client = Client::new(Config::default())
        .expect("client")
        .with_offline(true);
    let boot = json!({
        "v": 1,
        "ok": true,
        "data": {
            "hot": [
                {"id": "C-0", "kind": "decision", "heat": 500, "text": "shared_token"},
                {"id": "C-1", "kind": "decision", "heat": 800, "text": "shared_token"},
                {"id": "C-2", "kind": "decision", "heat": 800, "text": "shared_token"},
                {"id": "C-3", "kind": "decision", "heat": 900, "text": "unrelated noise"}
            ]
        }
    });

    let res = rerank_engram(
        &client,
        &boot,
        "shared_token",
        3,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("tie break");
    let RerankResult::Filtered { packet, stats, .. } = res else {
        panic!("expected filtered");
    };
    let ids: Vec<&str> = packet["data"]["hot"]
        .as_array()
        .expect("hot")
        .iter()
        .filter_map(|v| v["id"].as_str())
        .collect();
    assert_eq!(ids, vec!["C-1", "C-2", "C-0"]);
    assert_eq!(stats.dropped, 1);

    // Empty candidates (only protected) preserves packet cleanly.
    let only_protected = json!({
        "v": 1,
        "ok": true,
        "data": {
            "hot": [{"id": "INV-1", "kind": "invariant", "heat": 1000, "text": "keep me"}]
        }
    });
    let empty_res = rerank_engram(
        &client,
        &only_protected,
        "anything",
        5,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("empty candidates offline");
    let RerankResult::Filtered {
        packet: ep,
        stats: es,
        ..
    } = empty_res
    else {
        panic!("expected filtered");
    };
    assert_eq!(ep, only_protected);
    assert!(es.offline && es.fallback_used);
    assert_eq!(es.model.as_deref(), Some(OFFLINE_RANKER_MODEL));
    assert_eq!(es.dropped, 0);
    assert_eq!(es.kept_scores, Some(Vec::new()));
    assert_eq!(es.dropped_scores, Some(Vec::new()));

    // dry_run still returns DryRun even when opts.offline is set.
    let dry = rerank_engram(
        &client,
        &boot,
        "shared_token",
        3,
        1.0,
        &WorkflowOptions {
            dry_run: true,
            offline: true,
            ..Default::default()
        },
    )
    .expect("dry run");
    assert!(matches!(dry, RerankResult::DryRun { .. }));
}

#[test]
fn online_http_error_fail_open_remains_pass_through_without_offline_ranker() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
    let addr = listener.local_addr().expect("addr");
    let handle = thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let body = r#"{"error":{"message":"upstream boom"}}"#;
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let endpoint = format!("http://{addr}/decisions");
    let cfg = Config {
        allow_custom_base_url: true,
        timeout_ms: 2_000,
        ..Config::default()
    };
    let client = Client::new(cfg)
        .expect("client")
        .with_endpoints(&endpoint, &endpoint)
        .with_api_key(Provider::OpenRouter, SecretString::new("or-live-test-key"));

    let boot = realistic_boot_packet();
    let res = rerank_engram(
        &client,
        &boot,
        "Upgrade offline rerank_engram in crates/myelum-reflex/src/rerank.rs",
        2,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("http fail-open");
    let _ = handle.join();

    let RerankResult::Filtered { ok, packet, stats } = res else {
        panic!("expected filtered fail-open");
    };
    assert!(ok);
    assert_eq!(packet, boot);
    assert!(stats.fallback_used);
    assert!(!stats.offline);
    assert_eq!(stats.dropped, 0);
    assert_eq!(stats.kept_scores, None);
    assert_ne!(stats.model.as_deref(), Some(OFFLINE_RANKER_MODEL));
}

#[test]
fn decide_binary_offline_and_no_egress_rank_and_truncate_with_zero_sockets() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(repo.join(".git")).expect("mkdir .git");
    let boot_path = repo.join("boot.json");
    std::fs::write(&boot_path, realistic_boot_packet().to_string()).expect("write boot");
    let empty_cfg = tmp.path().join("empty.json");
    std::fs::write(&empty_cfg, "{}").expect("write cfg");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let gw_url = format!(
        "http://{}/v1/decisions",
        listener.local_addr().expect("addr")
    );

    // 1. Explicit `--offline` with `--top-k 2`.
    let out = Command::new(&bin)
        .env("OPENROUTER_API_KEY", "or-unused-key")
        .env(DECIDE_BASE_URL_ENV, &gw_url)
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .current_dir(&repo)
        .args([
            "--compact",
            "--config",
            empty_cfg.to_str().expect("utf8"),
            "--offline",
            "rerank-engram",
            "--boot-json",
            boot_path.to_str().expect("utf8"),
            "--task",
            "Upgrade offline rerank_engram in crates/myelum-reflex/src/rerank.rs",
            "--top-k",
            "2",
        ])
        .output()
        .expect("run decide --offline");
    assert!(out.status.success());
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("parse stdout");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["stats"]["offline"], true);
    assert_eq!(parsed["stats"]["fallback_used"], true);
    assert_eq!(parsed["stats"]["model"], OFFLINE_RANKER_MODEL);
    assert_eq!(parsed["stats"]["dropped"], 4);
    assert!(parsed["stats"]["est_tokens_saved"].as_u64().unwrap_or(0) > 0);
    assert_eq!(parsed["stats"]["kept_scores"][0]["id"], "DEC-target-path");

    // 2. `.engram/no-egress` sentinel without `--offline` flag.
    std::fs::create_dir_all(repo.join(".engram")).expect("mkdir .engram");
    std::fs::write(repo.join(".engram/no-egress"), "").expect("write sentinel");
    let sentinel_out = Command::new(&bin)
        .env("OPENROUTER_API_KEY", "or-unused-key")
        .env(DECIDE_BASE_URL_ENV, &gw_url)
        .env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, "1")
        .env_remove(DECIDE_OFFLINE_ENV)
        .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
        .current_dir(&repo)
        .args([
            "--compact",
            "--config",
            empty_cfg.to_str().expect("utf8"),
            "rerank-engram",
            "--boot-json",
            boot_path.to_str().expect("utf8"),
            "--task",
            "Upgrade offline rerank_engram in crates/myelum-reflex/src/rerank.rs",
            "--top-k",
            "2",
        ])
        .output()
        .expect("run decide under sentinel");
    assert!(sentinel_out.status.success());
    let sp: Value = serde_json::from_slice(&sentinel_out.stdout).expect("parse sentinel stdout");
    assert_eq!(sp["stats"]["offline"], true);
    assert_eq!(sp["stats"]["model"], OFFLINE_RANKER_MODEL);
    assert_eq!(sp["stats"]["dropped"], 4);
    assert!(
        sp["stats"]["error"]
            .as_str()
            .unwrap_or("")
            .contains("no-egress")
    );

    assert_zero_tcp_connections(&listener);
}

#[test]
fn offline_rerank_scopes_unpinned_project_invariants_while_preserving_global_and_pinned() {
    let client = Client::new(Config::default())
        .expect("client")
        .with_offline(true);
    let boot = json!({
        "v": 1,
        "ok": true,
        "data": {
            "hot": [
                {
                    "id": "INV-PINNED",
                    "kind": "invariant",
                    "pinned": true,
                    "heat": 1000,
                    "text": "Quality gate before merge.\n[tags: winvm]"
                },
                {
                    "id": "INV-GLOBAL-PREFS",
                    "kind": "invariant",
                    "heat": 995,
                    "text": "OpenRouter Decision Models only.\n[tags: prefs, style]"
                },
                {
                    "id": "INV-GLOBAL-UNTAGGED",
                    "kind": "invariant",
                    "heat": 994,
                    "text": "Run blind judge from cwd=/tmp."
                },
                {
                    "id": "INV-WINVM-NAVO",
                    "kind": "invariant",
                    "heat": 994,
                    "text": "Use wincheck.sh inside QEMU Win11 guest for Navo.\n[tags: winvm, navo, testing]"
                },
                {
                    "id": "INV-SPINOR-CPU",
                    "kind": "invariant",
                    "heat": 986,
                    "text": "Keep Spinor AVX2 loops 64-byte aligned.\n[tags: spinor-cpu, prefs, style]"
                },
                {
                    "id": "DEC-VALENCE",
                    "kind": "decision",
                    "heat": 950,
                    "text": "Use Gemma-4 calibration set on Colab for VALENCE M2/M3.\n[tags: valence, colab]"
                }
            ]
        }
    });

    // 1. VALENCE/Colab task keeps pinned + global invariants + VALENCE, drops WinVM/Spinor.
    let val_res = rerank_engram(
        &client,
        &boot,
        "Continue VALENCE M2/M3 Gemma-4 calibration on Colab",
        6,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("valence offline rerank");
    let RerankResult::Filtered { packet: vp, .. } = val_res else {
        panic!("expected filtered");
    };
    let val_ids: Vec<&str> = vp["data"]["hot"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["id"].as_str())
        .collect();
    assert!(val_ids.contains(&"INV-PINNED"), "{val_ids:?}");
    assert!(val_ids.contains(&"INV-GLOBAL-PREFS"), "{val_ids:?}");
    assert!(val_ids.contains(&"INV-GLOBAL-UNTAGGED"), "{val_ids:?}");
    assert!(val_ids.contains(&"DEC-VALENCE"), "{val_ids:?}");
    assert!(!val_ids.contains(&"INV-WINVM-NAVO"), "{val_ids:?}");
    assert!(!val_ids.contains(&"INV-SPINOR-CPU"), "{val_ids:?}");

    // 2. WinVM/Navo task surfaces INV-WINVM-NAVO and drops unrelated VALENCE/Spinor.
    let win_res = rerank_engram(
        &client,
        &boot,
        "Fix winvm guest boot and Navo wincheck.sh packaging",
        6,
        1.0,
        &WorkflowOptions::default(),
    )
    .expect("winvm offline rerank");
    let RerankResult::Filtered { packet: wp, .. } = win_res else {
        panic!("expected filtered");
    };
    let win_ids: Vec<&str> = wp["data"]["hot"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["id"].as_str())
        .collect();
    assert!(win_ids.contains(&"INV-PINNED"), "{win_ids:?}");
    assert!(win_ids.contains(&"INV-GLOBAL-PREFS"), "{win_ids:?}");
    assert!(win_ids.contains(&"INV-WINVM-NAVO"), "{win_ids:?}");
    assert!(!win_ids.contains(&"DEC-VALENCE"), "{win_ids:?}");
    assert!(!win_ids.contains(&"INV-SPINOR-CPU"), "{win_ids:?}");
}
