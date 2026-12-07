//! End-to-end CLI conformance tests for v1.8 ELR v2.0 WAL telemetry (`engram telemetry`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests assert exact CLI envelopes and exit codes"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

fn engram_bin() -> &'static str {
    env!("CARGO_BIN_EXE_engram")
}

fn run_cli(root: &Path, data_dir: &Path, args: &[&str]) -> (Value, i32) {
    let out = Command::new(engram_bin())
        .arg("--root")
        .arg(root)
        .args(args)
        .env("ENGRAM_DATA_DIR", data_dir)
        .output()
        .expect("spawn engram");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
    let json: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}): stdout={stdout:?} stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (json, code)
}

fn init_project() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let (init_env, code) = run_cli(&root, &data, &["init"]);
    assert_eq!(code, 0, "{init_env}");
    assert_eq!(init_env["ok"], true);
    (tmp, root, data)
}

#[test]
fn v18_telemetry_empty_readonly_and_secret_screening() {
    let (_tmp, root, data) = init_project();

    let (empty, code) = run_cli(&root, &data, &["--read-only", "telemetry", "summary"]);
    assert_eq!(code, 0, "{empty}");
    assert_eq!(empty["v"], 1);
    assert_eq!(empty["ok"], true);
    assert_eq!(empty["data"]["events"], 0);
    assert_eq!(empty["data"]["reductionPct"], 0.0);

    let (ro_err, ro_code) = run_cli(
        &root,
        &data,
        &[
            "--read-only",
            "telemetry",
            "record",
            "--kind",
            "rerank",
            "--backend",
            "openrouter",
            "--raw-tokens",
            "3200",
            "--emitted-tokens",
            "1000",
            "--latency-ms",
            "410",
        ],
    );
    assert_eq!(ro_code, 2, "{ro_err}");
    assert_eq!(ro_err["error"]["code"], "permission_denied");

    let (sec_err, sec_code) = run_cli(
        &root,
        &data,
        &[
            "telemetry",
            "record",
            "--kind",
            "extract",
            "--backend",
            "openrouter",
            "--model",
            "sk-or-v1-1234567890abcdefghijklmnopqrstuvwxyz",
            "--raw-tokens",
            "100",
            "--emitted-tokens",
            "10",
            "--latency-ms",
            "5",
        ],
    );
    assert_eq!(sec_code, 2, "{sec_err}");
    assert_eq!(sec_err["error"]["code"], "secret_blocked");
}

#[test]
fn v18_telemetry_record_summary_and_filters() {
    let (_tmp, root, data) = init_project();

    let events = [
        (
            "rerank",
            "openrouter",
            Some("perplexity/pplx-decider-v1.3:free"),
            "3200",
            "1200",
            "400",
            2000_u64,
        ),
        (
            "extract",
            "openrouter",
            Some("openai/gpt-6-luna"),
            "10000",
            "800",
            "250",
            9200_u64,
        ),
        ("route", "offline_rust", None, "800", "200", "5", 600_u64),
    ];
    for (idx, (kind, backend, model, raw, emitted, ms, saved)) in events.iter().enumerate() {
        let mut args = vec![
            "telemetry",
            "record",
            "--kind",
            kind,
            "--backend",
            backend,
            "--raw-tokens",
            raw,
            "--emitted-tokens",
            emitted,
            "--latency-ms",
            ms,
        ];
        if let Some(m) = model {
            args.extend(["--model", m]);
        }
        let (rec, code) = run_cli(&root, &data, &args);
        assert_eq!(code, 0, "{rec}");
        assert_eq!(rec["data"]["id"], (idx + 1).to_string());
        assert_eq!(rec["data"]["savedTokens"], *saved);
    }

    let (sum, sc) = run_cli(
        &root,
        &data,
        &[
            "--read-only",
            "telemetry",
            "summary",
            "--since-hours",
            "24",
            "--recent",
            "2",
        ],
    );
    assert_eq!(sc, 0, "{sum}");
    assert_eq!(sum["data"]["events"], 3);
    assert_eq!(sum["data"]["rawTokens"], 14000);
    assert_eq!(sum["data"]["emittedTokens"], 2200);
    assert_eq!(sum["data"]["savedTokens"], 11800);
    assert_eq!(sum["data"]["byKind"].as_array().unwrap().len(), 3);
    assert_eq!(sum["data"]["recent"].as_array().unwrap().len(), 2);
    assert_eq!(sum["data"]["recent"][0]["id"], "3");

    let (ext_sum, ec) = run_cli(&root, &data, &["telemetry", "summary", "--kind", "extract"]);
    assert_eq!(ec, 0, "{ext_sum}");
    assert_eq!(ext_sum["data"]["events"], 1);
    assert_eq!(ext_sum["data"]["reductionPct"], 92.0);
}
