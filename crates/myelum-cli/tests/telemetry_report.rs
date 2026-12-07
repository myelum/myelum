#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines
)]
//! Integration tests for `myelum telemetry report [--json] [--days <N>]`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use engram::app::{Clock, SystemClock};
use engram::core::telemetry::{TelemetryEventInput, TelemetryKind, TelemetryOutcomeInput};
use engram::store::outcomes::record_outcome;
use engram::store::resolve_registered_root;
use engram::store::telemetry::record_telemetry;
use serde_json::Value;
use tempfile::TempDir;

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
        .stdin(Stdio::null())
        .output()
        .expect("spawn myelum")
}

fn parse_json(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text).unwrap_or_else(|err| {
        panic!(
            "invalid JSON ({err}):\nstdout: {text}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn init_repo(tmp: &TempDir, data_dir: &Path) -> PathBuf {
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    let init = run_myelum(&repo, data_dir, &["memory", "init"]);
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    repo
}

#[test]
fn telemetry_report_empty_is_clean_and_creates_no_db() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_repo(&tmp, &data_dir);

    let out = run_myelum(&repo, &data_dir, &["telemetry", "report", "--json"]);
    assert!(
        out.status.success(),
        "telemetry report failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let body = parse_json(&out);
    assert_eq!(body["ok"], true);
    assert_eq!(body["schema"], "myelum.telemetry.report.v1");
    assert_eq!(body["totals"]["events"], 0);
    assert_eq!(body["totals"]["saved_tokens"], 0);
    assert_eq!(body["totals"]["median_latency_ms"], 0);

    let text_out = run_myelum(&repo, &data_dir, &["telemetry", "report"]);
    assert!(text_out.status.success());
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("No telemetry events"), "{text}");

    let paths = resolve_registered_root(&data_dir, &repo.canonicalize().unwrap()).unwrap();
    assert!(
        !paths.project_dir.join("telemetry.db").exists(),
        "read-only telemetry report must not create telemetry.db"
    );
}

#[test]
fn telemetry_report_computes_real_savings_hit_rates_medians_and_days_filter() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = init_repo(&tmp, &data_dir);
    let paths = resolve_registered_root(&data_dir, &repo.canonicalize().unwrap()).unwrap();

    let now = SystemClock.now_utc_secs();
    let old_ts = now - 10 * 86_400; // 10 days ago

    // Seed old event that `--days 7` must exclude.
    record_telemetry(
        &paths.project_dir,
        &TelemetryEventInput {
            kind: TelemetryKind::Pack,
            backend: "engram_lens".to_owned(),
            model: None,
            raw_tokens: 50_000,
            emitted_tokens: 5_000,
            latency_ms: 999,
        },
        old_ts,
    )
    .unwrap();

    // Recent pack events: latencies [10, 20, 90] -> median = 20; 2 of 3 saved tokens -> 66.7% hit rate.
    let e1 = record_telemetry(
        &paths.project_dir,
        &TelemetryEventInput {
            kind: TelemetryKind::Pack,
            backend: "engram_lens".to_owned(),
            model: None,
            raw_tokens: 4_000,
            emitted_tokens: 1_000,
            latency_ms: 10,
        },
        now - 3600,
    )
    .unwrap();
    record_telemetry(
        &paths.project_dir,
        &TelemetryEventInput {
            kind: TelemetryKind::Pack,
            backend: "engram_lens".to_owned(),
            model: None,
            raw_tokens: 2_000,
            emitted_tokens: 500,
            latency_ms: 90,
        },
        now - 1800,
    )
    .unwrap();
    record_telemetry(
        &paths.project_dir,
        &TelemetryEventInput {
            kind: TelemetryKind::Pack,
            backend: "engram_lens".to_owned(),
            model: None,
            raw_tokens: 500,
            emitted_tokens: 500,
            latency_ms: 20,
        },
        now - 900,
    )
    .unwrap();

    // Recent ci_slice, rerank, batch_preflight events.
    record_telemetry(
        &paths.project_dir,
        &TelemetryEventInput {
            kind: TelemetryKind::CiSlice,
            backend: "engram_lens".to_owned(),
            model: None,
            raw_tokens: 10_000,
            emitted_tokens: 1_000,
            latency_ms: 14,
        },
        now - 600,
    )
    .unwrap();
    record_telemetry(
        &paths.project_dir,
        &TelemetryEventInput {
            kind: TelemetryKind::Rerank,
            backend: "openrouter".to_owned(),
            model: Some("test-decider".to_owned()),
            raw_tokens: 3_000,
            emitted_tokens: 900,
            latency_ms: 240,
        },
        now - 300,
    )
    .unwrap();
    record_telemetry(
        &paths.project_dir,
        &TelemetryEventInput {
            kind: TelemetryKind::BatchPreflight,
            backend: "offline_rust".to_owned(),
            model: None,
            raw_tokens: 2_500,
            emitted_tokens: 1_100,
            latency_ms: 8,
        },
        now - 60,
    )
    .unwrap();

    // Record one passing outcome.
    record_outcome(
        &paths.project_dir,
        &TelemetryOutcomeInput {
            event_id: e1.id,
            atom_id: Some("W2".to_owned()),
            pr_ref: None,
            passed_first_gate: true,
            terra_rounds: 1,
            ci_failures: 0,
            note: None,
        },
        now - 30,
    )
    .unwrap();

    // Query last 7 days as JSON.
    let out = run_myelum(
        &repo,
        &data_dir,
        &["telemetry", "report", "--days", "7", "--json"],
    );
    assert!(
        out.status.success(),
        "report --days 7 --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = parse_json(&out);
    assert_eq!(report["ok"], true);
    assert_eq!(report["days"], 7);
    assert_eq!(report["totals"]["events"], 6);
    assert_eq!(report["totals"]["raw_tokens"], 22_000);
    assert_eq!(report["totals"]["emitted_tokens"], 5_000);
    assert_eq!(report["totals"]["saved_tokens"], 17_000);
    assert_eq!(report["totals"]["hits"], 5);
    // Latencies sorted: [8, 10, 14, 20, 90, 240] -> median = (14 + 20) / 2 = 17.
    assert_eq!(report["totals"]["median_latency_ms"], 17);
    assert_eq!(report["outcomes"]["total"], 1);
    assert_eq!(report["outcomes"]["first_gate_pass_rate_pct"], 100.0);

    let by_kind = report["by_kind"].as_array().expect("by_kind array");
    let pack = by_kind
        .iter()
        .find(|k| k["kind"] == "pack")
        .expect("pack bucket");
    assert_eq!(pack["events"], 3);
    assert_eq!(pack["saved_tokens"], 4_500);
    assert_eq!(pack["median_latency_ms"], 20);
    assert_eq!(pack["hits"], 2);

    // Human-readable text report contains stage labels, savings, hit rate, and median latency.
    let text_out = run_myelum(&repo, &data_dir, &["telemetry", "report", "--days", "7"]);
    assert!(text_out.status.success());
    let text = String::from_utf8_lossy(&text_out.stdout);
    for needle in [
        "engram-lens pack",
        "ci-slice",
        "decide rerank",
        "preflight",
        "17000",
        "17ms",
    ] {
        assert!(text.contains(needle), "missing '{needle}' in:\n{text}");
    }
    assert!(!text.contains('\u{2014}'), "em-dash forbidden:\n{text}");
}
