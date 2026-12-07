//! End-to-end CLI conformance tests for ELR v2.1 closed-loop WAL telemetry,
//! v1->v2 migration + `close.lock` fencing, outcome tracking, and `engram preflight-diff`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests assert exact CLI envelopes, SQLite state, and exit codes"
)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rusqlite::{Connection, OpenFlags};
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
    parse_cli_output(out)
}

fn run_cli_stdin(root: &Path, data_dir: &Path, args: &[&str], stdin_data: &str) -> (Value, i32) {
    let mut child = Command::new(engram_bin())
        .arg("--root")
        .arg(root)
        .args(args)
        .env("ENGRAM_DATA_DIR", data_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn engram");
    child
        .stdin
        .take()
        .expect("stdin pipe")
        .write_all(stdin_data.as_bytes())
        .expect("write stdin");
    parse_cli_output(child.wait_with_output().expect("wait engram"))
}

fn parse_cli_output(out: std::process::Output) -> (Value, i32) {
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

fn init_project() -> (TempDir, PathBuf, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let (init_env, code) = run_cli(&root, &data, &["init"]);
    assert_eq!(code, 0, "{init_env}");
    assert_eq!(init_env["ok"], true);
    let project_dir = fs::read_dir(data.join("projects"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    (tmp, root, data, project_dir)
}

fn seed_legacy_v1_telemetry_db(project_dir: &Path) -> PathBuf {
    let db_path = project_dir.join("telemetry.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA application_id = 0x454E544C;
             PRAGMA user_version = 1;
             CREATE TABLE elr_telemetry (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 at INTEGER NOT NULL,
                 kind TEXT NOT NULL CHECK (kind IN ('rerank', 'ci_slice', 'extract', 'route')),
                 backend TEXT NOT NULL,
                 model TEXT,
                 raw_tokens INTEGER NOT NULL CHECK (raw_tokens >= 0),
                 emitted_tokens INTEGER NOT NULL CHECK (emitted_tokens >= 0),
                 latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0)
             ) STRICT;
             CREATE INDEX idx_elr_telemetry_at ON elr_telemetry(at DESC, id DESC);
             CREATE INDEX idx_elr_telemetry_kind_at ON elr_telemetry(kind, at DESC);
             INSERT INTO elr_telemetry (at, kind, backend, model, raw_tokens, emitted_tokens, latency_ms)
             VALUES (1700000100, 'rerank', 'openrouter', 'pplx-v1', 3000, 1000, 350),
                    (1700000200, 'route', 'offline_rust', NULL, 800, 200, 8);",
        )
        .unwrap();
    }
    let ro = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    let _: i64 = ro
        .query_row("SELECT count(*) FROM elr_telemetry", [], |r| r.get(0))
        .unwrap();
    drop(ro);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [
            db_path.clone(),
            project_dir.join("telemetry.db-wal"),
            project_dir.join("telemetry.db-shm"),
        ] {
            if path.exists() {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
    }
    db_path
}

fn read_user_version(db_path: &Path) -> i32 {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    conn.pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap()
}

fn record_event(root: &Path, data: &Path, kind: &str) -> i64 {
    let (rec, code) = run_cli(
        root,
        data,
        &[
            "telemetry",
            "record",
            "--kind",
            kind,
            "--backend",
            "offline_rust",
            "--raw-tokens",
            "2000",
            "--emitted-tokens",
            "500",
            "--latency-ms",
            "40",
        ],
    );
    assert_eq!(code, 0, "{rec}");
    rec["data"]["eventId"].as_i64().expect("integer eventId")
}

#[test]
fn v21_telemetry_v1_to_v2_migration_preserves_rows_and_enforces_close_lock() {
    let (_tmp, root, data, project_dir) = init_project();
    let db_path = seed_legacy_v1_telemetry_db(&project_dir);
    let close_lock = project_dir.join("telemetry.db.close.lock");
    assert!(!close_lock.exists(), "legacy v1 DB has no close.lock");

    let (v1_sum, code) = run_cli(&root, &data, &["--read-only", "telemetry", "summary"]);
    assert_eq!(code, 0, "{v1_sum}");
    assert_eq!(v1_sum["data"]["events"], 2);
    assert_eq!(v1_sum["data"]["rawTokens"], 3800);
    assert_eq!(v1_sum["data"]["outcomes"]["total"], 0);
    assert!(!close_lock.exists());
    assert_eq!(read_user_version(&db_path), 1);

    let (rec, rec_code) = run_cli(
        &root,
        &data,
        &[
            "telemetry",
            "record",
            "--kind",
            "batch_preflight",
            "--backend",
            "openrouter",
            "--model",
            "openai/gpt-6-luna",
            "--raw-tokens",
            "4500",
            "--emitted-tokens",
            "1100",
            "--latency-ms",
            "220",
        ],
    );
    assert_eq!(rec_code, 0, "{rec}");
    assert_eq!(rec["data"]["eventId"], 3);
    assert_eq!(rec["data"]["id"], "3");
    assert!(close_lock.exists());
    assert!(project_dir.join("telemetry.db-wal").exists());
    assert!(project_dir.join("telemetry.db-shm").exists());
    assert_eq!(read_user_version(&db_path), 2);

    let ro = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    let seeded: i64 = ro
        .query_row("SELECT count(*) FROM review_antipatterns", [], |r| r.get(0))
        .unwrap();
    assert_eq!(seeded, 3);

    let (v2_sum, v2_code) = run_cli(&root, &data, &["--read-only", "telemetry", "summary"]);
    assert_eq!(v2_code, 0, "{v2_sum}");
    assert_eq!(v2_sum["data"]["events"], 3);
    assert_eq!(v2_sum["data"]["rawTokens"], 8300);
}

#[test]
fn v21_telemetry_outcome_rejects_readonly_and_secrets() {
    let (_tmp, root, data, _project_dir) = init_project();
    assert_eq!(record_event(&root, &data, "batch_preflight"), 1);

    let (ro_err, ro_code) = run_cli(
        &root,
        &data,
        &[
            "--read-only",
            "telemetry",
            "outcome",
            "--event-id",
            "1",
            "--passed-first-gate",
        ],
    );
    assert_eq!(ro_code, 2, "{ro_err}");
    assert_eq!(ro_err["error"]["code"], "permission_denied");

    let (sec_err, sec_code) = run_cli(
        &root,
        &data,
        &[
            "telemetry",
            "outcome",
            "--event-id",
            "1",
            "--passed-first-gate",
            "--note",
            concat!("leaked ghp_", "1234567890abcdefghijklmnop"),
        ],
    );
    assert_eq!(sec_code, 2, "{sec_err}");
    assert_eq!(sec_err["error"]["code"], "secret_blocked");
}

fn record_outcome_cli(
    root: &Path,
    data: &Path,
    event_id: &str,
    passed: bool,
    counts: (&str, &str),
    extra: &[&str],
) {
    let gate = if passed {
        "--passed-first-gate"
    } else {
        "--failed-first-gate"
    };
    let mut args = vec![
        "telemetry",
        "outcome",
        "--event-id",
        event_id,
        gate,
        "--terra-rounds",
        counts.0,
        "--ci-failures",
        counts.1,
    ];
    args.extend_from_slice(extra);
    let (out, code) = run_cli(root, data, &args);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn v21_telemetry_record_event_id_and_outcome_lift_summary() {
    let (_tmp, root, data, _project_dir) = init_project();
    let kinds = [
        "batch_preflight",
        "batch_preflight",
        "preflight_diff",
        "visual_check",
        "pack",
    ];
    let ids: Vec<i64> = kinds
        .iter()
        .map(|k| record_event(&root, &data, k))
        .collect();
    assert_eq!(ids, vec![1, 2, 3, 4, 5]);

    record_outcome_cli(
        &root,
        &data,
        "1",
        true,
        ("1", "0"),
        &[
            "--atom",
            "A7",
            "--pr",
            "engram#9",
            "--note",
            "first-gate pass",
        ],
    );
    record_outcome_cli(
        &root,
        &data,
        "2",
        false,
        ("3", "2"),
        &["--atom", "A8", "--pr", "engram#10"],
    );
    record_outcome_cli(&root, &data, "3", true, ("1", "0"), &[]);

    let (sum, sc) = run_cli(&root, &data, &["--read-only", "telemetry", "summary"]);
    assert_eq!(sc, 0, "{sum}");
    assert_eq!(sum["data"]["events"], 5);
    assert_eq!(sum["data"]["outcomes"]["total"], 3);
    assert_eq!(sum["data"]["outcomes"]["passedFirstGate"], 2);
    assert_eq!(sum["data"]["outcomes"]["firstGatePassRatePct"], 66.67);
    assert_eq!(sum["data"]["outcomes"]["avgTerraRounds"], 1.67);
    assert_eq!(sum["data"]["outcomes"]["totalCiFailures"], 2);
    assert_eq!(
        sum["data"]["outcomes"]["byKind"].as_array().unwrap().len(),
        2
    );

    let (bp, bpc) = run_cli(
        &root,
        &data,
        &[
            "--read-only",
            "telemetry",
            "summary",
            "--kind",
            "batch_preflight",
        ],
    );
    assert_eq!(bpc, 0, "{bp}");
    assert_eq!(bp["data"]["events"], 2);
    assert_eq!(bp["data"]["outcomes"]["total"], 2);
    assert_eq!(bp["data"]["outcomes"]["firstGatePassRatePct"], 50.0);
    assert_eq!(bp["data"]["outcomes"]["avgTerraRounds"], 2.0);
    assert_eq!(bp["data"]["outcomes"]["totalCiFailures"], 2);
}

const BAD_R16_R18_DIFF: &str = concat!(
    "diff --git a/src/net.rs b/src/net.rs\n",
    "--- a/src/net.rs\n",
    "+++ b/src/net.rs\n",
    "@@ -10,2 +10,4 @@\n",
    " fn fetch() -> Result<String, String> {\n",
    "     let resp = send();\n",
    "+    return Err(format!(\"http error: {}\", resp.into_string().unwrap_or_default()));\n",
    "+    let head = &text[..32];\n",
    " }\n",
    "diff --git a/src/store/custom.rs b/src/store/custom.rs\n",
    "--- a/src/store/custom.rs\n",
    "+++ b/src/store/custom.rs\n",
    "@@ -1,1 +1,2 @@\n",
    " fn open(p: &std::path::Path) {\n",
    "+    let _conn = Connection::open(p).unwrap();\n",
    " }\n",
    "diff --git a/tests/local.rs b/tests/local.rs\n",
    "--- a/tests/local.rs\n",
    "+++ b/tests/local.rs\n",
    "@@ -1,1 +1,2 @@\n",
    " fn path() {\n",
    "+    let _dir = \"/ho",
    "me/alice/work/repo\";\n",
    " }\n",
);

const SAFE_R16_R18_DIFF: &str = concat!(
    "diff --git a/src/net.rs b/src/net.rs\n",
    "--- a/src/net.rs\n",
    "+++ b/src/net.rs\n",
    "@@ -10,4 +10,6 @@\n",
    "-    return Err(format!(\"http error: {}\", resp.into_string().unwrap_or_default()));\n",
    "+    return Err(\"http request failed\".to_owned());\n",
    "+    let head = &text[..text.floor_char_boundary(32)];\n",
    "+    let _legacy = &text[..16]; // preflight-allow:UTF8_BYTE_SLICE\n",
    "diff --git a/src/store/sidecars.rs b/src/store/sidecars.rs\n",
    "+++ b/src/store/sidecars.rs\n",
    "@@ -1,1 +1,2 @@\n",
    "+    let _ro = Connection::open_with_flags(db, flags);\n",
    "diff --git a/src/store/custom.rs b/src/store/custom.rs\n",
    "+++ b/src/store/custom.rs\n",
    "@@ -1,1 +1,2 @@\n",
    "+    let _conn = SidecarConnection::open_writable(db, flags, \"err\")?;\n",
    "diff --git a/tests/local.rs b/tests/local.rs\n",
    "+++ b/tests/local.rs\n",
    "@@ -1,1 +1,2 @@\n",
    "+    let _fixture = \"/ho",
    "me/alice/demo\"; // preflight-allow:HARDCODED_LOCAL_PATH\n",
);

#[test]
fn v21_preflight_diff_catches_all_four_r16_r18_antipatterns_and_honors_allow() {
    let (tmp, root, data, _project_dir) = init_project();
    let diff_file = tmp.path().join("bad.diff");
    fs::write(&diff_file, BAD_R16_R18_DIFF).unwrap();

    // Default rules catch the 3 universal anti-patterns without firing repo-specific MISSING_CLOSE_LOCK.
    let (default_res, default_code) = run_cli(
        &root,
        &data,
        &[
            "--read-only",
            "preflight-diff",
            "--diff-file",
            diff_file.to_str().unwrap(),
        ],
    );
    assert_eq!(default_code, 2, "{default_res}");
    assert_eq!(default_res["data"]["passed"], false);
    assert_eq!(default_res["data"]["blockingCount"], 3);
    let default_codes: Vec<&str> = default_res["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    for expected in ["HTTP_BODY_LEAK", "UTF8_BYTE_SLICE", "HARDCODED_LOCAL_PATH"] {
        assert!(
            default_codes.contains(&expected),
            "missing {expected} in {default_codes:?}"
        );
    }
    assert!(
        !default_codes.contains(&"MISSING_CLOSE_LOCK"),
        "MISSING_CLOSE_LOCK must be opt-in: {default_codes:?}"
    );

    // Opt in to MISSING_CLOSE_LOCK for repos using SidecarConnection close.lock fencing.
    let (opt_in_res, opt_in_code) = run_cli(
        &root,
        &data,
        &[
            "preflight-diff",
            "--rule-add-code",
            "MISSING_CLOSE_LOCK",
            "--rule-add-glob",
            "src/store/**/*.rs",
            "--rule-add-tag",
            "wal-sidecars",
            "--rule-add-kind",
            "regex",
            "--rule-add-pattern",
            "Connection::open|SidecarKeeper::new",
            "--rule-add-message",
            "Raw Connection::open outside sidecars.rs",
            "--diff-file",
            diff_file.to_str().unwrap(),
        ],
    );
    assert_eq!(opt_in_code, 2, "{opt_in_res}");
    assert_eq!(opt_in_res["data"]["passed"], false);
    assert_eq!(opt_in_res["data"]["blockingCount"], 4);
    let codes: Vec<&str> = opt_in_res["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    for expected in [
        "HTTP_BODY_LEAK",
        "UTF8_BYTE_SLICE",
        "MISSING_CLOSE_LOCK",
        "HARDCODED_LOCAL_PATH",
    ] {
        assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
    }

    let (ok_res, ok_code) = run_cli_stdin(
        &root,
        &data,
        &["--read-only", "preflight-diff", "--diff-file", "-"],
        SAFE_R16_R18_DIFF,
    );
    assert_eq!(ok_code, 0, "{ok_res}");
    assert_eq!(ok_res["data"]["passed"], true);
    assert_eq!(ok_res["data"]["blockingCount"], 0);
}

#[test]
fn v21_preflight_diff_supports_custom_db_rules_and_live_git_diff() {
    let (_tmp, root, data, _project_dir) = init_project();

    let (ro_add, ro_add_code) = run_cli(
        &root,
        &data,
        &[
            "--read-only",
            "preflight-diff",
            "--rule-add-code",
            "NO_FORBIDDEN_MARKER",
            "--rule-add-pattern",
            "FORBIDDEN_SENTINEL",
            "--rule-add-message",
            "Do not commit FORBIDDEN_SENTINEL",
        ],
    );
    assert_eq!(ro_add_code, 2, "{ro_add}");
    assert_eq!(ro_add["error"]["code"], "permission_denied");

    let (added, added_code) = run_cli(
        &root,
        &data,
        &[
            "preflight-diff",
            "--rule-add-code",
            "NO_FORBIDDEN_MARKER",
            "--rule-add-glob",
            "**/*.rs",
            "--rule-add-pattern",
            "FORBIDDEN_SENTINEL",
            "--rule-add-message",
            "Do not commit FORBIDDEN_SENTINEL",
        ],
    );
    assert_eq!(added_code, 0, "{added}");

    let custom_diff = "diff --git a/src/x.rs b/src/x.rs\n+++ b/src/x.rs\n@@ -1,0 +1,1 @@\n+let _ = \"FORBIDDEN_SENTINEL\";\n";
    let (custom_res, custom_code) = run_cli_stdin(
        &root,
        &data,
        &["--read-only", "preflight-diff", "--diff-file", "-"],
        custom_diff,
    );
    assert_eq!(custom_code, 2, "{custom_res}");
    assert_eq!(
        custom_res["data"]["findings"][0]["code"],
        "NO_FORBIDDEN_MARKER"
    );

    for args in [
        &["init", "-q"][..],
        &["config", "user.name", "trykA123"][..],
        &[
            "config",
            "user.email",
            "35038870+trykA123@users.noreply.github.com",
        ][..],
    ] {
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn ok() -> usize { 1 }\n").unwrap();
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["add", "src/lib.rs"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["commit", "-q", "-m", "initial"])
            .status()
            .unwrap()
            .success()
    );

    let (clean, clean_code) = run_cli(&root, &data, &["--read-only", "preflight-diff"]);
    assert_eq!(clean_code, 0, "{clean}");
    assert_eq!(clean["data"]["passed"], true);

    fs::write(
        root.join("src/lib.rs"),
        concat!(
            "pub fn ok() -> &'static str { \"/m",
            "nt/ExternalDrive/repo\" }\n"
        ),
    )
    .unwrap();
    let (dirty, dirty_code) = run_cli(&root, &data, &["--read-only", "preflight-diff"]);
    assert_eq!(dirty_code, 2, "{dirty}");
    assert_eq!(dirty["data"]["findings"][0]["code"], "HARDCODED_LOCAL_PATH");
}

#[test]
fn v21_outcome_requires_explicit_gate_flag_and_preflight_fails_closed_outside_git() {
    let (_tmp, root, data, _project_dir) = init_project();
    assert_eq!(record_event(&root, &data, "batch_preflight"), 1);

    // P1-4: omitting both --passed-first-gate and --failed-first-gate must fail parse.
    let (missing_gate, missing_code) =
        run_cli(&root, &data, &["telemetry", "outcome", "--event-id", "1"]);
    assert_eq!(missing_code, 2, "{missing_gate}");
    assert_eq!(missing_gate["error"]["code"], "invalid_input");

    // P1-2: preflight-diff without --diff-file in a non-git dir must fail closed (never passed:true).
    let (nongit, nongit_code) = run_cli(&root, &data, &["--read-only", "preflight-diff"]);
    assert_ne!(nongit_code, 0, "non-git dir must not fail open: {nongit}");
    assert_eq!(nongit["ok"], false, "{nongit}");

    // P2-1: preflight-diff parse errors must suppress ENGRAM_CMDLOG.
    let cmdlog_data = _tmp.path().join("cmdlog-data");
    let out = Command::new(engram_bin())
        .arg("--root")
        .arg(&root)
        .args(["preflight-diff", "--no-such-flag"])
        .env("ENGRAM_DATA_DIR", &cmdlog_data)
        .env("ENGRAM_CMDLOG", "on")
        .output()
        .expect("spawn engram");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        !cmdlog_data.join("logs").join("commands.jsonl").exists(),
        "preflight-diff parse error must not write ENGRAM_CMDLOG"
    );

    // Unborn HEAD git repo: preflight-diff scans both staged and unstaged changes.
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/staged.rs"),
        concat!("pub fn s() { let _p = \"/ho", "me/alice\"; }\n"),
    )
    .unwrap();
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["add", "src/staged.rs"])
            .status()
            .unwrap()
            .success()
    );
    let (unborn, unborn_code) = run_cli(&root, &data, &["--read-only", "preflight-diff"]);
    assert_eq!(unborn_code, 2, "{unborn}");
    assert_eq!(
        unborn["data"]["findings"][0]["code"],
        "HARDCODED_LOCAL_PATH"
    );
}

#[test]
fn v21_preflight_diff_include_sidecar_lock_cli_opt_in() {
    let (_tmp, root, data, _project_dir) = init_project();
    let lock_diff = "\
diff --git a/src/store/db.rs b/src/store/db.rs
--- a/src/store/db.rs
+++ b/src/store/db.rs
@@ -1,0 +1,1 @@
+    let _conn = Connection::open(p)?;
";

    // Default omits MISSING_CLOSE_LOCK so arbitrary repos do not get false positives.
    let (default_res, default_code) = run_cli_stdin(
        &root,
        &data,
        &["--read-only", "preflight-diff", "--diff-file", "-"],
        lock_diff,
    );
    assert_eq!(default_code, 0, "{default_res}");
    assert_eq!(default_res["data"]["passed"], true);
    assert_eq!(default_res["data"]["blockingCount"], 0);

    // Passing `--include-sidecar-lock` enables the built-in MISSING_CLOSE_LOCK rule even in --read-only mode.
    let (opt_in_res, opt_in_code) = run_cli_stdin(
        &root,
        &data,
        &[
            "--read-only",
            "preflight-diff",
            "--include-sidecar-lock",
            "--diff-file",
            "-",
        ],
        lock_diff,
    );
    assert_eq!(opt_in_code, 2, "{opt_in_res}");
    assert_eq!(opt_in_res["data"]["passed"], false);
    assert_eq!(opt_in_res["data"]["blockingCount"], 1);
    assert_eq!(
        opt_in_res["data"]["findings"][0]["code"],
        "MISSING_CLOSE_LOCK"
    );

    // Inline preflight-allow:MISSING_CLOSE_LOCK suppression still works when opted in.
    let suppressed_diff = "\
diff --git a/src/store/db.rs b/src/store/db.rs
--- a/src/store/db.rs
+++ b/src/store/db.rs
@@ -1,0 +1,1 @@
+    let _conn = Connection::open(p)?; // preflight-allow:MISSING_CLOSE_LOCK
";
    let (allow_res, allow_code) = run_cli_stdin(
        &root,
        &data,
        &[
            "--read-only",
            "preflight-diff",
            "--include-sidecar-lock",
            "--diff-file",
            "-",
        ],
        suppressed_diff,
    );
    assert_eq!(allow_code, 0, "{allow_res}");
    assert_eq!(allow_res["data"]["passed"], true);
}
