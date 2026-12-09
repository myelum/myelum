//! Engram v1.3 ergonomics conformance tests: `engram remember`, optional CLI `--request-id`
//! auto-UUIDv4 (with wire/MCP `requestId` still strictly required), `--notes-stdin`, and
//! actionable `engram status` health telemetry + hints.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "end-to-end CLI ergonomics conformance tests run multi-step workflows"
)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

use engram::contract::{decode_mcp_tool_call, parse_strict_json};
use engram::source::git::{BlobHashAlg, hash_working_blob};
use engram::store::ledger::LedgerStore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};

fn engram_bin() -> &'static str {
    env!("CARGO_BIN_EXE_engram")
}

fn run_cli(root: &Path, data: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> (Value, i32) {
    let mut cmd = Command::new(engram_bin());
    cmd.env("ENGRAM_DATA_DIR", data)
        .args(["--root", root.to_str().unwrap()])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(bytes) = stdin_bytes {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap_or(-1);
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "CLI non-JSON ({e}): stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (parsed, code)
}

fn assert_prefixed_hex8(id: &str, prefix: &str) {
    let suffix = id
        .strip_prefix(prefix)
        .unwrap_or_else(|| panic!("expected id '{id}' to start with '{prefix}'"));
    assert_eq!(suffix.len(), 8, "expected 8 hex chars in '{id}'");
    assert!(
        suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "expected lowercase hex suffix in '{id}'"
    );
}

#[test]
fn v13_remember_auto_id_explicit_id_pin_tags_and_text_file() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn alpha() {}\npub fn beta() {}\n",
    )
    .unwrap();

    let (init_v, rc) = run_cli(&root, &data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");
    let genesis = init_v["data"]["head"].as_str().unwrap().to_owned();

    // 1. Auto-ID for finding, decision, invariant, blocker, and file (with evidence).
    let cases = [
        ("finding", "F-", false, None),
        ("decision", "DEC-", false, None),
        ("invariant", "INV-", true, None),
        ("blocker", "BLK-", false, None),
        ("file", "FILE-", false, Some("src/lib.rs:1-2")),
    ];
    let mut prev_head = genesis.clone();
    for (kind, prefix, pin, ev) in cases {
        let mut args = vec![
            "remember",
            "--kind",
            kind,
            "--title",
            "Auto ID title",
            "--text",
            "Body captured ergonomically.",
            "--tags",
            "ergo,v13",
        ];
        if pin {
            args.push("--pin");
        }
        if let Some(e) = ev {
            args.push("--evidence");
            args.push(e);
        }
        let (cm, rc) = run_cli(&root, &data, &args, None);
        assert_eq!(rc, 0, "remember {kind} failed: {cm}");
        assert_eq!(cm["ok"], true);
        assert_eq!(cm["data"]["parent"], prev_head);
        assert_eq!(cm["data"]["applied"]["memoriesPut"], 1);
        let new_head = cm["data"]["snapshot"].as_str().unwrap().to_owned();

        let (diff, rc) = run_cli(
            &root,
            &data,
            &["diff", "--from", &prev_head, "--to", &new_head],
            None,
        );
        assert_eq!(rc, 0, "{diff}");
        let created_id = diff["data"]["items"][0]["id"].as_str().unwrap();
        assert_prefixed_hex8(created_id, prefix);

        let (insp, rc) = run_cli(
            &root,
            &data,
            &["inspect", "--kind", "memory", "--id", created_id],
            None,
        );
        assert_eq!(rc, 0, "{insp}");
        assert_eq!(insp["data"]["item"]["kind"], kind);
        assert_eq!(insp["data"]["item"]["pinned"], pin);
        let text = insp["data"]["item"]["text"].as_str().unwrap();
        assert!(text.contains("Auto ID title"), "text={text}");
        assert!(text.contains("Body captured ergonomically."), "text={text}");
        assert!(text.contains("ergo"), "text={text}");
        assert!(text.contains("v13"), "text={text}");
        prev_head = new_head;
    }

    // 2. Explicit --id, --expect-head, --request-id, --message, and idempotent replay.
    let req_id = "13000000-0000-4000-8000-000000000001";
    let explicit_args = [
        "remember",
        "--kind",
        "decision",
        "--id",
        "DEC-CUSTOM-1",
        "--title",
        "Explicit decision",
        "--text",
        "Stored with explicit ID and requestId.",
        "--pin",
        "--expect-head",
        &prev_head,
        "--request-id",
        req_id,
        "--message",
        "custom remember message",
    ];
    let (cm1, rc) = run_cli(&root, &data, &explicit_args, None);
    assert_eq!(rc, 0, "{cm1}");
    let (cm2, rc) = run_cli(&root, &data, &explicit_args, None);
    assert_eq!(rc, 0, "{cm2}");
    assert_eq!(
        cm1, cm2,
        "replaying same --request-id must return identical receipt"
    );

    // 3. Stale --expect-head still fails closed with conflict (exit 3).
    let (stale, rc) = run_cli(
        &root,
        &data,
        &[
            "remember",
            "--kind",
            "finding",
            "--title",
            "Stale write",
            "--text",
            "Must fail CAS.",
            "--expect-head",
            &genesis,
        ],
        None,
    );
    assert_eq!(rc, 3, "{stale}");
    assert_eq!(stale["error"]["code"], "conflict");

    // 4. --text-file valid, missing, and oversize (>4096 B checked BEFORE secret screening).
    let body_file = tmp.path().join("finding.md");
    fs::write(&body_file, "Line 1 from file\nLine 2 from file\n").unwrap();
    let (tf_ok, rc) = run_cli(
        &root,
        &data,
        &[
            "remember",
            "--kind",
            "finding",
            "--id",
            "F-FROM-FILE",
            "--title",
            "Loaded from text-file",
            "--text-file",
            body_file.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(rc, 0, "{tf_ok}");
    let (insp_tf, rc) = run_cli(
        &root,
        &data,
        &["inspect", "--kind", "memory", "--id", "F-FROM-FILE"],
        None,
    );
    assert_eq!(rc, 0, "{insp_tf}");
    assert!(
        insp_tf["data"]["item"]["text"]
            .as_str()
            .unwrap()
            .contains("Line 2 from file")
    );

    let missing_file = tmp.path().join("nope.md");
    let (tf_miss, rc) = run_cli(
        &root,
        &data,
        &[
            "remember",
            "--kind",
            "finding",
            "--title",
            "Missing file",
            "--text-file",
            missing_file.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(rc, 2, "{tf_miss}");
    assert_eq!(tf_miss["error"]["code"], "not_found");

    let huge_secret_file = tmp.path().join("huge_secret.md");
    let huge_body = format!(
        "ghp_0123456789abcdef0123456789abcdef0123 {}",
        "a".repeat(4_100)
    );
    fs::write(&huge_secret_file, &huge_body).unwrap();
    let (tf_huge, rc) = run_cli(
        &root,
        &data,
        &[
            "remember",
            "--kind",
            "finding",
            "--title",
            "Oversize text-file",
            "--text-file",
            huge_secret_file.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(rc, 2, "{tf_huge}");
    assert_eq!(
        tf_huge["error"]["code"], "invalid_input",
        "size limit must reject oversize --text-file BEFORE secret screening"
    );
}

#[test]
fn v13_remember_evidence_live_git_blob_verification_and_errors() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("gitrepo");
    let data = tmp.path().join("data");
    fs::create_dir_all(repo.join("src")).unwrap();

    let git_ok = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", tmp.path())
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .is_ok_and(|s| s.success());
    assert!(git_ok, "git init failed");

    let app_src = "pub fn start() {}\npub fn stop() {}\npub fn tick() {}\n";
    let util_src = "pub const VERSION: u32 = 1;\npub const LIMIT: u32 = 5;\n";
    fs::write(repo.join("src/app.rs"), app_src).unwrap();
    fs::write(repo.join("src/util.rs"), util_src).unwrap();
    fs::write(repo.join("src/empty.rs"), "").unwrap();

    let (init_v, rc) = run_cli(&repo, &data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");

    // Repeatable --evidence attaches live verified sha1 Git blob and line span.
    let (cm, rc) = run_cli(
        &repo,
        &data,
        &[
            "remember",
            "--kind",
            "finding",
            "--id",
            "F-EVIDENCE-1",
            "--title",
            "Verified span",
            "--text",
            "Functions live in src/app.rs and src/util.rs.",
            "--evidence",
            "src/app.rs:1-3",
            "--evidence",
            "src/util.rs:1-2",
        ],
        None,
    );
    assert_eq!(rc, 0, "{cm}");

    let expected_app_blob = hash_working_blob(BlobHashAlg::Sha1, app_src.as_bytes());
    let expected_util_blob = hash_working_blob(BlobHashAlg::Sha1, util_src.as_bytes());
    let (insp, rc) = run_cli(
        &repo,
        &data,
        &[
            "inspect",
            "--kind",
            "memory",
            "--id",
            "F-EVIDENCE-1",
            "--verify-evidence",
        ],
        None,
    );
    assert_eq!(rc, 0, "{insp}");
    assert_eq!(insp["data"]["item"]["evidence"]["path"], "src/app.rs");
    assert_eq!(insp["data"]["item"]["evidence"]["symbol"], "L1-L3");
    assert_eq!(insp["data"]["item"]["evidence"]["blob"], expected_app_blob);
    assert_eq!(insp["data"]["item"]["evidenceStatus"], "matching");
    assert_eq!(insp["data"]["item"]["verificationStatus"], "verified");
    assert_eq!(
        insp["data"]["item"]["extraEvidence"],
        json!([{"path": "src/util.rs", "symbol": "L1-L2", "blob": expected_util_blob,
                "firstLine": 1, "lastLine": 2, "status": "matching"}]),
        "secondary repeatable evidence should be preserved as a structured pointer: {insp}"
    );

    // Modifying the file makes live evidence verification report `changed`.
    fs::write(repo.join("src/app.rs"), "pub fn start_v2() {}\n").unwrap();
    let (insp_changed, rc) = run_cli(
        &repo,
        &data,
        &[
            "inspect",
            "--kind",
            "memory",
            "--id",
            "F-EVIDENCE-1",
            "--verify-evidence",
        ],
        None,
    );
    assert_eq!(rc, 0, "{insp_changed}");
    assert_eq!(insp_changed["data"]["item"]["evidenceStatus"], "changed");

    // Invalid evidence specs fail cleanly with typed DomainError without committing.
    let bad_cases = [
        ("src/missing.rs:1-2", "not_found"),
        ("src/util.rs:1-99", "invalid_input"),
        ("src/util.rs:0-1", "invalid_input"),
        ("src/util.rs:2-1", "invalid_input"),
        ("src/util.rs", "invalid_input"),
        ("src/empty.rs:1-1", "invalid_input"),
        ("../escape.rs:1-1", "invalid_input"),
    ];
    for (spec, expected_code) in bad_cases {
        let (err, rc) = run_cli(
            &repo,
            &data,
            &[
                "remember",
                "--kind",
                "finding",
                "--title",
                "Bad evidence",
                "--text",
                "Should fail cleanly.",
                "--evidence",
                spec,
            ],
            None,
        );
        assert_eq!(rc, 2, "spec={spec} resp={err}");
        assert_eq!(
            err["error"]["code"], expected_code,
            "spec={spec} resp={err}"
        );
    }

    // `file` kind without `--evidence` fails cleanly, and a bad 2nd `--evidence` fails atomically.
    let (file_no_ev, rc) = run_cli(
        &repo,
        &data,
        &[
            "remember",
            "--kind",
            "file",
            "--title",
            "Missing evidence",
            "--text",
            "File kind needs evidence.",
        ],
        None,
    );
    assert_eq!(rc, 2, "{file_no_ev}");
    assert_eq!(file_no_ev["error"]["code"], "invalid_input");

    let (bad_second, rc) = run_cli(
        &repo,
        &data,
        &[
            "remember",
            "--kind",
            "finding",
            "--id",
            "F-ATOMIC-FAIL",
            "--title",
            "Second evidence bad",
            "--text",
            "Must not commit when second evidence is out of range.",
            "--evidence",
            "src/util.rs:1-2",
            "--evidence",
            "src/util.rs:1-99",
        ],
        None,
    );
    assert_eq!(rc, 2, "{bad_second}");
    assert_eq!(bad_second["error"]["code"], "invalid_input");
    let (not_saved, rc) = run_cli(
        &repo,
        &data,
        &["inspect", "--kind", "memory", "--id", "F-ATOMIC-FAIL"],
        None,
    );
    assert_eq!(rc, 2, "{not_saved}");
    assert_eq!(not_saved["error"]["code"], "not_found");
}

#[test]
fn v13_remember_rejects_secrets_and_read_only() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();

    let (init_v, rc) = run_cli(&root, &data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");
    let head0 = init_v["data"]["head"].as_str().unwrap().to_owned();

    let secret = "ghp_0123456789abcdef0123456789abcdef0123";
    let (sec_text, rc) = run_cli(
        &root,
        &data,
        &[
            "remember",
            "--kind",
            "finding",
            "--title",
            "Secret in text",
            "--text",
            secret,
        ],
        None,
    );
    assert_eq!(rc, 2, "{sec_text}");
    assert_eq!(sec_text["error"]["code"], "secret_blocked");

    let (sec_title, rc) = run_cli(
        &root,
        &data,
        &[
            "remember",
            "--kind",
            "finding",
            "--title",
            secret,
            "--text",
            "clean body",
        ],
        None,
    );
    assert_eq!(rc, 2, "{sec_title}");
    assert_eq!(sec_title["error"]["code"], "secret_blocked");

    let sec_file = tmp.path().join("secret.md");
    fs::write(&sec_file, format!("leaked token: {secret}")).unwrap();
    let (sec_tf, rc) = run_cli(
        &root,
        &data,
        &[
            "remember",
            "--kind",
            "finding",
            "--title",
            "Secret in file",
            "--text-file",
            sec_file.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(rc, 2, "{sec_tf}");
    assert_eq!(sec_tf["error"]["code"], "secret_blocked");

    let (ro_err, rc) = run_cli(
        &root,
        &data,
        &[
            "--read-only",
            "remember",
            "--kind",
            "finding",
            "--title",
            "Read only blocked",
            "--text",
            "Should be denied.",
        ],
        None,
    );
    assert_eq!(rc, 2, "{ro_err}");
    assert_eq!(ro_err["error"]["code"], "permission_denied");

    // Verify HEAD was untouched after all rejected attempts.
    let (st, rc) = run_cli(&root, &data, &["status"], None);
    assert_eq!(rc, 0, "{st}");
    assert_eq!(st["data"]["head"], head0);
    assert_eq!(st["data"]["activeMemories"], 0);
}

#[test]
fn v13_cli_optional_request_id_and_raw_wire_contract_unchanged() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();

    let (init_v, rc) = run_cli(&root, &data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");
    let head0 = init_v["data"]["head"].as_str().unwrap().to_owned();

    // 1. `engram commit` WITHOUT --request-id succeeds!
    let changes = serde_json::to_vec(&json!([
        {"type": "memory.put", "id": "M_UUID", "kind": "decision", "text": "Optional UUID commit"}
    ]))
    .unwrap();
    let (cm, rc) = run_cli(
        &root,
        &data,
        &[
            "commit",
            "-m",
            "seed without request-id",
            "--expect-head",
            &head0,
        ],
        Some(&changes),
    );
    assert_eq!(rc, 0, "{cm}");
    let head1 = cm["data"]["snapshot"].as_str().unwrap().to_owned();

    // 2. `engram handoff-save` WITHOUT --request-id works with --notes, --notes-file, and --notes-stdin!
    let (hs1, rc) = run_cli(
        &root,
        &data,
        &[
            "handoff-save",
            "--summary",
            "Handoff with inline notes and auto UUID",
            "--notes",
            "Inline note body",
        ],
        None,
    );
    assert_eq!(rc, 0, "{hs1}");

    let notes_file = tmp.path().join("handoff-notes.md");
    fs::write(&notes_file, "Notes loaded from file without request-id").unwrap();
    let (hs2, rc) = run_cli(
        &root,
        &data,
        &[
            "handoff-save",
            "--summary",
            "Handoff with notes-file and auto UUID",
            "--notes-file",
            notes_file.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(rc, 0, "{hs2}");

    let (hs3, rc) = run_cli(
        &root,
        &data,
        &[
            "handoff-save",
            "--summary",
            "Handoff with notes-stdin and auto UUID",
            "--notes-stdin",
        ],
        Some(b"Notes piped via stdin\nSecond line"),
    );
    assert_eq!(rc, 0, "{hs3}");
    let hid3 = hs3["data"]["handoffId"].as_str().unwrap();
    let (ho3, rc) = run_cli(&root, &data, &["handoff", "--id", hid3], None);
    assert_eq!(rc, 0, "{ho3}");
    assert_eq!(
        ho3["data"]["items"][0]["notes"],
        "Notes piped via stdin\nSecond line"
    );

    // Oversize `--notes-stdin` containing a secret fails with `invalid_input` BEFORE secret screening.
    let huge_notes_stdin = format!(
        "ghp_0123456789abcdef0123456789abcdef0123 {}",
        "n".repeat(16_400)
    );
    let (hs_huge, rc) = run_cli(
        &root,
        &data,
        &[
            "handoff-save",
            "--summary",
            "Oversize stdin notes",
            "--notes-stdin",
        ],
        Some(huge_notes_stdin.as_bytes()),
    );
    assert_eq!(rc, 2, "{hs_huge}");
    assert_eq!(hs_huge["error"]["code"], "invalid_input");

    // 3. Raw `engram request` JSON and MCP `RequestV1` MUST still reject omitted `requestId`!
    let raw_missing_reqs = [
        (
            "commit",
            json!({"expectHead": head1, "message": "raw commit", "changes": []}),
        ),
        ("handoff_save", json!({"summary": "raw handoff"})),
    ];
    for (op_name, args) in raw_missing_reqs {
        let req = json!({"v": 1, "op": op_name, "args": args});
        let bytes = serde_json::to_vec(&req).unwrap();
        let (resp, rc) = run_cli(&root, &data, &["request"], Some(&bytes));
        assert_eq!(
            rc, 2,
            "raw request missing requestId must fail: {req} -> {resp}"
        );
        assert_eq!(resp["error"]["code"], "invalid_input", "{resp}");

        let mcp_bytes = serde_json::to_vec(&json!({"args": args})).unwrap();
        let mcp_ast = parse_strict_json(&mcp_bytes).unwrap();
        let mcp_err = decode_mcp_tool_call(op_name, mcp_ast).unwrap_err();
        assert_eq!(
            mcp_err.code,
            engram::contract::ErrorCode::InvalidInput,
            "MCP {op_name} missing requestId must fail"
        );
    }
}

#[test]
fn v13_status_health_telemetry_and_actionable_hints() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let canon = fs::canonicalize(&root).unwrap();
    let paths = build_project_paths(
        data.clone(),
        compute_project_key(None, &canon),
        compute_root_id(&canon),
        canon,
    );
    let t0 = 1_795_800_000_i64;
    let (_, _genesis, created) = LedgerStore::init_or_register_root(&paths, t0).unwrap();
    assert!(created);

    // 1. Fresh empty ledger: unhealthy on memories (<5) and handoffs (0).
    let (st0, rc) = run_cli(&root, &data, &["status"], None);
    assert_eq!(rc, 0, "{st0}");
    assert_eq!(st0["data"]["activeMemories"], 0);
    let h0 = &st0["data"]["health"];
    assert_eq!(h0["activeMemories"], 0);
    assert_eq!(h0["pinnedMemories"], 0);
    assert_eq!(h0["openHandoffs"], 0);
    assert!(h0["latestHandoffAt"].is_null(), "h0={h0}");
    assert!(h0.get("claims").is_none(), "h0={h0}");
    let hints0: Vec<&str> = h0["hints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(hints0.len(), 2, "hints0={hints0:?}");
    assert!(hints0.iter().any(|h| h.contains("engram remember")));
    assert!(hints0.iter().any(|h| h.contains("handoff-save")));

    // 2. Bring repo into healthy state: 5 active memories (2 pinned) and 1 open handoff.
    for i in 0..5 {
        let title = format!("Healthy memory {i}");
        let body = format!("Captured lesson number {i}.");
        let mut args = vec![
            "remember", "--kind", "finding", "--title", &title, "--text", &body,
        ];
        if i < 2 {
            args.push("--pin");
        }
        let (r, rc) = run_cli(&root, &data, &args, None);
        assert_eq!(rc, 0, "{r}");
    }
    let (hs, rc) = run_cli(
        &root,
        &data,
        &[
            "handoff-save",
            "--summary",
            "Healthy checkpoint",
            "--notes",
            "Ready for next session",
        ],
        None,
    );
    assert_eq!(rc, 0, "{hs}");

    let (st_ok, rc) = run_cli(&root, &data, &["--read-only", "status"], None);
    assert_eq!(rc, 0, "{st_ok}");
    let h_ok = &st_ok["data"]["health"];
    assert_eq!(h_ok["activeMemories"], 5);
    assert_eq!(h_ok["pinnedMemories"], 2);
    assert_eq!(h_ok["openHandoffs"], 1);
    assert!(
        h_ok["latestHandoffAt"].as_i64().is_some_and(|ts| ts > 0),
        "expected unix timestamp latestHandoffAt: {h_ok}"
    );
    assert_eq!(
        h_ok["hints"],
        json!([]),
        "healthy repo should have zero hints"
    );
}
