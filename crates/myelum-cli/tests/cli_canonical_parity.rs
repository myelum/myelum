#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests may panic on failure"
)]
//! Canonical 4-verb (`brief`, `gather`, `verify`, `memory`) CLI parity & compact `--help` tests.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use tempfile::TempDir;

fn myelum_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_myelum"))
}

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

fn run_myelum(cwd: &Path, data_dir: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(myelum_bin());
    cmd.current_dir(cwd)
        .args(args)
        .env("ENGRAM_DATA_DIR", data_dir)
        .env("HOME", data_dir)
        .env("XDG_STATE_HOME", data_dir.join("state"))
        .env("XDG_CACHE_HOME", data_dir.join("cache"))
        .env("DECIDE_OFFLINE", "1")
        .env_remove("ANTIGRAVITY_CONVERSATION_ID")
        .env_remove("AGY_CONVERSATION_ID")
        .env_remove("CODEX_THREAD_ID")
        .env_remove("MYELUM_READ_SESSION")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove("GEMINI_API_KEY")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn myelum");
    if let Some(bytes) = stdin_bytes {
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(bytes)
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait myelum")
}

fn init_rust_repo(dir: &Path) {
    fs::create_dir_all(dir.join("src")).expect("mkdir src");
    let git = |args: &[&str]| {
        let s = Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .status()
            .expect("git");
        assert!(s.success(), "git {args:?} failed");
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.name", "trykA123"]);
    git(&[
        "config",
        "user.email",
        "35038870+trykA123@users.noreply.github.com",
    ]);
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("Cargo.toml");
    fs::write(
        dir.join("src/lib.rs"),
        "pub fn alpha(x: i32) -> i32 {\n    x + 1\n}\n\npub fn beta(x: i32) -> i32 {\n    alpha(x) * 2\n}\n",
    )
    .expect("src/lib.rs");
    fs::write(
        dir.join("src/caller.rs"),
        "use crate::alpha;\n\npub fn call_alpha(v: i32) -> i32 {\n    alpha(v)\n}\n",
    )
    .expect("src/caller.rs");
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "initial"]);
}

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes)
        .unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", String::from_utf8_lossy(bytes)))
}

fn strip_timing(mut v: Value) -> Value {
    if let Some(obj) = v.as_object_mut() {
        obj.remove("elapsed_ms");
        obj.remove("elapsed_us");
    }
    v
}

#[test]
fn compact_help_under_220_tokens_and_help_all_covers_ops_and_legacy() {
    let tmp = TempDir::new().expect("tempdir");
    let data = make_data_dir(&tmp);

    let help = run_myelum(tmp.path(), &data, &["--help"], None);
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    for expected in [
        "brief",
        "gather",
        "verify",
        "memory",
        "--help-all",
        "--resume",
        "--pack",
        "--rerank",
        "--map",
        "--outline",
        "--log",
        "--count",
        "--antibodies",
        "--risk",
        "--triage",
        "--loop-check",
        "--blast",
        "--ensure",
    ] {
        assert!(
            help_text.contains(expected),
            "compact --help missing '{expected}':\n{help_text}"
        );
    }

    // Measure compact --help token count directly via `myelum --offline gather --count --json -`.
    let tok_out = run_myelum(
        tmp.path(),
        &data,
        &[
            "--offline",
            "--tokenizer",
            "o200k_base",
            "gather",
            "--count",
            "--json",
            "-",
        ],
        Some(&help.stdout),
    );
    assert!(tok_out.status.success());
    let tok_json = parse_json(&tok_out.stdout);
    let tokens = tok_json["tokens"].as_u64().expect("tokens count");
    assert!(
        tokens <= 220,
        "compact --help must be <= 220 o200k_base tokens, got {tokens}:\n{help_text}"
    );

    // `myelum help` matches `myelum --help`; `myelum help --all` matches `myelum --help-all`.
    let help_sub = run_myelum(tmp.path(), &data, &["help"], None);
    assert!(help_sub.status.success());
    assert_eq!(help_sub.stdout, help.stdout);

    let help_all = run_myelum(tmp.path(), &data, &["--help-all"], None);
    let help_sub_all = run_myelum(tmp.path(), &data, &["help", "--all"], None);
    assert!(help_all.status.success());
    assert!(help_sub_all.status.success());
    assert_eq!(help_all.stdout, help_sub_all.stdout);
    let all_text = String::from_utf8_lossy(&help_all.stdout);
    for section in [
        "doctor",
        "config",
        "trust",
        "consent",
        "meter",
        "preflight",
        "LEGACY ALIASES",
        "MEMORY COMMANDS",
        "LENS COMMANDS",
        "REFLEX COMMANDS",
    ] {
        assert!(
            all_text.contains(section),
            "--help-all missing '{section}':\n{all_text}"
        );
    }

    // Per-verb `--help` lists canonical modes.
    for (verb, expected_flags) in [
        ("brief", vec!["--resume", "--pack", "--rerank", "--map"]),
        ("gather", vec!["--outline", "--log", "--count"]),
        (
            "verify",
            vec![
                "--antibodies",
                "--risk",
                "--triage",
                "--loop-check",
                "--blast",
            ],
        ),
        (
            "memory",
            vec!["--ensure", "sync", "remember", "handoff", "status", "admin"],
        ),
    ] {
        let out = run_myelum(tmp.path(), &data, &[verb, "--help"], None);
        assert!(out.status.success(), "{verb} --help failed");
        let text = String::from_utf8_lossy(&out.stdout);
        for flag in expected_flags {
            assert!(
                text.contains(flag),
                "`myelum {verb} --help` missing '{flag}':\n{text}"
            );
        }
    }
}

#[test]
fn canonical_brief_gather_verify_memory_match_legacy_parity() {
    let tmp = TempDir::new().expect("tempdir");
    let data = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    init_rust_repo(&repo);

    // Initialize + remember + handoff via canonical `myelum memory`
    assert!(run_myelum(&repo, &data, &["init"], None).status.success());
    let rem = run_myelum(
        &repo,
        &data,
        &[
            "memory",
            "remember",
            "--kind",
            "decision",
            "--title",
            "Canonical 4 verbs",
            "--text",
            "Use brief, gather, verify, memory as primary verbs.",
        ],
        None,
    );
    assert!(rem.status.success());

    let h_save = run_myelum(
        &repo,
        &data,
        &[
            "memory",
            "handoff",
            "save",
            "--summary",
            "Checkpoint parity test",
            "--next-step",
            "Run parity suite",
        ],
        None,
    );
    assert!(
        h_save.status.success(),
        "memory handoff save failed: {} {}",
        String::from_utf8_lossy(&h_save.stdout),
        String::from_utf8_lossy(&h_save.stderr)
    );
    let h_id = parse_json(&h_save.stdout)["data"]["handoffId"]
        .as_str()
        .expect("handoffId")
        .to_owned();

    let h_get = run_myelum(&repo, &data, &["memory", "handoff", "--id", &h_id], None);
    assert!(h_get.status.success());
    assert_eq!(parse_json(&h_get.stdout)["ok"], true);

    // 1) `brief --resume` == `resume`
    let b_res = run_myelum(&repo, &data, &["--offline", "brief", "--resume"], None);
    let l_res = run_myelum(&repo, &data, &["--offline", "resume"], None);
    assert_eq!(b_res.status.code(), l_res.status.code());
    assert!(b_res.status.success());
    assert_eq!(b_res.stdout, l_res.stdout);

    // 2) `brief --pack --path ... --json` == `context --path ... --json`
    let b_ctx = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "brief",
            "--pack",
            "--path",
            "src/lib.rs",
            "--json",
        ],
        None,
    );
    let l_ctx = run_myelum(
        &repo,
        &data,
        &["--offline", "context", "--path", "src/lib.rs", "--json"],
        None,
    );
    assert_eq!(b_ctx.status.code(), l_ctx.status.code());
    assert!(b_ctx.status.success());
    assert_eq!(
        strip_timing(parse_json(&b_ctx.stdout)),
        strip_timing(parse_json(&l_ctx.stdout))
    );

    // 2b) `brief --pack --target ... --format json` == `pack --target ... --format json`
    let b_pack = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "brief",
            "--pack",
            "--target",
            "src/lib.rs:alpha",
            "--format",
            "json",
        ],
        None,
    );
    let l_pack = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "pack",
            "--target",
            "src/lib.rs:alpha",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(b_pack.status.code(), l_pack.status.code());
    assert!(b_pack.status.success());
    assert_eq!(b_pack.stdout, l_pack.stdout);

    // 3) `brief --rerank` == `rerank-engram` (and respects `--no-reflex`)
    let boot_file = repo.join("boot.json");
    fs::write(
        &boot_file,
        r#"{"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"Keep parser pure"}]},"truncated":false}"#,
    )
    .expect("boot.json");
    let b_rr = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "brief",
            "--rerank",
            "--boot-json",
            "boot.json",
            "--task",
            "parser pure",
        ],
        None,
    );
    let l_rr = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "rerank-engram",
            "--boot-json",
            "boot.json",
            "--task",
            "parser pure",
        ],
        None,
    );
    assert_eq!(b_rr.status.code(), l_rr.status.code());
    #[cfg(feature = "reflex")]
    {
        assert!(b_rr.status.success());
        assert_eq!(parse_json(&b_rr.stdout)["ok"], true);
        assert_eq!(
            parse_json(&b_rr.stdout)["data"],
            parse_json(&l_rr.stdout)["data"]
        );
    }
    #[cfg(not(feature = "reflex"))]
    {
        assert!(!b_rr.status.success());
    }
    let no_rr = run_myelum(
        &repo,
        &data,
        &[
            "--no-reflex",
            "brief",
            "--rerank",
            "--boot-json",
            "boot.json",
            "--task",
            "x",
        ],
        None,
    );
    assert!(!no_rr.status.success());

    // 4) `brief --map` == `map`
    let b_map = run_myelum(
        &repo,
        &data,
        &["--offline", "brief", "--map", "--root", "."],
        None,
    );
    let l_map = run_myelum(&repo, &data, &["--offline", "map", "--root", "."], None);
    assert_eq!(b_map.status.code(), l_map.status.code());
    assert!(b_map.status.success());
    assert_eq!(b_map.stdout, l_map.stdout);

    // 5) `gather --outline` == `outline` (single, `--json`, and multi-path NDJSON)
    let g_out = run_myelum(
        &repo,
        &data,
        &["--offline", "gather", "--outline", "src/lib.rs"],
        None,
    );
    let l_out = run_myelum(&repo, &data, &["--offline", "outline", "src/lib.rs"], None);
    assert_eq!(g_out.status.code(), l_out.status.code());
    assert!(g_out.status.success());
    assert_eq!(g_out.stdout, l_out.stdout);

    let g_out_json = run_myelum(
        &repo,
        &data,
        &["--offline", "gather", "--outline", "--json", "src/lib.rs"],
        None,
    );
    assert!(g_out_json.status.success());
    assert_eq!(g_out_json.stdout, l_out.stdout);

    let g_out_multi = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "gather",
            "--outline",
            "src/lib.rs",
            "src/caller.rs",
        ],
        None,
    );
    assert!(g_out_multi.status.success());
    let multi_lines: Vec<&str> = std::str::from_utf8(&g_out_multi.stdout)
        .expect("utf8")
        .lines()
        .collect();
    assert_eq!(
        multi_lines.len(),
        2,
        "expected 2 NDJSON lines: {multi_lines:?}"
    );
    assert_eq!(parse_json(multi_lines[0].as_bytes())["ok"], true);
    assert_eq!(parse_json(multi_lines[1].as_bytes())["ok"], true);

    // 6) `gather --log` / `gather --ci-slice` == `ci-slice`
    fs::write(
        repo.join("ci.log"),
        "running 1 test\nerror[E0308]: mismatched types\n  --> src/lib.rs:2:5\n",
    )
    .expect("ci.log");
    let g_log = run_myelum(
        &repo,
        &data,
        &["--offline", "gather", "--log", "ci.log"],
        None,
    );
    let g_cis = run_myelum(
        &repo,
        &data,
        &["--offline", "gather", "--ci-slice", "ci.log"],
        None,
    );
    let l_cis = run_myelum(&repo, &data, &["--offline", "ci-slice", "ci.log"], None);
    assert!(g_log.status.success());
    assert_eq!(g_log.stdout, l_cis.stdout);
    assert_eq!(g_cis.stdout, l_cis.stdout);

    // 7) `gather --count` == `tokens`
    let g_cnt = run_myelum(
        &repo,
        &data,
        &["--offline", "gather", "--count", "--json", "src/lib.rs"],
        None,
    );
    let l_cnt = run_myelum(
        &repo,
        &data,
        &["--offline", "tokens", "--json", "src/lib.rs"],
        None,
    );
    assert!(g_cnt.status.success());
    assert_eq!(g_cnt.stdout, l_cnt.stdout);

    // 8) `verify --antibodies` == `guard antibodies`
    let v_anti = run_myelum(
        &repo,
        &data,
        &["--offline", "verify", "--antibodies", "--root", "."],
        None,
    );
    let l_anti = run_myelum(
        &repo,
        &data,
        &["--offline", "guard", "antibodies", "--root", "."],
        None,
    );
    assert!(v_anti.status.success());
    assert_eq!(v_anti.stdout, l_anti.stdout);

    // 9) `verify --risk` / `--triage` == `noci` / `noci --triage`
    let diff = b"diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn alpha(x: i32) -> i32 {\n-    x + 1\n+    x + 2\n }\n";
    let v_risk = run_myelum(
        &repo,
        &data,
        &["--offline", "verify", "--risk", "--stdin", "--json"],
        Some(diff),
    );
    let l_risk = run_myelum(
        &repo,
        &data,
        &["--offline", "noci", "--stdin", "--json"],
        Some(diff),
    );
    assert!(v_risk.status.success());
    assert_eq!(
        strip_timing(parse_json(&v_risk.stdout)),
        strip_timing(parse_json(&l_risk.stdout))
    );

    let v_tri = run_myelum(
        &repo,
        &data,
        &["--offline", "verify", "--triage", "--stdin", "--json"],
        Some(diff),
    );
    let v_rt = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "verify",
            "--risk",
            "--triage",
            "--stdin",
            "--json",
        ],
        Some(diff),
    );
    let l_tri = run_myelum(
        &repo,
        &data,
        &["--offline", "noci", "--triage", "--stdin", "--json"],
        Some(diff),
    );
    assert!(v_tri.status.success());
    assert!(v_rt.status.success());
    assert_eq!(
        strip_timing(parse_json(&v_tri.stdout)),
        strip_timing(parse_json(&l_tri.stdout))
    );
    assert_eq!(
        strip_timing(parse_json(&v_rt.stdout)),
        strip_timing(parse_json(&l_tri.stdout))
    );

    // 10) `verify --loop-check` == `guard loop-check`
    let traj = br#"{"edits":[{"file":"src/lib.rs","diff":"+x"}]}"#;
    let v_loop = run_myelum(
        &repo,
        &data,
        &["--offline", "verify", "--loop-check", "--stdin", "--json"],
        Some(traj),
    );
    let l_loop = run_myelum(
        &repo,
        &data,
        &["--offline", "guard", "loop-check", "--stdin", "--json"],
        Some(traj),
    );
    assert_eq!(v_loop.status.code(), l_loop.status.code());
    assert_eq!(v_loop.stdout, l_loop.stdout);

    // 11) `verify --blast` == `impact --blast`
    let v_blast = run_myelum(
        &repo,
        &data,
        &["--offline", "verify", "--blast", "src/lib.rs"],
        None,
    );
    let l_blast = run_myelum(
        &repo,
        &data,
        &["--offline", "impact", "--blast", "src/lib.rs"],
        None,
    );
    assert!(v_blast.status.success());
    assert_eq!(v_blast.stdout, l_blast.stdout);

    // 12) `memory init --ensure` == `ensure`
    let m_ens = run_myelum(
        &repo,
        &data,
        &["--offline", "memory", "init", "--ensure", "."],
        None,
    );
    let l_ens = run_myelum(&repo, &data, &["--offline", "ensure", "."], None);
    assert_eq!(m_ens.status.code(), l_ens.status.code());
    assert_eq!(m_ens.stdout, l_ens.stdout);

    // 13) `memory handoff resolve` closes the open handoff
    let h_res = run_myelum(&repo, &data, &["memory", "handoff", "resolve", &h_id], None);
    assert!(
        h_res.status.success(),
        "memory handoff resolve failed: {}",
        String::from_utf8_lossy(&h_res.stdout)
    );
    assert_eq!(parse_json(&h_res.stdout)["ok"], true);

    // 14) Conflicting canonical flags fail closed with exit 2
    for bad in [
        &["brief", "--resume", "--map"][..],
        &["gather", "--outline", "--count"][..],
        &["verify", "--antibodies", "--blast"][..],
    ] {
        let out = run_myelum(&repo, &data, bad, None);
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {bad:?}");
        assert_eq!(parse_json(&out.stderr)["ok"], false);
    }
}
