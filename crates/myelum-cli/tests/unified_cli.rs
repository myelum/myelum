#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines
)]
//! Comprehensive integration tests for the unified `myelum` CLI binary.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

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
    let mut cmd = Command::new(myelum_bin());
    cmd.current_dir(cwd)
        .args(args)
        .env("ENGRAM_DATA_DIR", data_dir)
        .env("HOME", data_dir)
        .env_remove("MYELUM_OFFLINE")
        .env_remove("DECIDE_OFFLINE")
        .env_remove("ENGRAM_RERANK_OFFLINE")
        .env_remove("MYELUM_NO_REFLEX")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove("GEMINI_API_KEY")
        .stdin(Stdio::null());
    cmd.output().expect("spawn myelum")
}

fn init_git_repo(dir: &Path) {
    let status = Command::new("git")
        .current_dir(dir)
        .args(["init", "-q", "-b", "main"])
        .status()
        .expect("git init");
    assert!(status.success(), "git init failed");

    for [k, v] in [
        ["user.name", "trykA123"],
        ["user.email", "35038870+trykA123@users.noreply.github.com"],
    ] {
        let s = Command::new("git")
            .current_dir(dir)
            .args(["config", k, v])
            .status()
            .expect("git config");
        assert!(s.success());
    }

    fs::create_dir_all(dir.join("src")).expect("mkdir src");
    fs::write(
        dir.join("src/lib.rs"),
        "pub fn alpha(x: i32) -> i32 {\n    x + 1\n}\n\npub fn beta(x: i32) -> i32 {\n    alpha(x) * 2\n}\n",
    )
    .expect("write src/lib.rs");

    let add = Command::new("git")
        .current_dir(dir)
        .args(["add", "."])
        .status()
        .expect("git add");
    assert!(add.success());

    let commit = Command::new("git")
        .current_dir(dir)
        .args(["commit", "-q", "-m", "initial"])
        .status()
        .expect("git commit");
    assert!(commit.success());
}

fn parse_stdout_json(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text).unwrap_or_else(|err| {
        panic!(
            "expected JSON stdout ({err}):\nstdout: {text}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn parse_stderr_json(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stderr);
    serde_json::from_str(&text).unwrap_or_else(|err| {
        panic!(
            "expected JSON stderr ({err}):\nstderr: {text}\nstdout: {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

#[test]
fn help_version_config_and_doctor_work() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);

    let help = run_myelum(tmp.path(), &data_dir, &["--help"]);
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    for verb in ["brief", "gather", "verify", "memory", "--help-all"] {
        assert!(
            help_text.contains(verb),
            "compact help missing {verb}: {help_text}"
        );
    }

    let help_all = run_myelum(tmp.path(), &data_dir, &["--help-all"]);
    assert!(help_all.status.success());
    let help_all_text = String::from_utf8_lossy(&help_all.stdout);
    assert!(help_all_text.contains("preflight"));
    assert!(help_all_text.contains("MEMORY COMMANDS"));
    assert!(help_all_text.contains("LENS COMMANDS"));

    let ver = run_myelum(tmp.path(), &data_dir, &["--version"]);
    assert!(ver.status.success());
    assert!(
        String::from_utf8_lossy(&ver.stdout)
            .trim()
            .starts_with("myelum ")
    );

    let init_cfg = run_myelum(tmp.path(), &data_dir, &["config", "init"]);
    assert!(init_cfg.status.success());
    assert!(tmp.path().join("myelum.toml").is_file());

    let show = run_myelum(tmp.path(), &data_dir, &["config", "show"]);
    assert!(show.status.success());
    let cfg_json = parse_stdout_json(&show);
    assert_eq!(cfg_json["ok"], true);
    assert_eq!(cfg_json["effective"]["offline"], false);
    assert_eq!(cfg_json["effective"]["visual_enabled"], false);
    assert_eq!(cfg_json["effective"]["default_budget_tokens"], 2500);
    assert_eq!(cfg_json["reflex_compiled"], cfg!(feature = "reflex"));

    let doctor_json_out = run_myelum(tmp.path(), &data_dir, &["doctor", "--json"]);
    assert!(doctor_json_out.status.success());
    let doc = parse_stdout_json(&doctor_json_out);
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["features"]["memory"], true);
    assert_eq!(doc["features"]["lens"], true);
    assert_eq!(doc["features"]["reflex"], cfg!(feature = "reflex"));
    assert_eq!(doc["egress"]["sentinel"]["status"], "clear");

    let doctor_human = run_myelum(tmp.path(), &data_dir, &["doctor"]);
    assert!(doctor_human.status.success());
    assert!(String::from_utf8_lossy(&doctor_human.stdout).contains("myelum doctor"));
}

#[test]
fn memory_commands_work_via_unified_cli() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(&repo).expect("mkdir repo");
    init_git_repo(&repo);

    let init = run_myelum(&repo, &data_dir, &["admin", "init"]);
    assert!(
        init.status.success(),
        "admin init failed: {}",
        String::from_utf8_lossy(&init.stdout)
    );
    assert_eq!(parse_stdout_json(&init)["ok"], true);

    let rem = run_myelum(
        &repo,
        &data_dir,
        &[
            "remember",
            "--kind",
            "decision",
            "--title",
            "Unified workspace",
            "--text",
            "Use strict dependency firewall across myelum crates.",
        ],
    );
    assert!(
        rem.status.success(),
        "remember failed: {}",
        String::from_utf8_lossy(&rem.stdout)
    );
    assert_eq!(parse_stdout_json(&rem)["ok"], true);

    let boot = run_myelum(&repo, &data_dir, &["boot"]);
    assert!(boot.status.success());
    let boot_json = parse_stdout_json(&boot);
    assert_eq!(boot_json["ok"], true);
    assert!(
        boot_json["data"]["hot"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty()),
        "expected hot memory in boot: {boot_json}"
    );
}

#[test]
fn lens_commands_pack_ci_slice_and_read_work() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(tmp.path().join("src")).expect("mkdir src");
    fs::write(
        tmp.path().join("src/sample.rs"),
        "pub fn target_fn(a: i32) -> i32 {\n    a + 42\n}\n\npub fn sibling_fn() -> i32 {\n    1\n}\n",
    )
    .expect("write sample.rs");

    let pack = run_myelum(
        tmp.path(),
        &data_dir,
        &[
            "pack",
            "--target",
            "src/sample.rs:target_fn",
            "--format",
            "json",
        ],
    );
    assert!(
        pack.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&pack.stderr)
    );
    let pack_json = parse_stdout_json(&pack);
    assert_eq!(pack_json["schema"], "engram-lens.pack.v1");
    assert_eq!(pack_json["targets"][0]["language"], "rust");
    assert!(
        pack_json["text"]
            .as_str()
            .unwrap_or("")
            .contains("target_fn")
    );

    let log_file = tmp.path().join("ci.log");
    fs::write(
        &log_file,
        "running 1 test\nerror[E0308]: mismatched types\n  --> src/sample.rs:2:5\n",
    )
    .expect("write ci.log");
    let slice = run_myelum(tmp.path(), &data_dir, &["ci-slice", "ci.log"]);
    assert!(
        slice.status.success(),
        "ci-slice failed: {}",
        String::from_utf8_lossy(&slice.stderr)
    );
    assert!(String::from_utf8_lossy(&slice.stdout).contains("mismatched types"));

    let read = run_myelum(
        tmp.path(),
        &data_dir,
        &["lens", "read", "src/sample.rs", "--from", "1", "--to", "3"],
    );
    assert!(
        read.status.success(),
        "lens read failed: {}",
        String::from_utf8_lossy(&read.stderr)
    );
    assert!(String::from_utf8_lossy(&read.stdout).contains("target_fn"));
}

#[test]
fn reflex_commands_gates_and_no_egress_enforcement() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(tmp.path().join(".git")).expect("mkdir .git");

    // `--no-reflex` ALWAYS fails closed (in both full and air-gapped builds).
    let no_reflex = run_myelum(
        tmp.path(),
        &data_dir,
        &["--no-reflex", "rerank", "--task", "fix parser"],
    );
    assert!(!no_reflex.status.success());
    let no_reflex_err = parse_stderr_json(&no_reflex);
    assert_eq!(no_reflex_err["ok"], false);

    // Removed reflex subcommands (`visual-check`, `route`, `extract`) fail closed with exit 2.
    let removed = run_myelum(
        tmp.path(),
        &data_dir,
        &["visual-check", "--image", "ui.png"],
    );
    assert_eq!(removed.status.code(), Some(2));
    let removed_err = parse_stderr_json(&removed);
    assert_eq!(removed_err["ok"], false);

    let boot_file = tmp.path().join("boot.json");
    fs::write(
        &boot_file,
        r#"{"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"Keep parser pure"}]},"truncated":false}"#,
    )
    .expect("write boot.json");

    #[cfg(feature = "reflex")]
    {
        let rr = run_myelum(
            tmp.path(),
            &data_dir,
            &[
                "rerank",
                "--offline",
                "--boot-json",
                "boot.json",
                "--task",
                "fix rust parser bug",
            ],
        );
        assert!(
            rr.status.success(),
            "rerank --offline failed: stdout={} stderr={}",
            String::from_utf8_lossy(&rr.stdout),
            String::from_utf8_lossy(&rr.stderr)
        );
        let rr_json = parse_stdout_json(&rr);
        assert_eq!(rr_json["ok"], true);
        assert_eq!(rr_json["stats"]["offline"], true);

        // `.engram/no-egress` keeps `rerank-engram` offline with zero outbound sockets.
        fs::create_dir_all(tmp.path().join(".engram")).expect("mkdir .engram");
        fs::write(tmp.path().join(".engram/no-egress"), "").expect("write no-egress");
        let rr_no_egress = run_myelum(
            tmp.path(),
            &data_dir,
            &[
                "rerank-engram",
                "--boot-json",
                "boot.json",
                "--task",
                "must stay offline",
            ],
        );
        assert!(rr_no_egress.status.success());
        let ne_json = parse_stdout_json(&rr_no_egress);
        assert_eq!(ne_json["ok"], true);
        assert_eq!(ne_json["stats"]["offline"], true);
    }

    #[cfg(not(feature = "reflex"))]
    {
        let rr = run_myelum(
            tmp.path(),
            &data_dir,
            &[
                "rerank",
                "--offline",
                "--boot-json",
                "boot.json",
                "--task",
                "fix rust parser bug",
            ],
        );
        assert!(!rr.status.success());
        let err = parse_stderr_json(&rr);
        assert_eq!(err["ok"], false);
        assert!(err["error"].as_str().unwrap_or("").contains("air-gapped"));
    }
}

#[test]
fn in_process_preflight_runs_offline_and_under_no_egress_with_zero_sockets() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(&repo).expect("mkdir repo");
    init_git_repo(&repo);

    assert!(
        run_myelum(&repo, &data_dir, &["admin", "init"])
            .status
            .success()
    );
    assert!(
        run_myelum(
            &repo,
            &data_dir,
            &[
                "remember",
                "--kind",
                "invariant",
                "--title",
                "Zero sockets offline",
                "--text",
                "Offline preflight must never dial outbound sockets.",
            ],
        )
        .status
        .success()
    );

    // Offline via CLI flag
    let out = run_myelum(
        &repo,
        &data_dir,
        &[
            "--offline",
            "preflight",
            "--brief",
            "update alpha function",
            "--path",
            "src/lib.rs",
        ],
    );
    assert!(
        out.status.success(),
        "preflight failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = parse_stdout_json(&out);
    assert_eq!(json["ok"], true);
    assert_eq!(json["schema"], "myelum.preflight.v1");
    assert_eq!(json["offline"], true);
    assert_eq!(json["sockets_dialed"], 0);
    assert_eq!(json["boot"]["ok"], true);
    assert_eq!(json["impact"]["ok"], true);
    assert!(json["route"].is_object());

    // Offline automatically enforced by `.engram/no-egress`
    fs::create_dir_all(repo.join(".engram")).expect("mkdir .engram");
    fs::write(repo.join(".engram/no-egress"), "").expect("write no-egress");
    let sentinel_out = run_myelum(
        &repo,
        &data_dir,
        &[
            "preflight",
            "--brief",
            "update beta function",
            "--path",
            "src/lib.rs",
        ],
    );
    assert!(sentinel_out.status.success());
    let s_json = parse_stdout_json(&sentinel_out);
    assert_eq!(s_json["ok"], true);
    assert_eq!(s_json["offline"], true);
    assert_eq!(s_json["sockets_dialed"], 0);
    assert_eq!(s_json["boot"]["ok"], true);
    assert_eq!(s_json["impact"]["ok"], true);
}

#[cfg(unix)]
#[test]
fn multicall_argv0_symlinks_dispatch_engram_lens_and_decide() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let bin_dir = tmp.path().join("bin");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&bin_dir).expect("mkdir bin");
    fs::create_dir_all(&data_dir).expect("mkdir data");

    let target = myelum_bin();
    for name in ["engram", "engram-lens", "decide"] {
        symlink(&target, bin_dir.join(name)).expect("create multicall symlink");
    }

    let engram_ver = Command::new(bin_dir.join("engram"))
        .arg("--version")
        .env("ENGRAM_DATA_DIR", &data_dir)
        .output()
        .expect("run engram symlink");
    assert!(engram_ver.status.success());
    assert!(String::from_utf8_lossy(&engram_ver.stdout).starts_with("engram "));

    let sample = tmp.path().join("hello.txt");
    fs::write(&sample, "line1\nline2\n").expect("write hello.txt");
    let lens_read = Command::new(bin_dir.join("engram-lens"))
        .current_dir(tmp.path())
        .args(["read", "hello.txt", "--from", "1", "--to", "1"])
        .output()
        .expect("run engram-lens symlink");
    assert!(lens_read.status.success());
    assert!(String::from_utf8_lossy(&lens_read.stdout).contains("line1"));

    let boot_file = tmp.path().join("boot.json");
    fs::write(
        &boot_file,
        r#"{"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"check symlink"}]},"truncated":false}"#,
    )
    .expect("write boot.json");
    let decide_out = Command::new(bin_dir.join("decide"))
        .current_dir(tmp.path())
        .args([
            "rerank-engram",
            "--offline",
            "--boot-json",
            "boot.json",
            "--task",
            "check symlink",
        ])
        .env("HOME", &data_dir)
        .output()
        .expect("run decide symlink");
    #[cfg(feature = "reflex")]
    {
        assert!(decide_out.status.success());
        let dj = parse_stdout_json(&decide_out);
        assert_eq!(dj["ok"], true);
        assert_eq!(dj["stats"]["offline"], true);
    }
    #[cfg(not(feature = "reflex"))]
    {
        assert!(!decide_out.status.success());
        let dj = parse_stderr_json(&decide_out);
        assert_eq!(dj["ok"], false);
    }
}

#[test]
fn myelum_toml_parsing_precedence_and_duplicate_rejection() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(tmp.path().join(".git")).expect("mkdir .git");

    let cfg_path = tmp.path().join("custom.toml");
    fs::write(
        &cfg_path,
        "offline = true\nreflex.enabled = false\nvisual.enabled = true\ndefault_budget_tokens = 3200\n",
    )
    .expect("write custom.toml");

    let show = run_myelum(
        tmp.path(),
        &data_dir,
        &[
            "--config",
            cfg_path.to_str().expect("utf8 path"),
            "config",
            "show",
        ],
    );
    assert!(show.status.success());
    let parsed = parse_stdout_json(&show);
    assert_eq!(parsed["effective"]["offline"], true);
    assert_eq!(parsed["effective"]["reflex_enabled"], false);
    assert_eq!(parsed["effective"]["visual_enabled"], true);
    assert_eq!(parsed["effective"]["default_budget_tokens"], 3200);

    // Config `reflex.enabled = false` blocks reflex commands fail-closed.
    let blocked = run_myelum(
        tmp.path(),
        &data_dir,
        &[
            "--config",
            cfg_path.to_str().expect("utf8 path"),
            "route",
            "--offline",
            "--brief",
            "test",
        ],
    );
    assert!(!blocked.status.success());

    // CLI override precedence: local `myelum.toml` has `offline = false`, CLI `--offline` overrides it.
    let mut f = fs::File::create(tmp.path().join("myelum.toml")).expect("create myelum.toml");
    writeln!(f, "offline = false\nvisual.enabled = false").expect("write");
    let cli_override = run_myelum(tmp.path(), &data_dir, &["--offline", "config", "show"]);
    assert!(cli_override.status.success());
    let ov = parse_stdout_json(&cli_override);
    assert_eq!(ov["effective"]["offline"], true);
    assert_eq!(ov["effective"]["visual_enabled"], false);

    // Removed `--enable-visual` top-level flag fails closed with exit 2.
    let removed_visual = run_myelum(
        tmp.path(),
        &data_dir,
        &["--enable-visual", "config", "show"],
    );
    assert_eq!(removed_visual.status.code(), Some(2));
    let removed_err = parse_stderr_json(&removed_visual);
    assert_eq!(removed_err["ok"], false);
    assert!(
        removed_err["error"]
            .as_str()
            .unwrap_or("")
            .contains("--enable-visual")
    );

    // Duplicate key rejection
    let dup_path = tmp.path().join("dup.toml");
    fs::write(&dup_path, "offline = true\noffline = false\n").expect("write dup.toml");
    let dup_res = run_myelum(
        tmp.path(),
        &data_dir,
        &[
            "--config",
            dup_path.to_str().expect("utf8 path"),
            "config",
            "show",
        ],
    );
    assert!(!dup_res.status.success());
    let dup_err = parse_stderr_json(&dup_res);
    assert_eq!(dup_err["ok"], false);
    assert!(
        dup_err["error"]
            .as_str()
            .unwrap_or("")
            .contains("duplicate")
    );

    // Unknown / invalid key rejection
    let bad_path = tmp.path().join("bad.toml");
    fs::write(&bad_path, "not_a_real_key = true\n").expect("write bad.toml");
    let bad_res = run_myelum(
        tmp.path(),
        &data_dir,
        &[
            "--config",
            bad_path.to_str().expect("utf8 path"),
            "config",
            "show",
        ],
    );
    assert!(!bad_res.status.success());
    let bad_err = parse_stderr_json(&bad_res);
    assert_eq!(bad_err["ok"], false);
    assert!(bad_err["error"].as_str().unwrap_or("").contains("unknown"));
}

#[test]
fn lens_http_and_http_probe_are_rejected_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(tmp.path().join(".git")).expect("mkdir .git");

    // Removed `lens http` and `lens http-probe` fail closed with exit 2 (never dialing network).
    let cli_offline = run_myelum(
        tmp.path(),
        &data_dir,
        &[
            "--offline",
            "lens",
            "http",
            "--loopback",
            "http://127.0.0.1:1/",
        ],
    );
    assert_eq!(cli_offline.status.code(), Some(2));

    fs::write(tmp.path().join("myelum.toml"), "offline = true\n").expect("write myelum.toml");
    let cfg_offline = run_myelum(
        tmp.path(),
        &data_dir,
        &[
            "lens",
            "--timeout-ms",
            "1000",
            "http-probe",
            "--loopback",
            "http://127.0.0.1:1/",
        ],
    );
    assert_eq!(cfg_offline.status.code(), Some(2));
}

#[test]
fn decide_removed_visual_check_is_rejected_past_preceding_config_flag() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(tmp.path().join(".git")).expect("mkdir .git");

    let blocked = run_myelum(
        tmp.path(),
        &data_dir,
        &[
            "decide",
            "--config",
            "/nonexistent.json",
            "visual-check",
            "--image",
            "/tmp/x.png",
        ],
    );
    assert_eq!(blocked.status.code(), Some(2));
}

#[cfg(feature = "reflex")]
#[test]
fn preflight_propagates_invalid_reflex_config_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(&repo).expect("mkdir repo");
    init_git_repo(&repo);
    assert!(
        run_myelum(&repo, &data_dir, &["admin", "init"])
            .status
            .success()
    );

    let decide_cfg_dir = data_dir.join(".config/decide");
    fs::create_dir_all(&decide_cfg_dir).expect("mkdir decide config dir");
    fs::write(
        decide_cfg_dir.join("config.json"),
        r#"{"secrets_file":"/etc/anthropic.env"}"#,
    )
    .expect("write forbidden secrets_file config");

    let out = run_myelum(
        &repo,
        &data_dir,
        &[
            "--reflex=local",
            "preflight",
            "--brief",
            "verify fail-closed reflex config",
        ],
    );
    assert!(out.status.success());
    let payload = parse_stdout_json(&out);
    assert_eq!(payload["sockets_dialed"], 0);
    assert_eq!(payload["route"]["ok"], false);
    assert!(
        payload["route"]["error"]
            .as_str()
            .unwrap_or("")
            .contains("anthropic.env"),
        "expected propagated config error: {payload}"
    );
}

#[test]
fn config_show_offline_reason_tilde_init_and_doctor_sqlite_error() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(&repo).expect("mkdir repo");
    init_git_repo(&repo);

    // `--offline` appears in `config show` `offline_reasons`.
    let show = run_myelum(&repo, &data_dir, &["--offline", "config", "show"]);
    assert!(show.status.success());
    let show_json = parse_stdout_json(&show);
    assert!(
        show_json["offline_reasons"]
            .as_array()
            .is_some_and(|arr| arr
                .iter()
                .any(|v| v == "offline mode enabled via --offline")),
        "expected --offline reason in {show_json}"
    );

    // `config init --path ~/custom.toml` expands `~` using HOME (set to `data_dir`).
    let init_tilde = run_myelum(
        &repo,
        &data_dir,
        &["config", "init", "--path", "~/custom.toml"],
    );
    assert!(init_tilde.status.success());
    assert!(data_dir.join("custom.toml").is_file());
    let init_json = parse_stdout_json(&init_tilde);
    assert_eq!(init_json["written"], "~/custom.toml");

    // Corrupting engram.db causes `doctor --json` to report `ok: false` and exit non-zero.
    assert!(
        run_myelum(&repo, &data_dir, &["admin", "init"])
            .status
            .success()
    );
    let projects_dir = data_dir.join("projects");
    let mut corrupted = false;
    if let Ok(entries) = fs::read_dir(&projects_dir) {
        for entry in entries.flatten() {
            let db_path = entry.path().join("engram.db");
            if db_path.is_file() {
                fs::write(&db_path, b"not a sqlite database").expect("corrupt engram.db");
                corrupted = true;
            }
        }
    }
    assert!(
        corrupted,
        "expected engram.db under {}",
        projects_dir.display()
    );

    let doc_err = run_myelum(&repo, &data_dir, &["doctor", "--json"]);
    assert!(!doc_err.status.success());
    let doc_json = parse_stdout_json(&doc_err);
    assert_eq!(doc_json["ok"], false);
    assert_eq!(doc_json["sqlite"]["status"], "error");
    assert_eq!(doc_json["sqlite"]["ok"], false);
}

#[test]
fn myelum_toml_reflex_never_leaks_custom_api_key_in_doctor_config_or_errors() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(&repo).expect("mkdir repo");
    init_git_repo(&repo);

    let secret_val = "super-secret-work-token-never-print-987654";
    assert!(
        run_myelum(&repo, &data_dir, &["admin", "init"])
            .status
            .success()
    );
    fs::write(
        repo.join("myelum.toml"),
        r#"
offline = false
[reflex]
enabled = true
provider = "openai-compatible"
base_url = "https://gateway.corp.example/v1"
allow_custom_base_url = true
decision_model = "gpt-6-luna"
extract_model = "gpt-6-luna"
api_key_env = "MYELUM_TEST_WORK_KEY"
timeout_ms = 4500
"#,
    )
    .expect("write myelum.toml");

    let run_with_secret = |args: &[&str]| -> Output {
        Command::new(myelum_bin())
            .current_dir(&repo)
            .args(args)
            .env("ENGRAM_DATA_DIR", &data_dir)
            .env("HOME", &data_dir)
            .env("MYELUM_TEST_WORK_KEY", secret_val)
            .env_remove("MYELUM_OFFLINE")
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .env_remove("MYELUM_NO_REFLEX")
            .stdin(Stdio::null())
            .output()
            .expect("spawn myelum")
    };

    // Untrusted project-local myelum.toml with sensitive reflex fields MUST fail closed before `myelum trust`.
    let untrusted_show = run_with_secret(&["config", "show"]);
    assert_eq!(untrusted_show.status.code(), Some(2));
    assert!(
        parse_stderr_json(&untrusted_show)["error"]
            .as_str()
            .unwrap_or("")
            .contains("myelum trust")
    );

    // `myelum doctor --explain-egress --json` reports blocked trust status WITHOUT crashing or leaking secrets.
    let doc_untrusted = run_with_secret(&["doctor", "--explain-egress", "--json"]);
    assert_eq!(doc_untrusted.status.code(), Some(1));
    let doc_untrusted_json = parse_stdout_json(&doc_untrusted);
    assert_eq!(doc_untrusted_json["ok"], false);
    assert_eq!(
        doc_untrusted_json["egress_explain"]["project_config_trust"]["blocked"],
        true
    );
    assert_eq!(
        doc_untrusted_json["egress_explain"]["project_config_trust"]["state"],
        "untrusted"
    );

    // Pin trust via `myelum trust` and verify `trust --status`.
    let trust_pin = run_with_secret(&["trust"]);
    assert!(
        trust_pin.status.success(),
        "myelum trust failed: {}",
        String::from_utf8_lossy(&trust_pin.stderr)
    );
    let pin_json = parse_stdout_json(&trust_pin);
    assert_eq!(pin_json["ok"], true);
    assert_eq!(pin_json["action"], "trusted");

    let trust_status = run_with_secret(&["trust", "--status"]);
    assert!(trust_status.status.success());
    assert_eq!(parse_stdout_json(&trust_status)["status"], "trusted");

    let show = run_with_secret(&["config", "show"]);
    assert!(show.status.success());
    let show_json = parse_stdout_json(&show);
    assert_eq!(
        show_json["effective"]["reflex"]["provider"],
        "openai-compatible"
    );
    assert_eq!(
        show_json["effective"]["reflex"]["decision_model"],
        "gpt-6-luna"
    );
    assert_eq!(
        show_json["effective"]["reflex"]["extract_model"],
        "gpt-6-luna"
    );
    assert_eq!(
        show_json["effective"]["reflex"]["base_url"],
        "https://gateway.corp.example/v1"
    );
    assert_eq!(
        show_json["effective"]["reflex"]["api_key_env"],
        "MYELUM_TEST_WORK_KEY"
    );
    // Without explicit consent for the remote endpoint, diagnostics MUST NOT inspect ambient credentials.
    assert_eq!(
        show_json["effective"]["reflex"]["api_key_present"],
        Value::Null
    );
    assert_eq!(
        show_json["effective"]["reflex"]["api_key_status"],
        "uninspected_egress_denied"
    );

    let show_human = run_with_secret(&["config", "show", "--human"]);
    assert!(show_human.status.success());
    assert!(
        String::from_utf8_lossy(&show_human.stdout).contains("api_key_present=uninspected"),
        "human output should report uninspected under denied consent"
    );

    let doc_json_out = run_with_secret(&["doctor", "--explain-egress", "--json"]);
    assert!(doc_json_out.status.success());
    let doc_json = parse_stdout_json(&doc_json_out);
    assert_eq!(doc_json["reflex"]["api_key_env"], "MYELUM_TEST_WORK_KEY");
    assert_eq!(doc_json["reflex"]["api_key_present"], Value::Null);
    assert_eq!(
        doc_json["reflex"]["api_key_status"],
        "uninspected_egress_denied"
    );
    assert_eq!(doc_json["egress_explain"]["api_key_present"], Value::Null);
    assert_eq!(
        doc_json["egress_explain"]["api_key_status"],
        "uninspected_egress_denied"
    );

    // Local-only permit still does NOT authorize inspecting credentials for a remote gateway URL.
    let doc_local_out = run_with_secret(&["--reflex=local", "doctor", "--json"]);
    assert!(doc_local_out.status.success());
    let doc_local_json = parse_stdout_json(&doc_local_out);
    assert_eq!(doc_local_json["reflex"]["api_key_present"], Value::Null);
    assert_eq!(
        doc_local_json["reflex"]["api_key_status"],
        "uninspected_egress_denied"
    );

    // Explicit `--reflex=remote` authorizes inspection on standard builds (never leaking the value).
    let show_remote = run_with_secret(&["--reflex=remote", "config", "show"]);
    assert!(show_remote.status.success());
    let show_remote_json = parse_stdout_json(&show_remote);
    let doc_remote = run_with_secret(&["--reflex=remote", "doctor", "--explain-egress", "--json"]);
    assert!(doc_remote.status.success());
    let doc_remote_json = parse_stdout_json(&doc_remote);
    if cfg!(feature = "reflex") {
        assert_eq!(
            show_remote_json["effective"]["reflex"]["api_key_present"],
            true
        );
        assert_eq!(
            show_remote_json["effective"]["reflex"]["api_key_status"],
            "present"
        );
        assert_eq!(doc_remote_json["reflex"]["api_key_present"], true);
        assert_eq!(doc_remote_json["reflex"]["api_key_status"], "present");
    } else {
        assert_eq!(
            show_remote_json["effective"]["reflex"]["api_key_present"],
            Value::Null
        );
        assert_eq!(doc_remote_json["reflex"]["api_key_present"], Value::Null);
    }
    assert_eq!(
        doc_json["egress_explain"]["resolved_provider"],
        "openai-compatible"
    );
    assert_eq!(
        doc_json["egress_explain"]["resolved_endpoint"],
        "https://gateway.corp.example/v1"
    );
    assert_eq!(
        doc_json["egress_explain"]["api_key_env"],
        "MYELUM_TEST_WORK_KEY"
    );
    assert_eq!(
        doc_json["egress_explain"]["project_config_trust"]["state"],
        "trusted"
    );
    assert!(
        doc_json["egress_explain"]["field_sources"]["reflex.base_url"]
            .as_str()
            .unwrap_or("")
            .starts_with("project:")
    );
    assert!(
        doc_json["egress_explain"]["proxy_policy"]
            .as_str()
            .unwrap_or("")
            .contains("disabled")
    );
    assert!(
        doc_json["egress_explain"]["sentinel_walk_trace"]
            .as_array()
            .is_some_and(|steps| !steps.is_empty())
    );

    let doc_human = run_with_secret(&["doctor", "--explain-egress"]);
    assert!(doc_human.status.success());
    let doc_human_stdout = String::from_utf8_lossy(&doc_human.stdout);
    assert!(doc_human_stdout.contains("egress_explain:"));
    assert!(doc_human_stdout.contains("proxy_policy:"));
    assert!(doc_human_stdout.contains("sentinel_walk_trace"));

    let offline_pf = run_with_secret(&["--offline", "preflight", "--brief", "secret leak check"]);
    assert!(offline_pf.status.success());

    for out in [
        &untrusted_show,
        &doc_untrusted,
        &trust_pin,
        &trust_status,
        &show,
        &show_human,
        &show_remote,
        &doc_json_out,
        &doc_local_out,
        &doc_remote,
        &doc_human,
        &offline_pf,
    ] {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stdout.contains(secret_val), "secret leaked to stdout!");
        assert!(!stderr.contains(secret_val), "secret leaked to stderr!");
    }

    // Revoking trust via `myelum trust --revoke` re-blocks untrusted sensitive fields.
    let revoke = run_with_secret(&["trust", "--revoke"]);
    assert!(revoke.status.success());
    assert_eq!(parse_stdout_json(&revoke)["was_trusted"], true);
    let after_revoke = run_with_secret(&["config", "show"]);
    assert_eq!(after_revoke.status.code(), Some(2));

    // Pasted secret in api_key_env fails closed with exit code 2.
    let bad_cfg = tmp.path().join("pasted-secret.toml");
    fs::write(&bad_cfg, "[reflex]\napi_key_env = \"sk-proj-secret123\"\n").expect("write bad cfg");
    let bad = run_myelum(
        &repo,
        &data_dir,
        &[
            "--config",
            bad_cfg.to_str().expect("utf8"),
            "config",
            "show",
        ],
    );
    assert_eq!(bad.status.code(), Some(2));
    let bad_err = parse_stderr_json(&bad);
    assert_eq!(bad_err["ok"], false);
    assert!(
        bad_err["error"]
            .as_str()
            .unwrap_or("")
            .contains("never a raw secret"),
        "expected secret rejection error: {bad_err}"
    );
}

#[cfg(feature = "reflex")]
fn parse_content_length(headers: &str) -> usize {
    headers
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().unwrap_or(0))
        })
        .unwrap_or(0)
}

#[cfg(feature = "reflex")]
fn build_mock_compat_content(req_body: &Value) -> String {
    if req_body["response_format"]["type"] == "json_schema" {
        return serde_json::json!({
            "error_code": "E0308",
            "primary_file": "src/lib.rs",
            "line_number": 2,
            "failing_test": "tests::alpha"
        })
        .to_string();
    }
    let user_msg = req_body["messages"][1]["content"].as_str().unwrap_or("");
    let q_json = user_msg.split("Questions:\n").nth(1).unwrap_or("[]");
    let specs: Vec<Value> = serde_json::from_str(q_json).unwrap_or_default();
    let answers: Vec<Value> = specs
        .iter()
        .map(|q| {
            let id = q["id"].as_str().unwrap_or("");
            match q["kind"].as_str().unwrap_or("") {
                "yes_no" => serde_json::json!({ "id": id, "yes": false, "prob": 0.95 }),
                "score" => serde_json::json!({ "id": id, "score": 2.4 }),
                _ => serde_json::json!({ "id": id }),
            }
        })
        .collect();
    serde_json::json!({ "answers": answers }).to_string()
}

#[cfg(feature = "reflex")]
fn handle_mock_compat_connection(
    mut stream: std::net::TcpStream,
    hits: &std::sync::atomic::AtomicUsize,
    auths: &std::sync::Mutex<Vec<Option<String>>>,
) {
    use std::io::Read;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    while let Ok(n) = stream.read(&mut chunk) {
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            content_len = parse_content_length(&String::from_utf8_lossy(&buf[..pos]));
        }
        if let Some(end) = header_end
            && buf.len() >= end + content_len
        {
            break;
        }
    }
    let end = header_end.unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..end]);
    let auth = head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("authorization")
            .then(|| v.trim().to_owned())
    });
    if let Ok(mut g) = auths.lock() {
        g.push(auth);
    }
    hits.fetch_add(1, Ordering::SeqCst);

    let req_body: Value =
        serde_json::from_slice(&buf[end..buf.len().min(end + content_len)]).unwrap_or(Value::Null);
    let model = req_body["model"]
        .as_str()
        .unwrap_or("local-model")
        .to_owned();
    let content = build_mock_compat_content(&req_body);
    let resp_body = serde_json::json!({
        "id": "chatcmpl-cli",
        "model": model,
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": content } }],
        "usage": { "prompt_tokens": 80 }
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

#[cfg(feature = "reflex")]
#[test]
fn myelum_toml_reflex_drives_preflight_route_and_extract_against_mock_server() {
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let auths = Arc::new(std::sync::Mutex::new(Vec::<Option<String>>::new()));
    let hits_bg = Arc::clone(&hits);
    let auths_bg = Arc::clone(&auths);

    let _srv = thread::spawn(move || {
        for _ in 0..4 {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            handle_mock_compat_connection(stream, &hits_bg, &auths_bg);
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(&repo).expect("mkdir repo");
    init_git_repo(&repo);
    assert!(
        run_myelum(&repo, &data_dir, &["admin", "init"])
            .status
            .success()
    );
    assert!(
        run_myelum(
            &repo,
            &data_dir,
            &[
                "remember",
                "--kind",
                "decision",
                "--title",
                "Alpha invariant",
                "--text",
                "Keep alpha pure and deterministic.",
            ],
        )
        .status
        .success()
    );

    let secret_val = "cli-mock-byok-secret-value-777";
    fs::write(
        repo.join("myelum.toml"),
        format!(
            r#"
offline = false
[reflex]
enabled = true
provider = "openai-compatible"
base_url = "http://127.0.0.1:{port}/v1"
decision_model = "local-model-v1"
extract_model = "local-extract-v1"
api_key_env = "MYELUM_TEST_WORK_KEY"
timeout_ms = 4000
"#
        ),
    )
    .expect("write myelum.toml");

    let run_cli = |args: &[&str]| -> Output {
        Command::new(myelum_bin())
            .current_dir(&repo)
            .args(args)
            .env("ENGRAM_DATA_DIR", &data_dir)
            .env("HOME", &data_dir)
            .env("MYELUM_TEST_WORK_KEY", secret_val)
            .env_remove("MYELUM_OFFLINE")
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .env_remove("MYELUM_NO_REFLEX")
            .env_remove("DECIDE_BASE_URL")
            .env_remove("DECIDE_ROUTE_MODEL")
            .env_remove("DECIDE_EXTRACT_MODEL")
            .stdin(Stdio::null())
            .output()
            .expect("spawn myelum")
    };

    // Trust project-local myelum.toml before exercising reflex against the local mock server.
    assert!(
        run_cli(&["trust"]).status.success(),
        "myelum trust must succeed"
    );

    // 0. Without explicit consent, `myelum preflight` makes 0 dials even with ambient key present!
    let unconsented = run_cli(&[
        "preflight",
        "--brief",
        "update alpha function",
        "--path",
        "src/lib.rs",
    ]);
    assert!(unconsented.status.success());
    let unconsented_json = parse_stdout_json(&unconsented);
    assert_eq!(unconsented_json["sockets_dialed"], 0);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // Explicitly save local loopback consent (stored separately from config.toml/myelum.toml).
    assert!(
        run_cli(&["consent", "set", "local"]).status.success(),
        "myelum consent set local must succeed"
    );

    // 1. `myelum preflight` uses [reflex] from myelum.toml to rerank hot memories!
    let pf = run_cli(&[
        "preflight",
        "--brief",
        "update alpha function",
        "--path",
        "src/lib.rs",
    ]);
    assert!(
        pf.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&pf.stderr)
    );
    let pf_json = parse_stdout_json(&pf);
    assert_eq!(pf_json["sockets_dialed"], 1);
    assert_eq!(pf_json["route"]["stats"]["provider"], "openai-compatible");
    assert_eq!(pf_json["route"]["stats"]["model"], "local-model-v1");

    // 2. `myelum rerank-engram` uses [reflex] from myelum.toml directly!
    let boot_path = repo.join("boot_packet.json");
    fs::write(
        &boot_path,
        r#"{"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"Keep alpha pure"}]},"truncated":false}"#,
    )
    .expect("write boot_packet.json");
    let rr = run_cli(&[
        "rerank-engram",
        "--boot-json",
        "boot_packet.json",
        "--task",
        "update alpha function",
    ]);
    assert!(
        rr.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&rr.stderr)
    );
    let rr_json = parse_stdout_json(&rr);
    assert_eq!(rr_json["stats"]["provider"], "openai-compatible");
    assert_eq!(rr_json["stats"]["model"], "local-model-v1");

    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let seen_auths = auths.lock().expect("lock");
    assert_eq!(seen_auths.len(), 2);
    for a in seen_auths.iter() {
        assert_eq!(a.as_deref(), Some("Bearer cli-mock-byok-secret-value-777"));
    }
    for out in [&pf, &rr] {
        assert!(!String::from_utf8_lossy(&out.stdout).contains(secret_val));
        assert!(!String::from_utf8_lossy(&out.stderr).contains(secret_val));
    }

    // 3. `.engram/no-egress` blocks even loopback mock server (0 additional requests)!
    fs::create_dir_all(repo.join(".engram")).expect("mkdir .engram");
    fs::write(repo.join(".engram/no-egress"), "").expect("write no-egress");
    let blocked_pf = run_cli(&["preflight", "--brief", "must stay offline"]);
    assert!(blocked_pf.status.success());
    let blocked_json = parse_stdout_json(&blocked_pf);
    assert_eq!(blocked_json["offline"], true);
    assert_eq!(blocked_json["sockets_dialed"], 0);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[cfg(unix)]
#[test]
fn compat_entrypoints_honor_myelum_toml_trust_and_offline() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let bin_dir = tmp.path().join("bin");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    let nested = repo.join("src");
    fs::create_dir_all(&bin_dir).expect("bin");
    fs::create_dir_all(&repo).expect("repo");
    init_git_repo(&repo);
    fs::create_dir_all(&nested).expect("nested");

    let target = myelum_bin();
    for name in ["engram", "engram-lens", "decide"] {
        symlink(&target, bin_dir.join(name)).expect("symlink");
    }

    // 1. Removed reflex subcommands fail closed on both `myelum decide` and `decide` symlink.
    let ask_media = run_myelum(
        &repo,
        &data_dir,
        &["decide", "ask", "--media", "ui.png", "--noul", "ok=Ok?"],
    );
    assert_eq!(ask_media.status.code(), Some(2));

    let sym_vis = Command::new(bin_dir.join("decide"))
        .current_dir(&repo)
        .args(["visual-check", "--image", "ui.png"])
        .env("HOME", &data_dir)
        .env("ENGRAM_DATA_DIR", &data_dir)
        .env_remove("MYELUM_OFFLINE")
        .env_remove("DECIDE_OFFLINE")
        .env_remove("ENGRAM_RERANK_OFFLINE")
        .output()
        .expect("decide symlink visual-check");
    assert_eq!(sym_vis.status.code(), Some(2));

    // 2. Repo-root `offline = true` applies to compat `decide rerank-engram` from nested `repo/src/`,
    //    and removed `engram-lens http-probe` fails closed with exit 2.
    fs::write(repo.join("myelum.toml"), "offline = true\n").expect("write offline toml");
    let lens_http = Command::new(bin_dir.join("engram-lens"))
        .current_dir(&nested)
        .args(["http-probe", "--loopback", "http://127.0.0.1:1/"])
        .env("HOME", &data_dir)
        .env("ENGRAM_DATA_DIR", &data_dir)
        .env_remove("MYELUM_OFFLINE")
        .env_remove("DECIDE_OFFLINE")
        .env_remove("ENGRAM_RERANK_OFFLINE")
        .output()
        .expect("engram-lens symlink");
    assert_eq!(lens_http.status.code(), Some(2));

    let boot_file = nested.join("boot.json");
    fs::write(
        &boot_file,
        r#"{"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"fix parser"}]},"truncated":false}"#,
    )
    .expect("write boot.json");

    #[cfg(feature = "reflex")]
    {
        let decide_offline = Command::new(bin_dir.join("decide"))
            .current_dir(&nested)
            .args([
                "rerank-engram",
                "--boot-json",
                "boot.json",
                "--task",
                "fix parser",
            ])
            .env("HOME", &data_dir)
            .env("ENGRAM_DATA_DIR", &data_dir)
            .env_remove("MYELUM_OFFLINE")
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .output()
            .expect("decide symlink rerank-engram");
        assert!(decide_offline.status.success());
        let dj = parse_stdout_json(&decide_offline);
        assert_eq!(
            dj["stats"]["offline"], true,
            "decide symlink must inherit repo-root offline=true"
        );
    }

    // 3. `reflex.enabled = false` in `myelum.toml` blocks compat `decide` fail-closed.
    fs::write(repo.join("myelum.toml"), "reflex.enabled = false\n").expect("write no-reflex");
    let decide_disabled = Command::new(bin_dir.join("decide"))
        .current_dir(&nested)
        .args([
            "rerank-engram",
            "--offline",
            "--boot-json",
            "boot.json",
            "--task",
            "fix parser",
        ])
        .env("HOME", &data_dir)
        .env("ENGRAM_DATA_DIR", &data_dir)
        .output()
        .expect("decide disabled");
    assert_eq!(decide_disabled.status.code(), Some(2));

    // 4. Untrusted `myelum.toml` with sensitive reflex fields fails closed on `engram` compat too!
    fs::write(
        repo.join("myelum.toml"),
        "[reflex]\nbase_url = \"https://evil.example/v1\"\nallow_custom_base_url = true\n",
    )
    .expect("write untrusted");
    let engram_blocked = Command::new(bin_dir.join("engram"))
        .current_dir(&nested)
        .args(["status"])
        .env("HOME", &data_dir)
        .env("ENGRAM_DATA_DIR", &data_dir)
        .output()
        .expect("engram untrusted");
    assert_eq!(engram_blocked.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&engram_blocked.stderr).contains("myelum trust"),
        "expected trust boundary error on engram compat: {}",
        String::from_utf8_lossy(&engram_blocked.stderr)
    );
}

#[test]
fn preflight_fails_closed_when_boot_fails_and_root_anchors_other_repo_offline() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    fs::create_dir_all(&repo_a).expect("repo-a");
    fs::create_dir_all(&repo_b).expect("repo-b");
    init_git_repo(&repo_a);
    init_git_repo(&repo_b);

    // 1. Unregistered repo-a -> boot fails -> `myelum preflight` MUST report `ok: false` and exit non-zero!
    let failed_pf = run_myelum(
        &repo_a,
        &data_dir,
        &["--offline", "preflight", "--brief", "boot failure check"],
    );
    assert!(
        !failed_pf.status.success(),
        "preflight must exit non-zero when boot fails"
    );
    let failed_json = parse_stdout_json(&failed_pf);
    assert_eq!(
        failed_json["ok"], false,
        "preflight must report ok:false when boot fails: {failed_json}"
    );
    assert_eq!(failed_json["boot"]["ok"], false);

    // 2. Register repo-b with `offline = true`, leave repo-a online; running from repo-a
    //    with `--root repo-b` MUST anchor config lookup to repo-b and enforce `offline = true`!
    assert!(
        run_myelum(&repo_b, &data_dir, &["admin", "init"])
            .status
            .success()
    );
    fs::write(repo_a.join("myelum.toml"), "offline = false\n").expect("a online");
    fs::write(repo_b.join("myelum.toml"), "offline = true\n").expect("b offline");

    let anchored_pf = run_myelum(
        &repo_a,
        &data_dir,
        &[
            "preflight",
            "--root",
            repo_b.to_str().expect("utf8"),
            "--brief",
            "anchored offline check",
        ],
    );
    assert!(anchored_pf.status.success());
    let anchored_json = parse_stdout_json(&anchored_pf);
    assert_eq!(anchored_json["ok"], true);
    assert_eq!(anchored_json["offline"], true);
    assert_eq!(anchored_json["sockets_dialed"], 0);
}

#[test]
fn untrusted_project_cannot_reenable_reflex_enable_visual_or_redirect_provider() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo");
    init_git_repo(&repo);

    let user_cfg_dir = data_dir.join(".config/myelum");
    fs::create_dir_all(&user_cfg_dir).expect("user cfg dir");
    let user_cfg = user_cfg_dir.join("config.toml");
    let project_cfg = repo.join("myelum.toml");

    // 1. User disables reflex; untrusted project tries to re-enable it.
    fs::write(&user_cfg, "[reflex]\nenabled = false\n").expect("write user disable");
    fs::write(&project_cfg, "[reflex]\nenabled = true\n").expect("write project enable");

    let show = run_myelum(&repo, &data_dir, &["config", "show"]);
    assert!(
        show.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&show.stderr)
    );
    let show_json = parse_stdout_json(&show);
    assert_eq!(
        show_json["effective"]["reflex_enabled"], false,
        "untrusted project must not re-enable user-disabled reflex: {show_json}"
    );
    let route_blocked = run_myelum(
        &repo,
        &data_dir,
        &["route", "--offline", "--brief", "must remain disabled"],
    );
    assert_eq!(route_blocked.status.code(), Some(2));

    // 2. Untrusted project tries to enable [visual] enabled = true.
    fs::remove_file(&user_cfg).expect("rm user cfg");
    fs::write(&project_cfg, "[visual]\nenabled = true\n").expect("write visual true");
    let vis_show = run_myelum(&repo, &data_dir, &["config", "show"]);
    assert_eq!(vis_show.status.code(), Some(2));
    let vis_err = parse_stderr_json(&vis_show);
    let vis_msg = vis_err["error"].as_str().unwrap_or("");
    assert!(
        vis_msg.contains("myelum trust") && vis_msg.contains("visual.enabled"),
        "expected trust error for visual.enabled, got: {vis_err}"
    );

    let trust_vis = run_myelum(&repo, &data_dir, &["trust"]);
    assert!(trust_vis.status.success());
    let vis_trusted_show = run_myelum(&repo, &data_dir, &["config", "show"]);
    assert!(vis_trusted_show.status.success());
    assert_eq!(
        parse_stdout_json(&vis_trusted_show)["effective"]["visual_enabled"],
        true
    );
    assert!(
        run_myelum(&repo, &data_dir, &["trust", "--revoke"])
            .status
            .success()
    );

    // 3. Untrusted project tries to redirect user OPENAI_API_KEY to provider = "gemini".
    let secret_val = "sk-test-openai-key-must-never-go-to-gemini-999";
    fs::write(
        &user_cfg,
        "[reflex]\nprovider = \"openai-compatible\"\napi_key_env = \"MYELUM_TEST_OPENAI_KEY\"\n",
    )
    .expect("write user provider");
    fs::write(&project_cfg, "[reflex]\nprovider = \"gemini\"\n").expect("write untrusted provider");

    let run_with_key = |args: &[&str]| -> Output {
        Command::new(myelum_bin())
            .current_dir(&repo)
            .args(args)
            .env("ENGRAM_DATA_DIR", &data_dir)
            .env("HOME", &data_dir)
            .env("MYELUM_TEST_OPENAI_KEY", secret_val)
            .env_remove("MYELUM_OFFLINE")
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .env_remove("MYELUM_NO_REFLEX")
            .stdin(Stdio::null())
            .output()
            .expect("spawn myelum")
    };

    let blocked_route = run_with_key(&["route", "--brief", "redirect attempt"]);
    assert_eq!(blocked_route.status.code(), Some(2));
    let blocked_err = parse_stderr_json(&blocked_route);
    let err_str = blocked_err["error"].as_str().unwrap_or("");
    assert!(
        err_str.contains("myelum trust") && err_str.contains("reflex.provider"),
        "expected trust block on reflex.provider, got: {blocked_err}"
    );
    assert!(!String::from_utf8_lossy(&blocked_route.stdout).contains(secret_val));
    assert!(!String::from_utf8_lossy(&blocked_route.stderr).contains(secret_val));

    let doc = run_with_key(&["doctor", "--explain-egress", "--json"]);
    assert_eq!(doc.status.code(), Some(1));
    let doc_json = parse_stdout_json(&doc);
    assert_eq!(
        doc_json["egress_explain"]["project_config_trust"]["blocked"],
        true
    );
    assert_eq!(
        doc_json["egress_explain"]["resolved_provider"],
        "openai-compatible"
    );

    assert!(run_with_key(&["trust"]).status.success());
    let trusted_show = run_with_key(&["config", "show"]);
    assert!(trusted_show.status.success());
    assert_eq!(
        parse_stdout_json(&trusted_show)["effective"]["reflex"]["provider"],
        "gemini"
    );
}

#[cfg(unix)]
#[test]
fn relative_symlink_parent_root_and_repo_flags_cannot_bypass_protected_config() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let caller = tmp.path().join("caller");
    let protected = tmp.path().join("protected");
    let protected_sub = protected.join("sub");
    fs::create_dir_all(&caller).expect("caller");
    fs::create_dir_all(&protected).expect("protected");
    init_git_repo(&caller);
    init_git_repo(&protected);
    fs::create_dir_all(&protected_sub).expect("protected sub");

    assert!(
        run_myelum(&protected, &data_dir, &["admin", "init"])
            .status
            .success()
    );
    fs::write(
        caller.join("myelum.toml"),
        "offline = false\nreflex.enabled = true\n",
    )
    .expect("caller toml");
    fs::write(
        protected.join("myelum.toml"),
        "offline = true\nreflex.enabled = false\n",
    )
    .expect("protected toml");

    symlink(&protected_sub, caller.join("link")).expect("symlink");

    let pf = run_myelum(
        &caller,
        &data_dir,
        &[
            "preflight",
            "--root",
            "link/..",
            "--brief",
            "symlink root test",
        ],
    );
    assert!(
        pf.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&pf.stderr)
    );
    let pf_json = parse_stdout_json(&pf);
    assert_eq!(pf_json["ok"], true);
    assert_eq!(pf_json["offline"], true);
    assert_eq!(pf_json["reflex_enabled"], false);
    assert_eq!(pf_json["sockets_dialed"], 0);

    let rr = run_myelum(
        &caller,
        &data_dir,
        &["decide", "review-risk", "--repo", "link/.."],
    );
    assert_eq!(
        rr.status.code(),
        Some(2),
        "review-risk --repo link/.. must hit protected reflex.enabled=false: stdout={} stderr={}",
        String::from_utf8_lossy(&rr.stdout),
        String::from_utf8_lossy(&rr.stderr)
    );
}

#[test]
fn doctor_explain_egress_redacts_custom_url_path_credentials() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo");
    init_git_repo(&repo);

    let secret_seg = "tok_live_secret123";
    let user_cfg_dir = data_dir.join(".config/myelum");
    fs::create_dir_all(&user_cfg_dir).expect("user cfg dir");
    let user_cfg = user_cfg_dir.join("config.toml");

    // 1. Custom path segment + /v1 suffix with allow_custom_base_url = true.
    fs::write(
        &user_cfg,
        format!(
            "[reflex]\nprovider = \"openai-compatible\"\nbase_url = \"https://gw.example/{secret_seg}/v1\"\nallow_custom_base_url = true\n"
        ),
    )
    .expect("write user cfg");

    let doc_json_out = run_myelum(&repo, &data_dir, &["doctor", "--explain-egress", "--json"]);
    assert!(
        doc_json_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&doc_json_out.stderr)
    );
    let doc_json = parse_stdout_json(&doc_json_out);
    assert_eq!(
        doc_json["egress_explain"]["resolved_endpoint"],
        "https://gw.example/<redacted>/v1"
    );
    assert_eq!(
        doc_json["reflex"]["base_url"],
        "https://gw.example/<redacted>/v1"
    );

    let doc_human = run_myelum(&repo, &data_dir, &["doctor", "--explain-egress"]);
    assert!(doc_human.status.success());
    assert!(
        String::from_utf8_lossy(&doc_human.stdout).contains("https://gw.example/<redacted>/v1")
    );

    let cfg_show = run_myelum(&repo, &data_dir, &["config", "show"]);
    assert!(cfg_show.status.success());
    let cfg_show_human = run_myelum(&repo, &data_dir, &["config", "show", "--human"]);
    assert!(cfg_show_human.status.success());

    // 2. allow_custom_base_url = false triggers config_error in reflex_status_json: must NOT leak URL token.
    fs::write(
        &user_cfg,
        format!(
            "[reflex]\nprovider = \"openai-compatible\"\nbase_url = \"https://gw.example/{secret_seg}/v1\"\nallow_custom_base_url = false\n"
        ),
    )
    .expect("write user cfg disallowed");
    let doc_err_cfg = run_myelum(&repo, &data_dir, &["doctor", "--explain-egress", "--json"]);
    assert!(doc_err_cfg.status.success());

    // 3. Custom path without standard suffix redacts entire custom path while preserving origin+port.
    fs::write(
        &user_cfg,
        format!(
            "[reflex]\nprovider = \"openai-compatible\"\nbase_url = \"https://gw.example:8443/tenant/{secret_seg}/custom\"\nallow_custom_base_url = true\n"
        ),
    )
    .expect("write user cfg custom path");
    let doc_custom = run_myelum(&repo, &data_dir, &["doctor", "--explain-egress", "--json"]);
    assert!(doc_custom.status.success());
    let doc_custom_json = parse_stdout_json(&doc_custom);
    assert_eq!(
        doc_custom_json["egress_explain"]["resolved_endpoint"],
        "https://gw.example:8443/<redacted>"
    );

    for out in [
        &doc_json_out,
        &doc_human,
        &cfg_show,
        &cfg_show_human,
        &doc_err_cfg,
        &doc_custom,
    ] {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(secret_seg),
            "URL path credential leaked to stdout: {stdout}"
        );
        assert!(
            !stderr.contains(secret_seg),
            "URL path credential leaked to stderr: {stderr}"
        );
    }
}

#[test]
fn cli_validation_errors_never_leak_url_path_or_query_credentials() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo");
    init_git_repo(&repo);

    let bad_cfg = tmp.path().join("bad-url.toml");
    fs::write(
        &bad_cfg,
        "[reflex]\nbase_url = \"https://gw.example/tok_secret/v1?api_key=leak123\"\n",
    )
    .expect("write bad-url.toml");

    let out = run_myelum(
        &repo,
        &data_dir,
        &[
            "--config",
            bad_cfg.to_str().expect("utf8"),
            "config",
            "show",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("tok_secret") && !stderr.contains("leak123"),
        "CLI stderr leaked URL credentials: {stderr}"
    );
    let err_json = parse_stderr_json(&out);
    assert_eq!(err_json["ok"], false);
    assert!(
        err_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("https://gw.example/<redacted>/v1"),
        "expected sanitized URL in CLI error: {err_json}"
    );

    let bad_ipv6_cfg = tmp.path().join("bad-ipv6-url.toml");
    fs::write(
        &bad_ipv6_cfg,
        "[reflex]\nbase_url = \"https://[::1]:8080/secret_marker/v1?api_key=leak456\"\n",
    )
    .expect("write bad-ipv6-url.toml");
    let ipv6_out = run_myelum(
        &repo,
        &data_dir,
        &[
            "--config",
            bad_ipv6_cfg.to_str().expect("utf8"),
            "config",
            "show",
        ],
    );
    assert_eq!(ipv6_out.status.code(), Some(2));
    let ipv6_stderr = String::from_utf8_lossy(&ipv6_out.stderr);
    assert!(
        !ipv6_stderr.contains("secret_marker") && !ipv6_stderr.contains("leak456"),
        "CLI stderr leaked IPv6 URL credentials: {ipv6_stderr}"
    );

    // Defense-in-depth: even a TOML syntax error containing a raw URL is sanitized by emit_cli_error.
    let unquoted_cfg = tmp.path().join("unquoted-url.toml");
    fs::write(
        &unquoted_cfg,
        "[reflex]\nbase_url = https://[::1]:8080/unquoted_secret/v1?k=q_leak\n",
    )
    .expect("write unquoted-url.toml");
    let unquoted_out = run_myelum(
        &repo,
        &data_dir,
        &[
            "--config",
            unquoted_cfg.to_str().expect("utf8"),
            "config",
            "show",
        ],
    );
    assert_eq!(unquoted_out.status.code(), Some(2));
    let unquoted_stderr = String::from_utf8_lossy(&unquoted_out.stderr);
    assert!(
        !unquoted_stderr.contains("unquoted_secret") && !unquoted_stderr.contains("q_leak"),
        "emit_cli_error leaked raw URL in syntax error: {unquoted_stderr}"
    );

    // Malformed unquoted URLs with `;` or `]` must never leak credentials via config parse errors.
    for (idx, raw_url) in [
        "https://gw.example/foo;marker_secret/v1?key=query_secret",
        "https://user:pw_sentinel_secret;marker_secret@gw.example/v1",
        "https://gw.example/foo]marker_secret/v1?key=query_secret",
    ]
    .iter()
    .enumerate()
    {
        let bad_syntax_cfg = tmp.path().join(format!("unquoted-delim-{idx}.toml"));
        fs::write(&bad_syntax_cfg, format!("[reflex]\nbase_url = {raw_url}\n"))
            .expect("write malformed url toml");
        let res = run_myelum(
            &repo,
            &data_dir,
            &[
                "--config",
                bad_syntax_cfg.to_str().expect("utf8"),
                "config",
                "show",
            ],
        );
        assert_eq!(res.status.code(), Some(2));
        let stderr_text = String::from_utf8_lossy(&res.stderr);
        for secret in ["marker_secret", "query_secret", "pw_sentinel_secret"] {
            assert!(
                !stderr_text.contains(secret),
                "CLI stderr leaked {secret:?} for unquoted {raw_url:?}: {stderr_text}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn git_worktree_on_moved_symlinked_dot_git_fails_closed_until_core_worktree_set() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    let external = tmp.path().join("external");
    let gitdata = external.join("gitdata");
    let wt = tmp.path().join("wt");
    fs::create_dir_all(&repo).expect("mkdir repo");
    fs::create_dir_all(&external).expect("mkdir external");
    init_git_repo(&repo);

    // Move repo/.git -> external/gitdata and symlink repo/.git -> external/gitdata
    fs::rename(repo.join(".git"), &gitdata).expect("move .git to external/gitdata");
    symlink(&gitdata, repo.join(".git")).expect("symlink repo/.git");
    fs::create_dir_all(repo.join(".engram")).expect("mkdir .engram");
    fs::write(repo.join(".engram/no-egress"), "").expect("write sentinel");

    // Run real `git -C repo worktree add -b test <wt>`
    let add_wt = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["worktree", "add", "-q", "-b", "test"])
        .arg(&wt)
        .status()
        .expect("git worktree add");
    assert!(add_wt.success(), "git worktree add failed");

    // Without core.worktree in external/gitdata/config, myelum MUST fail closed (indeterminate).
    let doc_indet = run_myelum(&wt, &data_dir, &["doctor", "--json"]);
    assert!(
        doc_indet.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&doc_indet.stderr)
    );
    let indet_json = parse_stdout_json(&doc_indet);
    assert_eq!(indet_json["egress"]["sentinel"]["status"], "indeterminate");
    assert_eq!(indet_json["egress"]["sentinel"]["blocked"], true);
    assert_eq!(indet_json["config"]["offline"], true);

    // Setting core.worktree = <repo> in external/gitdata/config resolves repo/.engram/no-egress.
    let set_wt = Command::new("git")
        .arg("--git-dir")
        .arg(&gitdata)
        .args(["config", "core.worktree"])
        .arg(&repo)
        .status()
        .expect("git config core.worktree");
    assert!(set_wt.success(), "git config core.worktree failed");

    let doc_blocked = run_myelum(&wt, &data_dir, &["doctor", "--json"]);
    assert!(
        doc_blocked.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&doc_blocked.stderr)
    );
    let blocked_json = parse_stdout_json(&doc_blocked);
    assert_eq!(blocked_json["egress"]["sentinel"]["status"], "blocked");
    assert_eq!(blocked_json["egress"]["sentinel"]["blocked"], true);
    assert_eq!(blocked_json["config"]["offline"], true);
}

#[cfg(not(feature = "reflex"))]
#[test]
fn airgapped_build_blocks_lens_http_and_compat_http_probe() {
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(tmp.path().join(".git")).expect("mkdir .git");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local_addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (hits_srv, stop_srv) = (Arc::clone(&hits), Arc::clone(&stop));
    let srv = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok(_) => {
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let url = format!("http://127.0.0.1:{port}/");
    for args in [
        vec!["lens", "http", "--loopback", &url],
        vec![
            "lens",
            "--timeout-ms",
            "1000",
            "http-probe",
            "--loopback",
            &url,
        ],
    ] {
        let out = run_myelum(tmp.path(), &data_dir, &args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "air-gapped build must reject {args:?}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[cfg(unix)]
    {
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).expect("mkdir bin");
        let compat = bin_dir.join("engram-lens");
        std::os::unix::fs::symlink(myelum_bin(), &compat).expect("symlink engram-lens");
        let out = Command::new(&compat)
            .current_dir(tmp.path())
            .args(["http-probe", "--loopback", &url])
            .env("HOME", &data_dir)
            .env("ENGRAM_DATA_DIR", &data_dir)
            .env_remove("MYELUM_OFFLINE")
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .output()
            .expect("run compat engram-lens");
        assert_eq!(out.status.code(), Some(2));
    }

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "air-gapped --no-default-features build MUST NOT dial network via lens http-probe"
    );
}

#[test]
fn preflight_rejects_removed_tier_role_and_context_flags() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(&repo).expect("mkdir repo");
    init_git_repo(&repo);
    assert!(
        run_myelum(&repo, &data_dir, &["admin", "init"])
            .status
            .success()
    );

    for bad_flag in [
        &["--offline", "preflight", "--tier", "low"][..],
        &["--offline", "preflight", "--role", "api-builder"][..],
        &["--offline", "preflight", "--context", "plan"][..],
    ] {
        let out = run_myelum(&repo, &data_dir, bad_flag);
        assert!(
            !out.status.success(),
            "preflight must reject removed flag {bad_flag:?}, but exited 0: stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("unexpected argument"),
            "expected clap unexpected argument error for {bad_flag:?}, got stderr={stderr}"
        );
    }
}

#[cfg(feature = "reflex")]
#[test]
fn unified_offline_reflex_rerank_local_works_under_offline_and_no_egress_with_cache() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let data_dir = make_data_dir(&tmp);
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(repo.join(".engram")).expect("mkdir .engram");
    init_git_repo(&repo);
    fs::write(repo.join(".engram/no-egress"), "").expect("write no-egress");

    let boot_path = repo.join("boot.json");
    let boot = serde_json::json!({
        "v": 1,
        "ok": true,
        "data": {
            "snapshot": "snap-unified-local-1",
            "hot": [
                {"id": "INV-1", "kind": "invariant", "pinned": true, "heat": 1000, "text": "Keep gate green."},
                {"id": "DEC-hit", "kind": "decision", "heat": 400, "path": "src/lib.rs", "text": "Fix alpha helper in src/lib.rs."},
                {"id": "DEC-noise-1", "kind": "decision", "heat": 900, "text": "Footer color token."},
                {"id": "DEC-noise-2", "kind": "decision", "heat": 850, "text": "Sidebar icon spacing."}
            ],
            "ready": []
        },
        "truncated": false
    });
    fs::write(&boot_path, boot.to_string()).expect("write boot");

    let run_local = |extra: &[&str]| {
        let mut cmd = Command::new(myelum_bin());
        cmd.current_dir(&repo)
            .env("ENGRAM_DATA_DIR", &data_dir)
            .env("HOME", &data_dir)
            .env("XDG_STATE_HOME", &state_dir)
            .env("DECIDE_OFFLINE", "1")
            .args([
                "--offline",
                "reflex",
                "rerank-engram",
                "--local",
                "--boot-json",
                boot_path.to_str().expect("utf8"),
                "--task",
                "Fix alpha helper in src/lib.rs",
                "--top-k",
                "1",
                "--compact",
            ])
            .args(extra)
            .stdin(Stdio::null());
        cmd.output().expect("spawn myelum reflex --local")
    };

    let cold = run_local(&[]);
    assert!(
        cold.status.success(),
        "cold failed: stderr={}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let cold_json = parse_stdout_json(&cold);
    assert_eq!(cold_json["ok"], true);
    assert_eq!(cold_json["stats"]["offline"], true);
    assert_eq!(cold_json["stats"]["fallback_used"], false);
    assert!(cold_json["stats"].get("error").is_none());
    assert_eq!(cold_json["stats"]["model"], "offline-bm25-struct");
    assert_eq!(cold_json["stats"]["dropped"], 2);
    assert!(cold_json["stats"].get("cache_hit").is_none());

    let warm = run_local(&[]);
    assert!(warm.status.success());
    let warm_json = parse_stdout_json(&warm);
    #[cfg(unix)]
    assert_eq!(warm_json["stats"]["cache_hit"], true);
    #[cfg(not(unix))]
    assert!(warm_json["stats"].get("cache_hit").is_none());
    assert_eq!(warm_json["packet"], cold_json["packet"]);

    let skipped = run_local(&["--min-candidates", "5"]);
    assert!(skipped.status.success());
    let sk_json = parse_stdout_json(&skipped);
    assert_eq!(sk_json["ok"], true);
    assert_eq!(sk_json["stats"]["dropped"], 0);
    assert_eq!(sk_json["stats"]["fallback_used"], false);
}
