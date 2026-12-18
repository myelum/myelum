#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests may panic on assertion failure"
)]
//! End-to-end tests for the universal project-agnostic Myelum <-> Evalkit v0.1.0 bridge.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use tempfile::TempDir;

fn myelum_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_myelum"))
}

fn evalkit_bin() -> PathBuf {
    if let Some(explicit) = std::env::var_os("EVALKIT_BIN") {
        return PathBuf::from(explicit);
    }
    let home = std::env::var_os("HOME").expect("HOME set");
    PathBuf::from(home).join(".local/bin/evalkit")
}

fn make_data_dir(tmp: &TempDir) -> PathBuf {
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).expect("mkdir data");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }
    data
}

fn run_myelum(cwd: &Path, data: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(myelum_bin());
    cmd.current_dir(cwd)
        .args(args)
        .env("ENGRAM_DATA_DIR", data)
        .env("HOME", data)
        .env("XDG_STATE_HOME", data.join("state"))
        .env("XDG_CACHE_HOME", data.join("cache"))
        .env("DECIDE_OFFLINE", "1")
        .env("DECIDE_NO_PAID_FALLBACK", "1")
        .env("EVALKIT_BIN", evalkit_bin())
        .env_remove("OPENROUTER_API_KEY")
        .env_remove("GEMINI_API_KEY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run myelum")
}

fn init_git(repo: &Path) {
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.name", "trykA123"]);
    git(&[
        "config",
        "user.email",
        "35038870+trykA123@users.noreply.github.com",
    ]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "initial"]);
}

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes)
        .unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", String::from_utf8_lossy(bytes)))
}

fn assert_evalkit_parses(repo: &Path) {
    let script = "import importlib.util, sys\nfrom pathlib import Path\nif importlib.util.find_spec('evalkit') is None:\n    sys.exit(0)\nfrom evalkit.config import parse_config_text\np = Path(sys.argv[1]) / 'eval.toml'\ncfg = parse_config_text(p.read_text(encoding='utf-8'), default_project='x')\nprint(cfg.project)\n";
    let mut cmd = Command::new("python3");
    cmd.args(["-c", script, repo.to_str().expect("utf8 path")]);
    if let Some(evalkit_src) = std::env::var("EVALKIT_SRC")
        .ok()
        .filter(|p| Path::new(p).is_dir())
    {
        cmd.env("PYTHONPATH", evalkit_src);
    }
    let out = cmd.output().expect("python3 parse_config_text");
    assert!(
        out.status.success(),
        "evalkit parse_config_text failed: stderr={}\ntoml={}",
        String::from_utf8_lossy(&out.stderr),
        fs::read_to_string(repo.join("eval.toml")).unwrap_or_default()
    );
}

#[test]
fn eval_init_and_release_gate_rust_systems_repo_and_record() {
    let tmp = TempDir::new().expect("tempdir");
    let data = make_data_dir(&tmp);
    let repo = tmp.path().join("sys-repo");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"sample_sys\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("Cargo.toml");
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn query() -> &'static str {\n    \"SELECT id FROM items ORDER BY id LIMIT 10\"\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn ok() { assert!(!query().is_empty()); }\n}\n",
    )
    .expect("src/lib.rs");
    init_git(&repo);

    let root_s = repo.to_str().expect("utf8");
    let init_out = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "verify",
            "--eval-init",
            "--root",
            root_s,
            "--json",
        ],
        &[],
    );
    assert!(
        init_out.status.success(),
        "eval-init failed: stderr={}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json = parse_json(&init_out.stdout);
    assert_eq!(init_json["project"], "sample_sys");
    assert_eq!(
        init_json["packs"],
        serde_json::json!(["universal", "systems"])
    );
    assert_eq!(init_json["written"], true);
    assert_evalkit_parses(&repo);

    // Re-running without --force exits 2; --dry-run exits 0 without changing file.
    let dup = run_myelum(
        &repo,
        &data,
        &["--offline", "verify", "--eval-init", "--root", root_s],
        &[],
    );
    assert_eq!(dup.status.code(), Some(2));
    let dry = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "verify",
            "--eval-init",
            "--dry-run",
            "--root",
            root_s,
            "--json",
        ],
        &[],
    );
    assert!(dry.status.success());
    assert_eq!(parse_json(&dry.stdout)["written"], false);

    // Initialize Engram so `--record` persists the verified release report digest.
    let engram_init = run_myelum(&repo, &data, &["init", "--root", root_s], &[]);
    assert!(
        engram_init.status.success(),
        "engram init failed: {}",
        String::from_utf8_lossy(&engram_init.stderr)
    );

    let rel_out = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "verify",
            "--eval-release",
            "--record",
            "--root",
            root_s,
            "--json",
        ],
        &[],
    );
    assert!(
        rel_out.status.success(),
        "eval-release failed: stdout={}\nstderr={}\ntoml={}",
        String::from_utf8_lossy(&rel_out.stdout),
        String::from_utf8_lossy(&rel_out.stderr),
        fs::read_to_string(repo.join("eval.toml")).unwrap_or_default()
    );
    let report = parse_json(&rel_out.stdout);
    assert_eq!(report["verdict"], "GO", "{report}");
    assert_eq!(report["sabotage_verified"], true, "{report}");
    assert_eq!(report["summary"]["unfalsifiable"], 0, "{report}");
    let sha = report["report_sha256"].as_str().expect("report_sha256");
    assert_eq!(sha.len(), 64);

    // Confirm the finding was persisted in the temporary Engram ledger.
    let search = run_myelum(
        &repo,
        &data,
        &["--offline", "memory", "status", "--root", root_s],
        &[],
    );
    assert!(search.status.success());
    let status_json = parse_json(&search.stdout);
    assert!(
        status_json["data"]["activeMemories"].as_u64().unwrap_or(0) >= 1,
        "expected recorded finding in Engram ledger: {status_json}"
    );
    let boot = run_myelum(
        &repo,
        &data,
        &["--offline", "memory", "boot", "--root", root_s],
        &[],
    );
    assert!(boot.status.success());
    let boot_text = String::from_utf8_lossy(&boot.stdout);
    let git_sha = report["git_sha"].as_str().expect("git_sha");
    assert!(
        boot_text.contains(sha) && boot_text.contains(git_sha),
        "expected recorded finding to bind report_sha256={sha} and git_sha={git_sha}: {boot_text}"
    );

    // Bounded shift-left invariant cards (`brief --cards --budget 600`).
    let cards = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "--tokenizer",
            "o200k_base",
            "brief",
            "--cards",
            "--root",
            root_s,
            "--budget",
            "600",
            "--json",
        ],
        &[],
    );
    assert!(
        cards.status.success(),
        "brief --cards failed: {}",
        String::from_utf8_lossy(&cards.stderr)
    );
    let cards_json = parse_json(&cards.stdout);
    assert_eq!(
        cards_json["packs"],
        serde_json::json!(["universal", "systems"])
    );
    assert!(
        cards_json["tokens"].as_u64().expect("tokens") <= 600,
        "{cards_json}"
    );
    assert!(!cards_json["cards"].as_str().unwrap_or("").is_empty());

    // Offline fallback card works even when evalkit binary is absent.
    let fb = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "brief",
            "--cards",
            "--root",
            root_s,
            "--budget",
            "600",
            "--json",
        ],
        &[("EVALKIT_BIN", "/nonexistent/evalkit-missing")],
    );
    assert!(fb.status.success());
    assert_eq!(parse_json(&fb.stdout)["fallback"], true);
}

#[test]
fn eval_init_and_release_gate_python_bench_repo() {
    let tmp = TempDir::new().expect("tempdir");
    let data = make_data_dir(&tmp);
    let repo = tmp.path().join("py-bench");
    fs::create_dir_all(repo.join("benchmarks")).expect("mkdir benchmarks");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    fs::write(
        repo.join("pyproject.toml"),
        "[project]\nname = \"sample_bench\"\nversion = \"0.1.0\"\n",
    )
    .expect("pyproject.toml");
    fs::write(
        repo.join("app.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n",
    )
    .expect("app.py");
    fs::write(
        repo.join("tests/test_app.py"),
        "import unittest\nfrom app import add\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(1, 2), 3)\n",
    )
    .expect("tests/test_app.py");
    fs::write(repo.join("benchmarks/data.bin"), b"bench-data").expect("data.bin");
    let data_sha = myelum_core::sha256_hex(b"bench-data");
    fs::write(
        repo.join("benchmarks/pins.json"),
        format!("{{\"files\":{{\"benchmarks/data.bin\":\"{data_sha}\"}}}}\n"),
    )
    .expect("pins.json");
    init_git(&repo);

    let root_s = repo.to_str().expect("utf8");
    let init_out = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "verify",
            "--eval-init",
            "--root",
            root_s,
            "--json",
        ],
        &[],
    );
    assert!(
        init_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json = parse_json(&init_out.stdout);
    assert_eq!(init_json["project"], "sample_bench");
    assert_eq!(
        init_json["packs"],
        serde_json::json!(["universal", "bench_hygiene"])
    );
    assert_evalkit_parses(&repo);

    let rel_out = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "verify",
            "--eval-release",
            "--root",
            root_s,
            "--json",
        ],
        &[],
    );
    assert!(
        rel_out.status.success(),
        "py-bench eval-release failed: stdout={}\nstderr={}\ntoml={}",
        String::from_utf8_lossy(&rel_out.stdout),
        String::from_utf8_lossy(&rel_out.stderr),
        fs::read_to_string(repo.join("eval.toml")).unwrap_or_default()
    );
    let report = parse_json(&rel_out.stdout);
    assert_eq!(report["verdict"], "GO", "{report}");
    assert_eq!(report["sabotage_verified"], true, "{report}");
    assert_eq!(report["summary"]["unfalsifiable"], 0, "{report}");
}

#[test]
fn tampered_report_duplicate_key_and_online_mode_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let data = make_data_dir(&tmp);
    let repo = tmp.path().join("mock-repo");
    fs::create_dir_all(&repo).expect("mkdir repo");

    let write_mock = |name: &str, json_body: &str| -> PathBuf {
        let p = tmp.path().join(name);
        let script = format!("#!/bin/sh\ncat <<'EOF'\n{json_body}\nEOF\nexit 0\n");
        fs::write(&p, script).expect("write mock");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        p
    };

    let base_body = r#"{"checks":[],"diff_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","git_sha":"0000000000000000000000000000000000000000","mode":"run","offline_mode":true,"offline_policy":{"env_active":true,"no_egress_sentinel":false,"requested":true,"runtime_guard_verified":false},"project":"demo","release_gate":true,"root_hash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","sabotage_verified":true,"schema_version":"eval_report.v1","summary":{"failed":0,"incomplete":0,"passed":0,"total":0,"unfalsifiable":0,"untested":0},"timestamp_utc":"2026-01-01T00:00:00Z","verdict":"GO"}"#;
    let good_sha = myelum_core::sha256_hex(base_body.as_bytes());
    let tampered = format!(
        "{},\"report_sha256\":\"{good_sha}\"}}",
        base_body
            .trim_end_matches('}')
            .replacen("\"demo\"", "\"demX\"", 1)
    );
    let mock_tampered = write_mock("mock-tampered.sh", &tampered);
    let out1 = run_myelum(
        &repo,
        &data,
        &["--offline", "verify", "--eval-release", "--json"],
        &[("EVALKIT_BIN", mock_tampered.to_str().unwrap())],
    );
    assert_eq!(out1.status.code(), Some(1), "tampered report must exit 1");
    assert!(
        String::from_utf8_lossy(&out1.stderr).contains("report_sha256 mismatch"),
        "stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );

    let dup_key = format!(
        "{},\"verdict\":\"FAIL\",\"report_sha256\":\"{good_sha}\"}}",
        base_body.trim_end_matches('}')
    );
    let mock_dup = write_mock("mock-dup.sh", &dup_key);
    let out2 = run_myelum(
        &repo,
        &data,
        &["--offline", "verify", "--eval", "--json"],
        &[("EVALKIT_BIN", mock_dup.to_str().unwrap())],
    );
    assert_eq!(out2.status.code(), Some(1), "duplicate key must exit 1");
    assert!(
        String::from_utf8_lossy(&out2.stderr).contains("duplicate JSON key"),
        "stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );

    let online_body = base_body.replacen("\"offline_mode\":true", "\"offline_mode\":false", 1);
    let online_sha = myelum_core::sha256_hex(online_body.as_bytes());
    let online_json = format!(
        "{},\"report_sha256\":\"{online_sha}\"}}",
        online_body.trim_end_matches('}')
    );
    let mock_online = write_mock("mock-online.sh", &online_json);
    let out3 = run_myelum(
        &repo,
        &data,
        &["--offline", "verify", "--eval", "--json"],
        &[("EVALKIT_BIN", mock_online.to_str().unwrap())],
    );
    assert_eq!(out3.status.code(), Some(1), "online report must exit 1");
    assert!(
        String::from_utf8_lossy(&out3.stderr).contains("offline_mode"),
        "stderr={}",
        String::from_utf8_lossy(&out3.stderr)
    );
}

#[cfg(unix)]
#[test]
fn eval_init_refuses_symlink_eval_toml_even_with_force() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let data = make_data_dir(&tmp);
    let repo = tmp.path().join("sym-repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    let outside = tmp.path().join("outside-secret.txt");
    fs::write(&outside, "DO_NOT_OVERWRITE").expect("write outside");
    symlink(&outside, repo.join("eval.toml")).expect("symlink eval.toml");

    let out = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "verify",
            "--eval-init",
            "--force",
            "--root",
            repo.to_str().expect("utf8"),
        ],
        &[],
    );
    assert!(
        !out.status.success(),
        "eval-init --force must refuse symlink eval.toml: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(&outside).expect("read outside"),
        "DO_NOT_OVERWRITE",
        "symlink target outside repo must stay untouched"
    );
    assert!(
        fs::symlink_metadata(repo.join("eval.toml"))
            .expect("lstat eval.toml")
            .file_type()
            .is_symlink(),
        "eval.toml symlink must not be replaced"
    );
}

#[cfg(unix)]
#[test]
fn eval_check_bounds_grandchild_holding_stdout_open() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().expect("tempdir");
    let data = make_data_dir(&tmp);
    let repo = tmp.path().join("grandchild-repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    let pid_file = tmp.path().join("grandchild.pid");

    let base_body = r#"{"checks":[],"diff_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","git_sha":"0000000000000000000000000000000000000000","mode":"check","offline_mode":true,"offline_policy":{"env_active":true,"no_egress_sentinel":false,"requested":true,"runtime_guard_verified":false},"project":"demo","release_gate":false,"root_hash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","sabotage_verified":true,"schema_version":"eval_report.v1","summary":{"failed":0,"incomplete":0,"passed":0,"total":0,"unfalsifiable":0,"untested":0},"timestamp_utc":"2026-01-01T00:00:00Z","verdict":"GO"}"#;
    let good_sha = myelum_core::sha256_hex(base_body.as_bytes());
    let valid_json = format!(
        "{},\"report_sha256\":\"{good_sha}\"}}",
        base_body.trim_end_matches('}')
    );

    let mock = tmp.path().join("mock-grandchild.sh");
    let script = format!(
        "#!/bin/sh\nsleep 6 &\necho $! > \"{}\"\ncat <<'EOF'\n{valid_json}\nEOF\nexit 0\n",
        pid_file.display()
    );
    fs::write(&mock, script).expect("write mock");
    fs::set_permissions(&mock, fs::Permissions::from_mode(0o755)).expect("chmod");

    let start = Instant::now();
    let out = run_myelum(
        &repo,
        &data,
        &["--offline", "verify", "--eval", "--json"],
        &[("EVALKIT_BIN", mock.to_str().expect("utf8"))],
    );
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "myelum must not hang waiting on grandchild holding stdout open (took {elapsed:?}): stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "valid output before grandchild cleanup should succeed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn eval_check_and_release_accept_relative_root_without_double_resolution() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let data = make_data_dir(&tmp);
    let repo = tmp.path().join("project");
    fs::create_dir_all(&repo).expect("mkdir project");

    let base_body = r#"{"checks":[],"diff_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","git_sha":"0000000000000000000000000000000000000000","mode":"run","offline_mode":true,"offline_policy":{"env_active":true,"no_egress_sentinel":false,"requested":true,"runtime_guard_verified":false},"project":"demo","release_gate":true,"root_hash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","sabotage_verified":true,"schema_version":"eval_report.v1","summary":{"failed":0,"incomplete":0,"passed":0,"total":0,"unfalsifiable":0,"untested":0},"timestamp_utc":"2026-01-01T00:00:00Z","verdict":"GO"}"#;
    let good_sha = myelum_core::sha256_hex(base_body.as_bytes());
    let valid_json = format!(
        "{},\"report_sha256\":\"{good_sha}\"}}",
        base_body.trim_end_matches('}')
    );

    let mock = tmp.path().join("mock-rel-root.sh");
    let script = format!(
        "#!/bin/sh\nroot_arg=\"$2\"\nif [ ! -d \"$root_arg\" ]; then\n  echo \"missing root arg: $root_arg from cwd=$(pwd)\" >&2\n  exit 2\nfi\narg_abs=$(cd \"$root_arg\" && pwd)\ncwd_abs=$(pwd)\nif [ \"$arg_abs\" != \"$cwd_abs\" ]; then\n  echo \"root mismatch: arg=$arg_abs cwd=$cwd_abs\" >&2\n  exit 2\nfi\ncat <<'EOF'\n{valid_json}\nEOF\nexit 0\n"
    );
    fs::write(&mock, script).expect("write mock");
    fs::set_permissions(&mock, fs::Permissions::from_mode(0o755)).expect("chmod");

    for flag in ["--eval", "--eval-release"] {
        let out = run_myelum(
            tmp.path(),
            &data,
            &["--offline", "verify", flag, "--root", "project", "--json"],
            &[("EVALKIT_BIN", mock.to_str().expect("utf8"))],
        );
        assert!(
            out.status.success(),
            "relative --root project failed for {flag}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn eval_init_and_cards_report_incomplete_when_directory_exceeds_entry_cap() {
    let tmp = TempDir::new().expect("tempdir");
    let data = make_data_dir(&tmp);
    let repo = tmp.path().join("huge-repo");
    fs::create_dir_all(&repo).expect("mkdir huge-repo");
    for i in 0..2_200 {
        fs::write(repo.join(format!("f_{i:04}.txt")), "x").expect("write file");
    }

    let root_s = repo.to_str().expect("utf8");
    let init_out = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "verify",
            "--eval-init",
            "--dry-run",
            "--root",
            root_s,
            "--json",
        ],
        &[],
    );
    assert!(
        init_out.status.success(),
        "eval-init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json = parse_json(&init_out.stdout);
    assert_eq!(
        init_json["detection_incomplete"], true,
        "expected detection_incomplete=true: {init_json}"
    );

    let cards_out = run_myelum(
        &repo,
        &data,
        &[
            "--offline",
            "brief",
            "--cards",
            "--root",
            root_s,
            "--budget",
            "600",
            "--json",
        ],
        &[("EVALKIT_BIN", "/nonexistent/evalkit-missing")],
    );
    assert!(
        cards_out.status.success(),
        "brief --cards failed: {}",
        String::from_utf8_lossy(&cards_out.stderr)
    );
    let cards_json = parse_json(&cards_out.stdout);
    assert_eq!(
        cards_json["detection_incomplete"], true,
        "expected detection_incomplete=true in brief --cards: {cards_json}"
    );
}
