//! M19 CLI compatibility tests: unified `myelum init` (ledger + L2 index), silent `argv[0]`
//! multi-call compatibility across all 7 executable names, clean primary help text, trust/egress
//! parity on legacy aliases, and clean offline `decide` behavior.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests may panic on failure"
)]

use std::fs;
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

fn run_bin(bin: &Path, cwd: &Path, data_dir: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .current_dir(cwd)
        .args(args)
        .env("ENGRAM_DATA_DIR", data_dir)
        .env("HOME", data_dir)
        .stdin(Stdio::null());
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.output().expect("spawn binary")
}

fn git_cmd(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .current_dir(dir)
        .args(args)
        .status()
        .expect("spawn git");
    assert!(status.success(), "git {args:?} failed");
}

fn parse_json(bytes: &[u8], label: &str) -> Value {
    let text = String::from_utf8_lossy(bytes);
    serde_json::from_str(&text)
        .unwrap_or_else(|err| panic!("expected valid JSON on {label} ({err}): {text:?}"))
}

fn init_rust_git_repo(dir: &Path) {
    fs::create_dir_all(dir.join("src")).expect("mkdir src");
    git_cmd(dir, &["init", "-q", "-b", "main"]);
    git_cmd(dir, &["config", "user.name", "trykA123"]);
    git_cmd(
        dir,
        &[
            "config",
            "user.email",
            "35038870+trykA123@users.noreply.github.com",
        ],
    );
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        dir.join("src/lib.rs"),
        "pub fn compute(x: i32) -> i32 {\n    x + 1\n}\n",
    )
    .expect("write lib.rs");
    fs::write(
        dir.join("src/caller.rs"),
        "use crate::compute;\n\npub fn run_demo(x: i32) -> i32 {\n    compute(x) * 3\n}\n",
    )
    .expect("write caller.rs");
    git_cmd(dir, &["add", "."]);
    git_cmd(dir, &["commit", "-q", "-m", "initial"]);
}

#[test]
fn m19_unified_init_registers_ledger_and_builds_l2_index_in_one_command() {
    let tmp = TempDir::new().expect("tempdir");
    let data = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    init_rust_git_repo(&repo);

    // One-shot `myelum init` from repo cwd initializes ledger AND indexes L2 in one call.
    let init = run_bin(&myelum_bin(), &repo, &data, &["init"]);
    assert!(
        init.status.success(),
        "myelum init failed: stdout={} stderr={}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );
    let env = parse_json(&init.stdout, "myelum init stdout");
    assert_eq!(env["v"], 1);
    assert_eq!(env["ok"], true);
    assert_eq!(env["data"]["created"], true);
    assert!(
        env["data"]["projectId"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        env["data"]["rootId"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        env["data"]["index"]["indexedFiles"]
            .as_u64()
            .is_some_and(|n| n >= 2),
        "expected >= 2 indexed files from one-shot init: {env}"
    );

    // Impact --blast works immediately with zero extra `index --all` step!
    let impact = run_bin(
        &myelum_bin(),
        &repo,
        &data,
        &["impact", "--blast", "src/lib.rs"],
    );
    assert!(impact.status.success());
    let imp_env = parse_json(&impact.stdout, "impact stdout");
    assert_eq!(imp_env["ok"], true);
    assert!(
        imp_env.to_string().contains("src/caller.rs"),
        "expected caller.rs from L2 index created by myelum init: {imp_env}"
    );

    // Re-running `myelum init --index` is idempotent.
    let init_again = run_bin(&myelum_bin(), &repo, &data, &["init", "--index"]);
    assert!(init_again.status.success());
    let again_env = parse_json(&init_again.stdout, "second init stdout");
    assert_eq!(again_env["ok"], true);
    assert_eq!(again_env["data"]["created"], false);
    assert!(
        again_env["data"]["index"]["indexedFiles"]
            .as_u64()
            .is_some_and(|n| n >= 2)
    );

    // `--root` and `--no-index` register ledger only on a second repo.
    let repo2 = tmp.path().join("repo-noindex");
    init_rust_git_repo(&repo2);
    let no_idx = run_bin(
        &myelum_bin(),
        tmp.path(),
        &data,
        &["init", "--root", &repo2.to_string_lossy(), "--no-index"],
    );
    assert!(no_idx.status.success());
    let no_idx_env = parse_json(&no_idx.stdout, "no-index init stdout");
    assert_eq!(no_idx_env["ok"], true);
    assert_eq!(no_idx_env["data"]["created"], true);
    assert!(no_idx_env["data"].get("index").is_none(), "{no_idx_env}");

    // Docs/Dart-only repo still succeeds (exit 0) with diagnostic metadata.
    let dart_repo = tmp.path().join("dart-only");
    fs::create_dir_all(&dart_repo).expect("mkdir dart_repo");
    fs::write(dart_repo.join("main.dart"), "void main() {}\n").expect("write main.dart");
    let dart_init = run_bin(
        &myelum_bin(),
        tmp.path(),
        &data,
        &["init", "--root", &dart_repo.to_string_lossy()],
    );
    assert!(dart_init.status.success(), "{dart_init:?}");
    let dart_env = parse_json(&dart_init.stdout, "dart init stdout");
    assert_eq!(dart_env["ok"], true);
    assert_eq!(dart_env["data"]["index"]["indexedFiles"], 0);
    assert_eq!(dart_env["data"]["index"]["unsupportedLanguages"]["dart"], 1);

    // `--auto` delegates to auto-init eligibility checks cleanly.
    let auto = run_bin(
        &myelum_bin(),
        tmp.path(),
        &data,
        &["init", "--auto", "--root", &repo2.to_string_lossy()],
    );
    assert!(auto.status.success());
    let auto_env = parse_json(&auto.stdout, "auto init stdout");
    assert_eq!(auto_env["ok"], true);
    assert_eq!(auto_env["data"]["auto"], true);

    // Hidden `myelum memory admin init` and `myelum memory admin index --all` still work.
    let repo3 = tmp.path().join("repo-legacy-admin");
    init_rust_git_repo(&repo3);
    let legacy_init = run_bin(&myelum_bin(), &repo3, &data, &["memory", "admin", "init"]);
    assert!(legacy_init.status.success());
    assert_eq!(
        parse_json(&legacy_init.stdout, "memory admin init")["ok"],
        true
    );
    let legacy_idx = run_bin(
        &myelum_bin(),
        &repo3,
        &data,
        &["memory", "admin", "index", "--all"],
    );
    assert!(legacy_idx.status.success());
    assert_eq!(
        parse_json(&legacy_idx.stdout, "memory admin index")["ok"],
        true
    );
}

#[test]
fn m19_help_text_presents_myelum_as_primary_without_symlink_instructions() {
    let tmp = TempDir::new().expect("tempdir");
    let data = make_data_dir(&tmp);

    let help = run_bin(&myelum_bin(), tmp.path(), &data, &["--help"]);
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    for item in ["brief", "gather", "verify", "memory", "init", "--help-all"] {
        assert!(
            text.contains(item),
            "compact help must mention {item}: {text}"
        );
    }
    assert!(
        !text.contains("Symlinking"),
        "help must not instruct users to create legacy symlinks: {text}"
    );
    assert!(
        !text.contains("MULTI-CALL COMPATIBILITY"),
        "help must not advertise symlink instructions: {text}"
    );

    let help_all = run_bin(&myelum_bin(), tmp.path(), &data, &["--help-all"]);
    assert!(help_all.status.success());
    let all_text = String::from_utf8_lossy(&help_all.stdout);
    assert!(all_text.contains("MEMORY COMMANDS"), "{all_text}");
    assert!(all_text.contains("LENS COMMANDS"), "{all_text}");
    assert!(
        !all_text.contains("Symlinking"),
        "help-all must not instruct users to create legacy symlinks: {all_text}"
    );
    assert!(
        !all_text.contains("MULTI-CALL COMPATIBILITY"),
        "help-all must not advertise symlink instructions: {all_text}"
    );

    // `myelum init --help` works even in a directory with an untrusted project myelum.toml.
    let untrusted = tmp.path().join("untrusted");
    fs::create_dir_all(&untrusted).expect("mkdir untrusted");
    fs::write(
        untrusted.join("myelum.toml"),
        "[reflex]\nenabled = true\nprovider = \"openai_compat\"\n",
    )
    .expect("write untrusted toml");
    let init_help = run_bin(&myelum_bin(), &untrusted, &data, &["init", "--help"]);
    assert!(init_help.status.success());
    let init_help_text = String::from_utf8_lossy(&init_help.stdout);
    assert!(init_help_text.contains("--no-index"), "{init_help_text}");
    assert!(init_help_text.contains("--root"), "{init_help_text}");
}

#[cfg(unix)]
#[test]
fn m19_multicall_all_seven_names_silent_and_policy_consistent() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let data = make_data_dir(&tmp);
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).expect("mkdir bin");
    let repo = tmp.path().join("repo");
    init_rust_git_repo(&repo);

    let target = myelum_bin();
    for name in [
        "myelum",
        "myelum.exe",
        "engram",
        "engram.exe",
        "engram-lens",
        "decide",
        "myelum-offline",
    ] {
        symlink(&target, bin_dir.join(name)).expect("create symlink");
    }

    // 1) myelum and myelum.exe run unified init cleanly with valid JSON and zero warnings
    let out_m = run_bin(&bin_dir.join("myelum"), &repo, &data, &["init"]);
    assert!(out_m.status.success());
    let env_m = parse_json(&out_m.stdout, "myelum init");
    assert_eq!(env_m["ok"], true);
    assert!(
        out_m.stderr.is_empty(),
        "unexpected stderr: {:?}",
        String::from_utf8_lossy(&out_m.stderr)
    );

    let out_mexe = run_bin(&bin_dir.join("myelum.exe"), &repo, &data, &["boot"]);
    assert!(out_mexe.status.success());
    let env_mexe = parse_json(&out_mexe.stdout, "myelum.exe boot");
    assert_eq!(env_mexe["v"], 1);
    assert_eq!(env_mexe["ok"], true);

    // 2) myelum-offline follows unified router cleanly
    let out_off = run_bin(&bin_dir.join("myelum-offline"), &repo, &data, &["boot"]);
    assert!(out_off.status.success());
    let env_off = parse_json(&out_off.stdout, "myelum-offline boot");
    assert_eq!(env_off["v"], 1);
    assert_eq!(env_off["ok"], true);

    // 3) engram and engram.exe remain silent and emit exact parseable v1 envelopes
    for name in ["engram", "engram.exe"] {
        let out = run_bin(&bin_dir.join(name), &repo, &data, &["--read-only", "boot"]);
        assert!(out.status.success(), "{name} boot failed");
        let env = parse_json(&out.stdout, name);
        assert_eq!(env["v"], 1);
        assert_eq!(env["ok"], true);
        assert!(
            out.stderr.is_empty(),
            "{name} emitted unsolicited stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4) engram-lens stays silent and parses cleanly
    let out_lens = run_bin(
        &bin_dir.join("engram-lens"),
        &repo,
        &data,
        &["read", "src/lib.rs", "--from", "1", "--to", "2"],
    );
    assert!(out_lens.status.success());
    assert!(String::from_utf8_lossy(&out_lens.stdout).contains("pub fn compute"));
    assert!(out_lens.stderr.is_empty());

    // 5) decide: clean offline rerank when reflex compiled; clean fail-closed error when air-gapped
    let boot_file = tmp.path().join("boot.json");
    fs::write(
        &boot_file,
        r#"{"v":1,"ok":true,"data":{"hot":[{"id":"DEC-1","kind":"decision","text":"compat check"}]},"truncated":false}"#,
    )
    .expect("write boot.json");
    let out_decide = run_bin(
        &bin_dir.join("decide"),
        tmp.path(),
        &data,
        &[
            "rerank-engram",
            "--offline",
            "--boot-json",
            "boot.json",
            "--task",
            "compat check",
        ],
    );
    #[cfg(feature = "reflex")]
    {
        assert!(out_decide.status.success());
        let env_d = parse_json(&out_decide.stdout, "decide stdout");
        assert_eq!(env_d["ok"], true);
        assert_eq!(env_d["stats"]["offline"], true);
    }
    #[cfg(not(feature = "reflex"))]
    {
        assert!(!out_decide.status.success());
        assert!(
            out_decide.stdout.is_empty(),
            "offline decide must not leak warnings to stdout: {}",
            String::from_utf8_lossy(&out_decide.stdout)
        );
        let err_d = parse_json(&out_decide.stderr, "offline decide stderr");
        assert_eq!(err_d["ok"], false);
    }

    // 6) Legacy aliases honor the exact same untrusted myelum.toml trust gate
    let untrusted = tmp.path().join("untrusted-compat");
    fs::create_dir_all(&untrusted).expect("mkdir untrusted-compat");
    fs::write(
        untrusted.join("myelum.toml"),
        "[reflex]\nenabled = true\nprovider = \"openai_compat\"\n",
    )
    .expect("write untrusted toml");
    for (name, args) in [
        ("engram", vec!["status"]),
        ("engram.exe", vec!["status"]),
        ("engram-lens", vec!["read", "myelum.toml"]),
        (
            "decide",
            vec![
                "rerank-engram",
                "--offline",
                "--boot-json",
                "boot.json",
                "--task",
                "x",
            ],
        ),
    ] {
        let out = run_bin(&bin_dir.join(name), &untrusted, &data, &args);
        assert!(
            !out.status.success(),
            "untrusted myelum.toml must block {name} compat entrypoint"
        );
        assert!(
            out.stdout.is_empty(),
            "{name} error must not write to stdout"
        );
        let err_env = parse_json(&out.stderr, name);
        assert_eq!(err_env["ok"], false);
    }
}
