#![allow(clippy::expect_used, reason = "isolated CLI fixtures")]
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use tempfile::TempDir;

fn fixture() -> TempDir {
    let dir = TempDir::new().expect("private temporary root");
    let r = dir.path();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(r, fs::Permissions::from_mode(0o700)).expect("mode");
    }
    fs::write(r.join("a.py"),"def join_alpha(x):\n    a = wrap_thing(x)\n    return wrap_thing(a)\n\ndef wrap_thing(x):\n    return str(x)\n").expect("a");
    fs::write(r.join("b.py"),"def join_beta(x):\n    value = str(x)\n    if len(value) > 10:\n        value = value.strip()\n    return value.upper() + value.lower()\n").expect("b");
    dir
}

fn cli(r: &Path, on: bool, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_myelum"))
        .current_dir(r)
        .env("HOME", r)
        .env("XDG_RUNTIME_DIR", r)
        .env("XDG_STATE_HOME", r.join("state"))
        .env_remove("MYELUM_READ_SESSION")
        .env("MYELUM_ACCELERATE", if on { "1" } else { "0" })
        .arg("--offline")
        .args(args)
        .output()
        .expect("cli")
}

fn stats(o: &Output) -> Value {
    assert!(o.status.success(), "{:?}", o.status);
    serde_json::from_slice(&o.stderr).expect("stats")
}

#[cfg(unix)]
#[test]
fn warm_cross_process_reuse_rechecks_same_length_edits_and_session_scope() {
    let dir = fixture();
    let r = dir.path();
    // Darwin's long default TMPDIR may prevent AF_UNIX bind; fallback is tested separately.
    if r.canonicalize().expect("abs").as_os_str().len() > 49 {
        return;
    }
    let read = |s: &str| {
        cli(
            r,
            true,
            &[
                "gather",
                "--session",
                s,
                "--stats",
                "a.py:join_alpha",
                "b.py:join_beta",
            ],
        )
    };
    let cold = read("first");
    let s = stats(&cold);
    assert_eq!(s["compute"]["worker"], true);
    assert_eq!(s["compute"]["parses"], 2);
    let warm = read("second");
    assert_eq!(stats(&warm)["compute"]["index_hits"], 2);
    assert_eq!(cold.stdout, warm.stdout);
    assert_eq!(stats(&read("second"))["sent_lines"], 0);
    let src = fs::read_to_string(r.join("a.py")).expect("read");
    fs::write(r.join("a.py"), src.replace("wrap_thing", "wrap_other")).expect("edit");
    let after = read("third");
    let s = stats(&after);
    assert_eq!(s["compute"]["index_hits"], 1);
    assert_eq!(s["compute"]["parses"], 1);
    assert!(String::from_utf8_lossy(&after.stdout).contains("wrap_other"));
    let bypass = cli(
        r,
        true,
        &["gather", "--stats", "--no-cache", "a.py:join_alpha"],
    );
    assert_eq!(stats(&bypass)["compute"]["index_hits"], 0);
    assert_eq!(stats(&bypass)["compute"]["parses"], 1);
    fs::rename(r.join("a.py"), r.join("c.py")).expect("move");
    assert!(!read("first").status.success());
}

#[test]
fn prediction_is_bounded_unique_and_optional() {
    let dir = fixture();
    let r = dir.path();
    let read = |predict: bool| {
        let mut args = vec![
            "brief",
            "--policy",
            "auto",
            "--stats",
            "join_alpha",
            "join_beta",
        ];
        if predict {
            args.push("--predict");
        }
        cli(r, false, &args)
    };
    let before = read(false);
    let after = read(true);
    let n = stats(&before)["emitted_tokens"].as_u64().expect("tokens");
    let m = stats(&after)["emitted_tokens"].as_u64().expect("tokens");
    assert_eq!(stats(&after)["reason"], "predicted_helper");
    assert!(m > n && m - n <= 96.min(n / 4));
    assert!(String::from_utf8_lossy(&after.stdout).contains("def wrap_thing"));
    let src = fs::read_to_string(r.join("a.py")).expect("read");
    for update in [
        src.replace("wrap_thing(a)", "str(a)"),
        src + "\ndef wrap_thing(y):\n    return y\n",
    ] {
        fs::write(r.join("a.py"), update).expect("edit");
        assert_eq!(read(false).stdout, read(true).stdout);
    }
    assert!(
        !cli(
            r,
            false,
            &["brief", "--predict", "--follow-up", "join_alpha"]
        )
        .status
        .success()
    );
}

#[cfg(unix)]
#[test]
fn public_runtime_dir_falls_back_to_local_compute() {
    use std::os::unix::fs::PermissionsExt;
    let dir = fixture();
    let r = dir.path();
    fs::set_permissions(r, fs::Permissions::from_mode(0o755)).expect("mode");
    let args = ["gather", "--no-cache", "--stats", "a.py:join_alpha"];
    let result = cli(r, true, &args);
    assert_eq!(stats(&result)["compute"]["worker"], false);
    assert_eq!(result.stdout, cli(r, false, &args).stdout);
    assert!(!r.join("myelum-v1").exists());
}

#[test]
fn verify_plans_related_tests_only_and_exposes_gaps() {
    let dir = fixture();
    let r = dir.path();
    let init = Command::new("git")
        .current_dir(r)
        .args(["init", "-q"])
        .status()
        .expect("git");
    assert!(init.success());
    fs::create_dir(r.join("tests")).expect("tests");
    for (name, body) in [
        (
            "tests/test_engine.py",
            "import unittest\nfrom a import join_alpha\n",
        ),
        (
            "tests/test_other.py",
            "import unittest\nfrom b import join_beta\n",
        ),
        ("Cargo.toml", "[package]\nname='sample'\nversion='1.0.0'\n"),
        ("tests/parser.rs", "#[test] fn checks() {}"),
        ("tests/parser/data.rs", ""),
        ("tests/helper/mod.rs", ""),
        ("tests/suite/main.rs", "#[test] fn checks() {}"),
        ("tests/suite/case.rs", ""),
        ("tests/feature.test.mjs", "import test from 'node:test';"),
        ("gradlew", ""),
        (
            "src/test/java/AlphaTest.java",
            "package sample;\nclass AlphaTest { @Test void check() {} }\n",
        ),
        (
            "src/test/java/BetaTest.java",
            "package sample;\nclass BetaTest { @Test void check() {} }\n",
        ),
        ("sample.go", "package sample\n"),
    ] {
        fs::create_dir_all(r.join(name).parent().expect("dir")).expect("mkdir");
        fs::write(r.join(name), body).expect("file");
    }
    let report = |path: &str| {
        let o = cli(r, false, &["verify", "--file", path, "--json"]);
        assert!(o.status.success());
        let v: Value = serde_json::from_slice(&o.stdout).expect("json");
        assert_eq!(v["outcome"], "plan");
        assert_eq!(v["noci"], "no_head");
        v["plan"].clone()
    };
    let py = report("a.py");
    assert_eq!(py["commands"].as_array().expect("commands").len(), 1);
    assert!(py.to_string().contains("test_engine.py"));
    for (name, runner) in [
        ("tests/parser.rs", "cargo"),
        ("tests/feature.test.mjs", "node"),
        ("sample.go", "go"),
        ("src/test/java/AlphaTest.java", "./gradlew"),
    ] {
        assert_eq!(report(name)["commands"][0][0], runner);
    }
    check_cargo_layout(report);
    let jvm = report("src/test/java/AlphaTest.java");
    let argv = jvm["commands"][0].as_array().expect("gradle");
    assert!(argv.iter().any(|arg| arg == "--rerun"));
    assert!(argv.iter().any(|arg| arg == "--tests"));
    check_group(r);
    assert_eq!(report("Cargo.toml")["uncovered"], 1);
    assert!(
        !cli(r, false, &["verify", "--file", "../escape"])
            .status
            .success()
    );
}

fn check_cargo_layout(report: impl Fn(&str) -> Value) {
    let helper = report("tests/helper/mod.rs");
    assert_eq!(helper["uncovered"], 1);
    assert_eq!(helper["commands"], serde_json::json!([]));
    for (name, target) in [
        ("tests/parser/data.rs", "parser"),
        ("tests/suite/case.rs", "suite"),
    ] {
        assert_eq!(
            report(name)["commands"][0].as_array().expect("args").last(),
            Some(&Value::from(target))
        );
    }
}

fn check_group(r: &Path) {
    let both = cli(
        r,
        false,
        &[
            "verify",
            "--file",
            "src/test/java/AlphaTest.java",
            "--file",
            "src/test/java/BetaTest.java",
            "--json",
        ],
    );
    let planned: Value = serde_json::from_slice(&both.stdout).expect("plan");
    let commands = planned["plan"]["commands"].as_array().expect("group");
    assert_eq!(commands.len(), 1);
    let args = commands[0].as_array().expect("args");
    assert_eq!(args.iter().filter(|v| *v == "--tests").count(), 2);
    assert_eq!(args.iter().filter(|v| *v == "--rerun").count(), 1);
    assert!(args.iter().any(|v| v == "sample.BetaTest"));
}

#[test]
fn verify_ignores_unrelated_test_families_but_keeps_inline_tests() {
    let dir = fixture();
    let r = dir.path();
    assert!(
        Command::new("git")
            .current_dir(r)
            .args(["init", "-q"])
            .status()
            .expect("git")
            .success()
    );
    fs::create_dir(r.join("src")).expect("src");
    fs::write(
        r.join("Cargo.toml"),
        "[package]\nname='sample'\nversion='1.0.0'\n",
    )
    .expect("manifest");
    fs::write(r.join("src/lib.rs"), "#[test] fn join_alpha() {}").expect("module");
    let plan = |file: &str| {
        let o = cli(r, false, &["verify", "--file", file, "--json"]);
        assert!(o.status.success());
        let v: Value = serde_json::from_slice(&o.stdout).expect("plan");
        v["plan"].clone()
    };
    let inline = plan("src/lib.rs");
    assert_eq!(inline["uncovered"], 0);
    assert!(inline.to_string().contains("--lib"));
    assert_eq!(plan("a.py")["uncovered"], 1);
    fs::write(
        r.join("test_helpers.py"),
        "import unittest\nfrom a import join_alpha\n",
    )
    .expect("test");
    assert_eq!(inline, plan("src/lib.rs"));
    assert_eq!(plan("a.py")["matches"], 1);
}

#[cfg(unix)]
#[test]
fn verify_uses_the_same_declarations_as_gather_and_local_fallback() {
    let dir = fixture();
    let r = dir.path();
    if r.canonicalize().expect("abs").as_os_str().len() > 49 {
        return;
    }
    assert!(
        Command::new("git")
            .current_dir(r)
            .args(["init", "-q"])
            .status()
            .expect("git")
            .success()
    );
    fs::write(
        r.join("test_helper.py"),
        "import unittest\nfrom a import join_alpha\n",
    )
    .expect("test");
    let args = ["verify", "--json", "--file", "a.py"];
    for expected in [1, 0] {
        let cold = cli(r, false, &args);
        let warm = cli(r, true, &args);
        assert!(cold.status.success() && warm.status.success());
        assert_eq!(cold.stdout, warm.stdout);
        let value: Value = serde_json::from_slice(&warm.stdout).expect("plan");
        assert_eq!(value["plan"]["matches"], expected);
        let gathered = cli(
            r,
            true,
            &["gather", "--stats", "--fresh", "a.py:wrap_thing"],
        );
        assert_eq!(stats(&gathered)["compute"]["index_hits"], 1);
        let path = r.join("a.py");
        let contents = fs::read_to_string(&path).expect("source");
        fs::write(path, contents.replace("join_alpha", "join_gamma")).expect("edit");
    }
}

#[cfg(unix)]
#[test]
fn twenty_unique_cwds_share_one_lock_inode_and_long_xdg_and_home_work() {
    use std::collections::BTreeSet;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let runtime = TempDir::new().expect("runtime");
    let rt = runtime.path();
    fs::set_permissions(rt, fs::Permissions::from_mode(0o700)).expect("chmod 700");

    let work = TempDir::new().expect("work");
    let mut lock_inodes = BTreeSet::new();
    for i in 0..20 {
        let cwd = work.path().join(format!("repo-{i:02}"));
        fs::create_dir(&cwd).expect("mkdir cwd");
        let func = format!("fn_cwd_{i:02}");
        fs::write(
            cwd.join("mod.py"),
            format!("def {func}():\n    return {i}\n"),
        )
        .expect("write");
        let out = Command::new(env!("CARGO_BIN_EXE_myelum"))
            .current_dir(&cwd)
            .env("HOME", rt)
            .env("XDG_RUNTIME_DIR", rt)
            .env("XDG_STATE_HOME", rt.join("state"))
            .env_remove("MYELUM_READ_SESSION")
            .env("MYELUM_ACCELERATE", "1")
            .args(["--offline", "gather", "--stats", &format!("mod.py:{func}")])
            .output()
            .expect("gather");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let st = stats(&out);
        assert_eq!(st["compute"]["worker"], true, "cwd {i} must use worker");

        for entry in fs::read_dir(rt.join("myelum"))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".lock"))
        {
            lock_inodes.insert(fs::symlink_metadata(entry.path()).expect("lock meta").ino());
        }
    }
    assert!(
        lock_inodes.len() <= 1,
        "20 unique CWDs must share <= 1 lock inode, found {}",
        lock_inodes.len()
    );

    // Works with 100-char XDG_RUNTIME_DIR and 80-char HOME via short private /tmp fallback.
    let long_base = TempDir::new().expect("long base");
    let long_xdg = long_base.path().join("x".repeat(100));
    let long_home = long_base.path().join("h".repeat(80));
    fs::create_dir_all(&long_xdg).expect("mkdir xdg");
    fs::create_dir_all(&long_home).expect("mkdir home");
    fs::set_permissions(&long_xdg, fs::Permissions::from_mode(0o700)).expect("chmod xdg");
    fs::set_permissions(&long_home, fs::Permissions::from_mode(0o700)).expect("chmod home");
    let cwd = long_base.path().join("proj");
    fs::create_dir(&cwd).expect("mkdir proj");
    fs::write(cwd.join("a.py"), "def long_path_fn():\n    return 99\n").expect("write");

    let out = Command::new(env!("CARGO_BIN_EXE_myelum"))
        .current_dir(&cwd)
        .env("HOME", &long_home)
        .env("XDG_RUNTIME_DIR", &long_xdg)
        .env("XDG_STATE_HOME", long_base.path().join("state"))
        .env_remove("MYELUM_READ_SESSION")
        .env("MYELUM_ACCELERATE", "1")
        .args(["--offline", "gather", "--stats", "a.py:long_path_fn"])
        .output()
        .expect("long path gather");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let st = stats(&out);
    assert_eq!(st["compute"]["worker"], true);
    assert!(!long_xdg.join("myelum").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn compute_worker_exits_quickly_when_tempdir_socket_is_unlinked() {
    use std::os::unix::fs::PermissionsExt;

    // Short /tmp dir so XDG_RUNTIME_DIR/myelum/a-*.sock fits AF_UNIX sun_path (<= 96 bytes).
    let rt_dir = tempfile::Builder::new()
        .prefix("mw-")
        .tempdir_in("/tmp")
        .expect("short rt dir");
    let rt_path = rt_dir.path().to_path_buf();
    fs::set_permissions(&rt_path, fs::Permissions::from_mode(0o700)).expect("chmod 700");
    let work = fixture();
    let out = Command::new(env!("CARGO_BIN_EXE_myelum"))
        .current_dir(work.path())
        .env("HOME", &rt_path)
        .env("XDG_RUNTIME_DIR", &rt_path)
        .env("XDG_STATE_HOME", work.path().join("state"))
        .env_remove("MYELUM_READ_SESSION")
        .env("MYELUM_ACCELERATE", "1")
        .env("MYELUM_ACCELERATE_IDLE_MS", "180000")
        .args(["--offline", "gather", "--stats", "a.py:join_alpha"])
        .output()
        .expect("gather");
    let st = stats(&out);
    assert_eq!(st["compute"]["worker"], true, "must spawn worker for test");

    let needle = format!("XDG_RUNTIME_DIR={}", rt_path.display());
    let find_worker_pids = || -> Vec<u32> {
        let Ok(entries) = fs::read_dir("/proc") else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
            .filter(|pid| {
                let Ok(cmd) = fs::read(format!("/proc/{pid}/cmdline")) else {
                    return false;
                };
                if !cmd.windows(14).any(|w| w == b"compute-worker") {
                    return false;
                }
                let Ok(env_bytes) = fs::read(format!("/proc/{pid}/environ")) else {
                    return false;
                };
                env_bytes
                    .split(|&b| b == 0)
                    .any(|entry| entry == needle.as_bytes())
            })
            .collect()
    };

    let before = find_worker_pids();
    assert!(!before.is_empty(), "expected live worker for {needle}");
    drop(rt_dir);
    let start = std::time::Instant::now();
    let mut alive = find_worker_pids();
    while !alive.is_empty() && start.elapsed() < std::time::Duration::from_millis(800) {
        std::thread::sleep(std::time::Duration::from_millis(25));
        alive = find_worker_pids();
    }
    assert!(
        alive.is_empty(),
        "worker PIDs {alive:?} must exit quickly after TempDir socket unlink"
    );
}
