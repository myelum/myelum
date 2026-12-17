#![forbid(unsafe_code)]
#![allow(clippy::expect_used, reason = "Isolated CLI fixtures")]

use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
use tempfile::TempDir;

fn fixture() -> TempDir {
    let dir = tempfile::tempdir().expect("project");
    let r = dir.path();
    assert!(
        Command::new("git")
            .current_dir(r)
            .args(["init", "-q"])
            .output()
            .expect("init")
            .status
            .success()
    );
    for (name, body) in [
        ("apps/ui/gradlew", ""),
        ("apps/ui/src/main/java/View.java", "class View {}"),
        (
            "apps/ui/service/Cargo.toml",
            "[package]\nname='service'\nversion='1.0.0'\n",
        ),
        ("apps/ui/service/src/main.rs", "fn main() {}\n"),
        ("tests/conftest.py", "import pytest\n"),
        ("tests/__init__.py", "import pytest\n"),
    ] {
        let path = r.join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        fs::write(path, body).expect("file");
    }
    dir
}

fn cli(r: &Path, args: &[&str], diff: &str) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_myelum"))
        .current_dir(r)
        .env("HOME", r)
        .arg("--offline")
        .args(args)
        .arg("--json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("cli");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(diff.as_bytes())
        .expect("write");
    let out = child.wait_with_output().expect("output");
    assert!(out.status.success());
    serde_json::from_slice(&out.stdout).expect("json")
}

#[test]
fn nested_suggestions_use_nearest_projects_and_keep_coverage_honest() {
    let tmp = fixture();
    let r = tmp.path();
    let plan = cli(r, &["verify"], "");
    let commands = plan["plan"]["commands"].to_string();
    assert!(
        commands.contains("./apps/ui/gradlew") && commands.contains("apps/ui/service/Cargo.toml"),
        "{commands}"
    );
    assert!(!commands.contains("pytest"));
    assert!(plan["plan"]["uncovered"].as_u64().expect("count") > 0);
    let diff = "+++ b/apps/ui/service/src/main.rs\n@@ -0,0 +1 @@\n+fn main() {}\n+++ b/apps/ui/src/main/java/View.java\n@@ -0,0 +1 @@\n+class View {}\n";
    let noci = cli(r, &["noci", "--stdin"], diff);
    let cmd = noci["verify_cmd"].as_str().expect("cmd");
    assert!(
        cmd.contains("--manifest-path apps/ui/service/Cargo.toml")
            && cmd.contains("./apps/ui/gradlew")
            && !cmd.contains("--workspace"),
        "{cmd}"
    );
}

#[test]
fn diff_inside_test_module_uses_only_matching_local_source() {
    let tmp = fixture();
    let r = tmp.path();
    let path = r.join("apps/ui/service/src/main.rs");
    let body = "    let value = x.unwrap();";
    let src = format!(
        "#[cfg(test)]\nmod tests {{\n fn check() {{\n{body}\n }}\n}}\nfn production() {{\n{body}\n}}\n"
    );
    fs::write(&path, src).expect("source");
    let patch =
        |line: usize| format!("+++ b/apps/ui/service/src/main.rs\n@@ -0,0 +{line} @@\n+{body}\n");
    let hits =
        |line| cli(r, &["guard", "antibodies", "--stdin"], &patch(line))["data"]["hits"].clone();
    assert_eq!(hits(4), serde_json::json!([]));
    assert_eq!(hits(8)[0]["rule"], "store_unwrap");
    let test = cli(r, &["noci", "--stdin"], &patch(4));
    let prod = cli(r, &["noci", "--stdin"], &patch(8));
    assert!(!test["factors"].to_string().contains("antibody_hit"));
    assert!(prod["factors"].to_string().contains("antibody_hit"));
    fs::write(path, "fn other() {}").expect("drift");
    assert_eq!(hits(4)[0]["rule"], "store_unwrap");
}

#[test]
fn monorepo_late_manifest_and_cli_recovery() {
    let dir = fixture();
    let r = dir.path();
    for i in 0..96 {
        fs::write(r.join(format!("a{i}.md")), "documentation").expect("fixture");
    }
    let report = cli(r, &["verify"], "");
    assert_eq!(report["plan"]["limited"], true);
    let commands = report["plan"]["commands"].to_string();
    assert!(
        commands.contains("./apps/ui/gradlew") && commands.contains("apps/ui/service/Cargo.toml")
    );
    let out = Command::new(env!("CARGO_BIN_EXE_myelum"))
        .current_dir(r)
        .env("HOME", r)
        .args(["--offline", "noci"])
        .output()
        .expect("cli");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("git diff HEAD | myelum noci --stdin"));
}

#[test]
fn test_scope_ends_at_gaps_and_mid_line() {
    let dir = fixture();
    let r = dir.path();
    for tail in [
        "@@ -8,0 +9 @@\n+fn live() { x.unwrap(); }",
        "+} fn live() { x.unwrap(); }",
    ] {
        let diff = format!(
            "+++ b/lib.rs\n@@ -0,0 +1,2 @@\n+#[cfg(test)] mod tests {{\n+fn mock() {{ x.unwrap(); }}\n{tail}\n"
        );
        let hits = cli(r, &["guard", "antibodies", "--stdin"], &diff);
        assert_eq!(hits["data"]["warningCount"], 1, "{hits}");
    }
}

#[test]
fn nested_manifests_do_not_displace_root_cargo_selection() {
    let tmp = fixture();
    let r = tmp.path();
    fs::create_dir(r.join(".config")).expect("dir");
    fs::write(r.join(".config/nextest.toml"), "").expect("nextest");
    fs::write(
        r.join("Cargo.toml"),
        "[package]\nname = \"root_app\"\nversion = \"0.1.0\"\n",
    )
    .expect("cargo");
    let patch = |path: &str| format!("+++ b/{path}\n@@ -0,0 +1 @@\n+fn new_feature() {{}}\n");
    let cmd = |diff: &str| {
        cli(r, &["noci", "--stdin"], diff)["verify_cmd"]
            .as_str()
            .expect("cmd")
            .to_owned()
    };
    let mut diff = patch("apps/ui/service/src/main.rs");
    let one = cmd(&diff);
    assert!(one.contains("cargo nextest run -p service"), "{one}");
    diff.push_str(&patch("src/lib.rs"));
    let two = cmd(&diff);
    assert!(
        two.contains("-p root_app") && two.contains("-p service"),
        "{two}"
    );
    for i in 0..5 {
        let dir = r.join(format!("project{i}"));
        fs::create_dir(&dir).expect("crate");
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname = \"package{i}\"\n"),
        )
        .expect("manifest");
        diff.push_str(&patch(&format!("project{i}/src/lib.rs")));
    }
    assert!(cmd(&diff).contains("cargo nextest run --workspace"));
}
