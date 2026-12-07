//! Conformance tests for RT8: `impact` fixed-template test-command resolution (never executed).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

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
            "CLI did not emit valid JSON ({e}): stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (parsed, code)
}

fn write_file(root: &Path, rel: &str, contents: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, contents).unwrap();
}

fn init(root: &Path, data: &Path) {
    let (val, code) = run_cli(root, data, &["init"], None);
    assert_eq!(code, 0, "init failed: {val}");
}

fn impact(root: &Path, data: &Path, paths: &[&str], read_only: bool) -> (Value, i32) {
    let req = json!({ "v": 1, "op": "impact", "args": { "paths": paths } }).to_string();
    let args: &[&str] = if read_only {
        &["--read-only", "request"]
    } else {
        &["request"]
    };
    run_cli(root, data, args, Some(req.as_bytes()))
}

/// Root with one workspace crate (nextest configured), one vitest JS package and one uv Python package.
fn three_ecosystem_root(with_nextest: bool) -> TempDir {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    write_file(
        &root,
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/demo\"]\n",
    );
    if with_nextest {
        write_file(&root, ".config/nextest.toml", "[profile.default]\n");
    }
    write_file(
        &root,
        "crates/demo/Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    write_file(&root, "crates/demo/src/lib.rs", "pub fn demo() {}\n");
    write_file(
        &root,
        "crates/demo/tests/smoke.rs",
        "#[test]\nfn smoke() {}\n",
    );
    write_file(
        &root,
        "web/package.json",
        "{\"name\":\"web\",\"devDependencies\":{\"vitest\":\"^3.0.0\"}}",
    );
    write_file(&root, "web/src/a.test.ts", "test(\"a\", () => {});\n");
    write_file(
        &root,
        "svc/pyproject.toml",
        "[project]\nname = \"svc\"\nversion = \"0.1.0\"\n",
    );
    write_file(&root, "svc/uv.lock", "version = 1\n");
    write_file(
        &root,
        "svc/tests/test_x.py",
        "def test_x():\n    assert True\n",
    );
    tmp
}

#[test]
fn v16_impact_prints_commands_for_three_ecosystems() {
    let tmp = three_ecosystem_root(true);
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    init(&root, &data);

    let paths = [
        "crates/demo/src/lib.rs",
        "crates/demo/tests/smoke.rs",
        "web/src/a.test.ts",
        "svc/tests/test_x.py",
    ];
    let (resp, code) = impact(&root, &data, &paths, false);
    assert_eq!(code, 0, "resp={resp}");
    assert_eq!(resp["v"], 1);
    assert_eq!(resp["ok"], true, "resp={resp}");
    assert_eq!(
        resp["data"]["items"],
        json!([
            {
                "path": "crates/demo/src/lib.rs",
                "manifest": "crates/demo/Cargo.toml",
                "ecosystem": "cargo",
                "commands": ["cargo nextest run -p demo"]
            },
            {
                "path": "crates/demo/tests/smoke.rs",
                "manifest": "crates/demo/Cargo.toml",
                "ecosystem": "cargo",
                "commands": ["cargo nextest run -p demo --test smoke"]
            },
            {
                "path": "web/src/a.test.ts",
                "manifest": "web/package.json",
                "ecosystem": "js",
                "commands": ["bunx vitest run src/a.test.ts"]
            },
            {
                "path": "svc/tests/test_x.py",
                "manifest": "svc/pyproject.toml",
                "ecosystem": "python",
                "commands": ["uv run pytest tests/test_x.py"]
            }
        ]),
        "resp={resp}"
    );
    assert!(resp["data"]["unknown"].is_null(), "resp={resp}");

    // Read-only launches serve impact too (no ledger writes, no cache refresh).
    let (ro_resp, ro_code) = impact(&root, &data, &paths, true);
    assert_eq!(ro_code, 0, "resp={ro_resp}");
    assert_eq!(ro_resp["data"], resp["data"]);
}

#[test]
fn v16_impact_cargo_without_nextest_uses_cargo_test() {
    let tmp = three_ecosystem_root(false);
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    init(&root, &data);

    let (resp, code) = impact(&root, &data, &["crates/demo/tests/smoke.rs"], false);
    assert_eq!(code, 0, "resp={resp}");
    assert_eq!(
        resp["data"]["items"][0]["commands"],
        json!(["cargo test -p demo --test smoke"]),
        "resp={resp}"
    );

    // A root-level package resolves against the root manifest itself.
    let solo = TempDir::new().unwrap();
    let sroot = solo.path().join("proj");
    let sdata = solo.path().join("data");
    write_file(
        &sroot,
        "Cargo.toml",
        "[package]\nname = \"solo\"\nversion = \"0.1.0\"\n",
    );
    write_file(&sroot, "src/lib.rs", "pub fn solo() {}\n");
    init(&sroot, &sdata);
    let (resp, code) = impact(&sroot, &sdata, &["src/lib.rs"], false);
    assert_eq!(code, 0, "resp={resp}");
    assert_eq!(resp["data"]["items"][0]["manifest"], json!("Cargo.toml"));
    assert_eq!(
        resp["data"]["items"][0]["commands"],
        json!(["cargo test -p solo"])
    );
}

#[test]
fn v16_impact_js_runner_priority_and_nearest_manifest() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    write_file(
        &root,
        "web-bun/package.json",
        "{\"devDependencies\":{\"vitest\":\"^3.0.0\"}}",
    );
    write_file(&root, "web-bun/bun.lock", "{}\n");
    write_file(&root, "web-bun/src/a.test.ts", "test(\"a\", () => {});\n");
    write_file(
        &root,
        "web-jest/package.json",
        "{\"dependencies\":{\"jest\":\"^29.0.0\"}}",
    );
    write_file(&root, "web-jest/a.test.js", "test(\"a\", () => {});\n");
    write_file(&root, "web-plain/package.json", "{\"name\":\"plain\"}");
    write_file(
        &root,
        "web-plain/nested/package.json",
        "{\"name\":\"nested\"}",
    );
    write_file(
        &root,
        "web-plain/nested/x.test.js",
        "test(\"x\", () => {});\n",
    );
    init(&root, &data);

    let (resp, code) = impact(
        &root,
        &data,
        &[
            "web-bun/src/a.test.ts",
            "web-jest/a.test.js",
            "web-plain/nested/x.test.js",
        ],
        false,
    );
    assert_eq!(code, 0, "resp={resp}");
    let items = resp["data"]["items"].as_array().unwrap();
    assert_eq!(
        items[0]["commands"],
        json!(["bun test ./src/a.test.ts"]),
        "resp={resp}"
    );
    assert_eq!(
        items[1]["commands"],
        json!(["npx jest --runTestsByPath a.test.js"]),
        "resp={resp}"
    );
    assert_eq!(items[2]["manifest"], json!("web-plain/nested/package.json"));
    assert_eq!(items[2]["commands"], json!(["npm test"]), "resp={resp}");
}

#[test]
fn v16_impact_python_without_uv_lock_uses_python_m_pytest() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    write_file(&root, "pyproject.toml", "[project]\nname = \"svc\"\n");
    write_file(&root, "tests/test_x.py", "def test_x():\n    assert True\n");
    init(&root, &data);

    let (resp, code) = impact(&root, &data, &["tests/test_x.py"], false);
    assert_eq!(code, 0, "resp={resp}");
    assert_eq!(
        resp["data"]["items"][0]["commands"],
        json!(["python -m pytest tests/test_x.py"]),
        "resp={resp}"
    );
}

#[test]
fn v16_impact_unsafe_tokens_omit_commands() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    write_file(
        &root,
        "bad-crate/Cargo.toml",
        "[package]\nname = \"bad;name\"\n",
    );
    write_file(&root, "bad-crate/src/lib.rs", "pub fn x() {}\n");
    write_file(&root, "ok-crate/Cargo.toml", "[package]\nname = \"ok\"\n");
    write_file(&root, "ok-crate/tests/bad;name.rs", "#[test]\nfn x() {}\n");
    write_file(
        &root,
        "web/package.json",
        "{\"devDependencies\":{\"vitest\":\"^3.0.0\"}}",
    );
    write_file(&root, "web/src/a b.test.ts", "test(\"a\", () => {});\n");
    write_file(
        &root,
        "py/pyproject.toml",
        "[project]\nname = \"bad name\"\n",
    );
    write_file(&root, "py/test_x.py", "def test_x():\n    assert True\n");
    init(&root, &data);

    let paths = [
        "bad-crate/src/lib.rs",
        "ok-crate/tests/bad;name.rs",
        "web/src/a b.test.ts",
        "py/test_x.py",
    ];
    let (resp, code) = impact(&root, &data, &paths, false);
    assert_eq!(code, 0, "resp={resp}");
    let items = resp["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 4, "resp={resp}");
    for item in items {
        assert_eq!(item["unsafeName"], true, "item={item}");
        assert!(
            item["commands"].is_null(),
            "commands must be omitted: item={item}"
        );
    }
    assert_eq!(items[0]["ecosystem"], json!("cargo"));
    assert_eq!(items[2]["ecosystem"], json!("js"));
    assert_eq!(items[3]["ecosystem"], json!("python"));
}

#[test]
fn v16_impact_unknown_paths_and_missing_files() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    write_file(&root, "README.md", "# docs\n");
    write_file(&root, "Cargo.toml", "[workspace]\nmembers = []\n");
    write_file(
        &root,
        "crates/demo/Cargo.toml",
        "[package]\nname = \"demo\"\n",
    );
    init(&root, &data);

    // No manifest upward, a virtual-workspace path without a package, and a deleted file
    // inside a real package (impact targets changed paths, which may no longer exist).
    let (resp, code) = impact(
        &root,
        &data,
        &["README.md", "scripts/tool.rs", "crates/demo/src/gone.rs"],
        false,
    );
    assert_eq!(code, 0, "resp={resp}");
    assert_eq!(
        resp["data"]["unknown"],
        json!(["README.md", "scripts/tool.rs"]),
        "resp={resp}"
    );
    let items = resp["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "resp={resp}");
    assert_eq!(items[0]["path"], json!("crates/demo/src/gone.rs"));
    assert_eq!(items[0]["commands"], json!(["cargo test -p demo"]));
}

#[cfg(unix)]
#[test]
fn v16_impact_symlink_components_go_unknown() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    let outside = tmp.path().join("outside");
    write_file(&root, "pyproject.toml", "[project]\nname = \"svc\"\n");
    write_file(
        &outside,
        "test_external.py",
        "def test_x():\n    assert True\n",
    );
    std::os::unix::fs::symlink(&outside, root.join("linked")).unwrap();
    std::os::unix::fs::symlink(outside.join("test_external.py"), root.join("ext.py")).unwrap();
    init(&root, &data);

    // Symlinked directory and symlinked file escape the root; a deleted file inside real
    // (missing) directories stays supported.
    let (resp, code) = impact(
        &root,
        &data,
        &["linked/test_external.py", "ext.py", "missing/deep/gone.py"],
        false,
    );
    assert_eq!(code, 0, "resp={resp}");
    assert_eq!(
        resp["data"]["unknown"],
        json!(["linked/test_external.py", "ext.py"]),
        "resp={resp}"
    );
    let items = resp["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "resp={resp}");
    assert_eq!(items[0]["path"], json!("missing/deep/gone.py"));
    assert_eq!(items[0]["commands"], json!(["python -m pytest"]));
}

#[test]
fn v16_impact_unsafe_manifest_dir_omits_commands() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    write_file(&root, "web;unsafe/package.json", "{\"name\":\"plain\"}");
    write_file(&root, "web;unsafe/x.test.ts", "test(\"x\", () => {});\n");
    write_file(&root, "bad;dir/Cargo.toml", "[package]\nname = \"ok\"\n");
    write_file(&root, "bad;dir/src/lib.rs", "pub fn x() {}\n");
    write_file(&root, "py;bad/pyproject.toml", "[project]\nname = \"ok\"\n");
    write_file(
        &root,
        "py;bad/test_x.py",
        "def test_x():\n    assert True\n",
    );
    init(&root, &data);

    let (resp, code) = impact(
        &root,
        &data,
        &[
            "web;unsafe/x.test.ts",
            "bad;dir/src/lib.rs",
            "py;bad/test_x.py",
        ],
        false,
    );
    assert_eq!(code, 0, "resp={resp}");
    let items = resp["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3, "resp={resp}");
    for item in items {
        assert_eq!(item["unsafeName"], true, "item={item}");
        assert!(
            item["commands"].is_null(),
            "commands must be omitted: item={item}"
        );
    }
}

#[test]
fn v16_impact_leading_dash_tokens_omits_commands() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    write_file(&root, "pyproject.toml", "[project]\nname = \"svc\"\n");
    write_file(&root, "--pyargs", "def test_x():\n    assert True\n");
    write_file(
        &root,
        "web/package.json",
        "{\"devDependencies\":{\"vitest\":\"^3.0.0\"}}",
    );
    write_file(&root, "web/-bad/x.test.ts", "test(\"x\", () => {});\n");
    write_file(&root, "crate/Cargo.toml", "[package]\nname = \"ok\"\n");
    write_file(&root, "crate/tests/--evil.rs", "#[test]\nfn x() {}\n");
    write_file(&root, "dash/Cargo.toml", "[package]\nname = \"-bad\"\n");
    write_file(&root, "dash/src/lib.rs", "pub fn x() {}\n");
    init(&root, &data);

    let paths = [
        "--pyargs",
        "web/-bad/x.test.ts",
        "crate/tests/--evil.rs",
        "dash/src/lib.rs",
    ];
    let (resp, code) = impact(&root, &data, &paths, false);
    assert_eq!(code, 0, "resp={resp}");
    let items = resp["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 4, "resp={resp}");
    for item in items {
        assert_eq!(item["unsafeName"], true, "item={item}");
        assert!(
            item["commands"].is_null(),
            "commands must be omitted: item={item}"
        );
    }
}

#[test]
fn v16_impact_leading_at_file_operands_omits_commands() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    write_file(&root, "pyproject.toml", "[project]\nname = \"svc\"\n");
    write_file(&root, "@args", "def test_x():\n    assert True\n");
    write_file(
        &root,
        "web/package.json",
        "{\"devDependencies\":{\"vitest\":\"^3.0.0\"}}",
    );
    write_file(&root, "web/@args.test.ts", "test(\"x\", () => {});\n");
    write_file(&root, "web/src/@nested.test.ts", "test(\"x\", () => {});\n");
    write_file(&root, "crate/Cargo.toml", "[package]\nname = \"ok\"\n");
    write_file(&root, "crate/tests/@args.rs", "#[test]\nfn x() {}\n");
    // Scoped package names are not file operands and stay allowed.
    write_file(
        &root,
        "scoped/Cargo.toml",
        "[package]\nname = \"@scope/pkg\"\n",
    );
    write_file(&root, "scoped/src/lib.rs", "pub fn x() {}\n");
    init(&root, &data);

    let paths = [
        "@args",
        "web/@args.test.ts",
        "web/src/@nested.test.ts",
        "crate/tests/@args.rs",
        "scoped/src/lib.rs",
    ];
    let (resp, code) = impact(&root, &data, &paths, false);
    assert_eq!(code, 0, "resp={resp}");
    let items = resp["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 5, "resp={resp}");
    for item in &items[..4] {
        assert_eq!(item["unsafeName"], true, "item={item}");
        assert!(
            item["commands"].is_null(),
            "commands must be omitted: item={item}"
        );
    }
    assert_eq!(
        items[4]["commands"],
        json!(["cargo test -p @scope/pkg"]),
        "resp={resp}"
    );
}

#[test]
fn v16_impact_glob_test_targets_omit_commands() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    write_file(&root, "crate/Cargo.toml", "[package]\nname = \"ok\"\n");
    write_file(&root, "crate/tests/glob*.rs", "#[test]\nfn x() {}\n");
    write_file(&root, "crate/tests/glob?.rs", "#[test]\nfn x() {}\n");
    write_file(&root, "crate/tests/glob[1].rs", "#[test]\nfn x() {}\n");
    init(&root, &data);

    let paths = [
        "crate/tests/glob*.rs",
        "crate/tests/glob?.rs",
        "crate/tests/glob[1].rs",
    ];
    let (resp, code) = impact(&root, &data, &paths, false);
    assert_eq!(code, 0, "resp={resp}");
    let items = resp["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3, "resp={resp}");
    for item in items {
        assert_eq!(item["unsafeName"], true, "item={item}");
        assert!(
            item["commands"].is_null(),
            "commands must be omitted: item={item}"
        );
    }
}

#[test]
fn v16_impact_nested_workspace_uses_own_nextest() {
    // Root workspace has a nextest config; the nested workspace does not: the owning
    // (nearest) workspace decides, so the nested package must use plain cargo test.
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    write_file(&root, "Cargo.toml", "[workspace]\nmembers = []\n");
    write_file(&root, ".config/nextest.toml", "[profile.default]\n");
    write_file(
        &root,
        "sub/Cargo.toml",
        "[workspace]\n[package]\nname = \"nested\"\n",
    );
    write_file(&root, "sub/src/lib.rs", "pub fn x() {}\n");
    init(&root, &data);
    let (resp, code) = impact(&root, &data, &["sub/src/lib.rs"], false);
    assert_eq!(code, 0, "resp={resp}");
    assert_eq!(
        resp["data"]["items"][0]["commands"],
        json!(["cargo test -p nested"]),
        "resp={resp}"
    );

    // Reverse: only the nested workspace has a nextest config; it must still win.
    let tmp2 = TempDir::new().unwrap();
    let root2 = tmp2.path().join("proj");
    let data2 = tmp2.path().join("data");
    write_file(&root2, "Cargo.toml", "[workspace]\nmembers = []\n");
    write_file(
        &root2,
        "sub/Cargo.toml",
        "[workspace]\n[package]\nname = \"inner\"\n",
    );
    write_file(&root2, "sub/.config/nextest.toml", "[profile.default]\n");
    write_file(&root2, "sub/src/lib.rs", "pub fn x() {}\n");
    init(&root2, &data2);
    let (resp, code) = impact(&root2, &data2, &["sub/src/lib.rs"], false);
    assert_eq!(code, 0, "resp={resp}");
    assert_eq!(
        resp["data"]["items"][0]["commands"],
        json!(["cargo nextest run -p inner"]),
        "resp={resp}"
    );
}

/// `impact` over `(path, expected command)` pairs; the files may be absent, as deleted ones are.
fn assert_impact_commands(root: &Path, data: &Path, cases: &[(&str, &str)]) {
    let paths: Vec<&str> = cases.iter().map(|(path, _)| *path).collect();
    let (resp, code) = impact(root, data, &paths, false);
    assert_eq!(code, 0, "resp={resp}");
    for (index, (path, command)) in cases.iter().enumerate() {
        assert_eq!(
            resp["data"]["items"][index]["commands"],
            json!([command]),
            "path={path}"
        );
    }
}

#[test]
fn v16_impact_python_keeps_the_path_only_for_test_files() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    write_file(&root, "uv/pyproject.toml", "[project]\nname = \"svc\"\n");
    write_file(&root, "uv/uv.lock", "version = 1\n");
    write_file(&root, "py/pyproject.toml", "[project]\nname = \"svc\"\n");
    init(&root, &data);

    assert_impact_commands(
        &root,
        &data,
        &[
            ("uv/src/calc.py", "uv run pytest"),
            ("uv/tests/test_calc.py", "uv run pytest tests/test_calc.py"),
            ("py/src/calc.py", "python -m pytest"),
            ("py/src/calc_test.py", "python -m pytest src/calc_test.py"),
            ("py/src/contest.py", "python -m pytest"),
            ("py/tests/conftest.py", "python -m pytest"),
            ("py/tests/test_data.json", "python -m pytest"),
        ],
    );

    // An unsafe source path still omits the whole command, not only its path operand.
    let (resp, code) = impact(&root, &data, &["py/src/a b.py"], false);
    assert_eq!(code, 0, "resp={resp}");
    let item = &resp["data"]["items"][0];
    assert_eq!(item["unsafeName"], true, "item={item}");
    assert!(item["commands"].is_null(), "item={item}");
}

#[test]
fn v16_impact_js_keeps_the_path_only_for_test_files() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    write_file(&root, "bun/package.json", "{}");
    write_file(&root, "bun/bun.lock", "{}\n");
    write_file(&root, "v/package.json", r#"{"dependencies":{"vitest":1}}"#);
    write_file(&root, "j/package.json", r#"{"dependencies":{"jest":1}}"#);
    init(&root, &data);

    assert_impact_commands(
        &root,
        &data,
        &[
            ("bun/src/calc.ts", "bun test"),
            ("bun/src/calc_test.ts", "bun test ./src/calc_test.ts"),
            ("v/calc.ts", "bunx vitest run"),
            ("v/calc.spec.ts", "bunx vitest run calc.spec.ts"),
            ("j/latest.js", "npx jest"),
            ("j/a.test.d/calc.js", "npx jest"),
            ("j/api.spec.json", "npx jest"),
            ("j/__tests__/data.json", "npx jest"),
            ("j/calc_spec.js", "npx jest --runTestsByPath calc_spec.js"),
            (
                "j/__tests__/a.js",
                "npx jest --runTestsByPath __tests__/a.js",
            ),
        ],
    );

    // An unsafe source path still omits the command, although it would not be printed.
    let (resp, code) = impact(&root, &data, &["v/a b.ts"], false);
    assert_eq!(code, 0, "resp={resp}");
    let item = &resp["data"]["items"][0];
    assert_eq!(item["unsafeName"], true, "item={item}");
    assert!(item["commands"].is_null(), "item={item}");
}
