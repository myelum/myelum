#![allow(clippy::expect_used, clippy::panic, clippy::too_many_lines)]
//! End-to-end integration tests for unified language registry parity and non-silent
//! unsupported-language diagnostics across `myelum map` and `index`.

use std::fs;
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

fn write_rel(root: &Path, rel: &str, body: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(path, body).expect("write file");
}

fn run_myelum(cwd: &Path, data_dir: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(myelum_bin());
    cmd.current_dir(cwd)
        .args(args)
        .env("ENGRAM_DATA_DIR", data_dir)
        .env("HOME", data_dir)
        .stdin(Stdio::null());
    cmd.output().expect("spawn myelum")
}

fn parse_stdout_json(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text).unwrap_or_else(|err| {
        panic!(
            "expected JSON on stdout, got error {err}\nstdout:\n{text}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn init_memory_root(repo: &Path, data_dir: &Path) {
    let out = run_myelum(repo, data_dir, &["memory", "init"]);
    assert!(
        out.status.success(),
        "memory init failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn map_covers_compiled_languages_and_extension_aliases() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("polyglot");
    let data_dir = make_data_dir(&tmp);

    let files = [
        ("src/Panel.kt", "class Panel { fun draw() {} }\n"),
        ("src/build.gradle.kts", "fun buildAll() {}\n"),
        ("src/App.java", "class App {}\n"),
        ("src/app.go", "package main\nfunc main() {}\n"),
        ("src/app.c", "int main(void) {return 1;}\n"),
        ("src/app.cpp", "class App {};\n"),
        ("src/App.cs", "class App {}\n"),
        ("src/app.rb", "def draw\nend\n"),
        ("src/app.php", "<?php function draw() {}\n"),
        ("src/App.swift", "func draw() {}\n"),
        ("src/esm.mjs", "export function esmFn() { return 1; }\n"),
        ("src/cjs.cjs", "function cjsFn() { return 2; }\n"),
        (
            "src/mod.mts",
            "export function mtsFn(): number { return 3; }\n",
        ),
        (
            "src/comm.cts",
            "export function ctsFn(): number { return 4; }\n",
        ),
        ("src/stubs.pyi", "def stub_fn(x: int) -> str: ...\n"),
        (
            "db/schema.sql",
            "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);\n",
        ),
    ];
    for (rel, body) in files {
        write_rel(&repo, rel, body);
        assert!(
            engram::source::paths::language_for_path(rel).is_some(),
            "myelum-memory must support {rel}"
        );
    }

    let repo_str = repo.to_str().expect("repo utf8");
    let out = run_myelum(
        &repo,
        &data_dir,
        &["map", "--root", repo_str, "--snapshots", "0", "--json"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "map must succeed on polyglot repo: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val = parse_stdout_json(&out);
    assert_eq!(val["ok"], true, "{val}");
    assert_eq!(val["data"]["fileCount"], files.len(), "{val}");
    let paths: Vec<&str> = val["data"]["nodes"]
        .as_array()
        .expect("nodes array")
        .iter()
        .map(|n| n["path"].as_str().expect("node path"))
        .collect();
    for (rel, _) in files {
        assert!(
            paths.contains(&rel),
            "map_scan missing {rel} supported by myelum-memory; got {paths:?}"
        );
    }
}

#[test]
fn dart_only_map_exits_3_and_writes_no_html() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("gin-mini");
    let data_dir = make_data_dir(&tmp);

    write_rel(&repo, "pubspec.yaml", "name: sample\n");
    write_rel(&repo, "main.dart", "void main() {}\n");
    write_rel(&repo, "router.dart", "void route() {}\n");
    write_rel(&repo, "pkg/handler.dart", "void handle() {}\n");
    write_rel(&repo, "README.md", "# Dart Repo\n");

    let html_out = tmp.path().join("should_not_exist.html");
    let repo_str = repo.to_str().expect("repo utf8");
    let html_str = html_out.to_str().expect("html utf8");
    let out = run_myelum(
        &repo,
        &data_dir,
        &[
            "map",
            "--root",
            repo_str,
            "--html",
            html_str,
            "--snapshots",
            "0",
            "--json",
        ],
    );

    assert_eq!(
        out.status.code(),
        Some(3),
        "dart-only map must exit with code 3; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !html_out.exists(),
        "dart-only map must NOT create --html output file"
    );

    let val = parse_stdout_json(&out);
    assert_eq!(val["v"], 1, "{val}");
    assert_eq!(val["ok"], false, "{val}");
    assert_eq!(val["error"]["code"], "unsupported_languages", "{val}");
    assert_eq!(val["error"]["details"]["supported_files"], 0, "{val}");
    assert_eq!(val["error"]["details"]["html_written"], false, "{val}");
    assert_eq!(
        val["error"]["details"]["unsupported_languages"]["dart"], 3,
        "{val}"
    );
    let supported_langs = val["error"]["details"]["supported_languages"]
        .as_array()
        .expect("supported_languages array");
    assert!(
        supported_langs.iter().any(|v| v == "rust"),
        "supported_languages must list rust: {val}"
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("dart") && stderr.contains('3'),
        "human stderr diagnostic must mention dart and count 3; got:\n{stderr}"
    );
}

#[test]
fn docs_only_map_exits_3_and_preserves_existing_html() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("docs-only");
    let data_dir = make_data_dir(&tmp);

    write_rel(&repo, "README.md", "# Documentation Only\n");
    write_rel(&repo, "docs/guide.md", "No source code here.\n");

    let existing_html = tmp.path().join("existing.html");
    fs::write(&existing_html, b"<!-- sentinel-do-not-overwrite -->").expect("seed html");

    let repo_str = repo.to_str().expect("repo utf8");
    let html_str = existing_html.to_str().expect("html utf8");
    let out = run_myelum(
        &repo,
        &data_dir,
        &[
            "map",
            "--root",
            repo_str,
            "--html",
            html_str,
            "--snapshots",
            "0",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(3),
        "docs-only map must exit 3; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read(&existing_html).expect("read existing html"),
        b"<!-- sentinel-do-not-overwrite -->",
        "docs-only map must NOT overwrite existing --html target"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("0 supported source files"),
        "stderr must clearly state 0 supported source files; got:\n{stderr}"
    );
}

#[test]
fn docs_only_index_succeeds_with_explicit_diagnostics() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("docs-repo");
    let data_dir = make_data_dir(&tmp);

    write_rel(&repo, "README.md", "# Docs Repo\n");
    write_rel(&repo, "docs/architecture.md", "Design notes.\n");
    init_memory_root(&repo, &data_dir);

    let out = run_myelum(&repo, &data_dir, &["admin", "index", "--all"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "docs-only index MUST succeed (exit 0) so auto-indexing never breaks; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val = parse_stdout_json(&out);
    assert_eq!(val["ok"], true, "{val}");
    assert_eq!(val["data"]["checked"], 0, "{val}");
    assert_eq!(val["data"]["indexed"], 0, "{val}");
    assert_eq!(val["data"]["indexedFiles"], 0, "{val}");
    assert_eq!(
        val["data"]["unsupportedLanguages"]
            .as_object()
            .expect("unsupportedLanguages object")
            .len(),
        0,
        "{val}"
    );
    let diag = val["data"]["diagnostic"]
        .as_str()
        .expect("explicit diagnostic message on 0-indexed docs repo");
    assert!(
        diag.contains("0 supported source files"),
        "diagnostic should explain why 0 files were indexed: {diag}"
    );
}

#[test]
fn dart_only_index_succeeds_with_unsupported_language_counts() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("dart-repo");
    let data_dir = make_data_dir(&tmp);

    write_rel(&repo, ".gitignore", "ignored.dart\n");
    write_rel(&repo, "main.dart", "void main() {}\n");
    write_rel(&repo, "pkg/server.dart", "void serve() {}\n");
    write_rel(&repo, "ignored.dart", "package main\n// gitignored\n");
    write_rel(&repo, "vendor/dep.dart", "package dep\n// excluded dir\n");
    init_memory_root(&repo, &data_dir);

    let out = run_myelum(&repo, &data_dir, &["admin", "index", "--all"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "dart-only index MUST exit 0 (Opus P0 override); stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val = parse_stdout_json(&out);
    assert_eq!(val["ok"], true, "{val}");
    assert_eq!(val["data"]["checked"], 0, "{val}");
    assert_eq!(val["data"]["indexed"], 0, "{val}");
    assert_eq!(val["data"]["indexedFiles"], 0, "{val}");
    assert_eq!(
        val["data"]["unsupportedLanguages"]["dart"], 2,
        "must count only non-ignored, non-vendor Dart files: {val}"
    );
    let diag = val["data"]["diagnostic"]
        .as_str()
        .expect("explicit diagnostic on Dart-only index");
    assert!(
        diag.contains("dart (2)"),
        "diagnostic should mention dart (2): {diag}"
    );
}

#[test]
fn mixed_repo_map_and_index_succeed_with_unsupported_warnings() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("mixed-repo");
    let data_dir = make_data_dir(&tmp);

    write_rel(&repo, "src/lib.rs", "pub fn answer() -> u32 { 42 }\n");
    write_rel(&repo, "cmd/helper.dart", "void main() {}\n");
    write_rel(&repo, "cmd/extra.dart", "void extra() {}\n");
    init_memory_root(&repo, &data_dir);

    let idx_out = run_myelum(&repo, &data_dir, &["admin", "index", "--all"]);
    assert_eq!(idx_out.status.code(), Some(0));
    let idx_val = parse_stdout_json(&idx_out);
    assert_eq!(idx_val["ok"], true, "{idx_val}");
    assert_eq!(idx_val["data"]["indexed"], 1, "{idx_val}");
    assert_eq!(idx_val["data"]["indexedFiles"], 1, "{idx_val}");
    assert_eq!(
        idx_val["data"]["unsupportedLanguages"]["dart"], 2,
        "{idx_val}"
    );

    let html_out = tmp.path().join("mixed.html");
    let repo_str = repo.to_str().expect("repo utf8");
    let html_str = html_out.to_str().expect("html utf8");
    let map_out = run_myelum(
        &repo,
        &data_dir,
        &[
            "map",
            "--root",
            repo_str,
            "--html",
            html_str,
            "--snapshots",
            "0",
            "--json",
        ],
    );
    assert_eq!(map_out.status.code(), Some(0));
    assert!(html_out.exists(), "mixed repo map must write HTML");
    let map_val = parse_stdout_json(&map_out);
    assert_eq!(map_val["ok"], true, "{map_val}");
    assert_eq!(map_val["data"]["fileCount"], 1, "{map_val}");
    assert_eq!(
        map_val["data"]["unsupportedLanguages"]["dart"], 2,
        "{map_val}"
    );
    let stderr = String::from_utf8_lossy(&map_out.stderr);
    assert!(
        stderr.contains("dart (2)"),
        "mixed repo map should warn on stderr about skipped unsupported languages: {stderr}"
    );
}

#[test]
fn paged_and_single_path_index_report_unsupported_languages_and_ignore_excluded_files() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("poly-unsupported");
    let data_dir = make_data_dir(&tmp);

    write_rel(&repo, "main.dart", "void main() {}\n");
    write_rel(&repo, "App.scala", "class App {}\n");
    write_rel(&repo, "build.zig", "pub fn main() void {}\n");
    write_rel(&repo, ".env.dart", "SECRET=1\n");
    write_rel(&repo, ".dart", "dotfile\n");
    write_rel(&repo, "VENDOR/third_party.dart", "package tp\n");
    init_memory_root(&repo, &data_dir);

    // Paged index (no --all) must also succeed (exit 0) and report sorted unsupported counts.
    let paged_out = run_myelum(&repo, &data_dir, &["admin", "index"]);
    assert_eq!(paged_out.status.code(), Some(0));
    let paged_val = parse_stdout_json(&paged_out);
    assert_eq!(paged_val["ok"], true, "{paged_val}");
    assert_eq!(paged_val["data"]["indexedFiles"], 0, "{paged_val}");
    assert_eq!(
        paged_val["data"]["unsupportedLanguages"]["dart"], 1,
        "{paged_val}"
    );
    assert_eq!(
        paged_val["data"]["unsupportedLanguages"]["scala"], 1,
        "{paged_val}"
    );
    assert_eq!(
        paged_val["data"]["unsupportedLanguages"]["zig"], 1,
        "{paged_val}"
    );

    // Explicit --path on an unsupported language file succeeds with diagnostic and count=1.
    let path_out = run_myelum(&repo, &data_dir, &["admin", "index", "--path", "main.dart"]);
    assert_eq!(path_out.status.code(), Some(0));
    let path_val = parse_stdout_json(&path_out);
    assert_eq!(path_val["ok"], true, "{path_val}");
    assert_eq!(path_val["data"]["indexed"], 0, "{path_val}");
    assert_eq!(
        path_val["data"]["unsupportedLanguages"]["dart"], 1,
        "{path_val}"
    );

    // `myelum map` on the same repo must exit 3, exclude VENDOR/.env.dart/.dart, and list all 3 languages.
    let html_out = tmp.path().join("poly.html");
    let repo_str = repo.to_str().expect("repo utf8");
    let html_str = html_out.to_str().expect("html utf8");
    let map_out = run_myelum(
        &repo,
        &data_dir,
        &[
            "map",
            "--root",
            repo_str,
            "--html",
            html_str,
            "--snapshots",
            "0",
            "--json",
        ],
    );
    assert_eq!(map_out.status.code(), Some(3));
    assert!(!html_out.exists());
    let map_val = parse_stdout_json(&map_out);
    assert_eq!(
        map_val["error"]["details"]["unsupported_languages"]["dart"],
        1
    );
    assert_eq!(
        map_val["error"]["details"]["unsupported_languages"]["scala"],
        1
    );
    assert_eq!(
        map_val["error"]["details"]["unsupported_languages"]["zig"],
        1
    );
}
