//! Conformance tests for Engram v1.6.2:
//! 1. Pin-budget telemetry in `status` (`pinnedCount`, `pinnedTokens`, `bootBudgetTokens`,
//!    >50% hint) and one-shot `engram unpin --id <ID>` CLI shorthand.
//! 2. L2 ergonomics: cold auto-index on `recall`, `--read-only` hint without cache write,
//!    directory-prefix `recall --path <dir>`, and `status` L2 readiness (`indexedFiles`,
//!    `cacheStale`).
//! 3. Binary version reports package version.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "end-to-end conformance tests"
)]

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

#[derive(Debug, PartialEq, Eq)]
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

struct Project {
    repo: TempDir,
    data: TempDir,
}

impl Project {
    fn new_git() -> Self {
        let repo = TempDir::new().unwrap();
        let data = TempDir::new().unwrap();
        git(repo.path(), &["init", "-b", "main"]);
        git(repo.path(), &["config", "user.email", "admin@localhost"]);
        git(repo.path(), &["config", "user.name", "admin"]);
        fs::create_dir_all(repo.path().join("src")).unwrap();
        fs::write(
            repo.path().join("src/lib.rs"),
            "pub fn ping() -> u8 { 1 }\n",
        )
        .unwrap();
        git(repo.path(), &["add", "."]);
        git(repo.path(), &["commit", "-m", "initial"]);

        let p = Self { repo, data };
        p.ok(&["init"]);
        p
    }

    fn run(&self, args: &[&str]) -> Run {
        let out = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", self.data.path().join("engram-data"))
            .current_dir(self.repo.path())
            .arg("--root")
            .arg(self.repo.path())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("engram spawn");
        Run {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn ok(&self, args: &[&str]) -> Value {
        let run = self.run(args);
        assert_eq!(run.code, Some(0), "{args:?}: {run:?}");
        serde_json::from_str(run.stdout.trim()).expect("valid json")
    }

    fn err_json(&self, args: &[&str]) -> (Value, i32) {
        let run = self.run(args);
        let code = run.code.expect("exit code");
        assert_ne!(code, 0, "expected failure for {args:?}: {run:?}");
        (
            serde_json::from_str(run.stdout.trim()).expect("valid error json"),
            code,
        )
    }
}

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .expect("git spawn");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn v162_pin_budget_telemetry_and_unpin_shorthand() {
    let p = Project::new_git();

    // Empty repo: pinnedCount=0, pinnedTokens=0, bootBudgetTokens=4096.
    let st0 = p.ok(&["status"]);
    let h0 = &st0["data"]["health"];
    assert_eq!(h0["pinnedCount"], 0, "{h0}");
    assert_eq!(h0["pinnedTokens"], 0, "{h0}");
    assert_eq!(h0["bootBudgetTokens"], 4096, "{h0}");

    // Seed scoped pinned memories totaling > 2048 reference tokens.
    let filler = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu ".repeat(14);
    let mut ids = Vec::new();
    for i in 0..14 {
        let id = format!("F-PIN-{i:02}");
        let title = format!("Scoped pin finding {i}");
        p.ok(&[
            "remember", "--kind", "finding", "--id", &id, "--title", &title, "--text", &filler,
            "--pin", "--scope", "src/",
        ]);
        ids.push(id);
    }

    let st_heavy = p.ok(&["status"]);
    let h_heavy = &st_heavy["data"]["health"];
    let pinned_tokens = h_heavy["pinnedTokens"].as_u64().unwrap();
    assert_eq!(h_heavy["pinnedCount"], 14, "{h_heavy}");
    assert!(
        pinned_tokens > 2048,
        "expected >2048 pinned tokens, got {pinned_tokens}: {h_heavy}"
    );
    assert_eq!(h_heavy["bootBudgetTokens"], 4096, "{h_heavy}");
    let hints: Vec<&str> = h_heavy["hints"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        hints.iter().any(|h| h.contains("unpin")),
        "expected actionable unpin hint when pinnedTokens > 2048: {hints:?}"
    );

    // `--read-only unpin` is denied.
    let (ro_unpin, code) = p.err_json(&["--read-only", "unpin", "--id", "F-PIN-00"]);
    assert_eq!(code, 2, "{ro_unpin}");
    assert_eq!(ro_unpin["error"]["code"], "permission_denied", "{ro_unpin}");

    // Unpin via `--id` and positional ID + custom `--message`.
    let u0 = p.ok(&["unpin", "--id", "F-PIN-00"]);
    assert!(u0["data"]["snapshot"].is_string(), "{u0}");
    let u1 = p.ok(&["unpin", "F-PIN-01", "--message", "curate stale finding"]);
    assert!(u1["data"]["snapshot"].is_string(), "{u1}");

    // Inspect confirms F-PIN-00 is unpinned while preserving its text.
    let insp = p.ok(&["inspect", "--kind", "memory", "--id", "F-PIN-00"]);
    assert_eq!(insp["data"]["item"]["pinned"], false, "{insp}");

    // Unpin remaining pins until pinnedTokens <= 2048 and verify hint disappears.
    for id in &ids[2..] {
        p.ok(&["unpin", "--id", id]);
    }
    let st_clean = p.ok(&["status"]);
    let h_clean = &st_clean["data"]["health"];
    assert_eq!(h_clean["pinnedCount"], 0, "{h_clean}");
    assert_eq!(h_clean["pinnedTokens"], 0, "{h_clean}");
    let hints_clean: Vec<&str> = h_clean["hints"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !hints_clean.iter().any(|h| h.contains("unpin")),
        "unpin hint must clear once below threshold: {hints_clean:?}"
    );
}

#[test]
fn v162_l2_auto_index_dir_prefix_and_status_readiness() {
    let p = Project::new_git();

    // Populate a multi-crate tree with >4 files (exceeding old 4-file bounded discovery cap).
    let files = [
        (
            "crates/alpha/src/a1.rs",
            "pub fn handle_event() {}\npub fn alpha_one() {}\n",
        ),
        ("crates/alpha/src/a2.rs", "pub fn alpha_two() {}\n"),
        ("crates/alpha/src/a3.rs", "pub fn alpha_three() {}\n"),
        ("crates/alpha/src/a4.rs", "pub fn alpha_four() {}\n"),
        ("crates/alpha/src/a5.rs", "pub fn alpha_five() {}\n"),
        (
            "crates/beta/src/sub/b1.rs",
            "pub fn handle_event() {}\npub fn beta_target() {}\n",
        ),
        ("crates/beta/src/sub/b2.rs", "pub fn beta_helper() {}\n"),
        (
            "crates/beta_extra/src/e1.rs",
            "pub fn handle_event() {}\npub fn beta_extra_fn() {}\n",
        ),
    ];
    for (rel, content) in files {
        let full = p.repo.path().join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, content).unwrap();
    }
    git(p.repo.path(), &["add", "."]);
    git(p.repo.path(), &["commit", "-m", "add crates"]);

    // 1. Cold status reports indexedFiles=0 and cacheStale=true.
    let st_cold = p.ok(&["--read-only", "status"]);
    assert_eq!(st_cold["data"]["indexedFiles"], 0, "{st_cold}");
    assert_eq!(st_cold["data"]["cacheStale"], true, "{st_cold}");

    // 2. `--read-only recall` (global and directory-prefix) never creates cache.db and returns an indexHint.
    let ro_rec = p.ok(&["--read-only", "recall", "beta_target"]);
    assert_eq!(ro_rec["data"]["items"], json!([]), "{ro_rec}");
    assert!(
        ro_rec["data"]["indexHint"]
            .as_str()
            .is_some_and(|h| h.contains("index")),
        "read-only cold recall must include indexHint: {ro_rec}"
    );
    let ro_dir = p.ok(&[
        "--read-only",
        "recall",
        "handle_event",
        "--path",
        "crates/beta",
    ]);
    assert_eq!(ro_dir["data"]["items"], json!([]), "{ro_dir}");
    assert!(
        ro_dir["data"]["indexHint"]
            .as_str()
            .is_some_and(|h| h.contains("index")),
        "read-only cold dir recall must include indexHint: {ro_dir}"
    );
    let ro_out = p.ok(&["--read-only", "outline", "crates/beta/src/sub/b1.rs"]);
    assert_eq!(
        ro_out["data"]["items"][0]["name"], "handle_event",
        "{ro_out}"
    );
    assert!(
        ro_out["data"]["indexHint"]
            .as_str()
            .is_some_and(|h| h.contains("index")),
        "read-only cold outline must include indexHint: {ro_out}"
    );
    let st_still_cold = p.ok(&["--read-only", "status"]);
    assert_eq!(st_still_cold["data"]["indexedFiles"], 0, "{st_still_cold}");

    // 3. Normal `recall` on cold cache auto-indexes and finds `beta_target` on the FIRST call!
    let rec = p.ok(&["recall", "beta_target"]);
    let items = rec["data"]["items"].as_array().unwrap();
    assert_eq!(
        items.len(),
        1,
        "cold auto-index must find beta_target: {rec}"
    );
    assert_eq!(items[0]["path"], "crates/beta/src/sub/b1.rs");
    assert_eq!(items[0]["name"], "beta_target");

    // 4. Directory prefix `recall --path crates/beta` (and trailing slash `crates/beta/`)
    //    matches ONLY `crates/beta/...`, excluding `crates/alpha` and `crates/beta_extra`!
    for dir_arg in ["crates/beta", "crates/beta/"] {
        let dir_rec = p.ok(&["recall", "handle_event", "--path", dir_arg]);
        let dir_items = dir_rec["data"]["items"].as_array().unwrap();
        assert_eq!(
            dir_items.len(),
            1,
            "dir prefix {dir_arg} must match only crates/beta: {dir_rec}"
        );
        assert_eq!(dir_items[0]["path"], "crates/beta/src/sub/b1.rs");
    }

    // 5. Editing a file inside `crates/beta` is immediately visible to `recall --path crates/beta`
    //    without manually running `engram index`.
    fs::write(
        p.repo.path().join("crates/beta/src/sub/b1.rs"),
        "pub fn handle_event() {}\npub fn beta_target() {}\npub fn freshly_added_beta_fn() {}\n",
    )
    .unwrap();
    let fresh = p.ok(&["recall", "freshly_added_beta_fn", "--path", "crates/beta"]);
    assert_eq!(
        fresh["data"]["items"][0]["name"], "freshly_added_beta_fn",
        "dir-prefix recall must auto-refresh edited file: {fresh}"
    );

    // 6. Full index warms `status` (`indexedFiles >= 9`, `cacheStale: false`), and a new git commit
    //    flips `cacheStale` back to `true`.
    p.ok(&["admin", "index", "--all"]);
    let st_warm = p.ok(&["status"]);
    assert!(
        st_warm["data"]["indexedFiles"].as_u64().unwrap() >= 9,
        "{st_warm}"
    );
    assert_eq!(st_warm["data"]["cacheStale"], false, "{st_warm}");

    fs::write(
        p.repo.path().join("crates/beta/src/sub/b3.rs"),
        "pub fn after_commit_fn() {}\n",
    )
    .unwrap();
    git(p.repo.path(), &["add", "."]);
    git(p.repo.path(), &["commit", "-m", "add b3"]);
    let st_stale = p.ok(&["status"]);
    assert_eq!(st_stale["data"]["cacheStale"], true, "{st_stale}");
}

#[test]
fn binary_reports_package_version() {
    let p = Project::new_git();
    let ver = p.run(&["--version"]);
    assert_eq!(ver.code, Some(0), "{ver:?}");
    assert_eq!(
        ver.stdout.trim_end(),
        concat!("engram ", env!("CARGO_PKG_VERSION"))
    );
}
