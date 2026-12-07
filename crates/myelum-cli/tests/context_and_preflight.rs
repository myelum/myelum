#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines
)]
//! Integration tests for unified `myelum context` and `myelum preflight --pack`.

use std::fmt::Write as _;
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

fn run_myelum(cwd: &Path, data_dir: &Path, args: &[&str]) -> Output {
    Command::new(myelum_bin())
        .current_dir(cwd)
        .args(args)
        .env("ENGRAM_DATA_DIR", data_dir)
        .env("HOME", data_dir)
        .env_remove("MYELUM_OFFLINE")
        .env_remove("DECIDE_OFFLINE")
        .env_remove("ENGRAM_RERANK_OFFLINE")
        .env_remove("MYELUM_NO_REFLEX")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove("GEMINI_API_KEY")
        .stdin(Stdio::null())
        .output()
        .expect("spawn myelum")
}

fn parse_json(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text).unwrap_or_else(|err| {
        panic!(
            "invalid JSON ({err}):\nstdout: {text}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn git(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["-c", "user.name=admin", "-c", "user.email=admin@localhost"])
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?} failed");
}

fn seed_repo_with_callers(repo: &Path, data_dir: &Path) {
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    git(repo, &["init", "-q", "-b", "main"]);

    fs::write(
        repo.join("src/core.rs"),
        "pub fn compute_price(units: u64, rate: u64) -> u64 {\n\
         \x20   let raw_total = units.saturating_mul(rate);\n\
         \x20   let with_fee = raw_total.saturating_add(5);\n\
         \x20   with_fee\n\
         }\n\n\
         pub fn untouched_helper(x: u64) -> u64 {\n\
         \x20   let untouched_body_marker = x.wrapping_mul(11);\n\
         \x20   let step_two = untouched_body_marker.wrapping_add(3);\n\
         \x20   step_two\n\
         }\n",
    )
    .expect("write core.rs");

    let mut caller = String::from("use crate::core::compute_price;\n\n");
    caller.push_str("pub fn checkout(units: u64) -> u64 {\n");
    caller.push_str("    let far_prelude_marker = units + 1;\n");
    for i in 0..8 {
        let _ = writeln!(caller, "    let early_{i} = far_prelude_marker + {i};");
    }
    caller.push_str("    let near_before_2 = early_7 + 1;\n");
    caller.push_str("    let near_before_1 = near_before_2 + 1;\n");
    caller.push_str("    let billed = compute_price(units, near_before_1);\n");
    caller.push_str("    let near_after_1 = billed + 1;\n");
    caller.push_str("    let near_after_2 = near_after_1 + 1;\n");
    for i in 0..8 {
        let _ = writeln!(caller, "    let late_{i} = near_after_2 + {i};");
    }
    caller.push_str("    let far_epilogue_marker = late_7;\n");
    caller.push_str("    far_epilogue_marker\n}\n");
    fs::write(repo.join("src/caller.rs"), caller).expect("write caller.rs");

    git(repo, &["add", "."]);
    git(repo, &["commit", "-q", "-m", "seed"]);

    let init = run_myelum(repo, data_dir, &["memory", "init"]);
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let idx = run_myelum(repo, data_dir, &["admin", "index", "--all"]);
    assert!(
        idx.status.success(),
        "index failed: {}",
        String::from_utf8_lossy(&idx.stderr)
    );

    // Record a global pinned invariant and a non-pinned hot memory.
    let mem_pin = run_myelum(
        repo,
        data_dir,
        &[
            "remember",
            "--kind",
            "decision",
            "--title",
            "Price arithmetic",
            "--text",
            "Always keep price arithmetic saturating",
            "--pin",
        ],
    );
    assert!(
        mem_pin.status.success(),
        "remember pin failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mem_pin.stdout),
        String::from_utf8_lossy(&mem_pin.stderr)
    );

    let mem_hot = run_myelum(
        repo,
        data_dir,
        &[
            "remember",
            "--kind",
            "finding",
            "--title",
            "Checkout note",
            "--text",
            "Initial hot note about checkout flow",
            "--scope",
            "src/caller.rs",
        ],
    );
    assert!(
        mem_hot.status.success(),
        "remember hot failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mem_hot.stdout),
        String::from_utf8_lossy(&mem_hot.stderr)
    );
}

#[test]
fn context_packs_target_discovered_callers_call_sites_within_unified_budget() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);

    let out = run_myelum(
        &repo,
        &data_dir,
        &[
            "context",
            "--path",
            "src/core.rs",
            "--budget",
            "900",
            "--json",
        ],
    );
    assert!(
        out.status.success(),
        "context failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = parse_json(&out);
    assert_eq!(body["ok"], true);
    assert_eq!(body["schema"], "myelum.context.v1");
    assert_eq!(body["budget_tokens"], 900);
    let emitted = body["emitted_tokens"].as_u64().expect("emitted_tokens");
    assert!(emitted <= 900, "exceeded budget: {body}");

    let callers = body["callers"].as_array().expect("callers array");
    assert!(
        callers.iter().any(|v| v.as_str() == Some("src/caller.rs")),
        "expected src/caller.rs discovered via impact --blast: {body}"
    );
    let call_sites = body["call_sites"].as_array().expect("call_sites array");
    assert!(
        call_sites
            .iter()
            .any(|v| v["path"].as_str() == Some("src/caller.rs")),
        "expected call_sites for src/caller.rs: {body}"
    );

    let text = body["text"].as_str().expect("text");
    assert!(
        text.len().div_ceil(4) <= 900,
        "rendered text exceeds budget: {} tokens",
        text.len().div_ceil(4)
    );
    assert!(
        text.contains("Always keep price arithmetic saturating"),
        "pinned memory missing:\n{text}"
    );
    assert!(
        text.contains("let billed = compute_price(units, near_before_1);"),
        "caller call site missing:\n{text}"
    );
    assert!(
        !text.contains("far_prelude_marker = units + 1"),
        "caller non-context prelude should be folded:\n{text}"
    );
}

#[test]
fn context_prelude_stays_byte_identical_across_volatile_memories_and_body_edits() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);

    let first_out = run_myelum(
        &repo,
        &data_dir,
        &[
            "context",
            "--path",
            "src/core.rs",
            "--budget",
            "1500",
            "--json",
        ],
    );
    assert!(
        first_out.status.success(),
        "first context failed: {}",
        String::from_utf8_lossy(&first_out.stderr)
    );
    let first = parse_json(&first_out);

    // Mutate volatile hot memories and edit a function body (keeping signatures unchanged).
    let added = run_myelum(
        &repo,
        &data_dir,
        &[
            "remember",
            "--kind",
            "finding",
            "--title",
            "Turn 2 note",
            "--text",
            "Volatile turn-2 finding that must live in the dynamic tail",
            "--scope",
            "src/core.rs",
        ],
    );
    assert!(
        added.status.success(),
        "remember turn-2 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&added.stdout),
        String::from_utf8_lossy(&added.stderr)
    );

    let updated_core = fs::read_to_string(repo.join("src/core.rs"))
        .expect("read core.rs")
        .replace(
            "let with_fee = raw_total.saturating_add(5);",
            "let with_fee = raw_total.saturating_add(9); // edited_body_v2",
        );
    fs::write(repo.join("src/core.rs"), updated_core).expect("write updated core.rs");

    let second_out = run_myelum(
        &repo,
        &data_dir,
        &[
            "context",
            "--path",
            "src/core.rs",
            "--budget",
            "1500",
            "--json",
        ],
    );
    assert!(
        second_out.status.success(),
        "second context failed: {}",
        String::from_utf8_lossy(&second_out.stderr)
    );
    let second = parse_json(&second_out);

    let p1 = first["prelude"].as_str().expect("first prelude");
    let p2 = second["prelude"].as_str().expect("second prelude");
    assert!(!p1.is_empty(), "prelude must be non-empty");
    assert_eq!(
        p1, p2,
        "byte-stable prelude drifted across volatile memory / body edit!"
    );

    let d2 = second["dynamic"].as_str().expect("second dynamic");
    assert!(
        d2.contains("Volatile turn-2 finding"),
        "volatile hot memory missing from dynamic tail:\n{d2}"
    );
    assert!(
        d2.contains("edited_body_v2"),
        "edited target body missing from dynamic tail:\n{d2}"
    );

    // --since HEAD keeps modified compute_price full while folding untouched_helper.
    let since_out = run_myelum(
        &repo,
        &data_dir,
        &[
            "context",
            "--path",
            "src/core.rs",
            "--since",
            "HEAD",
            "--budget",
            "1500",
        ],
    );
    assert!(
        since_out.status.success(),
        "context --since failed: {}",
        String::from_utf8_lossy(&since_out.stderr)
    );
    let since_text = String::from_utf8_lossy(&since_out.stdout);
    assert!(since_text.contains("edited_body_v2"), "{since_text}");
    assert!(
        !since_text.contains("untouched_body_marker"),
        "unchanged function should fold under --since HEAD:\n{since_text}"
    );
}

#[test]
fn preflight_pack_embeds_packed_context_and_respects_offline() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);

    let out = run_myelum(
        &repo,
        &data_dir,
        &[
            "preflight",
            "--offline",
            "--path",
            "src/core.rs",
            "--brief",
            "adjust price fee",
            "--budget",
            "1200",
            "--pack",
        ],
    );
    assert!(
        out.status.success(),
        "preflight --pack failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let env = parse_json(&out);
    assert_eq!(env["ok"], true);
    assert_eq!(env["schema"], "myelum.preflight.v1");
    assert_eq!(env["offline"], true);
    assert_eq!(env["sockets_dialed"], 0);

    let packed = &env["packed"];
    assert!(packed.is_object(), "expected packed object in {env}");
    assert_eq!(packed["schema"], "myelum.context.v1");
    assert!(
        packed["prelude"]
            .as_str()
            .unwrap_or("")
            .contains("Always keep price arithmetic saturating"),
        "packed prelude missing pinned memory: {packed}"
    );
    assert!(
        packed["dynamic"]
            .as_str()
            .unwrap_or("")
            .contains("compute_price(units, near_before_1)"),
        "packed dynamic missing caller call site: {packed}"
    );
}
