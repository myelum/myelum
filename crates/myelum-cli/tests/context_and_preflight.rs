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

#[cfg(feature = "reflex")]
mod common;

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

fn context_json(repo: &Path, data_dir: &Path, args: &[&str]) -> Value {
    let mut argv = vec!["context", "--json"];
    argv.extend_from_slice(args);
    let out = run_myelum(repo, data_dir, &argv);
    assert!(
        out.status.success(),
        "context {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    parse_json(&out)
}

fn str_at<'a>(body: &'a Value, key: &str) -> &'a str {
    body[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing {key}: {body}"))
}

fn strings(body: &Value) -> Vec<&str> {
    body.as_array()
        .expect("array")
        .iter()
        .filter_map(Value::as_str)
        .collect()
}

/// Body of one `## <name>` section, up to the next section or marker.
fn section_of<'a>(text: &'a str, name: &str) -> &'a str {
    let heading = format!("## {name}\n");
    let Some(start) = text.find(&heading) else {
        return "";
    };
    let rest = &text[start + heading.len()..];
    rest[..rest.find("\n\n## ").unwrap_or(rest.len())].trim_end()
}

fn write_companions(repo: &Path) {
    for name in ["zeta", "alpha"] {
        fs::write(
            repo.join(format!("src/{name}.rs")),
            format!(
                "pub fn {name}_entry(v: u64) -> u64 {{\n    let {name}_body_marker = v + 1;\n    \
                 {name}_body_marker\n}}\n"
            ),
        )
        .expect("write companion");
    }
}

fn write_big_target(repo: &Path) {
    let mut big = String::new();
    for i in 0..30 {
        let _ = writeln!(
            big,
            "pub fn stage_{i}(input: u64) -> u64 {{\n    let doubled = input.saturating_mul(2);\n    \
             let shifted = doubled.saturating_add({i});\n    let masked = shifted & 0xffff;\n    \
             masked\n}}\n"
        );
    }
    fs::write(repo.join("src/big.rs"), big).expect("write big.rs");
}

/// Every ledger figure must agree with the emitted text and with the other figures.
fn assert_ledger_reconciles(body: &Value, budget: u64) {
    let text = str_at(body, "text");
    let emitted = (text.len() as u64).div_ceil(4);
    let ledger = &body["budget_ledger"];
    assert!(emitted <= budget, "over budget {budget}: {body}");
    assert_eq!(body["emitted_tokens"], emitted, "{body}");
    assert_eq!(ledger["requested_tokens"], budget, "{body}");
    assert_eq!(ledger["emitted_tokens"], emitted, "{body}");
    assert_eq!(ledger["headroom_tokens"], budget - emitted, "{body}");
    assert_eq!(ledger["truncated"], body["truncated"], "{body}");

    let (mut used_sum, mut allocated_sum, mut any_truncated) = (0, 0, false);
    for name in [
        "pinned_memories",
        "code_skeletons",
        "packed_code",
        "hot_memories",
        "blast_radius",
    ] {
        let section = &ledger["sections"][name];
        let used = section["used"].as_u64().expect("used");
        let allocated = section["allocated"].as_u64().expect("allocated");
        assert!(used <= allocated, "{name} overran its allocation: {body}");
        used_sum += used;
        allocated_sum += allocated;
        any_truncated |= section["truncated"].as_bool().expect("truncated");
    }
    let framing = ledger["sections"]["framing_overhead"]["used"]
        .as_u64()
        .expect("framing");
    assert_eq!(
        used_sum + framing,
        emitted,
        "ledger does not add up: {body}"
    );
    assert!(allocated_sum <= budget, "over-allocated: {body}");

    let truncated = body["truncated"].as_bool().expect("truncated");
    if any_truncated {
        assert!(truncated, "section truncation not surfaced: {body}");
    }
    if !truncated {
        assert!(strings(&body["expand_hints"]).is_empty(), "{body}");
        assert!(strings(&body["degraded_targets"]).is_empty(), "{body}");
        assert!(strings(&body["omitted_callers"]).is_empty(), "{body}");
        for (heading, key) in [
            ("Packed Code", "packed_code"),
            ("Hot Memories", "hot_memories"),
            ("Blast Radius", "blast_radius"),
        ] {
            let actual = (section_of(text, heading).len() as u64).div_ceil(4);
            assert_eq!(ledger["sections"][key]["used"], actual, "{key}: {body}");
        }
    }
    if text.contains("<!-- budget:") {
        let line = text
            .lines()
            .find(|l| l.starts_with("<!-- budget:"))
            .expect("ledger line");
        assert!(
            line.contains(&format!("used={emitted}/{budget} tok")),
            "{line}"
        );
        assert!(line.contains(&format!("truncated={truncated}")), "{line}");
        assert!(!str_at(body, "prelude").contains("<!-- budget:"), "{body}");
    }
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
    write_companions(&repo);
    let request = [
        "--path",
        "src/core.rs",
        "--skeleton",
        "src/alpha.rs",
        "--budget",
        "1500",
    ];
    let first = context_json(&repo, &data_dir, &request);
    assert_eq!(
        context_json(&repo, &data_dir, &request)["prelude"],
        first["prelude"],
        "prelude drifted across identical turns"
    );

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

    // A brand new caller changes the volatile caller set.
    fs::write(
        repo.join("src/refund.rs"),
        "use crate::core::compute_price;\n\npub fn refund() -> u64 {\n    compute_price(1, 1)\n}\n",
    )
    .expect("write refund.rs");
    git(&repo, &["add", "src/refund.rs"]);
    git(&repo, &["commit", "-q", "-m", "refund"]);
    let reindex = run_myelum(&repo, &data_dir, &["admin", "index", "--all"]);
    assert!(reindex.status.success(), "reindex failed");

    let second = context_json(&repo, &data_dir, &request);
    assert!(
        strings(&second["callers"]).contains(&"src/refund.rs"),
        "new caller not discovered: {second}"
    );
    assert_ne!(first["dynamic"], second["dynamic"]);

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
    assert!(
        !packed["prelude"]
            .as_str()
            .unwrap_or("")
            .contains("compute_price"),
        "target repeated in packed prelude: {packed}"
    );
    assert_ledger_reconciles(packed, 1200);

    // `path:symbol` targets keep their blast radius, and truncation metadata is surfaced.
    let out = run_myelum(
        &repo,
        &data_dir,
        &[
            "preflight",
            "--offline",
            "--path",
            "src/core.rs:compute_price",
            "--budget",
            "200",
            "--pack",
        ],
    );
    assert!(out.status.success(), "symbol preflight failed");
    let env = parse_json(&out);
    assert_eq!(env["sockets_dialed"], 0);
    assert_eq!(env["offline"], true);
    assert_eq!(env["impact"]["ok"], true, "{env}");
    let packed = &env["packed"];
    assert!(
        strings(&packed["callers"]).contains(&"src/caller.rs"),
        "{packed}"
    );
    assert_eq!(packed["truncated"], true, "{packed}");
    assert!(!strings(&packed["expand_hints"]).is_empty(), "{packed}");
    assert_ledger_reconciles(packed, 200);
}

#[test]
fn target_files_are_never_repeated_between_prelude_and_packed_code() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);
    let absolute = repo.join("src/core.rs");
    let absolute = absolute.to_str().expect("utf8 path");

    for budget in ["200", "400", "1200", "4000"] {
        // Asking for a target as a companion (any spelling) must not duplicate it.
        let body = context_json(
            &repo,
            &data_dir,
            &[
                "--path",
                "src/core.rs",
                "--path",
                "src/caller.rs",
                "--skeleton",
                "./src/core.rs",
                "--skeleton",
                absolute,
                "--skeleton",
                "src/caller.rs",
                "--budget",
                budget,
            ],
        );
        let prelude = str_at(&body, "prelude");
        assert!(
            !prelude.contains("## Code Skeletons"),
            "{budget}: {prelude}"
        );
        for code in [
            "compute_price",
            "untouched_helper",
            "fn checkout",
            "src/core.rs",
        ] {
            assert!(!prelude.contains(code), "{budget} leaked {code}: {prelude}");
        }
        assert_eq!(
            body["budget_ledger"]["sections"]["code_skeletons"]["used"],
            0
        );
        assert!(
            str_at(&body, "dynamic").contains("## Packed Code"),
            "{budget}: {body}"
        );
    }

    let body = context_json(
        &repo,
        &data_dir,
        &["--path", "src/core.rs", "--budget", "1200"],
    );
    let text = str_at(&body, "text");
    assert_eq!(
        text.matches("pub fn untouched_helper").count(),
        1,
        "target code must appear exactly once:\n{text}"
    );
}

#[test]
fn companion_skeletons_are_sorted_confined_deduped_and_replace_caller_sections() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);
    write_companions(&repo);

    let base = ["--path", "src/core.rs", "--budget", "1500"];
    let forward = [
        &base[..],
        &["--skeleton", "src/zeta.rs", "--skeleton", "src/alpha.rs"],
    ]
    .concat();
    let reversed = [
        &base[..],
        &[
            "--skeleton",
            "src/alpha.rs",
            "--skeleton",
            "src/zeta.rs",
            "--skeleton",
            "./src/alpha.rs",
        ],
    ]
    .concat();
    let body = context_json(&repo, &data_dir, &forward);
    let prelude = str_at(&body, "prelude");
    assert_eq!(
        prelude,
        str_at(&context_json(&repo, &data_dir, &reversed), "prelude")
    );

    let skeletons = section_of(prelude, "Code Skeletons");
    let alpha = skeletons
        .find("pub fn alpha_entry")
        .expect("alpha skeleton");
    let zeta = skeletons.find("pub fn zeta_entry").expect("zeta skeleton");
    assert!(alpha < zeta, "companions must be path-sorted:\n{prelude}");
    assert_eq!(skeletons.matches("alpha_entry").count(), 1, "{prelude}");
    assert!(
        !prelude.contains("body_marker"),
        "bodies must fold:\n{prelude}"
    );
    assert!(!str_at(&body, "dynamic").contains("alpha_entry"), "{body}");
    assert!(
        body["budget_ledger"]["sections"]["code_skeletons"]["used"].as_u64() > Some(0),
        "{body}"
    );
    assert_ledger_reconciles(&body, 1500);

    // A companion that is also a blast caller keeps one skeleton; its call site stays located.
    let caller = context_json(
        &repo,
        &data_dir,
        &[&base[..], &["--skeleton", "src/caller.rs"]].concat(),
    );
    assert!(
        str_at(&caller, "prelude").contains("pub fn checkout"),
        "{caller}"
    );
    let dynamic = str_at(&caller, "dynamic");
    assert!(
        !section_of(dynamic, "Packed Code").contains("checkout"),
        "{dynamic}"
    );
    assert!(
        section_of(dynamic, "Blast Radius").contains("src/caller.rs:15(compute_price)"),
        "{dynamic}"
    );

    // Root confinement: traversal, absolute escapes, and symlink escapes all fail.
    let outside = tmp.path().join("outside.rs");
    fs::write(&outside, "pub fn secret_outside() {}\n").expect("write outside");
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut escapes = vec![
        "../outside.rs".to_owned(),
        outside.to_str().expect("utf8").to_owned(),
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, repo.join("src/link.rs")).expect("symlink");
        escapes.push("src/link.rs".to_owned());
    }
    for escape in &escapes {
        let out = run_myelum(
            &repo,
            &data_dir,
            &["context", "--path", "src/core.rs", "--skeleton", escape],
        );
        assert!(!out.status.success(), "{escape} was accepted");
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains("secret_outside"),
            "{escape} leaked"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("does not exist inside root"),
            "{escape}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn budget_ledger_reconciles_across_budgets() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);
    write_companions(&repo);
    write_big_target(&repo);

    for budget in [
        4_u64, 5, 20, 40, 60, 128, 200, 300, 500, 900, 1200, 4000, 20_000,
    ] {
        let raw = budget.to_string();
        for target in ["src/core.rs", "src/big.rs"] {
            let body = context_json(
                &repo,
                &data_dir,
                &[
                    "--path",
                    target,
                    "--skeleton",
                    "src/alpha.rs",
                    "--budget",
                    &raw,
                ],
            );
            assert_ledger_reconciles(&body, budget);
        }
    }

    let roomy = context_json(
        &repo,
        &data_dir,
        &["--path", "src/core.rs", "--budget", "4000"],
    );
    assert_eq!(roomy["truncated"], false, "{roomy}");
    assert!(
        str_at(&roomy, "text").contains("truncated=false"),
        "{roomy}"
    );

    let tiny = context_json(
        &repo,
        &data_dir,
        &["--path", "src/core.rs", "--budget", "60"],
    );
    assert_eq!(tiny["truncated"], true, "{tiny}");
    assert!(
        str_at(&tiny, "text").contains("// [context truncated to fit budget_tokens=60]"),
        "missing explicit marker: {tiny}"
    );
    assert_eq!(
        strings(&tiny["degraded_targets"]),
        ["src/core.rs"],
        "{tiny}"
    );
}

#[test]
fn truncation_is_surfaced_and_the_suggested_budget_actually_restores_the_target() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);
    write_big_target(&repo);

    let body = context_json(
        &repo,
        &data_dir,
        &["--path", "src/big.rs", "--budget", "500"],
    );
    assert_ledger_reconciles(&body, 500);
    assert_eq!(body["truncated"], true, "{body}");
    assert_eq!(
        body["budget_ledger"]["sections"]["packed_code"]["truncated"],
        true
    );
    assert!(
        body["budget_ledger"]["sections"]["packed_code"]["folded_items"].as_u64() > Some(0),
        "{body}"
    );
    assert_eq!(strings(&body["degraded_targets"]), ["src/big.rs"], "{body}");
    assert!(str_at(&body, "text").contains("clipped=code"), "{body}");
    let hints = strings(&body["expand_hints"]);
    assert!(
        hints.contains(&"myelum lens read src/big.rs --from 1 --to 100"),
        "{hints:?}"
    );
    let rerun = hints
        .iter()
        .find(|h| h.starts_with("myelum context "))
        .expect("rerun hint");

    let args: Vec<&str> = rerun.split_whitespace().skip(2).collect();
    let expanded = context_json(&repo, &data_dir, &args);
    assert!(
        strings(&expanded["degraded_targets"]).is_empty(),
        "{expanded}"
    );
    assert_eq!(
        expanded["budget_ledger"]["sections"]["packed_code"]["truncated"], false,
        "{expanded}"
    );

    // A symbol target folds its siblings by design: that is not budget truncation.
    let symbol = context_json(
        &repo,
        &data_dir,
        &["--path", "src/big.rs:stage_3", "--budget", "4000"],
    );
    assert!(strings(&symbol["degraded_targets"]).is_empty(), "{symbol}");
    assert_eq!(
        symbol["budget_ledger"]["sections"]["packed_code"]["truncated"], false,
        "{symbol}"
    );

    // Callers that do not fit are named, and the packed section says so itself.
    let tight = context_json(
        &repo,
        &data_dir,
        &["--path", "src/core.rs", "--budget", "200"],
    );
    assert_eq!(
        strings(&tight["omitted_callers"]),
        ["src/caller.rs"],
        "{tight}"
    );
    assert!(
        str_at(&tight, "dynamic").contains("// [truncated"),
        "{tight}"
    );
}

#[test]
fn blast_radius_dedupes_gates_and_locates_direct_callers() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo.toml");

    let body = context_json(
        &repo,
        &data_dir,
        &[
            "--path",
            "src/core.rs",
            "--path",
            "src/caller.rs",
            "--budget",
            "4000",
        ],
    );
    let blast = section_of(str_at(&body, "dynamic"), "Blast Radius");
    let gates: Vec<&str> = blast.lines().filter(|l| l.contains("gate(")).collect();
    assert!(gates.len() > 1, "expected gates for both files:\n{blast}");
    let unique: std::collections::BTreeSet<&str> = gates.iter().copied().collect();
    assert_eq!(unique.len(), gates.len(), "repeated gate:\n{blast}");
    assert_eq!(blast.matches("cargo fmt --all").count(), 1, "{blast}");
    assert_eq!(blast.matches("cargo nextest run").count(), 1, "{blast}");

    let core = blast
        .lines()
        .find(|l| l.starts_with("- src/core.rs:"))
        .expect("core line");
    assert!(core.contains("direct_callers=1"), "{blast}");
    assert!(core.contains("git_co_changed=[src/caller.rs"), "{blast}");
    assert!(
        blast.contains("- src/caller.rs: direct_callers=0"),
        "{blast}"
    );
    assert!(
        blast.contains("callers: src/caller.rs:15(compute_price)"),
        "{blast}"
    );
    assert!(!blast.contains(" co_changed="), "{blast}");
}

/// Runs a `myelum lens read ...` hint and checks it printed every line it names, untruncated.
fn assert_read_hint_is_complete(repo: &Path, data_dir: &Path, hint: &str, file: &str) {
    let words: Vec<&str> = hint.split_whitespace().collect();
    assert_eq!(words[..3], ["myelum", "lens", "read"], "{hint}");
    let value = |name: &str| -> usize {
        let at = words.iter().position(|w| *w == name).expect(name);
        words[at + 1].parse().expect("line number")
    };
    let (from, to) = (value("--from"), value("--to"));
    let out = run_myelum(repo, data_dir, &words[1..]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stderr.is_empty(),
        "{hint}: {stderr}"
    );
    let source = fs::read_to_string(repo.join(file)).expect("read source");
    let expected: String = source
        .split_inclusive('\n')
        .enumerate()
        .skip(from - 1)
        .take(to + 1 - from)
        .map(|(idx, line)| format!("{}: {line}", idx + 1))
        .collect();
    assert_eq!(String::from_utf8_lossy(&out.stdout), expected, "{hint}");
}

#[test]
fn tiny_budgets_are_rejected_or_state_a_complete_omission_marker() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    write_big_target(&repo);
    let complete = [
        "// [context truncated to fit budget_tokens=",
        "// [truncated; budget_tokens=",
        "// [truncated]",
    ];
    for budget in 1..=10_u64 {
        let raw = budget.to_string();
        let plain = run_myelum(
            &repo,
            &data_dir,
            &["context", "--path", "src/big.rs", "--budget", &raw],
        );
        let stdout = String::from_utf8_lossy(&plain.stdout);
        let stderr = String::from_utf8_lossy(&plain.stderr);
        if budget < 4 {
            // No budget under 4 tokens can say anything was left out: refuse it outright.
            assert_eq!(plain.status.code(), Some(2), "budget {budget}: {stdout}");
            assert!(stdout.is_empty(), "budget {budget} emitted {stdout:?}");
            assert!(stderr.contains("4-token minimum"), "{stderr}");
            continue;
        }
        assert!(plain.status.success(), "budget {budget}: {stderr}");
        assert!((stdout.len() as u64).div_ceil(4) <= budget, "{stdout:?}");
        let marker = stdout.trim_end();
        assert!(
            complete.iter().any(|c| marker.starts_with(c)) && marker.ends_with(']'),
            "budget {budget} emitted a partial marker: {stdout:?}"
        );
        let body = context_json(
            &repo,
            &data_dir,
            &["--path", "src/big.rs", "--budget", &raw],
        );
        assert_ledger_reconciles(&body, budget);
        assert_eq!(body["truncated"], true, "{body}");
        assert_eq!(strings(&body["degraded_targets"]), ["src/big.rs"], "{body}");
    }
    let packed = run_myelum(
        &repo,
        &data_dir,
        &[
            "preflight",
            "--pack",
            "--offline",
            "--path",
            "src/big.rs",
            "--budget",
            "2",
        ],
    );
    let packed = parse_json(&packed);
    assert_eq!(packed["packed"]["ok"], false, "{packed}");
    assert!(
        str_at(&packed["packed"], "error").contains("4-token minimum"),
        "{packed}"
    );
}

#[test]
fn oversized_and_empty_targets_are_named_and_recovered_without_impossible_reruns() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    // Over 4.6 MB: more tokens than any 1,000,000-token rerun could restore.
    let line = "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor\n";
    fs::write(repo.join("big.txt"), line.repeat(60_000)).expect("write big.txt");
    fs::write(repo.join("empty.txt"), "").expect("write empty.txt");
    let pair = ["--path", "big.txt", "--path", "empty.txt", "--budget"];

    // Code gets under 32 tokens here, so targets are only validated; the oversized first file
    // overflows that validation pack, and the empty second file must still be named.
    let tiny = context_json(&repo, &data_dir, &[&pair[..], &["20"]].concat());
    assert_ledger_reconciles(&tiny, 20);
    assert_eq!(
        strings(&tiny["degraded_targets"]),
        ["big.txt", "empty.txt"],
        "{tiny}"
    );
    for budget in ["20", "2000"] {
        let body = context_json(&repo, &data_dir, &[&pair[..], &[budget]].concat());
        assert_eq!(body["truncated"], true, "{body}");
        let hints = strings(&body["expand_hints"]);
        assert!(
            hints
                .iter()
                .all(|h| !h.starts_with("myelum context") && !h.contains("1000000")),
            "{hints:?}"
        );
        let read = hints
            .iter()
            .find(|h| h.starts_with("myelum lens read big.txt"))
            .expect("read page hint");
        assert_read_hint_is_complete(&repo, &data_dir, read, "big.txt");
    }
}

#[cfg(unix)]
#[test]
fn colon_filenames_resolve_identically_for_impact_and_packing() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);
    fs::write(repo.join("src/a"), "pub fn foo() -> u32 {\n    1\n}\n").expect("write a");
    fs::write(
        repo.join("src/a:foo"),
        "pub fn literal_marker() -> u32 {\n    2\n}\n",
    )
    .expect("write a:foo");

    let literal = context_json(
        &repo,
        &data_dir,
        &["--path", "src/a:foo", "--budget", "4000"],
    );
    assert_eq!(strings(&literal["targets"]), ["src/a:foo"], "{literal}");
    let text = str_at(&literal, "text");
    assert!(
        text.contains("literal_marker") && !text.contains("pub fn foo"),
        "{text}"
    );
    // Impact never queries the prefix file `src/a` on behalf of the literal `src/a:foo`.
    assert!(!text.contains("- src/a: "), "{text}");

    let both = context_json(
        &repo,
        &data_dir,
        &["--path", "src/a:foo", "--path", "src/a", "--budget", "4000"],
    );
    assert_eq!(strings(&both["targets"]), ["src/a", "src/a:foo"], "{both}");
    assert_eq!(both["impact_ok"], true, "{both}");
    assert_eq!(
        strings(&both["impact_omitted_paths"]),
        ["src/a:foo"],
        "{both}"
    );
    assert_eq!(both["truncated"], true, "{both}");
    assert_eq!(
        both["budget_ledger"]["sections"]["blast_radius"]["truncated"], true,
        "{both}"
    );
    let blast = section_of(str_at(&both, "text"), "Blast Radius");
    assert!(blast.contains("- src/a: "), "{blast}");
    assert!(
        blast.contains("omitted unrepresentable path(s): src/a:foo"),
        "{blast}"
    );

    // Mixed representable + unrepresentable in `preflight --pack` also marks impact partial.
    let pre_both = parse_json(&run_myelum(
        &repo,
        &data_dir,
        &[
            "preflight",
            "--pack",
            "--offline",
            "--path",
            "src/a:foo",
            "--path",
            "src/a",
            "--budget",
            "4000",
        ],
    ));
    assert_eq!(pre_both["impact"]["ok"], true, "{pre_both}");
    assert_eq!(pre_both["impact"]["truncated"], true, "{pre_both}");
    assert_eq!(
        strings(&pre_both["packed"]["impact_omitted_paths"]),
        ["src/a:foo"],
        "{pre_both}"
    );
    assert_eq!(pre_both["packed"]["truncated"], true, "{pre_both}");

    // When blast is truncated with mixed valid + colon paths, the impact recovery hint
    // omits the colon filename so executing the hint succeeds against memory.
    let tight_both = context_json(
        &repo,
        &data_dir,
        &["--path", "src/a:foo", "--path", "src/a", "--budget", "30"],
    );
    let tight_hints = strings(&tight_both["expand_hints"]);
    let impact_hint = tight_hints
        .iter()
        .find(|h| h.starts_with("myelum impact --blast "))
        .unwrap_or_else(|| panic!("expected impact hint in {tight_hints:?}"));
    assert!(
        impact_hint.contains(" src/a") && !impact_hint.contains("src/a:foo"),
        "{impact_hint}"
    );
    let impact_args: Vec<&str> = impact_hint.split_whitespace().skip(1).collect();
    let impact_out = run_myelum(&repo, &data_dir, &impact_args);
    assert!(
        impact_out.status.success(),
        "impact hint failed: {}\nstdout={}\nstderr={}",
        impact_hint,
        String::from_utf8_lossy(&impact_out.stdout),
        String::from_utf8_lossy(&impact_out.stderr)
    );
    assert_eq!(parse_json(&impact_out)["ok"], true);

    let pre = run_myelum(
        &repo,
        &data_dir,
        &[
            "preflight",
            "--pack",
            "--offline",
            "--path",
            "src/a:foo",
            "--budget",
            "4000",
        ],
    );
    let pre = parse_json(&pre);
    assert_eq!(strings(&pre["packed"]["targets"]), ["src/a:foo"], "{pre}");
    assert!(
        !pre["impact"].to_string().contains("\"path\":\"src/a\""),
        "{pre}"
    );
}

#[test]
fn dot_slash_and_absolute_paths_preserve_impact_and_leading_dash_rerun_hints_execute() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);

    // `./src/core.rs` and absolute in-root path both keep blast-radius impact analysis.
    let abs_core = repo.join("src/core.rs").canonicalize().expect("canon core");
    for spec in [
        "./src/core.rs".to_owned(),
        abs_core.to_string_lossy().into_owned(),
    ] {
        let ctx = context_json(&repo, &data_dir, &["--path", &spec, "--budget", "4000"]);
        assert_eq!(ctx["impact_ok"], true, "spec={spec}: {ctx}");
        let blast = section_of(str_at(&ctx, "text"), "Blast Radius");
        assert!(blast.contains("- src/core.rs: "), "spec={spec}: {blast}");
        assert!(blast.contains("src/caller.rs"), "spec={spec}: {blast}");
    }

    // Leading-dash filename (`-a`) produces executable `--path ./-a` and `--skeleton ./-b` hints.
    let big = (0..120)
        .map(|i| format!("pub fn f_{i}() -> usize {{ {i} }}\n"))
        .collect::<String>();
    fs::write(repo.join("-a"), &big).expect("write -a");
    fs::write(repo.join("-b"), "pub fn companion() -> usize { 1 }\n").expect("write -b");
    let tight = context_json(
        &repo,
        &data_dir,
        &["--path", "./-a", "--skeleton", "./-b", "--budget", "120"],
    );
    let hints = strings(&tight["expand_hints"]);
    let rerun = hints
        .iter()
        .find(|h| h.starts_with("myelum context "))
        .expect("context rerun hint");
    assert!(rerun.contains("--path ./-a"), "{rerun}");
    assert!(rerun.contains("--skeleton ./-b"), "{rerun}");
    let args: Vec<&str> = rerun.split_whitespace().skip(1).collect();
    let rerun_out = run_myelum(&repo, &data_dir, &args);
    assert!(
        rerun_out.status.success(),
        "rerun failed: {}\nstderr={}",
        rerun,
        String::from_utf8_lossy(&rerun_out.stderr)
    );

    // Impact hint for a leading-dash path uses `-- -a` (no `./`) and succeeds against memory.
    let tighter = context_json(&repo, &data_dir, &["--path", "./-a", "--budget", "30"]);
    let tighter_hints = strings(&tighter["expand_hints"]);
    let impact_hint = tighter_hints
        .iter()
        .find(|h| h.starts_with("myelum impact --blast "))
        .unwrap_or_else(|| panic!("expected impact hint in {tighter_hints:?}"));
    assert!(
        impact_hint.contains(" -- -a") && !impact_hint.contains("./-a"),
        "{impact_hint}"
    );
    let impact_args: Vec<&str> = impact_hint.split_whitespace().skip(1).collect();
    let impact_out = run_myelum(&repo, &data_dir, &impact_args);
    assert!(
        impact_out.status.success(),
        "impact hint failed: {}\nstdout={}\nstderr={}",
        impact_hint,
        String::from_utf8_lossy(&impact_out.stdout),
        String::from_utf8_lossy(&impact_out.stderr)
    );
    let impact_json = parse_json(&impact_out);
    assert_eq!(impact_json["ok"], true, "{impact_json}");
}

#[test]
fn impact_batches_33_valid_targets_across_context_and_preflight_pack() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);

    let mut files = Vec::new();
    for idx in 0..33 {
        let rel = format!("src/m{idx:02}.rs");
        fs::write(
            repo.join(&rel),
            format!("pub fn m_{idx}() -> usize {{ {idx} }}\n"),
        )
        .expect("write target");
        files.push(rel);
    }

    let mut ctx_args: Vec<String> = Vec::new();
    for f in &files {
        ctx_args.push("--path".to_owned());
        ctx_args.push(f.clone());
    }
    ctx_args.push("--budget".to_owned());
    ctx_args.push("8000".to_owned());
    let ctx_refs: Vec<&str> = ctx_args.iter().map(String::as_str).collect();
    let ctx = context_json(&repo, &data_dir, &ctx_refs);
    assert_eq!(ctx["impact_ok"], true, "{ctx}");
    assert!(strings(&ctx["impact_omitted_paths"]).is_empty(), "{ctx}");
    let blast = section_of(str_at(&ctx, "text"), "Blast Radius");
    assert!(blast.contains("- src/m00.rs: "), "{blast}");
    assert!(blast.contains("- src/m32.rs: "), "{blast}");

    // `preflight --pack` also batches all 33 targets across <=32-path wire requests.
    let mut pre_args = vec![
        "preflight".to_owned(),
        "--pack".to_owned(),
        "--offline".to_owned(),
    ];
    pre_args.extend(ctx_args.iter().cloned());
    let pre_refs: Vec<&str> = pre_args.iter().map(String::as_str).collect();
    let pre = parse_json(&run_myelum(&repo, &data_dir, &pre_refs));
    assert_eq!(pre["impact"]["ok"], true, "{pre}");
    assert_eq!(
        pre["impact"]["data"]["items"].as_array().map(Vec::len),
        Some(33),
        "{pre}"
    );
    assert!(
        strings(&pre["packed"]["impact_omitted_paths"]).is_empty(),
        "{pre}"
    );

    // At tight budget, blast truncation emits one per-path impact hint each and every one
    // succeeds with `truncated: false`.
    let mut tight_args: Vec<String> = Vec::new();
    for f in &files {
        tight_args.push("--path".to_owned());
        tight_args.push(f.clone());
    }
    tight_args.push("--budget".to_owned());
    tight_args.push("100".to_owned());
    let tight_refs: Vec<&str> = tight_args.iter().map(String::as_str).collect();
    let tight = context_json(&repo, &data_dir, &tight_refs);
    let impact_hints: Vec<&str> = strings(&tight["expand_hints"])
        .into_iter()
        .filter(|h| h.starts_with("myelum impact --blast "))
        .collect();
    assert_eq!(impact_hints.len(), 33, "{impact_hints:?}");
    for hint in [
        impact_hints[0],
        impact_hints[16],
        *impact_hints.last().expect("last hint"),
    ] {
        let args: Vec<&str> = hint.split_whitespace().skip(1).collect();
        let out = run_myelum(&repo, &data_dir, &args);
        assert!(
            out.status.success(),
            "per-path impact hint failed: {hint}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed = parse_json(&out);
        assert_eq!(parsed["ok"], true, "{parsed}");
        assert_eq!(parsed["truncated"], false, "{parsed}");
    }

    // `preflight` (without `--pack`) preserves `data.unknown` entries after the first 32 paths.
    #[cfg(unix)]
    {
        let outside = TempDir::new().expect("outside tempdir");
        let ext = outside.path().join("ext.rs");
        fs::write(&ext, "pub fn ext() {}\n").expect("write ext");
        std::os::unix::fs::symlink(&ext, repo.join("src/escape_batch_two.rs"))
            .expect("symlink ext");
        let mut pre_unknown_args = vec!["preflight".to_owned(), "--offline".to_owned()];
        for f in &files {
            pre_unknown_args.push("--path".to_owned());
            pre_unknown_args.push(f.clone());
        }
        pre_unknown_args.push("--path".to_owned());
        pre_unknown_args.push("src/escape_batch_two.rs".to_owned());
        let pre_unknown_refs: Vec<&str> = pre_unknown_args.iter().map(String::as_str).collect();
        let pre_unknown = parse_json(&run_myelum(&repo, &data_dir, &pre_unknown_refs));
        assert_eq!(pre_unknown["impact"]["ok"], true, "{pre_unknown}");
        assert_eq!(
            pre_unknown["impact"]["data"]["items"]
                .as_array()
                .map(Vec::len),
            Some(33),
            "{pre_unknown}"
        );
        assert_eq!(
            strings(&pre_unknown["impact"]["data"]["unknown"]),
            ["src/escape_batch_two.rs"],
            "{pre_unknown}"
        );
    }

    // `preflight` (without `--pack`) isolates an invalid path in batch 1 into `data.failed`
    // without discarding valid siblings in batch 1 or batch 2.
    let mut pre_invalid_args = vec![
        "preflight".to_owned(),
        "--offline".to_owned(),
        "--path".to_owned(),
        "src/bad:1".to_owned(),
    ];
    for f in &files {
        pre_invalid_args.push("--path".to_owned());
        pre_invalid_args.push(f.clone());
    }
    let pre_invalid_refs: Vec<&str> = pre_invalid_args.iter().map(String::as_str).collect();
    let pre_invalid = parse_json(&run_myelum(&repo, &data_dir, &pre_invalid_refs));
    assert_eq!(pre_invalid["impact"]["ok"], true, "{pre_invalid}");
    assert_eq!(pre_invalid["impact"]["truncated"], true, "{pre_invalid}");
    assert_eq!(
        pre_invalid["impact"]["data"]["items"]
            .as_array()
            .map(Vec::len),
        Some(33),
        "{pre_invalid}"
    );
    let failed = pre_invalid["impact"]["data"]["failed"]
        .as_array()
        .expect("data.failed array");
    assert_eq!(failed.len(), 1, "{pre_invalid}");
    assert_eq!(failed[0]["path"], "src/bad:1");
    assert_eq!(failed[0]["code"], "invalid_input");

    // `preflight` (without `--pack`) isolates a secret-screened path in batch 1 without
    // echoing the secret or discarding valid siblings in batch 1 or batch 2.
    let secret = "ghp_0123456789abcdef0123456789abcdef0123";
    let mut pre_secret_args = vec![
        "preflight".to_owned(),
        "--offline".to_owned(),
        "--path".to_owned(),
        format!("src/{secret}.rs"),
    ];
    for f in &files {
        pre_secret_args.push("--path".to_owned());
        pre_secret_args.push(f.clone());
    }
    let pre_secret_refs: Vec<&str> = pre_secret_args.iter().map(String::as_str).collect();
    let pre_secret = parse_json(&run_myelum(&repo, &data_dir, &pre_secret_refs));
    assert!(!pre_secret.to_string().contains(secret), "{pre_secret}");
    assert_eq!(pre_secret["impact"]["ok"], true, "{pre_secret}");
    assert_eq!(pre_secret["impact"]["truncated"], true, "{pre_secret}");
    assert_eq!(
        pre_secret["impact"]["data"]["items"]
            .as_array()
            .map(Vec::len),
        Some(33),
        "{pre_secret}"
    );
    let sec_failed = pre_secret["impact"]["data"]["failed"]
        .as_array()
        .expect("secret data.failed");
    assert_eq!(sec_failed.len(), 1, "{pre_secret}");
    assert_eq!(sec_failed[0]["path"], "<redacted:secret_blocked>");
    assert_eq!(sec_failed[0]["code"], "secret_blocked");
}

#[test]
fn context_surfaces_unregistered_root_and_per_path_impact_hints_recover_capped_callers() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("Cargo.toml");
    fs::write(repo.join("src/a.rs"), "pub fn alpha_fn() -> u32 { 1 }\n").expect("a.rs");
    fs::write(repo.join("src/b.rs"), "pub fn beta_fn() -> u32 { 2 }\n").expect("b.rs");
    for idx in 0..7 {
        fs::write(
            repo.join(format!("src/call_a_{idx}.rs")),
            format!("pub fn ca_{idx}() -> u32 {{ crate::a::alpha_fn() }}\n"),
        )
        .expect("call_a");
        fs::write(
            repo.join(format!("src/call_b_{idx}.rs")),
            format!("pub fn cb_{idx}() -> u32 {{ crate::b::beta_fn() }}\n"),
        )
        .expect("call_b");
    }

    // 1. Before `myelum init`, `context` must not claim `truncated: false` with absent memory.
    let unreg = context_json(
        &repo,
        &data_dir,
        &["--path", "src/a.rs", "--budget", "4000"],
    );
    assert_eq!(unreg["ok"], true, "{unreg}");
    assert_eq!(unreg["boot_ok"], false, "{unreg}");
    assert_eq!(unreg["impact_ok"], false, "{unreg}");
    assert_eq!(unreg["boot_error"]["code"], "unregistered_root", "{unreg}");
    assert_eq!(
        unreg["impact_error"]["code"], "unregistered_root",
        "{unreg}"
    );
    assert_eq!(unreg["truncated"], true, "{unreg}");
    assert_eq!(unreg["budget_ledger"]["truncated"], true, "{unreg}");
    assert_eq!(
        unreg["budget_ledger"]["sections"]["pinned_memories"]["truncated"], true,
        "{unreg}"
    );
    assert_eq!(
        unreg["budget_ledger"]["sections"]["hot_memories"]["truncated"], true,
        "{unreg}"
    );
    assert_eq!(
        unreg["budget_ledger"]["sections"]["blast_radius"]["truncated"], true,
        "{unreg}"
    );
    let unreg_text = str_at(&unreg, "text");
    assert!(
        unreg_text.contains("memory boot unavailable (unregistered_root)"),
        "{unreg_text}"
    );
    assert!(
        unreg_text.contains("impact unavailable (unregistered_root)"),
        "{unreg_text}"
    );
    assert_eq!(
        strings(&unreg["expand_hints"]),
        ["myelum memory init"],
        "{unreg}"
    );

    // 2. Running the emitted recovery hint (`myelum memory init`) restores full coverage.
    let init_args: Vec<&str> = strings(&unreg["expand_hints"])[0]
        .split_whitespace()
        .skip(1)
        .collect();
    let init_out = run_myelum(&repo, &data_dir, &init_args);
    assert!(
        init_out.status.success(),
        "init hint failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let idx = run_myelum(&repo, &data_dir, &["admin", "index", "--all"]);
    assert!(
        idx.status.success(),
        "index failed: {}",
        String::from_utf8_lossy(&idx.stderr)
    );
    // Verify the emitted `migration_required` recovery command is directly executable.
    let mig_out = run_myelum(
        &repo,
        &data_dir,
        &["memory", "migrate", "--backup-dir", ".engram/backups"],
    );
    assert!(
        mig_out.status.success(),
        "migrate hint failed: {}",
        String::from_utf8_lossy(&mig_out.stderr)
    );
    assert_eq!(parse_json(&mig_out)["ok"], true);

    // 3. With 7 callers (>5 display cap) on each of two files, per-path impact hints recover
    // every caller with `ok: true` and `truncated: false`.
    let capped = context_json(
        &repo,
        &data_dir,
        &[
            "--path", "src/a.rs", "--path", "src/b.rs", "--budget", "4000",
        ],
    );
    assert_eq!(capped["boot_ok"], true, "{capped}");
    assert_eq!(capped["impact_ok"], true, "{capped}");
    assert!(capped["boot_error"].is_null(), "{capped}");
    assert!(capped["impact_error"].is_null(), "{capped}");
    assert_eq!(capped["truncated"], true, "{capped}");
    let impact_hints: Vec<&str> = strings(&capped["expand_hints"])
        .into_iter()
        .filter(|h| h.starts_with("myelum impact --blast "))
        .collect();
    assert_eq!(impact_hints.len(), 2, "{impact_hints:?}");
    for (hint, expected_path) in impact_hints.iter().zip(["src/a.rs", "src/b.rs"]) {
        assert!(hint.ends_with(expected_path), "{hint}");
        let args: Vec<&str> = hint.split_whitespace().skip(1).collect();
        let out = run_myelum(&repo, &data_dir, &args);
        assert!(
            out.status.success(),
            "impact hint failed: {hint}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed = parse_json(&out);
        assert_eq!(parsed["ok"], true, "{parsed}");
        assert_eq!(parsed["truncated"], false, "{parsed}");
        let items = parsed["data"]["items"].as_array().expect("items");
        assert_eq!(items.len(), 1, "{parsed}");
        assert_eq!(items[0]["path"], expected_path, "{parsed}");
        assert_eq!(
            items[0]["callers"].as_array().map(Vec::len),
            Some(7),
            "{parsed}"
        );
    }
}

#[test]
fn context_rejects_secret_target_paths_and_preserves_explicit_root_in_all_hints() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    let other_cwd = tmp.path().join("other_cwd");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(&other_cwd).expect("mkdir other_cwd");

    // 1. Existing file with secret-bearing filename is rejected fail-closed without echoing it.
    let secret = "ghp_0123456789abcdef0123456789abcdef0123";
    let secret_rel = format!("src/{secret}.rs");
    fs::write(repo.join(&secret_rel), "pub fn s() -> u32 { 1 }\n").expect("write secret file");
    let secret_ctx = run_myelum(&repo, &data_dir, &["context", "--path", &secret_rel]);
    assert!(!secret_ctx.status.success(), "secret target was accepted");
    let sec_stdout = String::from_utf8_lossy(&secret_ctx.stdout);
    let sec_stderr = String::from_utf8_lossy(&secret_ctx.stderr);
    assert!(!sec_stdout.contains(secret), "{sec_stdout}");
    assert!(!sec_stderr.contains(secret), "{sec_stderr}");
    assert!(sec_stderr.contains("secret screening"), "{sec_stderr}");

    let secret_pre = run_myelum(
        &repo,
        &data_dir,
        &["preflight", "--pack", "--offline", "--path", &secret_rel],
    );
    assert!(
        !secret_pre.status.success(),
        "preflight --pack must fail closed on secret target"
    );
    let pre_stdout = String::from_utf8_lossy(&secret_pre.stdout);
    let pre_stderr = String::from_utf8_lossy(&secret_pre.stderr);
    assert!(!pre_stdout.contains(secret), "{pre_stdout}");
    assert!(!pre_stderr.contains(secret), "{pre_stderr}");
    let pre_json = parse_json(&secret_pre);
    assert_eq!(pre_json["ok"], false, "{pre_json}");
    assert_eq!(pre_json["packed"]["ok"], false, "{pre_json}");
    assert_eq!(pre_json["sockets_dialed"], 0, "{pre_json}");

    // 2. Running `context --root <repo>` from a DIFFERENT cwd emits `--root`-qualified hints
    // that execute cleanly from `other_cwd`.
    let big = (0..120)
        .map(|i| format!("pub fn fn_{i}(x: usize) -> usize {{ x + {i} }}\n"))
        .collect::<String>();
    fs::write(repo.join("src/big.rs"), &big).expect("write big.rs");
    let repo_str = repo.to_str().expect("utf8 repo");

    let unreg_out = run_myelum(
        &other_cwd,
        &data_dir,
        &[
            "context",
            "--root",
            repo_str,
            "--path",
            "src/big.rs",
            "--budget",
            "4000",
            "--json",
        ],
    );
    assert!(unreg_out.status.success(), "{unreg_out:?}");
    let unreg = parse_json(&unreg_out);
    let init_hint = strings(&unreg["expand_hints"])[0].to_owned();
    assert!(
        init_hint.starts_with("myelum memory init --root "),
        "{init_hint}"
    );
    let init_args: Vec<&str> = init_hint
        .split_whitespace()
        .skip(1)
        .map(|w| w.trim_matches('\''))
        .collect();
    let init_res = run_myelum(&other_cwd, &data_dir, &init_args);
    assert!(
        init_res.status.success(),
        "rooted init hint failed from other_cwd: {}\nstderr={}",
        init_hint,
        String::from_utf8_lossy(&init_res.stderr)
    );

    // 3. Tight `context --root <repo>` from `other_cwd` emits runnable context, read, and impact
    // hints, and `myelum pack --root <repo>` emits runnable pack/read expand hints from `other_cwd`.
    let tight_out = run_myelum(
        &other_cwd,
        &data_dir,
        &[
            "context",
            "--root",
            repo_str,
            "--path",
            "src/big.rs",
            "--budget",
            "60",
            "--json",
        ],
    );
    assert!(tight_out.status.success(), "{tight_out:?}");
    let tight = parse_json(&tight_out);
    let hints = strings(&tight["expand_hints"]);
    assert!(
        hints
            .iter()
            .any(|h| h.starts_with("myelum context --root ")),
        "{hints:?}"
    );
    assert!(
        hints.iter().any(|h| h.starts_with("myelum lens read ")),
        "{hints:?}"
    );
    assert!(
        hints.iter().any(|h| h.starts_with("myelum impact --root ")),
        "{hints:?}"
    );
    for hint in &hints {
        let args: Vec<&str> = hint
            .split_whitespace()
            .skip(1)
            .map(|w| w.trim_matches('\''))
            .collect();
        let res = run_myelum(&other_cwd, &data_dir, &args);
        assert!(
            res.status.success(),
            "rooted hint failed from other_cwd: {hint}\nstderr={}",
            String::from_utf8_lossy(&res.stderr)
        );
    }

    let pack_out = run_myelum(
        &other_cwd,
        &data_dir,
        &[
            "pack",
            "--root",
            repo_str,
            "--target",
            "src/big.rs",
            "--budget-tokens",
            "60",
            "--format",
            "json",
        ],
    );
    assert!(pack_out.status.success(), "{pack_out:?}");
    let pack_json = parse_json(&pack_out);
    let pack_hints = strings(&pack_json["expand_hints"]);
    assert!(!pack_hints.is_empty(), "{pack_json}");
    for hint in &pack_hints {
        assert!(hint.contains(repo_str), "hint lost --root: {hint}");
        let args: Vec<&str> = std::iter::once("lens")
            .chain(
                hint.split_whitespace()
                    .skip(1)
                    .map(|w| w.trim_matches('\'')),
            )
            .collect();
        let res = run_myelum(&other_cwd, &data_dir, &args);
        assert!(
            res.status.success(),
            "rooted lens pack hint failed from other_cwd: {hint}\nstderr={}",
            String::from_utf8_lossy(&res.stderr)
        );
    }

    // 4. Secret-bearing explicit `--root` (direct dir or symlink) must never leak into hints.
    let secret_dir = tmp.path().join(format!("{secret}_dir"));
    fs::create_dir_all(secret_dir.join("src")).expect("mkdir secret_dir");
    fs::write(secret_dir.join("src/big.rs"), &big).expect("write secret_dir big.rs");
    let secret_dir_str = secret_dir.to_str().expect("utf8 secret_dir");
    let sec_dir_ctx = run_myelum(
        &other_cwd,
        &data_dir,
        &[
            "context",
            "--root",
            secret_dir_str,
            "--path",
            "src/big.rs",
            "--budget",
            "60",
            "--json",
        ],
    );
    assert!(sec_dir_ctx.status.success(), "{sec_dir_ctx:?}");
    let sec_dir_ctx_stdout = String::from_utf8_lossy(&sec_dir_ctx.stdout);
    assert!(
        !sec_dir_ctx_stdout.contains(secret),
        "secret leaked in context output"
    );
    assert!(
        !String::from_utf8_lossy(&sec_dir_ctx.stderr).contains(secret),
        "secret leaked in context stderr"
    );
    // Both raw and canonical root contain a secret outside cwd -> recovery hints MUST be
    // suppressed rather than emitting unqualified commands for `other_cwd`.
    let sec_dir_ctx_json = parse_json(&sec_dir_ctx);
    assert!(
        strings(&sec_dir_ctx_json["expand_hints"]).is_empty(),
        "must suppress wrong-directory hints for secret root: {sec_dir_ctx_json}"
    );
    for fmt in ["text", "json"] {
        let sec_dir_pack = run_myelum(
            &other_cwd,
            &data_dir,
            &[
                "pack",
                "--root",
                secret_dir_str,
                "--target",
                "src/big.rs",
                "--budget-tokens",
                "60",
                "--format",
                fmt,
            ],
        );
        assert!(sec_dir_pack.status.success(), "{sec_dir_pack:?}");
        let out_str = String::from_utf8_lossy(&sec_dir_pack.stdout);
        assert!(
            !out_str.contains(secret),
            "secret leaked in lens {fmt} output"
        );
        if fmt == "json" {
            let parsed = parse_json(&sec_dir_pack);
            assert!(
                strings(&parsed["expand_hints"]).is_empty(),
                "must suppress wrong-directory lens hints for secret root: {parsed}"
            );
        } else {
            assert!(
                !out_str.contains("engram-lens pack") && !out_str.contains("engram-lens read"),
                "must suppress wrong-directory lens text hints for secret root: {out_str}"
            );
        }
    }

    // 4b. `--since` outside Git and non-UTF-8 source errors inside a secret root must not
    // disclose the canonical secret root in context or `preflight --pack` output.
    fs::write(secret_dir.join("src/bin.rs"), [0xff, 0xfe, 0x00, 0x80]).expect("write non-utf8");
    for args in [
        vec![
            "context",
            "--root",
            secret_dir_str,
            "--path",
            "src/big.rs",
            "--since",
            "HEAD",
        ],
        vec![
            "preflight",
            "--pack",
            "--offline",
            "--root",
            secret_dir_str,
            "--path",
            "src/big.rs",
            "--since",
            "HEAD",
        ],
        vec!["context", "--root", secret_dir_str, "--path", "src/bin.rs"],
        vec![
            "preflight",
            "--pack",
            "--offline",
            "--root",
            secret_dir_str,
            "--path",
            "src/bin.rs",
        ],
    ] {
        let out = run_myelum(&other_cwd, &data_dir, &args);
        assert!(!out.status.success(), "expected failure for {args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(secret),
            "secret root leaked to stdout for {args:?}: {stdout}"
        );
        assert!(
            !stderr.contains(secret),
            "secret root leaked to stderr for {args:?}: {stderr}"
        );
    }

    #[cfg(unix)]
    {
        let secret_link = tmp.path().join(format!("{secret}_link"));
        std::os::unix::fs::symlink(&repo, &secret_link).expect("symlink secret_link");
        let secret_link_str = secret_link.to_str().expect("utf8 secret_link");
        let sym_ctx = run_myelum(
            &other_cwd,
            &data_dir,
            &[
                "context",
                "--root",
                secret_link_str,
                "--path",
                "src/big.rs",
                "--budget",
                "60",
                "--json",
            ],
        );
        assert!(sym_ctx.status.success(), "{sym_ctx:?}");
        let sym_stdout = String::from_utf8_lossy(&sym_ctx.stdout);
        assert!(
            !sym_stdout.contains(secret),
            "secret symlink leaked: {sym_stdout}"
        );
        let sym_json = parse_json(&sym_ctx);
        for hint in strings(&sym_json["expand_hints"]) {
            assert!(!hint.contains(secret), "secret in hint: {hint}");
            let args: Vec<&str> = hint
                .split_whitespace()
                .skip(1)
                .map(|w| w.trim_matches('\''))
                .collect();
            let res = run_myelum(&other_cwd, &data_dir, &args);
            assert!(
                res.status.success(),
                "clean canonical hint failed: {hint}\nstderr={}",
                String::from_utf8_lossy(&res.stderr)
            );
        }
        for fmt in ["text", "json"] {
            let sym_pack = run_myelum(
                &other_cwd,
                &data_dir,
                &[
                    "pack",
                    "--root",
                    secret_link_str,
                    "--target",
                    "src/big.rs",
                    "--budget-tokens",
                    "60",
                    "--format",
                    fmt,
                ],
            );
            assert!(sym_pack.status.success(), "{sym_pack:?}");
            let out_str = String::from_utf8_lossy(&sym_pack.stdout);
            assert!(
                !out_str.contains(secret),
                "secret symlink leaked in lens {fmt}: {out_str}"
            );
        }
    }
}

#[cfg(feature = "reflex")]
#[test]
fn preflight_pack_screens_secret_targets_before_routing_and_fails_top_level_ok() {
    use std::io::{BufReader, Write as _};
    use std::net::TcpListener;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (hits_bg, bodies_bg, stop_bg) = (Arc::clone(&hits), Arc::clone(&bodies), Arc::clone(&stop));

    let srv = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            stream.set_nonblocking(false).expect("blocking stream");
            let timeout = Some(std::time::Duration::from_secs(2));
            stream.set_read_timeout(timeout).expect("read timeout");
            stream.set_write_timeout(timeout).expect("write timeout");
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut request = BufReader::new(&mut stream);
            let req = common::read_http_request(&mut request);
            bodies_bg.lock().expect("lock bodies").push(req.raw_lossy());
            let body = r#"{"choices":[{"message":{"content":"{\"selected\":[]}"}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::write(repo.join("src/ok.rs"), "pub fn ok() -> u32 { 1 }\n").expect("write ok.rs");
    let secret = "ghp_0123456789abcdef0123456789abcdef0123";
    let secret_rel = format!("src/{secret}.rs");
    fs::write(repo.join(&secret_rel), "pub fn s() -> u32 { 2 }\n").expect("write secret file");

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
                "Keep secrets local",
                "--text",
                "Never send secret paths to routing.",
            ],
        )
        .status
        .success()
    );

    // Only run_online opts into this fixture via --config. The other calls
    // must reach argument and revision checks without discovering a parent config.
    let cfg = tmp.path().join("preflight-mock.toml");
    fs::write(
        &cfg,
        format!(
            r#"
offline = false
[reflex]
enabled = true
provider = "openai-compatible"
base_url = "http://127.0.0.1:{port}/v1"
decision_model = "local-model-v1"
extract_model = "local-extract-v1"
api_key_env = "MYELUM_TEST_SECRET_SCREEN_KEY"
timeout_ms = 2000
"#
        ),
    )
    .expect("write cfg");
    let cfg_str = cfg.to_str().expect("utf8 cfg");

    let run_online = |args: &[&str]| -> Output {
        let mut cmd = Command::new(myelum_bin());
        cmd.current_dir(&repo)
            .args(["--config", cfg_str, "--reflex=local"])
            .args(args)
            .env("ENGRAM_DATA_DIR", &data_dir)
            .env("HOME", &data_dir)
            .env("MYELUM_TEST_SECRET_SCREEN_KEY", "mock-key-123")
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .env_remove("MYELUM_OFFLINE");
        cmd.output().expect("run online preflight")
    };

    // 1. `preflight --pack` with secret target fails BEFORE dialing reflex and sets top-level ok=false.
    let sec_pack = run_online(&["preflight", "--pack", "--path", &secret_rel]);
    assert!(!sec_pack.status.success(), "must fail closed");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "reflex must NOT be dialed when packed target fails secret screening"
    );
    let sec_pack_out = String::from_utf8_lossy(&sec_pack.stdout);
    assert!(!sec_pack_out.contains(secret), "{sec_pack_out}");
    let sec_pack_json = parse_json(&sec_pack);
    assert_eq!(sec_pack_json["ok"], false, "{sec_pack_json}");
    assert_eq!(sec_pack_json["packed"]["ok"], false, "{sec_pack_json}");
    assert_eq!(sec_pack_json["sockets_dialed"], 0, "{sec_pack_json}");

    // 2. Runtime packing failure (bad `--since` rev) ALSO sets top-level ok=false and exits non-zero,
    // and a secret-bearing `--since` rev is rejected fail-closed before dialing reflex.
    let secret_rev = format!(":/{secret}");
    let hits_before_rev = hits.load(Ordering::SeqCst);
    let sec_rev_pre = run_online(&[
        "preflight",
        "--pack",
        "--path",
        "src/ok.rs",
        "--since",
        &secret_rev,
    ]);
    assert!(
        !sec_rev_pre.status.success(),
        "secret --since must fail closed"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        hits_before_rev,
        "secret --since must not dial reflex"
    );
    assert!(
        !String::from_utf8_lossy(&sec_rev_pre.stdout).contains(secret),
        "secret --since leaked to stdout"
    );
    assert!(
        !String::from_utf8_lossy(&sec_rev_pre.stderr).contains(secret),
        "secret --since leaked to stderr"
    );
    let sec_rev_ctx = run_myelum(
        &repo,
        &data_dir,
        &["context", "--path", "src/ok.rs", "--since", &secret_rev],
    );
    assert!(
        !sec_rev_ctx.status.success(),
        "context must reject secret --since"
    );
    assert!(!String::from_utf8_lossy(&sec_rev_ctx.stderr).contains(secret));

    let bad_since = run_myelum(
        &repo,
        &data_dir,
        &[
            "preflight",
            "--pack",
            "--offline",
            "--path",
            "src/ok.rs",
            "--since",
            "nonexistent-rev-xyz-999",
        ],
    );
    assert!(
        !bad_since.status.success(),
        "bad --since must fail top-level"
    );
    let bad_since_json = parse_json(&bad_since);
    assert_eq!(bad_since_json["ok"], false, "{bad_since_json}");
    assert_eq!(bad_since_json["packed"]["ok"], false, "{bad_since_json}");

    // 3. Symbol-qualified symlink pointing into a `.engram/no-egress` protected subdirectory
    // must trigger strict offline mode BEFORE any outbound reflex request.
    #[cfg(unix)]
    {
        let protected = repo.join("protected");
        fs::create_dir_all(protected.join(".engram")).expect("mkdir protected/.engram");
        fs::write(protected.join(".engram/no-egress"), "").expect("write no-egress");
        fs::write(
            protected.join("target.rs"),
            "pub fn guarded_fn() -> u32 { 42 }\n",
        )
        .expect("write guarded target");
        std::os::unix::fs::symlink(protected.join("target.rs"), repo.join("alias.rs"))
            .expect("symlink alias.rs");
        let hits_before = hits.load(Ordering::SeqCst);
        let sym_egress = run_online(&["preflight", "--pack", "--path", "alias.rs:guarded_fn"]);
        assert!(sym_egress.status.success(), "{sym_egress:?}");
        let sym_json = parse_json(&sym_egress);
        assert_eq!(sym_json["offline"], true, "{sym_json}");
        assert_eq!(sym_json["sockets_dialed"], 0, "{sym_json}");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            hits_before,
            "symbol-qualified symlink bypassed .engram/no-egress"
        );
    }

    // 4. Online `preflight` (without `--pack`) strips secret paths before sending routing request.
    let no_pack = run_online(&["preflight", "--path", &secret_rel, "--path", "src/ok.rs"]);
    let no_pack_out = String::from_utf8_lossy(&no_pack.stdout);
    assert!(!no_pack_out.contains(secret), "{no_pack_out}");
    stop.store(true, Ordering::Relaxed);
    srv.join().expect("secret target HTTP fixture");
    let seen_bodies = bodies.lock().expect("lock bodies").join("\n");
    assert!(
        !seen_bodies.contains(secret),
        "secret path reached online reflex server: {seen_bodies}"
    );
}

/// `text` without the `N: ` prefixes of `--line-numbers`.
fn strip_numbers(text: &str) -> String {
    text.split('\n')
        .map(|line| match line.split_once(": ") {
            Some((digits, rest)) if is_number(digits) => rest,
            _ => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_number(raw: &str) -> bool {
    !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit())
}

fn has_numbered_line(text: &str) -> bool {
    text.lines()
        .any(|line| line.split_once(": ").is_some_and(|(d, _)| is_number(d)))
}

fn object_keys(value: &Value) -> Vec<&str> {
    value
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect()
}

#[test]
fn context_line_numbers_number_targets_and_call_site_windows_but_not_skeletons() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);
    write_companions(&repo);
    let request = [
        "--path",
        "src/core.rs",
        "--skeleton",
        "src/alpha.rs",
        "--budget",
        "4000",
    ];
    let off = context_json(&repo, &data_dir, &request);
    let numbered = [&request[..], &["--line-numbers"]].concat();
    let on = context_json(&repo, &data_dir, &numbered);
    assert_ledger_reconciles(&on, 4000);
    assert_eq!(on["schema"], "myelum.context.v1");
    assert_eq!(object_keys(&on), object_keys(&off), "{on}");
    for section in ["packed_code", "code_skeletons"] {
        assert_eq!(
            object_keys(&on["budget_ledger"]["sections"][section]),
            object_keys(&off["budget_ledger"]["sections"][section]),
        );
    }

    let code = section_of(str_at(&on, "text"), "Packed Code");
    for line in [
        "1: pub fn compute_price(units: u64, rate: u64) -> u64 {",
        "1: use crate::core::compute_price;",
        "3: pub fn checkout(units: u64) -> u64 {",
        "15:     let billed = compute_price(units, near_before_1);",
        "28: }",
    ] {
        assert!(code.lines().any(|l| l == line), "missing {line:?}:\n{code}");
    }
    assert!(
        code.lines()
            .any(|l| l.trim_start() == "/* ... 9 lines folded */")
            || code
                .lines()
                .any(|l| l.trim_start() == "/* ... 8 lines folded */"),
        "{code}"
    );
    let off_code = section_of(str_at(&off, "text"), "Packed Code");
    assert!(!has_numbered_line(off_code), "{off_code}");
    assert_eq!(strip_numbers(code), off_code);
    // The skeleton prelude is signature-only and stays byte-identical.
    assert_eq!(on["prelude"], off["prelude"]);
    assert!(str_at(&on, "prelude").contains("alpha_entry"), "{on}");

    let plain = run_myelum(
        &repo,
        &data_dir,
        &[&["context"][..], &numbered[..]].concat(),
    );
    assert!(plain.status.success());
    assert_eq!(String::from_utf8_lossy(&plain.stdout), str_at(&on, "text"));

    // `myelum pack` and `myelum lens pack` forward the flag to the packer.
    for prefix in [&["pack"][..], &["lens", "pack"][..]] {
        let args = [prefix, &["--target", "src/core.rs", "--line-numbers"]].concat();
        let out = run_myelum(&repo, &data_dir, &args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains("\n1: pub fn compute_price("), "{stdout}");
    }
}

#[test]
fn context_line_numbers_budgets_hold_and_rerun_hints_keep_the_flag() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);
    write_big_target(&repo);

    for budget in [4_u64, 8, 16, 33, 48, 64, 100, 150, 200, 350, 700, 1200] {
        let raw = budget.to_string();
        for path in ["src/big.rs", "src/core.rs"] {
            let body = context_json(
                &repo,
                &data_dir,
                &["--path", path, "--budget", &raw, "--line-numbers"],
            );
            assert_ledger_reconciles(&body, budget);
        }
    }

    let tight = ["--path", "src/big.rs", "--budget", "500"];
    let off = context_json(&repo, &data_dir, &tight);
    assert!(
        strings(&off["expand_hints"])
            .iter()
            .all(|h| !h.contains("--line-numbers")),
        "{off}"
    );
    // Run from outside the root: hints must keep both `--root` and `--line-numbers`.
    let root = repo.to_str().expect("utf-8 root");
    let outside = [&tight[..], &["--root", root, "--line-numbers"]].concat();
    let body = context_json(tmp.path(), &data_dir, &outside);
    assert_ledger_reconciles(&body, 500);
    assert_eq!(body["truncated"], true, "{body}");
    let hints = strings(&body["expand_hints"]);
    let rerun = hints
        .iter()
        .find(|h| h.starts_with("myelum context "))
        .expect("rerun hint");
    assert!(rerun.contains("--root "), "{rerun}");
    assert!(rerun.contains(" --line-numbers"), "{rerun}");
    for read in hints.iter().filter(|h| h.contains(" read ")) {
        assert!(!read.contains("--line-numbers"), "{read}");
    }
    let args: Vec<&str> = rerun
        .split_whitespace()
        .skip(2)
        .map(|w| w.trim_matches('\''))
        .collect();
    let expanded = context_json(tmp.path(), &data_dir, &args);
    assert!(
        strings(&expanded["degraded_targets"]).is_empty(),
        "{expanded}"
    );
    assert!(
        str_at(&expanded, "text").contains("\n1: pub fn stage_0("),
        "{expanded}"
    );
}

#[test]
fn context_line_numbers_size_reruns_for_prefixes_and_keep_the_flag_in_lens_hints() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    seed_repo_with_callers(&repo, &data_dir);
    // Prefixes nearly double this file, so a raw-size estimate would suggest too small a rerun.
    fs::write(repo.join("src/dense.py"), "x = 1\n".repeat(900)).expect("write dense.py");
    for budget in ["20", "300"] {
        let body = context_json(
            &repo,
            &data_dir,
            &[
                "--path",
                "src/dense.py",
                "--budget",
                budget,
                "--line-numbers",
            ],
        );
        let hints = strings(&body["expand_hints"]);
        let rerun = hints
            .iter()
            .find(|h| h.starts_with("myelum context "))
            .expect("rerun hint");
        let args: Vec<&str> = rerun.split_whitespace().skip(2).collect();
        let expanded = context_json(&repo, &data_dir, &args);
        assert!(
            strings(&expanded["degraded_targets"]).is_empty(),
            "{budget} -> {rerun}: {expanded}"
        );
        assert!(
            str_at(&expanded, "text").contains("\n900: x = 1"),
            "{rerun}"
        );
    }

    // `--since` folds unchanged functions: the packer's own hint must repeat the flag.
    write_big_target(&repo);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "add big"]);
    let edited = fs::read_to_string(repo.join("src/big.rs"))
        .expect("read big.rs")
        .replace("saturating_add(7)", "saturating_add(700)");
    fs::write(repo.join("src/big.rs"), edited).expect("edit big.rs");
    let since = context_json(
        &repo,
        &data_dir,
        &[
            "--path",
            "src/big.rs",
            "--since",
            "HEAD",
            "--budget",
            "4000",
            "--line-numbers",
        ],
    );
    assert!(
        str_at(&since, "text").contains("let shifted = doubled.saturating_add(700);"),
        "{since}"
    );
    let hints = strings(&since["expand_hints"]);
    let lens: Vec<&&str> = hints
        .iter()
        .filter(|h| h.starts_with("engram-lens pack "))
        .collect();
    assert!(!lens.is_empty(), "{since}");
    assert!(
        lens.iter().all(|h| h.ends_with(" --line-numbers")),
        "{hints:?}"
    );
}

#[cfg(feature = "reflex")]
#[test]
fn preflight_screens_secret_brief_before_dialing_reflex() {
    use std::io::{BufReader, Write as _};
    use std::net::TcpListener;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (hits_bg, bodies_bg, stop_bg) = (Arc::clone(&hits), Arc::clone(&bodies), Arc::clone(&stop));

    let srv = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            stream.set_nonblocking(false).expect("blocking stream");
            let timeout = Some(std::time::Duration::from_secs(2));
            stream.set_read_timeout(timeout).expect("read timeout");
            stream.set_write_timeout(timeout).expect("write timeout");
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut request = BufReader::new(&mut stream);
            let req = common::read_http_request(&mut request);
            bodies_bg.lock().expect("lock bodies").push(req.raw_lossy());
            let body = r#"{"choices":[{"message":{"content":"{\"selected\":[]}"}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::write(repo.join("src/ok.rs"), "pub fn ok() -> u32 { 1 }\n").expect("write ok.rs");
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
                "Screen preflight brief",
                "--text",
                "Never send brief secrets to reflex",
            ],
        )
        .status
        .success()
    );

    let cfg = tmp.path().join("myelum.toml");
    fs::write(
        &cfg,
        format!(
            "offline = false\n[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\ndecision_model = \"local-model-v1\"\napi_key_env = \"MYELUM_TEST_BRIEF_SCREEN_KEY\"\ntimeout_ms = 2000\n"
        ),
    )
    .expect("write cfg");
    let cfg_str = cfg.to_str().expect("utf8 cfg");

    let secret = "ghp_0123456789abcdef0123456789abcdef0123";
    let cases: [Vec<String>; 2] = [
        vec![
            "preflight".into(),
            "--brief".into(),
            format!("debug auth failure with {secret}"),
        ],
        vec![
            "preflight".into(),
            "--brief".into(),
            "check auth postgres://admin:superSecret99@db:5432/app".into(),
        ],
    ];

    for args in &cases {
        let out = Command::new(myelum_bin())
            .current_dir(&repo)
            .args(["--config", cfg_str, "--reflex=local"])
            .args(args)
            .env("ENGRAM_DATA_DIR", &data_dir)
            .env("HOME", &data_dir)
            .env("MYELUM_TEST_BRIEF_SCREEN_KEY", "mock-key-123")
            .env_remove("DECIDE_OFFLINE")
            .env_remove("ENGRAM_RERANK_OFFLINE")
            .env_remove("MYELUM_OFFLINE")
            .output()
            .expect("run preflight");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(secret),
            "secret leaked to stdout: {stdout}"
        );
        assert!(
            !stderr.contains(secret),
            "secret leaked to stderr: {stderr}"
        );
        let parsed = parse_json(&out);
        assert_eq!(parsed["offline"], true, "{parsed}");
        assert_eq!(parsed["sockets_dialed"], 0, "{parsed}");
    }

    stop.store(true, Ordering::Relaxed);
    srv.join().expect("secret brief HTTP fixture");

    let seen = bodies.lock().expect("lock bodies").join("\n");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "preflight MUST NOT dial reflex when brief contains secrets; bodies:\n{seen}"
    );
}

#[test]
fn context_embeds_cfg_gates_and_targeted_tests_in_blast_radius() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let data_dir = make_data_dir(&tmp);
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    fs::create_dir_all(repo.join(".config")).expect("mkdir .config");
    git(&repo, &["init", "-q", "-b", "main"]);

    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"platdemo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("Cargo.toml");
    fs::write(repo.join(".config/nextest.toml"), "[profile.default]\n").expect("nextest.toml");
    fs::write(repo.join("src/lib.rs"), "pub mod win_ops;\n").expect("lib.rs");
    fs::write(
        repo.join("src/win_ops.rs"),
        "#[cfg(windows)]\npub fn win_sync(x: i32) -> i32 {\n    x + 1\n}\n\n\
         pub fn cross_entry(x: i32) -> i32 {\n    x + 2\n}\n",
    )
    .expect("win_ops.rs");
    fs::write(
        repo.join("tests/win_it.rs"),
        "#[test]\nfn checks_cross_entry() {\n    let _ = platdemo::win_ops::cross_entry(3);\n}\n",
    )
    .expect("win_it.rs");
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "init"]);

    assert!(
        run_myelum(&repo, &data_dir, &["memory", "init"])
            .status
            .success()
    );
    assert!(
        run_myelum(&repo, &data_dir, &["admin", "index", "--all"])
            .status
            .success()
    );

    let out = run_myelum(
        &repo,
        &data_dir,
        &["--offline", "context", "--path", "src/win_ops.rs"],
    );
    assert!(
        out.status.success(),
        "context failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("## Blast Radius"),
        "missing Blast Radius:\n{text}"
    );
    assert!(
        text.contains("cfg=[") && text.contains("#[cfg(windows)]"),
        "expected cfg_gates in Blast Radius:\n{text}"
    );
    if !cfg!(windows) {
        assert!(
            text.contains("UNTESTED_ON_HOST"),
            "expected UNTESTED_ON_HOST marker on non-Windows host:\n{text}"
        );
    }
    assert!(
        text.contains("targeted_tests:") && text.contains("checks_cross_entry"),
        "expected targeted_tests in Blast Radius:\n{text}"
    );
}

#[cfg(feature = "reflex")]
#[test]
fn preflight_min_score_fixture_reads_fragmented_request_in_either_candidate_order() {
    for (first, second, first_score, second_score) in [
        ("KEEP_SCORE_ONE_MARKER", "DROP_SCORE_ZERO_MARKER", 1.0, 0.0),
        ("DROP_SCORE_ZERO_MARKER", "KEEP_SCORE_ONE_MARKER", 0.0, 1.0),
    ] {
        let body = serde_json::json!({"messages": [
            {"role": "system", "content": "not the input"},
            {"role": "user", "content": format!(
                "Input:\nCandidate project memories:\n[m_0] id=first | {first}\n[m_1] id=second | {second}\n\nQuestions:\nm_0 is mentioned here too"
            )}
        ]})
        .to_string();
        let request = format!(
            "POST /v1/chat/completions HTTP/1.1\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut reader = std::io::BufReader::new(common::ShortReads(request.as_bytes()));
        assert_eq!(
            common::read_min_score_fixture_answers(
                &mut reader,
                "KEEP_SCORE_ONE_MARKER",
                "DROP_SCORE_ZERO_MARKER",
            ),
            serde_json::json!({"answers": [
                {"id": "m_0", "score": first_score},
                {"id": "m_1", "score": second_score}
            ]})
        );
    }

    // Verify full header + Content-Length body capture across fragmented reads for negative checks.
    let raw_body = r#"{"payload":"SECRET_TAIL_MARKER"}"#;
    let raw_request = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{raw_body}",
        raw_body.len()
    );
    let mut reader = std::io::BufReader::new(common::ShortReads(raw_request.as_bytes()));
    let captured = common::read_http_request(&mut reader).raw_lossy();
    assert!(
        captured.contains("SECRET_TAIL_MARKER"),
        "fragmented HTTP read must capture full body: {captured}"
    );
}

#[cfg(feature = "reflex")]
#[test]
fn preflight_retains_score_one_memories_and_drops_below_one() {
    use std::io::{BufReader, Write as _};
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (hits_bg, stop_bg) = (Arc::clone(&hits), Arc::clone(&stop));

    let srv = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(std::time::Duration::from_millis(5));
                continue;
            };
            stream.set_nonblocking(false).expect("blocking stream");
            let timeout = Some(std::time::Duration::from_secs(2));
            stream.set_read_timeout(timeout).expect("read timeout");
            stream.set_write_timeout(timeout).expect("write timeout");
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut request = BufReader::new(&mut stream);
            let inner = common::read_min_score_fixture_answers(
                &mut request,
                "KEEP_SCORE_ONE_MARKER",
                "DROP_SCORE_ZERO_MARKER",
            )
            .to_string();
            let body = serde_json::json!({
                "id": "chatcmpl-min-score",
                "object": "chat.completion",
                "model": "local-model-v1",
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": inner },
                    "finish_reason": "stop"
                }],
                "usage": { "prompt_tokens": 64, "completion_tokens": 24, "total_tokens": 88 }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream
                .write_all(resp.as_bytes())
                .expect("write HTTP response");
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::write(repo.join("src/ok.rs"), "pub fn ok() -> u32 { 1 }\n").expect("write ok.rs");
    assert!(
        run_myelum(&repo, &data_dir, &["admin", "init"])
            .status
            .success()
    );
    for (title, text) in [
        ("Relevant note", "KEEP_SCORE_ONE_MARKER threshold check"),
        ("Noise note", "DROP_SCORE_ZERO_MARKER unrelated chatter"),
    ] {
        assert!(
            run_myelum(
                &repo,
                &data_dir,
                &[
                    "remember", "--kind", "finding", "--title", title, "--text", text
                ],
            )
            .status
            .success()
        );
    }

    let cfg = tmp.path().join("myelum.toml");
    fs::write(
        &cfg,
        format!(
            "offline = false\n[reflex]\nenabled = true\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:{port}/v1\"\ndecision_model = \"local-model-v1\"\ntimeout_ms = 2000\n"
        ),
    )
    .expect("write cfg");

    let out = run_myelum(
        &repo,
        &data_dir,
        &[
            "--config",
            cfg.to_str().expect("utf8 cfg"),
            "--reflex=local",
            "preflight",
            "--brief",
            "verify min_score=1.0 recall threshold",
        ],
    );

    stop.store(true, Ordering::Relaxed);
    srv.join().expect("min-score HTTP fixture");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1, "expected 1 reflex call");
    let parsed = parse_json(&out);
    assert_eq!(parsed["offline"], false, "{parsed}");
    assert_eq!(parsed["sockets_dialed"], 1, "{parsed}");
    let hot_json = parsed["boot"]["data"]["hot"].to_string();
    assert!(
        hot_json.contains("KEEP_SCORE_ONE_MARKER"),
        "preflight min_score=1.0 MUST retain score==1.0 memory: {hot_json}"
    );
    assert!(
        !hot_json.contains("DROP_SCORE_ZERO_MARKER"),
        "preflight min_score=1.0 MUST drop score==0.0 memory: {hot_json}"
    );
}

#[test]
fn preflight_brief_focus_surfaces_spinor_cpu_despite_valence_handoff() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = make_data_dir(&tmp);
    let repo = tmp.path().join("hub");
    fs::create_dir_all(&repo).expect("mkdir repo");

    assert!(
        run_myelum(&repo, &data_dir, &["memory", "init"])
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
                "--id",
                "INV-SPINOR-CPU",
                "--title",
                "Spinor Romanian reporting style",
                "--text",
                "Report Spinor benchmark progress in plain Romanian on the 7-step scale.",
                "--tags",
                "spinor-cpu,prefs,style",
            ],
        )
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
                "--id",
                "INV-WINVM-NAVO",
                "--title",
                "Win11 DPI harness",
                "--text",
                "Bounce console session to restore 96 DPI cleanly. [tags: winvm, dpi, testing, navo]",
            ],
        )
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
                "--id",
                "DEC-VALENCE-M3",
                "--title",
                "VALENCE R6 M3 sweep",
                "--text",
                "Gemma-4 calibration sweep on A100 GPU.",
                "--tags",
                "valence,r6,m3",
            ],
        )
        .status
        .success()
    );
    assert!(
        run_myelum(
            &repo,
            &data_dir,
            &[
                "handoff-save",
                "--summary",
                "VALENCE R6 M3 Gemma-4 calibration sweep on A100 GPU",
            ],
        )
        .status
        .success()
    );

    let out = run_myelum(
        &repo,
        &data_dir,
        &[
            "preflight",
            "--offline",
            "--brief",
            "update the spinor-cpu report in Romanian",
        ],
    );
    assert!(
        out.status.success(),
        "preflight failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = parse_json(&out);
    let ids: Vec<&str> = parsed["boot"]["data"]["hot"]
        .as_array()
        .expect("hot array")
        .iter()
        .filter_map(|v| v["id"].as_str())
        .collect();
    assert!(
        ids.contains(&"INV-SPINOR-CPU"),
        "preflight --brief MUST pass focus into boot so INV-SPINOR-CPU survives VALENCE handoff: {ids:?}"
    );
    assert!(
        !ids.contains(&"INV-WINVM-NAVO"),
        "unrelated winvm/navo invariant must stay filtered out: {ids:?}"
    );
}
