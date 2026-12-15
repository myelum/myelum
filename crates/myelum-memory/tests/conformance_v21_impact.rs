//! Conformance tests for Myelum v2.1.0 impact repairs:
//! - Atom 2: Signature truncation (no whole-file drop, no cache version bump)
//! - Atom 3: Honest freshness (targetFreshness separated from callerCoverage)
//! - Atom 4: History-first ranking (no test discount, history-only paths preserved, 2:1 RRF)

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn engram_bin() -> &'static str {
    env!("CARGO_BIN_EXE_engram")
}

fn write_file(root: &Path, rel: &str, contents: &str) -> TestResult {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    Ok(())
}

fn run_json(root: &Path, data: &Path, args: &[&str]) -> TestResult<(Value, i32)> {
    let root_str = root.to_str().ok_or("non-utf8 root path")?;
    let out = Command::new(engram_bin())
        .env("ENGRAM_DATA_DIR", data)
        .env("ENGRAM_CMDLOG", "off")
        .args(["--root", root_str])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let parsed: Value = serde_json::from_str(stdout.trim()).map_err(|e| {
        format!(
            "invalid JSON ({e}): code={code} stdout={stdout:?} stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        )
    })?;
    Ok((parsed, code))
}

fn init_project(root: &Path, data: &Path) -> TestResult {
    let (resp, code) = run_json(root, data, &["init"])?;
    assert_eq!(code, 0, "init failed: {resp}");
    Ok(())
}

fn make_workspace() -> TestResult<(TempDir, PathBuf, PathBuf)> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root)?;
    Ok((tmp, root, data))
}

#[test]
fn oversized_signature_retains_file_and_other_symbols() -> TestResult {
    let (_tmp, root, data) = make_workspace()?;

    // Build a Python declaration whose sanitized signature exceeds limits::SIGNATURE (512 bytes),
    // mirroring pydantic_settings/sources/providers/cli.py and main.py (~745 bytes).
    let long_params: String = (0..32)
        .map(|i| format!("cli_parameter_option_{i:02}: Optional[str] = None"))
        .collect::<Vec<_>>()
        .join(", ");
    let utf8_params: String = (0..26)
        .map(|i| format!("param_caf\u{00e9}_{i:02}: str"))
        .collect::<Vec<_>>()
        .join(", ");
    let cli_py = format!(
        "class CliSettingsSource:\n\
         \x20   def __init__(self, {long_params}) -> None:\n\
         \x20       pass\n\
         \x20   def parse_utf8(self, {utf8_params}) -> str:\n\
         \x20       return 'ok'\n\n\
         def helper_after_long_sig() -> int:\n\
         \x20   return 42\n"
    );
    write_file(&root, "pkg/cli.py", &cli_py)?;
    write_file(
        &root,
        "pkg/caller.py",
        "from pkg.cli import helper_after_long_sig\n\ndef run() -> int:\n    return helper_after_long_sig()\n",
    )?;

    init_project(&root, &data)?;
    let (idx, code) = run_json(&root, &data, &["index", "--all"])?;
    assert_eq!(code, 0, "index failed: {idx}");
    assert_eq!(
        idx["data"]["skipped"]["parseError"].as_u64().unwrap_or(0),
        0,
        "oversized signature must not cause parseError file drop: {idx}"
    );

    let (outline, code) = run_json(&root, &data, &["outline", "--path", "pkg/cli.py"])?;
    assert_eq!(code, 0, "outline failed: {outline}");
    let items = outline["data"]["items"]
        .as_array()
        .ok_or("outline data.items missing")?;
    let init_sym = items
        .iter()
        .find(|s| s["name"] == "__init__")
        .ok_or_else(|| format!("expected __init__ to be indexed: {items:?}"))?;
    let init_sig = init_sym["signature"]
        .as_str()
        .ok_or("missing __init__ signature")?;
    assert!(
        init_sig.len() <= 512,
        "truncated signature must be <= 512 bytes, got {}",
        init_sig.len()
    );
    assert!(
        init_sig.ends_with("..."),
        "truncated signature should end with '...': {init_sig:?}"
    );

    let utf8_sym = items
        .iter()
        .find(|s| s["name"] == "parse_utf8")
        .ok_or_else(|| format!("expected parse_utf8 to be indexed: {items:?}"))?;
    let utf8_sig = utf8_sym["signature"]
        .as_str()
        .ok_or("missing parse_utf8 signature")?;
    assert!(utf8_sig.len() <= 512);

    assert!(
        items.iter().any(|s| s["name"] == "helper_after_long_sig"),
        "remaining symbols in file must be preserved: {items:?}"
    );

    let (blast, code) = run_json(&root, &data, &["impact", "--blast", "pkg/cli.py"])?;
    assert_eq!(code, 0, "blast failed: {blast}");
    let item = &blast["data"]["items"][0];
    assert_eq!(item["cacheStatus"], "fresh", "item={item}");
    let callers = item["callers"].as_array().ok_or("missing callers array")?;
    assert!(
        callers
            .iter()
            .any(|c| c["path"] == "pkg/caller.py" && c["symbol"] == "helper_after_long_sig"),
        "expected cross-file caller into recovered file: {callers:?}"
    );
    Ok(())
}

#[test]
fn fresh_target_with_seventeen_callers_stays_fresh() -> TestResult {
    let (_tmp, root, data) = make_workspace()?;

    write_file(
        &root,
        "src/target.rs",
        "pub fn alpha_one() -> u32 { 1 }\npub fn beta_two() -> u32 { 2 }\n",
    )?;
    // 9 callers of alpha_one + 8 distinct callers of beta_two = 17 distinct caller files.
    // Neither symbol exceeds CALLERS_PER_SYMBOL_FETCH (16), so caller file #17 triggers
    // MAX_FILE_VALIDATIONS_PER_PAGE (16) directly.
    for i in 0..9 {
        write_file(
            &root,
            &format!("src/caller_a_{i:02}.rs"),
            &format!("pub fn ca_{i:02}() -> u32 {{ crate::target::alpha_one() }}\n"),
        )?;
    }
    for i in 0..8 {
        write_file(
            &root,
            &format!("src/caller_b_{i:02}.rs"),
            &format!("pub fn cb_{i:02}() -> u32 {{ crate::target::beta_two() }}\n"),
        )?;
    }

    // Second target with 18 callers on one symbol -> hits CALLERS_PER_SYMBOL_FETCH (16).
    write_file(
        &root,
        "src/single_sym.rs",
        "pub fn gamma_all() -> u32 { 3 }\n",
    )?;
    for i in 0..18 {
        write_file(
            &root,
            &format!("src/gcaller_{i:02}.rs"),
            &format!("pub fn cg_{i:02}() -> u32 {{ crate::single_sym::gamma_all() }}\n"),
        )?;
    }

    init_project(&root, &data)?;
    let (idx, code) = run_json(&root, &data, &["index", "--all"])?;
    assert_eq!(code, 0, "index failed: {idx}");

    let (resp, code) = run_json(&root, &data, &["impact", "--blast", "src/target.rs"])?;
    assert_eq!(code, 0, "blast failed: {resp}");
    assert_eq!(resp["truncated"], true, "resp={resp}");
    let item = &resp["data"]["items"][0];
    assert_eq!(item["cacheStatus"], "fresh", "item={item}");
    assert_eq!(item["targetFreshness"], "fresh", "item={item}");
    assert_eq!(
        item["callerCoverage"], "verification_limit_reached",
        "item={item}"
    );

    let (resp2, code2) = run_json(&root, &data, &["impact", "--blast", "src/single_sym.rs"])?;
    assert_eq!(code2, 0, "blast2 failed: {resp2}");
    assert_eq!(resp2["truncated"], true, "resp2={resp2}");
    let item2 = &resp2["data"]["items"][0];
    assert_eq!(item2["cacheStatus"], "fresh", "item2={item2}");
    assert_eq!(item2["targetFreshness"], "fresh", "item2={item2}");
    assert_eq!(item2["callerCoverage"], "graph_capped", "item2={item2}");
    Ok(())
}

#[test]
fn different_blob_same_size_is_stale() -> TestResult {
    let (_tmp, root, data) = make_workspace()?;

    let v1 = "pub fn compute_v1() -> u32 { 100 }\n";
    let v2 = "pub fn compute_v2() -> u32 { 200 }\n";
    assert_eq!(v1.len(), v2.len());
    write_file(&root, "src/same_size.rs", v1)?;

    init_project(&root, &data)?;
    let (idx, code) = run_json(&root, &data, &["index", "--all"])?;
    assert_eq!(code, 0, "index failed: {idx}");

    let (fresh, code) = run_json(&root, &data, &["impact", "--blast", "src/same_size.rs"])?;
    assert_eq!(code, 0, "fresh failed: {fresh}");
    let item = &fresh["data"]["items"][0];
    assert_eq!(
        item["cacheStatus"], "fresh",
        "targetFreshness={}, callerCoverage={}, truncated={}",
        item["targetFreshness"], item["callerCoverage"], fresh["truncated"]
    );
    assert_eq!(item["targetFreshness"], "fresh", "item={item}");
    assert_eq!(item["callerCoverage"], "complete", "item={item}");

    // Same byte length, different content digest -> must be detected as stale.
    write_file(&root, "src/same_size.rs", v2)?;
    let (stale, code) = run_json(&root, &data, &["impact", "--blast", "src/same_size.rs"])?;
    assert_eq!(code, 0, "stale failed: {stale}");
    let item = &stale["data"]["items"][0];
    assert_eq!(item["cacheStatus"], "stale", "item={item}");
    assert_eq!(item["targetFreshness"], "stale", "item={item}");
    Ok(())
}

#[test]
fn missing_target_row_is_distinct_from_stale() -> TestResult {
    let (_tmp, root, data) = make_workspace()?;

    write_file(
        &root,
        "src/indexed.rs",
        "pub fn indexed_fn() -> u32 { 1 }\n",
    )?;
    write_file(
        &root,
        "src/unindexed.rs",
        "pub fn unindexed_fn() -> u32 { 2 }\n",
    )?;

    init_project(&root, &data)?;
    // Index only src/indexed.rs so cache.db is present and ready, while src/unindexed.rs has no row.
    let (idx, code) = run_json(&root, &data, &["index", "--path", "src/indexed.rs"])?;
    assert_eq!(code, 0, "index failed: {idx}");

    let (missing, code) = run_json(&root, &data, &["impact", "--blast", "src/unindexed.rs"])?;
    assert_eq!(code, 0, "missing blast failed: {missing}");
    let miss_item = &missing["data"]["items"][0];
    assert_eq!(miss_item["targetFreshness"], "missing", "item={miss_item}");
    assert_eq!(miss_item["cacheStatus"], "missing", "item={miss_item}");

    // Contrast with an indexed file whose working copy drifted -> stale, not missing.
    write_file(
        &root,
        "src/indexed.rs",
        "pub fn indexed_fn() -> u32 { 9 }\n",
    )?;
    let (stale, code) = run_json(&root, &data, &["impact", "--blast", "src/indexed.rs"])?;
    assert_eq!(code, 0, "stale blast failed: {stale}");
    let stale_item = &stale["data"]["items"][0];
    assert_eq!(stale_item["targetFreshness"], "stale", "item={stale_item}");
    assert_eq!(stale_item["cacheStatus"], "stale", "item={stale_item}");
    Ok(())
}

fn run_git(dir: &Path, args: &[&str]) -> TestResult {
    let mut cmd = Command::new("git");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    let out = cmd
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir)
        .args(["-c", "user.name=admin"])
        .args(["-c", "user.email=admin@example.invalid"])
        .args(args)
        .current_dir(dir)
        .output()?;
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn seed_history_ranking_repo(root: &Path) -> TestResult {
    write_file(
        root,
        "Cargo.toml",
        "[package]\nname = \"hist\"\nversion = \"0.1.0\"\n",
    )?;
    write_file(root, "src/engine.rs", "pub fn run_step() -> u32 { 1 }\n")?;
    write_file(
        root,
        "src/prod_sibling.rs",
        "pub fn call_prod() -> u32 { crate::engine::run_step() }\n",
    )?;
    write_file(
        root,
        "tests/engine_test.rs",
        "#[test]\nfn call_test() { let _ = hist::engine::run_step(); }\n",
    )?;
    write_file(
        root,
        "src/unindexed_partner.rs",
        "pub fn partner() -> u32 { 1 }\n",
    )?;
    write_file(
        root,
        "src/deleted_partner.rs",
        "pub fn removed() -> u32 { 1 }\n",
    )?;

    run_git(root, &["init", "-q"])?;
    run_git(root, &["add", "."])?;
    run_git(root, &["commit", "-q", "-m", "initial"])?;

    // Couple deleted_partner once, then delete it so it should not pollute rankedBlast.
    write_file(root, "src/engine.rs", "pub fn run_step() -> u32 { 2 }\n")?;
    write_file(
        root,
        "src/deleted_partner.rs",
        "pub fn removed() -> u32 { 2 }\n",
    )?;
    run_git(root, &["add", "src/engine.rs", "src/deleted_partner.rs"])?;
    run_git(root, &["commit", "-q", "-m", "touch deleted partner"])?;
    run_git(root, &["rm", "-q", "src/deleted_partner.rs"])?;
    run_git(root, &["commit", "-q", "-m", "remove deleted partner"])?;

    // Repeatedly co-change engine.rs with tests/engine_test.rs, Cargo.toml (non-code config),
    // and src/unindexed_partner.rs (which will remain absent from cache.db).
    for step in 3..=7_u32 {
        write_file(
            root,
            "src/engine.rs",
            &format!("pub fn run_step() -> u32 {{ {step} }}\n"),
        )?;
        write_file(
            root,
            "Cargo.toml",
            &format!("[package]\nname = \"hist\"\nversion = \"0.1.{step}\"\n"),
        )?;
        write_file(
            root,
            "tests/engine_test.rs",
            &format!("#[test]\nfn call_test() {{ let _ = hist::engine::run_step() + {step}; }}\n"),
        )?;
        write_file(
            root,
            "src/unindexed_partner.rs",
            &format!("pub fn partner() -> u32 {{ {step} }}\n"),
        )?;
        run_git(
            root,
            &[
                "add",
                "src/engine.rs",
                "Cargo.toml",
                "tests/engine_test.rs",
                "src/unindexed_partner.rs",
            ],
        )?;
        run_git(root, &["commit", "-q", "-m", &format!("cochange {step}")])?;
    }
    Ok(())
}

#[test]
fn history_only_and_config_paths_survive_ranking_without_test_discount() -> TestResult {
    let (_tmp, root, data) = make_workspace()?;
    seed_history_ranking_repo(&root)?;

    init_project(&root, &data)?;
    // Index only engine, prod_sibling, and engine_test; leave unindexed_partner.rs and Cargo.toml
    // absent from the L2 symbol graph.
    for path in [
        "src/engine.rs",
        "src/prod_sibling.rs",
        "tests/engine_test.rs",
    ] {
        let (idx, code) = run_json(&root, &data, &["index", "--path", path])?;
        assert_eq!(code, 0, "index {path} failed: {idx}");
    }

    let (blast, code) = run_json(&root, &data, &["impact", "--blast", "src/engine.rs"])?;
    assert_eq!(code, 0, "blast failed: {blast}");
    let ranked = blast["data"]["items"][0]["rankedBlast"]
        .as_array()
        .ok_or("missing rankedBlast")?;
    let paths: Vec<&str> = ranked.iter().filter_map(|e| e["path"].as_str()).collect();

    assert!(
        paths.contains(&"Cargo.toml"),
        "non-code config co-changed file must survive ranking: {paths:?}"
    );
    assert!(
        paths.contains(&"src/unindexed_partner.rs"),
        "history-only file absent from L2 graph must survive ranking: {paths:?}"
    );
    assert!(
        !paths.contains(&"src/deleted_partner.rs"),
        "deleted historical file must not appear in rankedBlast: {paths:?}"
    );
    let test_pos = paths
        .iter()
        .position(|&p| p == "tests/engine_test.rs")
        .ok_or_else(|| format!("tests/engine_test.rs missing from rankedBlast: {paths:?}"))?;
    let prod_pos = paths
        .iter()
        .position(|&p| p == "src/prod_sibling.rs")
        .ok_or_else(|| format!("src/prod_sibling.rs missing from rankedBlast: {paths:?}"))?;
    assert!(
        test_pos < prod_pos,
        "heavily co-changed test file must outrank un-cochanged prod sibling: {paths:?}"
    );
    Ok(())
}
