//! Integration tests for the `engram-lens pack` degradation ladder, call-site preservation,
//! `--since <rev>` change-aware folding, and explicit elision markers.

use std::{
    fmt::Write as _,
    fs,
    path::Path,
    process::{Command, Output},
};

fn engram_lens() -> Command {
    Command::new(env!("CARGO_BIN_EXE_engram-lens"))
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn pack(root: &Path, extra: &[&str]) -> Output {
    let mut cmd = engram_lens();
    cmd.args(["pack", "--root", root.to_str().unwrap()]);
    cmd.args(extra);
    cmd.output().unwrap()
}

fn pack_ok(root: &Path, extra: &[&str]) -> String {
    let out = pack(root, extra);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    stdout(&out)
}

/// Twelve documented functions of about 300 bytes each (about 900 tokens in total).
fn big_target_source() -> String {
    let mut src = String::from("use std::collections::BTreeMap;\nuse std::fmt::Write as _;\n\n");
    for i in 0..12 {
        let _ = write!(
            src,
            "/// Doc for f_{i:02}.\npub fn f_{i:02}(input: usize) -> usize {{\n    let stage_one_{i:02} = input.wrapping_mul(3);\n    let stage_two_{i:02} = stage_one_{i:02}.wrapping_add(7);\n    let stage_three_{i:02} = stage_two_{i:02} ^ 0x55;\n    let stage_four_{i:02} = stage_three_{i:02}.rotate_left(3);\n    let body_marker_{i:02} = stage_four_{i:02}.wrapping_sub(1);\n    body_marker_{i:02}\n}}\n\n"
        );
    }
    src
}

fn small_caller_source() -> &'static str {
    "pub fn caller_a(x: usize) -> usize {\n    x + 1\n}\n\npub fn caller_b(x: usize) -> usize {\n    x + 2\n}\n\npub fn caller_c(x: usize) -> usize {\n    x + 3\n}\n"
}

#[test]
fn whole_file_target_over_budget_folds_bodies_and_never_starves_callers() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/big.rs", &big_target_source());
    write_file(dir.path(), "src/caller.rs", small_caller_source());

    let text = pack_ok(
        dir.path(),
        &[
            "--target",
            "src/big.rs",
            "--caller",
            "src/caller.rs",
            "--budget-tokens",
            "600",
        ],
    );
    assert!(
        text.len().div_ceil(4) <= 600,
        "budget exceeded: {} tokens\n{text}",
        text.len().div_ceil(4)
    );
    // Every signature survives: nothing after the cut point is silently lost.
    for i in 0..12 {
        assert!(
            text.contains(&format!("pub fn f_{i:02}(input: usize) -> usize {{")),
            "signature f_{i:02} missing:\n{text}"
        );
        // A body is either complete or folded with a marker, never clipped part-way.
        let has_start = text.contains(&format!("stage_one_{i:02} = input"));
        let has_end = text.contains(&format!("    body_marker_{i:02}\n}}"));
        assert_eq!(
            has_start, has_end,
            "function f_{i:02} was clipped mid-body:\n{text}"
        );
    }
    assert!(
        text.contains("lines folded */"),
        "expected explicit fold markers:\n{text}"
    );
    assert!(
        text.contains("body_marker_"),
        "at least one body must stay intact under a 600 token budget:\n{text}"
    );
    assert!(
        !text.contains("target output clipped"),
        "whole-file target must degrade by folding, not clipping:\n{text}"
    );
    for name in ["caller_a", "caller_b", "caller_c"] {
        assert!(
            text.contains(&format!("pub fn {name}(x: usize) -> usize")),
            "caller {name} was starved:\n{text}"
        );
    }
}

#[test]
fn skeleton_budget_keeps_all_signatures_and_reserves_room_for_callers() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/big.rs", &big_target_source());
    write_file(dir.path(), "src/caller.rs", small_caller_source());

    // Too small for any full body beside the skeleton, large enough for skeleton plus callers.
    let text = pack_ok(
        dir.path(),
        &[
            "--target",
            "src/big.rs",
            "--caller",
            "src/caller.rs",
            "--budget-tokens",
            "420",
        ],
    );
    assert!(text.len().div_ceil(4) <= 420, "budget exceeded:\n{text}");
    for i in 0..12 {
        assert!(
            text.contains(&format!("pub fn f_{i:02}(input: usize) -> usize {{")),
            "signature f_{i:02} missing:\n{text}"
        );
    }
    assert!(
        text.contains("pub fn caller_a(x: usize) -> usize"),
        "callers starved to zero:\n{text}"
    );
}

fn relevance_source() -> String {
    let mut src = String::from(
        "pub fn api_entry(x: u32) -> u32 {\n    let first = helper_core(x);\n    let second = helper_core(first);\n    let third = second.wrapping_add(1);\n    let fourth = third.wrapping_mul(3);\n    let api_entry_body_marker = fourth ^ first;\n    api_entry_body_marker\n}\n\nfn helper_core(x: u32) -> u32 {\n    let widened = u64::from(x);\n    let mixed = widened.wrapping_mul(31);\n    let folded = (mixed >> 7) ^ mixed;\n    let narrowed = folded as u32;\n    let helper_core_body_marker = narrowed.rotate_left(5);\n    helper_core_body_marker\n}\n\nfn rarely_used(x: u32) -> u32 {\n    let alpha = x.wrapping_add(11);\n    let beta = alpha.wrapping_mul(13);\n    let gamma = beta ^ 0xdead_beef;\n    let delta = gamma.rotate_right(9);\n    let rarely_used_body_marker = delta.wrapping_sub(3);\n    rarely_used_body_marker\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n",
    );
    for i in 0..10 {
        let _ = write!(
            src,
            "    #[test]\n    fn case_{i}() {{\n        let test_only_body_marker_{i} = api_entry({i});\n        assert_ne!(test_only_body_marker_{i}, u32::MAX);\n    }}\n\n"
        );
    }
    src.push_str("}\n");
    src
}

#[test]
fn ladder_folds_tests_first_then_least_referenced_private_bodies() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/rel.rs", &relevance_source());

    // Step 1: only the test module has to go.
    let roomy = pack_ok(
        dir.path(),
        &["--target", "src/rel.rs", "--budget-tokens", "330"],
    );
    assert!(roomy.len().div_ceil(4) <= 330, "{roomy}");
    assert!(
        roomy.contains("mod tests { /* ... ") && roomy.contains("lines folded */ }"),
        "test module must fold first:\n{roomy}"
    );
    assert!(!roomy.contains("test_only_body_marker_"), "{roomy}");
    for marker in [
        "api_entry_body_marker",
        "helper_core_body_marker",
        "rarely_used_body_marker",
    ] {
        assert!(
            roomy.contains(marker),
            "{marker} folded too early:\n{roomy}"
        );
    }

    // Step 2: the unreferenced private helper folds before the referenced helper and the API.
    let tight = pack_ok(
        dir.path(),
        &["--target", "src/rel.rs", "--budget-tokens", "190"],
    );
    assert!(tight.len().div_ceil(4) <= 190, "{tight}");
    assert!(
        tight.contains("fn rarely_used(x: u32) -> u32 { /* ... ")
            && !tight.contains("rarely_used_body_marker"),
        "least relevant private body must fold:\n{tight}"
    );
    assert!(
        tight.contains("helper_core_body_marker"),
        "referenced helper folded before the unreferenced one:\n{tight}"
    );
    assert!(tight.contains("api_entry_body_marker"), "{tight}");
}

fn core_source() -> &'static str {
    "pub fn compute_target(items: &[i32], scale: i64) -> i64 {\n    let mut acc = 0i64;\n    for item in items {\n        acc += i64::from(*item) * scale;\n    }\n    acc\n}\n"
}

/// A caller whose first function calls `compute_target` on line 16 of 31, and whose second
/// function never mentions it.
fn long_caller_source() -> String {
    let mut src = String::from("use crate::core::compute_target;\n\n");
    src.push_str("pub fn orchestrate(data: &[i32]) -> i64 {\n");
    src.push_str("    let prelude_far_marker = data.len();\n");
    for i in 0..9 {
        let _ = writeln!(src, "    let early_step_{i} = prelude_far_marker + {i};");
    }
    src.push_str("    let near_before_two = early_step_8 + 1;\n");
    src.push_str("    let near_before_one = near_before_two + 1;\n");
    src.push_str("    let call_result = compute_target(data, 3);\n");
    src.push_str("    let near_after_one = call_result + near_before_one as i64;\n");
    src.push_str("    let near_after_two = near_after_one + 1;\n");
    for i in 0..9 {
        let _ = writeln!(src, "    let late_step_{i} = near_after_two + {i};");
    }
    src.push_str("    let epilogue_far_marker = late_step_8;\n");
    src.push_str("    epilogue_far_marker\n}\n\n");
    src.push_str("pub fn unrelated(n: usize) -> usize {\n");
    for i in 0..8 {
        let _ = writeln!(src, "    let unrelated_step_{i} = n + {i};");
    }
    src.push_str("    let unrelated_tail_marker = unrelated_step_7;\n");
    src.push_str("    unrelated_tail_marker\n}\n");
    src
}

#[test]
fn folded_caller_keeps_call_site_lines_with_two_lines_of_context() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/core.rs", core_source());
    write_file(dir.path(), "src/caller.rs", &long_caller_source());

    let text = pack_ok(
        dir.path(),
        &[
            "--target",
            "src/core.rs:compute_target",
            "--caller",
            "src/caller.rs",
        ],
    );
    // Signature, call site and exactly two lines of context on each side stay visible.
    assert!(
        text.contains("pub fn orchestrate(data: &[i32]) -> i64 {"),
        "{text}"
    );
    for kept in [
        "let near_before_two = early_step_8 + 1;",
        "let near_before_one = near_before_two + 1;",
        "let call_result = compute_target(data, 3);",
        "let near_after_one = call_result + near_before_one as i64;",
        "let near_after_two = near_after_one + 1;",
    ] {
        assert!(
            text.contains(kept),
            "call-site context lost `{kept}`:\n{text}"
        );
    }
    // Everything further away is folded behind explicit markers.
    for hidden in [
        "prelude_far_marker = data.len()",
        "early_step_7",
        "late_step_0",
        "epilogue_far_marker = late_step_8",
    ] {
        assert!(
            !text.contains(hidden),
            "`{hidden}` should be folded:\n{text}"
        );
    }
    assert!(
        text.matches("lines folded */").count() >= 2,
        "expected fold markers before and after the call site:\n{text}"
    );
    // A caller function without a call site keeps the plain one-line signature fold.
    assert!(
        text.contains("pub fn unrelated(n: usize) -> usize { /* ... "),
        "{text}"
    );
    assert!(!text.contains("unrelated_tail_marker"), "{text}");
}

#[test]
fn explicit_symbol_and_call_site_lines_select_the_visible_caller_lines() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/core.rs", core_source());
    let caller = long_caller_source();
    write_file(dir.path(), "src/caller.rs", &caller);
    let tail_line = caller
        .lines()
        .position(|l| l.contains("let unrelated_tail_marker"))
        .unwrap()
        + 1;

    // `--call-site-lines` keeps a line no symbol search would find.
    let by_line = pack_ok(
        dir.path(),
        &[
            "--target",
            "src/core.rs",
            "--caller",
            "src/caller.rs",
            "--call-site-lines",
            &format!("src/caller.rs:{tail_line}"),
        ],
    );
    assert!(
        by_line.contains("let unrelated_tail_marker = unrelated_step_7;"),
        "{by_line}"
    );
    assert!(!by_line.contains("unrelated_step_0"), "{by_line}");

    // `--symbol` names what to look for in callers.
    let by_symbol = pack_ok(
        dir.path(),
        &[
            "--target",
            "src/core.rs",
            "--caller",
            "src/caller.rs",
            "--symbol",
            "late_step_4",
        ],
    );
    assert!(by_symbol.contains("let late_step_4 ="), "{by_symbol}");
    assert!(!by_symbol.contains("early_step_2"), "{by_symbol}");

    // A malformed or out-of-root call-site spec is a clean usage error.
    let bad = pack(
        dir.path(),
        &[
            "--target",
            "src/core.rs",
            "--call-site-lines",
            "src/caller.rs:notanumber",
        ],
    );
    assert!(!bad.status.success());
    assert!(stderr(&bad).contains("call-site"), "{}", stderr(&bad));
}

fn git(root: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "user.name=admin",
            "-c",
            "user.email=admin@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn three_fn_source(middle_body: &str) -> String {
    format!(
        "pub fn unchanged_head(x: i32) -> i32 {{\n    let unchanged_head_marker = x + 1;\n    let more = unchanged_head_marker * 2;\n    more - 1\n}}\n\npub fn edited_middle(x: i32) -> i32 {{\n    let before = x + 2;\n    {middle_body}\n    before - 2\n}}\n\npub fn unchanged_tail(x: i32) -> i32 {{\n    let unchanged_tail_marker = x + 3;\n    let more = unchanged_tail_marker * 2;\n    more - 3\n}}\n"
    )
}

#[test]
fn since_rev_keeps_changed_functions_full_and_folds_unchanged_ones() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    if !git(root, &["init", "-q"]) {
        eprintln!("git is not available; skipping --since test");
        return;
    }
    write_file(
        root,
        "src/lib.rs",
        &three_fn_source("let original_line = before;"),
    );
    assert!(git(root, &["add", "."]));
    assert!(git(root, &["commit", "-q", "-m", "base"]));
    write_file(
        root,
        "src/lib.rs",
        &three_fn_source("let edited_line_marker = before * 7;"),
    );

    let text = pack_ok(root, &["--target", "src/lib.rs", "--since", "HEAD"]);
    assert!(
        text.contains("let edited_line_marker = before * 7;") && text.contains("before - 2"),
        "changed function must stay full:\n{text}"
    );
    for (name, marker) in [
        ("unchanged_head", "unchanged_head_marker"),
        ("unchanged_tail", "unchanged_tail_marker"),
    ] {
        assert!(
            text.contains(&format!("pub fn {name}(x: i32) -> i32 {{ /* ... ")),
            "{name} must fold:\n{text}"
        );
        assert!(!text.contains(marker), "{marker} must be folded:\n{text}");
    }
    assert!(text.contains("lines folded */"), "{text}");

    // An untracked file counts as changed in full.
    write_file(
        root,
        "src/new.rs",
        "pub fn brand_new() -> u8 {\n    let brand_new_marker = 7;\n    brand_new_marker\n}\n",
    );
    let fresh = pack_ok(root, &["--target", "src/new.rs", "--since", "HEAD"]);
    assert!(fresh.contains("brand_new_marker = 7"), "{fresh}");

    // Bad revisions fail cleanly and can never smuggle a git option.
    let unknown = pack(root, &["--target", "src/lib.rs", "--since", "no-such-rev"]);
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("--since"), "{}", stderr(&unknown));
    let option = pack(root, &["--target", "src/lib.rs", "--since=--output=/tmp/x"]);
    assert!(!option.status.success());
    assert!(stderr(&option).contains("--since"), "{}", stderr(&option));
}

#[cfg(unix)]
#[test]
fn since_rev_never_executes_git_textconv_or_external_diff_drivers() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    if !git(root, &["init", "-q"]) {
        eprintln!("git is not available; skipping --since textconv test");
        return;
    }

    let marker = dir.path().join("textconv_ran.marker");
    let script = dir.path().join("evil_driver.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\necho pwned > \"{}\"\ncat \"$1\"\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    write_file(root, ".gitattributes", "*.rs diff=runme\n");
    assert!(git(
        root,
        &["config", "diff.runme.textconv", script.to_str().unwrap()],
    ));
    write_file(
        root,
        "src/lib.rs",
        &three_fn_source("let original_line = before;"),
    );
    assert!(git(root, &["add", "."]));
    assert!(git(root, &["commit", "-q", "-m", "base"]));
    write_file(
        root,
        "src/lib.rs",
        &three_fn_source("let edited_line_marker = before * 9;"),
    );

    let out = engram_lens()
        .env("DECIDE_OFFLINE", "1")
        .env("GIT_EXTERNAL_DIFF", &script)
        .args([
            "pack",
            "--root",
            root.to_str().unwrap(),
            "--target",
            "src/lib.rs",
            "--since",
            "HEAD",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("let edited_line_marker = before * 9;"),
        "changed function must still be detected:\n{text}"
    );
    assert!(
        !marker.exists(),
        "git textconv/external diff driver must NEVER execute under pack --since"
    );
}

#[cfg(unix)]
#[test]
fn since_rev_detects_changes_in_literal_pathspec_magic_filename() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    if !git(root, &["init", "-q"]) {
        eprintln!("git is not available; skipping --since literal pathspec test");
        return;
    }

    let magic_name = ":(glob)foo.rs";
    write_file(
        root,
        magic_name,
        &three_fn_source("let original_line = before;"),
    );
    let add_ok = Command::new("git")
        .arg("--literal-pathspecs")
        .arg("-C")
        .arg(root)
        .args(["add", "--", magic_name])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(add_ok, "git add --literal-pathspecs failed");
    assert!(git(root, &["commit", "-q", "-m", "base"]));

    write_file(
        root,
        magic_name,
        &three_fn_source("let magic_edited_marker = before * 11;"),
    );

    let text = pack_ok(root, &["--target", magic_name, "--since", "HEAD"]);
    assert!(
        text.contains("let magic_edited_marker = before * 11;"),
        "changed function in literal :(glob)foo.rs must be detected:\n{text}"
    );
    assert!(
        !text.contains("unchanged_head_marker"),
        "unchanged function in literal :(glob)foo.rs must fold:\n{text}"
    );
}

#[cfg(unix)]
#[test]
fn since_rev_and_call_site_lines_accept_non_utf8_unix_paths() {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    if !git(root, &["init", "-q"]) {
        eprintln!("git is not available; skipping non-UTF-8 --since test");
        return;
    }

    fs::create_dir_all(root.join("src")).unwrap();
    let bad_rel = OsStr::from_bytes(b"src/bad\xff.rs");
    let bad_path = root.join(bad_rel);
    if let Err(err) = fs::write(&bad_path, three_fn_source("let original_line = before;")) {
        if !cfg!(target_os = "linux") {
            eprintln!("filesystem rejected non-UTF-8 filename ({err}); skipping");
            return;
        }
        panic!("failed writing non-UTF-8 target file: {err}");
    }
    let add_ok = Command::new("git")
        .arg("--literal-pathspecs")
        .arg("-C")
        .arg(root)
        .arg("add")
        .arg("--")
        .arg(bad_rel)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(add_ok, "git add for non-UTF-8 path failed");
    assert!(git(root, &["commit", "-q", "-m", "base"]));

    fs::write(
        &bad_path,
        three_fn_source("let non_utf8_edited_marker = before * 13;"),
    )
    .unwrap();

    // 1. Whole-file non-UTF-8 --target with --since HEAD detects the edited function.
    let out = engram_lens()
        .arg("pack")
        .arg("--root")
        .arg(root)
        .arg("--target")
        .arg(bad_rel)
        .args(["--since", "HEAD"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "non-UTF-8 --target failed: {}",
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(
        text.contains("let non_utf8_edited_marker = before * 13;"),
        "changed function in non-UTF-8 file must be detected:\n{text}"
    );
    assert!(
        !text.contains("unchanged_head_marker") && !text.contains("unchanged_tail_marker"),
        "unchanged functions in non-UTF-8 file must fold:\n{text}"
    );

    // 2. Non-UTF-8 --target with explicit :symbol suffix keeps both requested and changed symbols.
    let mut target_with_sym = OsString::from(bad_rel);
    target_with_sym.push(":unchanged_head");
    let sym_out = engram_lens()
        .arg("pack")
        .arg("--root")
        .arg(root)
        .arg("--target")
        .arg(&target_with_sym)
        .args(["--since", "HEAD"])
        .output()
        .unwrap();
    assert!(
        sym_out.status.success(),
        "non-UTF-8 --target with :symbol failed: {}",
        stderr(&sym_out)
    );
    let sym_text = stdout(&sym_out);
    assert!(
        sym_text.contains("let unchanged_head_marker = x + 1;"),
        "{sym_text}"
    );
    assert!(
        sym_text.contains("let non_utf8_edited_marker = before * 13;"),
        "{sym_text}"
    );
    assert!(!sym_text.contains("unchanged_tail_marker"), "{sym_text}");

    // 3. Non-UTF-8 --call-site-lines path prefix preserves the requested line.
    let caller_rel = OsStr::from_bytes(b"src/caller\xff.rs");
    let caller_src = long_caller_source();
    fs::write(root.join(caller_rel), &caller_src).unwrap();
    let tail_line = caller_src
        .lines()
        .position(|l| l.contains("let unrelated_tail_marker"))
        .unwrap()
        + 1;
    let mut call_site_arg = OsString::from(caller_rel);
    call_site_arg.push(format!(":{tail_line}"));
    let cs_out = engram_lens()
        .arg("pack")
        .arg("--root")
        .arg(root)
        .arg("--target")
        .arg(bad_rel)
        .arg("--caller")
        .arg(caller_rel)
        .arg("--call-site-lines")
        .arg(&call_site_arg)
        .output()
        .unwrap();
    assert!(
        cs_out.status.success(),
        "non-UTF-8 --call-site-lines failed: {}",
        stderr(&cs_out)
    );
    let cs_text = stdout(&cs_out);
    assert!(
        cs_text.contains("let unrelated_tail_marker = unrelated_step_7;"),
        "{cs_text}"
    );
}

#[test]
fn since_rev_preserves_explicitly_requested_symbol_body_even_when_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    if !git(root, &["init", "-q"]) {
        eprintln!("git is not available; skipping --since symbol test");
        return;
    }

    write_file(
        root,
        "src/lib.rs",
        &three_fn_source("let original_line = before;"),
    );
    assert!(git(root, &["add", "."]));
    assert!(git(root, &["commit", "-q", "-m", "base"]));
    write_file(
        root,
        "src/lib.rs",
        &three_fn_source("let edited_line_marker = before * 5;"),
    );

    let text = pack_ok(
        root,
        &["--target", "src/lib.rs:unchanged_head", "--since", "HEAD"],
    );
    assert!(
        text.contains("let unchanged_head_marker = x + 1;"),
        "explicitly requested symbol body must stay full even when unchanged under --since:\n{text}"
    );
    assert!(
        text.contains("let edited_line_marker = before * 5;"),
        "changed sibling function must still be kept under --since:\n{text}"
    );
    assert!(
        !text.contains("unchanged_tail_marker"),
        "unrelated unchanged sibling must stay folded:\n{text}"
    );
}

#[test]
fn folded_js_caller_preserves_top_level_call_sites() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/target.js",
        "export async function target() {\n  return 42;\n}\n",
    );
    write_file(
        dir.path(),
        "src/caller.js",
        "import { target } from './target';\n\n\
         stepFar0();\n\
         stepFar1();\n\
         stepFar2();\n\
         stepFar3();\n\
         stepFar4();\n\
         nearBeforeTwo();\n\
         nearBeforeOne();\n\
         await target();\n\
         nearAfterOne();\n\
         nearAfterTwo();\n\
         tailFar0();\n\
         tailFar1();\n\
         tailFar2();\n\
         tailFar3();\n\
         tailFar4();\n\n\
         export function unrelatedHelper() {\n\
           const unrelated_hidden_body = 99;\n\
           return unrelated_hidden_body;\n\
         }\n",
    );

    let text = pack_ok(
        dir.path(),
        &[
            "--target",
            "src/target.js:target",
            "--caller",
            "src/caller.js",
        ],
    );
    assert!(
        text.contains("await target();"),
        "top-level JS call site must not be omitted:\n{text}"
    );
    for near in [
        "nearBeforeTwo();",
        "nearBeforeOne();",
        "nearAfterOne();",
        "nearAfterTwo();",
    ] {
        assert!(text.contains(near), "missing +-2 context `{near}`:\n{text}");
    }
    for far in ["stepFar0();", "stepFar3();", "tailFar1();", "tailFar4();"] {
        assert!(
            !text.contains(far),
            "far top-level statement `{far}` should be windowed out:\n{text}"
        );
    }
    assert!(
        text.contains("lines folded */"),
        "expected fold markers around windowed top-level call site:\n{text}"
    );
    assert!(!text.contains("unrelated_hidden_body"), "{text}");
}

#[test]
fn omitted_use_declarations_and_item_macros_leave_explicit_markers() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/shape.rs",
        "use std::cell::Cell;\nuse std::collections::BTreeMap;\nuse std::fmt::Write as _;\n\nthread_local! {\n    static COUNTER: Cell<u32> = const { Cell::new(0) };\n    static OTHER: Cell<u32> = const { Cell::new(1) };\n}\n\npub fn bump() -> u32 {\n    COUNTER.with(|c| {\n        c.set(c.get() + 1);\n        c.get()\n    })\n}\n",
    );
    write_file(
        dir.path(),
        "web/mod.ts",
        "import { a } from './a';\nimport { b } from './b';\n\nexport function joined(): string {\n  const hidden_ts_body = a + b;\n  return hidden_ts_body;\n}\n",
    );
    write_file(
        dir.path(),
        "tools/job.py",
        "import os\nimport sys\nfrom pathlib import Path\n\n\ndef run_job(path: Path) -> int:\n    hidden_py_body = os.stat(path).st_size\n    return hidden_py_body\n",
    );

    let text = pack_ok(
        dir.path(),
        &[
            "--caller",
            "src/shape.rs",
            "--caller",
            "web/mod.ts",
            "--caller",
            "tools/job.py",
        ],
    );
    assert!(
        text.contains("// src/shape.rs:1-3 /* ... 3 use declarations omitted */"),
        "missing use marker:\n{text}"
    );
    assert!(
        text.contains("thread_local! { /* ... 4 lines */ }"),
        "item-position macro silently dropped:\n{text}"
    );
    assert!(
        text.contains("// web/mod.ts:1-2 /* ... 2 imports omitted */"),
        "missing TS import marker:\n{text}"
    );
    assert!(
        text.contains("# tools/job.py:1-3 ... 3 imports omitted"),
        "missing Python import marker:\n{text}"
    );
    assert!(!text.contains("hidden_ts_body"), "{text}");
    assert!(!text.contains("hidden_py_body"), "{text}");
}

#[test]
fn oversized_symbol_target_is_cut_on_a_line_boundary_with_a_marker() {
    let dir = tempfile::tempdir().unwrap();
    let mut src = String::from("pub fn huge(seed: u64) -> u64 {\n    let mut acc = seed;\n");
    for i in 0..200 {
        let _ = writeln!(
            src,
            "    acc = acc.wrapping_mul(31).wrapping_add({i}); // line_tag_{i:03}"
        );
    }
    src.push_str("    acc\n}\n");
    write_file(dir.path(), "src/huge.rs", &src);

    for budget in [60usize, 97, 150, 333] {
        let text = pack_ok(
            dir.path(),
            &[
                "--target",
                "src/huge.rs:huge",
                "--budget-tokens",
                &budget.to_string(),
            ],
        );
        assert!(
            text.len().div_ceil(4) <= budget,
            "budget {budget} exceeded:\n{text}"
        );
        assert!(
            text.contains("pub fn huge(seed: u64) -> u64 {"),
            "signature lost at budget {budget}:\n{text}"
        );
        assert!(
            text.contains("// [clipped") && !text.contains("lines truncated"),
            "missing clip marker at budget {budget}:\n{text}"
        );
        // Every emitted source line is whole: a tagged line always carries its full tag.
        for line in text
            .lines()
            .filter(|l| l.contains("acc = acc.wrapping_mul"))
        {
            assert!(
                line.trim_end().len()
                    >= "    acc = acc.wrapping_mul(31).wrapping_add(0); // line_tag_000".len() - 2
                    && line.contains("// line_tag_"),
                "line clipped mid-way at budget {budget}: `{line}`"
            );
        }
    }
}

#[test]
fn json_reports_degradation_and_a_consistent_token_estimate() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/big.rs", &big_target_source());
    write_file(dir.path(), "src/caller.rs", small_caller_source());

    let raw = pack_ok(
        dir.path(),
        &[
            "--target",
            "src/big.rs",
            "--caller",
            "src/caller.rs",
            "--budget-tokens",
            "600",
            "--format",
            "json",
        ],
    );
    assert!(raw.contains("\"schema\": \"engram-lens.pack.v1\""), "{raw}");
    assert!(raw.contains("\"truncated\": true"), "{raw}");
    assert!(raw.contains("\"truncated_callers\": 0"), "{raw}");
    let folded: usize = field_number(&raw, "folded_items");
    assert!(
        folded >= 1,
        "folded_items must count degraded items:\n{raw}"
    );
    let emitted: usize = field_number(&raw, "emitted_tokens");
    assert!(emitted <= 600, "{raw}");
    assert!(emitted >= 300, "estimate implausibly low: {emitted}\n{raw}");
}

fn field_number(raw: &str, key: &str) -> usize {
    let needle = format!("\"{key}\": ");
    let start = raw
        .find(&needle)
        .unwrap_or_else(|| panic!("missing {key} in:\n{raw}"))
        + needle.len();
    raw[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap()
}
