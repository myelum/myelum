#![allow(clippy::expect_used, reason = "isolated local CLI fixtures")]
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use tempfile::TempDir;

fn fixture() -> TempDir {
    let dir = TempDir::new().expect("private temporary root");
    let root = dir.path();
    fs::write(
        root.join("words.data"),
        "zero\r\nα β\r\nline3\nline4\nline5\nlast",
    )
    .expect("text");
    fs::write(
        root.join("Screen.kt"),
        "object Screen {\n    fun draw() = 3\n    fun show() = 42\n}\n",
    )
    .expect("Kotlin");
    dir
}

fn read(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_myelum"))
        .current_dir(root)
        .env("XDG_STATE_HOME", root.join("state"))
        .env("HOME", root)
        .env_remove("MYELUM_READ_SESSION")
        .env_remove("ANTIGRAVITY_CONVERSATION_ID")
        .env("CODEX_THREAD_ID", "fixture")
        .args(["--offline", "gather"])
        .args(args)
        .output()
        .expect("gather")
}
fn ok(root: &Path, args: &[&str]) -> String {
    let result = read(root, args);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).expect("utf-8")
}

#[test]
fn batch_merges_non_adjacent_requests_once_and_uses_qualified_symbols() {
    let dir = fixture();
    let root = dir.path();
    let data = ok(
        root,
        &[
            "words.data:1-2",
            "Screen.kt:Screen::show",
            "words.data:2-3",
            "Screen.kt:draw",
            "words.data:1-2",
        ],
    );
    assert_eq!(
        data,
        "@ words.data\n1:3\n1|zero\n2|α β\n3|line3\n@ Screen.kt\n2:3\n2|    fun draw() = 3\n3|    fun show() = 42\n"
    );
    assert_eq!(
        ok(root, &["words.data:2-5"]),
        "@ words.data\n= 2:3\n4:5\n4|line4\n5|line5\n"
    );
    assert_eq!(ok(root, &["words.data:2-5"]), "@ words.data\n= 2:5\n");
    assert!(ok(root, &["words.data:3-3", "--fresh"]).contains("line3"));
}

#[test]
fn no_cache_and_isolated_sessions() {
    let dir = fixture();
    let root = dir.path();
    assert!(ok(root, &["words.data:1-1", "--no-cache"]).contains("zero"));
    assert!(ok(root, &["words.data:1-1"]).contains("zero"));
    assert!(ok(root, &["words.data:1-1", "--session", "other"]).contains("zero"));
    assert!(ok(root, &["words.data:1-1", "--session", "other"]).contains("= 1:1"));
    assert!(ok(root, &["words.data:1-1", "--no-cache"]).contains("zero"));
    let file = fs::read_dir(root.join("state/myelum/reads-v1"))
        .expect("cache")
        .next()
        .expect("file")
        .expect("entry");
    let data = fs::read_to_string(file.path()).expect("metadata");
    for forbidden in ["fixture", "other", "words.data", "zero"] {
        assert!(!data.contains(forbidden));
    }
}

#[test]
fn never_mark_failed_or_over_budget_reads_as_seen() {
    let dir = fixture();
    let root = dir.path();
    for sel in [
        &["Screen.kt:draw", "words.data:100-101"][..],
        &["Screen.kt:draw", "--budget", "2"],
        &["Screen.kt:draw", "../outside:1-2"],
        &["Screen.kt:draw", "Screen.kt:missing"],
    ] {
        let output = read(root, sel);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    assert!(ok(root, &["Screen.kt:draw"]).contains("fun draw"));
}

#[test]
fn changed_body_forces_reread_but_unrelated_changes_do_not() {
    let dir = fixture();
    let root = dir.path();
    let p = root.join("words.data");
    let query = ["words.data:2-3"];
    assert!(ok(root, &query).contains("α β"));
    fs::write(&p, "changed\nα β\nline3\n").expect("unrelated");
    assert!(ok(root, &query).contains("= 2:3"));
    fs::write(&p, "changed\nnew text\nline3\n").expect("changed source");
    assert!(ok(root, &query).contains("new text"));
}

#[test]
fn lookup_literal_context_and_actual_budget() {
    let dir = fixture();
    let root = dir.path();
    let output = read(root, &["words.data:?line", "--context", "1", "--stats"]);
    assert!(output.status.success());
    let stats: Value = serde_json::from_slice(&output.stderr).expect("numeric totals");
    let text = String::from_utf8(output.stdout).expect("text");
    assert_eq!(
        text,
        "@ words.data\n2:6\n2|α β\n3|line3\n4|line4\n5|line5\n6|last\n"
    );
    assert_eq!(
        stats["emitted_tokens"],
        myelum_core::tokens::Tokenizer::O200kBase.count(&text)
    );
    assert_eq!(stats["sent_lines"], 5);
    assert_eq!(stats["reused_lines"], 0);
}

#[test]
fn safe_recovery_from_invalid_or_expired_receipts() {
    let dir = fixture();
    let root = dir.path();
    let query = ["words.data:1-1"];
    assert!(ok(root, &query).contains("zero"));
    let file = fs::read_dir(root.join("state/myelum/reads-v1"))
        .expect("cache")
        .next()
        .expect("file")
        .expect("entry")
        .path();
    let mut row: Value = serde_json::from_slice(&fs::read(&file).expect("entry")).expect("json");
    row[0]["at"] = Value::from(1u64);
    fs::write(&file, row.to_string()).expect("expire");
    assert!(ok(root, &query).contains("zero"));
    fs::write(&file, b"{").expect("corrupt");
    assert!(ok(root, &query).contains("zero"));
}

#[test]
fn overshooting_end_keeps_other_files_and_reports_real_bounds() {
    let dir = fixture();
    let root = dir.path();
    let result = ok(root, &["words.data:5-1000", "Screen.kt:draw"]);
    assert_eq!(
        result,
        "@ words.data\n5:6\n5|line5\n6|last\n@ Screen.kt\n2:2\n2|    fun draw() = 3\n"
    );
    assert_eq!(ok(root, &["words.data:5-1000"]), "@ words.data\n= 5:6\n");
    assert!(!read(root, &["words.data:9-1000"]).status.success());
}

#[test]
fn short_headers_are_unambiguous_and_never_used_as_cache_keys() {
    let dir = fixture();
    let root = dir.path();
    for folder in ["one", "two"] {
        fs::create_dir(root.join(folder)).expect("mkdir");
        fs::write(root.join(folder).join("item.data"), "same\n").expect("data");
    }
    assert_eq!(
        ok(root, &["one/item.data:1-1"]),
        "@ item.data\n1:1\n1|same\n"
    );
    assert_eq!(
        ok(root, &["one/item.data:1-1", "two/item.data:1-1"]),
        "@ one/item.data\n= 1:1\n@ two/item.data\n1:1\n1|same\n"
    );
    assert_eq!(ok(root, &["two/item.data:1-1"]), "@ item.data\n= 1:1\n");
}

#[test]
fn batch_keeps_independent_successes_and_reports_unresolved_selectors() {
    let dir = fixture();
    let root = dir.path();
    let args = [
        "--batch",
        "Screen.kt:absent",
        "Screen.kt:draw",
        "words.data:1-1",
        "words.data:42-99",
        "--stats",
    ];
    let result = read(root, &args);
    assert!(result.status.success());
    let text = String::from_utf8(result.stdout).expect("utf-8");
    assert!(text.contains("fun draw()") && text.contains("zero"));
    assert!(text.contains("! 1:") && text.contains("! 4:") && !text.contains("absent"));
    let stats: serde_json::Value = serde_json::from_slice(&result.stderr).expect("json");
    assert_eq!(stats["misses"], 2);
    assert!(ok(root, &["Screen.kt:draw"]).contains("= 2:2"));
    assert!(ok(root, &["Screen.kt:show"]).contains("fun show"));
    let none = read(root, &["--batch", "Screen.kt:missing"]);
    assert!(!none.status.success() && none.stdout.is_empty());
}

#[test]
fn batch_paths_and_token_limits_remain_atomic() {
    let dir = fixture();
    let root = dir.path();
    for argv in [
        &["--batch", "Screen.kt:draw", "../outside:2-4"][..],
        &[
            "--batch",
            "Screen.kt:draw",
            "Screen.kt:absent",
            "--budget",
            "4",
        ],
        &["--batch", "Screen.kt:draw", "missing.kt:1-2"],
    ] {
        let r = read(root, argv);
        assert!(!r.status.success() && r.stdout.is_empty());
    }
    assert!(ok(root, &["Screen.kt:draw"]).contains("fun draw"));
}

#[test]
fn sparse_edits_do_not_invalidate_other_blocks() {
    let dir = fixture();
    let root = dir.path();
    let file = root.join("long.txt");
    let values = (1..=64)
        .map(|k| format!("item {k}"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&file, &values).expect("write");
    let q = ["long.txt:1-64"];
    assert!(ok(root, &q).contains("item 50"));
    assert_eq!(ok(root, &q), "@ long.txt\n= 1:64\n");
    fs::write(&file, values.replace("item 20", "edited")).expect("edit");
    let after = ok(root, &q);
    assert!(
        after.contains("= 1:16\n17:24\n") && after.contains("edited") && after.contains("= 25:64")
    );
    assert!(!after.contains("item 50"));
    assert!(ok(root, &["long.txt:1-64", "--fresh"]).contains("item 50"));
}

#[test]
fn adapter_scope_reaches_implicit_shell_reads_and_respects_overrides() {
    for key in [
        "CODEX_THREAD_ID",
        "AGY_CONVERSATION_ID",
        "ANTIGRAVITY_CONVERSATION_ID",
        "MYELUM_READ_SESSION",
    ] {
        let dir = fixture();
        let root = dir.path();
        let command = |args: &[&str]| {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_myelum"));
            for name in [
                "CODEX_THREAD_ID",
                "AGY_CONVERSATION_ID",
                "ANTIGRAVITY_CONVERSATION_ID",
                "MYELUM_READ_SESSION",
            ] {
                cmd.env_remove(name);
            }
            if key == "MYELUM_READ_SESSION" {
                cmd.env("CODEX_THREAD_ID", "ignore-this-id");
            }
            let result = cmd
                .current_dir(root)
                .env("XDG_STATE_HOME", root.join("state"))
                .env(key, "fixture")
                .arg("--offline")
                .args(args)
                .output()
                .expect("cli");
            assert!(result.status.success());
            String::from_utf8(result.stdout).expect("text")
        };
        let hash = myelum_core::sha256_hex(b"fixture");
        let scope = if key == "MYELUM_READ_SESSION" {
            "fixture"
        } else {
            &hash[..16]
        };
        assert!(command(&["brief", "--session", scope, "Screen.draw"]).contains("fun draw"));
        assert!(command(&["gather", "Screen.kt:draw"]).contains("= 2:2"));
        assert!(command(&["gather", "--session", "other", "Screen.kt:draw"]).contains("fun draw"));
        assert!(command(&["brief", "--session-env", "Screen.show"]).contains("fun show"));
        assert!(command(&["gather", "--session", scope, "Screen.kt:show"]).contains("= 3:3"));
    }
}

#[test]
fn short_selectors_follow_input_order_and_share_receipts() {
    let dir = fixture();
    let root = dir.path();
    let data = ok(
        root,
        &[
            "words.data:1-1",
            ":?line3",
            "Screen.kt:draw",
            ":Screen::show",
            "./words.data:4-4",
            ":5-6",
        ],
    );
    assert_eq!(
        data,
        "@ words.data\n1:1\n1|zero\n3:6\n3|line3\n4|line4\n5|line5\n6|last\n@ Screen.kt\n2:3\n2|    fun draw() = 3\n3|    fun show() = 42\n"
    );
    assert_eq!(ok(root, &["words.data:5-6"]), "@ words.data\n= 5:6\n");
    let partial = ok(root, &["--batch", "Screen.kt:missing", ":show"]);
    assert!(partial.contains("= 3:3") && partial.contains("! 1:"));
    for args in [
        &[":draw", "Screen.kt:show"],
        &["Screen.kt:show", ":"],
        &["Screen.kt:draw", "./:show"],
    ] {
        assert!(!read(root, args).status.success());
    }
}

#[test]
fn suffix_resolves_components_before_merging_and_revalidates_each_time() {
    let dir = fixture();
    let root = dir.path();
    fs::create_dir_all(root.join("src/ui")).expect("src");
    fs::rename(root.join("Screen.kt"), root.join("src/ui/Screen.kt")).expect("move");
    fs::write(root.join("OtherScreen.kt"), "fun draw() = 2").expect("similar");
    assert_eq!(
        ok(
            root,
            &["--suffix", "Screen.kt:draw", ":show", "ui/Screen.kt:draw"]
        ),
        "@ src/ui/Screen.kt\n2:3\n2|    fun draw() = 3\n3|    fun show() = 42\n"
    );
    assert_eq!(ok(root, &["src/ui/Screen.kt:draw"]), "@ Screen.kt\n= 2:2\n");
    fs::write(root.join("Screen.kt"), "fun draw() = 7").expect("duplicate");
    for invalid in [
        "Screen.kt:draw",
        "i/Screen.kt:draw",
        "../Screen.kt:draw",
        "none.kt:draw",
    ] {
        let o = read(
            root,
            &["--batch", "--suffix", "OtherScreen.kt:draw", invalid],
        );
        assert!(!o.status.success() && o.stdout.is_empty());
    }
    assert!(ok(root, &["OtherScreen.kt:draw"]).contains("fun draw() = 2"));
    assert_eq!(
        ok(root, &["--suffix", "ui/Screen.kt:draw"]),
        "@ src/ui/Screen.kt\n= 2:2\n"
    );
}

#[test]
fn suffix_stays_within_source_discovery_policy() {
    let dir = fixture();
    let root = dir.path();
    fs::write(root.join(".gitignore"), "Ignored.kt\n").expect("ignore");
    fs::write(root.join("Ignored.kt"), "fun draw() = 1").expect("ignored");
    for name in ["nested/.git", "private", "target"] {
        fs::create_dir_all(root.join(name)).expect("dir");
    }
    for path in ["nested/Sub.kt", "private/Hidden.kt", "target/Generated.kt"] {
        fs::write(root.join(path), "fun draw() = 1").expect("excluded");
    }
    for path in ["Ignored.kt", "Sub.kt", "Hidden.kt", "Generated.kt"] {
        let o = read(root, &["--suffix", &format!("{path}:draw")]);
        assert!(!o.status.success() && o.stdout.is_empty(), "{path}");
    }
}

#[test]
fn shifted_blocks_report_both_coordinates_and_keep_edits_visible() {
    let dir = fixture();
    let root = dir.path();
    let file = root.join("source.txt");
    let values = (1..=32)
        .map(|k| format!("long row {k:02}\n"))
        .collect::<String>();
    fs::write(&file, &values).expect("base");
    assert!(ok(root, &["source.txt:1-32"]).contains("long row 32"));
    let changed = format!("head\n{}", values.replace("row 12", "row XX"));
    fs::write(&file, &changed).expect("edit");
    // A separate read of the edited line must preserve other shifted proofs.
    assert!(ok(root, &["source.txt:13-13"]).contains("row XX"));
    let failed = read(root, &["source.txt:1-33", "--budget", "2"]);
    assert!(!failed.status.success() && failed.stdout.is_empty());
    let result = read(root, &["source.txt:1-33", "--stats"]);
    let text = String::from_utf8(result.stdout).expect("text");
    let stats: Value = serde_json::from_slice(&result.stderr).expect("stats");
    assert!(text.contains("1:1\n1|head\n= 2:9 <- 1:8\n10:12\n"));
    assert!(text.contains("= 13:13\n") && text.ends_with("= 18:33 <- 17:32\n"));
    assert_eq!(stats["shifted_lines"], 24);
    assert_eq!(stats["reused_lines"], 25);
    assert_eq!(stats["sent_lines"], 8);
    assert_eq!(ok(root, &["source.txt:1-33"]), "@ source.txt\n= 1:33\n");
    fs::write(&file, &changed[5..]).expect("delete header");
    assert_eq!(
        ok(root, &["source.txt:11-20"]),
        "@ source.txt\n= 11:20 <- 12:21\n"
    );
    assert!(ok(root, &["source.txt:1-32", "--fresh"]).contains("row XX"));
}

#[test]
fn duplicate_or_distant_blocks_require_new_source() {
    let dir = fixture();
    let root = dir.path();
    let file = root.join("source.txt");
    let block = "line aaa\nline bbb\nline ccc\nline ddd\n";
    for (session, change, sel) in [
        ("duplicates", format!("x\n{block}{block}"), "source.txt:2-5"),
        (
            "too-far",
            format!("{}{block}", "x\n".repeat(65)),
            "source.txt:66-69",
        ),
    ] {
        fs::write(&file, block).expect("base");
        assert!(
            ok(root, &["--session", session, "source.txt:1-4"])
                .contains("1|line aaa\n2|line bbb\n3|line ccc\n4|line ddd\n")
        );
        fs::write(&file, change).expect("move");
        assert!(ok(root, &["--session", session, sel]).contains("line aaa\n"));
    }
}

#[test]
fn same_length_edits_at_receipt_boundaries_never_hide_changed_lines() {
    let dir = fixture();
    let root = dir.path();
    let file = root.join("rows.txt");
    let rows = (0..32)
        .map(|i| format!("long row number {i:02}"))
        .collect::<Vec<_>>();
    for changed in [0, 7, 8, 15, 16, 23, 24, 31] {
        let session = format!("edge-{changed}");
        let query = ["--session", &session, "rows.txt:1-32"];
        let marker = format!("edit row number {changed:02}");
        let base = rows.join("\n");
        fs::write(&file, &base).expect("seed");
        assert!(ok(root, &query).contains(&rows[changed]));
        let edit = base.replace(&rows[changed], &marker);
        assert_eq!(base.len(), edit.len());
        fs::write(&file, edit).expect("edit");
        let text = ok(root, &query);
        assert!(text.contains(&marker));
        assert!(!text.contains(&rows[changed]));
        assert_eq!(ok(root, &query), "@ rows.txt\n= 1:32\n");
    }
}

#[test]
fn java_lookup_hints_actual_parent_without_claiming_an_implementation() {
    let dir = fixture();
    let r = dir.path();
    fs::write(r.join("Display.java"), "// class Display extends Wrong {}\nclass Display<T> extends ui.Scene<T> { void local() {} }").expect("java");
    let out = read(r, &["Display.java:onFrame"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("myelum brief Scene.onFrame"),
        "{err}"
    );
    assert!(!err.contains("Wrong"));
    assert!(ok(r, &["Display.java:local"]).contains("void local"));
}

#[test]
fn gather_resolves_dot_qualified_methods_on_generic_rust_impls() {
    let dir = fixture();
    let r = dir.path();
    fs::create_dir_all(r.join("src")).expect("mkdir");
    fs::write(
        r.join("src/foo.rs"),
        "\
pub struct Owner<'a, T> {
    item: &'a T,
}

impl<'a, T> Owner<'a, T> {
    pub fn method(&self) -> usize {
        77
    }
}

pub struct Other;

impl Other {
    pub fn method(&self) -> usize {
        99
    }
}
",
    )
    .expect("write");
    let out = ok(r, &["src/foo.rs:Owner.method"]);
    assert!(out.contains("77"), "{out}");
    assert!(!out.contains("99"), "{out}");
    // Double-colon syntax must keep working identically for generic owners.
    let out_colon = ok(r, &["--fresh", "src/foo.rs:Owner::method"]);
    assert!(
        out_colon.contains("77") && !out_colon.contains("99"),
        "{out_colon}"
    );
}

#[test]
fn ag_run_command_cap_fails_closed_without_saving_receipts_and_allows_explicit_budget() {
    let dir = fixture();
    let root = dir.path();
    let big = (1..=260)
        .map(|i| format!("let value_{i:03} = \"payload_padding_{i:03}_abcdefghij\";"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(root.join("big.rs"), &big).expect("big");
    let run_ag = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_myelum"))
            .current_dir(root)
            .env("XDG_STATE_HOME", root.join("state"))
            .env("HOME", root)
            .env_remove("MYELUM_READ_SESSION")
            .env("ANTIGRAVITY_CONVERSATION_ID", "ag-cap-test")
            .args(["--offline", "gather"])
            .args(args)
            .output()
            .expect("ag gather")
    };

    let blocked = run_ag(&["big.rs:1-260"]);
    let err = String::from_utf8_lossy(&blocked.stderr);
    assert!(!blocked.status.success(), "{err}");
    assert!(blocked.stdout.is_empty());
    assert!(
        err.contains("run_command limit") && err.contains("<=~180 lines"),
        "{err}"
    );

    // Failed capped call must not save a receipt: a smaller follow-up must return source.
    let small = run_ag(&["big.rs:100-120"]);
    assert!(
        small.status.success(),
        "{}",
        String::from_utf8_lossy(&small.stderr)
    );
    let small_out = String::from_utf8(small.stdout).expect("utf-8");
    assert!(small_out.contains("100|let value_100"), "{small_out}");
    assert!(!small_out.contains("= 100:120"), "{small_out}");

    // Explicit --budget bypasses the implicit AG stdout cap.
    let explicit = run_ag(&["--budget", "4096", "big.rs:1-260"]);
    assert!(
        explicit.status.success(),
        "{}",
        String::from_utf8_lossy(&explicit.stderr)
    );
    let explicit_out = String::from_utf8(explicit.stdout).expect("utf-8");
    assert!(explicit_out.contains("1|let value_001"), "{explicit_out}");
    assert!(explicit_out.contains("= 100:120"), "{explicit_out}");
}

#[test]
fn ag_run_command_cap_applies_to_gather_outline_and_honors_budget_bytes() {
    let dir = fixture();
    let root = dir.path();
    let funcs = (1..=120)
        .map(|i| format!("pub fn generated_function_with_long_name_{i:03}(alpha: i32) -> i32 {{ alpha + {i} }}"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(root.join("many.rs"), &funcs).expect("many");
    let init = Command::new(env!("CARGO_BIN_EXE_myelum"))
        .env("HOME", root)
        .env("ENGRAM_DATA_DIR", root.join("engram-data"))
        .env("XDG_STATE_HOME", root.join("state"))
        .args(["--offline", "init", "--root", root.to_str().expect("utf-8")])
        .output()
        .expect("init");
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );

    let run_outline = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_myelum"))
            .current_dir(root)
            .env("HOME", root)
            .env("ENGRAM_DATA_DIR", root.join("engram-data"))
            .env("XDG_STATE_HOME", root.join("state"))
            .env("ANTIGRAVITY_CONVERSATION_ID", "ag-outline-cap")
            .args(["--offline", "gather", "--outline"])
            .args(args)
            .output()
            .expect("outline")
    };
    let blocked = run_outline(&["many.rs"]);
    let err = String::from_utf8_lossy(&blocked.stderr);
    assert!(!blocked.status.success(), "{err}");
    assert!(blocked.stdout.is_empty());
    assert!(
        err.contains("outline output is") && err.contains("run_command limit"),
        "{err}"
    );

    let explicit = run_outline(&["--budget-bytes", "32768", "many.rs"]);
    assert!(
        explicit.status.success(),
        "{}",
        String::from_utf8_lossy(&explicit.stderr)
    );
    let out = String::from_utf8(explicit.stdout).expect("utf-8");
    assert!(
        out.contains("generated_function_with_long_name_001"),
        "{out}"
    );
}
