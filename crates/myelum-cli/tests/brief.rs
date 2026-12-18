#![allow(clippy::expect_used, reason = "Temporary, isolated CLI fixtures")]
use myelum_core::tokens::Tokenizer;
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

fn invoke(root: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_myelum"))
        .current_dir(root)
        .env("HOME", root)
        .env("XDG_STATE_HOME", root.join("cache"))
        .env("DECIDE_OFFLINE", "1")
        .args(["--offline", "brief", "--stats"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(input.as_bytes())
        .expect("write task");
    child.wait_with_output().expect("wait")
}

fn checked(out: &Output) -> String {
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout.clone()).expect("output");
    let stats: Value = serde_json::from_slice(&out.stderr).expect("counts");
    assert_eq!(stats["tokenizer"], "o200k_base");
    assert_eq!(stats["emitted_tokens"], Tokenizer::O200kBase.count(&text));
    text
}

#[test]
fn prefer_qualified_definition_and_its_local_dependency() {
    let tmp = tempfile::tempdir().expect("dir");
    let r = tmp.path();
    fs::write(r.join("Player.kt"),"class Player {\n    fun syncTrack() {\n        redraw()\n    }\n    private fun redraw() { println(41) }\n    fun unrelated() = 25\n}\n").expect("player");
    fs::write(
        r.join("Remote.kt"),
        "class Remote {\n    fun syncTrack() = 98989\n}\n",
    )
    .expect("other");
    let prompt = "Corectează Player.syncTrack din Player.kt";
    let x = checked(&invoke(r, &["--task-stdin", "--policy", "always"], prompt));
    assert!(x.contains("fun syncTrack()") && x.contains("fun redraw()"));
    assert!(!x.contains("98989") && !x.contains("unrelated"));
    assert_eq!(x.matches("fun syncTrack()").count(), 1);
    assert_eq!(
        x,
        checked(&invoke(r, &["--task-stdin", "--policy", "always"], prompt))
    );
    assert_eq!(fs::read_dir(r).expect("root").count(), 2);
}

#[test]
fn task_without_specific_identifiers_is_silent() {
    let tmp = tempfile::tempdir().expect("dir");
    fs::write(tmp.path().join("Status.kt"), "class Status\n").expect("fixture");
    let r = invoke(
        tmp.path(),
        &["--task-stdin"],
        "Status acum la KINO și TV? 12:31",
    );
    assert!(checked(&r).is_empty());
    let counts: Value = serde_json::from_slice(&r.stderr).expect("stats");
    assert_eq!(counts["scanned"], 0);
}

#[test]
fn exact_budget_and_live_reads_for_other_languages() {
    let tmp = tempfile::tempdir().expect("dir");
    let r = tmp.path();
    fs::write(
        r.join("data.py"),
        "def rebuild_index():\n    return 'actual'\n",
    )
    .expect("test");
    fs::write(r.join("other.rs"), "pub fn route_test() -> bool { true }\n").expect("test");
    let args = ["rebuild_index", "route_test", "--budget", "90"];
    let result = checked(&invoke(r, &args, ""));
    assert!(result.contains("actual") && result.contains("route_test"));
    assert!(Tokenizer::O200kBase.count(&result) <= 90);
    fs::write(
        r.join("data.py"),
        "def rebuild_index():\n    return 'nou'\n",
    )
    .expect("edit");
    let next = checked(&invoke(r, &args, ""));
    assert!(!next.contains("actual") && next.contains("nou"));
    assert!(
        invoke(r, &["--budget", "10", "route_test"], "")
            .stdout
            .is_empty()
    );
}

#[test]
fn ignored_nested_private_and_symlink_paths_cannot_be_read() {
    let tmp = tempfile::tempdir().expect("dir");
    let r = tmp.path();
    fs::write(r.join(".gitignore"), "blocked.py\n").expect("ignore");
    for path in [
        "blocked.py",
        "private/a.py",
        "target/b.py",
        "nested/hidden.py",
    ] {
        let p = r.join(path);
        fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        fs::write(p, "def forbidden_marker():\n    return 17\n").expect("fixture");
    }
    fs::create_dir(r.join("nested/.git")).expect("boundary");
    #[cfg(unix)]
    std::os::unix::fs::symlink(r.join("blocked.py"), r.join("link.py")).expect("link");
    assert!(checked(&invoke(r, &["--task-stdin"], "Test forbidden_marker")).is_empty());
    assert!(
        !invoke(r, &["forbidden_marker", "--file", "../file.py"], "")
            .status
            .success()
    );
}

#[test]
fn explicit_unknown_text_fallback_rejects_shortcuts_and_never_echoes_the_task() {
    let tmp = tempfile::tempdir().expect("dir");
    let r = tmp.path();
    fs::write(r.join("palette.custom"), "tone = warm\nactive_index = 43\n").expect("custom");
    let x = invoke(r, &["active_index", "--file", "palette.custom"], "");
    assert!(checked(&x).contains("active_index = 43"));
    let invalid = "z".repeat(16500);
    let r = invoke(r, &["--task-stdin"], &invalid);
    assert!(!r.status.success() && r.stdout.is_empty() && r.stderr.len() < 500);
}

#[test]
fn scoped_brief_receipts_skip_only_delivered_and_unchanged_lines() {
    let tmp = tempfile::tempdir().expect("dir");
    let r = tmp.path();
    let source = r.join("utils.py");
    fs::write(&source, "def repaint_panel():\n    return 17\n").expect("write");
    let read = |scope: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_myelum"))
            .current_dir(r)
            .env("XDG_STATE_HOME", r.join("cache"))
            .env("HOME", r)
            .args(["--offline", "gather", "--session", scope, "utils.py:1-2"])
            .output()
            .expect("run");
        assert!(out.status.success());
        String::from_utf8(out.stdout).expect("text")
    };
    let packet = checked(&invoke(r, &["--session", "demo", "repaint_panel"], ""));
    assert!(packet.contains("return 17"));
    assert_eq!(read("demo"), "@ utils.py\n= 1:2\n");
    assert!(read("another").contains("return 17"));
    fs::write(&source, "def repaint_panel():\n    return 18\n").expect("edit");
    assert!(read("demo").contains("return 18"));
}

#[test]
fn automatic_policy_declines_narrow_ambiguous_and_supplied_context() {
    let dir = tempfile::tempdir().expect("dir");
    let r = dir.path();
    fs::write(
        r.join("a.py"),
        "def open_item():\n    return 17\ndef close_item():\n    return 3\n",
    )
    .expect("write");
    fs::write(r.join("b.py"), "def close_item():\n    return 4\n").expect("write");
    for (prompt, reason) in [
        ("open_item", "narrow_request"),
        ("open_item close_item", "insufficient_definitions"),
        (
            "open_item close_item <source>x</source>",
            "context_supplied",
        ),
        ("open_item close_item ```py", "context_supplied"),
    ] {
        let o = invoke(r, &["--task-stdin"], prompt);
        assert!(checked(&o).is_empty());
        let meta: Value = serde_json::from_slice(&o.stderr).expect("json");
        assert_eq!(meta["decision"], "skip");
        assert_eq!(meta["reason"], reason);
        if reason != "insufficient_definitions" {
            assert_eq!(meta["scanned"], 0);
        }
    }
    assert!(
        checked(&invoke(
            r,
            &["--policy", "never", "open_item", "close_item"],
            ""
        ))
        .is_empty()
    );
    assert!(!checked(&invoke(r, &["open_item"], "")).is_empty());
}

#[test]
fn automatic_policy_is_cross_language_bounded_and_session_aware() {
    let dir = tempfile::tempdir().expect("dir");
    let r = dir.path();
    let src = r.join("route.rs");
    fs::write(&src, "pub fn route_user() -> bool { true }\n").expect("rust");
    fs::write(
        r.join("lib.py"),
        "def build_index():\n    return 'old'\ndef unrelated():\n    return True\n",
    )
    .expect("python");
    fs::write(r.join("docs.py"), "print('build_index route_user')\n").expect("ref");
    let prompt = "route_user build_index";
    let args = ["--task-stdin", "--session", "shared"];
    let result = checked(&invoke(r, &args, prompt));
    assert!(result.contains("fn route_user") && result.contains("def build_index"));
    assert!(!result.contains("unrelated") && !result.contains("docs.py"));
    let repeated = invoke(r, &args, prompt);
    assert!(checked(&repeated).is_empty());
    let stats: Value = serde_json::from_slice(&repeated.stderr).expect("stats");
    assert_eq!(stats["reason"], "already_covered");
    assert_eq!(stats["saved"], false);
    assert_eq!(
        checked(&invoke(r, &["--task-stdin", "--session", "other"], prompt)),
        result
    );
    fs::write(src, "pub fn route_user() -> bool { false }\n").expect("changed");
    fs::write(r.join("lib.py"), "def build_index():\n    return 'new'\n").expect("changed");
    let next = checked(&invoke(r, &args, prompt));
    assert!(next.contains("false") && next.contains("new"));
    assert!(checked(&invoke(r, &["--task-stdin", "--budget", "32"], prompt)).is_empty());
}

#[test]
fn opt_in_related_context_never_displaces_primary_or_unrelated_sources() {
    let dir = tempfile::tempdir().expect("dir");
    let r = dir.path();
    fs::write(r.join("a.py"),"def open_item():\n    a = helper_item()\n    return a * 2 + 11\ndef helper_item():\n    return 17\ndef ignored_item():\n    return 45\n").expect("write");
    fs::write(r.join("b.py"), "def close_item():\n    return True\n").expect("write");
    let prompt = "open_item close_item";
    let first = checked(&invoke(r, &["--task-stdin"], prompt));
    let next = checked(&invoke(r, &["--task-stdin", "--follow-up"], prompt));
    assert!(!first.contains("def helper_item"));
    assert!(next.contains("def helper_item") && !next.contains("ignored_item"));
    let limit = Tokenizer::O200kBase.count(&first).to_string();
    assert_eq!(
        checked(&invoke(
            r,
            &["--task-stdin", "--follow-up", "--budget", &limit],
            prompt
        )),
        first
    );
}

#[test]
fn receipt_revalidation_only_emits_changed_parts_of_auto_definitions() {
    let dir = tempfile::tempdir().expect("dir");
    let r = dir.path();
    let args = ["--task-stdin", "--session", "delta", "--follow-up"];
    let task = "get_events send_events";
    for n in ["get_events", "send_events"] {
        let body = (0..23)
            .map(|i| format!("    x = {i}\n"))
            .collect::<String>();
        fs::write(r.join(format!("{n}.py")), format!("def {n}():\n{body}")).expect("write");
    }
    assert!(checked(&invoke(r, &args, task)).contains("x = 21"));
    for n in ["get_events", "send_events"] {
        let path = r.join(format!("{n}.py"));
        let src = fs::read_to_string(&path).expect("read");
        fs::write(path, src.replace("x = 12", "x = 42")).expect("edit");
    }
    let result = checked(&invoke(r, &args, task));
    assert_eq!(result.matches("x = 42").count(), 2);
    assert!(!result.contains("x = 21"));
    assert!(checked(&invoke(r, &args, task)).is_empty());
}

#[test]
fn bundle_rechecks_helpers_even_when_callers_are_unchanged() {
    let tmp = tempfile::tempdir().expect("dir");
    let r = tmp.path();
    let a = "def _load_alpha(value):\n    value = value.strip()\n    return trim_value(value)\n\ndef trim_value(v):\n    return leaf_value(v)\n\ndef leaf_value(x):\n    return x\n";
    fs::write(r.join("a.py"), a).expect("write");
    fs::write(r.join("b.py"), "def _store_beta(x):\n    value = str(x)\n    if len(value) > 10:\n        value = value.strip()\n    return value.upper() + value.lower()\n").expect("write");
    let q = "Review _load_alpha and _store_beta";
    let args = ["--task-stdin", "--bundle", "--session", "delta"];
    let normal = checked(&invoke(r, &["--task-stdin"], q));
    assert!(normal.contains("def _load_alpha") && !normal.contains("def trim_value"));
    let first = checked(&invoke(r, &args, q));
    assert!(first.contains("def trim_value") && !first.contains("def leaf_value"));
    let n = Tokenizer::O200kBase.count(&normal);
    assert!(Tokenizer::O200kBase.count(&first) <= n + (n / 2).min(160));
    assert!(checked(&invoke(r, &args, q)).is_empty());
    fs::write(
        r.join("a.py"),
        a.replace("return leaf_value(v)", "return v.strip()"),
    )
    .expect("edit");
    let delta = checked(&invoke(r, &args, q));
    assert!(
        delta.contains("return v.strip()")
            && !delta.contains("_load_alpha")
            && !delta.contains("_store_beta")
    );
    assert!(checked(&invoke(r, &args, q)).is_empty());
    assert!(
        checked(&invoke(
            r,
            &["--task-stdin", "--bundle", "--session", "other"],
            q
        ))
        .contains("_store_beta")
    );
    for flag in ["--predict", "--follow-up"] {
        assert!(
            !invoke(r, &["--bundle", flag, "--task-stdin"], q)
                .status
                .success()
        );
    }
    fs::write(
        r.join("a.py"),
        format!("{a}\ndef trim_value(x):\n    return x\n"),
    )
    .expect("duplicate");
    assert_eq!(
        normal,
        checked(&invoke(r, &["--task-stdin", "--bundle"], q))
    );
}

#[test]
fn bundle_preserves_two_file_gate_and_exact_budget() {
    let tmp = tempfile::tempdir().expect("dir");
    let r = tmp.path();
    fs::write(
        r.join("a.rs"),
        "fn fetch_value(x: i32) -> i32 { transform(x) }\nfn transform(x: i32) -> i32 { x + 1 }\n",
    )
    .expect("rust");
    fs::write(r.join("b.kt"), "fun storeValue(x: Int): Int {\n    val next = x + 123\n    val scaled = next * 456\n    return scaled + 1\n}\n").expect("kotlin");
    let args = ["--bundle", "--task-stdin"];
    for query in [
        "_  ___",
        "fetch_value",
        "fetch_value transform",
        "fetch_value storeValue ~~~",
    ] {
        assert!(checked(&invoke(r, &args, query)).is_empty());
    }
    let q = "fetch_value storeValue";
    let normal = checked(&invoke(r, &["--task-stdin"], q));
    let n = Tokenizer::O200kBase.count(&normal);
    assert!(n > 32);
    let joined = checked(&invoke(r, &args, q));
    assert!(joined.contains("fn transform") && joined.contains("fun storeValue"));
    for limit in [32, n - 1, n, n + 1, n + 10, 1800] {
        let reply = checked(&invoke(
            r,
            &["--bundle", "--task-stdin", "--budget", &limit.to_string()],
            q,
        ));
        assert!(Tokenizer::O200kBase.count(&reply) <= limit);
        if limit == n {
            assert_eq!(reply, normal);
        }
    }
}

#[test]
fn cache_budget_changes_only_optional_evidence_and_respects_helper_refresh() {
    let tmp = tempfile::tempdir().expect("dir");
    let r = tmp.path();
    let a = "def read_input(x):\n    clean = x.strip()\n    if not clean:\n        return None\n    return normalize(clean)\n\ndef normalize(x):\n    return x.lower()\n";
    fs::write(r.join("a.py"), a).expect("a");
    fs::write(r.join("b.py"), "def store_output(value):\n    clean = str(value).strip()\n    if len(clean) > 10:\n        return clean.upper()\n    return clean\n").expect("b");
    let task = "read_input store_output";
    let read = |scope: &str, ratio: &str| {
        invoke(
            r,
            &[
                "--bundle",
                "--task-stdin",
                "--session",
                scope,
                "--cache-window",
                ratio,
            ],
            task,
        )
    };
    let primary = checked(&invoke(r, &["--task-stdin"], task));
    let warm = checked(&read("warm", "90/100"));
    assert_eq!(primary, warm);
    assert!(warm.contains("store_output") && !warm.contains("def normalize"));
    let first = checked(&read("cold", "0/100"));
    assert!(first.contains("def normalize"));
    let repeated = read("cold", "100/100");
    assert!(checked(&repeated).is_empty());
    let stats: Value = serde_json::from_slice(&repeated.stderr).expect("counts");
    assert_eq!(stats["reason"], "already_covered");
    assert!(
        stats["guidance"]
            .as_str()
            .is_some_and(|s| s.contains("earlier reads"))
    );
    fs::write(r.join("a.py"), a.replace("x.lower()", "x.upper()")).expect("edit");
    let delta = checked(&read("cold", "90/100"));
    assert!(delta.contains("x.upper()") && !delta.contains("def read_input"));
    for bad in ["12/11", "-1/4", "0", "0/3/3", "18446744073709551616/0"] {
        let out = read("other", bad);
        assert!(!out.status.success() && out.stdout.is_empty());
    }
    let narrow = invoke(
        r,
        &["--bundle", "--task-stdin", "--cache-window", "0/0"],
        "read_input",
    );
    let stats: Value = serde_json::from_slice(&narrow.stderr).expect("counts");
    assert!(narrow.stdout.is_empty() && stats.get("guidance").is_none());
}

#[test]
fn token_alias_and_unknown_flags_without_their_values() {
    let dir = tempfile::tempdir().expect("dir");
    let r = dir.path();
    fs::write(r.join("a.py"), "def demo_unique():\n    return 17\n").expect("file");
    let a = checked(&invoke(r, &["--budget", "600", "demo_unique"], ""));
    assert!(a.contains("return 17"));
    assert_eq!(
        a,
        checked(&invoke(r, &["--max-tokens", "600", "demo_unique"], ""))
    );
    for flag in ["--root", "--other-option"] {
        let bad = invoke(r, &[&format!("{flag}=private_marker"), "demo_unique"], "");
        let err = String::from_utf8_lossy(&bad.stderr);
        assert!(
            !bad.status.success() && err.contains(flag) && !err.contains("private_marker"),
            "{err}"
        );
    }
}

fn index_all_fixture_files(root: &Path, data_dir: &Path) -> u64 {
    let init = Command::new(env!("CARGO_BIN_EXE_myelum"))
        .env("HOME", root)
        .env("ENGRAM_DATA_DIR", data_dir)
        .args([
            "--offline",
            "memory",
            "init",
            "--root",
            root.to_str().expect("root"),
        ])
        .output()
        .expect("init");
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let mut cursor: Option<String> = None;
    let mut indexed_total = 0u64;
    loop {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_myelum"));
        cmd.env("HOME", root)
            .env("ENGRAM_DATA_DIR", data_dir)
            .args([
                "--offline",
                "memory",
                "index",
                "--root",
                root.to_str().expect("root"),
            ]);
        if let Some(c) = cursor.as_deref() {
            cmd.args(["--cursor", c]);
        }
        let idx = cmd.output().expect("index");
        assert!(
            idx.status.success(),
            "{}",
            String::from_utf8_lossy(&idx.stderr)
        );
        let body: Value = serde_json::from_slice(&idx.stdout).expect("index json");
        indexed_total += body["data"]["indexed"].as_u64().unwrap_or(0);
        cursor = body["data"]["nextCursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    indexed_total
}

fn find_cache_db(data_dir: &Path) -> std::path::PathBuf {
    fs::read_dir(data_dir.join("projects"))
        .expect("projects")
        .flatten()
        .filter_map(|proj| fs::read_dir(proj.path().join("worktrees")).ok())
        .flatten()
        .flatten()
        .map(|wt| wt.path().join("cache.db"))
        .find(|p| p.exists())
        .expect("cache.db must exist")
}

#[test]
fn brief_finds_symbols_past_384_files_with_and_without_cache_db() {
    let dir = tempfile::tempdir().expect("dir");
    let r = dir.path();
    for i in 0..420 {
        fs::write(
            r.join(format!("a_pad_{i:03}.rs")),
            format!("pub fn filler_{i}() -> usize {{ {i} }}\n"),
        )
        .expect("pad");
    }
    fs::write(
        r.join("z_target.rs"),
        "pub fn report_similar() -> bool { true }\n",
    )
    .expect("target");
    fs::create_dir_all(r.join("crates/myelum-noci/src")).expect("mkdir");
    fs::write(
        r.join("crates/myelum-noci/src/triage.rs"),
        "pub fn triage_features_q10() -> usize { 42 }\n",
    )
    .expect("triage");

    let data_dir = dir.path().join("engram-data");
    let run_with_data = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_myelum"))
            .current_dir(r)
            .env("HOME", r)
            .env("XDG_STATE_HOME", r.join("cache"))
            .env("ENGRAM_DATA_DIR", &data_dir)
            .env("DECIDE_OFFLINE", "1")
            .args(["--offline", "brief", "--stats"])
            .args(extra)
            .output()
            .expect("brief")
    };

    // 1. Without cache.db: raw-byte pre-filter + subword affinity finds both past index 384.
    let no_cache = run_with_data(&["report_similar", "triage_features_q10"]);
    let text_cold = checked(&no_cache);
    assert!(text_cold.contains("fn report_similar"), "{text_cold}");
    assert!(text_cold.contains("fn triage_features_q10"), "{text_cold}");

    // 2. With cache.db initialized and indexed: L2 pre-seeding finds both scanning <= 8 files
    //    and leaves cache.db completely untouched (strict zero-write).
    assert_eq!(index_all_fixture_files(r, &data_dir), 422);
    let cache_db = find_cache_db(&data_dir);
    let before_meta = fs::metadata(&cache_db).expect("before meta");
    let before_sig = (before_meta.len(), before_meta.modified().expect("mtime"));

    let warm = run_with_data(&["report_similar", "triage_features_q10"]);
    let text_warm = checked(&warm);
    assert!(text_warm.contains("fn report_similar"), "{text_warm}");
    assert!(text_warm.contains("fn triage_features_q10"), "{text_warm}");
    let stats: Value = serde_json::from_slice(&warm.stderr).expect("stats");
    let scanned = stats["scanned"].as_u64().expect("scanned");
    assert!(
        scanned <= 8,
        "L2-seeded brief must scan <= 8 files, scanned {scanned}: {stats}"
    );
    let after_meta = fs::metadata(&cache_db).expect("after meta");
    let after_sig = (after_meta.len(), after_meta.modified().expect("mtime"));
    assert_eq!(before_sig, after_sig, "brief must not modify cache.db");
}
