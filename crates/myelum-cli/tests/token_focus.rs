#![allow(clippy::expect_used, reason = "isolated CLI fixtures")]
use myelum_core::tokens::Tokenizer;
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output, Stdio},
};
use tempfile::TempDir;

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_myelum"))
        .current_dir(root)
        .env("ENGRAM_DATA_DIR", root.join("data"))
        .env("HOME", root)
        .arg("--offline")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run myelum")
}
fn json(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("JSON")
}

#[test]
fn literal_and_line_reads_revalidate_each_selection() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    let source = "preamble\r\nțară ☕\r\ntrailer\n";
    fs::write(root.join("note.custom"), source).expect("fixture");
    let raw = json(&run(root, &["tokens", "note.custom", "--json"]));
    assert_eq!(raw["tokens"], Tokenizer::O200kBase.count(source));
    assert_eq!(raw["tokenizer"], "o200k_base");
    let out = run(root, &["focus", "note.custom", "--find", "țară", "--stats"]);
    assert_eq!(out.stdout, "2:2\nțară ☕\n".as_bytes());
    let stats: Value = serde_json::from_slice(&out.stderr).expect("stats");
    assert_eq!(
        stats["emitted_tokens"],
        Tokenizer::O200kBase.count("2:2\nțară ☕\n")
    );
    let digest = stats["sha256"].as_str().expect("digest");
    let args = ["focus", "note.custom", "--lines", "2:2", "--known", digest];
    assert_eq!(run(root, &args).stdout, b"unchanged\n");
    fs::write(root.join("note.custom"), "preamble\nupdated\n").expect("change");
    assert_eq!(run(root, &args).stdout, b"2:2\nupdated\n");
    for invalid in [
        &["focus", "note.custom", "--lines", "1:2", "--budget", "1"][..],
        &["focus", "note.custom", "--symbol", "updated"],
        &["focus", "note.custom", "--lines", "0:2"],
        &["tokens", "note.custom", "--tokenizer", "unknown"],
        &["tokens", "../file"],
    ] {
        let rejected = run(root, invalid);
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty());
    }
}

#[test]
fn kotlin_script_overloads_require_disambiguation_and_keep_original_lines() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    let src =
        "object Panel {\n  val size = 123456\n  fun paint() = size\n  fun paint(n: Int) = n\n}\n";
    fs::write(root.join("panel.kts"), src).expect("fixture");
    assert!(
        !run(root, &["focus", "panel.kts", "--symbol", "paint"])
            .status
            .success()
    );
    let out = run(
        root,
        &[
            "focus",
            "panel.kts",
            "--symbol",
            "Panel::paint",
            "--at",
            "4",
        ],
    );
    assert_eq!(out.stdout, b"4:4\n  fun paint(n: Int) = n\n");
    let out = run(root, &["focus", "panel.kts", "--symbol", "Panel::size"]);
    assert_eq!(out.stdout, b"2:2\n  val size = 123456\n");
    let out = run(root, &["pack", "--target", "panel.kts:Panel::paint"]);
    let text = String::from_utf8(out.stdout).expect("pack text");
    assert!(text.contains("fun paint()") && text.contains("fun paint(n: Int)"));
    assert!(!text.contains("123456"));
}

#[test]
fn real_budget_counts_the_complete_prompt_and_preserves_wire_default() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    let src = format!(
        "fun render() {{\n{}}}\n",
        "    emit(1234567, \"😀 日付 țară\")\n".repeat(90)
    );
    fs::write(root.join("Panel.kt"), &src).expect("fixture");
    let legacy = json(&run(
        root,
        &["pack", "--target", "Panel.kt:render", "--format", "json"],
    ));
    assert_eq!(legacy["token_estimator"], "ceil_bytes_div_4");
    for enc in [Tokenizer::O200kBase, Tokenizer::Cl100kBase] {
        for limit in [8, 128, 387] {
            let report = json(&run(
                root,
                &[
                    "--tokenizer",
                    enc.name(),
                    "pack",
                    "--target",
                    "Panel.kt:render",
                    "--budget-tokens",
                    &limit.to_string(),
                    "--format",
                    "json",
                ],
            ));
            let out = report["text"].as_str().expect("prompt");
            assert!(enc.count(out) <= limit);
            assert_eq!(report["truncated"], true);
            assert_eq!(report["token_estimator"], enc.name());
            assert_eq!(report["raw_tokens"], enc.count(&src));
            assert_eq!(report["emitted_tokens"], enc.count(out));
        }
    }
}

#[test]
fn kotlin_index_outline_and_context_obey_the_chosen_budget() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    let src = (0..35)
        .map(|i| format!("fun render{i}() = {i}\n"))
        .collect::<String>();
    fs::write(root.join("Panel.kt"), src).expect("fixture");
    let init = json(&run(root, &["init"]));
    assert_eq!(init["data"]["index"]["indexedFiles"], 1);
    let codec = Tokenizer::O200kBase;
    let out = run(
        root,
        &[
            "--tokenizer",
            codec.name(),
            "outline",
            "Panel.kt",
            "--budget",
            "400",
            "--read-only",
        ],
    );
    let page = json(&out);
    assert_eq!(page["truncated"], true);
    assert!(codec.count(std::str::from_utf8(&out.stdout).expect("utf8")) <= 400);
    let cursor = page["data"]["nextCursor"].as_str().expect("cursor");
    let more = json(&run(
        root,
        &[
            "--tokenizer",
            codec.name(),
            "outline",
            "Panel.kt",
            "--budget",
            "400",
            "--read-only",
            "--cursor",
            cursor,
        ],
    ));
    assert_ne!(page["data"]["items"][0], more["data"]["items"][0]);
    let packet = json(&run(
        root,
        &[
            "--tokenizer",
            codec.name(),
            "context",
            "--path",
            "Panel.kt:render12",
            "--budget",
            "400",
            "--compact",
        ],
    ));
    let body = packet["text"].as_str().expect("packet");
    assert_eq!(packet["emitted_tokens"], codec.count(body));
    assert!(codec.count(body) <= 400 && body.contains("render12"));
}

#[test]
fn extensionless_input_has_explicit_language_or_literal_selection() {
    use std::io::Write;
    let dir = TempDir::new().expect("tempdir");
    let input = "fun tick() = true\n";
    for args in [
        vec!["focus", "-", "--symbol", "tick", "--language", "kotlin"],
        vec!["focus", "-", "--find", "tick"],
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_myelum"))
            .current_dir(dir.path())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("command");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.as_bytes())
            .expect("write fixture");
        let out = child.wait_with_output().expect("read output");
        assert_eq!(out.stdout, b"1:1\nfun tick() = true\n");
    }
}

#[test]
fn explicit_symbol_pack_finds_each_new_grammar() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    for (ext, src) in [
        ("kt", "fun update() = 987654\n"),
        ("java", "class Panel { int update() { return 987654; } }"),
        ("go", "package main\nfunc update() int { return 987654 }\n"),
        ("c", "int update(void) { return 987654; }"),
        ("cpp", "struct Panel { int update() { return 987654; } };"),
        ("cs", "class Panel { int update() => 987654; }"),
        ("rb", "def update\n  987654\nend\n"),
        ("php", "<?php function update() { return 987654; }"),
        ("swift", "func update() -> Int { return 987654 }\n"),
    ] {
        let path = format!("unit.{ext}");
        fs::write(root.join(&path), src).expect("fixture");
        let out = run(root, &["pack", "--target", &format!("{path}:update")]);
        assert!(out.status.success(), "{ext}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("987654"),
            "{ext}"
        );
    }
}

#[test]
fn persistent_counter_uses_the_same_ordinary_tokenizer_for_independent_frames() {
    use std::io::Write;
    for enc in [Tokenizer::O200kBase, Tokenizer::Cl100kBase] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_myelum"))
            .args(["tokens", "--worker", "--tokenizer", enc.name()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("launch worker");
        let mut input = child.stdin.take().expect("stdin");
        let mut want = format!("{}/1\n", enc.name()).into_bytes();
        for bytes in [
            b"".as_slice(),
            b"1234",
            b"foo\0bar",
            b"\xff",
            "お誕生日おめでとう".as_bytes(),
        ] {
            input
                .write_all(&(bytes.len() as u32).to_le_bytes())
                .expect("frame");
            input.write_all(bytes).expect("data");
            let count = std::str::from_utf8(bytes)
                .map(|s| enc.count(s) as u32)
                .unwrap_or(u32::MAX);
            want.extend_from_slice(&count.to_le_bytes());
        }
        drop(input);
        let got = child.wait_with_output().expect("counts");
        assert!(got.status.success());
        assert_eq!(got.stdout, want);
    }
}

#[test]
fn compact_preserves_body_bounds_budget_and_receipt() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    let src = "pre\r\nα β\r\n\r\n  padded   \r\nend";
    fs::write(root.join("note.custom"), src).expect("fixture");
    let params = [
        "focus",
        "note.custom",
        "--lines",
        "3:3",
        "--context",
        "1",
        "--compact",
    ];
    let default = &params[..params.len() - 1];
    let mut cmd = params.to_vec();
    cmd.push("--stats");
    let out = run(root, &cmd);
    assert_eq!(out.stdout, "2:4\nα β\n\n  padded   \n".as_bytes());
    assert_eq!(run(root, default).stdout, out.stdout);
    let mut legacy = default.to_vec();
    legacy.push("--numbered");
    assert_eq!(
        run(root, &legacy).stdout,
        "2|α β\n3|\n4|  padded   \n".as_bytes()
    );
    let mut both = legacy.clone();
    both.push("--compact");
    assert!(!run(root, &both).status.success());
    let stats: Value = serde_json::from_slice(&out.stderr).expect("stats");
    let hash = stats["sha256"].as_str().expect("hash");
    let mut cmd = default.to_vec();
    cmd.extend(["--known", hash]);
    legacy.extend(["--known", hash]);
    assert!(run(root, &legacy).stdout.starts_with(b"2|"));
    assert_eq!(run(root, &cmd).stdout, b"unchanged\n");
    let mut cmd = params.to_vec();
    cmd.extend(["--budget", "2"]);
    assert!(!run(root, &cmd).status.success());
}

fn meter(root: &Path, args: &[&str], input: &[u8]) -> Output {
    use std::io::{Seek, Write};
    // A missing price file can make the CLI exit before reading stdin.
    // Prepare the full packet before spawning so that neither side races.
    let mut packet = tempfile::tempfile_in(root).expect("input fixture");
    packet.write_all(input).expect("write packet");
    packet.rewind().expect("rewind packet");
    Command::new(env!("CARGO_BIN_EXE_myelum"))
        .current_dir(root)
        .env("HOME", root)
        .args(["--offline", "meter", "--stdin"])
        .args(args)
        .stdin(packet)
        .output()
        .expect("meter result")
}

#[test]
fn meter_only_uses_exact_explicit_rates_and_rejects_bad_packets() {
    let dir = TempDir::new().expect("temporary home");
    let root = dir.path();
    let input = br#"{"model":"gemini-4-neon-high","input_tokens":3000,"cached_input_tokens":2000,"output_tokens":300}"#;
    let missing = json(&meter(root, &[], input));
    assert!(missing["cost_usd"].is_null());
    let path = root.join(".config/myelum");
    fs::create_dir_all(&path).expect("private config");
    fs::write(
        path.join("pricing.json"),
        include_bytes!("../../../adapters/meter/pricing.json"),
    )
    .expect("test rates");
    let priced = json(&meter(root, &[], input));
    assert_eq!(priced["cost_usd"], 0.0078);
    assert_eq!(priced["uncached_input_tokens"], 1000);
    let absent = meter(root, &["--prices", "absent.json"], input);
    assert!(!absent.status.success());
    let invalid = meter(root, &[], b"not-a-usage-record");
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&invalid.stderr).contains("not-a-usage-record"));
}

#[test]
fn meter_preserves_small_negative_price_deltas_in_compare_mode() {
    let dir = TempDir::new().expect("temporary home");
    let root = dir.path();
    fs::write(root.join("rates.json"),br#"{"models":{"sample":{"input":0.8,"cached":0.04,"output":4,"as_of":"test","source":"fixture"}}}"#).expect("write fixture");
    let input=br#"{"a":{"model":"sample","input_tokens":1,"cached_input_tokens":1,"output_tokens":0},"b":{"model":"sample","input_tokens":1,"cached_input_tokens":0,"output_tokens":0}}"#;
    let result = json(&meter(
        root,
        &["--compare", "--prices", "rates.json"],
        input,
    ));
    assert_eq!(result["delta_tokens"], 0);
    assert_eq!(result["delta_usd"], -0.00000076);
}

#[test]
fn byte_bound_admission_and_exact_limits_agree_for_both_tokenizers() {
    let dir = TempDir::new().expect("private temporary root");
    let root = dir.path();
    fs::write(root.join("words.data"), "zero\r\nα β ☕\r\nlast").expect("text");
    for codec in ["o200k_base", "cl100k_base"] {
        for args in [
            &["gather", "--no-cache", "words.data:1-3"][..],
            &["focus", "words.data", "--lines", "1:3"],
        ] {
            let base = [args, &["--tokenizer", codec]].concat();
            let full = run(root, &base);
            let via_stats = run(root, &[&base[..], &["--stats"]].concat());
            assert!(full.status.success() && via_stats.status.success());
            assert_eq!(via_stats.stdout, full.stdout);
            let meta: Value = serde_json::from_slice(&via_stats.stderr).expect("stats");
            let n = meta["emitted_tokens"].as_u64().expect("count");
            assert!(n < full.stdout.len() as u64);
            let exact = run(root, &[&base[..], &["--budget", &n.to_string()]].concat());
            assert!(exact.status.success());
            assert_eq!(exact.stdout, full.stdout);
            let short = run(
                root,
                &[&base[..], &["--budget", &(n - 1).to_string()]].concat(),
            );
            assert!(!short.status.success() && short.stdout.is_empty());
        }
    }
}
