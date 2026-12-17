#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
//! Counterexample regression proofs and property invariants for `myelum-lens`.

use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use engram_lens::{
    PackArgs, PackFormat, PackReport, SectionCompleteness, TargetSpec, estimate_tokens,
    pack_in_process_detailed,
};
use proptest::prelude::*;
use tempfile::TempDir;

fn target_file(path: &Path) -> TargetSpec {
    TargetSpec {
        raw: path.as_os_str().to_os_string(),
        path: path.to_path_buf(),
        symbol: None,
    }
}

fn pack_report(
    root: &Path,
    targets: Vec<TargetSpec>,
    budget: u32,
    line_numbers: bool,
) -> PackReport {
    let args = PackArgs {
        targets,
        callers: Vec::new(),
        symbols: Vec::new(),
        call_sites: Vec::new(),
        budget_tokens: budget,
        root: Some(root.to_path_buf()),
        since: None,
        skeleton: false,
        line_numbers,
        format: PackFormat::Text,
    };
    pack_in_process_detailed(&args, Instant::now() + Duration::from_secs(30)).expect("pack")
}

fn run_ci_slice_stdin(args: &[&str], input: &[u8]) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_engram-lens"))
        .arg("ci-slice")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn engram-lens");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(input)
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait");
    assert!(
        out.status.success(),
        "ci-slice failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

#[cfg(unix)]
#[test]
fn inv_lens_2_unnumbered_newline_path_never_splits_header() {
    let tmp = TempDir::new().expect("tempdir");
    fs::create_dir_all(tmp.path().join("src")).expect("src dir");
    let rel = "src/two\nlines.rs";
    let mut body = String::from("pub fn long_rust(seed: u64) -> u64 {\n");
    for i in 0..40 {
        body.push_str(&format!("    let v_{i} = seed.wrapping_add({i});\n"));
    }
    body.push_str("    v_39\n}\n");
    fs::write(tmp.path().join(rel), &body).expect("write");

    let target = TargetSpec {
        raw: format!("{}:long_rust", tmp.path().join(rel).display()).into(),
        path: tmp.path().join(rel),
        symbol: Some("long_rust".to_owned()),
    };
    for budget in [15u32, 20, 32] {
        let report = pack_report(tmp.path(), vec![target.clone()], budget, false);
        if report.text.contains("// src/two\n") {
            assert!(
                report.text.contains("// src/two\nlines.rs:1-43\n"),
                "INV-LENS-2: budget={budget} split multi-line header in unnumbered mode:\n{}",
                report.text
            );
            assert!(
                !report.text.contains("/44 lines"),
                "INV-LENS-2: budget={budget} miscounted header tail as a body line:\n{}",
                report.text
            );
        }
    }
}

#[test]
fn inv_lens_3_full_file_trailing_blank_lines_match_header_and_gutter() {
    let tmp = TempDir::new().expect("tempdir");
    fs::create_dir_all(tmp.path().join("src")).expect("src dir");
    fs::write(tmp.path().join("src/a.rs"), "fn a() {}\n\n").expect("write");

    let report = pack_report(
        tmp.path(),
        vec![target_file(&tmp.path().join("src/a.rs"))],
        500,
        true,
    );
    assert!(
        report.text.contains("// src/a.rs:1-2\n1: fn a() {}\n2: \n"),
        "INV-LENS-3: header 1-2 must emit both numbered lines including blank line 2, got:\n{:?}",
        report.text
    );
}

#[test]
fn inv_lens_3_numbered_whole_file_cannot_lose_unparsed_blank_lines_as_full() {
    let dir = TempDir::new().expect("tempdir");
    let file = dir.path().join("sample.rs");
    let src = "pub fn f_0(x: u64) -> u64 {\n    let y = x + 0;\n    y * 2\n}\n\n";
    for nl in ["\n", "\r\n"] {
        fs::write(&file, src.replace('\n', nl)).expect("fixture");
        for budget in [22, 21, 23, 24, 25, 26, 500] {
            let report = pack_report(dir.path(), vec![target_file(&file)], budget, true);
            let section = &report.targets[0];
            assert!(estimate_tokens(&report.text) <= budget as usize);
            if section.completeness == SectionCompleteness::Full {
                assert!(
                    section.content.starts_with("// sample.rs:1-5\n"),
                    "budget {budget}"
                );
                assert!(section.content.contains("\n5: "));
            } else {
                assert!(section.truncated && report.truncated && section.omitted_lines > 0);
                assert_ne!(budget, 500);
            }
        }
    }
}

#[test]
fn inv_lens_4_since_binary_diff_treats_working_utf8_as_changed_in_full() {
    let tmp = TempDir::new().expect("tempdir");
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(tmp.path())
            .args(args)
            .env("GIT_AUTHOR_NAME", "admin")
            .env("GIT_AUTHOR_EMAIL", "admin@example.com")
            .env("GIT_COMMITTER_NAME", "admin")
            .env("GIT_COMMITTER_EMAIL", "admin@example.com")
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    fs::create_dir_all(tmp.path().join("src")).expect("src dir");
    fs::write(tmp.path().join("src/a.rs"), b"\0\x01\x02\x03binary_blob\n").expect("write bin");
    git(&["add", "src/a.rs"]);
    git(&["commit", "-q", "-m", "bin"]);

    fs::write(
        tmp.path().join("src/a.rs"),
        "pub fn alpha() -> i32 {\n    let a = 1;\n    let b = 2;\n    let c = a + b;\n    c * 2\n}\n",
    )
    .expect("write utf8");

    let args = PackArgs {
        targets: vec![target_file(&tmp.path().join("src/a.rs"))],
        callers: Vec::new(),
        symbols: Vec::new(),
        call_sites: Vec::new(),
        budget_tokens: 500,
        root: Some(tmp.path().to_path_buf()),
        since: Some("HEAD".to_owned()),
        skeleton: false,
        line_numbers: false,
        format: PackFormat::Text,
    };
    let report =
        pack_in_process_detailed(&args, Instant::now() + Duration::from_secs(30)).expect("pack");
    assert!(
        report.text.contains("let c = a + b;"),
        "INV-LENS-4: binary-to-UTF8 file diff must keep working body verbatim, got:\n{}",
        report.text
    );
}

#[test]
fn inv_lens_5_fallback_fold_sets_truncated_true() {
    let tmp = TempDir::new().expect("tempdir");
    let mut txt = String::new();
    for i in 1..=100 {
        txt.push_str(&format!("note line {i}\n"));
    }
    fs::write(tmp.path().join("notes.txt"), &txt).expect("write");

    let args = PackArgs {
        targets: vec![target_file(&tmp.path().join("notes.txt"))],
        callers: Vec::new(),
        symbols: Vec::new(),
        call_sites: Vec::new(),
        budget_tokens: 4000,
        root: Some(tmp.path().to_path_buf()),
        since: None,
        skeleton: true,
        line_numbers: false,
        format: PackFormat::Text,
    };
    let report =
        pack_in_process_detailed(&args, Instant::now() + Duration::from_secs(30)).expect("pack");
    assert!(
        report.text.contains("76 more lines"),
        "expected fallback_fold truncation marker:\n{}",
        report.text
    );
    assert!(
        report.targets[0].truncated,
        "INV-LENS-5: fallback_fold hiding 76/100 lines must set SectionReport.truncated=true"
    );
    assert!(
        report.truncated,
        "INV-LENS-5: fallback_fold hiding 76/100 lines must set PackReport.truncated=true"
    );
}

#[test]
fn inv_lens_7_priority_anchors_survive_tail_truncation() {
    // Fill retained_head (400), emit priority-3 anchor into retained_tail,
    // then flood >120 lower-priority post-context lines so retained_tail eviction runs.
    let mut log_a = String::new();
    for i in 0..35 {
        log_a.push_str(&format!("error[E0001]: early failure {i}\n"));
        for j in 0..12 {
            log_a.push_str(&format!("  early detail {i}-{j}\n"));
        }
    }
    log_a.push_str("error[E0308]: CRITICAL_TAIL_ANCHOR\n");
    for i in 0..15 {
        log_a.push_str(&format!("error[E0002]: later anchor {i}\n"));
        for j in 0..12 {
            log_a.push_str(&format!("  later detail {i}-{j}\n"));
        }
    }
    let out_a = run_ci_slice_stdin(&["--format", "text"], log_a.as_bytes());
    assert!(
        out_a.contains("CRITICAL_TAIL_ANCHOR"),
        "INV-LENS-7a: priority-3 anchor in retained_tail must not be FIFO-evicted by lower-priority lines"
    );
}

#[test]
fn inv_lens_7b_priority_anchors_survive_large_unexplained_flood() {
    // >520 total lines with a priority-3 anchor at the very end must retain the late anchor.
    let mut log_b = String::new();
    for i in 0..35 {
        log_b.push_str(&format!("error[E0002]: head error {i}\n"));
        for j in 0..12 {
            log_b.push_str(&format!("  head ctx {i}-{j}\n"));
        }
    }
    for i in 0..220 {
        log_b.push_str(&format!("unexplained filler line {i}\n"));
    }
    log_b.push_str("error[E0308]: CRITICAL_LATE_ANCHOR\n");
    let out_b = run_ci_slice_stdin(&["--format", "text"], log_b.as_bytes());
    assert!(
        out_b.contains("CRITICAL_LATE_ANCHOR"),
        "INV-LENS-7b: priority-3 anchor must survive retained_tail cap"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn prop_inv_lens_1_and_3_pack_budget_determinism_and_full_line_count(
        ext_idx in 0usize..4,
        fn_count in 1usize..12,
        trailing_blanks in 0usize..4,
        use_crlf in any::<bool>(),
        budget_tokens in 1u32..=256,
        line_numbers in any::<bool>(),
        skeleton in any::<bool>(),
    ) {
        let ext = ["rs", "py", "ts", "txt"][ext_idx];
        let nl = if use_crlf { "\r\n" } else { "\n" };
        let mut src = String::new();
        for i in 0..fn_count {
            match ext {
                "rs" => src.push_str(&format!("pub fn f_{i}(x: u64) -> u64 {{{nl}    let y = x + {i};{nl}    y * 2{nl}}}{nl}")),
                "py" => src.push_str(&format!("def f_{i}(x):{nl}    y = x + {i}{nl}    return y * 2{nl}")),
                "ts" => src.push_str(&format!("export function f_{i}(x: number): number {{{nl}    const y = x + {i};{nl}    return y * 2;{nl}}}{nl}")),
                _ => src.push_str(&format!("plain line {i} payload alpha beta{nl}")),
            }
        }
        for _ in 0..trailing_blanks {
            src.push_str(nl);
        }

        let tmp = TempDir::new().expect("tempdir");
        let file_path = tmp.path().join(format!("sample.{ext}"));
        fs::write(&file_path, &src).expect("write");

        let args = PackArgs {
            targets: vec![target_file(&file_path)],
            callers: Vec::new(),
            symbols: Vec::new(),
            call_sites: Vec::new(),
            budget_tokens,
            root: Some(tmp.path().to_path_buf()),
            since: None,
            skeleton,
            line_numbers,
            format: PackFormat::Text,
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        let r1 = pack_in_process_detailed(&args, deadline).expect("pack 1");
        let r2 = pack_in_process_detailed(&args, deadline).expect("pack 2");

        // INV-LENS-1: strict byte/token budget bound + exact emitted_tokens accounting + determinism.
        prop_assert!(
            estimate_tokens(&r1.text) <= budget_tokens as usize,
            "budget overflow: emitted={} budget={}",
            estimate_tokens(&r1.text),
            budget_tokens
        );
        prop_assert_eq!(r1.emitted_tokens, estimate_tokens(&r1.text));
        prop_assert_eq!(&r1.text, &r2.text);
        prop_assert_eq!(r1.truncated, r2.truncated);

        // INV-LENS-3: when FullFile is emitted with line numbers, every line in 1..=N is numbered.
        if line_numbers
            && !skeleton
            && r1.targets.len() == 1
            && r1.targets[0].completeness == SectionCompleteness::Full
            && !r1.targets[0].content.is_empty()
        {
            let expected_lines = src.split('\n').count().saturating_sub(usize::from(src.ends_with('\n')));
            let content = &r1.targets[0].content;
            let body_lines: Vec<&str> = content.split('\n').skip(1).collect();
            prop_assert_eq!(
                body_lines.len(),
                expected_lines,
                "INV-LENS-3 mismatch for trailing_blanks={}: content={:?}",
                trailing_blanks,
                content
            );
            for (idx, line) in body_lines.iter().enumerate() {
                let prefix = format!("{}: ", idx + 1);
                prop_assert!(
                    line.starts_with(&prefix),
                    "missing line number prefix {:?} on {:?}",
                    prefix,
                    line
                );
            }
        }
    }

    #[test]
    fn prop_inv_lens_5_fallback_fold_always_marks_truncated(
        line_count in 25usize..=120,
    ) {
        let tmp = TempDir::new().expect("tempdir");
        let mut txt = String::new();
        for i in 1..=line_count {
            txt.push_str(&format!("entry_{i}\n"));
        }
        let path = tmp.path().join("doc.txt");
        fs::write(&path, &txt).expect("write");

        let args = PackArgs {
            targets: vec![target_file(&path)],
            callers: Vec::new(),
            symbols: Vec::new(),
            call_sites: Vec::new(),
            budget_tokens: 4000,
            root: Some(tmp.path().to_path_buf()),
            since: None,
            skeleton: true,
            line_numbers: false,
            format: PackFormat::Text,
        };
        let report =
            pack_in_process_detailed(&args, Instant::now() + Duration::from_secs(30)).expect("pack");
        prop_assert!(report.truncated);
        prop_assert!(report.targets[0].truncated);
        prop_assert_eq!(report.targets[0].omitted_lines, line_count - 24);
    }
}

#[cfg(unix)]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn prop_inv_lens_2_multiline_path_header_never_splits(
        body_lines in 8usize..35,
        budget_tokens in 5u32..=120,
        line_numbers in any::<bool>(),
    ) {
        let tmp = TempDir::new().expect("tempdir");
        fs::create_dir_all(tmp.path().join("src")).expect("src dir");
        let rel = "src/two\nlines.rs";
        let mut src = String::from("pub fn target_fn(x: u64) -> u64 {\n");
        for i in 0..body_lines {
            src.push_str(&format!("    let v_{i} = x + {i};\n"));
        }
        src.push_str("    v_0\n}\n");
        let full_path = tmp.path().join(rel);
        fs::write(&full_path, &src).expect("write");

        let target = TargetSpec {
            raw: format!("{}:target_fn", full_path.display()).into(),
            path: full_path,
            symbol: Some("target_fn".to_owned()),
        };
        let report = pack_report(tmp.path(), vec![target], budget_tokens, line_numbers);
        prop_assert!(estimate_tokens(&report.text) <= budget_tokens as usize);
        if report.text.contains("// src/two\n") {
            prop_assert!(
                report.text.contains("// src/two\nlines.rs:"),
                "split header at budget={}, line_numbers={}:\n{}",
                budget_tokens,
                line_numbers,
                report.text
            );
        }
    }
}
