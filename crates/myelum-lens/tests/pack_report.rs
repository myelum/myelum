//! Integration tests for `engram-lens pack` completeness metadata, actionable expand hints,
//! syntax-clean clipping, single-line range headers and the structured in-process report.

use engram_lens::{
    PackArgs, PackFormat, PackReport, SectionCompleteness, SectionReport, TargetSpec,
    pack_in_process, pack_in_process_detailed,
};
use std::{
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn args(root: &Path, targets: &[&str], callers: &[&str], budget: u32) -> PackArgs {
    PackArgs {
        targets: targets
            .iter()
            .map(|t| t.parse::<TargetSpec>().unwrap())
            .collect(),
        callers: callers.iter().map(PathBuf::from).collect(),
        symbols: Vec::new(),
        call_sites: Vec::new(),
        since: None,
        skeleton: false,
        budget_tokens: budget,
        format: PackFormat::Text,
        root: Some(root.to_path_buf()),
        line_numbers: false,
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn detailed(args: &PackArgs) -> PackReport {
    pack_in_process_detailed(args, deadline()).unwrap()
}

/// Runs an expand hint (`engram-lens <sub> ...`) from the caller's cwd (outside `root`).
fn run_hint(_root: &Path, hint: &str) -> String {
    let mut words = hint.split_whitespace();
    assert_eq!(words.next(), Some("engram-lens"), "{hint}");
    let args: Vec<&str> = words.map(|w| w.trim_matches('\'')).collect();
    let out = Command::new(env!("CARGO_BIN_EXE_engram-lens"))
        .args(&args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{hint}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn small_source() -> &'static str {
    "pub fn one() -> u32 {\n    1\n}\n\npub const ANSWER: u32 = 42;\n"
}

fn huge_source() -> String {
    let mut src = String::from("pub fn huge(seed: u64) -> u64 {\n    let mut acc = seed;\n");
    for i in 0..200 {
        let _ = writeln!(
            src,
            "    acc = acc.wrapping_mul(31).wrapping_add({i}); // line_tag_{i:03}"
        );
    }
    src.push_str("    acc\n}\n");
    src
}

fn big_source() -> String {
    let mut src = String::new();
    for i in 0..40 {
        let _ = writeln!(
            src,
            "pub fn worker_{i}(input: u64) -> u64 {{\n    let doubled = input * 2;\n    let shifted = doubled + {i};\n    // body_marker_{i}\n    shifted\n}}\n"
        );
    }
    src
}

fn caller_source(idx: usize) -> String {
    let mut src = String::new();
    for f in 0..10 {
        let _ = writeln!(
            src,
            "pub fn caller_{idx}_fn_{f}(alpha: usize) -> usize {{\n    alpha + {f}\n}}"
        );
    }
    src
}

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/small.rs", small_source());
    write_file(dir.path(), "src/huge.rs", &huge_source());
    write_file(dir.path(), "src/big.rs", &big_source());
    for idx in 0..6 {
        write_file(
            dir.path(),
            &format!("src/caller_{idx}.rs"),
            &caller_source(idx),
        );
    }
    dir
}

#[test]
fn full_folded_clipped_and_omitted_states_are_reported_honestly() {
    let dir = fixture();
    let root = dir.path();

    let full = detailed(&args(root, &["src/small.rs"], &[], 2_500));
    let section = &full.targets[0];
    assert_eq!(section.completeness, SectionCompleteness::Full);
    assert_eq!(section.omitted_lines, 0);
    assert_eq!(section.expand_hint, None);
    assert_eq!(full.degraded_targets, 0);
    assert!(full.expand_hints.is_empty());
    assert!(!full.truncated);

    // A whole-file target folded by the ladder to fit is degraded, with a whole-file hint.
    let folded = detailed(&args(root, &["src/big.rs"], &[], 1_000));
    let section = &folded.targets[0];
    assert_eq!(
        section.completeness,
        SectionCompleteness::Folded,
        "{}",
        folded.text
    );
    assert!(section.folded_items > 0 && section.omitted_lines > 0);
    assert_eq!(folded.degraded_targets, 1);
    let hint = section.expand_hint.clone().unwrap();
    assert!(
        hint.starts_with("engram-lens pack --root ")
            && hint.contains(" --target src/big.rs --budget-tokens "),
        "{hint}"
    );
    assert_eq!(folded.expand_hints, vec![hint]);

    // A symbol cut on a line boundary is clipped; a later target with no room left is omitted.
    let clipped = detailed(&args(
        root,
        &["src/huge.rs:huge", "src/small.rs:one"],
        &[],
        150,
    ));
    let (huge, small) = (&clipped.targets[0], &clipped.targets[1]);
    assert_eq!(huge.completeness, SectionCompleteness::Clipped);
    assert_eq!(small.completeness, SectionCompleteness::Omitted);
    assert!(small.content.is_empty() && small.emitted_bytes == 0);
    assert_eq!(clipped.degraded_targets, 2);
    assert_eq!(huge.omitted_lines + huge.content.lines().count(), 204 + 2);
    assert!(
        small.expand_hint.as_deref().is_some_and(|h| {
            h.starts_with("engram-lens pack --root ")
                && h.ends_with(" --target src/small.rs:one --budget-tokens 100")
        }),
        "{:?}",
        small.expand_hint
    );
    assert!(
        clipped
            .expand_hints
            .iter()
            .any(|h| h.contains("src/huge.rs:huge"))
    );
    assert!(
        clipped
            .expand_hints
            .iter()
            .any(|h| h.contains("src/small.rs:one"))
    );
}

#[test]
fn skeleton_and_symbol_targets_are_folded_but_not_degraded_unless_cut() {
    let dir = fixture();
    let root = dir.path();
    let mut skeleton = args(root, &["src/big.rs"], &[], 5_000);
    skeleton.skeleton = true;
    let report = detailed(&skeleton);
    let section = &report.targets[0];
    assert_eq!(section.completeness, SectionCompleteness::Folded);
    assert!(section.omitted_lines >= 40 * 4, "{}", section.omitted_lines);
    assert_eq!(report.degraded_targets, 0);
    assert!(report.expand_hints.is_empty());
    assert!(section.expand_hint.as_deref().is_some_and(|h| {
        h.starts_with("engram-lens pack --root ") && h.contains(" --target src/big.rs ")
    }));

    skeleton.budget_tokens = 50;
    let tiny = detailed(&skeleton);
    assert!(matches!(
        tiny.targets[0].completeness,
        SectionCompleteness::Clipped | SectionCompleteness::Omitted
    ));
    assert_eq!(tiny.degraded_targets, 1);
    assert_eq!(tiny.expand_hints.len(), 1);

    // Siblings folded around an explicit symbol are intentional, not budget degradation.
    let symbol = detailed(&args(root, &["src/big.rs:worker_3"], &[], 5_000));
    assert_eq!(symbol.targets[0].completeness, SectionCompleteness::Folded);
    assert_eq!(symbol.degraded_targets, 0);
    assert!(symbol.expand_hints.is_empty());
}

#[test]
fn omitted_callers_get_hints_in_json_and_the_text_footer() {
    let dir = fixture();
    let root = dir.path();
    let callers: Vec<String> = (0..6).map(|i| format!("src/caller_{i}.rs")).collect();
    let caller_refs: Vec<&str> = callers.iter().map(String::as_str).collect();
    let mut pack_args = args(root, &["src/small.rs:one"], &caller_refs, 400);
    let report = detailed(&pack_args);
    assert!(report.truncated_callers >= 1, "{}", report.text);
    let footer = report.text.lines().last().unwrap_or("");
    let expected = format!(
        "// [truncated: 0 target(s) degraded, {} caller(s) omitted or truncated; budget_tokens=400; expand: {}]",
        report.truncated_callers, report.expand_hints[0]
    );
    assert_eq!(footer, expected);
    assert!(
        report.expand_hints[0].starts_with("engram-lens pack --root ")
            && report.expand_hints[0].contains(" --caller src/caller_"),
        "{}",
        report.expand_hints[0]
    );
    let omitted: Vec<&SectionReport> = report
        .callers
        .iter()
        .filter(|c| c.completeness == SectionCompleteness::Omitted)
        .collect();
    assert!(!omitted.is_empty());
    for caller in &omitted {
        let hint = caller.expand_hint.as_deref().unwrap();
        assert!(report.expand_hints.iter().any(|h| h == hint), "{hint}");
        assert_eq!(caller.omitted_lines, 30);
    }

    pack_args.format = PackFormat::Json;
    let json = pack_in_process(&pack_args, deadline()).unwrap();
    assert_eq!(json.matches("\"expand_hints\": [").count(), 1);
    assert!(json.contains(&format!(
        "\"expand_hints\": [\"{}\"",
        report.expand_hints[0]
    )));
    assert!(json.contains("\"completeness\": \"omitted\""), "{json}");
    // The only sibling of `one` is a one-line const that folds to itself: nothing is hidden.
    let target = &report.targets[0];
    assert_eq!(target.completeness, SectionCompleteness::Full);
    assert_eq!(
        (target.omitted_lines, target.expand_hint.as_deref()),
        (0, None)
    );
    assert!(json.contains("\"expand_hint\": null"), "{json}");
}

#[test]
fn detailed_report_matches_rendered_json_fields() {
    let dir = fixture();
    let root = dir.path();
    let mut pack_args = args(
        root,
        &["src/big.rs", "src/huge.rs:huge"],
        &["src/caller_0.rs", "src/caller_1.rs"],
        700,
    );
    let report = detailed(&pack_args);
    assert_eq!(
        pack_in_process(&pack_args, deadline()).unwrap(),
        report.text
    );
    pack_args.format = PackFormat::Json;
    let json = pack_in_process(&pack_args, deadline()).unwrap();
    let top = format!(
        "  \"emitted_tokens\": {},\n  \"reduction_pct\": {:.1},\n  \"truncated\": {},\n  \"truncated_callers\": {},\n  \"folded_items\": {},\n  \"degraded_targets\": {},\n",
        report.emitted_tokens,
        report.reduction_pct(),
        report.truncated,
        report.truncated_callers,
        report.folded_items,
        report.degraded_targets
    );
    assert!(json.contains(&top), "{top}\n{json}");
    let hints = report
        .expand_hints
        .iter()
        .map(|h| format!("\"{h}\""))
        .collect::<Vec<_>>()
        .join(", ");
    assert!(json.contains(&format!("  \"expand_hints\": [{hints}],\n")));
    let mut cursor = 0usize;
    for section in report.targets.iter().chain(&report.callers) {
        let hint = section
            .expand_hint
            .as_ref()
            .map_or_else(|| "null".to_owned(), |h| format!("\"{h}\""));
        let snippet = format!(
            "      \"raw_bytes\": {},\n      \"emitted_bytes\": {},\n      \"truncated\": {},\n      \"completeness\": \"{}\",\n      \"folded_items\": {},\n      \"omitted_lines\": {},\n      \"expand_hint\": {hint},\n",
            section.raw_bytes,
            section.emitted_bytes,
            section.truncated,
            section.completeness,
            section.folded_items,
            section.omitted_lines
        );
        let at = json[cursor..]
            .find(&snippet)
            .unwrap_or_else(|| panic!("missing {snippet} after {cursor} in\n{json}"));
        cursor += at + snippet.len();
        assert_eq!(section.raw_tokens, section.raw_bytes.div_ceil(4));
        assert_eq!(section.emitted_tokens, section.content.len().div_ceil(4));
    }
}

#[test]
fn strict_budget_invariant_holds_from_tiny_to_realistic_budgets() {
    let dir = fixture();
    let root = dir.path();
    let callers: Vec<String> = (0..6).map(|i| format!("src/caller_{i}.rs")).collect();
    let caller_refs: Vec<&str> = callers.iter().map(String::as_str).collect();
    let scenarios: [(&[&str], &[&str]); 4] = [
        (&["src/huge.rs:huge"], &[]),
        (&["src/big.rs", "src/huge.rs:huge"], &caller_refs),
        (&["src/small.rs:ANSWER"], &caller_refs),
        (&[], &caller_refs),
    ];
    for (targets, callers) in scenarios {
        for budget in [
            1u32, 2, 5, 10, 13, 25, 50, 97, 150, 333, 600, 1_200, 2_500, 9_000,
        ] {
            let report = detailed(&args(root, targets, callers, budget));
            let cap = budget as usize;
            assert!(
                report.text.len().div_ceil(4) <= cap && report.emitted_tokens <= cap,
                "budget {budget} exceeded ({targets:?}):\n{}",
                report.text
            );
            assert_eq!(report.emitted_tokens, report.text.len().div_ceil(4));
            assert!(report.expand_hints.len() <= 16);
            let degraded = report
                .targets
                .iter()
                .filter(|t| t.completeness != SectionCompleteness::Full)
                .count();
            assert!(report.degraded_targets <= degraded);
            for section in report.targets.iter().chain(&report.callers) {
                assert_eq!(
                    section.expand_hint.is_some(),
                    section.completeness != SectionCompleteness::Full,
                    "{section:?}"
                );
            }
        }
    }
}

#[test]
fn clipped_symbol_hints_are_runnable_and_restore_the_missing_lines() {
    let dir = fixture();
    let root = dir.path();
    let report = detailed(&args(root, &["src/huge.rs:huge"], &[], 150));
    let section = &report.targets[0];
    assert_eq!(section.completeness, SectionCompleteness::Clipped);
    let marker = section.content.lines().last().unwrap();
    assert!(
        marker.starts_with("// [clipped: kept ")
            && marker.contains("/204 lines of src/huge.rs:1-204; expand: engram-lens read ")
            && marker.contains(&root.display().to_string())
            && marker.contains("src/huge.rs")
            && marker.contains(" --from "),
        "{marker}"
    );
    let read = marker
        .split("; expand: ")
        .nth(1)
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap();
    let from: usize = read.split_whitespace().nth(4).unwrap().parse().unwrap();
    let restored = run_hint(root, read);
    let first_missing = format!("line_tag_{:03}", from - 3);
    assert!(restored.contains(&first_missing), "{read}:\n{restored}");
    assert!(!section.content.contains(&first_missing));

    let repacked = run_hint(root, section.expand_hint.as_deref().unwrap());
    assert!(repacked.contains("line_tag_199") && !repacked.contains("[clipped"));

    let folded = detailed(&args(root, &["src/big.rs"], &[], 1_000));
    let whole = run_hint(root, folded.targets[0].expand_hint.as_deref().unwrap());
    assert!(whole.contains("// src/big.rs:1-") && whole.contains("body_marker_39"));
    assert!(!whole.contains("[truncated"), "{whole}");
}

#[test]
fn clip_boundaries_never_leave_dangling_attributes_docs_or_decorators() {
    let dir = tempfile::tempdir().unwrap();
    let mut rust = String::from("pub mod shapes {\n");
    for i in 0..12 {
        let _ = write!(
            rust,
            "    /// Shape number {i}.\n    #[derive(\n        Debug,\n        Clone,\n    )]\n    #[repr(C)]\n    pub struct Shape{i} {{\n        pub side: u32,\n    }}\n\n"
        );
    }
    rust.push_str("}\n");
    write_file(dir.path(), "src/shapes.rs", &rust);
    let mut py = String::from("class Registry:\n");
    for i in 0..12 {
        let _ = write!(
            py,
            "    # helper {i}\n    @staticmethod\n    @cached(\n        size={i},\n    )\n    def get_{i}():\n        return {i}\n\n"
        );
    }
    write_file(dir.path(), "tools/registry.py", &py);

    for (target, header) in [
        ("src/shapes.rs:shapes", "// src/shapes.rs:"),
        ("tools/registry.py:Registry", "# tools/registry.py:"),
    ] {
        let mut clipped_seen = 0usize;
        for budget in 20u32..=260 {
            let report = detailed(&args(dir.path(), &[target], &[], budget));
            assert!(report.text.len().div_ceil(4) <= budget as usize);
            let lines: Vec<&str> = report.text.lines().collect();
            let Some(pos) = lines.iter().position(|l| l.contains(" [clipped")) else {
                continue;
            };
            clipped_seen += 1;
            assert!(pos >= 1, "marker without header at budget {budget}");
            let before = lines[pos - 1];
            let trimmed = before.trim();
            let dangling = trimmed.is_empty()
                || trimmed.starts_with("#[")
                || trimmed.starts_with("///")
                || trimmed.starts_with('@')
                || (trimmed.starts_with('#') && !before.starts_with(header))
                || trimmed.starts_with("Debug,")
                || trimmed.starts_with("size=")
                || trimmed.starts_with(")]")
                || trimmed == ")";
            assert!(
                !dangling,
                "dangling `{before}` at budget {budget}:\n{}",
                report.text
            );
        }
        assert!(
            clipped_seen > 100,
            "{target}: only {clipped_seen} clipped runs"
        );
    }
}

#[test]
fn single_line_items_use_compact_range_headers() {
    let dir = fixture();
    let report = detailed(&args(
        dir.path(),
        &["src/small.rs:ANSWER", "src/small.rs:one"],
        &[],
        2_500,
    ));
    let text = &report.text;
    assert!(
        text.contains("// src/small.rs:5\npub const ANSWER: u32 = 42;"),
        "{text}"
    );
    assert!(
        text.contains("// src/small.rs:1-3\npub fn one() -> u32 {"),
        "{text}"
    );
    assert!(!text.contains(":5-5"), "{text}");

    write_file(dir.path(), "src/one_line.rs", "pub fn only() {}\n");
    let whole = detailed(&args(dir.path(), &["src/one_line.rs"], &[], 2_500));
    assert_eq!(whole.text, "// src/one_line.rs:1\npub fn only() {}\n");
    assert_eq!(whole.targets[0].completeness, SectionCompleteness::Full);
}
