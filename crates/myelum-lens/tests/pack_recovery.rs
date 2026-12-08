//! Every `read` expand hint `engram-lens pack` emits must return its whole stated line range
//! under `read`'s own defaults (100 lines, 12,000 bytes), and a target too large for the
//! 1,000,000-token `--budget-tokens` ceiling must be recovered through `read` pages instead.

use engram_lens::{PackArgs, PackFormat, TargetSpec, pack_in_process_detailed};
use std::{
    fs,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

fn pack(root: &Path, target: &str, budget: u32) -> engram_lens::PackReport {
    let args = PackArgs {
        targets: vec![target.parse::<TargetSpec>().unwrap()],
        callers: Vec::new(),
        symbols: Vec::new(),
        call_sites: Vec::new(),
        since: None,
        skeleton: false,
        budget_tokens: budget,
        format: PackFormat::Text,
        root: Some(root.to_path_buf()),
        line_numbers: false,
    };
    pack_in_process_detailed(&args, Instant::now() + Duration::from_secs(60)).unwrap()
}

/// The `engram-lens read ...` command inside a clip marker (`...; expand: <cmd>]`).
fn marker_read_hint(text: &str) -> String {
    let start = text
        .find("expand: engram-lens read ")
        .expect("read hint in marker")
        + 8;
    let end = start + text[start..].find(']').expect("marker end");
    text[start..end].to_owned()
}

fn flag(hint: &str, name: &str) -> usize {
    let mut words = hint.split_whitespace();
    words.find(|w| *w == name).expect(name);
    words
        .next()
        .and_then(|v| v.parse().ok())
        .expect("flag value")
}

/// Runs `hint` from the caller's cwd (outside `root`) and checks it printed every line it names,
/// verbatim and untruncated.
fn assert_hint_returns_its_whole_range(root: &Path, file: &str, hint: &str) {
    let mut words = hint.split_whitespace();
    assert_eq!(words.next(), Some("engram-lens"), "{hint}");
    let args: Vec<&str> = words.map(|w| w.trim_matches('\'')).collect();
    let out = Command::new(env!("CARGO_BIN_EXE_engram-lens"))
        .args(&args)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stderr.is_empty(),
        "{hint}: {stderr}"
    );
    let (from, to) = (flag(hint, "--from"), flag(hint, "--to"));
    let source = fs::read_to_string(root.join(file)).unwrap();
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
fn clip_read_hints_fit_both_read_line_and_byte_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // 300 lines of 200 bytes: 100 of them would print about 20 KB, past read's 12,000 bytes.
    let wide: String = (0..300)
        .map(|i| format!("{i:04} {}\n", "w".repeat(194)))
        .collect();
    fs::write(root.join("wide.md"), &wide).unwrap();
    let report = pack(root, "wide.md", 1475);
    let hint = marker_read_hint(&report.text);
    assert!(flag(&hint, "--to") - flag(&hint, "--from") < 99, "{hint}");
    assert_hint_returns_its_whole_range(root, "wide.md", &hint);

    // A line longer than one default page is read alone with an exact `--max-bytes`.
    let long = format!("short\n{}\ntail\n", "z".repeat(20_000));
    fs::write(root.join("long.md"), long).unwrap();
    let report = pack(root, "long.md", 80);
    let hint = marker_read_hint(&report.text);
    assert!(
        hint.starts_with("engram-lens read ")
            && hint.contains(&root.display().to_string())
            && hint.contains("long.md")
            && hint.ends_with(" --from 2 --to 2 --max-bytes 20004"),
        "{hint}"
    );
    assert_hint_returns_its_whole_range(root, "long.md", &hint);
}

#[test]
fn targets_past_the_budget_ceiling_recover_through_read_pages() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // Over 4.6 MB: more tokens than any `--budget-tokens 1000000` pack can hold.
    let line = "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor\n";
    fs::write(root.join("big.txt"), line.repeat(60_000)).unwrap();
    let report = pack(root, "big.txt", 1000);
    assert_eq!(report.degraded_targets, 1);
    let section = &report.targets[0];
    let hint = section.expand_hint.clone().expect("recovery hint");
    assert!(
        hint.starts_with("engram-lens read ")
            && hint.contains(&root.display().to_string())
            && hint.contains("big.txt")
            && hint.ends_with(" --from 1 --to 100"),
        "{hint}"
    );
    assert!(
        report
            .expand_hints
            .iter()
            .all(|h| !h.contains("--budget-tokens")),
        "{:?}",
        report.expand_hints
    );
    assert!(
        report.text.contains(&format!("expand: {hint}")),
        "{}",
        report.text
    );
    assert_hint_returns_its_whole_range(root, "big.txt", &hint);
    assert_hint_returns_its_whole_range(root, "big.txt", &marker_read_hint(&report.text));
}
