//! Integration tests for `engram-lens pack --line-numbers`: the `N: ` prefix of
//! `engram-lens read` on verbatim and windowed source lines only, byte-stable default output,
//! the `budget_tokens * 4` byte ceiling, and expand hints that keep the flag.

use engram_lens::{
    CallSiteLines, PackArgs, PackFormat, PackReport, SectionCompleteness, TargetSpec,
    pack_in_process_detailed,
};
use std::{
    collections::BTreeSet,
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

#[derive(Clone, Default)]
struct Req<'a> {
    targets: &'a [&'a str],
    callers: &'a [&'a str],
    call_sites: &'a [&'a str],
    since: Option<&'a str>,
    skeleton: bool,
}

fn args(root: &Path, req: &Req<'_>, budget: u32, line_numbers: bool) -> PackArgs {
    PackArgs {
        targets: req
            .targets
            .iter()
            .map(|t| t.parse::<TargetSpec>().unwrap())
            .collect(),
        callers: req.callers.iter().map(PathBuf::from).collect(),
        symbols: Vec::new(),
        call_sites: req
            .call_sites
            .iter()
            .map(|s| s.parse::<CallSiteLines>().unwrap())
            .collect(),
        since: req.since.map(str::to_owned),
        skeleton: req.skeleton,
        budget_tokens: budget,
        format: PackFormat::Text,
        root: Some(root.to_path_buf()),
        line_numbers,
    }
}

fn pack(root: &Path, req: &Req<'_>, budget: u32, line_numbers: bool) -> PackReport {
    pack_in_process_detailed(
        &args(root, req, budget, line_numbers),
        Instant::now() + Duration::from_secs(60),
    )
    .unwrap()
}

/// Splits `N: rest` when `line` carries the exact unpadded prefix.
fn split_number(line: &str) -> Option<(usize, &str)> {
    let (digits, rest) = line.split_once(": ")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((digits.parse().ok()?, rest))
}

/// The packed text with every line-number prefix removed.
fn strip_numbers(text: &str) -> String {
    text.split('\n')
        .map(|line| split_number(line).map_or(line, |(_, rest)| rest))
        .collect::<Vec<_>>()
        .join("\n")
}

/// File named by a `// path:A-B` or `# path:A-B` location header.
fn header_path(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let body = line
        .strip_prefix("// ")
        .or_else(|| line.strip_prefix("# "))?;
    let token = body.split(' ').next()?;
    let (path, range) = token.rsplit_once(':')?;
    (path.starts_with("src/") && range.starts_with(|c: char| c.is_ascii_digit())).then_some(path)
}

/// Checks every numbered line copies exactly that source line of the file named by the nearest
/// header above it, and that no header or fold marker is numbered. Returns the numbers seen.
fn assert_numbers_match_source(root: &Path, text: &str) -> Vec<(String, usize)> {
    let mut current = String::new();
    let mut seen = Vec::new();
    for line in text.lines() {
        if let Some(path) = header_path(line) {
            current = path.to_owned();
            continue;
        }
        let Some((number, rest)) = split_number(line) else {
            continue;
        };
        assert!(header_path(rest).is_none(), "numbered header: {line}");
        assert!(
            !rest.contains("lines folded") && !rest.trim_start().starts_with("// [clipped"),
            "numbered marker: {line}"
        );
        let source = fs::read_to_string(root.join(&current)).unwrap();
        let expected = source
            .lines()
            .nth(number - 1)
            .unwrap_or_else(|| panic!("{current} has no line {number}:\n{text}"));
        assert_eq!(
            rest.trim(),
            expected.trim(),
            "{current}:{number} mismatch in:\n{text}"
        );
        seen.push((current.clone(), number));
    }
    seen
}

fn numbers_of(root: &Path, text: &str) -> BTreeSet<usize> {
    assert_numbers_match_source(root, text)
        .into_iter()
        .map(|(_, n)| n)
        .collect()
}

fn assert_within_budget(report: &PackReport, budget: u32) {
    assert!(
        report.text.len() <= budget as usize * 4,
        "budget {budget}: {} bytes\n{}",
        report.text.len(),
        report.text
    );
}

const ENGINE_RS: &str = "use std::fmt;\n\npub struct Engine {\n    ticks: u64,\n}\n\nimpl Engine {\n    /// Starts the engine.\n    #[inline]\n    pub fn start(&mut self) -> u64 {\n        let first = self.ticks + 1;\n\n        first\n    }\n\n    pub fn stop(&mut self) {\n        self.ticks = 0;\n    }\n}\n";
const JOB_PY: &str = "import os\nimport sys\n\nclass Job:\n    @property\n    def name(self):\n        return \"job\"\n\n    def run(self):\n        return 1\n";
const BOX_TS: &str = "import a from \"a\";\nimport b from \"b\";\n\nexport class Box {\n  open(): number {\n    return 1;\n  }\n\n  shut(): number {\n    return 2;\n  }\n}\n";
const NOTES_TXT: &str = "alpha\n\ngamma\ndelta\n";

fn small_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/engine.rs", ENGINE_RS);
    write_file(dir.path(), "src/job.py", JOB_PY);
    write_file(dir.path(), "src/box.ts", BOX_TS);
    write_file(dir.path(), "src/notes.txt", NOTES_TXT);
    dir
}

#[test]
fn rust_method_target_numbers_only_its_verbatim_lines_inside_the_impl() {
    let dir = small_repo();
    let req = Req {
        targets: &["src/engine.rs:Engine::start"],
        ..Req::default()
    };
    let off = pack(dir.path(), &req, 2500, false);
    assert_eq!(
        off.text,
        "// src/engine.rs:1 /* ... 1 use declaration omitted */\n\n// src/engine.rs:3\npub struct Engine { ticks: u64, }\n\n// src/engine.rs:7\nimpl Engine {\n  // src/engine.rs:8-14\n  /// Starts the engine.\n  #[inline]\n  pub fn start(&mut self) -> u64 {\n      let first = self.ticks + 1;\n\n      first\n  }\n  // src/engine.rs:16\n  pub fn stop(&mut self) { /* ... 3 lines */ }\n}\n",
        "default output must stay byte-for-byte what v1.3.0 printed"
    );
    let on = pack(dir.path(), &req, 2500, true);
    assert_eq!(
        on.text,
        "// src/engine.rs:1 /* ... 1 use declaration omitted */\n\n// src/engine.rs:3\npub struct Engine { ticks: u64, }\n\n// src/engine.rs:7\nimpl Engine {\n  // src/engine.rs:8-14\n8:   /// Starts the engine.\n9:   #[inline]\n10:   pub fn start(&mut self) -> u64 {\n11:       let first = self.ticks + 1;\n12: \n13:       first\n14:   }\n  // src/engine.rs:16\n  pub fn stop(&mut self) { /* ... 3 lines */ }\n}\n"
    );
    assert_eq!(on.targets[0].content, on.text.trim_end_matches('\n'));
    assert_eq!(on.targets[0].emitted_bytes, on.targets[0].content.len());
    assert_eq!(on.emitted_tokens, on.text.len().div_ceil(4));
    assert_eq!(on.targets[0].completeness, off.targets[0].completeness);
    assert_eq!(on.targets[0].omitted_lines, off.targets[0].omitted_lines);
}

#[test]
fn whole_file_python_typescript_and_unsupported_targets_are_numbered_exactly() {
    let dir = small_repo();
    for (target, expected) in [
        ("src/notes.txt", vec![1, 2, 3, 4]),
        ("src/job.py:Job::name", vec![5, 6, 7]),
        ("src/box.ts:Box::open", vec![5, 6, 7]),
        ("src/job.py", (1..=10).collect()),
        ("src/box.ts", (1..=12).collect()),
        ("src/engine.rs", (1..=19).collect()),
    ] {
        let targets = [target];
        let req = Req {
            targets: &targets,
            ..Req::default()
        };
        let on = pack(dir.path(), &req, 2500, true);
        let off = pack(dir.path(), &req, 2500, false);
        let seen: Vec<usize> = assert_numbers_match_source(dir.path(), &on.text)
            .into_iter()
            .map(|(_, n)| n)
            .collect();
        assert_eq!(seen, expected, "{target}:\n{}", on.text);
        assert_eq!(strip_numbers(&on.text), off.text, "{target}");
        assert!(
            off.text.lines().all(|l| split_number(l).is_none()),
            "{target}:\n{}",
            off.text
        );
    }
    let req = Req {
        targets: &["src/notes.txt"],
        ..Req::default()
    };
    assert_eq!(
        pack(dir.path(), &req, 2500, true).text,
        "// src/notes.txt:1-4\n1: alpha\n2: \n3: gamma\n4: delta\n"
    );
}

#[test]
fn crlf_sources_keep_their_terminators_behind_the_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        dir.path(),
        "src/crlf.rs",
        "pub fn a() -> u8 {\r\n\r\n    1\r\n}\r\n",
    );
    let req = Req {
        targets: &["src/crlf.rs"],
        ..Req::default()
    };
    assert_eq!(
        pack(dir.path(), &req, 2500, true).text,
        "// src/crlf.rs:1-4\n1: pub fn a() -> u8 {\r\n2: \r\n3:     1\r\n4: }\r\n"
    );
    let symbol = Req {
        targets: &["src/crlf.rs:a"],
        ..Req::default()
    };
    let on = pack(dir.path(), &symbol, 2500, true);
    assert_eq!(
        numbers_of(dir.path(), &on.text),
        (1..=4).collect(),
        "{:?}",
        on.text
    );
    assert_eq!(
        on.text.len(),
        pack(dir.path(), &symbol, 2500, false).text.len() + 4 * 3
    );
}

/// A legal Unix path holding a newline, so every location header naming it spans two lines.
#[cfg(unix)]
const SPLIT_RS: &str = "src/two\nlines.rs";

/// Numbers in `text` in order, each checked against `source`; no header line may carry one.
#[cfg(unix)]
fn split_path_numbers(source: &str, text: &str) -> Vec<usize> {
    text.lines()
        .filter_map(|line| {
            let (number, rest) = split_number(line)?;
            assert!(!is_split_header(rest), "numbered header: {text}");
            let expected = source.lines().nth(number - 1).map(str::trim);
            assert_eq!(Some(rest.trim()), expected, "line {number} in:\n{text}");
            Some(number)
        })
        .collect()
}

/// Either line of a two-line location header naming a `src/two\nlines.*` file.
#[cfg(unix)]
fn is_split_header(line: &str) -> bool {
    let line = line.trim_start();
    line.ends_with(" src/two") || line.starts_with("lines.")
}

#[cfg(unix)]
#[test]
fn a_path_holding_a_newline_numbers_source_lines_under_its_whole_header() {
    let dir = tempfile::tempdir().unwrap();
    let source = rust_long();
    write_file(dir.path(), SPLIT_RS, &source);
    let whole = Req {
        targets: &[SPLIT_RS],
        ..Req::default()
    };
    let symbol = Req {
        targets: &["src/two\nlines.rs:long_rust"],
        ..Req::default()
    };
    let window = Req {
        callers: &[SPLIT_RS],
        call_sites: &["src/two\nlines.rs:20"],
        ..Req::default()
    };
    for (req, header_end) in [(&whole, "1-42"), (&symbol, "1-42"), (&window, "1-42")] {
        let off = pack(dir.path(), req, 2500, false).text;
        let on = pack(dir.path(), req, 2500, true).text;
        let header = format!("// {SPLIT_RS}:{header_end}\n1: pub fn long_rust(");
        assert!(on.starts_with(&header), "{on}");
        assert_eq!(strip_numbers(&on), off, "only prefixes may differ");
        let numbers = split_path_numbers(&source, &on);
        assert!(numbers.contains(&1) && numbers.contains(&20), "{on}");
        let shown = off.lines().filter(|l| l.contains("let step_")).count();
        assert!(numbers.len() > shown, "{on}");
    }
    let on = pack(dir.path(), &whole, 2500, true).text;
    assert_eq!(
        split_path_numbers(&source, &on),
        (1..=42).collect::<Vec<_>>()
    );
}

#[cfg(unix)]
#[test]
fn clipping_under_a_two_line_header_keeps_it_whole_and_counts_only_source_lines() {
    let dir = tempfile::tempdir().unwrap();
    let source = rust_long();
    write_file(dir.path(), SPLIT_RS, &source);
    let req = Req {
        targets: &["src/two\nlines.rs:long_rust"],
        ..Req::default()
    };
    let header = format!("// {SPLIT_RS}:1-42\n");
    let (mut deepest, mut counted, mut expanded, mut empty_body) = (0, 0, 0, 0);
    for budget in 1..=420u32 {
        let on = pack(dir.path(), &req, budget, true);
        assert_within_budget(&on, budget);
        let content = &on.targets[0].content;
        if content.is_empty() || !content.contains("// [clipped") {
            continue;
        }
        let rest = content
            .strip_prefix(&header)
            .unwrap_or_else(|| panic!("budget {budget} broke the header:\n{content}"));
        let (body, marker) = match rest.split_once("// [clipped") {
            Some((body, marker)) => (body, marker),
            None => panic!("budget {budget}: {content}"),
        };
        // Everything between the header and the marker is numbered source, from line 1 on.
        let numbers = split_path_numbers(&source, body);
        let kept = numbers.len();
        assert_eq!(numbers, (1..=kept).collect::<Vec<_>>(), "{content}");
        assert_eq!(body.lines().count(), kept, "{content}");
        if marker.contains("kept ") {
            assert!(
                marker.contains(&format!("kept {kept}/42 lines")),
                "budget {budget}: {content}"
            );
            counted += 1;
        }
        if marker.contains("expand: ") {
            assert!(
                marker.contains(&format!("--from {} --to 42", kept + 1)),
                "budget {budget}: {content}"
            );
            expanded += 1;
        }
        empty_body += usize::from(kept == 0);
        deepest = deepest.max(kept);
    }
    assert!(
        deepest > 20 && counted > 0,
        "{deepest} {counted} {expanded}"
    );
    assert!(empty_body > 0, "the header-only floor was never reached");

    // INV-LENS-2: even without `--line-numbers`, a multi-line header is never split and its
    // continuation line is never miscounted as a body line. At budget=15 (60 bytes) the whole
    // 2-line header + clip marker + footer cannot fit, so the block is omitted instead of split.
    for (budget, expected) in [
        (15, "// [truncated; budget_tokens=15]\n"),
        (
            20,
            "// src/two\nlines.rs:1-42\n// [clipped]\n\n// [truncated; budget_tokens=20]\n",
        ),
        (
            32,
            "// src/two\nlines.rs:1-42\npub fn long_rust(seed: u64) -> u64 {\n// [clipped: kept 1/42 lines]\n\n// [truncated; budget_tokens=32]\n",
        ),
    ] {
        assert_eq!(pack(dir.path(), &req, budget, false).text, expected);
    }
}

#[cfg(unix)]
#[test]
fn clipped_containers_never_end_inside_or_right_after_a_nested_two_line_header() {
    // `a` and `b` are targeted; the other eight methods fold to signatures after them.
    let methods = |open: &str, line: &str, close: &str| -> String {
        ["a", "b", "c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8"]
            .map(|name| {
                let body: String = (1..=16)
                    .map(|n| line.replace("NAME", name).replace('N', &n.to_string()))
                    .collect();
                format!("{}{body}{close}", open.replace("NAME", name))
            })
            .join("\n")
    };
    let rust = format!(
        "pub struct W;\n\nimpl W {{\n{}}}\n",
        methods(
            "    pub fn NAME(&self) {\n",
            "        let NAME_N = N;\n",
            "    }\n"
        )
    );
    let python = format!(
        "class W:\n{}",
        methods("    def NAME(self):\n", "        NAME_N = N\n", "")
    );
    let ts = format!(
        "export class W {{\n{}}}\n",
        methods("  NAME(): void {\n", "    const NAME_N = N;\n", "  }\n")
    );
    for (ext, source) in [("rs", rust), ("py", python), ("ts", ts)] {
        let dir = tempfile::tempdir().unwrap();
        let path = format!("src/two\nlines.{ext}");
        write_file(dir.path(), &path, &source);
        let (a, b) = (format!("{path}:W::a"), format!("{path}:W::b"));
        let targets = [a.as_str(), b.as_str()];
        let req = Req {
            targets: &targets,
            ..Req::default()
        };
        let full = pack(dir.path(), &req, 5000, true).text;
        assert_eq!(
            strip_numbers(&full),
            pack(dir.path(), &req, 5000, false).text
        );
        assert!(full.matches("src/two\n").count() >= 3, "{full}");
        split_path_numbers(&source, &full);

        let mut past_second_header = 0;
        for budget in 1..=(full.len() / 4) as u32 {
            let on = pack(dir.path(), &req, budget, true);
            assert_within_budget(&on, budget);
            let content = &on.targets[0].content;
            split_path_numbers(&source, content);
            for (idx, _) in content.match_indices("[clipped") {
                let kept: Vec<&str> = content[..idx].lines().collect();
                // The last kept line, just above the marker line.
                let last = kept.iter().rev().nth(1).copied().unwrap_or("");
                let header_only = kept.len() == 3;
                assert!(
                    header_only || !is_split_header(last),
                    "{ext} budget {budget} ends on a header:\n{content}"
                );
                past_second_header += usize::from(content[..idx].contains("b_1 "));
            }
        }
        assert!(
            past_second_header > 0,
            "{ext}: sweep never clipped past the second header:\n{full}"
        );
    }
}

#[cfg(unix)]
#[test]
fn source_text_spelling_a_nested_header_never_moves_a_cut_into_a_string() {
    // The first string spells `// <this very path>` right before its closing quotes.
    let mut source = String::from(
        "def target():\n    first = \"\"\"\n    // src/two\nlines.py\"\"\"\n    second = \"\"\"\n",
    );
    for n in 1..=12 {
        let _ = writeln!(source, "    prose line {n} of the second string");
    }
    source.push_str("    \"\"\"\n");
    for n in 1..=30 {
        let _ = writeln!(source, "    value_{n} = {n}");
    }
    let total = source.lines().count();
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/two\nlines.py", &source);
    let req = Req {
        targets: &["src/two\nlines.py:target"],
        ..Req::default()
    };
    let full = pack(dir.path(), &req, 5000, true).text;
    let header = format!("// src/two\nlines.py:1-{total}\n");
    assert!(full.starts_with(&header), "{full}");

    let (mut between_strings, mut past_second) = (0, 0);
    for budget in 1..=(full.len() / 4) as u32 {
        let on = pack(dir.path(), &req, budget, true);
        assert_within_budget(&on, budget);
        let Some((kept, _)) = on.targets[0].content.split_once("# [clipped") else {
            continue;
        };
        assert!(full.starts_with(kept), "budget {budget}:\n{kept}");
        let quotes = kept.matches("\"\"\"").count();
        assert!(
            quotes % 2 == 0,
            "budget {budget} cut inside a string:\n{kept}"
        );
        between_strings += usize::from(quotes == 2);
        past_second += usize::from(kept.contains("value_1 = 1"));
    }
    assert!(
        between_strings > 0 && past_second > 0,
        "between {between_strings}, past {past_second}:\n{full}"
    );
}

#[cfg(unix)]
#[test]
fn clipping_keeps_every_carriage_return_of_a_crlf_path_and_source() {
    let path = "src/two\r\nlines.rs";
    for source in [rust_long(), rust_long().replace('\n', "\r\n")] {
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), path, &source);
        let req = Req {
            targets: &["src/two\r\nlines.rs:long_rust"],
            ..Req::default()
        };
        let full = pack(dir.path(), &req, 5000, true).text;
        let header = format!("// {path}:1-42\n");
        assert!(full.starts_with(&header), "{full:?}");
        assert_eq!(
            full.matches('\r').count(),
            source.matches('\r').count().min(41) + 1,
            "{full:?}"
        );

        let (mut deepest, mut counted) = (0, 0);
        for budget in 1..=(full.len() / 4) as u32 {
            let on = pack(dir.path(), &req, budget, true);
            assert_within_budget(&on, budget);
            let content = &on.targets[0].content;
            let Some((kept, marker)) = content.split_once("// [clipped") else {
                continue;
            };
            // What is kept is byte for byte the start of the unclipped pack.
            assert!(full.starts_with(kept), "budget {budget}: {kept:?}");
            assert!(kept.starts_with(&header), "budget {budget}: {kept:?}");
            let lines = kept.matches('\n').count() - header.matches('\n').count();
            if marker.contains("kept ") {
                assert!(
                    marker.contains(&format!("kept {lines}/42 lines")),
                    "budget {budget}: {content:?}"
                );
                counted += 1;
            }
            deepest = deepest.max(lines);
        }
        assert!(deepest > 20 && counted > 0, "{deepest} {counted}");
    }
}

#[test]
fn numbered_clips_of_crlf_sources_never_end_on_a_backslash_continued_line() {
    let mut source = String::from("def target():\r\n    first = 1\r\n    text = \"alpha \\\r\n");
    for n in 1..=12 {
        let _ = write!(source, "continued part {n} of one string \\\r\n");
    }
    source.push_str("omega\"\r\n");
    for n in 1..=30 {
        let _ = write!(source, "    value_{n} = {n}\r\n");
    }
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/cont.py", &source);
    let req = Req {
        targets: &["src/cont.py:target"],
        ..Req::default()
    };
    let full = pack(dir.path(), &req, 5000, true).text;
    let (mut before_string, mut past_string) = (0, 0);
    for budget in 1..=(full.len() / 4) as u32 {
        let on = pack(dir.path(), &req, budget, true);
        assert_within_budget(&on, budget);
        let Some((kept, _)) = on.targets[0].content.split_once("# [clipped") else {
            continue;
        };
        assert!(full.starts_with(kept), "budget {budget}: {kept:?}");
        assert!(
            !kept.ends_with("\\\r\n"),
            "budget {budget} cut inside a continued string:\n{kept}"
        );
        before_string += usize::from(kept.ends_with("first = 1\r\n"));
        past_string += usize::from(kept.contains("value_1 = 1"));
    }
    assert!(
        before_string > 0 && past_string > 0,
        "before {before_string}, past {past_string}:\n{full}"
    );
}

#[test]
fn fallback_blocks_number_source_lines_but_not_the_more_lines_marker() {
    let dir = tempfile::tempdir().unwrap();
    let mut src = String::new();
    for i in 1..=30 {
        let _ = writeln!(src, "setting_{i} = {i}");
    }
    write_file(dir.path(), "src/app.conf", &src);
    let req = Req {
        callers: &["src/app.conf"],
        ..Req::default()
    };
    let on = pack(dir.path(), &req, 2500, true);
    let seen = numbers_of(dir.path(), &on.text);
    assert_eq!(seen, (1..=24).collect::<BTreeSet<_>>(), "{}", on.text);
    assert!(
        on.text.contains("\n// /* ... 6 more lines */"),
        "{}",
        on.text
    );
    assert_eq!(
        strip_numbers(&on.text),
        pack(dir.path(), &req, 2500, false).text
    );
}

/// A 40-statement function whose line `N` (2..=41) reads `step_N`.
fn long_function(head: &str, line: impl Fn(usize) -> String, tail: &str) -> String {
    let mut src = format!("{head}\n");
    for n in 2..=41 {
        let _ = writeln!(src, "{}", line(n));
    }
    src.push_str(tail);
    src
}

fn rust_long() -> String {
    long_function(
        "pub fn long_rust(seed: u64) -> u64 {",
        |n| format!("    let step_{n} = seed + {n};"),
        "}\n",
    )
}

fn python_long() -> String {
    long_function(
        "def long_python(seed):",
        |n| format!("    step_{n} = seed + {n}"),
        "",
    )
}

fn ts_long() -> String {
    long_function(
        "export function longTs(seed: number): number {",
        |n| format!("  const step{n} = seed + {n};"),
        "}\n",
    )
}

#[test]
fn caller_windows_keep_source_numbers_on_both_sides_of_folded_gaps() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/long.rs", &rust_long());
    write_file(dir.path(), "src/long.py", &python_long());
    write_file(dir.path(), "src/long.ts", &ts_long());
    for (path, marker, closes) in [
        ("src/long.rs", "/* ... 7 lines folded */", Some(42)),
        ("src/long.py", "# ... 7 lines folded", None),
        ("src/long.ts", "/* ... 7 lines folded */", Some(42)),
    ] {
        let site = format!("{path}:11,30");
        let callers = [path];
        let sites = [site.as_str()];
        let req = Req {
            callers: &callers,
            call_sites: &sites,
            ..Req::default()
        };
        let on = pack(dir.path(), &req, 2500, true);
        let mut expected: BTreeSet<usize> = (9..=13).chain(28..=32).collect();
        expected.insert(1);
        expected.extend(closes);
        assert_eq!(numbers_of(dir.path(), &on.text), expected, "{}", on.text);
        assert!(
            on.text.lines().any(|l| l.trim_start() == marker),
            "{path}:\n{}",
            on.text
        );
        assert_eq!(
            strip_numbers(&on.text),
            pack(dir.path(), &req, 2500, false).text,
            "{path}"
        );
    }
}

#[test]
fn module_level_statement_windows_are_numbered() {
    let dir = tempfile::tempdir().unwrap();
    let mut src = String::new();
    for i in 1..=20 {
        let _ = writeln!(src, "register(handler_{i})");
    }
    src.push_str("\ndef helper():\n    return 1\n");
    write_file(dir.path(), "src/wire.py", &src);
    let req = Req {
        callers: &["src/wire.py"],
        call_sites: &["src/wire.py:10"],
        ..Req::default()
    };
    let on = pack(dir.path(), &req, 2500, true);
    assert_eq!(
        numbers_of(dir.path(), &on.text),
        (8..=12).collect(),
        "{}",
        on.text
    );
    assert!(on.text.contains("# ... 7 lines folded"), "{}", on.text);
    assert!(on.text.contains("# ... 8 lines folded"), "{}", on.text);
    assert_eq!(
        strip_numbers(&on.text),
        pack(dir.path(), &req, 2500, false).text
    );
}

fn git(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["-c", "user.name=admin", "-c", "user.email=admin@localhost"])
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?}");
}

#[test]
fn since_targets_number_changed_functions_in_full_and_windowed() {
    let dir = tempfile::tempdir().unwrap();
    let untouched = "    let unused = 1;\n".repeat(8);
    let base = format!("{}\npub fn untouched() {{\n{untouched}}}\n", rust_long());
    write_file(dir.path(), "src/long.rs", &base);
    git(dir.path(), &["init", "-q", "-b", "main"]);
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-q", "-m", "seed"]);
    let changed = base.replace("let step_22 = seed + 22;", "let step_22 = seed + 2200;");
    write_file(dir.path(), "src/long.rs", &changed);
    let req = Req {
        targets: &["src/long.rs"],
        since: Some("HEAD"),
        ..Req::default()
    };

    let full = pack(dir.path(), &req, 2500, true);
    assert_eq!(
        numbers_of(dir.path(), &full.text),
        (1..=42).collect(),
        "{}",
        full.text
    );

    let windowed = pack(dir.path(), &req, 120, true);
    assert_within_budget(&windowed, 120);
    let expected: BTreeSet<usize> = [1, 20, 21, 22, 23, 24, 42].into();
    assert_eq!(
        numbers_of(dir.path(), &windowed.text),
        expected,
        "{}",
        windowed.text
    );
    assert!(
        windowed.text.contains("/* ... 18 lines folded */"),
        "{}",
        windowed.text
    );
    assert!(
        windowed.text.contains("/* ... 17 lines folded */"),
        "{}",
        windowed.text
    );
}

fn padded(mut lines: Vec<String>, until: usize, pad: impl Fn(usize) -> String) -> String {
    while lines.len() < until {
        lines.push(pad(lines.len() + 1));
    }
    lines.join("\n")
}

#[test]
fn clipped_numbered_targets_cut_on_syntax_clean_lines_within_budget() {
    let dir = tempfile::tempdir().unwrap();
    let owned = |lines: &[&str]| lines.iter().map(|l| (*l).to_owned()).collect::<Vec<_>>();
    let rust = padded(
        owned(&[
            "pub fn big(input: u64) -> u64 {",
            "    let mut total = input;",
            "    let banner = \"first",
            "second line of literal /* ",
            "third line of literal",
            "\";",
            "    /* block comment opens",
            "       still a comment",
            "       more comment",
            "    */",
            "    #[cfg(any(",
            "        unix,",
            "        windows,",
            "    ))]",
            "    let platform = 1;",
        ]),
        40,
        |n| format!("    total += {n};"),
    ) + "\n    total\n}\n";
    let ts = padded(
        owned(&[
            "export function big(input: number): number {",
            "  let total = input;",
            "  const banner = `first",
            "second line of template /*",
            "third line of template",
            "`;",
            "  /* block comment opens",
            "     still a comment",
            "     more comment",
            "  */",
        ]),
        40,
        |n| format!("  total += {n};"),
    ) + "\n  return total;\n}\n";
    let py = padded(
        owned(&[
            "def big(value):",
            "    total = value",
            "    banner = \"\"\"first",
            "second line of docstring",
            "# not a comment",
            "\"\"\"",
            "    # trailing comment line",
            "    # another comment line",
        ]),
        40,
        |n| format!("    total += {n}"),
    ) + "\n    return total\n";
    for (path, src, unsafe_ends) in [
        (
            "src/big.rs",
            rust,
            vec![3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14],
        ),
        ("src/big.ts", ts, vec![3, 4, 5, 7, 8, 9, 10]),
        ("src/big.py", py, vec![3, 4, 5, 7, 8]),
    ] {
        write_file(dir.path(), path, &src);
        let target = format!("{path}:big");
        let targets = [target.as_str()];
        let req = Req {
            targets: &targets,
            ..Req::default()
        };
        let mut ends = BTreeSet::new();
        for budget in 1..=260 {
            let on = pack(dir.path(), &req, budget, true);
            assert_within_budget(&on, budget);
            let Some((body, _)) = on.text.split_once("[clipped") else {
                continue;
            };
            let kept: Vec<usize> = assert_numbers_match_source(dir.path(), body)
                .into_iter()
                .map(|(_, n)| n)
                .collect();
            assert_eq!(
                kept,
                (1..=kept.len()).collect::<Vec<_>>(),
                "{path} {budget}:\n{}",
                on.text
            );
            if let Some(&last) = kept.last() {
                assert!(
                    !unsafe_ends.contains(&last),
                    "{path} budget {budget} cut after line {last}:\n{}",
                    on.text
                );
                ends.insert(last);
            }
        }
        assert!(
            ends.contains(&2) && ends.iter().any(|&n| n > 15),
            "{path}: sweep never exercised cuts around the constructs: {ends:?}"
        );
    }
}

/// 10,000 blank lines, then 24 five-line functions: `f_i` starts on line `10_001 + 5 * i`.
fn five_digit_lines() -> String {
    let mut src = "\n".repeat(10_000);
    for i in 0..24 {
        let _ = writeln!(
            src,
            "pub fn f_{i}(x: u64) -> u64 {{\n    let y = x + {i};\n    y\n}}\n"
        );
    }
    src
}

#[test]
fn five_digit_numbers_never_break_the_byte_ceiling_even_at_tiny_budgets() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/huge.rs", &five_digit_lines());
    let mut caller = five_digit_lines();
    caller.push_str("pub fn tail_user() -> u64 {\n    f_23(1)\n}\n");
    write_file(dir.path(), "src/user.rs", &caller);
    let requests = [
        Req {
            targets: &["src/huge.rs:f_23"],
            ..Req::default()
        },
        Req {
            targets: &["src/huge.rs"],
            ..Req::default()
        },
        Req {
            targets: &["src/huge.rs:f_23"],
            callers: &["src/user.rs"],
            call_sites: &["src/user.rs:10122"],
            ..Req::default()
        },
    ];
    for req in &requests {
        for budget in (1..=64).chain([100, 200, 700]) {
            let on = pack(dir.path(), req, budget, true);
            assert_within_budget(&on, budget);
            assert_numbers_match_source(dir.path(), &on.text);
        }
    }
    let on = pack(dir.path(), &requests[0], 400_000, true);
    assert!(
        on.text.contains("\n10117:     let y = x + 23;\n"),
        "{}",
        &on.text[on.text.len().saturating_sub(300)..]
    );
}

fn twelve_functions() -> String {
    let mut src = String::new();
    for i in 0..12 {
        let _ = write!(
            src,
            "pub fn f_{i:02}(input: usize) -> usize {{\n    let a = input.wrapping_mul(3);\n    let b = a.wrapping_add(7);\n    let c = b ^ 0x55;\n    let d = c.rotate_left(3);\n    let e = d.wrapping_sub(1);\n    e\n}}\n\n"
        );
    }
    src
}

#[test]
fn the_ladder_folds_rather_than_clips_when_only_the_prefixes_overflow() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/a.rs", &twelve_functions());
    write_file(dir.path(), "src/b.rs", &twelve_functions());
    for targets in [&["src/a.rs"][..], &["src/a.rs", "src/b.rs"][..]] {
        let req = Req {
            targets,
            ..Req::default()
        };
        let off = pack(dir.path(), &req, 100_000, false);
        let budget = u32::try_from(off.text.len().div_ceil(4) + 2).unwrap();
        let exact = pack(dir.path(), &req, budget, false);
        assert_eq!(exact.text, off.text, "unnumbered output fits whole");
        let on = pack(dir.path(), &req, budget, true);
        assert_within_budget(&on, budget);
        assert!(on.text.contains("lines folded */"), "{}", on.text);
        assert!(!on.text.contains("[clipped"), "{}", on.text);
        assert!(!on.text.contains("[truncated"), "{}", on.text);
        for section in &on.targets {
            assert_eq!(section.completeness, SectionCompleteness::Folded);
            assert!(section.content.contains("pub fn f_11("), "{}", on.text);
        }
        assert_numbers_match_source(dir.path(), &on.text);
    }
}

/// Runs an `engram-lens ...` hint whose arguments need no shell quoting beyond single quotes.
fn run_hint(hint: &str) -> String {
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

#[test]
fn pack_hints_keep_the_flag_read_hints_do_not_need_it() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/long.rs", &rust_long());
    write_file(dir.path(), "src/user.rs", &twelve_functions());
    let req = Req {
        targets: &["src/long.rs:long_rust"],
        callers: &["src/user.rs"],
        call_sites: &["src/user.rs:3"],
        ..Req::default()
    };
    let on = pack(dir.path(), &req, 150, true);
    assert_within_budget(&on, 150);
    assert!(!on.expand_hints.is_empty(), "{}", on.text);
    let section_hints = on
        .targets
        .iter()
        .chain(&on.callers)
        .filter_map(|s| s.expand_hint.clone());
    let mut pack_hints = 0;
    for hint in on.expand_hints.iter().cloned().chain(section_hints) {
        if hint.starts_with("engram-lens pack ") {
            pack_hints += 1;
            assert!(hint.ends_with(" --line-numbers"), "{hint}");
            let restored = run_hint(&hint);
            assert!(!restored.contains("[truncated"), "{hint}:\n{restored}");
            assert!(!assert_numbers_match_source(dir.path(), &restored).is_empty());
        } else {
            assert!(hint.starts_with("engram-lens read "), "{hint}");
            assert!(!hint.contains("--line-numbers"), "{hint}");
        }
    }
    assert!(pack_hints >= 2, "{:?}", on.expand_hints);
    let off = pack(dir.path(), &req, 150, false);
    assert!(
        off.expand_hints
            .iter()
            .all(|h| !h.contains("--line-numbers")),
        "{:?}",
        off.expand_hints
    );
}

#[test]
fn whole_file_hints_budget_for_the_prefixes_of_many_short_lines() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "src/dense.py", &"x = 1\n".repeat(3000));
    let req = Req {
        targets: &["src/dense.py"],
        ..Req::default()
    };
    let on = pack(dir.path(), &req, 100, true);
    assert_within_budget(&on, 100);
    let hint = on.targets[0].expand_hint.clone().unwrap();
    assert!(hint.starts_with("engram-lens pack "), "{hint}");
    let restored = run_hint(&hint);
    assert!(!restored.contains("[truncated"), "{hint}");
    assert_eq!(
        numbers_of(dir.path(), &restored),
        (1..=3000).collect(),
        "{hint}"
    );
}

#[test]
fn skeletons_stay_unnumbered_and_json_keeps_its_shape() {
    let dir = small_repo();
    let req = Req {
        targets: &["src/engine.rs", "src/notes.txt"],
        skeleton: true,
        ..Req::default()
    };
    assert_eq!(
        pack(dir.path(), &req, 2500, true).text,
        pack(dir.path(), &req, 2500, false).text
    );

    let run = |extra: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_engram-lens"))
            .args(["pack", "--root", dir.path().to_str().unwrap()])
            .args(["--target", "src/notes.txt", "--format", "json"])
            .args(extra)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let (off, on) = (run(&[]), run(&["--line-numbers"]));
    let keys = |json: &str| -> Vec<String> {
        json.lines()
            .filter_map(|l| l.trim_start().split_once("\": ").map(|(k, _)| k.to_owned()))
            .collect()
    };
    assert_eq!(keys(&off), keys(&on));
    assert!(
        on.contains("// src/notes.txt:1-4\\n1: alpha\\n2: \\n3: gamma"),
        "{on}"
    );
}
