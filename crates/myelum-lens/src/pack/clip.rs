//! Syntax-clean line-boundary clipping of oversized target blocks for `engram-lens pack`.
//!
//! A clipped block never ends on a dangling attribute, decorator, comment or blank line, and
//! always closes with an explicit marker. The marker carries kept vs total line provenance and
//! an exact `read` command for the rest when it fits; otherwise it degrades to a shorter form.

use super::fold::PackedBlock;
use super::hint::read_hint;
use super::sig::line_range;

/// An oversized block cut to fit, with the number of its source lines no longer shown.
pub(crate) struct Clipped {
    pub text: String,
    pub lost_lines: usize,
}

/// Where a clipped block came from, for the marker's provenance and expand command.
struct Provenance<'a> {
    path: &'a str,
    first_line: usize,
    last_line: usize,
    /// Body lines map one to one onto `first_line..=last_line`.
    verbatim: bool,
}

#[derive(Clone, Copy)]
enum Tier {
    /// `[clipped: kept K/T lines of path:A-B; expand: <read command>]`
    Full,
    /// `[clipped: kept K/T lines]`
    Counts,
    /// `[clipped]`
    Bare,
}

/// Cuts `block` on a line boundary to at most `avail` bytes (marker included).
///
/// Returns an empty text when not even the location header and the shortest marker fit.
pub(crate) fn clip_block(block: &PackedBlock, avail: usize, language: &str, path: &str) -> Clipped {
    if block.text.len() <= avail {
        return Clipped {
            text: block.text.clone(),
            lost_lines: 0,
        };
    }
    let dropped = Clipped {
        text: String::new(),
        lost_lines: block.source_lines(),
    };
    let lines: Vec<&str> = block.text.lines().collect();
    let total = lines.len();
    if total <= 1 || avail == 0 {
        return dropped;
    }
    let body_total = total - 1;
    let prov = (block.first_line > 0).then(|| Provenance {
        path,
        first_line: block.first_line,
        last_line: block.last_line,
        verbatim: block.verbatim && block.source_lines() == body_total,
    });
    let cp = if language == "python" { "#" } else { "//" };
    let mut prefix_len = Vec::with_capacity(total);
    let mut acc = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        acc = acc
            .saturating_add(line.len())
            .saturating_add(usize::from(idx > 0));
        prefix_len.push(acc);
    }
    let tiers: &[Tier] = if prov.is_some() {
        &[Tier::Full, Tier::Counts, Tier::Bare]
    } else {
        &[Tier::Counts, Tier::Bare]
    };
    // Each tier keeps the longest syntax-clean prefix its marker leaves room for. The most
    // informative tier wins unless it keeps no body line while a shorter marker would.
    let fits: Vec<(Tier, usize)> = tiers
        .iter()
        .filter_map(|&tier| {
            let k = longest_prefix(tier, cp, &prefix_len, avail, body_total, prov.as_ref())?;
            Some((tier, trim_dangling(&lines[..k], language)))
        })
        .collect();
    let Some(&(tier, cut)) = fits
        .iter()
        .find(|(_, cut)| *cut >= 2)
        .or_else(|| fits.first())
    else {
        return dropped;
    };
    let kept = cut - 1;
    let mut text = lines[..cut].join("\n");
    text.push('\n');
    text.push_str(&marker_text(tier, cp, kept, body_total, prov.as_ref()));
    let lost_lines = match &prov {
        Some(p) if p.verbatim => block.source_lines().saturating_sub(kept),
        _ => block
            .hidden_lines
            .saturating_add(total - cut)
            .min(block.source_lines().max(total - cut)),
    };
    Clipped { text, lost_lines }
}

/// Largest line count `k` (header included, at least one line dropped) whose prefix plus a
/// `tier` marker fits in `avail`. Both grow with `k`, so the first miss ends the scan.
fn longest_prefix(
    tier: Tier,
    cp: &str,
    prefix_len: &[usize],
    avail: usize,
    body_total: usize,
    prov: Option<&Provenance<'_>>,
) -> Option<usize> {
    let mut best = None;
    for k in 1..prefix_len.len() {
        let marker = marker_text(tier, cp, k - 1, body_total, prov);
        if prefix_len[k - 1]
            .saturating_add(1)
            .saturating_add(marker.len())
            > avail
        {
            break;
        }
        best = Some(k);
    }
    best
}

fn marker_text(
    tier: Tier,
    cp: &str,
    kept: usize,
    body_total: usize,
    prov: Option<&Provenance<'_>>,
) -> String {
    match (tier, prov) {
        (Tier::Full, Some(p)) => {
            let range = line_range(p.first_line, p.last_line);
            let (unit, total, from) = if p.verbatim {
                let span = p.last_line - p.first_line + 1;
                ("lines", span, p.first_line + kept)
            } else {
                ("rendered lines", body_total, p.first_line)
            };
            let read = read_hint(p.path, from, p.last_line);
            format!(
                "{cp} [clipped: kept {kept}/{total} {unit} of {}:{range}; expand: {read}]",
                p.path
            )
        }
        (Tier::Full | Tier::Counts, _) => {
            let total = prov
                .filter(|p| p.verbatim)
                .map_or(body_total, |p| p.last_line - p.first_line + 1);
            format!("{cp} [clipped: kept {kept}/{total} lines]")
        }
        (Tier::Bare, _) => format!("{cp} [clipped]"),
    }
}

/// Number of leading `lines` to keep once trailing attributes, decorators, comments and blank
/// lines (which would dangle without the item they belong to) are dropped. Never below 1, so a
/// header that fits is always kept. Tracks string literals and block comments across lines so
/// quoted brackets or unstarred block-comment interiors never break an attribute or comment run.
fn trim_dangling(lines: &[&str], language: &str) -> usize {
    let mut run_start: Option<usize> = None;
    let mut attr_depth = 0isize;
    let mut block_comment_depth = 0usize;
    let has_c_comments = matches!(
        language,
        "rust" | "typescript" | "tsx" | "javascript" | "jsx"
    );
    let nested_c_comments = language == "rust";
    for (idx, line) in lines.iter().enumerate().skip(1) {
        let text = line.trim();
        if block_comment_depth > 0 {
            let (next_depth, trailing_code) =
                scan_block_comment_line(text, block_comment_depth, nested_c_comments);
            block_comment_depth = next_depth;
            if trailing_code {
                run_start = None;
                attr_depth = 0;
            }
            continue;
        }
        if attr_depth > 0 {
            attr_depth = (attr_depth + lexical_bracket_delta(text, language)).max(0);
            continue;
        }
        if text.is_empty() {
            run_start.get_or_insert(idx);
            continue;
        }
        if is_attribute(text, language) {
            run_start.get_or_insert(idx);
            attr_depth = lexical_bracket_delta(text, language).max(0);
            continue;
        }
        if language == "python" && text.starts_with('#') {
            run_start.get_or_insert(idx);
            continue;
        }
        if has_c_comments && text.starts_with("//") {
            run_start.get_or_insert(idx);
            continue;
        }
        if has_c_comments && text.starts_with("/*") {
            run_start.get_or_insert(idx);
            let (next_depth, trailing_code) = scan_block_comment_line(text, 0, nested_c_comments);
            block_comment_depth = next_depth;
            if trailing_code {
                run_start = None;
            }
            continue;
        }
        run_start = None;
    }
    run_start.unwrap_or(lines.len()).max(1)
}

fn is_attribute(text: &str, language: &str) -> bool {
    match language {
        "rust" => text.starts_with("#[") || text.starts_with("#!["),
        "python" | "typescript" | "tsx" | "javascript" | "jsx" => text.starts_with('@'),
        _ => false,
    }
}

/// Advance C/Rust `/* ... */` block-comment state across one trimmed line and report whether
/// non-comment code appears after the closing `*/` on the same line.
fn scan_block_comment_line(text: &str, mut depth: usize, nested: bool) -> (usize, bool) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut trailing_code = false;
    while i < bytes.len() {
        if depth == 0 {
            if bytes[i].is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if bytes.get(i..i + 2) == Some(b"//") {
                break;
            }
            if bytes.get(i..i + 2) == Some(b"/*") {
                depth = 1;
                i += 2;
                continue;
            }
            trailing_code = true;
            break;
        }
        if nested && bytes.get(i..i + 2) == Some(b"/*") {
            depth += 1;
            i += 2;
        } else if bytes.get(i..i + 2) == Some(b"*/") {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    (depth, trailing_code)
}

/// Net bracket depth delta on a single attribute/decorator line, ignoring brackets inside
/// string/char literals and trailing line comments.
fn lexical_bracket_delta(text: &str, language: &str) -> isize {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut delta = 0isize;
    let is_rust = language == "rust";
    let is_py = language == "python";
    while i < bytes.len() {
        let b = bytes[i];
        if (is_py && b == b'#') || (!is_py && bytes.get(i..i + 2) == Some(b"//")) {
            break;
        }
        if !is_py && bytes.get(i..i + 2) == Some(b"/*") {
            i += 2;
            while i + 1 < bytes.len() && bytes.get(i..i + 2) != Some(b"*/") {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if is_rust && b == b'r' && matches!(bytes.get(i + 1), Some(b'"' | b'#')) {
            let mut hashes = 0usize;
            let mut j = i + 1;
            while bytes.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                i = j + 1;
                while i < bytes.len() {
                    if bytes[i] == b'"'
                        && bytes.get(i + 1..).is_some_and(|rest| {
                            rest.len() >= hashes && rest[..hashes].iter().all(|&c| c == b'#')
                        })
                    {
                        i += 1 + hashes;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
        }
        if b == b'"'
            || (!is_rust && b == b'\'')
            || (is_rust && b == b'\'' && is_rust_char_lit(bytes, i))
        {
            let quote = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => delta += 1,
            b')' | b']' | b'}' => delta -= 1,
            _ => {}
        }
        i += 1;
    }
    delta
}

fn is_rust_char_lit(bytes: &[u8], i: usize) -> bool {
    match bytes.get(i + 1) {
        Some(b'\\') => bytes.get(i + 3) == Some(&b'\'') || bytes.get(i + 4) == Some(&b'\''),
        Some(_) => bytes.get(i + 2) == Some(&b'\''),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_brackets_and_unstarred_block_comments_never_dangle() {
        let rust_lines = [
            "// src/attr.rs:1-12",
            "pub fn ok() {}",
            "#[cfg(all(",
            "    feature = \"weird)\",",
            "    unix,",
            "))]",
        ];
        assert_eq!(trim_dangling(&rust_lines, "rust"), 2);

        let block_comment_lines = [
            "// src/doc.rs:1-8",
            "pub fn ok() {}",
            "/*",
            "unstarred interior explanation line",
            "still inside block comment",
            "*/",
        ];
        assert_eq!(trim_dangling(&block_comment_lines, "rust"), 2);

        let py_lines = [
            "# app.py:1-8",
            "def ok(): return 1",
            "@route(",
            "    path=')',",
            "    methods=['GET'],",
            ")",
        ];
        assert_eq!(trim_dangling(&py_lines, "python"), 2);
    }

    fn rust_block() -> PackedBlock {
        let mut body = vec![
            "pub fn first() -> u32 {",
            "    1",
            "}",
            "",
            "/// Documented record.",
            "#[derive(",
            "    Debug,",
            "    Clone,",
            ")]",
            "pub struct Second {",
            "    field: u32,",
            "}",
            "",
            "pub fn third() -> u32 {",
        ];
        body.extend(["    let value = 1;"; 8]);
        body.extend(["    value", "}"]);
        assert_eq!(body.len(), 24);
        let text = format!("// src/lib.rs:10-33\n{}", body.join("\n"));
        PackedBlock::verbatim(text, 10, 33)
    }

    #[test]
    fn clipping_drops_dangling_attributes_docs_and_blank_lines() {
        let block = rust_block();
        // The full marker leaves room up to the middle of the multi-line `#[derive(...)]`.
        let avail = block.text.find("    Clone,").unwrap_or(0) + 110;
        assert!(avail < block.text.len());
        let clipped = clip_block(&block, avail, "rust", "src/lib.rs");
        assert_eq!(
            clipped.text,
            "// src/lib.rs:10-33\npub fn first() -> u32 {\n    1\n}\n// [clipped: kept 3/24 lines of src/lib.rs:10-33; expand: engram-lens read src/lib.rs --from 13 --to 33]"
        );
        assert!(clipped.text.len() <= avail);
        assert_eq!(clipped.lost_lines, 21);
    }

    #[test]
    fn python_decorators_and_comments_never_dangle() {
        let mut text = "# src/m.py:1-17\ndef a():\n    return 1\n# helper below\n@cache\n@other(\n    1)\ndef b():".to_owned();
        text.push_str(&"\n    x = 1".repeat(10));
        let block = PackedBlock::verbatim(text.clone(), 1, 17);
        let avail = text.find("def b").unwrap_or(0) + 100;
        assert!(avail < text.len());
        let clipped = clip_block(&block, avail, "python", "src/m.py");
        assert_eq!(
            clipped.text,
            "# src/m.py:1-17\ndef a():\n    return 1\n# [clipped: kept 2/17 lines of src/m.py:1-17; expand: engram-lens read src/m.py --from 3 --to 17]"
        );
        assert_eq!(clipped.lost_lines, 15);
    }

    #[test]
    fn js_decorators_and_block_comments_never_dangle() {
        let mut text =
            "// src/c.ts:1-14\nclass A {}\n/**\n * Docs.\n */\n@Component({\n  sel: 1,\n})\nclass B {"
                .to_owned();
        text.push_str(&"\n  x = 1;".repeat(5));
        text.push_str("\n}");
        let block = PackedBlock::verbatim(text.clone(), 1, 14);
        let avail = text.find("})").unwrap_or(0) + 25;
        let clipped = clip_block(&block, avail, "typescript", "src/c.ts");
        assert_eq!(
            clipped.text,
            "// src/c.ts:1-14\nclass A {}\n// [clipped: kept 1/14 lines]"
        );
    }

    #[test]
    fn markers_shrink_to_fit_tiny_windows() {
        let block = rust_block();
        let header = "// src/lib.rs:10-33";
        let counts = clip_block(&block, header.len() + 1 + 30, "rust", "src/lib.rs");
        assert_eq!(
            counts.text,
            format!("{header}\n// [clipped: kept 0/24 lines]")
        );
        let bare = clip_block(&block, header.len() + 1 + 12, "rust", "src/lib.rs");
        assert_eq!(bare.text, format!("{header}\n// [clipped]"));
        assert_eq!(bare.lost_lines, 24);
        let none = clip_block(&block, header.len(), "rust", "src/lib.rs");
        assert!(none.text.is_empty());
        assert_eq!(none.lost_lines, 24);
        let whole = clip_block(&block, block.text.len(), "rust", "src/lib.rs");
        assert_eq!(whole.text, block.text);
        assert_eq!(whole.lost_lines, 0);
    }

    #[test]
    fn non_verbatim_blocks_report_rendered_lines_and_whole_range() {
        let mut text = "// src/a.rs:5\nimpl A {".to_owned();
        for i in 0..8 {
            let line = 6 + i * 4;
            text.push_str(&format!(
                "\n  // src/a.rs:{line}\n  fn f{i}() {{ /* ... 3 lines */ }}"
            ));
        }
        text.push_str("\n}");
        let block = PackedBlock::target(text.clone()).covering(5, 38, 24);
        let clipped = clip_block(&block, 200, "rust", "src/a.rs");
        let out = &clipped.text;
        assert!(out.len() <= 200, "{out}");
        assert!(
            out.ends_with(
                "rendered lines of src/a.rs:5-38; expand: engram-lens read src/a.rs --from 5 --to 38]"
            ),
            "{out}"
        );
        let before_marker = out.lines().rev().nth(1).unwrap_or("");
        assert!(before_marker.contains("fn f"), "{out}");
        assert!(clipped.lost_lines > 24 && clipped.lost_lines <= 34);
    }
}
