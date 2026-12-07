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
/// header that fits is always kept.
fn trim_dangling(lines: &[&str], language: &str) -> usize {
    let mut run_start: Option<usize> = None;
    let mut depth = 0isize;
    for (idx, line) in lines.iter().enumerate().skip(1) {
        let text = line.trim();
        if depth > 0 {
            depth += bracket_delta(text);
            continue;
        }
        if is_dangling(text, language) {
            run_start.get_or_insert(idx);
            if is_attribute(text, language) {
                depth = bracket_delta(text).max(0);
            }
        } else {
            run_start = None;
        }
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

fn is_dangling(text: &str, language: &str) -> bool {
    if text.is_empty() || is_attribute(text, language) {
        return true;
    }
    match language {
        "python" => text.starts_with('#'),
        "rust" | "typescript" | "tsx" | "javascript" | "jsx" => {
            text.starts_with("//")
                || text.starts_with("/*")
                || text.starts_with("*/")
                || text == "*"
                || text.starts_with("* ")
        }
        _ => false,
    }
}

fn bracket_delta(text: &str) -> isize {
    text.bytes().fold(0isize, |acc, b| match b {
        b'(' | b'[' | b'{' => acc + 1,
        b')' | b']' | b'}' => acc - 1,
        _ => acc,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
