//! Syntax-clean line-boundary clipping of oversized target blocks for `engram-lens pack`.
//!
//! A clipped block never ends on a dangling attribute, decorator, comment or blank line, nor
//! inside a string, block comment or attribute opened anywhere in the kept prefix, and always
//! closes with an explicit marker. The marker carries kept vs total line provenance and an exact
//! `read` command for the rest when it fits; otherwise it degrades to a shorter form.

use super::block::{Gutter, header_lines};
use super::fold::PackedBlock;
use super::hint::ReadPages;
use super::lexical::CleanCuts;
use super::sig::line_range;

/// An oversized block cut to fit, with the number of its source lines no longer shown.
pub(crate) struct Clipped {
    pub text: String,
    pub lost_lines: usize,
}

/// Where a clipped block came from, for the marker's provenance and expand command.
struct Provenance<'a> {
    path: &'a str,
    pages: &'a ReadPages,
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
pub(crate) fn clip_block(
    block: &PackedBlock,
    avail: usize,
    language: &str,
    path: &str,
    pages: &ReadPages,
) -> Clipped {
    if block.units() <= avail {
        return Clipped {
            text: block.render().into_owned(),
            lost_lines: 0,
        };
    }
    let dropped = Clipped {
        text: String::new(),
        lost_lines: block.source_lines(),
    };
    // Always split on `\n` (matching `Gutter::verbatim` and `PackedBlock::render`) and count
    // every line of a multi-line header regardless of `--line-numbers`, so trailing blank lines
    // inside `first..=last` are priced accurately and a multi-line header is never split.
    let lines: Vec<&str> = block.text.split('\n').collect();
    let total = lines.len();
    let header = header_lines(path);
    if total <= header || avail == 0 {
        return dropped;
    }
    let body_total = total - header;
    let prov = (block.first_line > 0).then(|| Provenance {
        path,
        pages,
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
            .saturating_add(block.gutter.line_units(idx))
            .saturating_add(usize::from(idx > 0));
        prefix_len.push(acc);
    }
    let tiers: &[Tier] = if prov.is_some() {
        &[Tier::Full, Tier::Counts, Tier::Bare]
    } else {
        &[Tier::Counts, Tier::Bare]
    };
    // Syntax analysis reads the unprefixed lines with multi-line header tails blanked out
    // even in unnumbered mode; only `prefix_len` prices the line numbers.
    let cuts = CleanCuts::analyze(&analysis_lines(&lines, &block.gutter, header), language);
    // Each tier keeps the longest syntax-clean prefix its marker leaves room for, and only counts
    // when it still has a marker at that final cut (the lines the cut drops pay for any longer
    // `read` page). The most informative tier wins unless it keeps no body line while a shorter
    // marker would.
    let fits: Vec<(usize, String)> = tiers
        .iter()
        .filter_map(|&tier| {
            let k = longest_prefix(tier, cp, &prefix_len, avail, body_total, prov.as_ref())?;
            // The analysis never goes below one line; the header is kept whole.
            let cut = cuts.cut_within(k).max(header);
            Some((
                cut,
                marker_text(tier, cp, cut - header, body_total, prov.as_ref())?,
            ))
        })
        .collect();
    let Some((cut, marker)) = fits
        .iter()
        .find(|(cut, _)| *cut > header)
        .or_else(|| fits.first())
    else {
        return dropped;
    };
    let (cut, kept) = (*cut, cut - header);
    let mut text = block.gutter.join(lines[..cut].iter().copied());
    text.push('\n');
    text.push_str(marker);
    let lost_lines = match &prov {
        Some(p) if p.verbatim => block.source_lines().saturating_sub(kept),
        _ => block
            .hidden_lines
            .saturating_add(total - cut)
            .min(block.source_lines().max(total - cut)),
    };
    Clipped { text, lost_lines }
}

/// The lines syntax analysis reads: without `\r` terminators, and with the further lines of
/// every multi-line location header blank (both top-level `1..header` and any nested tails
/// tracked by the gutter), so a whole header reads as trivia and no cut ends inside one.
fn analysis_lines<'a>(lines: &[&'a str], gutter: &Gutter, header: usize) -> Vec<&'a str> {
    lines
        .iter()
        .enumerate()
        .map(|(idx, line)| {
            if (1..header).contains(&idx) || gutter.is_header_tail(idx) {
                ""
            } else {
                line.strip_suffix('\r').unwrap_or(line)
            }
        })
        .collect()
}

/// Largest line count `k` (whole header included, at least one line dropped) whose prefix plus a
/// `tier` marker fits in `avail`. Total emitted length grows strictly with `k`, so binary search
/// finds the optimum in O(log N).
fn longest_prefix(
    tier: Tier,
    cp: &str,
    prefix_len: &[usize],
    avail: usize,
    body_total: usize,
    prov: Option<&Provenance<'_>>,
) -> Option<usize> {
    let header = prefix_len.len() - body_total;
    let max_k = prefix_len.len().checked_sub(1)?;
    if header > max_k {
        return None;
    }
    let mut lo = header;
    let mut hi = max_k;
    let mut best = None;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let Some(marker) = marker_text(tier, cp, mid - header, body_total, prov) else {
            if mid == header {
                return None;
            }
            hi = mid - 1;
            continue;
        };
        if prefix_len[mid - 1]
            .saturating_add(1)
            .saturating_add(marker.len())
            <= avail
        {
            best = Some(mid);
            lo = mid + 1;
        } else {
            if mid == header {
                break;
            }
            hi = mid - 1;
        }
    }
    best
}

fn marker_text(
    tier: Tier,
    cp: &str,
    kept: usize,
    body_total: usize,
    prov: Option<&Provenance<'_>>,
) -> Option<String> {
    Some(match (tier, prov) {
        (Tier::Full, Some(p)) => {
            let range = line_range(p.first_line, p.last_line);
            let (unit, total, from) = if p.verbatim {
                let span = p.last_line - p.first_line + 1;
                ("lines", span, p.first_line + kept)
            } else {
                ("rendered lines", body_total, p.first_line)
            };
            let read = p.pages.hint(p.path, from, p.last_line)?;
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::pack::hint::pages_of;

    /// Clips with read pages over a synthetic source of `lines` short lines.
    fn clip(block: &PackedBlock, avail: usize, lang: &str, path: &str) -> Clipped {
        clip_block(block, avail, lang, path, &pages_of(&"x\n".repeat(200)))
    }

    #[test]
    fn cuts_never_land_inside_comments_strings_or_attributes_opened_mid_line() {
        let mut body = vec!["pub fn target() -> u32 {", "    let x = 1; /*"];
        body.extend(["    interior comment line"; 6]);
        body.extend(["    */", "    x", "}"]);
        let text = format!("// src/t.rs:1-11\n{}", body.join("\n"));
        let block = PackedBlock::verbatim(text.clone(), 1, 11);
        // Room for the header, the code line opening the comment and two interior lines.
        let avail = text.find("    interior").unwrap_or(0) + 2 * 28 + 100;
        let clipped = clip(&block, avail, "rust", "src/t.rs");
        let kept: Vec<&str> = clipped.text.lines().collect();
        assert_eq!(kept[..2], ["// src/t.rs:1-11", "pub fn target() -> u32 {"]);
        assert!(
            kept[2].starts_with("// [clipped: kept 1/11 lines"),
            "{}",
            clipped.text
        );

        let attr = [
            "pub fn ok() {}",
            "#[doc = \"multi",
            "  line ] text /*\"]",
            "#[cfg(any(",
            "    feature = \"x )\", /* ) */",
            "    unix,",
            "))]",
            "pub fn later() {}",
            "// trailing padding so the block never fits",
        ];
        let text = format!("// src/a.rs:1-9\n{}", attr.join("\n"));
        let block = PackedBlock::verbatim(text.clone(), 1, 9);
        for cut_at in ["  line", "    feature", "    unix", "))]"] {
            // Room for every line through `cut_at` plus the short counts marker.
            let avail = text.find(cut_at).unwrap_or(0) + cut_at.len() + 31;
            assert!(avail < text.len());
            let clipped = clip(&block, avail, "rust", "src/a.rs");
            assert!(
                clipped
                    .text
                    .starts_with("// src/a.rs:1-9\npub fn ok() {}\n// [clipped: kept 1/9"),
                "{cut_at}: {}",
                clipped.text
            );
        }
        let py = "# m.py:1-6\ndef a():\n    s = \"\"\"doc\n    # not a comment\n    \"\"\"\n@deco(\n    ')')";
        let block = PackedBlock::verbatim(py.to_owned(), 1, 6);
        let avail = py.find("    # not").unwrap_or(0) + 39;
        assert!(avail < py.len());
        let clipped = clip(&block, avail, "python", "m.py");
        assert!(
            clipped
                .text
                .starts_with("# m.py:1-6\ndef a():\n# [clipped: kept 1/6"),
            "{}",
            clipped.text
        );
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
        let clipped = clip(&block, avail, "rust", "src/lib.rs");
        assert_eq!(
            clipped.text,
            "// src/lib.rs:10-33\npub fn first() -> u32 {\n    1\n}\n// [clipped: kept 3/24 lines of src/lib.rs:10-33; expand: engram-lens read src/lib.rs --from 13 --to 33]"
        );
        assert!(clipped.text.len() <= avail);
        assert_eq!(clipped.lost_lines, 21);
    }

    #[test]
    fn numbered_blocks_price_their_prefixes_and_cut_only_where_plain_ones_do() {
        let plain = rust_block();
        let numbered = rust_block().numbered(true, "src/lib.rs");
        assert_eq!(numbered.units(), plain.text.len() + 24 * "10: ".len());
        let avail = plain.text.find("    Clone,").unwrap_or(0) + 110 + 8 * "10: ".len();
        let clipped = clip(&numbered, avail, "rust", "src/lib.rs");
        assert_eq!(
            clipped.text,
            "// src/lib.rs:10-33\n10: pub fn first() -> u32 {\n11:     1\n12: }\n// [clipped: kept 3/24 lines of src/lib.rs:10-33; expand: engram-lens read src/lib.rs --from 13 --to 33]"
        );
        assert_eq!(clipped.lost_lines, 21);

        // Every cut of the numbered block is a clean boundary of the unprefixed lines.
        let lines: Vec<&str> = plain.text.lines().collect();
        let cuts = CleanCuts::analyze(&lines, "rust");
        let mut seen = 0usize;
        for avail in 0..numbered.units() {
            let out = clip(&numbered, avail, "rust", "src/lib.rs");
            assert!(out.text.len() <= avail, "{avail}: {}", out.text);
            if !out.text.is_empty() {
                let cut = out.text.lines().count() - 1;
                assert_eq!(cuts.cut_within(cut), cut, "{avail}: {}", out.text);
                seen = seen.max(cut);
            }
        }
        assert!(seen > 14, "sweep never reached the last function: {seen}");
        // A block that fits only without its prefixes is clipped, never emitted oversized.
        let tight = clip(&numbered, plain.text.len(), "rust", "src/lib.rs");
        assert!(tight.text.len() <= plain.text.len(), "{}", tight.text);
        assert!(tight.text.contains("[clipped"), "{}", tight.text);
    }

    #[test]
    fn python_decorators_and_comments_never_dangle() {
        let mut text = "# src/m.py:1-17\ndef a():\n    return 1\n# helper below\n@cache\n@other(\n    1)\ndef b():".to_owned();
        text.push_str(&"\n    x = 1".repeat(10));
        let block = PackedBlock::verbatim(text.clone(), 1, 17);
        let avail = text.find("def b").unwrap_or(0) + 100;
        assert!(avail < text.len());
        let clipped = clip(&block, avail, "python", "src/m.py");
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
        let clipped = clip(&block, avail, "typescript", "src/c.ts");
        assert_eq!(
            clipped.text,
            "// src/c.ts:1-14\nclass A {}\n// [clipped: kept 1/14 lines]"
        );
    }

    #[test]
    fn js_multiline_division_after_paren_never_clips_inside_block_comment() {
        let js = "\
// src/calc.js:1-12
function sample(a, b) {
  const value = (a + b)
    / 2; /*
    first line of the comment
    second line of the comment
    third line of the comment
    fourth line of the comment
  */
  const extra = value * 2;
  const more = extra + 1;
  return more;
}";
        let block = PackedBlock::verbatim(js.to_owned(), 1, 12);
        // Budget allows up through the middle of the block comment plus the full clip marker.
        let avail = js.find("third line").unwrap_or(0) + 110;
        assert!(avail < js.len());
        let clipped = clip(&block, avail, "javascript", "src/calc.js");
        assert!(
            clipped.text.starts_with(
                "// src/calc.js:1-12\nfunction sample(a, b) {\n  const value = (a + b)\n// [clipped: kept 2/12"
            ),
            "unexpected clip boundary: {}",
            clipped.text
        );
        assert!(
            !clipped.text.contains("first line of the comment"),
            "clipped inside block comment: {}",
            clipped.text
        );
    }

    #[test]
    fn js_postfix_inc_and_dec_division_never_clip_inside_block_comment() {
        for (op, cross_line) in [("++", false), ("--", false), ("++", true), ("--", true)] {
            let expr = if cross_line {
                format!("  const y = x{op}\n    / 2; /*")
            } else {
                format!("  const y = x{op} / 2; /*")
            };
            let js = format!(
                "// src/op.js:1-14\nfunction step(x) {{\n{expr}\n    first line of comment\n    second line of comment\n    third line of comment\n    fourth line of comment\n  */\n  const extra = y * 2;\n  const more = extra + 1;\n  const finalValue = more * 3;\n  return finalValue;\n}}"
            );
            let total = js.lines().count() - 1;
            let block = PackedBlock::verbatim(js.clone(), 1, total);
            let avail = js.find("third line").unwrap_or(0) + 110;
            assert!(avail < js.len(), "op={op} cross={cross_line}");
            let clipped = clip(&block, avail, "javascript", "src/op.js");
            let expected_kept = if cross_line { 2 } else { 1 };
            assert!(
                clipped
                    .text
                    .contains(&format!("// [clipped: kept {expected_kept}/{total}")),
                "op={op} cross={cross_line}: {}",
                clipped.text
            );
            assert!(
                !clipped.text.contains("first line of comment"),
                "op={op} cross={cross_line}: clipped inside comment: {}",
                clipped.text
            );
        }
    }

    #[test]
    fn js_object_literal_division_never_clips_inside_block_comment() {
        for expr in [
            "  const y = {} / 2; /*",
            "  const y = { a: 1 } / 2; /*",
            "  const y = {}\n    / 2; /*",
        ] {
            let js = format!(
                "// src/obj.js:1-14\nfunction sample() {{\n{expr}\n    first line of comment\n    second line of comment\n    third line of comment\n    fourth line of comment\n  */\n  const extra = y * 2;\n  const more = extra + 1;\n  return more;\n}}"
            );
            let total = js.lines().count() - 1;
            let block = PackedBlock::verbatim(js.clone(), 1, total);
            let avail = js.find("third line").unwrap_or(0) + 110;
            assert!(avail < js.len(), "expr={expr}");
            let clipped = clip(&block, avail, "javascript", "src/obj.js");
            let expected_kept = if expr.contains('\n') { 2 } else { 1 };
            assert!(
                clipped
                    .text
                    .contains(&format!("// [clipped: kept {expected_kept}/{total}")),
                "expr={expr}: {}",
                clipped.text
            );
            assert!(
                !clipped.text.contains("first line of comment"),
                "expr={expr}: clipped inside comment: {}",
                clipped.text
            );
        }
    }

    #[test]
    fn markers_shrink_to_fit_tiny_windows() {
        let block = rust_block();
        let header = "// src/lib.rs:10-33";
        let counts = clip(&block, header.len() + 1 + 30, "rust", "src/lib.rs");
        assert_eq!(
            counts.text,
            format!("{header}\n// [clipped: kept 0/24 lines]")
        );
        let bare = clip(&block, header.len() + 1 + 12, "rust", "src/lib.rs");
        assert_eq!(bare.text, format!("{header}\n// [clipped]"));
        assert_eq!(bare.lost_lines, 24);
        let none = clip(&block, header.len(), "rust", "src/lib.rs");
        assert!(none.text.is_empty());
        assert_eq!(none.lost_lines, 24);
        let whole = clip(&block, block.text.len(), "rust", "src/lib.rs");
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
        let clipped = clip(&block, 200, "rust", "src/a.rs");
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
