//! Submodular foveated caller scoring and multi-resolution budget packing (`Pilon 3`).
//!
//! Combines static cross-reference/module-proximity caller ranking, concave per-caller budget
//! allocation, utility-per-byte block selection, and compact Ranvier symbol outlines.

use super::budget::{Ledger, PackedSection, Slot};
use super::fold::PackedBlock;
use super::tokens::units;
use std::collections::BTreeSet;

const GENERIC_NAMES: &str = "build bytes check clear clone close cmp config count data default \
    deref drop eq err error file files fmt from get hash id index init into is_empty item items \
    key keys len line lines list load main map name new next node nodes ok open parse path pop \
    push read reset result run save set size start state stop test tests text value write";

/// Compute the byte budget reserved for caller sections before rendering whole-file targets.
pub(crate) fn caller_budget_reserve(
    cap: usize,
    caller_units: usize,
    non_empty_callers: usize,
) -> usize {
    let share = match non_empty_callers {
        0 | 1 => cap / 3,
        2..=3 => cap / 2,
        4..=5 => cap.saturating_mul(9) / 16,
        _ => cap.saturating_mul(5) / 8,
    };
    caller_units.min(share)
}

/// Filter generic boilerplate identifiers from inferred target symbol sets.
pub(crate) fn filter_inferred_names(names: &BTreeSet<String>) -> BTreeSet<String> {
    let filtered: BTreeSet<String> = names
        .iter()
        .filter(|name| name.len() >= 3 && !GENERIC_NAMES.split(' ').any(|g| g == name.as_str()))
        .cloned()
        .collect();
    if filtered.is_empty() {
        names.clone()
    } else {
        filtered
    }
}

/// Static relevance metadata extracted from all target plans for scoring callers.
#[derive(Default)]
pub(crate) struct TargetContext {
    parent_dirs: BTreeSet<String>,
    crate_roots: BTreeSet<String>,
    stems: BTreeSet<String>,
    stem_tokens: BTreeSet<String>,
}

impl TargetContext {
    pub(crate) fn from_displays(displays: &[String]) -> Self {
        let mut ctx = Self::default();
        for path in displays {
            let (dir, root, stem) = (parent_dir(path), crate_root(path), file_stem(path));
            if !dir.is_empty() {
                ctx.parent_dirs.insert(dir.to_owned());
            }
            if !root.is_empty() {
                ctx.crate_roots.insert(root.to_owned());
            }
            if is_informative_stem(stem) {
                ctx.stems.insert(stem.to_owned());
            }
            for tok in stem.split(['_', '-']).filter(|t| is_informative_stem(t)) {
                ctx.stem_tokens.insert(tok.to_ascii_lowercase());
            }
        }
        ctx
    }
}

/// Deterministic static relevance score for a caller file relative to the packed target(s).
pub(crate) fn score_caller_relevance(
    caller_display: &str,
    caller_source: &str,
    keep_lines: &BTreeSet<usize>,
    target_ctx: &TargetContext,
    target_names: &BTreeSet<String>,
) -> u64 {
    let hits = count_distinct_ident_hits(caller_source, target_names, 12);
    let mut score = 100u64 + 55 * (hits as u64) + 15 * (keep_lines.len().min(12) as u64);
    let has_stem = target_ctx
        .stems
        .iter()
        .any(|s| contains_word(caller_source, s));
    let shared_stem = file_stem(caller_display)
        .split(['_', '-'])
        .any(|tok| tok.len() >= 3 && target_ctx.stem_tokens.contains(&tok.to_ascii_lowercase()));
    let same_dir = target_ctx.parent_dirs.contains(parent_dir(caller_display));
    let same_crate = target_ctx.crate_roots.contains(crate_root(caller_display));
    score += u64::from(has_stem) * 130
        + u64::from(same_dir) * 100
        + u64::from(same_crate) * 45
        + u64::from(shared_stem) * 85;
    if is_test_path(caller_display) && hits < 2 {
        score = (score * 65) / 100;
    }
    score
}

/// Foveated submodular placement for caller sections within the remaining `ledger` room.
pub(crate) fn place_callers_submodular(
    callers: &[PackedSection],
    ledger: &mut Ledger,
    overflow: bool,
) -> Vec<Vec<Slot>> {
    let mut slots: Vec<Vec<Slot>> = callers
        .iter()
        .map(|s| s.blocks.iter().map(|_| Slot::Dropped).collect())
        .collect();
    if overflow || callers.is_empty() || ledger.room() < 32 {
        return slots;
    }
    if callers.len() == 1 {
        for (slot, block) in slots[0].iter_mut().zip(&callers[0].blocks) {
            if !ledger.take(block.units()) {
                break;
            }
            *slot = Slot::Kept;
        }
        return slots;
    }

    let mut order: Vec<usize> = (0..callers.len()).collect();
    order.sort_by(|&a, &b| {
        callers[b]
            .caller_score
            .cmp(&callers[a].caller_score)
            .then(a.cmp(&b))
    });

    let initial_room = ledger.room();
    let enable_ranvier = initial_room >= 2400;
    let ranvier_reserve = if enable_ranvier {
        callers
            .len()
            .saturating_mul(320)
            .min(initial_room.saturating_mul(32) / 100)
    } else {
        0
    };
    let phase1_budget = initial_room.saturating_sub(ranvier_reserve);

    for (rank, &c_idx) in order.iter().enumerate() {
        let room_p1 = ledger.room().saturating_sub(ranvier_reserve);
        if room_p1 < 48 {
            break;
        }
        let soft_cap = if enable_ranvier {
            let (pct, cap_hi) = if rank < 3 { (24, 2800) } else { (15, 1800) };
            (phase1_budget.saturating_mul(pct) / 100).clamp(640, cap_hi)
        } else {
            (initial_room.saturating_mul(55) / 100).max(768)
        };
        place_caller_blocks(
            &callers[c_idx],
            &mut slots[c_idx],
            ledger,
            soft_cap.min(room_p1),
            !enable_ranvier,
        );
    }

    if enable_ranvier {
        for &c_idx in &order {
            if ledger.room() < 80 {
                break;
            }
            attach_ranvier_outline(&callers[c_idx], &mut slots[c_idx], ledger);
        }
    }

    for &c_idx in &order {
        let rem = ledger.room();
        if rem < 64 {
            break;
        }
        place_caller_blocks(&callers[c_idx], &mut slots[c_idx], ledger, rem, false);
    }
    slots
}

fn place_caller_blocks(
    section: &PackedSection,
    row: &mut [Slot],
    ledger: &mut Ledger,
    budget_limit: usize,
    stop_on_first_overflow: bool,
) {
    let mut cands: Vec<(u8, u64, usize)> = section
        .blocks
        .iter()
        .enumerate()
        .filter(|(i, _)| matches!(row[*i], Slot::Dropped))
        .map(|(i, b)| {
            let (tier, density) = block_priority(b, &section.keep_lines);
            (tier, density, i)
        })
        .collect();
    if !stop_on_first_overflow {
        cands.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });
    }
    let mut used_here = 0usize;
    for (_, _, b_idx) in cands {
        let cost = section.blocks[b_idx].units();
        if used_here.saturating_add(cost) > budget_limit || cost > ledger.room() {
            if stop_on_first_overflow {
                break;
            }
            continue;
        }
        if ledger.take(cost) {
            row[b_idx] = Slot::Kept;
            used_here = used_here.saturating_add(cost);
        }
    }
}

fn block_priority(block: &PackedBlock, keep_lines: &[usize]) -> (u8, u64) {
    let has_keep = block.first_line > 0
        && keep_lines
            .iter()
            .any(|&ln| ln >= block.first_line && ln <= block.last_line);
    if has_keep {
        return (0, 10_000 / (block.units().max(32) as u64));
    }
    if block.is_marker {
        return (3, 1);
    }
    if block.text.contains("#[cfg(test)]") || block.text.contains("#[test]") {
        return (2, 100 / (block.units().max(32) as u64));
    }
    let syms = extract_decl_symbols(&block.text).len().max(1);
    (
        1,
        (syms as u64).saturating_mul(4096) / (block.units().max(48) as u64),
    )
}

fn attach_ranvier_outline(section: &PackedSection, row: &mut [Slot], ledger: &mut Ledger) {
    let Some(first_dropped) = row.iter().position(|s| matches!(s, Slot::Dropped)) else {
        return;
    };
    let mut seen: BTreeSet<String> = row
        .iter()
        .zip(&section.blocks)
        .filter(|(s, _)| !matches!(s, Slot::Dropped))
        .flat_map(|(_, b)| extract_decl_symbols(&b.text).into_iter().map(|(_, n)| n))
        .collect();
    let (mut types, mut fns, mut other) = (Vec::new(), Vec::new(), Vec::new());
    for (slot, block) in row.iter().zip(&section.blocks) {
        if !matches!(slot, Slot::Dropped) || block.is_marker {
            continue;
        }
        for (kind, name) in extract_decl_symbols(&block.text) {
            if seen.insert(name.clone()) {
                match kind {
                    DeclKind::Type => types.push(name),
                    DeclKind::Fn => fns.push(name),
                    DeclKind::Other => other.push(name),
                }
            }
        }
    }
    let outline = build_ranvier_text(&section.display, &types, &fns, &other, ledger.room());
    if outline.is_empty() || !ledger.take(units(&outline)) {
        return;
    }
    let src_lines = section.blocks[first_dropped].source_lines();
    let shown = outline.lines().count().min(src_lines);
    row[first_dropped] = Slot::Clipped {
        text: outline,
        lost_lines: src_lines.saturating_sub(shown),
    };
}

fn build_ranvier_text(
    display: &str,
    types: &[String],
    fns: &[String],
    other: &[String],
    max_bytes: usize,
) -> String {
    let header = format!("// {display} [compact outline]");
    if (types.is_empty() && fns.is_empty() && other.is_empty()) || units(&header) + 16 > max_bytes {
        return String::new();
    }
    let mut out = header;
    let mut wrote_any = false;
    for (label, items) in [("types", types), ("fns", fns), ("items", other)] {
        let Some(first) = items.first() else {
            continue;
        };
        let prefix = format!("\n// {label}: ");
        if units(&out) + prefix.len() + first.len() > max_bytes {
            continue;
        }
        out.push_str(&prefix);
        for (i, item) in items.iter().enumerate() {
            let sep = if i == 0 { "" } else { ", " };
            if units(&out) + sep.len() + item.len() > max_bytes {
                break;
            }
            out.push_str(sep);
            out.push_str(item);
            wrote_any = true;
        }
    }
    if wrote_any { out } else { String::new() }
}

#[derive(Clone, Copy)]
enum DeclKind {
    Type,
    Fn,
    Other,
}

fn extract_decl_symbols(body: &str) -> Vec<(DeclKind, String)> {
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !matches!(l.as_bytes()[0], b'/' | b'#' | b'*'))
        .filter_map(parse_decl_from_line)
        .collect()
}

fn parse_decl_from_line(line: &str) -> Option<(DeclKind, String)> {
    let s = strip_leading_modifiers(line);
    if let Some(rest) = s.strip_prefix("macro_rules!") {
        return first_ident(rest).map(|id| (DeclKind::Other, id.to_owned()));
    }
    let (kw, rest) = s.split_once(char::is_whitespace)?;
    let kind = match kw {
        "fn" | "def" | "function" => DeclKind::Fn,
        "struct" | "enum" | "trait" | "type" | "class" | "interface" => DeclKind::Type,
        "const" | "static" | "mod" => DeclKind::Other,
        _ => return None,
    };
    first_ident(rest).map(|id| (kind, id.to_owned()))
}

fn strip_leading_modifiers(mut s: &str) -> &str {
    loop {
        let t = s.trim_start();
        if let Some(r) = t.strip_prefix("pub(")
            && let Some(end) = r.find(')')
        {
            s = &r[end + 1..];
            continue;
        }
        let Some((head, rest)) = t.split_once(char::is_whitespace) else {
            return t;
        };
        if head == "extern" {
            let r = rest.trim_start();
            s = r
                .strip_prefix('"')
                .and_then(|q| q.find('"').map(|e| &q[e + 1..]))
                .unwrap_or(r);
        } else if matches!(head, "pub" | "async" | "unsafe" | "export" | "default") {
            s = rest;
        } else {
            return t;
        }
    }
}

fn first_ident(s: &str) -> Option<&str> {
    let s = s.trim_start();
    let end = s
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    let head = s.as_bytes().first().copied()?;
    (end > 0 && (head.is_ascii_alphabetic() || head == b'_')).then_some(&s[..end])
}

fn count_distinct_ident_hits(source: &str, target_names: &BTreeSet<String>, cap: usize) -> usize {
    if target_names.is_empty() {
        return 0;
    }
    let mut seen = BTreeSet::new();
    for word in source.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if word.len() >= 3 && target_names.contains(word) && seen.insert(word) && seen.len() >= cap
        {
            return cap;
        }
    }
    seen.len()
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let hb = haystack.as_bytes();
    haystack.match_indices(needle).any(|(s, _)| {
        let e = s + needle.len();
        let ok_l = s == 0 || !(hb[s - 1].is_ascii_alphanumeric() || hb[s - 1] == b'_');
        let ok_r = e == hb.len() || !(hb[e].is_ascii_alphanumeric() || hb[e] == b'_');
        ok_l && ok_r
    })
}

fn is_informative_stem(stem: &str) -> bool {
    stem.len() >= 3
        && !"mod lib main src test tests types error utils"
            .split(' ')
            .any(|s| s == stem)
}

fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn crate_root(path: &str) -> &str {
    path.strip_prefix("crates/")
        .unwrap_or(path)
        .split('/')
        .next()
        .unwrap_or("")
}

fn file_stem(path: &str) -> &str {
    let base = path.rsplit('/').next().unwrap_or(path);
    base.rsplit_once('.').map_or(base, |(stem, _)| stem)
}

fn is_test_path(path: &str) -> bool {
    path.starts_with("tests/")
        || path.contains("/tests/")
        || path.ends_with("_test.rs")
        || path.ends_with("_tests.rs")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relevance_ranks_same_module_referencing_caller_above_distractor() {
        let ctx = TargetContext::from_displays(&["crates/core/src/egress_fs.rs".to_owned()]);
        let names: BTreeSet<String> = ["validate_egress", "HostPolicy"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let keep: BTreeSet<usize> = [10, 22].into_iter().collect();
        let real = score_caller_relevance(
            "crates/core/src/egress.rs",
            "use crate::egress_fs::validate_egress; let p = HostPolicy::default();",
            &keep,
            &ctx,
            &names,
        );
        let distractor = score_caller_relevance(
            "crates/cli/tests/unified.rs",
            "fn unrelated_case() { assert_eq!(1, 1); }",
            &BTreeSet::new(),
            &ctx,
            &names,
        );
        assert!(real > distractor * 3, "real={real} distractor={distractor}");
    }

    #[test]
    fn inferred_name_filter_removes_generic_noise_with_safe_fallback() {
        let mixed: BTreeSet<String> = ["new", "run", "validate_base_url"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let filtered = filter_inferred_names(&mixed);
        assert_eq!(filtered.len(), 1);
        assert!(filtered.contains("validate_base_url"));

        let all_generic: BTreeSet<String> = ["new", "run"].into_iter().map(str::to_owned).collect();
        assert_eq!(filter_inferred_names(&all_generic).len(), 2);
    }

    #[test]
    fn ranvier_outline_extracts_types_and_methods_within_byte_budget() {
        let body = "pub struct LedgerStore { a: u8 }\nimpl LedgerStore {\n    pub(crate) async fn open_store() {}\n}\n";
        let syms = extract_decl_symbols(body);
        assert_eq!(syms.len(), 2);
        let outline = build_ranvier_text(
            "src/store.rs",
            &["LedgerStore".to_owned()],
            &["open_store".to_owned()],
            &[],
            96,
        );
        assert!(outline.contains("LedgerStore"));
        assert!(units(&outline) <= 96);
    }

    #[test]
    fn unicode_target_stem_prefix_does_not_panic_contains_word() {
        assert!(!contains_word("überall", "über"));
        assert!(contains_word("überall über", "über"));
        assert!(!contains_word("ééx", "éé"));
        assert!(contains_word("ééx éé", "éé"));
    }
}
