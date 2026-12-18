//! Single-pass zero-copy unified diff parser producing borrowed [`ScanUnit`]s and [`DiffFacts`].

use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::guard_antibodies::{ScanLine, ScanUnit};
use crate::guard_diff_header::decode_git_header_path;
use crate::guard_risk_facts::{
    DiffFacts, SymbolBucket, extract_decl_symbol, ingest_body_line, needs_symbol, record_symbol,
    register_file,
};

struct UnitBuilder<'a> {
    units: Vec<ScanUnit<'a>>,
    cur_path: Option<Cow<'a, str>>,
    cur_lines: Vec<ScanLine<'a>>,
    cur_removed: Vec<&'a str>,
    cur_line_no: usize,
    rem_old: usize,
    rem_new: usize,
}

impl<'a> UnitBuilder<'a> {
    fn new() -> Self {
        Self {
            units: Vec::new(),
            cur_path: None,
            cur_lines: Vec::new(),
            cur_removed: Vec::new(),
            cur_line_no: 1,
            rem_old: 0,
            rem_new: 0,
        }
    }

    fn in_hunk(&self) -> bool {
        self.rem_old > 0 || self.rem_new > 0
    }

    fn flush(&mut self) {
        if let Some(path) = self.cur_path.take()
            && (!self.cur_lines.is_empty() || !self.cur_removed.is_empty())
        {
            self.units.push(ScanUnit {
                path,
                lines: std::mem::take(&mut self.cur_lines),
                removed_lines: std::mem::take(&mut self.cur_removed),
                is_diff: true,
                initial_rust_state: None,
            });
        } else {
            self.cur_lines.clear();
            self.cur_removed.clear();
        }
    }

    fn push_added(&mut self, raw: &'a str) {
        self.rem_new = self.rem_new.saturating_sub(1);
        if self.cur_path.is_some() {
            self.cur_lines.push(ScanLine {
                line_no: self.cur_line_no,
                raw,
                is_added: true,
            });
            self.cur_line_no += 1;
        }
    }

    fn push_context(&mut self, raw: &'a str) {
        self.rem_old = self.rem_old.saturating_sub(1);
        self.rem_new = self.rem_new.saturating_sub(1);
        if self.cur_path.is_some() {
            self.cur_lines.push(ScanLine {
                line_no: self.cur_line_no,
                raw,
                is_added: false,
            });
            self.cur_line_no += 1;
        }
    }

    fn push_removed(&mut self, raw: &'a str) {
        self.rem_old = self.rem_old.saturating_sub(1);
        if self.cur_path.is_some() {
            self.cur_removed.push(raw);
        }
    }

    fn on_plus_header(&mut self, rel: Option<Cow<'a, str>>, raw: &'a str) {
        if !self.in_hunk() {
            self.flush();
            if let Some(p) = rel {
                self.cur_path = Some(p);
                self.cur_line_no = 1;
            }
        } else {
            self.push_added(&raw[1..]);
        }
    }

    fn on_hunk_header(&mut self, raw: &str) {
        if let Some((new_start, old_cnt, new_cnt)) = parse_hunk_header(raw) {
            self.cur_line_no = new_start;
            self.rem_old = old_cnt;
            self.rem_new = new_cnt;
            self.cur_lines.reserve(new_cnt.min(16_384));
        }
    }

    fn finish(mut self) -> Vec<ScanUnit<'a>> {
        self.flush();
        self.units
    }
}

/// Parses a unified diff into borrowed [`ScanUnit`]s with zero per-line allocations.
#[must_use]
pub(crate) fn parse_unified_diff(diff: &str) -> Vec<ScanUnit<'_>> {
    let mut ub = UnitBuilder::new();
    for raw in diff.lines() {
        let first = raw.as_bytes().first().copied().unwrap_or(0);
        match first {
            b' ' => ub.push_context(&raw[1..]),
            b'+' => {
                if let Some(rest) = raw.strip_prefix("+++ ") {
                    ub.on_plus_header(decode_git_header_path(rest), raw);
                } else {
                    ub.push_added(&raw[1..]);
                }
            }
            b'-' => {
                if !raw.starts_with("--- ") || ub.in_hunk() {
                    ub.push_removed(&raw[1..]);
                }
            }
            b'@' if raw.starts_with("@@ -") => ub.on_hunk_header(raw),
            b'd' if raw.starts_with("diff --git ") => {
                ub.rem_old = 0;
                ub.rem_new = 0;
            }
            _ => {}
        }
    }
    ub.finish()
}

struct FactCollector<'a> {
    facts: DiffFacts,
    cur_idx: Option<usize>,
    prod_syms: SymbolBucket,
    test_syms: SymbolBucket,
    file_map: BTreeMap<Cow<'a, str>, usize>,
}

impl<'a> FactCollector<'a> {
    fn new() -> Self {
        Self {
            facts: DiffFacts {
                docs_only: true,
                ..DiffFacts::default()
            },
            cur_idx: None,
            prod_syms: SymbolBucket::default(),
            test_syms: SymbolBucket::default(),
            file_map: BTreeMap::new(),
        }
    }

    fn set_file(&mut self, rel: Option<Cow<'a, str>>) {
        self.cur_idx = rel.map(|p| register_file(&mut self.facts, &mut self.file_map, p));
    }

    fn ingest(&mut self, is_add: bool, body: &str) {
        if let Some(idx) = self.cur_idx {
            ingest_body_line(
                is_add,
                body,
                idx,
                &mut self.facts,
                &mut self.prod_syms,
                &mut self.test_syms,
            );
        }
    }

    fn on_hunk(&mut self, raw: &str) {
        self.facts.hunks += 1;
        let Some(after) = raw.strip_prefix("@@ ").and_then(|s| s.split_once(" @@")) else {
            return;
        };
        let Some(idx) = self.cur_idx else {
            return;
        };
        if !needs_symbol(&self.facts.files[idx], &self.prod_syms, &self.test_syms) {
            return;
        }
        if let Some(sym) = extract_decl_symbol(after.1.trim()) {
            record_symbol(
                &self.facts.files[idx],
                sym,
                &mut self.prod_syms,
                &mut self.test_syms,
            );
        }
    }

    fn finish(mut self) -> DiffFacts {
        self.facts.symbols = if self.prod_syms.items.is_empty() {
            self.test_syms.items
        } else {
            self.prod_syms.items
        };
        if self.facts.files.is_empty() {
            self.facts.docs_only = false;
        }
        self.facts
    }
}

/// Single-pass zero-copy unified diff parser producing both [`DiffFacts`] and borrowed [`ScanUnit`]s.
///
/// Preserves exact parity with separate `scan_diff_facts` and `parse_unified_diff`, including
/// malformed diffs, CRLF line endings, and fake `+++ ` lines inside hunks.
#[must_use]
pub(crate) fn parse_and_collect_facts(diff: &str) -> (DiffFacts, Vec<ScanUnit<'_>>) {
    let mut fc = FactCollector::new();
    let mut ub = UnitBuilder::new();

    for raw in diff.lines() {
        let first = raw.as_bytes().first().copied().unwrap_or(0);
        match first {
            b' ' => ub.push_context(&raw[1..]),
            b'+' => handle_plus_line(raw, &mut fc, &mut ub),
            b'-' => handle_minus_line(raw, &mut fc, &mut ub),
            b'@' if raw.starts_with("@@ ") => {
                fc.on_hunk(raw);
                ub.on_hunk_header(raw);
            }
            b'd' if raw.starts_with("diff --git ") => {
                ub.rem_old = 0;
                ub.rem_new = 0;
            }
            _ => {}
        }
    }
    (fc.finish(), ub.finish())
}

fn handle_plus_line<'a>(raw: &'a str, fc: &mut FactCollector<'a>, ub: &mut UnitBuilder<'a>) {
    if !ub.in_hunk()
        && let Some(rest) = raw.strip_prefix("+++ ")
    {
        let rel = decode_git_header_path(rest);
        fc.set_file(rel.clone());
        ub.on_plus_header(rel, raw);
        return;
    }
    let body = &raw[1..];
    fc.ingest(true, body);
    ub.push_added(body);
}

fn handle_minus_line<'a>(raw: &'a str, fc: &mut FactCollector<'a>, ub: &mut UnitBuilder<'a>) {
    if !ub.in_hunk() && raw.starts_with("--- ") {
        return;
    }
    let body = &raw[1..];
    fc.ingest(false, body);
    ub.push_removed(body);
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let (old_part, after_old) = rest.split_once(" +")?;
    let new_part = after_old.split_once(" @@")?.0;
    let (_, old_cnt) = parse_range(old_part)?;
    let (new_start, new_cnt) = parse_range(new_part)?;
    Some((new_start, old_cnt, new_cnt))
}

fn parse_range(spec: &str) -> Option<(usize, usize)> {
    if let Some((a, b)) = spec.split_once(',') {
        Some((a.parse().ok()?, b.parse().ok()?))
    } else {
        Some((spec.parse().ok()?, 1))
    }
}

/// Zero-allocation ASCII case-insensitive substring check.
#[inline]
#[must_use]
pub(crate) fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    !n.is_empty() && h.len() >= n.len() && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Bitmask: line may trigger at least one Rust-specific antibody rule in `guard_rules`.
pub(crate) const TRIG_RUST: u32 = 1 << 0;
/// Bitmask: line may trigger at least one generic antibody rule in `guard_lexer`.
pub(crate) const TRIG_GENERIC: u32 = 1 << 1;

const fn build_antibody_anchor_table() -> [bool; 256] {
    let mut t = [false; 256];
    let anchors = b"!.: \"qyfvgGtT|hBjxKzkpS";
    let mut i = 0;
    while i < anchors.len() {
        if anchors[i] != b' ' {
            t[anchors[i] as usize] = true;
        }
        i += 1;
    }
    t
}

const ANTIBODY_ANCHORS: [bool; 256] = build_antibody_anchor_table();

/// Fast whole-file over-approximating anchor check; exits on the first possible trigger byte.
#[must_use]
pub(crate) fn file_has_antibody_anchor(text: &str) -> bool {
    let b = text.as_bytes();
    b.iter()
        .enumerate()
        .any(|(i, &ch)| ANTIBODY_ANCHORS[ch as usize] && match_antibody_anchor(b, i, ch) != 0)
}

/// Single-pass sound over-approximating trigger scan for all Rust and generic antibody rules.
///
/// Any line where `TRIG_RUST` is clear is provably free of all Rust antibody hits (since comment
/// and string stripping only replaces bytes with ASCII spaces and never creates a non-space token).
/// Any line where `TRIG_GENERIC` is clear is provably free of all generic antibody hits.
#[must_use]
pub(crate) fn line_antibody_mask(raw: &str) -> u32 {
    let b = raw.as_bytes();
    let mut mask = 0u32;
    let mut i = 0usize;
    while i < b.len() {
        let ch = b[i];
        if !ANTIBODY_ANCHORS[ch as usize] {
            i += 1;
            continue;
        }
        mask |= match_antibody_anchor(b, i, ch);
        if mask == (TRIG_RUST | TRIG_GENERIC) {
            break;
        }
        i += 1;
    }
    mask
}

#[inline]
fn match_antibody_anchor(b: &[u8], i: usize, ch: u8) -> u32 {
    match ch {
        b'!' => match_bang_anchor(b, i),
        b'.' => match_dot_anchor(b, i),
        b':' => match_colon_anchor(b, i),
        b'"' if b[i..].starts_with(b"\"0.0.0.0:") || b[i..].starts_with(b"\"[::]:") => TRIG_RUST,
        b'q' => {
            let rust = (i >= 3 && &b[i - 3..=i] == b"ureq")
                || (i >= 2 && b[i - 2..].starts_with(b"reqwest"))
                || (i >= 3 && b[i - 3..].starts_with(b"rusqlite"));
            let sec = i >= 1 && b[i - 1] == b's' && b[i..].starts_with(b"q0csp-");
            (u32::from(rust) * TRIG_RUST) | (u32::from(sec) * TRIG_GENERIC)
        }
        b'y' => {
            let rust = i >= 1 && b[i - 1..].starts_with(b"hyper");
            let sec = i >= 1
                && ((b[i - 1] == b'e' && b[i..].starts_with(b"yJ"))
                    || (b[i - 1] == b'p' && b[i..].starts_with(b"ypi-")));
            (u32::from(rust) * TRIG_RUST) | (u32::from(sec) * TRIG_GENERIC)
        }
        b'f' if i >= 4 && b[i - 4..].starts_with(b"unsafe") => TRIG_RUST,
        b'v' => match_v_anchor(b, i),
        b'g' | b'G' => {
            (u32::from(has_ci_at(b, i, 3, b"pragma ")) * TRIG_RUST)
                | (u32::from(ch == b'g' && b[i..].starts_with(b"glpat-")) * TRIG_GENERIC)
        }
        b't' | b'T' if has_ci_at(b, i, 1, b"attach") => TRIG_RUST,
        b'|' => TRIG_GENERIC,
        b'h' | b'B' | b'j' | b'x' | b'K' | b'z' | b'k' | b'p' | b'S' => {
            match_secret_anchor(b, i, ch)
        }
        _ => 0,
    }
}

#[inline]
fn has_ci_at(b: &[u8], i: usize, back: usize, needle: &[u8]) -> bool {
    i >= back
        && b.get(i - back..i - back + needle.len())
            .is_some_and(|w| w.eq_ignore_ascii_case(needle))
}

#[inline]
fn match_bang_anchor(b: &[u8], i: usize) -> u32 {
    let hit = b.get(i + 1) == Some(&b'(')
        && ((i >= 6 && &b[i - 6..i] == b"format")
            || (i >= 5 && &b[i - 5..i] == b"panic")
            || (i >= 4 && &b[i - 4..i] == b"todo")
            || (i >= 13 && &b[i - 13..i] == b"unimplemented"));
    u32::from(hit) * TRIG_RUST
}

#[inline]
fn match_dot_anchor(b: &[u8], i: usize) -> u32 {
    let r = &b[i..];
    let hit = r.starts_with(b".unwrap()")
        || r.starts_with(b".expect(")
        || r.starts_with(b".read_to_end(")
        || r.starts_with(b".read_to_string(")
        || r.starts_with(b".follow_links(true)");
    u32::from(hit) * TRIG_RUST
}

#[inline]
fn match_colon_anchor(b: &[u8], i: usize) -> u32 {
    let Some(&next) = b.get(i + 1) else {
        return 0;
    };
    if next == b'/' && b.get(i + 2) == Some(&b'/') {
        let auth = b[i + 3..]
            .split(|&c| matches!(c, b'/' | b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\''))
            .next()
            .unwrap_or(&[]);
        return u32::from(auth.contains(&b'@')) * TRIG_GENERIC;
    }
    if next != b':' {
        return 0;
    }
    let after = &b[i + 2..];
    let hit = (i >= 7 && &b[i - 7..i] == b"Command" && after.starts_with(b"new("))
        || (i >= 2
            && &b[i - 2..i] == b"fs"
            && (after.starts_with(b"read(") || after.starts_with(b"read_to_string(")))
        || (i >= 3 && &b[i - 3..i] == b"std" && after.starts_with(b"fs"))
        || after.starts_with(b"Command")
        || (i >= 10 && &b[i - 10..i] == b"SystemTime")
        || (i >= 7 && &b[i - 7..i] == b"Instant")
        || (i >= 9 && &b[i - 9..i] == b"TcpStream" && after.starts_with(b"connect"))
        || after.starts_with(b"UNSPECIFIED");
    u32::from(hit) * TRIG_RUST
}

#[inline]
fn match_v_anchor(b: &[u8], i: usize) -> u32 {
    let mut m = 0u32;
    if (i >= 16 && b[i - 16..].starts_with(b"danger_accept_invalid_"))
        || (i >= 8 && b[i - 8..].starts_with(b"disable_verification(true)"))
    {
        m |= TRIG_RUST;
    }
    if (i >= 2 && b[i - 2..].starts_with(b"env_remove(\""))
        || (i >= 4 && b[i - 4..].starts_with(b"remove_file"))
    {
        m |= TRIG_GENERIC;
    }
    m
}

#[inline]
fn match_secret_anchor(b: &[u8], i: usize, ch: u8) -> u32 {
    let hit = match ch {
        b'h' => {
            b[i..].starts_with(b"hf_")
                || (i >= 1
                    && b[i - 1] == b'g'
                    && matches!(b.get(i + 1), Some(b'p' | b'o' | b'u' | b's' | b'r'))
                    && b.get(i + 2) == Some(&b'_'))
                || (i >= 3 && b[i - 3..].starts_with(b"github_pat_"))
        }
        b'B' => {
            (i >= 5 && b[i - 5..].starts_with(b"-----BEGIN "))
                || (i >= 12 && b[i - 12..].starts_with(b"EAACEdEose0cBA"))
        }
        b'k' => {
            i >= 1
                && matches!(b[i - 1], b's' | b'r' | b'p')
                && matches!(b.get(i + 1), Some(b'-' | b'_'))
        }
        b'p' => {
            (i >= 1 && b[i - 1] == b'n' && b[i..].starts_with(b"pm_"))
                || b[i..].starts_with(b"pypi-")
        }
        b'S' => {
            b[i..].starts_with(b"SG.") || (i >= 1 && b[i - 1] == b'A' && b[i..].starts_with(b"SIA"))
        }
        b'j' => i >= 6 && b[i - 6..].starts_with(b"sk-proj-"),
        b'x' => {
            i >= 2
                && b[i - 2] == b'x'
                && b[i - 1] == b'o'
                && matches!(b.get(i + 1), Some(b'b' | b'a' | b'r' | b's' | b'p'))
                && b.get(i + 2) == Some(&b'-')
        }
        b'K' => i >= 1 && b[i - 1..].starts_with(b"AKIA"),
        b'z' => i >= 2 && b[i - 2..].starts_with(b"AIza"),
        _ => false,
    };
    u32::from(hit) * TRIG_GENERIC
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn added_triple_plus_inside_hunk_stays_body_and_preserves_file_hazards() {
        let diff = "\
diff --git a/src/counter.rs b/src/counter.rs
--- a/src/counter.rs
+++ b/src/counter.rs
@@ -1,2 +1,6 @@
 fn step(x: &mut i32) {
+++ x;
+    unsafe { do_ffi(); }
+    fn inner_helper() {}
+    let _ = opt.unwrap();
 }
";
        let (facts, units) = parse_and_collect_facts(diff);
        assert_eq!(facts.files.len(), 1, "must not create fictitious file");
        assert_eq!(facts.files[0].path, "src/counter.rs");
        assert_eq!(facts.files[0].add, 4);
        assert_eq!(facts.total_add, 4);
        assert_eq!(facts.unsafe_or_ffi, 1);
        assert!(facts.unsafe_files.contains("src/counter.rs"));
        assert_eq!(facts.unwrap_or_panic, 1);
        assert!(facts.symbols.iter().any(|s| s == "inner_helper"));

        assert_eq!(units.len(), 1);
        assert_eq!(units[0].path, "src/counter.rs");
        assert!(
            units[0]
                .lines
                .iter()
                .any(|l| l.is_added && l.raw == "++ x;")
        );
    }

    #[test]
    fn removed_triple_minus_inside_hunk_stays_body_and_next_file_header_works() {
        let diff = "\
--- a/src/dec.rs
+++ b/src/dec.rs
@@ -1,4 +1,2 @@
 fn dec(x: &mut i32) {
--- x;
--- return err;
 }
--- a/src/next.rs
+++ b/src/next.rs
@@ -1,1 +1,2 @@
 fn next_fn() {}
+fn added_in_next() {}
";
        let (facts, units) = parse_and_collect_facts(diff);
        assert_eq!(facts.files.len(), 2);
        assert_eq!(facts.files[0].path, "src/dec.rs");
        assert_eq!(facts.files[0].del, 2);
        assert_eq!(facts.total_del, 2);
        assert_eq!(facts.branch_ops.1, 1);
        assert_eq!(facts.files[1].path, "src/next.rs");
        assert_eq!(facts.files[1].add, 1);
        assert!(facts.symbols.iter().any(|s| s == "added_in_next"));

        assert_eq!(units.len(), 2);
        assert_eq!(units[0].removed_lines, vec!["-- x;", "-- return err;"]);
        assert_eq!(units[1].path, "src/next.rs");
    }

    #[test]
    fn deleted_file_dev_null_hunk_still_ends_before_next_file_header() {
        let diff = "\
--- a/src/gone.rs
+++ /dev/null
@@ -1,2 +0,0 @@
-fn gone_a() {}
-fn gone_b() {}
--- a/src/keep.rs
+++ b/src/keep.rs
@@ -1,1 +1,2 @@
 fn keep() {}
+fn added_after_delete() { unsafe { bad(); } }
";
        let (facts, units) = parse_and_collect_facts(diff);
        assert_eq!(facts.files.len(), 1);
        assert_eq!(facts.files[0].path, "src/keep.rs");
        assert_eq!(facts.unsafe_or_ffi, 1);
        assert!(facts.unsafe_files.contains("src/keep.rs"));
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].path, "src/keep.rs");
    }

    #[test]
    fn c_quoted_git_paths_decode_tabs_quotes_octal_utf8_and_mnemonic_prefixes() {
        let diff = "\
diff --git \"i/src/a\\tb.rs\" \"w/src/a\\tb.rs\"
--- \"i/src/a\\tb.rs\"
+++ \"w/src/a\\tb.rs\"\t2026-12-18
@@ -1,1 +1,2 @@
 fn ok() {}
+unsafe { danger(); }
diff --git \"a/src/caf\\303\\251\\\"x.rs\" \"b/src/caf\\303\\251\\\"x.rs\"
--- \"a/src/caf\\303\\251\\\"x.rs\"
+++ \"b/src/caf\\303\\251\\\"x.rs\"
@@ -1,1 +1,2 @@
 fn ok2() {}
+let _ = opt.unwrap();
";
        let norm = crate::guard_diff_header::normalize_mnemonic_diff_headers(diff);
        let (facts, units) = parse_and_collect_facts(&norm);
        assert_eq!(facts.files.len(), 2);
        assert_eq!(facts.files[0].path, "src/a\tb.rs");
        assert_eq!(facts.files[1].path, "src/café\"x.rs");
        assert_eq!(units.len(), 2);
        assert_eq!(units[0].path, "src/a\tb.rs");
        assert_eq!(units[1].path, "src/café\"x.rs");
    }
}
