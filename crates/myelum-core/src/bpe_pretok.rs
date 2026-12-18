//! Exact zero-backtracking pure-Rust pretokenizers for `o200k_base` and `cl100k_base`.
//!
//! Uses the build-time Unicode 16.0.0 General Category table generated from `regex-syntax`
//! (`OUT_DIR/unicode_cat.rs`) for bit-exact parity with `tiktoken-rs 0.12.1`.

include!(concat!(env!("OUT_DIR"), "/unicode_cat.rs"));

use crate::bpe_table::Pretokenizer;

pub(crate) struct PretokIter<'a> {
    text: &'a str,
    pos: usize,
    kind: Pretokenizer,
}

impl<'a> PretokIter<'a> {
    #[inline]
    pub(crate) fn new(text: &'a str, kind: Pretokenizer) -> Self {
        Self { text, pos: 0, kind }
    }
}

impl<'a> Iterator for PretokIter<'a> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.text.len() {
            return None;
        }
        let start = self.pos;
        let end = match self.kind {
            Pretokenizer::O200k => next_o200k(self.text, start),
            Pretokenizer::Cl100k => next_cl100k(self.text, start),
            Pretokenizer::Gemma4Sp => self.text.len(),
        };
        self.pos = end;
        self.text.as_bytes().get(start..end)
    }
}

#[inline]
fn is_letter(cat: u8) -> bool {
    matches!(cat, CAT_UPPER_TITLE | CAT_LOWER | CAT_CASE_FREE)
}

#[inline]
fn is_upper_side(cat: u8) -> bool {
    matches!(cat, CAT_UPPER_TITLE | CAT_CASE_FREE | CAT_MARK)
}

#[inline]
fn is_lower_side(cat: u8) -> bool {
    matches!(cat, CAT_LOWER | CAT_CASE_FREE | CAT_MARK)
}

#[inline]
fn is_word_prefix(c: char, cat: u8) -> bool {
    c != '\r' && c != '\n' && !is_letter(cat) && cat != CAT_NUM
}

#[inline]
fn is_punct(cat: u8) -> bool {
    cat != CAT_SPACE && !is_letter(cat) && cat != CAT_NUM
}

#[inline]
fn first_char(s: &str, pos: usize) -> Option<(char, usize)> {
    let ch = s.get(pos..)?.chars().next()?;
    Some((ch, pos + ch.len_utf8()))
}

/// Match `(?i:'s|'t|'re|'ve|'m|'ll|'d)` (including Unicode case-fold `'ſ'` U+017F for `'s'`).
#[inline]
fn match_contraction(s: &str, pos: usize) -> usize {
    let bytes = s.as_bytes();
    if bytes.get(pos) != Some(&b'\'') {
        return pos;
    }
    let Some((c1, p2)) = first_char(s, pos + 1) else {
        return pos;
    };
    match c1 {
        's' | 'S' | '\u{017F}' | 't' | 'T' | 'm' | 'M' | 'd' | 'D' => p2,
        'r' | 'R' | 'v' | 'V' => {
            if matches!(bytes.get(p2), Some(b'e' | b'E')) {
                p2 + 1
            } else {
                pos
            }
        }
        'l' | 'L' => {
            if matches!(bytes.get(p2), Some(b'l' | b'L')) {
                p2 + 1
            } else {
                pos
            }
        }
        _ => pos,
    }
}

/// Exact non-backtracking match for `[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+`.
fn match_u_star_l_plus(s: &str, start: usize) -> Option<usize> {
    let mut last_both_end: Option<usize> = None;
    let tail = s.get(start..)?;
    for (off, ch) in tail.char_indices() {
        let cat = char_cat(ch);
        match cat {
            CAT_UPPER_TITLE => {}
            CAT_CASE_FREE | CAT_MARK => {
                last_both_end = Some(start + off + ch.len_utf8());
            }
            CAT_LOWER => {
                let lower_start = start + off + ch.len_utf8();
                return Some(consume_while(s, lower_start, is_lower_side));
            }
            _ => break,
        }
    }
    last_both_end
}

/// Exact match for `[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*`.
fn match_u_plus_l_star(s: &str, start: usize) -> Option<usize> {
    let (c0, p1) = first_char(s, start)?;
    if !is_upper_side(char_cat(c0)) {
        return None;
    }
    let u_end = consume_while(s, p1, is_upper_side);
    Some(consume_while(s, u_end, is_lower_side))
}

#[inline]
fn consume_while(s: &str, start: usize, pred: fn(u8) -> bool) -> usize {
    let Some(tail) = s.get(start..) else {
        return start;
    };
    for (off, ch) in tail.char_indices() {
        if !pred(char_cat(ch)) {
            return start + off;
        }
    }
    s.len()
}

fn consume_digits_up_to_3(s: &str, first_end: usize) -> usize {
    let mut end = first_end;
    for _ in 0..2 {
        let Some((ch, next)) = first_char(s, end) else {
            break;
        };
        if char_cat(ch) == CAT_NUM {
            end = next;
        } else {
            break;
        }
    }
    end
}

fn consume_trailing_bytes(s: &str, mut end: usize, allow_slash: bool) -> usize {
    let bytes = s.as_bytes();
    while let Some(&b) = bytes.get(end) {
        if b == b'\r' || b == b'\n' || (allow_slash && b == b'/') {
            end += 1;
        } else {
            break;
        }
    }
    end
}

/// Scan maximal `\s+` run from `pos`, returning `(ws_end, prev_ws_end, last_nl_end)`.
fn scan_ws(s: &str, pos: usize) -> (usize, usize, Option<usize>) {
    let bytes = s.as_bytes();
    let mut i = pos;
    let mut prev = pos;
    let mut last_nl: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            if !matches!(b, b'\t'..=b'\r' | b' ') {
                break;
            }
            prev = i;
            i += 1;
            if b == b'\r' || b == b'\n' {
                last_nl = Some(i);
            }
        } else if let Some((ch, next)) = first_char(s, i)
            && char_cat(ch) == CAT_SPACE
        {
            prev = i;
            i = next;
        } else {
            break;
        }
    }
    (i, prev, last_nl)
}

fn next_o200k(s: &str, pos: usize) -> usize {
    let Some((c0, p1)) = first_char(s, pos) else {
        return s.len();
    };
    let cat0 = char_cat(c0);

    // Branch 1: [^\r\n\p{L}\p{N}]? U* L+ contraction?
    if is_word_prefix(c0, cat0) {
        if let Some(end) = match_u_star_l_plus(s, p1) {
            return match_contraction(s, end);
        }
        if cat0 == CAT_MARK
            && let Some(end) = match_u_star_l_plus(s, pos)
        {
            return match_contraction(s, end);
        }
    } else if let Some(end) = match_u_star_l_plus(s, pos) {
        return match_contraction(s, end);
    }

    // Branch 2: [^\r\n\p{L}\p{N}]? U+ L* contraction?
    if is_word_prefix(c0, cat0)
        && let Some(end) = match_u_plus_l_star(s, p1)
    {
        return match_contraction(s, end);
    }
    if is_upper_side(cat0)
        && let Some(end) = match_u_plus_l_star(s, pos)
    {
        return match_contraction(s, end);
    }

    // Branch 3: \p{N}{1,3}
    if cat0 == CAT_NUM {
        return consume_digits_up_to_3(s, p1);
    }

    // Branch 4:  ?[^\s\p{L}\p{N}]+[\r\n/]*
    if c0 == ' '
        && let Some((c1, p2)) = first_char(s, p1)
        && is_punct(char_cat(c1))
    {
        let end = consume_while(s, p2, is_punct);
        return consume_trailing_bytes(s, end, true);
    }
    if is_punct(cat0) {
        let end = consume_while(s, p1, is_punct);
        return consume_trailing_bytes(s, end, true);
    }

    // Branches 5, 6, 7: \s*[\r\n]+ | \s+(?!\S) | \s+
    let (ws_end, prev_ws_end, last_nl_end) = scan_ws(s, pos);
    if let Some(nl_end) = last_nl_end {
        return nl_end;
    }
    if ws_end == s.len() {
        return ws_end;
    }
    if prev_ws_end > pos {
        return prev_ws_end;
    }
    ws_end.max(p1)
}

fn next_cl100k(s: &str, pos: usize) -> usize {
    // Branch 1: '(?i:[sdmt]|ll|ve|re)
    let contraction_end = match_contraction(s, pos);
    if contraction_end > pos {
        return contraction_end;
    }

    let Some((c0, p1)) = first_char(s, pos) else {
        return s.len();
    };
    let cat0 = char_cat(c0);

    // Branch 2: [^\r\n\p{L}\p{N}]?+\p{L}++
    if is_word_prefix(c0, cat0) {
        if let Some((c1, p2)) = first_char(s, p1)
            && is_letter(char_cat(c1))
        {
            return consume_while(s, p2, is_letter);
        }
    } else if is_letter(cat0) {
        return consume_while(s, p1, is_letter);
    }

    // Branch 3: \p{N}{1,3}+
    if cat0 == CAT_NUM {
        return consume_digits_up_to_3(s, p1);
    }

    // Branch 4:  ?[^\s\p{L}\p{N}]++[\r\n]*+
    if c0 == ' '
        && let Some((c1, p2)) = first_char(s, p1)
        && is_punct(char_cat(c1))
    {
        let end = consume_while(s, p2, is_punct);
        return consume_trailing_bytes(s, end, false);
    }
    if is_punct(cat0) {
        let end = consume_while(s, p1, is_punct);
        return consume_trailing_bytes(s, end, false);
    }

    // Branches 5, 6, 7, 8: \s++$ | \s*[\r\n] | \s+(?!\S) | \s
    let (ws_end, prev_ws_end, last_nl_end) = scan_ws(s, pos);
    if ws_end == s.len() {
        return ws_end;
    }
    if let Some(nl_end) = last_nl_end {
        return nl_end;
    }
    if prev_ws_end > pos {
        return prev_ws_end;
    }
    ws_end.max(p1)
}
