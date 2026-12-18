//! Quote-aware raw shell word compiler for `hooks::shell_glob`.
//! Preserves per-span quoting, detects quoted multi-word positional/array expansions
//! (`"$@"`, `"${arr[@]}"`), handles expansions inside `[...]` bracket classes, and
//! implements all 14 POSIX character classes with conservative negation handling.

use crate::hooks::shell_ansic::decode_ansic_quote;
use crate::hooks::shell_glob::{
    GlobAtom, has_splitting_expansion, is_dollar_expansion_start, is_quoted_integer_dollar,
    is_quoted_multiword_dollar, skip_backtick_span, skip_balanced, skip_dollar_span,
};
use crate::hooks::shell_quotes::strip_line_continuations;

pub(crate) fn compile_raw_word_atoms(
    raw: &str,
    unexpanded_brace: bool,
    extglob: bool,
) -> Option<Vec<GlobAtom>> {
    let cleaned = strip_line_continuations(raw);
    let raw = cleaned.as_ref();
    if has_splitting_expansion(raw) {
        return Some(vec![GlobAtom::UnquotedExpansion]);
    }
    let bytes = raw.as_bytes();
    let mut atoms = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => i = push_single_quoted(bytes, i, &mut atoms),
            b'"' => i = push_double_quoted(bytes, i, &mut atoms),
            b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                let mut decoded = String::new();
                let (next, err) = decode_ansic_quote(raw, i, &mut decoded);
                if err.is_some() {
                    return None;
                }
                atoms.extend(decoded.bytes().map(GlobAtom::Lit));
                i = next;
            }
            b'\\' if i + 1 < bytes.len() => {
                if bytes[i + 1] != b'\n' {
                    atoms.push(GlobAtom::Lit(bytes[i + 1]));
                }
                i += 2;
            }
            b'$' => {
                atoms.push(GlobAtom::UnquotedExpansion);
                i = skip_dollar_span(bytes, i);
            }
            b'`' => {
                atoms.push(GlobAtom::UnquotedExpansion);
                i = skip_backtick_span(bytes, i);
            }
            b'{' if unexpanded_brace => {
                let end = skip_balanced(bytes, i, b'{', b'}');
                atoms.push(if bytes[i..end].contains(&b'/') {
                    GlobAtom::QuotedExpansion
                } else {
                    GlobAtom::BraceStar
                });
                i = end;
            }
            b'^' if extglob => return None,
            b'~' if extglob && i > 0 => return None,
            b'(' if bytes.get(i + 1) == Some(&b'#') => return None,
            b if matches!(b, b'?' | b'*' | b'+' | b'@' | b'!')
                && bytes.get(i + 1) == Some(&b'(') =>
            {
                return None;
            }
            b'*' | b'?' => {
                atoms.push(if bytes[i] == b'*' {
                    GlobAtom::Star
                } else {
                    GlobAtom::AnyChar
                });
                i += 1;
            }
            b'[' => match parse_bracket_class(raw, bytes, i) {
                Some((atom, next)) => {
                    atoms.push(atom);
                    i = next;
                }
                None => {
                    atoms.push(GlobAtom::Lit(b'['));
                    i += 1;
                }
            },
            b'(' if atoms.iter().any(is_glob_qualifier_prev) => return None,
            b => {
                atoms.push(GlobAtom::Lit(b));
                i += 1;
            }
        }
    }
    Some(atoms)
}

fn is_glob_qualifier_prev(atom: &GlobAtom) -> bool {
    matches!(
        atom,
        GlobAtom::Star | GlobAtom::AnyChar | GlobAtom::Class { .. }
    )
}

fn push_single_quoted(bytes: &[u8], start: usize, atoms: &mut Vec<GlobAtom>) -> usize {
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] != b'\'' {
        atoms.push(GlobAtom::Lit(bytes[i]));
        i += 1;
    }
    (i + 1).min(bytes.len())
}

fn push_double_quoted(bytes: &[u8], start: usize, atoms: &mut Vec<GlobAtom>) -> usize {
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] != b'"' {
        match bytes[i] {
            b'\\'
                if i + 1 < bytes.len()
                    && matches!(bytes[i + 1], b'"' | b'\\' | b'$' | b'`' | b'\n') =>
            {
                if bytes[i + 1] != b'\n' {
                    atoms.push(GlobAtom::Lit(bytes[i + 1]));
                }
                i += 2;
            }
            b'$' if bytes
                .get(i + 1)
                .is_some_and(|&n| is_dollar_expansion_start(n)) =>
            {
                let end = skip_dollar_span(bytes, i);
                let span = &bytes[i..end];
                atoms.push(if is_quoted_multiword_dollar(span) {
                    GlobAtom::UnquotedExpansion
                } else if is_quoted_integer_dollar(span) {
                    GlobAtom::QuotedDigits
                } else {
                    GlobAtom::QuotedExpansion
                });
                i = end;
            }
            b'`' => {
                atoms.push(GlobAtom::QuotedExpansion);
                i = skip_backtick_span(bytes, i);
            }
            b => {
                atoms.push(GlobAtom::Lit(b));
                i += 1;
            }
        }
    }
    (i + 1).min(bytes.len())
}

/// Push exact ASCII ranges for all 14 POSIX character classes. Returns `false` if unrecognized.
fn push_posix_class(name: &[u8], ranges: &mut Vec<(u8, u8)>) -> bool {
    match name {
        b"alnum" => ranges.extend_from_slice(&[(b'0', b'9'), (b'A', b'Z'), (b'a', b'z')]),
        b"alpha" => ranges.extend_from_slice(&[(b'A', b'Z'), (b'a', b'z')]),
        b"ascii" => ranges.push((0x00, 0x7f)),
        b"blank" => ranges.extend_from_slice(&[(b'\t', b'\t'), (b' ', b' ')]),
        b"cntrl" => ranges.extend_from_slice(&[(0x00, 0x1f), (0x7f, 0x7f)]),
        b"digit" => ranges.push((b'0', b'9')),
        b"graph" => ranges.push((0x21, 0x7e)),
        b"lower" => ranges.push((b'a', b'z')),
        b"print" => ranges.push((0x20, 0x7e)),
        b"punct" => {
            ranges.extend_from_slice(&[(b'!', b'/'), (b':', b'@'), (b'[', b'`'), (b'{', b'~')])
        }
        b"space" => ranges.extend_from_slice(&[(0x09, 0x0d), (b' ', b' ')]),
        b"upper" => ranges.push((b'A', b'Z')),
        b"word" => {
            ranges.extend_from_slice(&[(b'0', b'9'), (b'A', b'Z'), (b'_', b'_'), (b'a', b'z')])
        }
        b"xdigit" => ranges.extend_from_slice(&[(b'0', b'9'), (b'A', b'F'), (b'a', b'f')]),
        _ => return false,
    }
    true
}

#[derive(Default)]
struct BracketState {
    ranges: Vec<(u8, u8)>,
    uncertain: bool,
}

fn scan_bracket_double_quote(bytes: &[u8], start: usize, st: &mut BracketState) -> usize {
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] != b'"' {
        match bytes[i] {
            b'\\'
                if i + 1 < bytes.len()
                    && matches!(bytes[i + 1], b'"' | b'\\' | b'$' | b'`' | b'\n') =>
            {
                if bytes[i + 1] != b'\n' {
                    st.ranges.push((bytes[i + 1], bytes[i + 1]));
                }
                i += 2;
            }
            b'$' if bytes
                .get(i + 1)
                .is_some_and(|&n| is_dollar_expansion_start(n)) =>
            {
                st.uncertain = true;
                i = skip_dollar_span(bytes, i);
            }
            b'`' => {
                st.uncertain = true;
                i = skip_backtick_span(bytes, i);
            }
            b => {
                st.ranges.push((b, b));
                i += 1;
            }
        }
    }
    (i + 1).min(bytes.len())
}

fn parse_bracket_class(raw: &str, bytes: &[u8], start: usize) -> Option<(GlobAtom, usize)> {
    let mut i = start + 1;
    if i >= bytes.len() {
        return None;
    }
    let negated = matches!(bytes[i], b'!' | b'^');
    if negated {
        i += 1;
    }
    let mut st = BracketState::default();
    let first_idx = i;
    while i < bytes.len() {
        if bytes[i] == b']' && i > first_idx {
            let atom = if st.uncertain {
                GlobAtom::UncertainChar
            } else {
                GlobAtom::Class {
                    negated,
                    ranges: st.ranges,
                }
            };
            return Some((atom, i + 1));
        }
        if bytes[i] == b'['
            && let Some(&kind @ (b':' | b'=' | b'.')) = bytes.get(i + 1)
            && let Some(rel) = bytes[i + 2..].windows(2).position(|w| w == [kind, b']'])
        {
            if kind != b':' || !push_posix_class(&bytes[i + 2..i + 2 + rel], &mut st.ranges) {
                st.uncertain = true;
            }
            i += 4 + rel;
            continue;
        }
        i = step_bracket_item(raw, bytes, i, &mut st);
    }
    None
}

fn parse_bracket_atom(
    raw: &str,
    bytes: &[u8],
    i: usize,
    st: &mut BracketState,
) -> (Option<u8>, usize) {
    match bytes[i] {
        b'\'' => {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != b'\'' {
                j += 1;
            }
            let slice = &bytes[start..j];
            let next = (j + 1).min(bytes.len());
            if slice.len() == 1 {
                (Some(slice[0]), next)
            } else {
                st.ranges.extend(slice.iter().map(|&b| (b, b)));
                (None, next)
            }
        }
        b'"' => {
            let mut tmp = BracketState::default();
            let next = scan_bracket_double_quote(bytes, i, &mut tmp);
            if !tmp.uncertain && tmp.ranges.len() == 1 {
                (Some(tmp.ranges[0].0), next)
            } else {
                st.uncertain |= tmp.uncertain;
                st.ranges.extend(tmp.ranges);
                (None, next)
            }
        }
        b'$' if bytes.get(i + 1) == Some(&b'\'') => {
            let mut decoded = String::new();
            let (next, err) = decode_ansic_quote(raw, i, &mut decoded);
            if err.is_some() {
                st.uncertain = true;
                (None, next)
            } else if decoded.len() == 1 {
                (Some(decoded.as_bytes()[0]), next)
            } else {
                st.ranges.extend(decoded.bytes().map(|b| (b, b)));
                (None, next)
            }
        }
        b'\\' if i + 1 < bytes.len() => (Some(bytes[i + 1]), i + 2),
        b => (Some(b), i + 1),
    }
}

fn step_bracket_item(raw: &str, bytes: &[u8], i: usize, st: &mut BracketState) -> usize {
    let (lhs, next) = parse_bracket_atom(raw, bytes, i, st);
    if bytes.get(next) == Some(&b'-') && bytes.get(next + 1).is_some_and(|&hi| hi != b']') {
        let (rhs, after) = parse_bracket_atom(raw, bytes, next + 1, st);
        if let (Some(lo), Some(hi)) = (lhs, rhs) {
            st.ranges.push((lo.min(hi), lo.max(hi)));
        } else {
            st.uncertain = true;
        }
        return after;
    }
    if let Some(ch) = lhs {
        st.ranges.push((ch, ch));
    }
    next
}
