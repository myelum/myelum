//! Glob/expansion automaton and exact 254-byte POSIX filename DP matcher for `hooks::shell_secrets`.

use crate::hooks::shell_ansic::decode_ansic_quote;
use crate::hooks::shell_glob_compile::compile_raw_word_atoms;
use crate::hooks::shell_opts::GlobOpts;

#[derive(Debug, Clone)]
pub(crate) enum GlobAtom {
    Lit(u8),
    QuotedDigits,
    AnyChar,
    UncertainChar,
    Star,
    BraceStar,
    QuotedExpansion,
    UnquotedExpansion,
    Class {
        negated: bool,
        ranges: Vec<(u8, u8)>,
    },
}

impl GlobAtom {
    fn is_star(&self) -> bool {
        matches!(
            self,
            Self::Star | Self::BraceStar | Self::QuotedExpansion | Self::UnquotedExpansion
        )
    }

    fn triggers_glob(&self) -> bool {
        matches!(
            self,
            Self::Star
                | Self::AnyChar
                | Self::UncertainChar
                | Self::Class { .. }
                | Self::UnquotedExpansion
        )
    }

    fn can_match_star(&self, at_leading_dot: bool, opts: GlobOpts) -> bool {
        match self {
            Self::BraceStar | Self::QuotedExpansion | Self::UnquotedExpansion => true,
            Self::Star => opts.dotglob || !at_leading_dot,
            _ => false,
        }
    }

    fn matches_byte(&self, b: u8, at_leading_dot: bool, opts: GlobOpts) -> bool {
        match self {
            Self::Lit(c) => opts.nocaseglob && c.eq_ignore_ascii_case(&b) || *c == b,
            Self::QuotedDigits => b.is_ascii_digit(),
            Self::AnyChar | Self::UncertainChar => opts.dotglob || !at_leading_dot,
            Self::Star | Self::BraceStar | Self::QuotedExpansion | Self::UnquotedExpansion => false,
            Self::Class { negated, ranges } => {
                if at_leading_dot && !opts.dotglob {
                    return false;
                }
                let test = |ch: u8| ranges.iter().any(|&(lo, hi)| ch >= lo && ch <= hi) ^ *negated;
                if opts.nocaseglob {
                    test(b.to_ascii_lowercase()) || test(b.to_ascii_uppercase())
                } else {
                    test(b)
                }
            }
        }
    }

    /// Evaluates across the full 254-byte POSIX filename alphabet (`1..=255` excluding `'/'`).
    fn matches_valid(&self, excluded: Option<u8>, opts: GlobOpts) -> bool {
        (1u8..=u8::MAX)
            .filter(|&b| b != b'/' && Some(b) != excluded)
            .any(|b| self.matches_byte(b, false, opts))
    }
}

/// Returns `true` if `raw` can expand into multiple shell arguments (unquoted glob,
/// unquoted expansion via IFS splitting, quoted multi-word `"$@"`/`"${arr[@]}"`,
/// unexpanded brace expansion, or extglob/Zsh extendedglob).
pub(crate) fn raw_can_expand_multiword(raw: &str, unexpanded_brace: bool, opts: GlobOpts) -> bool {
    if unexpanded_brace {
        return true;
    }
    let Some(atoms) = compile_raw_word_atoms(raw, false, opts.extglob) else {
        return true;
    };
    atoms.iter().any(GlobAtom::triggers_glob)
}

/// Returns `true` if `raw` (original shell word before quote removal) can expand/glob to
/// `.env`, `auth.json`, or any non-safe `.env.<suffix>` (including empty `.env.`) under `opts`.
pub(crate) fn raw_word_can_match_secret(raw: &str, unexpanded_brace: bool, opts: GlobOpts) -> bool {
    let Some(atoms) = compile_raw_word_atoms(raw, unexpanded_brace, opts.extglob) else {
        return true;
    };
    if atoms
        .iter()
        .any(|a| matches!(a, GlobAtom::UnquotedExpansion))
    {
        return true;
    }
    let base_start = atoms
        .iter()
        .rposition(|a| matches!(a, GlobAtom::Lit(b'/')))
        .map_or(0, |p| p + 1);
    let base = &atoms[base_start..];
    if base.is_empty() {
        return false;
    }
    let eff_opts = GlobOpts {
        nocaseglob: opts.nocaseglob && base.iter().any(GlobAtom::triggers_glob),
        ..opts
    };
    atoms_can_match_secret(base, eff_opts)
        || base.iter().enumerate().any(|(idx, a)| {
            idx > 0
                && matches!(a, GlobAtom::QuotedExpansion)
                && atoms_can_match_secret(&base[idx..], eff_opts)
        })
}

fn step_glob_dp(atoms: &[GlobAtom], target: &[u8], opts: GlobOpts) -> Vec<bool> {
    let n = atoms.len();
    let mut dp = vec![false; n + 1];
    dp[0] = true;
    let starts_dot = target.first() == Some(&b'.');
    for p in 0..n {
        if dp[p] && atoms[p].can_match_star(starts_dot, opts) {
            dp[p + 1] = true;
        }
    }
    for (ti, &ch) in target.iter().enumerate() {
        let leading_dot = ti == 0 && ch == b'.';
        let mut next = vec![false; n + 1];
        for p in 0..n {
            if !dp[p] {
                continue;
            }
            if atoms[p].can_match_star(leading_dot, opts) {
                next[p] = true;
                next[p + 1] = true;
            } else if atoms[p].matches_byte(ch, leading_dot, opts) {
                next[p + 1] = true;
            }
        }
        for p in 0..n {
            if next[p] && atoms[p].is_star() {
                next[p + 1] = true;
            }
        }
        dp = next;
    }
    dp
}

fn atoms_match_exact(atoms: &[GlobAtom], target: &[u8], opts: GlobOpts) -> bool {
    step_glob_dp(atoms, target, opts)[atoms.len()]
}

fn atoms_can_match_secret(atoms: &[GlobAtom], opts: GlobOpts) -> bool {
    if atoms_match_exact(atoms, b".env", opts) || atoms_match_exact(atoms, b"auth.json", opts) {
        return true;
    }
    for (p, &reachable) in step_glob_dp(atoms, b".env.", opts).iter().enumerate() {
        if !reachable {
            continue;
        }
        let tail = &atoms[p..];
        if tail.is_empty() {
            return true;
        }
        if !tail
            .iter()
            .all(|a| a.is_star() || a.matches_valid(None, opts))
        {
            continue;
        }
        if tail.iter().any(GlobAtom::is_star) {
            return true;
        }
        let safe_word: Option<&[u8]> = match tail.len() {
            6 => Some(b"sample"),
            7 => Some(b"example"),
            8 => Some(b"template"),
            _ => None,
        };
        if safe_word.is_none_or(|w| {
            tail.iter()
                .zip(w.iter())
                .any(|(a, &b)| a.matches_valid(Some(b), opts))
        }) {
            return true;
        }
    }
    false
}

/// Linear quote-aware pre-scan: returns `true` if `raw` contains ANY unquoted `$`/`\``
/// expansion (other than ANSI-C `$'...'`) or double-quoted multi-word expansion
/// (`"$@"`, `"${arr[@]}"`, etc.) anywhere in the word, including inside `[...]` ranges/classes.
pub(crate) fn has_splitting_expansion(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i = (i + 2).min(bytes.len()),
            b'\'' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                i = (i + 1).min(bytes.len());
            }
            b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                let mut tmp = String::new();
                let (next, _) = decode_ansic_quote(raw, i, &mut tmp);
                i = next;
            }
            b'"' => match scan_dq_for_multiword(bytes, i) {
                Some(next) => i = next,
                None => return true,
            },
            b'$' | b'`' => return true,
            _ => i += 1,
        }
    }
    false
}

fn scan_dq_for_multiword(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] != b'"' {
        if bytes[i] == b'\\'
            && i + 1 < bytes.len()
            && matches!(bytes[i + 1], b'"' | b'\\' | b'$' | b'`' | b'\n')
        {
            i += 2;
        } else if bytes[i] == b'$'
            && bytes
                .get(i + 1)
                .is_some_and(|&n| is_dollar_expansion_start(n))
        {
            let end = skip_dollar_span(bytes, i);
            if is_quoted_multiword_dollar(&bytes[i..end]) {
                return None;
            }
            i = end;
        } else if bytes[i] == b'`' {
            i = skip_backtick_span(bytes, i);
        } else {
            i += 1;
        }
    }
    Some((i + 1).min(bytes.len()))
}

pub(crate) fn is_quoted_integer_dollar(span: &[u8]) -> bool {
    if matches!(span, b"$#" | b"$?" | b"$$") {
        return true;
    }
    let Some(body) = span.strip_prefix(b"${#").and_then(|s| s.strip_suffix(b"}")) else {
        return false;
    };
    if body.is_empty() || matches!(body, b"@" | b"*") || body.iter().all(u8::is_ascii_digit) {
        return true;
    }
    let (name, sub) = match body.iter().position(|&b| b == b'[') {
        Some(pos) => (&body[..pos], Some(&body[pos..])),
        None => (body, None),
    };
    let name_ok = name
        .first()
        .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
        && name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_');
    let sub_ok = match sub {
        None => true,
        Some(b"[@]" | b"[*]") => true,
        Some(s) => s
            .strip_prefix(b"[")
            .and_then(|t| t.strip_suffix(b"]"))
            .is_some_and(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit)),
    };
    name_ok && sub_ok
}

pub(crate) fn is_quoted_multiword_dollar(span: &[u8]) -> bool {
    if span == b"$@" {
        return true;
    }
    if !span.starts_with(b"${") || is_quoted_integer_dollar(span) {
        return false;
    }
    let body = span
        .strip_prefix(b"${")
        .and_then(|s| s.strip_suffix(b"}"))
        .unwrap_or(&span[2..]);
    let after_bang = body.strip_prefix(b"!").unwrap_or(body);
    after_bang.starts_with(b"@")
        || (body.starts_with(b"!") && body.ends_with(b"@"))
        || body.windows(3).any(|w| w == b"[@]" || w == b"${@")
        || body.windows(2).any(|w| w == b"$@")
}

pub(crate) fn is_dollar_expansion_start(b: u8) -> bool {
    matches!(
        b,
        b'{' | b'(' | b'[' | b'@' | b'*' | b'#' | b'?' | b'-' | b'$' | b'!' | b'_'
    ) || b.is_ascii_alphanumeric()
}

pub(crate) fn skip_balanced(bytes: &[u8], start: usize, open: u8, close: u8) -> usize {
    let (mut j, mut d) = (start + 1, 1usize);
    while j < bytes.len() && d > 0 {
        if bytes[j] == b'\\' && j + 1 < bytes.len() {
            j += 2;
            continue;
        }
        if bytes[j] == open {
            d += 1;
        } else if bytes[j] == close {
            d -= 1;
        }
        j += 1;
    }
    j
}

pub(crate) fn skip_dollar_span(bytes: &[u8], i: usize) -> usize {
    match bytes.get(i + 1) {
        Some(b'{') => skip_balanced(bytes, i + 1, b'{', b'}'),
        Some(b'(') => skip_balanced(bytes, i + 1, b'(', b')'),
        Some(b'[') => skip_balanced(bytes, i + 1, b'[', b']'),
        Some(&b) if b.is_ascii_alphabetic() || b == b'_' => {
            let mut j = i + 2;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            j
        }
        Some(_) => i + 2,
        None => i + 1,
    }
}

pub(crate) fn skip_backtick_span(bytes: &[u8], i: usize) -> usize {
    let mut j = i + 1;
    while j < bytes.len() && bytes[j] != b'`' {
        j += if bytes[j] == b'\\' && j + 1 < bytes.len() {
            2
        } else {
            1
        };
    }
    (j + 1).min(bytes.len())
}
