//! Bash/Zsh arithmetic evaluation taint analysis for `hooks::shell_lex`,
//! `hooks::shell_quotes`, `hooks::shell_commits`, and `hooks::shell_builtins`.

use crate::hooks::shell_env::{
    is_cdpath_var_name, is_dangerous_env_name, is_git_override_env_name, is_path_var_name,
    is_startup_hook_var_name, is_valid_static_var_name, split_assign_lhs,
};
use crate::hooks::shell_lex::LexState;

fn is_tracked_arith_var(name: &str) -> bool {
    is_git_override_env_name(name)
        || is_cdpath_var_name(name)
        || is_path_var_name(name)
        || name == "SHELLOPTS"
        || is_startup_hook_var_name(name)
        || is_dangerous_env_name(name)
}

fn skip_numeric_literal(bytes: &[u8], mut i: usize) -> usize {
    let starts_zero = bytes[i] == b'0';
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if starts_zero && matches!(bytes.get(i), Some(b'x' | b'X')) {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
            i += 1;
        }
    } else if bytes.get(i) == Some(&b'#') {
        i += 1;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'@' | b'_'))
        {
            i += 1;
        }
    }
    i
}

fn skip_arith_bracket(bytes: &[u8], mut j: usize) -> usize {
    if bytes.get(j) != Some(&b'[') {
        return j;
    }
    let mut depth = 1usize;
    j += 1;
    while j < bytes.len() && depth > 0 {
        if bytes[j] == b'[' {
            depth += 1;
        } else if bytes[j] == b']' {
            depth -= 1;
        }
        j += 1;
    }
    j
}

fn has_prefix_inc_dec(bytes: &[u8], start: usize) -> bool {
    let mut k = start;
    while k > 0 && bytes[k - 1].is_ascii_whitespace() {
        k -= 1;
    }
    k >= 2 && matches!(bytes[k - 1], b'+' | b'-') && bytes[k - 2] == bytes[k - 1]
}

fn is_pure_lhs_write(bytes: &[u8], start: usize, end: usize) -> bool {
    let mut k = start;
    while k > 0 && bytes[k - 1].is_ascii_whitespace() {
        k -= 1;
    }
    if !(k == 0 || matches!(bytes[k - 1], b',' | b'(' | b';')) {
        return false;
    }
    let mut j = end;
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    bytes.get(j) == Some(&b'=') && bytes.get(j + 1) != Some(&b'=')
}

fn is_arith_assign_op(bytes: &[u8], j: usize) -> bool {
    match bytes.get(j) {
        Some(b'=') => bytes.get(j + 1) != Some(&b'='),
        Some(b'+' | b'-') => bytes.get(j + 1) == Some(&b'=') || bytes.get(j + 1) == bytes.get(j),
        Some(b'*' | b'/' | b'%' | b'&' | b'|' | b'^') => bytes.get(j + 1) == Some(&b'='),
        Some(b'<' | b'>') => bytes.get(j + 1) == bytes.get(j) && bytes.get(j + 2) == Some(&b'='),
        _ => false,
    }
}

/// Returns `true` if `expr` contains an unknown variable reference or dynamic expansion
/// that Bash/Zsh recursively evaluates as an arithmetic expression.
pub(crate) fn arith_expr_taints(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'$' if matches!(bytes.get(i + 1), Some(b'#' | b'?' | b'$' | b'!')) => i += 2,
            b'$' | b'`' => return true,
            b'0'..=b'9' => i = skip_numeric_literal(bytes, i),
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let name = &expr[start..i];
                if is_tracked_arith_var(name) || !is_pure_lhs_write(bytes, start, i) {
                    return true;
                }
            }
            _ => i += 1,
        }
    }
    false
}

/// Inspect an arithmetic expression, invoking `on_assign` for each written variable name
/// and returning `true` if any unknown variable reference or dynamic expansion is evaluated.
pub(crate) fn inspect_arith_expr_with(expr: &str, mut on_assign: impl FnMut(&str)) -> bool {
    let bytes = expr.as_bytes();
    let (mut i, mut tainted) = (0usize, false);
    while i < bytes.len() {
        match bytes[i] {
            b'$' if matches!(bytes.get(i + 1), Some(b'#' | b'?' | b'$' | b'!')) => i += 2,
            b'$' | b'`' => {
                tainted = true;
                i += 1;
            }
            b'0'..=b'9' => i = skip_numeric_literal(bytes, i),
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let name = &expr[start..i];
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                j = skip_arith_bracket(bytes, j);
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if has_prefix_inc_dec(bytes, start) || is_arith_assign_op(bytes, j) {
                    on_assign(name);
                }
                if !is_pure_lhs_write(bytes, start, i) {
                    tainted = true;
                }
            }
            _ => i += 1,
        }
    }
    tainted
}

/// Inspect an arithmetic expression for both direct tracked-variable assignments and
/// recursive evaluation of unknown variables.
pub(crate) fn inspect_arith_expr(expr: &str, st: &mut LexState<'_>) {
    if inspect_arith_expr_with(expr, |name| st.record_param_assign_name(name, true)) {
        st.record_arith_taint();
    }
}

pub(crate) fn is_arith_prefix_keyword(word: &str) -> bool {
    matches!(
        word,
        "for" | "if" | "elif" | "then" | "else" | "while" | "until" | "do" | "{" | "!" | "time"
    )
}

pub(crate) fn scan_standalone_arith(cmd: &str, open_pos: usize, st: &mut LexState<'_>) {
    let bytes = cmd.as_bytes();
    if bytes.get(open_pos) != Some(&b'(') || bytes.get(open_pos + 1) != Some(&b'(') {
        return;
    }
    let (mut j, mut depth, mut in_sq, mut in_dq) = (open_pos + 2, 0usize, false, false);
    while j < bytes.len() {
        match bytes[j] {
            b'\\' if !in_sq && j + 1 < bytes.len() => j += 2,
            b'\'' if !in_dq => {
                in_sq = !in_sq;
                j += 1;
            }
            b'"' if !in_sq => {
                in_dq = !in_dq;
                j += 1;
            }
            b'(' if !in_sq && !in_dq => {
                depth += 1;
                j += 1;
            }
            b')' if !in_sq && !in_dq && depth == 0 => {
                if bytes.get(j + 1) == Some(&b')') {
                    inspect_arith_expr(&cmd[open_pos + 2..j], st);
                }
                return;
            }
            b')' if !in_sq && !in_dq => {
                depth -= 1;
                j += 1;
            }
            _ => j += 1,
        }
    }
}

pub(crate) fn scan_array_literal_arith(cmd: &str, open_pos: usize, st: &mut LexState<'_>) {
    let bytes = cmd.as_bytes();
    if bytes.get(open_pos) != Some(&b'(') {
        return;
    }
    let (mut j, mut depth, mut in_sq, mut in_dq) = (open_pos + 1, 1usize, false, false);
    while j < bytes.len() && depth > 0 {
        match bytes[j] {
            b'\\' if !in_sq && j + 1 < bytes.len() => j += 2,
            b'\'' if !in_dq => {
                in_sq = !in_sq;
                j += 1;
            }
            b'"' if !in_sq => {
                in_dq = !in_dq;
                j += 1;
            }
            b'(' if !in_sq && !in_dq => {
                depth += 1;
                j += 1;
            }
            b')' if !in_sq && !in_dq => {
                depth -= 1;
                j += 1;
            }
            b'[' if depth == 1 && !in_sq && !in_dq => {
                let end = skip_arith_bracket(bytes, j);
                let after = bytes.get(end);
                let is_assign = after == Some(&b'=')
                    || (after == Some(&b'+') && bytes.get(end + 1) == Some(&b'='));
                if is_assign && end > j + 1 && arith_expr_taints(&cmd[j + 1..end - 1]) {
                    st.record_arith_taint();
                }
                j = end.max(j + 1);
            }
            _ => j += 1,
        }
    }
}

pub(crate) fn consume_bracket_arith(cmd: &str, start: usize, st: &mut LexState<'_>) -> usize {
    let bytes = cmd.as_bytes();
    let (mut j, mut depth, mut in_sq, mut in_dq) = (start + 2, 1usize, false, false);
    while j < bytes.len() && depth > 0 {
        match bytes[j] {
            b'\\' if !in_sq && j + 1 < bytes.len() => {
                j += 2;
                continue;
            }
            b'\'' if !in_dq => in_sq = !in_sq,
            b'"' if !in_sq => in_dq = !in_dq,
            b'[' if !in_sq && !in_dq => depth += 1,
            b']' if !in_sq && !in_dq => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    if depth != 0 {
        st.mark("unclosed arithmetic expansion");
        st.record_arith_taint();
        return j;
    }
    inspect_arith_expr(&cmd[start + 2..j - 1], st);
    st.buf.push_str(&cmd[start..j]);
    j
}

fn is_literal_numeric_subscript(s: &str) -> bool {
    s.split_once('[')
        .and_then(|(name, rest)| rest.strip_suffix(']').map(|sub| (name, sub)))
        .is_some_and(|(name, sub)| {
            is_valid_static_var_name(name)
                && !sub.is_empty()
                && sub.bytes().all(|b| b.is_ascii_digit())
        })
}

pub(crate) fn cond_arith_taints(is_double_bracket: bool, args: &[String], flags: &[bool]) -> bool {
    for (i, a) in args.iter().enumerate() {
        let next_dyn = flags.get(i + 1).copied().unwrap_or(false);
        if a == "-v"
            && args.get(i + 1).is_some_and(|t| {
                var_subscript_arith_taints(t) || (next_dyn && !is_literal_numeric_subscript(t))
            })
        {
            return true;
        }
        if is_double_bracket
            && matches!(a.as_str(), "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge")
            && ((i > 0 && arith_expr_taints(&args[i - 1]))
                || args.get(i + 1).is_some_and(|r| arith_expr_taints(r)))
        {
            return true;
        }
    }
    false
}

pub(crate) fn var_subscript_arith_taints(raw_var: &str) -> bool {
    let Some((_, rest)) = raw_var.split_once('[') else {
        return false;
    };
    let Some((sub, _)) = rest.rsplit_once(']') else {
        return false;
    };
    let trimmed = sub.trim();
    !matches!(trimmed, "@" | "*") && arith_expr_taints(trimmed)
}

pub(crate) fn assign_subscript_arith_taints(tok: &str) -> bool {
    split_assign_lhs(tok).is_some_and(|(lhs, _)| var_subscript_arith_taints(lhs))
}

pub(crate) fn substring_param_arith_taints(after_name: &str) -> bool {
    if !after_name.starts_with(':')
        || matches!(
            after_name.as_bytes().get(1),
            Some(b'-' | b'=' | b'?' | b'+')
        )
    {
        return false;
    }
    let body = &after_name[1..];
    let bytes = body.as_bytes();
    let (mut i, mut depth, mut in_sq, mut in_dq) = (0usize, 0usize, false, false);
    let mut part_start = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if !in_sq && i + 1 < bytes.len() => i += 2,
            b'\'' if !in_dq => {
                in_sq = !in_sq;
                i += 1;
            }
            b'"' if !in_sq => {
                in_dq = !in_dq;
                i += 1;
            }
            b'{' if !in_sq && !in_dq => {
                depth += 1;
                i += 1;
            }
            b'}' if !in_sq && !in_dq && depth == 0 => {
                return arith_expr_taints(&body[part_start..i]);
            }
            b'}' if !in_sq && !in_dq => {
                depth -= 1;
                i += 1;
            }
            b':' if !in_sq && !in_dq && depth == 0 => {
                if arith_expr_taints(&body[part_start..i]) {
                    return true;
                }
                part_start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    arith_expr_taints(&body[part_start..])
}
