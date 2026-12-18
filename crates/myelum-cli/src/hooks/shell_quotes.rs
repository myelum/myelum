//! Quote, ANSI-C, line-continuation, command-substitution, and expansion lexing helpers
//! for `hooks::shell_parse` and `hooks::shell_glob_compile`.

use std::borrow::Cow;

use crate::hooks::shell_ansic::decode_ansic_quote;
use crate::hooks::shell_arith::{
    arith_expr_taints, consume_bracket_arith, inspect_arith_expr, substring_param_arith_taints,
};
use crate::hooks::shell_lex::LexState;

pub(crate) fn is_var_start(b: u8) -> bool {
    b == b'{'
        || b.is_ascii_alphabetic()
        || b == b'_'
        || b == b'@'
        || b == b'*'
        || b.is_ascii_digit()
}

pub(crate) fn consume_single_quote(cmd: &str, start: usize, st: &mut LexState<'_>) -> usize {
    let bytes = cmd.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] != b'\'' {
        let ch = cmd[i..].chars().next().unwrap_or(' ');
        st.buf.push(ch);
        i += ch.len_utf8();
    }
    if i >= bytes.len() {
        st.mark("unclosed single quote");
        return i;
    }
    i + 1
}

pub(crate) fn consume_ansic_quote(cmd: &str, start: usize, st: &mut LexState<'_>) -> usize {
    let (next, err) = decode_ansic_quote(cmd, start, &mut st.buf);
    if let Some(reason) = err {
        st.mark(reason);
    }
    next
}

pub(crate) fn consume_double_quote(cmd: &str, start: usize, st: &mut LexState<'_>) -> usize {
    let bytes = cmd.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] != b'"' {
        match bytes[i] {
            b'\\' if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') => {
                i += 3;
            }
            b'\\'
                if i + 1 < bytes.len()
                    && matches!(bytes[i + 1], b'"' | b'\\' | b'$' | b'`' | b'\n') =>
            {
                if bytes[i + 1] != b'\n' {
                    st.buf.push(bytes[i + 1] as char);
                }
                i += 2;
            }
            b'`' => {
                st.mark("backtick command substitution");
                st.tok_dynamic = true;
                i += 1;
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                st.tok_dynamic = true;
                i = consume_cmd_sub(cmd, i, st);
            }
            b'$' if bytes.get(i + 1) == Some(&b'[') => {
                st.tok_dynamic = true;
                i = consume_bracket_arith(cmd, i, st);
            }
            b'$' => {
                if bytes.get(i + 1) == Some(&b'{') {
                    inspect_param_expansion(cmd, i, st);
                }
                if bytes.get(i + 1).is_some_and(|&n| is_var_start(n)) {
                    st.tok_dynamic = true;
                }
                st.buf.push('$');
                i += 1;
            }
            _ => {
                let ch = cmd[i..].chars().next().unwrap_or(' ');
                st.buf.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    if i >= bytes.len() {
        st.mark("unclosed double quote");
        return i;
    }
    i + 1
}

pub(crate) fn consume_cmd_sub(cmd: &str, start: usize, st: &mut LexState<'_>) -> usize {
    let bytes = cmd.as_bytes();
    let sub_start = start + 2;
    let mut depth = 1usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut j = sub_start;
    while j < bytes.len() && depth > 0 {
        match bytes[j] {
            b'\\' if !in_sq && j + 1 < bytes.len() => {
                j += 2;
                continue;
            }
            b'\'' if !in_dq => in_sq = !in_sq,
            b'"' if !in_sq => in_dq = !in_dq,
            b'(' if !in_sq && !in_dq => depth += 1,
            b')' if !in_sq && !in_dq => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    if depth != 0 {
        st.mark("unclosed command substitution");
        return j;
    }
    let inner = &cmd[sub_start..j - 1];
    if cmd[start..j].starts_with("$((") && cmd[start..j].ends_with("))") && inner.len() >= 2 {
        inspect_arith_expr(&inner[1..inner.len() - 1], st);
    }
    if !inner.trim().is_empty() {
        st.cur_subs.push(inner.to_owned());
    }
    st.buf.push_str(&cmd[start..j]);
    j
}

pub(crate) fn lex_dollar(cmd: &str, bytes: &[u8], i: usize, st: &mut LexState<'_>) -> usize {
    st.begin_word(i);
    match bytes.get(i + 1) {
        Some(b'\'') => {
            st.tok_quoted_or_escaped = true;
            consume_ansic_quote(cmd, i, st)
        }
        Some(b'(') => {
            st.tok_dynamic = true;
            st.tok_unquoted_dynamic = true;
            consume_cmd_sub(cmd, i, st)
        }
        Some(b'[') => {
            st.tok_dynamic = true;
            st.tok_unquoted_dynamic = true;
            consume_bracket_arith(cmd, i, st)
        }
        next => {
            if next == Some(&b'{') {
                inspect_param_expansion(cmd, i, st);
            }
            if next.is_some_and(|&n| is_var_start(n)) {
                st.tok_dynamic = true;
                st.tok_unquoted_dynamic = true;
            }
            st.buf.push('$');
            i + 1
        }
    }
}

pub(crate) fn lex_backslash(cmd: &str, bytes: &[u8], i: usize, st: &mut LexState<'_>) -> usize {
    if i + 1 < bytes.len() {
        if bytes[i + 1] == b'\n' {
            return i + 2;
        }
        if bytes[i + 1] == b'\r' && bytes.get(i + 2) == Some(&b'\n') {
            return i + 3;
        }
        st.begin_word(i);
        st.tok_quoted_or_escaped = true;
        let ch = cmd[i + 1..].chars().next().unwrap_or(' ');
        st.buf.push(ch);
        return i + 1 + ch.len_utf8();
    }
    st.mark("trailing unescaped backslash");
    i + 1
}

pub(crate) fn inspect_param_expansion(cmd: &str, dollar_pos: usize, st: &mut LexState<'_>) {
    let Some(raw_rest) = cmd.get(dollar_pos + 2..) else {
        return;
    };
    let is_indirect = raw_rest.starts_with('!');
    let rest = raw_rest
        .strip_prefix('#')
        .or_else(|| raw_rest.strip_prefix('!'))
        .unwrap_or(raw_rest);
    let bytes = rest.as_bytes();
    let Some(&b0) = bytes.first() else {
        return;
    };
    if matches!(b0, b'@' | b'*') || b0.is_ascii_digit() {
        let mut end = 1usize;
        if b0.is_ascii_digit() {
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
        }
        if substring_param_arith_taints(&rest[end..]) {
            st.record_arith_taint();
        }
        return;
    }
    if !(b0.is_ascii_alphabetic() || b0 == b'_') {
        return;
    }
    let mut end = 1usize;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    let name = &rest[..end];
    let mut op_pos = end;
    let mut has_all_sub = false;
    if bytes.get(op_pos) == Some(&b'[') {
        let sub_start = op_pos + 1;
        let (mut depth, mut brace_depth) = (1usize, 0usize);
        op_pos += 1;
        while op_pos < bytes.len() && depth > 0 {
            match bytes[op_pos] {
                b'\\' if op_pos + 1 < bytes.len() => op_pos += 1,
                b'{' => brace_depth += 1,
                b'}' if brace_depth > 0 => brace_depth -= 1,
                b'}' => {
                    st.record_arith_taint();
                    return;
                }
                b'[' if brace_depth == 0 => depth += 1,
                b']' if brace_depth == 0 => depth -= 1,
                _ => {}
            }
            op_pos += 1;
        }
        if depth != 0 {
            st.record_arith_taint();
            return;
        }
        let sub = rest[sub_start..op_pos - 1].trim();
        has_all_sub = matches!(sub, "@" | "*");
        if !has_all_sub && arith_expr_taints(sub) {
            st.record_arith_taint();
        }
    }
    let after_name = &rest[op_pos..];
    if is_indirect && !has_all_sub && !after_name.starts_with('*') && !after_name.starts_with('@') {
        st.record_arith_taint();
    }
    if substring_param_arith_taints(after_name) {
        st.record_arith_taint();
    }
    let rhs = if let Some(r) = after_name.strip_prefix(":=") {
        r
    } else if let Some(r) = after_name.strip_prefix('=') {
        r
    } else {
        return;
    };
    let non_empty = !rhs.starts_with('}');
    st.record_param_assign_name(name, non_empty);
}

fn line_cont_len(bytes: &[u8], i: usize) -> usize {
    if bytes.get(i) != Some(&b'\\') {
        return 0;
    }
    match bytes.get(i + 1) {
        Some(b'\n') => 2,
        Some(b'\r') if bytes.get(i + 2) == Some(&b'\n') => 3,
        _ => 0,
    }
}

fn copy_sq_verbatim(bytes: &[u8], start: usize, out: &mut Vec<u8>) -> usize {
    out.push(b'\'');
    let mut i = start + 1;
    while i < bytes.len() {
        out.push(bytes[i]);
        let done = bytes[i] == b'\'';
        i += 1;
        if done {
            break;
        }
    }
    i
}

fn copy_ansic_verbatim(bytes: &[u8], start: usize, out: &mut Vec<u8>) -> usize {
    out.extend_from_slice(b"$'");
    let mut i = start + 2;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            out.extend_from_slice(&bytes[i..i + 2]);
            i += 2;
            continue;
        }
        out.push(bytes[i]);
        let done = bytes[i] == b'\'';
        i += 1;
        if done {
            break;
        }
    }
    i
}

fn copy_cmd_sub_verbatim(bytes: &[u8], start: usize, out: &mut Vec<u8>) -> usize {
    let (mut i, mut depth, mut in_sq, mut in_dq) = (start + 2, 1usize, false, false);
    while i < bytes.len() && depth > 0 {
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
            b'(' if !in_sq && !in_dq => {
                depth += 1;
                i += 1;
            }
            b')' if !in_sq && !in_dq => {
                depth -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    out.extend_from_slice(&bytes[start..i]);
    i
}

fn strip_dq_continuations(bytes: &[u8], start: usize, out: &mut Vec<u8>) -> usize {
    out.push(b'"');
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            out.push(b'"');
            return i + 1;
        }
        if bytes[i] == b'\\' {
            let skip = line_cont_len(bytes, i);
            if skip > 0 {
                i += skip;
            } else if bytes
                .get(i + 1)
                .is_some_and(|&n| matches!(n, b'"' | b'\\' | b'$' | b'`'))
            {
                out.extend_from_slice(&bytes[i..i + 2]);
                i += 2;
            } else {
                out.push(b'\\');
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'(') {
            i = copy_cmd_sub_verbatim(bytes, i, out);
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    i
}

/// Remove POSIX/Bash line continuations (`\\\n` and `\\\r\n`) outside `'...'` and `$'...'`
/// (including inside `"..."`), preserving escaped `\\` before `\n`.
pub(crate) fn strip_line_continuations(raw: &str) -> Cow<'_, str> {
    if !raw.contains("\\\n") && !raw.contains("\\\r\n") {
        return Cow::Borrowed(raw);
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => i = copy_sq_verbatim(bytes, i, &mut out),
            b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                i = copy_ansic_verbatim(bytes, i, &mut out);
            }
            b'"' => i = strip_dq_continuations(bytes, i, &mut out),
            b'\\' => {
                let skip = line_cont_len(bytes, i);
                if skip > 0 {
                    i += skip;
                } else if i + 1 < bytes.len() {
                    out.extend_from_slice(&bytes[i..i + 2]);
                    i += 2;
                } else {
                    out.push(b'\\');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Cow::Owned(String::from_utf8(out).unwrap_or_else(|_| raw.to_owned()))
}
