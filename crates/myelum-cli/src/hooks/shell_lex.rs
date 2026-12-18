//! Byte-level POSIX/bash shell lexer producing [`RawSegment`] tokens, input redirections,
//! parenthesis nesting counts, and command substitutions for `hooks::shell_parse`.

use crate::hooks::shell_arith::{
    is_arith_prefix_keyword, scan_array_literal_arith, scan_standalone_arith,
};
use crate::hooks::shell_braces::{
    expand_brace_word_raw, has_brace_expansion, has_unquoted_bracket_glob, match_inline_glob_paren,
};
use crate::hooks::shell_commits::{
    is_cdpath_var_name, is_dangerous_env_name, is_git_override_env_name, is_path_var_name,
};
use crate::hooks::shell_env::{
    ParamEnvTaint, is_globignore_var_name, is_startup_hook_var_name, is_valid_static_var_name,
};
use crate::hooks::shell_opts::GlobOpts;
use crate::hooks::shell_parse::{InputRedir, MAX_PARSE_DEPTH, RawSegment, ShellToken};
use crate::hooks::shell_quotes::{
    consume_double_quote, consume_single_quote, lex_backslash, lex_dollar,
};
use crate::hooks::shell_scope::ListOp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedirKind {
    Input,
    Output,
}

#[derive(Default)]
pub(crate) struct LexState<'a> {
    src: &'a str,
    cur_tokens: Vec<ShellToken>,
    cur_input_redirs: Vec<InputRedir>,
    pub(crate) cur_subs: Vec<String>,
    cur_param: ParamEnvTaint,
    cur_opaque_scope: bool,
    pub(crate) buf: String,
    in_word: bool,
    word_start: usize,
    tok_has_brace: bool,
    pub(crate) tok_dynamic: bool,
    pub(crate) tok_unquoted_dynamic: bool,
    pub(crate) tok_quoted_or_escaped: bool,
    expect_redir_target: Option<RedirKind>,
    after_semi: bool,
    next_op_before: ListOp,
    paren_depth: u8,
    pending_paren_opens: u16,
    ambiguity: Option<&'static str>,
}

impl<'a> LexState<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            ..Self::default()
        }
    }

    pub(crate) fn begin_word(&mut self, pos: usize) {
        if !self.in_word {
            self.in_word = true;
            self.word_start = pos;
        }
    }

    fn push_dyn_char(&mut self, pos: usize, ch: char, is_brace: bool) -> usize {
        self.begin_word(pos);
        self.tok_has_brace |= is_brace;
        self.tok_dynamic = true;
        self.tok_unquoted_dynamic = true;
        self.buf.push(ch);
        pos + 1
    }

    pub(crate) fn mark(&mut self, reason: &'static str) {
        if self.ambiguity.is_none() {
            self.ambiguity = Some(reason);
        }
    }

    pub(crate) fn record_param_assign_name(&mut self, name: &str, non_empty: bool) {
        if is_dangerous_env_name(name) {
            self.mark("parameter expansion assigns startup/hook environment variable");
        }
        self.cur_param.git_ov |= is_git_override_env_name(name);
        self.cur_param.cdpath |= is_cdpath_var_name(name) && non_empty;
        self.cur_param.path_ov |= is_path_var_name(name);
        self.cur_param.shellopts |= name == "SHELLOPTS";
        self.cur_param.startup_hook |= is_startup_hook_var_name(name) && non_empty;
        self.cur_param.glob_opts.dotglob |= is_globignore_var_name(name) && non_empty;
        if name == "BASHOPTS" {
            self.cur_param.glob_opts = GlobOpts::ALL;
        }
    }

    pub(crate) fn record_arith_taint(&mut self) {
        self.cur_param.taint_all();
    }

    fn has_pending_seg(&self) -> bool {
        !self.cur_tokens.is_empty()
            || !self.cur_subs.is_empty()
            || !self.cur_input_redirs.is_empty()
            || self.cur_param.any()
            || self.cur_opaque_scope
    }

    fn is_redir_fd_prefix(&self) -> bool {
        if !self.in_word || self.tok_quoted_or_escaped || self.tok_dynamic || self.buf.is_empty() {
            return false;
        }
        self.buf.bytes().all(|b| b.is_ascii_digit())
            || self
                .buf
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .is_some_and(is_valid_static_var_name)
    }

    fn clear_word(&mut self) {
        self.buf.clear();
        self.in_word = false;
        self.tok_has_brace = false;
        self.tok_dynamic = false;
        self.tok_unquoted_dynamic = false;
        self.tok_quoted_or_escaped = false;
    }

    fn flush_word(&mut self, end_pos: usize) {
        if !self.in_word {
            return;
        }
        let text = std::mem::take(&mut self.buf);
        let raw_slice = self.src.get(self.word_start..end_pos);
        let expanded = self
            .tok_has_brace
            .then_some(raw_slice)
            .flatten()
            .and_then(expand_brace_word_raw);
        let raw = raw_slice.unwrap_or(&text).to_owned();
        match (self.expect_redir_target.take(), expanded) {
            (Some(RedirKind::Input), Some(alts)) => {
                self.cur_input_redirs
                    .extend(alts.into_iter().map(|(path, raw, _)| InputRedir {
                        path,
                        raw,
                        unexpanded_brace: false,
                    }));
            }
            (Some(RedirKind::Input), None) => self.cur_input_redirs.push(InputRedir {
                path: text,
                raw,
                unexpanded_brace: self.tok_has_brace,
            }),
            (Some(RedirKind::Output), _) => {}
            (None, Some(alts)) => {
                self.cur_tokens
                    .extend(alts.into_iter().map(|(text, raw, q)| ShellToken {
                        text,
                        raw,
                        dynamic: true,
                        unquoted_dynamic: true,
                        quoted_or_escaped: q,
                        unexpanded_brace: false,
                    }));
            }
            (None, None) => self.cur_tokens.push(ShellToken {
                text,
                raw,
                dynamic: self.tok_dynamic,
                unquoted_dynamic: self.tok_unquoted_dynamic,
                quoted_or_escaped: self.tok_quoted_or_escaped,
                unexpanded_brace: self.tok_has_brace,
            }),
        }
        self.clear_word();
    }

    fn start_redir(&mut self, end_pos: usize, kind: RedirKind, allow_fd_prefix: bool) {
        if allow_fd_prefix && self.is_redir_fd_prefix() {
            if let Some(name) = self
                .buf
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .map(str::to_owned)
            {
                self.record_param_assign_name(&name, true);
            }
            self.clear_word();
        } else {
            self.flush_word(end_pos);
        }
        if self.expect_redir_target.is_some() {
            self.mark("incomplete shell redirection");
        }
        self.expect_redir_target = Some(kind);
    }

    fn flush_seg(
        &mut self,
        end_pos: usize,
        op_after: ListOp,
        next_op_before: ListOp,
        next_after_semi: bool,
        segs: &mut Vec<RawSegment>,
    ) {
        self.flush_word(end_pos);
        if self.expect_redir_target.take().is_some() {
            self.mark("incomplete shell redirection");
        }
        if self.has_pending_seg() {
            segs.push(RawSegment {
                after_semi: self.after_semi,
                op_before: self.next_op_before,
                op_after,
                paren_opens_before: std::mem::take(&mut self.pending_paren_opens),
                paren_closes_after: 0,
                negated: false,
                scopes_before: Vec::new(),
                scopes_after: Vec::new(),
                tokens: std::mem::take(&mut self.cur_tokens),
                input_redirs: std::mem::take(&mut self.cur_input_redirs),
                cmd_subs: std::mem::take(&mut self.cur_subs),
                param_env: std::mem::take(&mut self.cur_param),
                opaque_scope: std::mem::take(&mut self.cur_opaque_scope),
            });
        } else if op_after != ListOp::Start
            && let Some(last) = segs.last_mut()
            && last.op_after == ListOp::Start
        {
            last.op_after = op_after;
        }
        self.after_semi = next_after_semi;
        self.next_op_before = next_op_before;
    }
}

pub(crate) fn lex_segments(
    cmd: &str,
    base_depth: u8,
    segs: &mut Vec<RawSegment>,
) -> Option<&'static str> {
    let bytes = cmd.as_bytes();
    let mut st = LexState::new(cmd);
    let mut i = 0usize;

    while i < bytes.len() {
        i = lex_step(cmd, bytes, i, base_depth, &mut st, segs);
    }
    if st.paren_depth != 0 {
        st.mark("unclosed subshell parenthesis");
    }
    st.flush_seg(bytes.len(), ListOp::Start, ListOp::Start, false, segs);
    st.ambiguity
}

fn lex_step(
    cmd: &str,
    bytes: &[u8],
    i: usize,
    base_depth: u8,
    st: &mut LexState<'_>,
    segs: &mut Vec<RawSegment>,
) -> usize {
    match bytes[i] {
        b' ' | b'\t' | b'\r' => {
            st.flush_word(i);
            i + 1
        }
        b'#' if !st.in_word => {
            let mut j = i;
            while j < bytes.len() && bytes[j] != b'\n' {
                j += 1;
            }
            j
        }
        b'`' => {
            st.mark("backtick command substitution");
            st.begin_word(i);
            st.tok_dynamic = true;
            st.tok_unquoted_dynamic = true;
            i + 1
        }
        b'<' | b'>' => lex_redirection(bytes, i, st),
        b'=' if !st.in_word && bytes.get(i + 1) == Some(&b'(') => {
            st.mark("process substitution");
            st.expect_redir_target = None;
            i + 2
        }
        b'&' if bytes.get(i + 1) == Some(&b'>') => {
            st.start_redir(i, RedirKind::Output, false);
            i + if bytes.get(i + 2) == Some(&b'>') {
                3
            } else {
                2
            }
        }
        b'(' if bytes.get(i + 1) == Some(&b')')
            && ((st.cur_tokens.is_empty() && st.in_word)
                || (st.cur_tokens.len() == 1 && !st.in_word)) =>
        {
            st.mark("inline shell function definition");
            st.cur_opaque_scope = true;
            st.flush_seg(i, ListOp::Start, ListOp::Start, false, segs);
            i + 2
        }
        b';' | b'|' | b'&' | b'\n' | b'(' | b')' => {
            lex_operator(cmd, bytes, i, base_depth, st, segs)
        }
        b'\'' => {
            st.begin_word(i);
            st.tok_quoted_or_escaped = true;
            consume_single_quote(cmd, i, st)
        }
        b'"' => {
            st.begin_word(i);
            st.tok_quoted_or_escaped = true;
            consume_double_quote(cmd, i, st)
        }
        b'$' => lex_dollar(cmd, bytes, i, st),
        b'\\' => lex_backslash(cmd, bytes, i, st),
        b'~' if !st.in_word => st.push_dyn_char(i, '~', false),
        b'{' if has_brace_expansion(bytes, i) => st.push_dyn_char(i, '{', true),
        b'*' | b'?' => st.push_dyn_char(i, bytes[i] as char, false),
        b'[' if has_unquoted_bracket_glob(bytes, i, st.in_word, &st.buf) => {
            st.push_dyn_char(i, '[', false)
        }
        _ => {
            st.begin_word(i);
            let ch = cmd[i..].chars().next().unwrap_or(' ');
            st.buf.push(ch);
            i + ch.len_utf8()
        }
    }
}

fn lex_redirection(bytes: &[u8], i: usize, st: &mut LexState<'_>) -> usize {
    if bytes[i] == b'<' && bytes.get(i + 1) == Some(&b'<') {
        st.mark("heredoc unsupported in static shell analysis");
        st.start_redir(i, RedirKind::Output, true);
        return i + if matches!(bytes.get(i + 2), Some(b'<' | b'-')) {
            3
        } else {
            2
        };
    }
    if bytes.get(i + 1) == Some(&b'(') {
        st.mark("process substitution");
        st.flush_word(i);
        st.expect_redir_target = None;
        return i + 2;
    }
    let (kind, step) = match (bytes[i], bytes.get(i + 1)) {
        (b'<', Some(b'>')) => (RedirKind::Input, 2),
        (b'<', Some(b'&')) => (RedirKind::Output, 2),
        (b'<', _) => (RedirKind::Input, 1),
        (b'>', Some(b'>' | b'|' | b'&')) => (RedirKind::Output, 2),
        _ => (RedirKind::Output, 1),
    };
    st.start_redir(i, kind, true);
    i + step
}

fn lex_operator(
    cmd: &str,
    bytes: &[u8],
    mut i: usize,
    base_depth: u8,
    st: &mut LexState<'_>,
    segs: &mut Vec<RawSegment>,
) -> usize {
    let b = bytes[i];
    if b == b'(' {
        if let Some(end) = match_inline_glob_paren(
            bytes,
            i,
            (
                st.in_word,
                st.tok_unquoted_dynamic,
                !st.cur_tokens.is_empty(),
            ),
            &st.buf,
        ) {
            st.begin_word(i);
            st.tok_dynamic = true;
            st.tok_unquoted_dynamic = true;
            st.buf.push_str(&cmd[i..end]);
            return end;
        }
        if st.in_word && !st.tok_quoted_or_escaped && st.buf.ends_with('=') {
            scan_array_literal_arith(cmd, i, st);
        }
        st.flush_word(i);
        let arith_pos = st.cur_tokens.is_empty()
            || st
                .cur_tokens
                .last()
                .is_some_and(|t| !t.quoted_or_escaped && is_arith_prefix_keyword(&t.text));
        if arith_pos && bytes.get(i + 1) == Some(&b'(') {
            scan_standalone_arith(cmd, i, st);
        }
        if st.has_pending_seg() {
            st.flush_seg(i, ListOp::Start, ListOp::Start, false, segs);
        }
        st.paren_depth = st.paren_depth.saturating_add(1);
        st.pending_paren_opens = st.pending_paren_opens.saturating_add(1);
        if base_depth.saturating_add(st.paren_depth) > MAX_PARSE_DEPTH {
            st.mark("shell nesting depth exceeds 3");
        }
        return i + 1;
    }
    if b == b')' {
        lex_close_paren(i, st, segs);
        return i + 1;
    }
    let is_semi = b == b';';
    let is_double = (b == b'|' || b == b'&') && bytes.get(i + 1) == Some(&b);
    let end_pos = i;
    if is_double {
        i += 1;
    }
    let op = match (b, is_double) {
        (b'&', true) => ListOp::And,
        (b'|', true) => ListOp::Or,
        (b'|', false) => ListOp::Pipe,
        (b'&', false) => ListOp::Background,
        _ => ListOp::Seq,
    };
    st.flush_seg(end_pos, op, op, is_semi, segs);
    i + 1
}

fn lex_close_paren(end_pos: usize, st: &mut LexState<'_>, segs: &mut Vec<RawSegment>) {
    st.flush_word(end_pos);
    if st.paren_depth == 0 {
        st.mark("unmatched closing parenthesis");
        return;
    }
    st.paren_depth -= 1;
    if st.has_pending_seg() {
        st.flush_seg(end_pos, ListOp::Start, ListOp::Start, false, segs);
    } else if st.pending_paren_opens > 0 {
        st.pending_paren_opens -= 1;
        return;
    }
    if let Some(last) = segs.last_mut() {
        last.paren_closes_after = last.paren_closes_after.saturating_add(1);
    }
}
