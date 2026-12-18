//! Cross-split Rust multi-line lookahead flags, queue, line summarizer, and synthetic diff builders.

use std::borrow::Cow;
use std::collections::VecDeque;

/// Maximum backward context lines needed by any Rust antibody rule (`store_unwrap` = 12).
pub(crate) const MAX_PREFIX_CTX_LINES: usize = 12;

const GIT_CMD_LIT: &str = concat!("Command::", "new(\"git\")");
const GIT_CMD_MASKED: &str = concat!("Command::", "new(\"_git_\")");
const CMD_NEW_PREFIX: &str = concat!("Command::", "new(");
const SH_CMD_LIT: &str = concat!("Command::", "new(\"sh\")");
const BASH_CMD_LIT: &str = concat!("Command::", "new(\"bash\")");
const FMT_LIT: &str = concat!("format", "!(");
const FS_READ_LIT: &str = concat!("fs::", "read(");
const FS_READ_MASKED: &str = concat!("fs::", "_read(");
const FS_READ_STR_LIT: &str = concat!("fs::", "read_to_string(");
const FS_READ_STR_MASKED: &str = concat!("fs::", "_read_to_string(");
const READ_END_LIT: &str = concat!(".read_to_", "end(");
const READ_END_MASKED: &str = concat!("._read_to_", "end(");
const READ_STR_LIT: &str = concat!(".read_to_", "string(");
const READ_STR_MASKED: &str = concat!("._read_to_", "string(");
const UNWRAP_LIT: &str = concat!(".un", "wrap()");
const UNWRAP_MASKED: &str = concat!("._un", "wrap()");
const EXPECT_LIT: &str = concat!(".ex", "pect(");
const EXPECT_MASKED: &str = concat!("._ex", "pect(");
const PANIC_LIT: &str = concat!("pan", "ic!(");
const PANIC_MASKED: &str = concat!("_pan", "ic!(");
const TODO_LIT: &str = concat!("to", "do!(");
const TODO_MASKED: &str = concat!("_to", "do!(");
const UNIMPL_LIT: &str = concat!("unimplem", "ented!(");
const UNIMPL_MASKED: &str = concat!("_unimplem", "ented!(");

const FS_READ_SYNTH: &str = concat!("fs::", "read(p);");
const READ_END_SYNTH: &str = concat!("r.read_to_", "end(&mut b);");
const UNWRAP_SYNTH: &str = concat!("x.un", "wrap();");
const EXPECT_SYNTH: &str = concat!("x.ex", "pect(\"\");");
const PANIC_SYNTH: &str = concat!("pan", "ic!();");

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct RustLookaheadFlags {
    pub(crate) has_shell_cmd: bool,
    pub(crate) has_dash_c: bool,
    pub(crate) has_format_raw: bool,
    has_git_cmd: bool,
    has_git_dir_rm: bool,
    has_git_wt_rm: bool,
    has_git_clear: bool,
    has_git_loop_key: bool,
    has_env_remove: bool,
    has_fs_read: bool,
    has_dyn_join: bool,
    has_canon: bool,
    has_starts: bool,
    has_confined: bool,
    has_read_to_end: bool,
    has_unbounded_src: bool,
    has_take_cap: bool,
    has_unwrap: bool,
    has_expect: bool,
    has_panic_macro: bool,
    has_allow_unwrap: bool,
    has_allow_expect: bool,
    has_test_attr: bool,
}

impl RustLookaheadFlags {
    pub(crate) fn observe(&mut self, seg: &str, code: &str) {
        if code.contains(CMD_NEW_PREFIX) {
            self.has_shell_cmd |= seg.contains(SH_CMD_LIT) || seg.contains(BASH_CMD_LIT);
            self.has_git_cmd |= !seg.trim_start().starts_with("//") && seg.contains(GIT_CMD_LIT);
        }
        self.has_dash_c |= seg.contains("\"-c\"");
        self.has_format_raw |= seg.contains(FMT_LIT);
        self.has_git_dir_rm |= seg.contains("env_remove(\"GIT_DIR\")");
        self.has_git_wt_rm |= seg.contains("env_remove(\"GIT_WORK_TREE\")");
        self.has_git_clear |= seg.contains("env_clear()");
        self.has_git_loop_key |= seg.contains("starts_with(\"GIT_\")")
            || seg.contains("GIT_ENV_KEYS")
            || seg.contains("GIT_DIR");
        self.has_env_remove |= seg.contains("env_remove");
        self.has_fs_read |= has_fs_read_call(code);
        self.has_dyn_join |= has_dynamic_join(seg);
        self.has_canon |= code.contains("canonicalize");
        self.has_starts |= code.contains("starts_with");
        self.has_confined |= has_confined_fs_guard(code);
        self.has_read_to_end |= code.contains(READ_END_LIT) || code.contains(READ_STR_LIT);
        self.has_unbounded_src |= has_unbounded_reader_source(code);
        self.has_take_cap |= code.contains(".take(");
        self.has_unwrap |= code.contains(UNWRAP_LIT);
        self.has_expect |= code.contains(EXPECT_LIT);
        self.has_panic_macro |=
            code.contains(PANIC_LIT) || code.contains(TODO_LIT) || code.contains(UNIMPL_LIT);
        self.has_allow_unwrap |= seg.contains("allow(clippy::unwrap_used");
        self.has_allow_expect |= seg.contains("allow(clippy::expect_used");
        self.has_test_attr |= seg.contains("#[test]");
    }

    pub(crate) fn build_hint(&self, is_added: bool, test_only: bool) -> Option<LookaheadHint> {
        let mut out = String::new();
        let (forward, needs_eval) = if is_added && !test_only {
            self.push_added_triggers(&mut out)
        } else {
            (0, false)
        };
        let ctx_pairs: &[(bool, &str)] = &[
            (self.has_dash_c, "\"-c\""),
            (self.has_format_raw, concat!("format", "!()")),
            (self.has_git_dir_rm, "env_remove(\"GIT_DIR\")"),
            (self.has_git_wt_rm, "env_remove(\"GIT_WORK_TREE\")"),
            (self.has_git_clear, "env_clear()"),
            (self.has_git_loop_key, "GIT_ENV_KEYS"),
            (self.has_env_remove, "env_remove"),
            (self.has_dyn_join, "p.join(x)"),
            (self.has_canon, "canonicalize"),
            (self.has_starts, "starts_with"),
            (self.has_confined, "openat"),
            (self.has_unbounded_src, "stdin()"),
            (self.has_take_cap, ".take(1)"),
        ];
        for &(present, tok) in ctx_pairs {
            if present {
                push_tok(&mut out, tok);
            }
        }
        append_allow_tail(
            &mut out,
            self.has_allow_unwrap,
            self.has_allow_expect,
            self.has_test_attr,
        );
        (!out.is_empty() || needs_eval).then_some(LookaheadHint {
            summary: out,
            forward_lines: forward,
            needs_eval,
        })
    }

    fn push_added_triggers(&self, out: &mut String) -> (usize, bool) {
        let mut forward = 0usize;
        let mut needs_eval = false;
        for &(hit, tok, win) in &[
            (self.has_git_cmd, GIT_CMD_LIT, 35usize),
            (self.has_shell_cmd, SH_CMD_LIT, 5),
            (self.has_fs_read, FS_READ_SYNTH, 1),
            (self.has_read_to_end, READ_END_SYNTH, 0),
            (self.has_unwrap, UNWRAP_SYNTH, 0),
            (self.has_expect, EXPECT_SYNTH, 0),
            (self.has_panic_macro, PANIC_SYNTH, 0),
        ] {
            if hit {
                push_tok(out, tok);
                forward = forward.max(win);
                needs_eval = true;
            }
        }
        (forward, needs_eval)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct LookaheadHint {
    pub(crate) summary: String,
    pub(crate) forward_lines: usize,
    pub(crate) needs_eval: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingLookahead {
    pub(crate) line_no: usize,
    pub(crate) summary_line: String,
    pub(crate) prefix_ctx: Vec<String>,
    pub(crate) following: Vec<String>,
    pub(crate) remaining: usize,
}

/// Lookahead queue for pending cross-split Rust triggers.
///
/// Naturally bounded to at most 36 entries without premature eviction: the maximum rule
/// lookahead window is 35 lines (`git_env_leak`), at most one entry is pushed per postimage line,
/// and every postimage line decrements `remaining` and drains completed entries.
#[derive(Default)]
pub(crate) struct RustLookaheadQueue {
    entries: VecDeque<PendingLookahead>,
}

impl RustLookaheadQueue {
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn push(&mut self, entry: PendingLookahead) {
        self.entries.push_back(entry);
    }

    pub(crate) fn feed_following(&mut self, compact_line: &str) -> Vec<PendingLookahead> {
        if self.entries.is_empty() {
            return Vec::new();
        }
        let mut ready = Vec::new();
        let mut kept = VecDeque::with_capacity(self.entries.len());
        while let Some(mut entry) = self.entries.pop_front() {
            entry.following.push(compact_line.to_owned());
            entry.remaining = entry.remaining.saturating_sub(1);
            if entry.remaining == 0 {
                ready.push(entry);
            } else {
                kept.push_back(entry);
            }
        }
        self.entries = kept;
        ready
    }

    pub(crate) fn drain_all(&mut self) -> Vec<PendingLookahead> {
        self.entries.drain(..).collect()
    }
}

/// Mask multi-line Rust rule triggers on raw split segments so they are evaluated once with full
/// backward/forward context via [`LookaheadHint`], keeping `std::fs::` intact for `core_purity_breach`.
pub(crate) fn mask_deferred_rust_line(line: &str) -> Cow<'_, str> {
    const REPLACEMENTS: &[(&str, &str)] = &[
        (GIT_CMD_LIT, GIT_CMD_MASKED),
        (FS_READ_LIT, FS_READ_MASKED),
        (FS_READ_STR_LIT, FS_READ_STR_MASKED),
        (READ_END_LIT, READ_END_MASKED),
        (READ_STR_LIT, READ_STR_MASKED),
        (UNWRAP_LIT, UNWRAP_MASKED),
        (EXPECT_LIT, EXPECT_MASKED),
        (PANIC_LIT, PANIC_MASKED),
        (TODO_LIT, TODO_MASKED),
        (UNIMPL_LIT, UNIMPL_MASKED),
    ];
    let mut cur = Cow::Borrowed(line);
    for &(needle, repl) in REPLACEMENTS {
        if cur.contains(needle) {
            cur = Cow::Owned(cur.replace(needle, repl));
        }
    }
    cur
}

pub(crate) fn mask_git_cmd_in_line(line: Cow<'_, str>) -> Cow<'_, str> {
    if line.contains(GIT_CMD_LIT) {
        Cow::Owned(line.replace(GIT_CMD_LIT, GIT_CMD_MASKED))
    } else {
        line
    }
}

pub(crate) fn mask_fs_read_in_line(mut line: Cow<'_, str>) -> Cow<'_, str> {
    if line.contains(FS_READ_LIT) {
        line = Cow::Owned(line.replace(FS_READ_LIT, FS_READ_MASKED));
    }
    if line.contains(FS_READ_STR_LIT) {
        line = Cow::Owned(line.replace(FS_READ_STR_LIT, FS_READ_STR_MASKED));
    }
    line
}

pub(crate) struct NormalRustSummary {
    pub(crate) summary: String,
    pub(crate) forward_window: usize,
    pub(crate) has_git_cmd: bool,
    pub(crate) has_fs_read: bool,
}

pub(crate) fn summarize_normal_rust_line(raw: &str, code: &str) -> NormalRustSummary {
    let mut out = String::new();
    let is_cmd_new = code.contains(CMD_NEW_PREFIX);
    let has_git_cmd =
        is_cmd_new && !raw.trim_start().starts_with("//") && raw.contains(GIT_CMD_LIT);
    let has_shell_cmd = is_cmd_new && (raw.contains(SH_CMD_LIT) || raw.contains(BASH_CMD_LIT));
    let has_fs_read = has_fs_read_call(code);
    let mut forward_window = 0usize;
    if has_git_cmd {
        push_tok(&mut out, GIT_CMD_LIT);
        forward_window = forward_window.max(35);
    }
    if has_shell_cmd {
        push_tok(&mut out, SH_CMD_LIT);
        forward_window = forward_window.max(5);
    }
    if has_fs_read {
        push_tok(&mut out, FS_READ_SYNTH);
        forward_window = forward_window.max(1);
    }
    let raw_toks: &[(&str, &str)] = &[
        ("\"-c\"", "\"-c\""),
        (FMT_LIT, concat!("format", "!()")),
        ("env_remove(\"GIT_DIR\")", "env_remove(\"GIT_DIR\")"),
        (
            "env_remove(\"GIT_WORK_TREE\")",
            "env_remove(\"GIT_WORK_TREE\")",
        ),
        ("env_clear()", "env_clear()"),
        ("starts_with(\"GIT_\")", "starts_with(\"GIT_\")"),
        ("GIT_ENV_KEYS", "GIT_ENV_KEYS"),
        ("GIT_DIR", "GIT_DIR"),
        ("env_remove", "env_remove"),
    ];
    for &(needle, emit) in raw_toks {
        if raw.contains(needle) {
            push_tok(&mut out, emit);
        }
    }
    if has_dynamic_join(raw) {
        push_tok(&mut out, "p.join(x)");
    }
    for kw in [
        "canonicalize",
        "starts_with",
        "openat",
        "NOFOLLOW",
        "read_confined",
        "verify_private_path",
    ] {
        if code.contains(kw) {
            push_tok(&mut out, kw);
        }
    }
    if has_unbounded_reader_source(code) {
        push_tok(&mut out, "stdin()");
    }
    if code.contains(".take(") {
        push_tok(&mut out, ".take(1)");
    }
    append_allow_tail(
        &mut out,
        raw.contains("allow(clippy::unwrap_used"),
        raw.contains("allow(clippy::expect_used"),
        raw.contains("#[test]"),
    );
    NormalRustSummary {
        summary: out,
        forward_window,
        has_git_cmd,
        has_fs_read,
    }
}

pub(crate) fn format_lookahead_chunk(headers: &str, entry: &PendingLookahead) -> String {
    let total = entry.prefix_ctx.len() + 1 + entry.following.len();
    let start = entry.line_no.saturating_sub(entry.prefix_ctx.len()).max(1);
    let mut chunk = String::with_capacity(headers.len() + total * 48 + 64);
    chunk.push_str(headers);
    chunk.push_str(&format!("@@ -{start},0 +{start},{total} @@\n"));
    for ctx in &entry.prefix_ctx {
        chunk.push(' ');
        chunk.push_str(ctx);
        chunk.push('\n');
    }
    chunk.push('+');
    chunk.push_str(&entry.summary_line);
    chunk.push('\n');
    for fol in &entry.following {
        chunk.push(' ');
        chunk.push_str(fol);
        chunk.push('\n');
    }
    chunk
}

pub(crate) fn format_bridge_chunk(headers: &str, line_no: usize, lines: &[&str]) -> String {
    let mut chunk = String::with_capacity(headers.len() + 192);
    chunk.push_str(headers);
    chunk.push_str(&format!("@@ -{line_no},0 +{line_no},{} @@\n", lines.len()));
    for ln in lines {
        chunk.push('+');
        chunk.push_str(ln);
        chunk.push('\n');
    }
    chunk
}

fn has_fs_read_call(code: &str) -> bool {
    code.contains(concat!("std::", "fs::read("))
        || code.contains(concat!("std::", "fs::read_to_string("))
        || code.contains(FS_READ_LIT)
        || code.contains(FS_READ_STR_LIT)
}

fn has_confined_fs_guard(code: &str) -> bool {
    code.contains("openat")
        || code.contains("NOFOLLOW")
        || code.contains("read_confined")
        || code.contains("verify_private_path")
}

fn has_unbounded_reader_source(code: &str) -> bool {
    code.contains("stdin(")
        || code.contains("TcpStream")
        || code.contains("into_reader(")
        || code.contains(".stdout")
        || code.contains(".stderr")
}

fn has_dynamic_join(raw: &str) -> bool {
    let mut rest = raw;
    while let Some(pos) = rest.find(".join(") {
        let arg = rest[pos + 6..].trim_start();
        if !arg.is_empty() && !arg.starts_with('"') {
            return true;
        }
        rest = &rest[pos + 6..];
    }
    false
}

fn append_allow_tail(dst: &mut String, unwrap_ok: bool, expect_ok: bool, test_attr: bool) {
    if !(unwrap_ok || expect_ok || test_attr) {
        return;
    }
    push_tok(dst, "//");
    if unwrap_ok {
        push_tok(dst, "allow(clippy::unwrap_used)");
    }
    if expect_ok {
        push_tok(dst, "allow(clippy::expect_used)");
    }
    if test_attr {
        push_tok(dst, "#[test]");
    }
}

fn push_tok(dst: &mut String, tok: &str) {
    if !dst.is_empty() {
        dst.push(' ');
    }
    dst.push_str(tok);
}
