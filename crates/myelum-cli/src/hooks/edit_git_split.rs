//! Multi-token rule, workflow `uses:` SHA, and comment-prefix carry across >256 KiB split lines.

use crate::guard_diff_parse::contains_ascii_ci;
use crate::guard_lexer::RustLexState;
use crate::hooks::edit_git_lookahead::{LookaheadHint, RustLookaheadFlags};
use crate::hooks::edit_git_rust_step::RustLineStepper;
use crate::hooks::edit_git_uses::{UsesTracker, has_pipe_to_shell, starts_with_shell_word};

const GIT_LINE_OVERLAP_BYTES: usize = 256;
const CODE_TAIL_BYTES: usize = 32;

const BRIDGE_CURL_PIPE: &str = "\x63url _ \x7c sh";
const BRIDGE_NO_EGRESS: &str = "remove\x5ffile no\x2degress";
const BRIDGE_BOOT_STORY: &str = "boot \x2d-story";
const BRIDGE_UNPINNED_USES: &str = "uses: split/action\x40unpinned";
const BRIDGE_WILDCARD_BIND: &str = "TcpListener::bind(\"\x30.0.0.0:0\");";
const BRIDGE_SQL_FORMAT: &str = "format\x21(\"SELECT '{}'\");";
const BRIDGE_SQLITE_ATTACH: &str = "let _ = \"\x41TTACH DATABASE 'x'\";";
const BRIDGE_SQLITE_PRAGMA: &str = "let _ = \"\x50RAGMA SYNCHRONOUS = OFF\";";
const BRIDGE_SHELL_INJ: &str = "Command::\x6eew(\"sh\").arg(\"-c\").arg(format\x21(\"\"));";

pub(crate) struct SplitSegment {
    pub(crate) line: String,
    pub(crate) is_first: bool,
    pub(crate) is_final: bool,
    pub(crate) seg_start_rust: Option<RustLexState>,
    pub(crate) final_rust: Option<RustLexState>,
    pub(crate) bridge_lines: Vec<&'static str>,
    pub(crate) lookahead: Option<LookaheadHint>,
}

#[derive(Default)]
pub(crate) struct SplitLineCarry {
    active: bool,
    prefix: Option<u8>,
    is_rust: bool,
    carry_tail: Vec<u8>,
    tail_rust_state: Option<RustLexState>,
    stepper: Option<RustLineStepper>,
    code_tail: String,
    flags: LineCarryFlags,
}

impl SplitLineCarry {
    pub(crate) fn is_active(&self) -> bool {
        self.active
    }

    pub(crate) fn process_segment(
        &mut self,
        raw: &[u8],
        hit_cap: bool,
        is_rust_hunk: bool,
        start_rust: RustLexState,
    ) -> SplitSegment {
        if !self.active {
            self.start_split(raw, is_rust_hunk, start_rust)
        } else {
            self.continue_split(raw, hit_cap)
        }
    }

    fn start_split(
        &mut self,
        raw: &[u8],
        is_rust_hunk: bool,
        start_rust: RustLexState,
    ) -> SplitSegment {
        let prefix = raw
            .first()
            .copied()
            .filter(|&b| matches!(b, b'+' | b'-' | b' '));
        let body = if prefix.is_some() { &raw[1..] } else { raw };
        self.active = true;
        self.prefix = prefix;
        self.is_rust = is_rust_hunk;
        self.carry_tail.clear();
        self.code_tail.clear();
        self.tail_rust_state = None;
        self.stepper = None;
        self.flags = LineCarryFlags::default();

        let body_str = String::from_utf8_lossy(body);
        self.flags.ingest_first_header(&body_str);
        if !is_rust_hunk {
            self.flags.uses.feed_bytes(body);
        }
        if is_rust_hunk && matches!(prefix, Some(b'+' | b' ')) {
            let keep_start = safe_tail_start(body, GIT_LINE_OVERLAP_BYTES);
            let mut stp = RustLineStepper::new(start_rust);
            let mut full_code = stp.feed(&body[..keep_start], false);
            let actual_keep = keep_start.saturating_sub(stp.pending_len());
            self.tail_rust_state = Some(stp.state);
            full_code.push_str(&stp.feed(&body[keep_start..], false));
            self.flags
                .observe_segment(&body_str, &body_str, Some(&full_code), true);
            self.code_tail = last_ascii_tail(&full_code, CODE_TAIL_BYTES);
            self.carry_tail.extend_from_slice(&body[actual_keep..]);
            self.stepper = Some(stp);
        } else {
            self.flags.observe_segment(&body_str, &body_str, None, true);
            let keep_start = safe_tail_start(body, GIT_LINE_OVERLAP_BYTES);
            self.carry_tail.extend_from_slice(&body[keep_start..]);
        }
        let line = if !is_rust_hunk
            && prefix == Some(b'+')
            && self.flags.generic_comment.is_none()
            && self.flags.uses.suppress_raw_uses()
        {
            format!("+_ {body_str}")
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        SplitSegment {
            line,
            is_first: true,
            is_final: false,
            seg_start_rust: is_rust_hunk.then_some(start_rust),
            final_rust: None,
            bridge_lines: Vec::new(),
            lookahead: None,
        }
    }

    fn continue_split(&mut self, raw: &[u8], hit_cap: bool) -> SplitSegment {
        let seg_start_rust = self.tail_rust_state;
        if !self.is_rust {
            self.flags.uses.feed_bytes(raw);
        }
        let rust_comment = self.stepper.as_ref().is_some_and(|s| s.in_line_comment);
        let guard_prefix = continuation_guard_prefix(
            self.is_rust,
            rust_comment,
            self.flags.generic_comment,
            self.flags.uses.suppress_raw_uses(),
            &self.carry_tail,
        );
        let mut combined_body = Vec::with_capacity(self.carry_tail.len() + raw.len());
        combined_body.extend_from_slice(&self.carry_tail);
        combined_body.extend_from_slice(raw);
        let mut seg_bytes = Vec::with_capacity(combined_body.len() + guard_prefix.len() + 1);
        if let Some(p) = self.prefix {
            seg_bytes.push(p);
        }
        seg_bytes.extend_from_slice(guard_prefix.as_bytes());
        seg_bytes.extend_from_slice(&combined_body);

        let prev_tail_len = self.carry_tail.len();
        self.observe_continuation(&combined_body, raw, prev_tail_len, hit_cap);
        let (final_rust, bridge_lines, lookahead) = if hit_cap {
            (None, Vec::new(), None)
        } else {
            self.finalize_split()
        };

        SplitSegment {
            line: String::from_utf8_lossy(&seg_bytes).into_owned(),
            is_first: false,
            is_final: !hit_cap,
            seg_start_rust,
            final_rust,
            bridge_lines,
            lookahead,
        }
    }

    fn observe_continuation(
        &mut self,
        combined_body: &[u8],
        raw: &[u8],
        prev_tail_len: usize,
        hit_cap: bool,
    ) {
        let combined_str = String::from_utf8_lossy(combined_body);
        let raw_str = String::from_utf8_lossy(raw);
        let Some(stp) = self.stepper.as_mut() else {
            self.flags
                .observe_segment(&combined_str, &raw_str, None, hit_cap);
            if hit_cap {
                let keep_start = safe_tail_start(combined_body, GIT_LINE_OVERLAP_BYTES);
                self.carry_tail.clear();
                self.carry_tail
                    .extend_from_slice(&combined_body[keep_start..]);
            }
            return;
        };
        let mut code_check = std::mem::take(&mut self.code_tail);
        if !hit_cap {
            code_check.push_str(&stp.feed(raw, true));
            self.flags
                .observe_segment(&combined_str, &raw_str, Some(&code_check), false);
            return;
        }
        let keep_start = safe_tail_start(combined_body, GIT_LINE_OVERLAP_BYTES);
        let raw_split = keep_start.saturating_sub(prev_tail_len);
        code_check.push_str(&stp.feed(&raw[..raw_split], false));
        let actual_keep = (prev_tail_len + raw_split).saturating_sub(stp.pending_len());
        self.tail_rust_state = Some(stp.state);
        code_check.push_str(&stp.feed(&raw[raw_split..], false));
        self.flags
            .observe_segment(&combined_str, &raw_str, Some(&code_check), true);
        self.code_tail = last_ascii_tail(&code_check, CODE_TAIL_BYTES);
        self.carry_tail.clear();
        self.carry_tail
            .extend_from_slice(&combined_body[actual_keep..]);
    }

    fn finalize_split(
        &mut self,
    ) -> (
        Option<RustLexState>,
        Vec<&'static str>,
        Option<LookaheadHint>,
    ) {
        let (fr, rust_test_only) = match self.stepper.take() {
            Some(stp) => {
                let test_only = stp.is_test_only();
                (Some(stp.finish()), test_only)
            }
            None => (None, false),
        };
        let is_added = self.prefix == Some(b'+');
        let bridges = if is_added {
            self.flags.bridge_lines(self.is_rust, rust_test_only)
        } else {
            Vec::new()
        };
        let la = if self.is_rust && matches!(self.prefix, Some(b'+' | b' ')) {
            self.flags.lookahead.build_hint(is_added, rust_test_only)
        } else {
            None
        };
        *self = Self::default();
        (fr, bridges, la)
    }
}

fn continuation_guard_prefix(
    is_rust: bool,
    rust_comment: bool,
    generic_comment: Option<&'static str>,
    suppress_uses: bool,
    carry_tail: &[u8],
) -> &'static str {
    if is_rust {
        return if rust_comment || generic_comment == Some("// ") {
            "// "
        } else {
            ""
        };
    }
    if let Some(cp) = generic_comment {
        return cp;
    }
    if suppress_uses {
        return "_ ";
    }
    let trimmed = trim_ascii_start_bytes(carry_tail);
    if trimmed.starts_with(b"#") || trimmed.starts_with(b"//") {
        "_ "
    } else {
        ""
    }
}

fn trim_ascii_start_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn safe_tail_start(body: &[u8], overlap: usize) -> usize {
    let mut start = body.len().saturating_sub(overlap);
    while start < body.len() && (body[start] & 0xC0) == 0x80 {
        start += 1;
    }
    start
}

fn last_ascii_tail(s: &str, max_bytes: usize) -> String {
    let mut start = s.len().saturating_sub(max_bytes);
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    s[start..].to_owned()
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
struct LineCarryFlags {
    generic_comment: Option<&'static str>,
    has_curl_wget: bool,
    has_pipe_shell: bool,
    pending_pipe: bool,
    has_remove_file: bool,
    has_no_egress: bool,
    has_boot_space: bool,
    has_story_flag: bool,
    uses: UsesTracker,
    has_bind_code: bool,
    has_wildcard_addr: bool,
    has_format_code: bool,
    has_sql_kw: bool,
    has_sql_placeholder: bool,
    has_nonempty_code: bool,
    has_sqlite_attach: bool,
    has_sqlite_pragma: bool,
    lookahead: RustLookaheadFlags,
}

impl LineCarryFlags {
    fn ingest_first_header(&mut self, body: &str) {
        let trimmed = body.trim_start();
        if trimmed.starts_with("//") {
            self.generic_comment = Some("// ");
        } else if trimmed.starts_with('#') {
            self.generic_comment = Some("# ");
        }
    }

    fn observe_segment(
        &mut self,
        combined_body: &str,
        raw_body: &str,
        rust_code: Option<&str>,
        hit_cap: bool,
    ) {
        if self.generic_comment.is_none() {
            self.observe_generic(combined_body, raw_body, hit_cap);
        }
        if let Some(code) = rust_code {
            self.observe_rust(combined_body, code);
        }
    }

    fn observe_generic(&mut self, seg: &str, raw_new: &str, hit_cap: bool) {
        self.has_curl_wget |= contains_ascii_ci(seg, "curl ") || contains_ascii_ci(seg, "wget ");
        if self.pending_pipe {
            let trimmed = raw_new.trim_start();
            if !trimmed.is_empty() {
                self.has_pipe_shell |= starts_with_shell_word(trimmed);
                self.pending_pipe = false;
            }
        }
        self.has_pipe_shell |= has_pipe_to_shell(seg);
        self.pending_pipe |= hit_cap
            && seg
                .rfind('|')
                .is_some_and(|p| seg[p + 1..].trim().is_empty());
        self.has_remove_file |= seg.contains("remove\x5ffile");
        self.has_no_egress |= seg.contains("no\x2degress");
        self.has_boot_space |= seg.contains("boot ");
        self.has_story_flag |= seg.contains("--story");
    }

    fn observe_rust(&mut self, seg: &str, code: &str) {
        const BIND_TOKS: &[&str] = &["bind(", "TcpListener", "UdpSocket", "SocketAddr"];
        const SQL_KWS: &[&str] = &["SELECT ", "INSERT INTO ", "UPDATE ", "DELETE FROM "];
        const SQL_PL: &[&str] = &["'{}'", "'{", "LIKE '%{"];
        const PRAGMAS: &[&str] = &[
            concat!("PRAGMA ", "SYNCHRONOUS = OFF"),
            concat!("PRAGMA ", "SYNCHRONOUS=OFF"),
            concat!("PRAGMA ", "FOREIGN_KEYS = OFF"),
            concat!("PRAGMA ", "FOREIGN_KEYS=OFF"),
            concat!("PRAGMA ", "JOURNAL_MODE = OFF"),
            concat!("PRAGMA ", "IGNORE_CHECK_CONSTRAINTS = ON"),
        ];
        self.has_nonempty_code |= !code.trim().is_empty();
        self.has_bind_code |= BIND_TOKS.iter().any(|k| code.contains(k));
        self.has_wildcard_addr |= seg.contains(concat!("\"0.0.0.", "0:"))
            || seg.contains(concat!("\"[::", "]:"))
            || code.contains(concat!("Ipv4Addr::", "UNSPECIFIED"))
            || code.contains(concat!("Ipv6Addr::", "UNSPECIFIED"));
        self.has_format_code |= code.contains(concat!("format", "!("));
        self.has_sql_kw |= SQL_KWS.iter().any(|k| contains_ascii_ci(seg, k));
        self.has_sql_placeholder |= SQL_PL.iter().any(|k| seg.contains(k));
        self.has_sqlite_attach |= contains_ascii_ci(seg, concat!("ATTACH ", "DATABASE "))
            || contains_ascii_ci(seg, concat!("ATTACH", " '"));
        self.has_sqlite_pragma |= PRAGMAS.iter().any(|k| contains_ascii_ci(seg, k));
        self.lookahead.observe(seg, code);
    }

    fn bridge_lines(&self, is_rust: bool, rust_test_only: bool) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.generic_comment.is_none() && !(is_rust && rust_test_only) {
            out.extend(
                [
                    (self.has_curl_wget && self.has_pipe_shell, BRIDGE_CURL_PIPE),
                    (self.has_remove_file && self.has_no_egress, BRIDGE_NO_EGRESS),
                    (
                        self.has_boot_space && self.has_story_flag,
                        BRIDGE_BOOT_STORY,
                    ),
                    (self.uses.is_unpinned(), BRIDGE_UNPINNED_USES),
                ]
                .into_iter()
                .filter_map(|(ok, line)| ok.then_some(line)),
            );
        }
        if is_rust && !rust_test_only {
            out.extend(
                [
                    (
                        self.has_bind_code && self.has_wildcard_addr,
                        BRIDGE_WILDCARD_BIND,
                    ),
                    (
                        self.has_format_code && self.has_sql_kw && self.has_sql_placeholder,
                        BRIDGE_SQL_FORMAT,
                    ),
                    (
                        self.has_nonempty_code && self.has_sqlite_attach,
                        BRIDGE_SQLITE_ATTACH,
                    ),
                    (
                        self.has_nonempty_code && self.has_sqlite_pragma,
                        BRIDGE_SQLITE_PRAGMA,
                    ),
                    (
                        self.lookahead.has_shell_cmd
                            && self.lookahead.has_dash_c
                            && self.lookahead.has_format_raw,
                        BRIDGE_SHELL_INJ,
                    ),
                ]
                .into_iter()
                .filter_map(|(ok, line)| ok.then_some(line)),
            );
        }
        out
    }
}
