//! Chunked physical-line Rust lexical and `#[cfg(test)]` scope stepper for >256 KiB lines.

use crate::guard_lexer::{RustLexState, is_ident};

const RUST_DELIM_HOLDBACK: usize = 16;

enum AttrPhase {
    AtStart,
    SawHash,
    InAttr {
        prefix: String,
        tail: [char; 2],
        non_ws: usize,
    },
    Done,
}

/// Chunked Rust lexer/scope tracker for a single physical line split across 256 KiB segments.
pub(crate) struct RustLineStepper {
    pub(crate) state: RustLexState,
    pub(crate) in_line_comment: bool,
    attr_phase: AttrPhase,
    test_only: bool,
    entered_test: bool,
    pending: Vec<u8>,
}

impl RustLineStepper {
    pub(crate) fn new(state: RustLexState) -> Self {
        let in_test = state.cfg_depth > 0 || state.cfg_pending;
        let attr_phase = if state.cfg_depth > 0 {
            AttrPhase::Done
        } else {
            AttrPhase::AtStart
        };
        Self {
            state,
            in_line_comment: false,
            attr_phase,
            test_only: in_test,
            entered_test: in_test,
            pending: Vec::new(),
        }
    }

    pub(crate) fn is_test_only(&self) -> bool {
        self.entered_test && self.test_only
    }

    pub(crate) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub(crate) fn feed(&mut self, bytes: &[u8], is_final: bool) -> String {
        if self.in_line_comment {
            self.pending.clear();
            return String::new();
        }
        let mut work = Vec::with_capacity(self.pending.len() + bytes.len());
        work.extend_from_slice(&self.pending);
        work.extend_from_slice(bytes);
        self.pending.clear();

        let proc_len = if is_final {
            work.len()
        } else {
            let hold = delim_holdback(&work);
            let cut = work.len() - hold;
            self.pending.extend_from_slice(&work[cut..]);
            cut
        };
        let clean = self.strip_bytes(&work[..proc_len]);
        self.step_cfg(&clean);
        clean
    }

    pub(crate) fn finish(mut self) -> RustLexState {
        if !self.pending.is_empty() {
            let rem = std::mem::take(&mut self.pending);
            let clean = self.strip_bytes(&rem);
            self.step_cfg(&clean);
        }
        if matches!(
            self.attr_phase,
            AttrPhase::SawHash | AttrPhase::InAttr { .. }
        ) && self.state.cfg_depth == 0
            && !self.state.cfg_pending
        {
            self.test_only = false;
        }
        self.state
    }

    fn strip_bytes(&mut self, bytes: &[u8]) -> String {
        let mut clean = String::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if let Some(hashes) = self.state.raw_hashes {
                let adv = step_raw_str(bytes, i, hashes, &mut self.state.raw_hashes);
                push_spaces(&mut clean, adv);
                i += adv;
                continue;
            }
            let pair = (bytes[i], bytes.get(i + 1).copied().unwrap_or(0));
            if self.state.block_depth > 0 {
                let adv = step_block(pair, &mut self.state.block_depth);
                push_spaces(&mut clean, adv);
                i += adv;
                continue;
            }
            if self.state.in_str {
                let adv = step_str(pair, &mut self.state.in_str);
                push_spaces(&mut clean, adv);
                i += adv;
                continue;
            }
            if pair == (b'/', b'/') {
                self.in_line_comment = true;
                break;
            }
            if pair == (b'/', b'*') {
                self.state.block_depth = 1;
                clean.push_str("  ");
                i += 2;
                continue;
            }
            if let Some((hashes, adv)) = raw_str_start(bytes, i) {
                self.state.raw_hashes = Some(hashes);
                push_spaces(&mut clean, adv);
                i += adv;
                continue;
            }
            if bytes[i] == b'\''
                && let Some(adv) = char_lit_len(bytes, i)
            {
                push_spaces(&mut clean, adv);
                i += adv;
                continue;
            }
            if bytes[i] == b'"' {
                self.state.in_str = true;
                clean.push(' ');
                i += 1;
                continue;
            }
            clean.push(bytes[i] as char);
            i += 1;
        }
        clean
    }

    fn step_cfg(&mut self, stripped: &str) {
        let Some(code) = self.advance_leading_attr(stripped) else {
            return;
        };
        if self.state.cfg_depth == 0 && !self.state.cfg_pending {
            self.test_only &= code.trim().is_empty();
            return;
        }
        for (idx, c) in code.char_indices() {
            match c {
                '{' => {
                    self.state.cfg_depth += 1;
                    self.state.cfg_pending = false;
                }
                '}' => {
                    self.state.cfg_depth = self.state.cfg_depth.saturating_sub(1);
                    self.state.cfg_pending = false;
                }
                ';' if self.state.cfg_pending => self.state.cfg_pending = false,
                _ => continue,
            }
            if self.state.cfg_depth == 0 && !self.state.cfg_pending {
                self.test_only &= code[idx + 1..].trim().is_empty();
                break;
            }
        }
    }

    /// Streams any leading `#[cfg(test)]` or `#[cfg(all(test, ...))]` attribute across arbitrary
    /// chunk splits and returns the remaining slice after the attribute (or `None` if still inside).
    fn advance_leading_attr<'a>(&mut self, stripped: &'a str) -> Option<&'a str> {
        if matches!(self.attr_phase, AttrPhase::Done) || self.state.cfg_depth > 0 {
            self.attr_phase = AttrPhase::Done;
            return Some(stripped);
        }
        for (idx, c) in stripped.char_indices() {
            if let Some(rest_offset) = self.step_attr_char(idx, c) {
                return Some(&stripped[rest_offset..]);
            }
        }
        None
    }

    fn step_attr_char(&mut self, idx: usize, c: char) -> Option<usize> {
        match &mut self.attr_phase {
            AttrPhase::AtStart if c.is_whitespace() => None,
            AttrPhase::AtStart if c == '#' => {
                self.attr_phase = AttrPhase::SawHash;
                None
            }
            AttrPhase::AtStart => {
                self.attr_phase = AttrPhase::Done;
                Some(idx)
            }
            AttrPhase::SawHash if c == '[' => {
                self.attr_phase = AttrPhase::InAttr {
                    prefix: String::with_capacity(16),
                    tail: ['\0', '\0'],
                    non_ws: 0,
                };
                None
            }
            AttrPhase::SawHash => {
                self.attr_phase = AttrPhase::Done;
                self.clear_test_only_if_prod();
                Some(idx)
            }
            AttrPhase::InAttr {
                prefix,
                tail,
                non_ws,
            } if c == ']' => {
                let matched = (*non_ws == 9 && prefix == "cfg(test)")
                    || (*non_ws >= 15
                        && prefix.starts_with("cfg(all(test,")
                        && *tail == [')', ')']);
                self.attr_phase = AttrPhase::Done;
                if matched {
                    self.state.cfg_pending = true;
                    self.entered_test = true;
                    self.test_only = true;
                } else {
                    self.clear_test_only_if_prod();
                }
                Some(idx + c.len_utf8())
            }
            AttrPhase::InAttr {
                prefix,
                tail,
                non_ws,
            } => {
                record_attr_char(prefix, tail, non_ws, c);
                None
            }
            AttrPhase::Done => Some(idx),
        }
    }

    fn clear_test_only_if_prod(&mut self) {
        if self.state.cfg_depth == 0 && !self.state.cfg_pending {
            self.test_only = false;
        }
    }
}

fn record_attr_char(prefix: &mut String, tail: &mut [char; 2], non_ws: &mut usize, c: char) {
    if c.is_whitespace() {
        return;
    }
    *non_ws = non_ws.saturating_add(1);
    if prefix.len() < 16 {
        prefix.push(if c.is_ascii() { c } else { '?' });
    }
    *tail = [tail[1], c];
}

fn step_raw_str(bytes: &[u8], i: usize, hashes: usize, raw_hashes: &mut Option<usize>) -> usize {
    if bytes[i] == b'"'
        && i + hashes < bytes.len()
        && bytes[i + 1..=i + hashes].iter().all(|&b| b == b'#')
    {
        *raw_hashes = None;
        1 + hashes
    } else {
        1
    }
}

fn step_block(pair: (u8, u8), depth: &mut usize) -> usize {
    if pair == (b'/', b'*') {
        *depth += 1;
        2
    } else if pair == (b'*', b'/') {
        *depth -= 1;
        2
    } else {
        1
    }
}

fn step_str(pair: (u8, u8), in_str: &mut bool) -> usize {
    if pair.0 == b'\\' && pair.1 != 0 {
        return 2;
    }
    if pair.0 == b'"' {
        *in_str = false;
    }
    1
}

fn push_spaces(dst: &mut String, count: usize) {
    for _ in 0..count {
        dst.push(' ');
    }
}

fn delim_holdback(work: &[u8]) -> usize {
    let max_back = work.len().min(RUST_DELIM_HOLDBACK);
    let mut back = 0usize;
    while back < max_back {
        if matches!(
            work[work.len() - 1 - back],
            b'/' | b'*' | b'\\' | b'\'' | b'"' | b'#' | b'r' | b'b'
        ) {
            back += 1;
        } else {
            break;
        }
    }
    back
}

fn raw_str_start(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let start = if bytes[i] == b'r' {
        i + 1
    } else if bytes[i] == b'b' && bytes.get(i + 1) == Some(&b'r') {
        i + 2
    } else {
        return None;
    };
    if i > 0 && is_ident(bytes[i - 1]) {
        return None;
    }
    let mut j = start;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    (bytes.get(j) == Some(&b'"')).then_some((j - start, (j + 1) - i))
}

fn char_lit_len(bytes: &[u8], i: usize) -> Option<usize> {
    let next = *bytes.get(i + 1)?;
    if next == b'\\' {
        let mut j = (i + 3).min(bytes.len());
        while j < bytes.len() && j <= i + 12 {
            if bytes[j] == b'\'' {
                return Some(j - i + 1);
            }
            j += 1;
        }
        return None;
    }
    (bytes.get(i + 2) == Some(&b'\'')).then_some(3)
}
