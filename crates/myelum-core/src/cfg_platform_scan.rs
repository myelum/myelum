//! Lexical Rust source scanner for `#[cfg(...)]`, `#![cfg(...)]`, `cfg!(...)`, and FFI imports.

use crate::cfg_platform::{
    CfgActivity, HostTarget, PlatformSpan, detect_platform_ffi_import, eval_cfg_expr,
    infer_path_platform, is_platform_active,
};

/// Scans Rust source text and path for active/inactive platform-gated spans (1-based inclusive).
#[must_use]
pub fn scan_rust_platform_spans(path: &str, text: &str, host: HostTarget) -> Vec<PlatformSpan> {
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len().max(1);
    let mut spans = Vec::new();
    if let Some(plat) = infer_path_platform(path) {
        spans.push(PlatformSpan {
            start_line: 1,
            end_line: total,
            target_platform: plat.to_owned(),
            gate: format!("path({plat})"),
            active_on_host: is_platform_active(plat, host),
        });
    }
    if !path.ends_with(".rs") {
        return spans;
    }

    let (stripped, normal_starts) = lex_lines(&lines);
    for (idx, &is_normal) in normal_starts.iter().enumerate() {
        if is_normal {
            scan_line_cfgs(&lines, &stripped, idx, total, host, &mut spans);
        }
    }
    dedup_spans(&mut spans);
    spans
}

/// Checks if a parent Rust module file (`mod.rs`/`lib.rs`) gates `mod <mod_name>;` under an
/// inactive platform `#[cfg(...)]` attribute.
#[must_use]
pub fn find_submodule_cfg_in_parent(
    parent_text: &str,
    mod_name: &str,
    host: HostTarget,
) -> Option<PlatformSpan> {
    let lines: Vec<&str> = parent_text.lines().collect();
    let spans = scan_rust_platform_spans("parent.rs", parent_text, host);
    let needle_a = format!("mod {mod_name};");
    let needle_b = format!("mod {mod_name} ");
    for span in spans {
        if span.active_on_host {
            continue;
        }
        let lo = span.start_line.saturating_sub(1);
        let hi = span.end_line.min(lines.len());
        if lines[lo..hi]
            .iter()
            .any(|l| l.contains(&needle_a) || l.contains(&needle_b))
        {
            return Some(span);
        }
    }
    None
}

fn scan_line_cfgs(
    lines: &[&str],
    stripped: &[String],
    idx: usize,
    total: usize,
    host: HostTarget,
    spans: &mut Vec<PlatformSpan>,
) {
    let code = &stripped[idx];
    if let Some(expr) = extract_cfg_expr(lines, idx, "#![cfg(") {
        push_cfg_span(1, total, &format!("#![cfg({expr})]"), &expr, host, spans);
    }
    if let Some(expr) = extract_cfg_expr(lines, idx, "#[cfg(") {
        let end_line = find_attached_item_end(stripped, idx);
        push_cfg_span(
            idx + 1,
            end_line,
            &format!("#[cfg({expr})]"),
            &expr,
            host,
            spans,
        );
    }
    if let Some(expr) = extract_cfg_expr(lines, idx, "cfg!(") {
        push_cfg_span(
            idx + 1,
            idx + 1,
            &format!("cfg!({expr})"),
            &expr,
            host,
            spans,
        );
    }
    if !code.trim_start().is_empty()
        && let Some((plat, gate)) = detect_platform_ffi_import(code)
    {
        spans.push(PlatformSpan {
            start_line: idx + 1,
            end_line: idx + 1,
            target_platform: plat.to_owned(),
            gate: gate.to_owned(),
            active_on_host: is_platform_active(plat, host),
        });
    }
}

fn push_cfg_span(
    start_line: usize,
    end_line: usize,
    gate: &str,
    expr: &str,
    host: HostTarget,
    spans: &mut Vec<PlatformSpan>,
) {
    match eval_cfg_expr(expr, host) {
        CfgActivity::InactiveOnHost { required_platform } => spans.push(PlatformSpan {
            start_line,
            end_line,
            target_platform: required_platform,
            gate: gate.to_owned(),
            active_on_host: false,
        }),
        CfgActivity::ActiveOnHost => {
            if let Some(plat) = primary_platform_label(expr) {
                spans.push(PlatformSpan {
                    start_line,
                    end_line,
                    target_platform: plat,
                    gate: gate.to_owned(),
                    active_on_host: true,
                });
            }
        }
        CfgActivity::NonPlatform => {}
    }
}

fn primary_platform_label(expr: &str) -> Option<String> {
    let lower = expr.to_ascii_lowercase();
    ["windows", "macos", "linux", "unix"]
        .into_iter()
        .find(|p| lower.contains(p))
        .map(str::to_owned)
}

fn extract_cfg_expr(lines: &[&str], idx: usize, prefix: &str) -> Option<String> {
    let pos = find_code_needle(lines[idx], prefix)?;
    let mut joined = lines[idx][pos + prefix.len()..].to_owned();
    if let Some(expr) = extract_balanced_paren_body(&joined) {
        return Some(collapse_ws(&expr));
    }
    for next in lines.iter().skip(idx + 1).take(4) {
        joined.push(' ');
        joined.push_str(next.trim());
        if let Some(expr) = extract_balanced_paren_body(&joined) {
            return Some(collapse_ws(&expr));
        }
    }
    None
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_balanced_paren_body(rest: &str) -> Option<String> {
    let (mut depth, mut in_str, mut esc) = (1usize, false, false);
    for (i, b) in rest.bytes().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(rest[..i].trim().to_owned());
                }
            }
            _ => {}
        }
    }
    None
}

fn find_code_needle(raw: &str, needle: &str) -> Option<usize> {
    let (b, nb) = (raw.as_bytes(), needle.as_bytes());
    let mut st = LexState::default();
    let mut i = 0;
    while i < b.len() {
        if st.is_normal() && b.get(i..i + 2) == Some(b"//") {
            return None;
        }
        if st.is_normal() && b.get(i..i + nb.len()) == Some(nb) {
            return Some(i);
        }
        i += st.step_byte(b, i);
    }
    None
}

fn find_attached_item_end(stripped: &[String], start_idx: usize) -> usize {
    let mut st = ItemEndState::default();
    for (idx, line) in stripped.iter().enumerate().skip(start_idx) {
        if st.scan_line(line.as_bytes()) {
            return idx + 1;
        }
    }
    stripped.len().max(start_idx + 1)
}

#[derive(Default)]
struct ItemEndState {
    seen_attr_close: bool,
    saw_brace: bool,
    brace_depth: usize,
}

impl ItemEndState {
    fn scan_line(&mut self, bytes: &[u8]) -> bool {
        bytes.iter().any(|&b| self.step(b))
    }

    fn step(&mut self, b: u8) -> bool {
        if !self.seen_attr_close {
            self.seen_attr_close = b == b']';
            return false;
        }
        match b {
            b'{' => {
                self.saw_brace = true;
                self.brace_depth += 1;
                false
            }
            b'}' if self.saw_brace => {
                self.brace_depth = self.brace_depth.saturating_sub(1);
                self.brace_depth == 0
            }
            b';' if !self.saw_brace => true,
            _ => false,
        }
    }
}

fn lex_lines(lines: &[&str]) -> (Vec<String>, Vec<bool>) {
    let mut st = LexState::default();
    let mut stripped = Vec::with_capacity(lines.len());
    let mut normal = Vec::with_capacity(lines.len());
    for line in lines {
        normal.push(st.is_normal());
        stripped.push(st.strip_line(line));
    }
    (stripped, normal)
}

#[derive(Default)]
struct LexState {
    block_depth: usize,
    raw_hashes: Option<usize>,
    in_str: bool,
}

impl LexState {
    const fn is_normal(&self) -> bool {
        self.block_depth == 0 && self.raw_hashes.is_none() && !self.in_str
    }

    fn strip_line(&mut self, line: &str) -> String {
        let b = line.as_bytes();
        let mut out = String::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if self.is_normal() && b.get(i..i + 2) == Some(b"//") {
                break;
            }
            let was_normal = self.is_normal();
            let adv = self.step_byte(b, i);
            let keep = was_normal && self.is_normal() && adv == 1 && b[i].is_ascii();
            if keep {
                out.push(b[i] as char);
            } else {
                push_spaces(&mut out, adv);
            }
            i += adv;
        }
        out
    }

    fn step_byte(&mut self, b: &[u8], i: usize) -> usize {
        if let Some(h) = self.raw_hashes {
            return self.step_raw_str(b, i, h);
        }
        let pair = (b[i], b.get(i + 1).copied().unwrap_or(0));
        if self.block_depth > 0 {
            return self.step_block_comment(pair);
        }
        if self.in_str {
            return self.step_string(pair);
        }
        if pair == (b'/', b'*') {
            self.block_depth = 1;
            return 2;
        }
        if let Some((h, adv)) = raw_str_start(b, i) {
            self.raw_hashes = Some(h);
            return adv;
        }
        if b[i] == b'\''
            && let Some(adv) = char_lit_len(b, i)
        {
            return adv;
        }
        if b[i] == b'"' {
            self.in_str = true;
            return 1;
        }
        1
    }

    fn step_raw_str(&mut self, b: &[u8], i: usize, h: usize) -> usize {
        let closes = b[i] == b'"'
            && b.get(i + 1..i + 1 + h)
                .is_some_and(|s| s.iter().all(|&c| c == b'#'));
        if closes {
            self.raw_hashes = None;
            1 + h
        } else {
            1
        }
    }

    fn step_block_comment(&mut self, pair: (u8, u8)) -> usize {
        if pair == (b'/', b'*') {
            self.block_depth += 1;
            2
        } else if pair == (b'*', b'/') {
            self.block_depth -= 1;
            2
        } else {
            1
        }
    }

    fn step_string(&mut self, pair: (u8, u8)) -> usize {
        if pair.0 == b'\\' && pair.1 != 0 {
            return 2;
        }
        if pair.0 == b'"' {
            self.in_str = false;
        }
        1
    }
}

fn push_spaces(dst: &mut String, n: usize) {
    for _ in 0..n {
        dst.push(' ');
    }
}

fn raw_str_start(b: &[u8], i: usize) -> Option<(usize, usize)> {
    let start = if b[i] == b'r' {
        i + 1
    } else if b[i] == b'b' && b.get(i + 1) == Some(&b'r') {
        i + 2
    } else {
        return None;
    };
    if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_') {
        return None;
    }
    let mut j = start;
    while j < b.len() && b[j] == b'#' {
        j += 1;
    }
    (b.get(j) == Some(&b'"')).then_some((j - start, (j + 1) - i))
}

fn char_lit_len(b: &[u8], i: usize) -> Option<usize> {
    let next = *b.get(i + 1)?;
    if next == b'\\' {
        let mut j = i + 2;
        if j < b.len() {
            j += 1;
        }
        while j < b.len() && j <= i + 12 {
            if b[j] == b'\'' {
                return Some(j - i + 1);
            }
            j += 1;
        }
        return None;
    }
    (b.get(i + 2) == Some(&b'\'')).then_some(3)
}

fn dedup_spans(spans: &mut Vec<PlatformSpan>) {
    spans.sort_by(|a, b| {
        a.start_line
            .cmp(&b.start_line)
            .then_with(|| a.end_line.cmp(&b.end_line))
            .then_with(|| a.target_platform.cmp(&b.target_platform))
            .then_with(|| a.gate.cmp(&b.gate))
    });
    spans.dedup();
}
