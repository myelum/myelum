//! Sliding-window repeated numbered-read detector (`NumberedReads`) for Antigravity telemetry.
//!
//! Matches 6-line windows across both `N|...`/`N:...` numbered reads and compact `start:end`
//! gather blocks, counting repeated spans directly in-process via `Tokenizer`.

use std::collections::HashSet;

use myelum_core::sha256_hex;
use myelum_core::tokens::Tokenizer;
use serde_json::Value;

const READ_WINDOW: usize = 6;
const MAX_READ_HASHES: usize = 2048;
const MAX_READ_CHARS: usize = 65_536;

pub(crate) struct NumberedReads {
    order: Vec<String>,
    set: HashSet<String>,
    codec: Tokenizer,
}

impl NumberedReads {
    pub(crate) fn new(initial: &[String], codec: Tokenizer) -> Self {
        let start = initial.len().saturating_sub(MAX_READ_HASHES);
        let mut order = Vec::new();
        let mut set = HashSet::new();
        for h in &initial[start..] {
            if set.insert(h.clone()) {
                order.push(h.clone());
            }
        }
        Self { order, set, codec }
    }

    pub(crate) fn clear(&mut self) {
        self.order.clear();
        self.set.clear();
    }

    pub(crate) fn into_hashes(self) -> Vec<String> {
        self.order
    }

    pub(crate) fn observe(
        &mut self,
        entry: &serde_json::Map<String, Value>,
        read_skips: &mut u64,
        read_tokens: &mut u64,
    ) {
        let truncated = entry.get("truncated_fields").is_some_and(|v| {
            !v.is_null() && v != &Value::Bool(false) && v.as_array().is_none_or(|a| !a.is_empty())
        });
        let Some(text) = entry.get("content").and_then(Value::as_str) else {
            *read_skips += 1;
            return;
        };
        if truncated || text.is_empty() || text.len() > MAX_READ_CHARS {
            *read_skips += 1;
            return;
        }
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let Some((spans, current)) = scan_windows(&lines, &self.set) else {
            *read_skips += 1;
            return;
        };
        for k in current {
            if self.set.insert(k.clone()) {
                self.order.push(k);
            }
        }
        if self.order.len() > MAX_READ_HASHES {
            let drop_n = self.order.len() - MAX_READ_HASHES;
            for old in self.order.drain(0..drop_n) {
                self.set.remove(&old);
            }
        }
        for (s, e) in spans {
            let repeated = lines[s..e].concat();
            *read_tokens = read_tokens.saturating_add(self.codec.count(&repeated) as u64);
        }
    }
}

type WindowScanResult = (Vec<(usize, usize)>, Vec<String>);

fn scan_windows(lines: &[&str], seen: &HashSet<String>) -> Option<WindowScanResult> {
    let mut prev_num: Option<u64> = None;
    let mut run = 0usize;
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let (mut first, mut stop, mut base) = (0usize, 0usize, 0u64);

    for (i, &line) in lines.iter().enumerate() {
        if i == stop && (line.starts_with("@ ") || is_reuse_marker(line)) {
            first = i + 1;
            stop = i + 1;
            prev_num = None;
            run = 0;
            continue;
        }
        if i == stop
            && let Some((b, last)) = parse_compact_range(line.trim_end_matches(['\r', '\n']))
        {
            let span_len = usize::try_from(last.saturating_sub(b)).unwrap_or(usize::MAX);
            let next_first = i + 1;
            let next_stop = next_first.saturating_add(span_len).saturating_add(1);
            if last < b || next_stop > lines.len() {
                return None;
            }
            base = b;
            first = next_first;
            stop = next_stop;
            prev_num = None;
            run = 0;
            continue;
        }
        let compact = first <= i && i < stop;
        let num = if compact {
            Some(base + (i - first) as u64)
        } else {
            parse_line_number_prefix(line)
        };
        run = if prev_num.is_some() && num == prev_num.map(|p| p + 1) {
            run + 1
        } else {
            1
        };
        prev_num = num;
        if run < READ_WINDOW {
            continue;
        }
        let start = i + 1 - READ_WINDOW;
        let raw_len: usize = lines[start..=i].iter().map(|s| s.len()).sum();
        if raw_len < 150 {
            continue;
        }
        let block = if compact {
            let mut s = String::with_capacity(raw_len + 48);
            for (offset, &ln) in lines[start..=i].iter().enumerate() {
                let line_no = base + (start + offset - first) as u64;
                s.push_str(&format!("{line_no}|{ln}"));
            }
            s
        } else {
            lines[start..=i].concat()
        };
        let key = sha256_hex(block.as_bytes())[..32].to_owned();
        if seen.contains(&key) {
            if let Some(last_span) = spans.last_mut()
                && start <= last_span.1
            {
                last_span.1 = i + 1;
            } else {
                spans.push((start, i + 1));
            }
        }
        current.push(key);
    }
    Some((spans, current))
}

fn is_reuse_marker(line: &str) -> bool {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let Some(rest) = trimmed.strip_prefix("= ") else {
        return false;
    };
    if let Some((a, b)) = rest.split_once(" <- ") {
        parse_compact_range(a).is_some() && parse_compact_range(b).is_some()
    } else {
        parse_compact_range(rest).is_some()
    }
}

fn parse_compact_range(s: &str) -> Option<(u64, u64)> {
    let (a, b) = s.split_once(':')?;
    if a.is_empty() || a.len() > 9 || b.is_empty() || b.len() > 9 {
        return None;
    }
    if !a.bytes().all(|c| c.is_ascii_digit()) || !b.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let start = a.parse::<u64>().ok()?;
    let end = b.parse::<u64>().ok()?;
    (start >= 1 && end >= 1).then_some((start, end))
}

fn parse_line_number_prefix(line: &str) -> Option<u64> {
    let trimmed = line.trim_start_matches([' ', '\t']);
    let digits_len = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 || digits_len > 9 {
        return None;
    }
    let after = trimmed[digits_len..].trim_start_matches([' ', '\t']);
    if !after.starts_with(':') && !after.starts_with('|') {
        return None;
    }
    trimmed[..digits_len].parse::<u64>().ok()
}
