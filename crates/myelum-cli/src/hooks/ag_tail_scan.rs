//! R6 backward chunked tail scanner for Antigravity `transcript.jsonl`.
//!
//! Enforces a hard 2 MiB single-line byte cap with 32-byte overlap marker scanning so
//! oversized `PLANNER_RESPONSE` or `CHECKPOINT` lines never exhaust memory, never collapse
//! together, and never fall back to stale earlier entries.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde_json::Value;

pub(crate) const TAIL_CHUNK_INIT: usize = 65_536;
pub(crate) const TAIL_CHUNK_MAX: usize = 262_144;
pub(crate) const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;
const MARKER_OVERLAP: usize = 32;
const RESP_MARKER: &[u8] = b"\"PLANNER_RESPONSE\"";
const CKPT_MARKER: &[u8] = b"\"CHECKPOINT\"";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TailState {
    pub tokens: i64,
    pub model: String,
    pub checkpoint_step: i64,
    pub unknown_resp_offset: Option<u64>,
    pub unknown_ckpt_offset: Option<u64>,
}

impl TailState {
    pub(crate) fn checkpoint_key(&self) -> String {
        match self.unknown_ckpt_offset {
            Some(off) => format!("oversized:{off}"),
            None => format!("step:{}", self.checkpoint_step),
        }
    }
}

struct TailScan {
    response: Option<Value>,
    checkpoint: Option<Value>,
    unknown_resp_offset: Option<u64>,
    unknown_ckpt_offset: Option<u64>,
    checkpoint_after_response: bool,
    response_skipped_before_ckpt: bool,
    tail_parts: Vec<Vec<u8>>,
    tail_len: usize,
    tail_oversized: bool,
    tail_head_overlap: Vec<u8>,
    oversized_saw_resp: bool,
    oversized_saw_ckpt: bool,
}

impl TailScan {
    fn new() -> Self {
        Self {
            response: None,
            checkpoint: None,
            unknown_resp_offset: None,
            unknown_ckpt_offset: None,
            checkpoint_after_response: false,
            response_skipped_before_ckpt: false,
            tail_parts: Vec::new(),
            tail_len: 0,
            tail_oversized: false,
            tail_head_overlap: Vec::new(),
            oversized_saw_resp: false,
            oversized_saw_ckpt: false,
        }
    }

    fn resp_resolved(&self) -> bool {
        self.response.is_some()
            || self.unknown_resp_offset.is_some()
            || self.response_skipped_before_ckpt
    }

    fn ckpt_resolved(&self) -> bool {
        self.checkpoint.is_some() || self.unknown_ckpt_offset.is_some()
    }

    fn done(&self) -> bool {
        self.resp_resolved() && self.ckpt_resolved()
    }

    fn scan_oversized_fragment(&mut self, frag: &[u8]) {
        if frag.is_empty() {
            return;
        }
        let mut window = Vec::with_capacity(frag.len() + self.tail_head_overlap.len());
        window.extend_from_slice(frag);
        window.extend_from_slice(&self.tail_head_overlap);
        if !self.oversized_saw_resp && contains_bytes(&window, RESP_MARKER) {
            self.oversized_saw_resp = true;
        }
        if !self.oversized_saw_ckpt && contains_bytes(&window, CKPT_MARKER) {
            self.oversized_saw_ckpt = true;
        }
        let keep = window.len().min(MARKER_OVERLAP);
        self.tail_head_overlap.clear();
        self.tail_head_overlap.extend_from_slice(&window[..keep]);
    }

    fn enter_oversized(&mut self, frag: &[u8]) {
        self.tail_oversized = true;
        let parts = std::mem::take(&mut self.tail_parts);
        self.tail_len = 0;
        for part in parts {
            self.scan_oversized_fragment(&part);
        }
        self.scan_oversized_fragment(frag);
    }

    fn record_oversized_markers(&mut self, saw_resp: bool, saw_ckpt: bool, line_start: u64) {
        if saw_resp && !self.resp_resolved() {
            if self.checkpoint_after_response {
                self.response_skipped_before_ckpt = true;
            } else {
                self.unknown_resp_offset = Some(line_start);
            }
        }
        if saw_ckpt && !self.ckpt_resolved() {
            if !self.resp_resolved() {
                self.checkpoint_after_response = true;
            }
            self.unknown_ckpt_offset = Some(line_start);
        }
    }

    fn finish_oversized(&mut self, line_start: u64) -> bool {
        let saw_resp = self.oversized_saw_resp;
        let saw_ckpt = self.oversized_saw_ckpt;
        self.record_oversized_markers(saw_resp, saw_ckpt, line_start);
        self.tail_oversized = false;
        self.tail_head_overlap.clear();
        self.oversized_saw_resp = false;
        self.oversized_saw_ckpt = false;
        self.done()
    }

    fn consider(&mut self, line: &[u8], line_start: u64) -> bool {
        if line.is_empty() {
            return self.done();
        }
        if line.len() > MAX_LINE_BYTES {
            let saw_resp = contains_bytes(line, RESP_MARKER);
            let saw_ckpt = contains_bytes(line, CKPT_MARKER);
            self.record_oversized_markers(saw_resp, saw_ckpt, line_start);
            return self.done();
        }
        if !self.resp_resolved()
            && contains_bytes(line, RESP_MARKER)
            && let Some(m) = match_entry(
                line,
                "PLANNER_RESPONSE",
                &["input_tokens", "cache_read_tokens"],
            )
        {
            self.response = Some(m);
        }
        if !self.ckpt_resolved()
            && contains_bytes(line, CKPT_MARKER)
            && let Some(m) = match_entry(line, "CHECKPOINT", &["step_index"])
        {
            if !self.resp_resolved() {
                self.checkpoint_after_response = true;
            }
            self.checkpoint = Some(m);
        }
        self.done()
    }
}

/// Read bounded tail metrics and oversized offsets from `transcript_path`.
pub(crate) fn read_tail_state(transcript_path: &Path) -> TailState {
    let Ok(mut file) = File::open(transcript_path) else {
        return empty_tail_state();
    };
    let Ok(mut pos) = file.seek(SeekFrom::End(0)) else {
        return empty_tail_state();
    };
    if pos == 0 {
        return empty_tail_state();
    }
    let mut scan = TailScan::new();
    let mut chunk_size = TAIL_CHUNK_INIT;

    while pos > 0 && !scan.done() {
        let read_len = usize::try_from(pos.min(chunk_size as u64)).unwrap_or(TAIL_CHUNK_INIT);
        pos -= read_len as u64;
        if file.seek(SeekFrom::Start(pos)).is_err() {
            return empty_tail_state();
        }
        let mut chunk = vec![0u8; read_len];
        if file.read_exact(&mut chunk).is_err() {
            return empty_tail_state();
        }
        process_tail_chunk(&chunk, pos, &mut scan);
        chunk_size = (chunk_size * 2).min(TAIL_CHUNK_MAX);
    }

    if scan.tail_oversized {
        scan.finish_oversized(0);
    } else if !scan.tail_parts.is_empty() && !scan.done() {
        let completed = join_reversed_parts(&mut scan.tail_parts, &[]);
        scan.consider(strip_cr(&completed), 0);
    }

    finalize_tail_state(scan)
}

fn process_tail_chunk(chunk: &[u8], pos: u64, scan: &mut TailScan) {
    let Some(first_nl) = chunk.iter().position(|&b| b == b'\n') else {
        if scan.tail_oversized {
            scan.scan_oversized_fragment(chunk);
        } else if scan.tail_len + chunk.len() > MAX_LINE_BYTES {
            scan.enter_oversized(chunk);
        } else {
            scan.tail_parts.push(chunk.to_vec());
            scan.tail_len += chunk.len();
        }
        return;
    };

    let last_nl = chunk.iter().rposition(|&b| b == b'\n').unwrap_or(first_nl);
    let suffix = &chunk[last_nl + 1..];
    let suffix_start = pos + (last_nl + 1) as u64;
    if scan.tail_oversized {
        scan.scan_oversized_fragment(suffix);
        if scan.finish_oversized(suffix_start) {
            return;
        }
    } else if scan.tail_len + suffix.len() > MAX_LINE_BYTES {
        scan.enter_oversized(suffix);
        if scan.finish_oversized(suffix_start) {
            return;
        }
    } else {
        let completed = if scan.tail_parts.is_empty() {
            suffix.to_vec()
        } else {
            join_reversed_parts(&mut scan.tail_parts, suffix)
        };
        scan.tail_len = 0;
        if scan.consider(strip_cr(&completed), suffix_start) {
            return;
        }
    }

    if last_nl > first_nl {
        let mut seg_end = last_nl;
        while seg_end > first_nl {
            let prev_nl = chunk[first_nl..seg_end]
                .iter()
                .rposition(|&b| b == b'\n')
                .map_or(first_nl, |rel| first_nl + rel);
            let line = strip_cr(&chunk[prev_nl + 1..seg_end]);
            if scan.consider(line, pos + (prev_nl + 1) as u64) {
                return;
            }
            seg_end = prev_nl;
        }
        if scan.done() {
            return;
        }
    }

    let prefix = &chunk[..first_nl];
    if pos == 0 {
        scan.consider(strip_cr(prefix), 0);
    } else if prefix.len() > MAX_LINE_BYTES {
        scan.enter_oversized(prefix);
    } else if !prefix.is_empty() {
        scan.tail_parts.push(prefix.to_vec());
        scan.tail_len = prefix.len();
    }
}

fn join_reversed_parts(parts: &mut Vec<Vec<u8>>, suffix: &[u8]) -> Vec<u8> {
    let total: usize = suffix.len() + parts.iter().map(Vec::len).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(suffix);
    for p in parts.drain(..).rev() {
        out.extend_from_slice(&p);
    }
    out
}

fn finalize_tail_state(scan: TailScan) -> TailState {
    let checkpoint_step = if scan.unknown_ckpt_offset.is_some() {
        -1
    } else {
        scan.checkpoint
            .as_ref()
            .and_then(|c| c.get("step_index").and_then(Value::as_i64))
            .unwrap_or(-1)
    };
    if scan.unknown_resp_offset.is_some() {
        return TailState {
            tokens: 0,
            model: String::new(),
            checkpoint_step,
            unknown_resp_offset: scan.unknown_resp_offset,
            unknown_ckpt_offset: scan.unknown_ckpt_offset,
        };
    }
    if scan.unknown_ckpt_offset.is_some() && scan.checkpoint_after_response {
        return TailState {
            tokens: 0,
            model: String::new(),
            checkpoint_step: -1,
            unknown_resp_offset: None,
            unknown_ckpt_offset: scan.unknown_ckpt_offset,
        };
    }
    let mut tokens = 0i64;
    let mut model = String::new();
    if let Some(resp) = scan.response {
        if let Some(n) = resp.get("input_tokens").and_then(Value::as_i64) {
            tokens += n;
        }
        if let Some(n) = resp.get("cache_read_tokens").and_then(Value::as_i64) {
            tokens += n;
        }
        if let Some(rs) = resp.get("step_index").and_then(Value::as_i64)
            && checkpoint_step > rs
        {
            tokens = 0;
        }
        if let Some(m) = resp.get("model").and_then(Value::as_str) {
            model = m.to_owned();
        }
    }
    TailState {
        tokens,
        model,
        checkpoint_step,
        unknown_resp_offset: None,
        unknown_ckpt_offset: scan.unknown_ckpt_offset,
    }
}

fn empty_tail_state() -> TailState {
    TailState {
        tokens: 0,
        model: String::new(),
        checkpoint_step: -1,
        unknown_resp_offset: None,
        unknown_ckpt_offset: None,
    }
}

fn strip_cr(b: &[u8]) -> &[u8] {
    b.strip_suffix(b"\r").unwrap_or(b)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && needle.len() <= haystack.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

fn match_entry(line: &[u8], kind: &str, int_fields: &[&str]) -> Option<Value> {
    let text = String::from_utf8_lossy(line);
    let val: Value = serde_json::from_str(&text).ok()?;
    let obj = val.as_object()?;
    if obj.get("type").and_then(Value::as_str) == Some(kind)
        && int_fields
            .iter()
            .any(|f| obj.get(*f).and_then(Value::as_i64).is_some())
    {
        Some(val)
    } else {
        None
    }
}
