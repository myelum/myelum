//! Bounded-memory incremental line scanner with boundary-overlap overflow scanning.

use super::{
    ScanOutput,
    ansi::{
        CleanLines, CleanSegment, clean_ascii_esc_only_into, clean_ascii_fast_borrowed,
        clean_line_segments, clean_line_segments_bounded, scan_chunk_flags, strip_gha_timestamp,
        trim_end_space_tab, trim_start_space_tab,
    },
    cargo_json::{CargoJsonTracker, CargoLineResult},
    check_deadline,
    detect::{
        chunk_has_anchor_substring, classify_anchor_bounded, classify_anchor_pretrimmed_fast,
    },
    envelope::truncate_utf8,
    green::{is_green_signal, is_green_signal_trimmed},
    noise::{is_noise_line, is_noise_line_trimmed},
    overflow::{HarvestedAnchor, OverflowFinish, OverflowTracker},
    retain::RetainState,
};
use myelum_core::Sha256;
use std::{io, time::Instant};

const MAX_RAW_LINE_BYTES: usize = 16 * 1024;

#[derive(Default)]
pub(crate) struct Scanner {
    max_stream_bytes: usize,
    sha: Sha256,
    input_bytes: usize,
    input_lines: usize,
    non_ws_lines: usize,
    line_buf: Vec<u8>,
    ansi_scratch: String,
    overflow: OverflowTracker,
    overflow_head_trim: usize,
    cur_line_overflow: bool,
    stream_capped: bool,
    line_capped: bool,
    ansi_stripped: bool,
    malformed_escape: bool,
    stripped_control: bool,
    cargo: CargoJsonTracker,
    retain: RetainState,
}

impl Scanner {
    pub(crate) fn new(max_stream_bytes: usize) -> Self {
        Self {
            max_stream_bytes,
            line_buf: Vec::with_capacity(512),
            retain: RetainState::new(),
            ..Self::default()
        }
    }

    pub(crate) fn feed_chunk(&mut self, chunk: &[u8], deadline: Instant) -> io::Result<bool> {
        let remaining = self.max_stream_bytes.saturating_sub(self.input_bytes);
        let (slice, capped) = if chunk.len() > remaining {
            (&chunk[..remaining], true)
        } else {
            (chunk, false)
        };
        self.sha.update(slice);
        self.input_bytes += slice.len();
        self.stream_capped |= capped;

        let flags = scan_chunk_flags(slice);
        let chunk_has_raw_sub = chunk_has_anchor_substring(slice);
        let ascii_chunk = (!flags.has_other_ctrl_or_non_ascii && !flags.has_cr)
            .then(|| std::str::from_utf8(slice).ok())
            .flatten();

        let mut start = 0usize;
        while let Some(rel) = memchr::memchr(b'\n', &slice[start..]) {
            let end = start + rel;
            let line = &slice[start..end];
            if self.line_buf.is_empty()
                && !self.cur_line_overflow
                && line.len() <= MAX_RAW_LINE_BYTES
            {
                if let Some(chunk_str) = ascii_chunk {
                    let line_str = &chunk_str[start..end];
                    if !flags.has_esc || memchr::memchr(0x1b, line).is_none() {
                        self.process_verified_ascii_line(line_str, chunk_has_raw_sub);
                    } else {
                        self.process_ascii_esc_line(line_str);
                    }
                } else {
                    self.process_complete_line(line, chunk_has_raw_sub);
                }
            } else {
                self.append_line_bytes(line);
                self.flush_line();
            }
            if self.input_lines.is_multiple_of(1024) {
                check_deadline(deadline)?;
            }
            start = end + 1;
        }
        if start < slice.len() {
            self.append_line_bytes(&slice[start..]);
        }
        Ok(capped)
    }

    fn dispatch_single_ascii_line(
        &mut self,
        line_no: usize,
        cargo_res: CargoLineResult,
        text: &str,
        malformed: bool,
        may_have_sub: bool,
    ) {
        match cargo_res {
            CargoLineResult::PlainText => {
                let t_open = trim_start_space_tab(text);
                self.process_fast_plain_trimmed(line_no, text, t_open, malformed, may_have_sub);
            }
            CargoLineResult::BenignJson => self.non_ws_lines += 1,
            other => {
                let seg = CleanSegment {
                    text: text.to_owned(),
                    malformed_escape: malformed,
                    stripped_control: false,
                    is_complete: true,
                };
                self.handle_cargo_result(line_no, other, &[seg]);
            }
        }
    }

    fn process_verified_ascii_line(&mut self, line_str: &str, may_have_sub: bool) {
        self.input_lines += 1;
        let line_no = self.input_lines;
        let t_raw = trim_start_space_tab(line_str);
        let Some(&raw_first) = t_raw.as_bytes().first() else {
            self.retain.handle_blank_line(line_no, 0);
            return;
        };
        if raw_first == b'{' {
            let cargo_res = self.cargo.feed_raw_line(line_no, line_str.as_bytes());
            let text = strip_gha_timestamp(line_str);
            self.dispatch_single_ascii_line(line_no, cargo_res, text, false, may_have_sub);
            return;
        }
        self.cargo.note_plain_text();
        let text = strip_gha_timestamp(line_str);
        let t_open = if text.len() == line_str.len() {
            t_raw
        } else {
            trim_start_space_tab(text)
        };
        self.process_fast_plain_trimmed(line_no, text, t_open, false, may_have_sub);
    }

    fn process_ascii_esc_line(&mut self, line_str: &str) {
        self.input_lines += 1;
        let line_no = self.input_lines;
        let cargo_res = self.cargo.feed_raw_line(line_no, line_str.as_bytes());
        let mut scratch = std::mem::take(&mut self.ansi_scratch);
        let (offset, had_ansi, malformed) = clean_ascii_esc_only_into(line_str, &mut scratch);
        self.ansi_stripped |= had_ansi;
        self.malformed_escape |= malformed;
        self.dispatch_single_ascii_line(line_no, cargo_res, &scratch[offset..], malformed, true);
        self.ansi_scratch = scratch;
    }

    fn process_complete_line(&mut self, raw: &[u8], may_have_sub: bool) {
        self.input_lines += 1;
        let line_no = self.input_lines;
        if raw.is_empty() {
            self.retain.handle_blank_line(line_no, 0);
            return;
        }
        let cargo_res = self.cargo.feed_raw_line(line_no, raw);
        if let Some(text) = clean_ascii_fast_borrowed(raw) {
            self.dispatch_single_ascii_line(line_no, cargo_res, text, false, may_have_sub);
            return;
        }
        let cleaned = clean_line_segments_bounded(&String::from_utf8_lossy(raw), true);
        self.absorb_clean(&cleaned);
        if !self.handle_cargo_result(line_no, cargo_res, &cleaned.segments) {
            for (seg_idx, seg) in cleaned.segments.into_iter().enumerate() {
                self.process_plain_segment(line_no, seg_idx, seg, true);
            }
        }
    }

    fn process_fast_plain_trimmed(
        &mut self,
        line_no: usize,
        text: &str,
        t_open: &str,
        anomaly: bool,
        may_have_sub: bool,
    ) {
        if t_open.is_empty() {
            self.retain.handle_blank_line(line_no, 0);
            return;
        }
        let t = trim_end_space_tab(t_open);
        self.non_ws_lines += 1;
        if let Some(kind) = classify_anchor_pretrimmed_fast(t_open, t, may_have_sub) {
            self.retain
                .handle_anchor_line(kind, line_no, 0, text.to_owned());
            return;
        }
        if self.retain.has_post_context() {
            let keep = anomaly || !is_noise_line_trimmed(t);
            self.retain.consume_post_context(line_no, 0, text, keep);
        }
        if anomaly {
            self.retain.record_unexplained(line_no, 0, text);
        } else if is_green_signal_trimmed(t) {
            self.retain.record_green(line_no, 0, text);
        } else if is_noise_line_trimmed(t) {
            self.retain.completed_clean = false;
        } else {
            self.retain.record_unexplained(line_no, 0, text);
        }
    }

    fn append_line_bytes(&mut self, mut bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if !self.cur_line_overflow {
            let room = MAX_RAW_LINE_BYTES.saturating_sub(self.line_buf.len());
            if bytes.len() <= room {
                self.line_buf.extend_from_slice(bytes);
                return;
            }
            self.line_buf.extend_from_slice(&bytes[..room]);
            bytes = &bytes[room..];
            self.cur_line_overflow = true;
            self.line_capped = true;
            self.overflow_head_trim = self.overflow.start_from_line_buf(&self.line_buf);
        }
        self.overflow.feed(bytes);
    }

    fn flush_line(&mut self) {
        self.input_lines += 1;
        let line_no = self.input_lines;
        let had_overflow = self.cur_line_overflow;
        self.cur_line_overflow = false;
        let head_trim = std::mem::take(&mut self.overflow_head_trim);
        let overflow_finish = had_overflow.then(|| self.overflow.finish());

        if self.line_buf.is_empty() && !had_overflow {
            self.retain.handle_blank_line(line_no, 0);
            return;
        }

        let cargo_res = if !had_overflow {
            self.cargo.feed_raw_line(line_no, &self.line_buf)
        } else if self
            .line_buf
            .iter()
            .find(|b| !matches!(b, b' ' | b'\t' | b'\r'))
            == Some(&b'{')
        {
            self.cargo.feed_raw_line(line_no, b"{")
        } else {
            CargoLineResult::PlainText
        };

        let cleaned = {
            let head = &self.line_buf[..self.line_buf.len().saturating_sub(head_trim)];
            let raw = String::from_utf8_lossy(head);
            clean_line_segments_bounded(&raw, !had_overflow || head.ends_with(b"\r"))
        };
        self.line_buf.clear();
        self.absorb_clean(&cleaned);

        let base_seg_idx = cleaned.segments.len();
        if !self.handle_cargo_result(line_no, cargo_res, &cleaned.segments) {
            for (seg_idx, seg) in cleaned.segments.into_iter().enumerate() {
                self.process_plain_segment(line_no, seg_idx, seg, true);
            }
        }
        if let Some(done) = overflow_finish {
            self.process_overflow_segments(line_no, base_seg_idx, done);
        }
    }

    fn absorb_clean(&mut self, cleaned: &CleanLines) {
        self.ansi_stripped |= cleaned.had_ansi;
        self.malformed_escape |= cleaned.malformed_escape;
        self.stripped_control |= cleaned.stripped_control;
        self.retain.cr_segments_clipped |= cleaned.cr_segments_clipped;
    }

    fn process_overflow_segments(
        &mut self,
        line_no: usize,
        mut seg_idx: usize,
        done: OverflowFinish,
    ) {
        self.ansi_stripped |= done.had_ansi;
        self.malformed_escape |= done.malformed_escape;
        self.stripped_control |= done.stripped_control;
        if !done.anchors.is_empty() {
            for HarvestedAnchor { kind, text } in done.anchors {
                if !text.trim().is_empty() {
                    self.non_ws_lines += 1;
                    self.retain.handle_anchor_line(kind, line_no, seg_idx, text);
                    seg_idx += 1;
                }
            }
            return;
        }
        if !done.tail.is_empty() {
            let lossy = String::from_utf8_lossy(&done.tail);
            let cleaned = clean_line_segments(&lossy);
            self.absorb_clean(&cleaned);
            for mut seg in cleaned.segments {
                let (capped, clipped) = truncate_utf8(&seg.text, 512);
                if !capped.trim().is_empty() {
                    seg.text = capped.to_owned();
                    seg.is_complete = !clipped;
                    self.process_plain_segment(line_no, seg_idx, seg, false);
                    seg_idx += 1;
                }
            }
        }
    }

    fn handle_cargo_result(
        &mut self,
        line_no: usize,
        res: CargoLineResult,
        segments: &[CleanSegment],
    ) -> bool {
        match res {
            CargoLineResult::PlainText => false,
            CargoLineResult::BenignJson => {
                self.non_ws_lines += 1;
                true
            }
            CargoLineResult::FailureJson {
                rendered_lines,
                anchor_text,
                priority,
            } => {
                self.non_ws_lines += 1;
                self.retain
                    .record_failure_json(line_no, rendered_lines, &anchor_text, priority);
                true
            }
            CargoLineResult::UnknownOrMalformedJson => {
                self.non_ws_lines += 1;
                let text = segments.first().map(|s| s.text.clone()).unwrap_or_default();
                self.retain.record_malformed_json(line_no, text);
                true
            }
        }
    }

    fn process_plain_segment(
        &mut self,
        line_no: usize,
        seg_idx: usize,
        seg: CleanSegment,
        allow_anchor: bool,
    ) {
        if seg.text.trim().is_empty() {
            self.retain.handle_blank_line(line_no, seg_idx);
            return;
        }
        self.non_ws_lines += 1;
        if allow_anchor && let Some(kind) = classify_anchor_bounded(&seg.text, seg.is_complete) {
            self.retain
                .handle_anchor_line(kind, line_no, seg_idx, seg.text);
            return;
        }
        let anomaly = seg.stripped_control || seg.malformed_escape;
        if self.retain.has_post_context() {
            let keep = anomaly || !seg.is_complete || !is_noise_line(&seg.text);
            self.retain
                .consume_post_context(line_no, seg_idx, &seg.text, keep);
        }
        if anomaly || !seg.is_complete {
            self.retain.record_unexplained(line_no, seg_idx, &seg.text);
        } else if is_green_signal(&seg.text) {
            self.retain.record_green(line_no, seg_idx, &seg.text);
        } else if is_noise_line(&seg.text) {
            self.retain.completed_clean = false;
        } else {
            self.retain.record_unexplained(line_no, seg_idx, &seg.text);
        }
    }

    pub(crate) fn into_output(mut self) -> ScanOutput {
        if !self.line_buf.is_empty() || self.cur_line_overflow {
            self.flush_line();
        }
        let input_truncated = self.stream_capped || self.line_capped;
        let out = self.retain.into_output();
        ScanOutput {
            input_lines: self.input_lines,
            input_bytes: self.input_bytes,
            non_ws_lines: self.non_ws_lines,
            stream_capped: self.stream_capped,
            line_capped: self.line_capped,
            retained_line_clipped: out.retained_line_clipped,
            cr_segments_clipped: out.cr_segments_clipped,
            plain_field_clipped: out.plain_field_clipped,
            ansi_stripped: self.ansi_stripped,
            malformed_escape: self.malformed_escape,
            stripped_control: self.stripped_control,
            completed_clean: out.completed_clean,
            unexplained_lines: out.unexplained_lines,
            input_sha256: self.sha.finish_hex(),
            cargo_final: self.cargo.finalize(
                input_truncated,
                self.malformed_escape,
                self.stripped_control,
                out.cr_segments_clipped,
            ),
            plain_hints: out.plain_hints,
            anchors: out.anchors,
            retained: out.retained,
            green_tail: out.green_tail,
            unknown_tail: out.unknown_tail,
        }
    }
}
