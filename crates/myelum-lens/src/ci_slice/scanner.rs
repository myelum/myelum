//! Bounded-memory incremental line scanner with boundary-overlap overflow scanning.

use super::{
    Anchor, HARD_MAX_SLICE_LINES, RetainedLine, ScanOutput,
    ansi::{
        CleanLines, CleanSegment, clean_ascii_esc_only_into, clean_ascii_fast_borrowed,
        clean_line_segments, clean_line_segments_bounded, scan_chunk_flags, strip_gha_timestamp,
    },
    cargo_json::{CargoJsonTracker, CargoLineResult},
    check_deadline,
    detect::{chunk_has_anchor_substring, classify_anchor_bounded, classify_anchor_bounded_fast},
    envelope::{
        clip_anchor_text, clip_retained_line, push_ring, push_ring_clipped_str, truncate_utf8,
    },
    green::is_green_signal,
    hints::HintExtractor,
    noise::is_noise_line,
    overflow::{HarvestedAnchor, OverflowFinish, OverflowTracker},
};
use myelum_core::Sha256;
use std::{collections::VecDeque, io, time::Instant};

const MAX_RAW_LINE_BYTES: usize = 16 * 1024;
const MAX_REPORTED_ANCHORS: usize = 16;
const MAX_ANCHOR_TEXT_BYTES: usize = 200;
const MAX_RETAINED_HEAD: usize = 400;
const MAX_RETAINED_TAIL: usize = 120;
const CONTEXT_BEFORE: usize = 4;
const CONTEXT_AFTER: usize = 14;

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
    retained_line_clipped: bool,
    cr_segments_clipped: bool,
    ansi_stripped: bool,
    malformed_escape: bool,
    stripped_control: bool,
    cargo: CargoJsonTracker,
    hints: HintExtractor,
    anchors: Vec<Anchor>,
    pre_context: VecDeque<RetainedLine>,
    retained_head: Vec<RetainedLine>,
    retained_tail: VecDeque<RetainedLine>,
    retained_dropped: usize,
    last_retained_pos: (usize, usize),
    post_context_left: usize,
    green_tail: VecDeque<RetainedLine>,
    unknown_tail: VecDeque<RetainedLine>,
    completed_clean: bool,
    unexplained_lines: usize,
}

impl Scanner {
    pub(crate) fn new(max_stream_bytes: usize) -> Self {
        Self {
            max_stream_bytes,
            line_buf: Vec::with_capacity(512),
            pre_context: VecDeque::with_capacity(CONTEXT_BEFORE + 1),
            green_tail: VecDeque::with_capacity(4),
            unknown_tail: VecDeque::with_capacity(HARD_MAX_SLICE_LINES + 1),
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
                self.process_fast_plain_str(line_no, text, malformed, may_have_sub);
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
        if line_str.is_empty() {
            self.handle_blank_line(line_no, 0);
            return;
        }
        let cargo_res = self.cargo.feed_raw_line(line_no, line_str.as_bytes());
        let text = strip_gha_timestamp(line_str);
        self.dispatch_single_ascii_line(line_no, cargo_res, text, false, may_have_sub);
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
            self.handle_blank_line(line_no, 0);
            return;
        }
        let cargo_res = self.cargo.feed_raw_line(line_no, raw);
        if let Some(text) = clean_ascii_fast_borrowed(raw) {
            self.dispatch_single_ascii_line(line_no, cargo_res, text, false, may_have_sub);
            return;
        }
        let raw_lossy = String::from_utf8_lossy(raw);
        let cleaned = clean_line_segments_bounded(&raw_lossy, true);
        self.absorb_clean(&cleaned);
        if !self.handle_cargo_result(line_no, cargo_res, &cleaned.segments) {
            for (seg_idx, seg) in cleaned.segments.into_iter().enumerate() {
                self.process_plain_segment(line_no, seg_idx, seg, true);
            }
        }
    }

    fn process_fast_plain_str(
        &mut self,
        line_no: usize,
        text: &str,
        anomaly: bool,
        may_have_sub: bool,
    ) {
        if text.trim().is_empty() {
            self.handle_blank_line(line_no, 0);
            return;
        }
        self.non_ws_lines += 1;
        if let Some(kind) = classify_anchor_bounded_fast(text, true, may_have_sub) {
            self.handle_anchor_line(kind, line_no, 0, text.to_owned());
            return;
        }
        if self.post_context_left > 0 {
            self.post_context_left -= 1;
            self.hints.feed_line(text);
            if anomaly || !is_noise_line(text) {
                let capped = self.cap_retained(text.to_owned());
                self.push_retained(RetainedLine::plain(line_no, 0, capped));
            }
        }
        if anomaly {
            self.record_unexplained_str(line_no, 0, text);
        } else {
            self.classify_non_anchor_str(line_no, 0, text);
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
            self.handle_blank_line(line_no, 0);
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
        self.cr_segments_clipped |= cleaned.cr_segments_clipped;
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
                    self.handle_anchor_line(kind, line_no, seg_idx, text);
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

    fn handle_blank_line(&mut self, line_no: usize, seg_idx: usize) {
        if self.post_context_left > 0 {
            self.post_context_left -= 1;
            if self
                .retained_head
                .last()
                .is_some_and(|l| !l.text.is_empty())
            {
                self.push_retained(RetainedLine::plain(line_no, seg_idx, String::new()));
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
                self.completed_clean = false;
                self.push_anchor("cargo_json_error", line_no, &anchor_text);
                for (i, rline) in rendered_lines.into_iter().enumerate() {
                    let capped = self.cap_retained(rline);
                    self.push_retained(RetainedLine {
                        line_no,
                        seg_idx: i,
                        text: capped,
                        priority: if i == 0 { priority } else { 0 },
                    });
                }
                true
            }
            CargoLineResult::UnknownOrMalformedJson => {
                self.non_ws_lines += 1;
                self.completed_clean = false;
                self.unexplained_lines += 1;
                let text =
                    self.cap_retained(segments.first().map(|s| s.text.clone()).unwrap_or_default());
                let item = RetainedLine {
                    line_no,
                    seg_idx: 0,
                    text,
                    priority: 2,
                };
                self.push_retained(item.clone());
                push_ring(&mut self.unknown_tail, item.clone(), HARD_MAX_SLICE_LINES);
                push_ring(&mut self.pre_context, item, CONTEXT_BEFORE);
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
            self.handle_blank_line(line_no, seg_idx);
            return;
        }
        self.non_ws_lines += 1;
        if allow_anchor && let Some(kind) = classify_anchor_bounded(&seg.text, seg.is_complete) {
            self.handle_anchor_line(kind, line_no, seg_idx, seg.text);
            return;
        }
        let anomaly = seg.stripped_control || seg.malformed_escape;
        if self.post_context_left > 0 {
            self.post_context_left -= 1;
            self.hints.feed_line(&seg.text);
            if anomaly || !seg.is_complete || !is_noise_line(&seg.text) {
                let capped = self.cap_retained(seg.text.clone());
                self.push_retained(RetainedLine::plain(line_no, seg_idx, capped));
            }
        }
        if anomaly || !seg.is_complete {
            self.record_unexplained_str(line_no, seg_idx, &seg.text);
        } else {
            self.classify_non_anchor_str(line_no, seg_idx, &seg.text);
        }
    }

    fn handle_anchor_line(
        &mut self,
        kind: &'static str,
        line_no: usize,
        seg_idx: usize,
        text: String,
    ) {
        self.completed_clean = false;
        self.push_anchor(kind, line_no, text.trim());
        let pending: Vec<RetainedLine> = self.pre_context.drain(..).collect();
        for prev in pending {
            if (prev.line_no, prev.seg_idx) > self.last_retained_pos {
                self.hints.feed_line(&prev.text);
                self.push_retained(prev);
            }
        }
        self.hints.feed_line(&text);
        let capped = self.cap_retained(text);
        self.push_retained(RetainedLine {
            line_no,
            seg_idx,
            text: capped,
            priority: 3,
        });
        self.post_context_left = CONTEXT_AFTER;
    }

    /// Classify the FULL bounded line BEFORE shortening it to 1 KiB for retention.
    /// Plain-text warnings and warning continuations contain unvalidated text and always
    /// go to `record_unexplained_str` so they never resolve `clean` (`stage0_resolved: true`).
    fn classify_non_anchor_str(&mut self, line_no: usize, seg_idx: usize, text: &str) {
        if is_green_signal(text) {
            self.completed_clean = true;
            let (_, clipped) =
                push_ring_clipped_str(&mut self.green_tail, 3, line_no, seg_idx, text);
            self.retained_line_clipped |= clipped;
            let _ = push_ring_clipped_str(
                &mut self.unknown_tail,
                HARD_MAX_SLICE_LINES,
                line_no,
                seg_idx,
                text,
            );
        } else if is_noise_line(text) {
            self.completed_clean = false;
        } else {
            self.record_unexplained_str(line_no, seg_idx, text);
        }
    }

    fn record_unexplained_str(&mut self, line_no: usize, seg_idx: usize, text: &str) {
        self.completed_clean = false;
        self.unexplained_lines += 1;
        let clipped = push_ring_clipped_str(
            &mut self.unknown_tail,
            HARD_MAX_SLICE_LINES,
            line_no,
            seg_idx,
            text,
        )
        .1;
        self.retained_line_clipped |= clipped;
        let (evicted, _) = push_ring_clipped_str(
            &mut self.pre_context,
            CONTEXT_BEFORE,
            line_no,
            seg_idx,
            text,
        );
        if let Some((ev_line, ev_seg)) = evicted
            && ev_line == line_no
            && (ev_line, ev_seg) > self.last_retained_pos
        {
            self.cr_segments_clipped = true;
        }
    }

    fn cap_retained(&mut self, text: String) -> String {
        let (out, clipped) = clip_retained_line(text);
        self.retained_line_clipped |= clipped;
        out
    }

    fn push_anchor(&mut self, kind: &'static str, line: usize, text: &str) {
        if self.anchors.len() < MAX_REPORTED_ANCHORS {
            let (snippet, _) = clip_anchor_text(text, MAX_ANCHOR_TEXT_BYTES);
            self.anchors.push(Anchor {
                kind,
                line,
                text: snippet,
            });
        }
    }

    fn push_retained(&mut self, item: RetainedLine) {
        let gap = (self.last_retained_pos.0 > 0 && item.line_no > self.last_retained_pos.0 + 1)
            .then(|| item.line_no - self.last_retained_pos.0 - 1);
        if self.retained_head.len() < MAX_RETAINED_HEAD {
            if item.line_no > 0 {
                self.last_retained_pos = (item.line_no, item.seg_idx);
            }
            if let Some(skipped) = gap {
                self.retained_head.push(RetainedLine::marker(format!(
                    "... [{skipped} lines omitted] ..."
                )));
            }
            self.retained_head.push(item);
        } else {
            if self.retained_tail.len() >= MAX_RETAINED_TAIL
                && let Some((min_idx, min_prio)) = self
                    .retained_tail
                    .iter()
                    .enumerate()
                    .min_by_key(|&(idx, l)| (l.priority, idx))
                    .map(|(idx, l)| (idx, l.priority))
            {
                if item.priority < min_prio {
                    self.retained_dropped += 1;
                    return;
                }
                self.retained_tail.remove(min_idx);
                self.retained_dropped += 1;
            }
            if item.line_no > 0 {
                self.last_retained_pos = (item.line_no, item.seg_idx);
            }
            self.retained_tail.push_back(item);
        }
    }

    pub(crate) fn into_output(mut self) -> ScanOutput {
        if !self.line_buf.is_empty() || self.cur_line_overflow {
            self.flush_line();
        }
        let input_truncated = self.stream_capped || self.line_capped;
        let overflowed = !self.retained_tail.is_empty();
        let mut retained_lines = self.retained_head;
        if self.retained_dropped > 0 {
            retained_lines.push(RetainedLine::marker(format!(
                "... [{} lines omitted] ...",
                self.retained_dropped
            )));
        }
        retained_lines.extend(self.retained_tail);
        let (plain_hints, plain_field_clipped) = self.hints.finish();
        ScanOutput {
            input_lines: self.input_lines,
            input_bytes: self.input_bytes,
            non_ws_lines: self.non_ws_lines,
            stream_capped: self.stream_capped,
            line_capped: self.line_capped,
            retained_line_clipped: self.retained_line_clipped,
            cr_segments_clipped: self.cr_segments_clipped,
            plain_field_clipped,
            ansi_stripped: self.ansi_stripped,
            malformed_escape: self.malformed_escape,
            stripped_control: self.stripped_control,
            completed_clean: self.completed_clean,
            unexplained_lines: self.unexplained_lines,
            input_sha256: self.sha.finish_hex(),
            cargo_final: self.cargo.finalize(
                input_truncated,
                self.malformed_escape,
                self.stripped_control,
                self.cr_segments_clipped,
            ),
            plain_hints,
            anchors: self.anchors,
            retained: (retained_lines, overflowed),
            green_tail: self.green_tail.into_iter().collect(),
            unknown_tail: self.unknown_tail.into_iter().collect(),
        }
    }
}
