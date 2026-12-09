//! Bounded failure-anchor and context-window retention state for [`super::scanner::Scanner`].

use super::{
    Anchor, FailureHints, HARD_MAX_SLICE_LINES, RetainedLine,
    envelope::{clip_anchor_text, clip_retained_line, push_ring, push_ring_clipped_str},
    hints::HintExtractor,
};
use std::collections::VecDeque;

const MAX_REPORTED_ANCHORS: usize = 16;
const MAX_ANCHOR_TEXT_BYTES: usize = 200;
const MAX_RETAINED_HEAD: usize = 400;
const MAX_RETAINED_TAIL: usize = 120;
const CONTEXT_BEFORE: usize = 4;
const CONTEXT_AFTER: usize = 14;

pub(crate) struct RetainedOutput {
    pub retained_line_clipped: bool,
    pub cr_segments_clipped: bool,
    pub plain_field_clipped: bool,
    pub completed_clean: bool,
    pub unexplained_lines: usize,
    pub plain_hints: FailureHints,
    pub anchors: Vec<Anchor>,
    pub retained: (Vec<RetainedLine>, bool),
    pub green_tail: Vec<RetainedLine>,
    pub unknown_tail: Vec<RetainedLine>,
}

#[derive(Default)]
pub(crate) struct RetainState {
    pub retained_line_clipped: bool,
    pub cr_segments_clipped: bool,
    pub completed_clean: bool,
    unexplained_lines: usize,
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
}

impl RetainState {
    pub(crate) fn new() -> Self {
        Self {
            pre_context: VecDeque::with_capacity(CONTEXT_BEFORE + 1),
            green_tail: VecDeque::with_capacity(4),
            unknown_tail: VecDeque::with_capacity(HARD_MAX_SLICE_LINES + 1),
            ..Self::default()
        }
    }

    pub(crate) fn handle_blank_line(&mut self, line_no: usize, seg_idx: usize) {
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

    pub(crate) fn consume_post_context(
        &mut self,
        line_no: usize,
        seg_idx: usize,
        text: &str,
        keep: bool,
    ) {
        if self.post_context_left > 0 {
            self.post_context_left -= 1;
            self.hints.feed_line(text);
            if keep {
                let capped = self.cap_retained(text.to_owned());
                self.push_retained(RetainedLine::plain(line_no, seg_idx, capped));
            }
        }
    }

    pub(crate) fn has_post_context(&self) -> bool {
        self.post_context_left > 0
    }

    pub(crate) fn handle_anchor_line(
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

    pub(crate) fn record_failure_json(
        &mut self,
        line_no: usize,
        rendered_lines: Vec<String>,
        anchor_text: &str,
        priority: u8,
    ) {
        self.completed_clean = false;
        self.push_anchor("cargo_json_error", line_no, anchor_text);
        for (i, rline) in rendered_lines.into_iter().enumerate() {
            let capped = self.cap_retained(rline);
            self.push_retained(RetainedLine {
                line_no,
                seg_idx: i,
                text: capped,
                priority: if i == 0 { priority } else { 0 },
            });
        }
    }

    pub(crate) fn record_malformed_json(&mut self, line_no: usize, raw_text: String) {
        self.completed_clean = false;
        self.unexplained_lines += 1;
        let text = self.cap_retained(raw_text);
        let item = RetainedLine {
            line_no,
            seg_idx: 0,
            text,
            priority: 2,
        };
        self.push_retained(item.clone());
        push_ring(&mut self.unknown_tail, item.clone(), HARD_MAX_SLICE_LINES);
        push_ring(&mut self.pre_context, item, CONTEXT_BEFORE);
    }

    pub(crate) fn record_green(&mut self, line_no: usize, seg_idx: usize, text: &str) {
        self.completed_clean = true;
        let (_, clipped) = push_ring_clipped_str(&mut self.green_tail, 3, line_no, seg_idx, text);
        self.retained_line_clipped |= clipped;
        let _ = push_ring_clipped_str(
            &mut self.unknown_tail,
            HARD_MAX_SLICE_LINES,
            line_no,
            seg_idx,
            text,
        );
    }

    pub(crate) fn record_unexplained(&mut self, line_no: usize, seg_idx: usize, text: &str) {
        self.completed_clean = false;
        self.unexplained_lines += 1;
        let (_, clipped) = push_ring_clipped_str(
            &mut self.unknown_tail,
            HARD_MAX_SLICE_LINES,
            line_no,
            seg_idx,
            text,
        );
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

    pub(crate) fn into_output(self) -> RetainedOutput {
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
        RetainedOutput {
            retained_line_clipped: self.retained_line_clipped,
            cr_segments_clipped: self.cr_segments_clipped,
            plain_field_clipped,
            completed_clean: self.completed_clean,
            unexplained_lines: self.unexplained_lines,
            plain_hints,
            anchors: self.anchors,
            retained: (retained_lines, overflowed),
            green_tail: self.green_tail.into_iter().collect(),
            unknown_tail: self.unknown_tail.into_iter().collect(),
        }
    }
}
