//! Bounded Rust/diff hunk overlap ring, recent-line lookahead buffer, and diff header helpers.

use std::borrow::Cow;
use std::collections::VecDeque;

use crate::guard_lexer::RustLexState;
use crate::hooks::edit_git_lookahead::{
    MAX_PREFIX_CTX_LINES, PendingLookahead, RustLookaheadQueue, format_lookahead_chunk,
    mask_fs_read_in_line, mask_git_cmd_in_line, summarize_normal_rust_line,
};

const MAX_GIT_OVERLAP_BYTES: usize = 128 * 1024;
const GIT_HUNK_OVERLAP_LINES: usize = 40;
/// Covers 12-line backward context + trigger + up to 34 intervening lines (max window 35).
const RECENT_RUST_RING_CAP: usize = 48;

struct RecentRustLine {
    line_no: usize,
    summary: String,
    is_added_prod: bool,
    forward_window: usize,
    has_git_cmd: bool,
    has_fs_read: bool,
    queued: bool,
}

#[derive(Default)]
pub(crate) struct DeferredBodyMasks {
    pub(crate) git_lines: Vec<usize>,
    pub(crate) fs_lines: Vec<usize>,
}

/// Bounded trailing postimage overlap ring + compact recent Rust summary ring for cross-split context.
#[derive(Default)]
pub(crate) struct HunkOverlapWindow {
    ctx: VecDeque<(String, RustLexState)>,
    bytes: usize,
    recent_lines: VecDeque<RecentRustLine>,
}

impl HunkOverlapWindow {
    pub(crate) fn clear(&mut self) {
        self.ctx.clear();
        self.bytes = 0;
        self.recent_lines.clear();
    }

    pub(crate) fn clear_ctx_only(&mut self) {
        self.ctx.clear();
        self.bytes = 0;
    }

    pub(crate) fn len(&self) -> usize {
        self.ctx.len()
    }

    pub(crate) fn first_rust_state(&self) -> Option<RustLexState> {
        self.ctx.front().map(|(_, st)| *st)
    }

    pub(crate) fn last_recent_summary(&self) -> &str {
        self.recent_lines
            .back()
            .map_or("", |entry| entry.summary.as_str())
    }

    pub(crate) fn recent_prefix(&self) -> Vec<String> {
        let start = self.recent_lines.len().saturating_sub(MAX_PREFIX_CTX_LINES);
        self.recent_lines
            .range(start..)
            .map(|entry| entry.summary.clone())
            .collect()
    }

    pub(crate) fn write_as_context(&self, body: &mut String) -> usize {
        for (line, _) in &self.ctx {
            body.push(' ');
            body.push_str(line);
            body.push('\n');
        }
        self.ctx.len()
    }

    pub(crate) fn record_non_rust(&mut self, content: &str, before: RustLexState) {
        self.push_ctx_entry(content, before);
    }

    pub(crate) fn record_rust_normal(
        &mut self,
        line_no: usize,
        content: &str,
        code: &str,
        before: RustLexState,
        is_added_prod: bool,
    ) {
        let ns = summarize_normal_rust_line(content, code);
        self.push_recent(RecentRustLine {
            line_no,
            summary: ns.summary,
            is_added_prod,
            forward_window: ns.forward_window,
            has_git_cmd: ns.has_git_cmd,
            has_fs_read: ns.has_fs_read,
            queued: false,
        });
        self.push_ctx_entry(content, before);
    }

    pub(crate) fn record_rust_split(
        &mut self,
        line_no: usize,
        summary: &str,
        start_state: RustLexState,
        end_state: RustLexState,
    ) {
        self.push_recent(RecentRustLine {
            line_no,
            summary: summary.to_owned(),
            is_added_prod: false,
            forward_window: 0,
            has_git_cmd: false,
            has_fs_read: false,
            queued: true,
        });
        if start_state != end_state {
            self.clear_ctx_only();
        }
        let clean_end = !end_state.in_str
            && end_state.block_depth == 0
            && end_state.raw_hashes.is_none()
            && !end_state.cfg_pending;
        if clean_end {
            self.push_ctx_entry(summary, end_state);
        } else if start_state == end_state {
            self.push_ctx_entry("", start_state);
        }
    }

    /// Queue any recent normal Rust triggers whose forward lookahead window extends into/past
    /// the incoming split line, retaining all intervening summaries and backward context.
    pub(crate) fn queue_recent_triggers(
        &mut self,
        queue: &mut RustLookaheadQueue,
    ) -> DeferredBodyMasks {
        let mut masks = DeferredBodyMasks::default();
        let total = self.recent_lines.len();
        for i in 0..total {
            let Some((lno, win, has_git, has_fs, summary)) = self.pending_trigger_at(i, total)
            else {
                continue;
            };
            let intervening = total - 1 - i;
            let prefix_start = i.saturating_sub(MAX_PREFIX_CTX_LINES);
            let prefix_ctx = self
                .recent_lines
                .range(prefix_start..i)
                .map(|r| r.summary.clone())
                .collect();
            let following = self
                .recent_lines
                .range((i + 1)..)
                .map(|r| r.summary.clone())
                .collect();
            queue.push(PendingLookahead {
                line_no: lno,
                summary_line: summary,
                prefix_ctx,
                following,
                remaining: win - intervening,
            });
            self.recent_lines[i].queued = true;
            if has_git {
                masks.git_lines.push(lno);
            }
            if has_fs {
                masks.fs_lines.push(lno);
            }
        }
        masks
    }

    fn pending_trigger_at(
        &self,
        i: usize,
        total: usize,
    ) -> Option<(usize, usize, bool, bool, String)> {
        let entry = &self.recent_lines[i];
        let intervening = total - 1 - i;
        if !entry.is_added_prod
            || entry.queued
            || entry.forward_window == 0
            || intervening >= entry.forward_window
        {
            return None;
        }
        Some((
            entry.line_no,
            entry.forward_window,
            entry.has_git_cmd && intervening < 35,
            entry.has_fs_read && intervening < 1,
            entry.summary.clone(),
        ))
    }

    fn push_recent(&mut self, entry: RecentRustLine) {
        if self.recent_lines.len() >= RECENT_RUST_RING_CAP {
            let _ = self.recent_lines.pop_front();
        }
        self.recent_lines.push_back(entry);
    }

    fn push_ctx_entry(&mut self, content: &str, before: RustLexState) {
        if content.len() > MAX_GIT_OVERLAP_BYTES {
            self.clear_ctx_only();
            return;
        }
        while self.ctx.len() >= GIT_HUNK_OVERLAP_LINES
            || self.bytes.saturating_add(content.len()) > MAX_GIT_OVERLAP_BYTES
        {
            let Some((dropped, _)) = self.ctx.pop_front() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(dropped.len());
        }
        self.bytes += content.len();
        self.ctx.push_back((content.to_owned(), before));
    }
}

/// Mask deferred `Command::new("git")` and `fs::read*` triggers on queued added lines in `body`
/// before flushing ahead of a split line, preventing premature false positives while preserving
/// all other rules (including `core_purity_breach`).
pub(crate) fn mask_deferred_body_lines(
    body: &mut String,
    new_start: usize,
    masks: &DeferredBodyMasks,
) {
    if body.is_empty() || (masks.git_lines.is_empty() && masks.fs_lines.is_empty()) {
        return;
    }
    let mut out = String::with_capacity(body.len() + 32);
    let mut lno = new_start;
    for raw in body.split_inclusive('\n') {
        let first = raw.as_bytes().first().copied();
        let cur_lno = lno;
        if matches!(first, Some(b' ' | b'+')) {
            lno += 1;
        }
        if first == Some(b'+') {
            let mut line = Cow::Borrowed(raw);
            if masks.git_lines.contains(&cur_lno) {
                line = mask_git_cmd_in_line(line);
            }
            if masks.fs_lines.contains(&cur_lno) {
                line = mask_fs_read_in_line(line);
            }
            out.push_str(line.as_ref());
        } else {
            out.push_str(raw);
        }
    }
    *body = out;
}

pub(crate) fn parse_hunk_starts(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let (old_part, after_old) = rest.split_once(" +")?;
    let new_part = after_old.split_once(" @@")?.0;
    let old_start = old_part.split(',').next()?.parse::<usize>().ok()?;
    let new_start = new_part.split(',').next()?.parse::<usize>().ok()?;
    Some((old_start, new_start))
}

#[derive(Default)]
pub(crate) struct DiffHeaders {
    pub(crate) diff: String,
    pub(crate) minus: String,
    pub(crate) plus: String,
}

impl DiffHeaders {
    pub(crate) fn block(&self) -> String {
        let mut dst = String::with_capacity(192);
        for hdr in [&self.diff, &self.minus, &self.plus] {
            if !hdr.is_empty() {
                dst.push_str(hdr);
                dst.push('\n');
            }
        }
        dst
    }

    pub(crate) fn format_hunk(
        &self,
        os: usize,
        oc: usize,
        ns: usize,
        nc: usize,
        body: &str,
    ) -> String {
        let mut chunk = self.block();
        chunk.push_str(&format!(
            "@@ -{},{} +{},{} @@\n{body}",
            os.max(1),
            oc,
            ns.max(1),
            nc
        ));
        chunk
    }

    pub(crate) fn emit_lookaheads<T>(
        &self,
        entries: &[PendingLookahead],
        emit: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
    ) -> Option<T> {
        if entries.is_empty() || self.plus.is_empty() {
            return None;
        }
        let headers = self.block();
        for entry in entries {
            let chunk = format_lookahead_chunk(&headers, entry);
            if let Some(hit) = emit(&chunk, Some(RustLexState::default())) {
                return Some(hit);
            }
        }
        None
    }
}
