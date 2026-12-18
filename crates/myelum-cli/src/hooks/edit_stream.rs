//! Zero-copy line diff synthesis and bounded streaming diff orchestration for write/append tools.

use std::collections::HashMap;
use std::path::Path;

use crate::guard_lexer::RustLexState;
use crate::hooks::edit_align::align_large_regions;
use crate::hooks::edit_git::{
    AppendPreimage, MAX_OVERWRITE_PREIMAGE_BYTES, PreimageRead, read_append_preimage_bounded,
    read_preimage_bounded,
};
use crate::hooks::edit_patience::{
    build_diff_from_slices, build_rust_diff_from_slices, count_lines, count_raw_slice_lines,
    iter_lines, iter_raw_slice, last_n_lines, split_raw_slice, strip_one_final_eol,
    trim_common_prefix_suffix_with_context,
};
use crate::hooks::edit_stream_chunks::{
    STREAM_OVERLAP_LINES, StreamLead, collect_old_trigger_counts, emit_chunk_diff,
    stream_added_slice, stream_removed_slice,
};

/// Maximum combined preimage + postimage line count synthesized as a single in-memory diff.
/// Larger line counts are aligned via rolling-hash block anchors and screened in bounded chunks.
pub(crate) const MAX_SINGLE_DIFF_LINES: usize = 100_000;
const APPEND_TAIL_CONTEXT_LINES: usize = 40;

pub(crate) enum WriteDiffVisit<T> {
    Done(Option<T>),
    Malformed(&'static str),
}

#[derive(Clone)]
struct RustLineCursor<'a> {
    rem: Option<&'a str>,
    line_no: usize,
    state: RustLexState,
}

impl<'a> RustLineCursor<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            rem: strip_one_final_eol(text),
            line_no: 1,
            state: RustLexState::default(),
        }
    }

    fn advance_to(&mut self, target_line: usize) -> RustLexState {
        while self.line_no < target_line
            && let Some(s) = self.rem
        {
            let line = if let Some(pos) = s.find('\n') {
                self.rem = Some(&s[pos + 1..]);
                s[..pos].strip_suffix('\r').unwrap_or(&s[..pos])
            } else {
                self.rem = None;
                s.strip_suffix('\r').unwrap_or(s)
            };
            let _ = self.state.advance_line(line);
            self.line_no += 1;
        }
        self.state
    }
}

/// Read preimage safely and visit synthesized diffs for `write_file` / `write_to_file`.
pub(crate) fn visit_write_file_diffs<T>(
    is_append: bool,
    rel: &str,
    real_t: &Path,
    new_content: &str,
    mut on_diff: impl FnMut(&str, Option<RustLexState>) -> Option<T>,
) -> WriteDiffVisit<T> {
    if is_append {
        if new_content.is_empty() {
            return WriteDiffVisit::Done(None);
        }
        return match read_append_preimage_bounded(real_t, MAX_OVERWRITE_PREIMAGE_BYTES) {
            AppendPreimage::Missing => WriteDiffVisit::Done(visit_append_diffs(
                rel,
                "",
                "",
                new_content,
                false,
                &mut on_diff,
            )),
            AppendPreimage::Full(old_bytes) => {
                let old_text = String::from_utf8_lossy(&old_bytes);
                let (prefix, partial) = match old_text.rfind('\n') {
                    Some(pos) => (&old_text[..=pos], &old_text[pos + 1..]),
                    None => ("", old_text.as_ref()),
                };
                WriteDiffVisit::Done(visit_append_diffs(
                    rel,
                    prefix,
                    partial,
                    new_content,
                    true,
                    &mut on_diff,
                ))
            }
            AppendPreimage::TailOnly {
                prefix_tail,
                partial_line,
            } => {
                let prefix = String::from_utf8_lossy(&prefix_tail);
                let partial = String::from_utf8_lossy(&partial_line);
                WriteDiffVisit::Done(visit_append_diffs(
                    rel,
                    &prefix,
                    &partial,
                    new_content,
                    false,
                    &mut on_diff,
                ))
            }
            AppendPreimage::Oversized => WriteDiffVisit::Malformed(
                "existing file trailing line exceeds 2 MiB cap before append",
            ),
            AppendPreimage::Unreadable(reason) => WriteDiffVisit::Malformed(reason),
        };
    }

    match read_preimage_bounded(real_t, MAX_OVERWRITE_PREIMAGE_BYTES) {
        PreimageRead::Missing => {
            if new_content.is_empty() {
                return WriteDiffVisit::Done(None);
            }
            WriteDiffVisit::Done(visit_overwrite_diffs(rel, "", new_content, &mut on_diff))
        }
        PreimageRead::Present(old_bytes) => {
            if old_bytes == new_content.as_bytes() {
                return WriteDiffVisit::Done(None);
            }
            let old_text = String::from_utf8_lossy(&old_bytes);
            WriteDiffVisit::Done(visit_overwrite_diffs(
                rel,
                &old_text,
                new_content,
                &mut on_diff,
            ))
        }
        PreimageRead::Oversized => {
            WriteDiffVisit::Malformed("existing file exceeds 2 MiB preimage cap before overwrite")
        }
        PreimageRead::Unreadable(reason) => WriteDiffVisit::Malformed(reason),
    }
}

fn visit_overwrite_diffs<T>(
    rel: &str,
    old_text: &str,
    new_text: &str,
    on_diff: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
) -> Option<T> {
    if old_text == new_text {
        return None;
    }
    let old_cnt = count_lines(old_text);
    let new_cnt = count_lines(new_text);
    let is_rust = rel.ends_with(".rs");
    if old_cnt.saturating_add(new_cnt) <= MAX_SINGLE_DIFF_LINES {
        let old_l: Vec<&str> = iter_lines(old_text).collect();
        let new_l: Vec<&str> = iter_lines(new_text).collect();
        let diff = if is_rust {
            build_rust_diff_from_slices(
                rel,
                &old_l,
                &new_l,
                1,
                RustLexState::default(),
                RustLexState::default(),
            )
        } else {
            build_diff_from_slices(rel, &old_l, &new_l, 1)
        };
        return (!diff.is_empty()).then(|| on_diff(&diff, None)).flatten();
    }

    let trimmed = trim_common_prefix_suffix_with_context(old_text, new_text, STREAM_OVERLAP_LINES);
    if !trimmed.has_diff {
        return None;
    }
    let mut old_rust_cursor = is_rust.then(|| RustLineCursor::new(old_text));
    let mut new_rust_cursor = is_rust.then(|| RustLineCursor::new(new_text));
    let (old_mid, new_mid) = widen_rust_suffix_if_diverged(
        (trimmed.old_mid, trimmed.new_mid),
        trimmed.start_line,
        (old_cnt, new_cnt),
        (old_rust_cursor.as_mut(), new_rust_cursor.as_mut()),
    );
    let mid_old_cnt = old_mid.map_or(0, count_raw_slice_lines);
    let mid_new_cnt = new_mid.map_or(0, count_raw_slice_lines);

    if mid_old_cnt.saturating_add(mid_new_cnt) <= MAX_SINGLE_DIFF_LINES {
        let rst = new_rust_cursor
            .as_mut()
            .map(|c| c.advance_to(trimmed.start_line));
        let old_v = old_mid.map_or_else(Vec::new, split_raw_slice);
        let new_v = new_mid.map_or_else(Vec::new, split_raw_slice);
        let diff = match rst {
            Some(st) => {
                build_rust_diff_from_slices(rel, &old_v, &new_v, trimmed.start_line, st, st)
            }
            None => build_diff_from_slices(rel, &old_v, &new_v, trimmed.start_line),
        };
        return (!diff.is_empty()).then(|| on_diff(&diff, rst)).flatten();
    }

    if let (Some(om), Some(nm)) = (old_mid, new_mid) {
        return screen_aligned_gaps(
            rel,
            (om, nm),
            trimmed.start_line,
            (old_rust_cursor.as_mut(), new_rust_cursor.as_mut()),
            on_diff,
        );
    }

    let rst = new_rust_cursor
        .as_mut()
        .map(|c| c.advance_to(trimmed.start_line));
    screen_large_residual_gap(
        rel,
        (old_mid, new_mid),
        trimmed.start_line,
        (rst, rst),
        on_diff,
    )
}

fn widen_rust_suffix_if_diverged<'a>(
    mids: (Option<&'a str>, Option<&'a str>),
    start_line: usize,
    totals: (usize, usize),
    cursors: (
        Option<&mut RustLineCursor<'a>>,
        Option<&mut RustLineCursor<'a>>,
    ),
) -> (Option<&'a str>, Option<&'a str>) {
    let (Some(oc), Some(nc)) = cursors else {
        return mids;
    };
    let base_rst = nc.advance_to(start_line);
    let _ = oc.advance_to(start_line);
    let mid_old_cnt = mids.0.map_or(0, count_raw_slice_lines);
    let mid_new_cnt = mids.1.map_or(0, count_raw_slice_lines);
    let has_trimmed_suffix = start_line.saturating_sub(1) + mid_old_cnt < totals.0
        || start_line.saturating_sub(1) + mid_new_cnt < totals.1;
    if has_trimmed_suffix && rust_states_diverge(base_rst, mids.0, mids.1) {
        (oc.rem, nc.rem)
    } else {
        mids
    }
}

fn rust_states_diverge(base: RustLexState, old_mid: Option<&str>, new_mid: Option<&str>) -> bool {
    let mut o_st = base;
    if let Some(om) = old_mid {
        for ln in iter_raw_slice(om) {
            let _ = o_st.advance_line(ln);
        }
    }
    let mut n_st = base;
    if let Some(nm) = new_mid {
        for ln in iter_raw_slice(nm) {
            let _ = n_st.advance_line(ln);
        }
    }
    o_st != n_st
}

fn screen_aligned_gaps<T>(
    rel: &str,
    mids: (&str, &str),
    base_line: usize,
    mut cursors: (
        Option<&mut RustLineCursor<'_>>,
        Option<&mut RustLineCursor<'_>>,
    ),
    on_diff: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
) -> Option<T> {
    let (om, nm) = mids;
    if let Some(oc) = cursors.0.as_mut() {
        let _ = oc.advance_to(base_line);
    }
    if let Some(nc) = cursors.1.as_mut() {
        let _ = nc.advance_to(base_line);
    }
    let mut filter_old = cursors.0.as_ref().map(|c| (**c).clone());
    let mut filter_new = cursors.1.as_ref().map(|c| (**c).clone());
    let gaps = align_large_regions(om, nm, STREAM_OVERLAP_LINES, |o_off, n_off| {
        match (filter_old.as_mut(), filter_new.as_mut()) {
            (Some(oc), Some(nc)) => {
                oc.advance_to(base_line + o_off) == nc.advance_to(base_line + n_off)
            }
            _ => true,
        }
    });
    for gap in gaps {
        let go = gap.old_bytes.map(|(s, e)| &om[s..e]);
        let gn = gap.new_bytes.map(|(s, e)| &nm[s..e]);
        let old_start = base_line + gap.old_line_offset;
        let gap_start = base_line + gap.new_line_offset;
        let old_rst = cursors.0.as_mut().map(|c| c.advance_to(old_start));
        let new_rst = cursors.1.as_mut().map(|c| c.advance_to(gap_start));
        let go_cnt = go.map_or(0, count_raw_slice_lines);
        let gn_cnt = gn.map_or(0, count_raw_slice_lines);
        let hit = if go_cnt.saturating_add(gn_cnt) <= MAX_SINGLE_DIFF_LINES {
            let old_v = go.map_or_else(Vec::new, split_raw_slice);
            let new_v = gn.map_or_else(Vec::new, split_raw_slice);
            let diff = match (old_rst, new_rst) {
                (Some(orst), Some(nrst)) => {
                    build_rust_diff_from_slices(rel, &old_v, &new_v, gap_start, orst, nrst)
                }
                _ => build_diff_from_slices(rel, &old_v, &new_v, gap_start),
            };
            (!diff.is_empty())
                .then(|| on_diff(&diff, new_rst))
                .flatten()
        } else {
            screen_large_residual_gap(rel, (go, gn), gap_start, (old_rst, new_rst), on_diff)
        };
        if hit.is_some() {
            return hit;
        }
    }
    None
}

fn screen_large_residual_gap<T>(
    rel: &str,
    slices: (Option<&str>, Option<&str>),
    start_line: usize,
    rust_states: (Option<RustLexState>, Option<RustLexState>),
    on_diff: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
) -> Option<T> {
    let (old_raw, new_raw) = slices;
    let (old_rust_state, new_rust_state) = rust_states;
    if let Some(om) = old_raw
        && let Some(hit) = stream_removed_slice(rel, om, new_raw, start_line, on_diff)
    {
        return Some(hit);
    }
    let nm = new_raw?;
    let mut old_triggers = old_raw
        .map(|om| collect_old_trigger_counts(rel, om, old_rust_state))
        .unwrap_or_default();
    let lead = StreamLead {
        start_line,
        ctx: &[],
        removed: None,
        joined: None,
        rust_state: new_rust_state,
    };
    stream_added_slice(rel, nm, lead, &mut old_triggers, on_diff)
}

fn visit_append_diffs<T>(
    rel: &str,
    old_prefix: &str,
    old_partial: &str,
    new_text: &str,
    include_full_prefix: bool,
    on_diff: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
) -> Option<T> {
    if new_text.is_empty() {
        return None;
    }
    let prefix_lines = count_lines(old_prefix);
    let new_lines = count_lines(new_text);
    let (first_joined, rest_after_nl) = splice_append_boundary(old_partial, new_text);
    let removed = (!old_partial.is_empty()).then_some(old_partial);

    let want_full_ctx = include_full_prefix
        && rel.ends_with(".rs")
        && prefix_lines.saturating_add(new_lines) <= MAX_SINGLE_DIFF_LINES;
    if want_full_ctx {
        let ctx: Vec<&str> = iter_lines(old_prefix).collect();
        let rest_lines: Vec<(&str, bool)> = iter_lines(rest_after_nl).map(|l| (l, true)).collect();
        let lead = StreamLead {
            start_line: 1,
            ctx: &ctx,
            removed,
            joined: first_joined.as_deref(),
            rust_state: None,
        };
        return emit_chunk_diff(rel, &lead, &rest_lines, &[], on_diff);
    }

    let tail_ctx = last_n_lines(old_prefix, APPEND_TAIL_CONTEXT_LINES);
    let hunk_start = prefix_lines.saturating_sub(tail_ctx.len()) + 1;
    let rust_state = (include_full_prefix && rel.ends_with(".rs"))
        .then(|| RustLineCursor::new(old_prefix).advance_to(hunk_start));
    let lead = StreamLead {
        start_line: hunk_start,
        ctx: &tail_ctx,
        removed,
        joined: first_joined.as_deref(),
        rust_state,
    };
    let Some(rest_raw) = strip_one_final_eol(rest_after_nl) else {
        return emit_chunk_diff(rel, &lead, &[], &[], on_diff);
    };
    let mut empty_triggers = HashMap::new();
    stream_added_slice(rel, rest_raw, lead, &mut empty_triggers, on_diff)
}

fn splice_append_boundary<'a>(old_partial: &str, new_text: &'a str) -> (Option<String>, &'a str) {
    if old_partial.is_empty() {
        return (None, new_text);
    }
    if let Some(pos) = new_text.find('\n') {
        let mut joined = String::with_capacity(old_partial.len() + pos);
        joined.push_str(old_partial);
        joined.push_str(&new_text[..pos]);
        if joined.ends_with('\r') {
            joined.pop();
        }
        (Some(joined), &new_text[pos + 1..])
    } else {
        let mut joined = String::with_capacity(old_partial.len() + new_text.len());
        joined.push_str(old_partial);
        joined.push_str(new_text);
        (Some(joined), "")
    }
}
