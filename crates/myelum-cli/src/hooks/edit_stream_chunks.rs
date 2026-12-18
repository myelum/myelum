//! Bounded 32K-line diff chunk emitter with leading/trailing context, Rust scope tracking,
//! unlimited preserved removal filtering, and preserved added-rule multiset matching.

use std::collections::{HashMap, VecDeque};

use crate::guard_diff_parse::line_antibody_mask;
use crate::guard_lexer::RustLexState;
use crate::hooks::edit_patience::iter_raw_slice;

pub(crate) const STREAM_CHUNK_LINES: usize = 32_768;
pub(crate) const STREAM_OVERLAP_LINES: usize = 40;

pub(crate) type TriggerKey<'a> = (RustLexState, bool, &'a str);

pub(crate) struct StreamLead<'a> {
    pub(crate) start_line: usize,
    pub(crate) ctx: &'a [&'a str],
    pub(crate) removed: Option<&'a str>,
    pub(crate) joined: Option<&'a str>,
    pub(crate) rust_state: Option<RustLexState>,
}

pub(crate) fn stream_added_slice<'a, T>(
    rel: &str,
    raw_slice: &'a str,
    lead: StreamLead<'_>,
    old_triggers: &mut HashMap<TriggerKey<'a>, usize>,
    on_diff: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
) -> Option<T> {
    let is_rust = rel.ends_with(".rs");
    let mut iter = iter_raw_slice(raw_slice);
    let mut lookahead: VecDeque<&'a str> = VecDeque::with_capacity(STREAM_OVERLAP_LINES);
    for _ in 0..STREAM_OVERLAP_LINES {
        let Some(ln) = iter.next() else { break };
        lookahead.push_back(ln);
    }
    let mut cur_rust = advance_lead_rust(is_rust, &lead);
    let mut prev_ctx: VecDeque<(&'a str, RustLexState)> =
        VecDeque::with_capacity(STREAM_OVERLAP_LINES);
    let mut buf: Vec<(&'a str, bool)> = Vec::with_capacity(STREAM_CHUNK_LINES);
    let mut trail_ctx: Vec<&'a str> = Vec::with_capacity(STREAM_OVERLAP_LINES);
    let mut is_first = true;
    let mut next_line_no = lead.start_line + lead.ctx.len() + usize::from(lead.joined.is_some());

    loop {
        buf.clear();
        let cap = if is_first {
            STREAM_CHUNK_LINES.saturating_sub(usize::from(lead.joined.is_some()))
        } else {
            STREAM_CHUNK_LINES
        };
        let chunk_rust =
            resolve_chunk_rust(is_first, is_rust, lead.rust_state, &prev_ctx, cur_rust);
        let leading_ctx: Vec<&str> = if is_first {
            Vec::new()
        } else {
            prev_ctx.iter().map(|(l, _)| *l).collect()
        };
        let chunk_start = if is_first {
            lead.start_line
        } else {
            next_line_no.saturating_sub(leading_ctx.len())
        };
        let mut fill_state = ChunkFillState {
            is_rust,
            cur_rust: &mut cur_rust,
            old_triggers,
            prev_ctx: &mut prev_ctx,
            buf: &mut buf,
        };
        let newly_read = fill_chunk_loop(cap, &mut iter, &mut lookahead, &mut fill_state);
        if newly_read == 0 && !is_first {
            break;
        }
        trail_ctx.clear();
        trail_ctx.extend(lookahead.iter().copied());
        let chunk_lead = if is_first {
            StreamLead {
                start_line: chunk_start,
                rust_state: chunk_rust,
                ..lead
            }
        } else {
            StreamLead {
                start_line: chunk_start,
                ctx: &leading_ctx,
                removed: None,
                joined: None,
                rust_state: chunk_rust,
            }
        };
        if let Some(hit) = emit_chunk_diff(rel, &chunk_lead, &buf, &trail_ctx, on_diff) {
            return Some(hit);
        }
        next_line_no += newly_read;
        is_first = false;
        if newly_read == 0 {
            break;
        }
    }
    None
}

fn advance_lead_rust(is_rust: bool, lead: &StreamLead<'_>) -> RustLexState {
    let mut st = lead.rust_state.unwrap_or_default();
    if is_rust {
        for ln in lead.ctx {
            let _ = st.advance_line(ln);
        }
        if let Some(j) = lead.joined {
            let _ = st.advance_line(j);
        }
    }
    st
}

fn resolve_chunk_rust(
    is_first: bool,
    is_rust: bool,
    lead_rust: Option<RustLexState>,
    prev_ctx: &VecDeque<(&str, RustLexState)>,
    cur_rust: RustLexState,
) -> Option<RustLexState> {
    if is_first {
        lead_rust
    } else if is_rust {
        prev_ctx.front().map(|(_, st)| *st).or(Some(cur_rust))
    } else {
        None
    }
}

struct ChunkFillState<'a, 'b> {
    is_rust: bool,
    cur_rust: &'b mut RustLexState,
    old_triggers: &'b mut HashMap<TriggerKey<'a>, usize>,
    prev_ctx: &'b mut VecDeque<(&'a str, RustLexState)>,
    buf: &'b mut Vec<(&'a str, bool)>,
}

fn fill_chunk_loop<'a>(
    cap: usize,
    iter: &mut impl Iterator<Item = &'a str>,
    lookahead: &mut VecDeque<&'a str>,
    st: &mut ChunkFillState<'a, '_>,
) -> usize {
    let mut newly_read = 0usize;
    while st.buf.len() < cap
        && let Some(ln) = lookahead.pop_front()
    {
        if let Some(next_ln) = iter.next() {
            lookahead.push_back(next_ln);
        }
        let before = *st.cur_rust;
        let key_state = if st.is_rust {
            before
        } else {
            RustLexState::default()
        };
        let in_test = st.is_rust && st.cur_rust.advance_line(ln);
        let is_added = match st.old_triggers.get_mut(&(key_state, in_test, ln)) {
            Some(rem) if *rem > 0 => {
                *rem -= 1;
                false
            }
            _ => true,
        };
        st.buf.push((ln, is_added));
        if st.prev_ctx.len() == STREAM_OVERLAP_LINES {
            st.prev_ctx.pop_front();
        }
        st.prev_ctx.push_back((ln, before));
        newly_read += 1;
    }
    newly_read
}

pub(crate) fn emit_chunk_diff<T>(
    rel: &str,
    lead: &StreamLead<'_>,
    body: &[(&str, bool)],
    trail_ctx: &[&str],
    on_diff: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
) -> Option<T> {
    let body_ctx = body.iter().filter(|(_, added)| !*added).count();
    let old_cnt = lead.ctx.len() + usize::from(lead.removed.is_some()) + body_ctx + trail_ctx.len();
    let new_cnt =
        lead.ctx.len() + usize::from(lead.joined.is_some()) + body.len() + trail_ctx.len();
    if old_cnt == 0 && new_cnt == 0 {
        return None;
    }
    let mut out = format!(
        "--- a/{rel}\n+++ b/{rel}\n@@ -{},{old_cnt} +{},{new_cnt} @@\n",
        lead.start_line, lead.start_line
    );
    for ln in lead.ctx {
        out.push(' ');
        out.push_str(ln);
        out.push('\n');
    }
    if let Some(rem) = lead.removed {
        out.push('-');
        out.push_str(rem);
        out.push('\n');
    }
    if let Some(add) = lead.joined {
        out.push('+');
        out.push_str(add);
        out.push('\n');
    }
    for &(ln, is_added) in body {
        out.push(if is_added { '+' } else { ' ' });
        out.push_str(ln);
        out.push('\n');
    }
    for ln in trail_ctx {
        out.push(' ');
        out.push_str(ln);
        out.push('\n');
    }
    on_diff(&out, lead.rust_state)
}

fn may_trigger_added_rule(rel: &str, line: &str) -> bool {
    if line_antibody_mask(line) != 0 {
        return true;
    }
    if rel.ends_with("Cargo.toml") {
        let low = line.to_ascii_lowercase();
        return ["ureq", "reqwest", "hyper", "surf", "isahc", "curl"]
            .iter()
            .any(|k| low.contains(k));
    }
    if rel.starts_with("adapters/") {
        return line.contains("engram ")
            || line.contains("myelum ")
            || line.contains("decide ")
            || line.contains("--enable-visual")
            || line.contains("boot ");
    }
    rel.starts_with(".github/workflows/")
        && (rel.ends_with(".yml") || rel.ends_with(".yaml"))
        && line.contains("uses:")
}

pub(crate) fn collect_old_trigger_counts<'a>(
    rel: &str,
    old_raw: &'a str,
    initial_rust_state: Option<RustLexState>,
) -> HashMap<TriggerKey<'a>, usize> {
    let is_rust = rel.ends_with(".rs");
    let mut rust_st = initial_rust_state.unwrap_or_default();
    let mut counts: HashMap<TriggerKey<'a>, usize> = HashMap::new();
    for ln in iter_raw_slice(old_raw) {
        let before = if is_rust {
            rust_st
        } else {
            RustLexState::default()
        };
        let in_test = is_rust && rust_st.advance_line(ln);
        if may_trigger_added_rule(rel, ln) {
            *counts.entry((before, in_test, ln)).or_insert(0) += 1;
        }
    }
    counts
}

fn is_removal_sensitive_line(rel: &str, line: &str) -> bool {
    line.contains("forbid(unsafe_code)")
        || (rel.ends_with("migrations.rs")
            && (line.contains("CREATE TABLE")
                || line.contains("MIGRATION_V")
                || line.contains("LEDGER_V")
                || line.contains("PRAGMA user_version")))
}

pub(crate) fn stream_removed_slice<T>(
    rel: &str,
    old_raw: &str,
    new_raw: Option<&str>,
    start_line: usize,
    on_diff: &mut impl FnMut(&str, Option<RustLexState>) -> Option<T>,
) -> Option<T> {
    // Borrow zero-copy `&str` slices from `old_raw` (<= 2 MiB) without any arbitrary entry cap.
    let mut sensitive_counts: HashMap<&str, usize> = HashMap::new();
    for ln in iter_raw_slice(old_raw) {
        if is_removal_sensitive_line(rel, ln) {
            *sensitive_counts.entry(ln).or_insert(0) += 1;
        }
    }
    if sensitive_counts.is_empty() {
        return None;
    }
    if let Some(nr) = new_raw {
        for ln in iter_raw_slice(nr) {
            if let Some(cnt) = sensitive_counts.get_mut(ln) {
                *cnt = cnt.saturating_sub(1);
            }
        }
    }
    let mut iter = iter_raw_slice(old_raw);
    let mut buf: Vec<&str> = Vec::with_capacity(STREAM_CHUNK_LINES.min(1024));
    let mut cur_line = start_line;
    loop {
        buf.clear();
        let mut raw_read = 0usize;
        while raw_read < STREAM_CHUNK_LINES
            && let Some(ln) = iter.next()
        {
            raw_read += 1;
            if let Some(rem) = sensitive_counts.get_mut(ln)
                && *rem > 0
            {
                *rem -= 1;
                buf.push(ln);
            }
        }
        if raw_read == 0 {
            break;
        }
        if !buf.is_empty() {
            let mut out = format!(
                "--- a/{rel}\n+++ b/{rel}\n@@ -{cur_line},{} +{cur_line},0 @@\n",
                buf.len()
            );
            for ln in &buf {
                out.push('-');
                out.push_str(ln);
                out.push('\n');
            }
            if let Some(hit) = on_diff(&out, None) {
                return Some(hit);
            }
        }
        cur_line += raw_read;
    }
    None
}
