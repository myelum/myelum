//! Antigravity `run_command` stdout auto-packer for CLI `gather`.
//!
//! `run_command` truncates stdout above ~9,898 bytes, silently hiding middle lines while
//! `gather` would otherwise exit 0 and record receipts for unseen ranges. When
//! `ANTIGRAVITY_CONVERSATION_ID` is set without an explicit budget flag, auto-packing
//! keeps stdout `<= AG_RUN_COMMAND_MAX_BYTES` with whole-segment / whole-line boundaries,
//! exact `start:emitted_end` headers, a concise continuation footer, and commits session
//! receipts ONLY for spans actually emitted.

use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;

use crate::gather::Packet;
use crate::gather_cache::Ledger;
use crate::gather_seg::{FileBundle, Segment, span_hdr_len};
use myelum_core::detect_secret;

pub(crate) const AG_RUN_COMMAND_MAX_BYTES: usize = 9_200;

type EmittedBundles = Vec<(usize, Vec<(usize, usize)>)>;

pub(crate) struct PackedSlices {
    pub(crate) text: String,
    pub(crate) emitted: EmittedBundles,
    pub(crate) sent: usize,
    pub(crate) reused: usize,
    pub(crate) shifted: usize,
}

/// Returns true when the implicit Antigravity `run_command` stdout cap applies.
pub(crate) fn ag_cap_active(explicit_budget: bool) -> bool {
    !explicit_budget
        && env::var_os("ANTIGRAVITY_CONVERSATION_ID").is_some_and(|val| !val.is_empty())
}

/// Scans `args` before `--` for any explicit budget flag (`--flag` or `--flag=...`),
/// skipping values of `value_flags` so flag values are never mistaken for flags.
pub(crate) fn has_explicit_budget_flag(
    args: &[OsString],
    budget_flags: &[&str],
    value_flags: &[&str],
) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let Some(tok) = args[i].to_str() else {
            i += 1;
            continue;
        };
        if tok == "--" {
            return false;
        }
        if budget_flags.contains(&tok) {
            return true;
        }
        if let Some((flag, _)) = tok.split_once('=')
            && budget_flags.contains(&flag)
        {
            return true;
        }
        i += if value_flags.contains(&tok) { 2 } else { 1 };
    }
    false
}

/// Applies AG auto-packing when `packet.text` exceeds `AG_RUN_COMMAND_MAX_BYTES`, then
/// records receipts on `ledger` strictly for the spans actually emitted.
pub(crate) fn finalize_ag_packet(
    packet: &mut Packet,
    bundles: &[FileBundle],
    ledger: &mut Ledger,
) -> Result<(), String> {
    let emitted = if packet.text.len() > AG_RUN_COMMAND_MAX_BYTES {
        let packed = pack_ag_slices(bundles, &packet.misses, AG_RUN_COMMAND_MAX_BYTES)?;
        if detect_secret(&packed.text).is_some() {
            return Err("selection blocked by secret screening".into());
        }
        packet.text = packed.text;
        packet.sent = packed.sent;
        packet.reused = packed.reused;
        packet.shifted = packed.shifted;
        packed.emitted
    } else {
        bundles
            .iter()
            .enumerate()
            .map(|(bi, b)| (bi, b.segments.iter().map(Segment::span).collect()))
            .collect()
    };
    for (bi, spans) in emitted {
        let b = &bundles[bi];
        let refs: Vec<&str> = b.lines.iter().map(String::as_str).collect();
        let _ = ledger.verified(&b.path, &refs, &spans);
        for (a, z) in spans {
            ledger.remember(&b.path, &refs, a, z);
        }
    }
    Ok(())
}

fn format_slice_footer(
    omitted_lines: usize,
    omitted_spans: usize,
    omitted_misses: usize,
    next: Option<(&str, usize, usize)>,
) -> String {
    let miss_note = if omitted_misses > 0 {
        format!("+{omitted_misses} miss(es)")
    } else {
        String::new()
    };
    let Some((path, ns, oe)) = next else {
        return format!("[ag-cap: omitted {omitted_misses} miss(es)]\n");
    };
    if omitted_spans <= 1 {
        format!("[ag-cap: omitted {omitted_lines}L{miss_note}; next: {path}:{ns}-{oe}]\n")
    } else {
        format!(
            "[ag-cap: omitted {omitted_lines}L ({omitted_spans} spans){miss_note}; next: {path}:{ns}-{oe}]\n"
        )
    }
}

struct PackCursor<'a> {
    chosen: Vec<Vec<Option<(usize, usize)>>>,
    file_opened: Vec<bool>,
    out_bytes: usize,
    sent: usize,
    reused: usize,
    shifted: usize,
    omitted_lines: usize,
    omitted_spans: usize,
    misses_len: usize,
    max_bytes: usize,
    first_omitted: Option<(&'a str, usize, usize)>,
}

impl<'a> PackCursor<'a> {
    fn accept_full(&mut self, bi: usize, si: usize, seg: &Segment) {
        let seg_lines = seg.line_count();
        self.chosen[bi][si] = Some(seg.span());
        self.file_opened[bi] = true;
        self.omitted_lines -= seg_lines;
        self.omitted_spans -= 1;
        match seg {
            Segment::Marker { shifted: sh, .. } => {
                self.reused += seg_lines;
                self.shifted += usize::from(*sh) * seg_lines;
            }
            Segment::Lines { .. } => self.sent += seg_lines,
        }
    }

    fn try_trim_first(
        &mut self,
        bi: usize,
        si: usize,
        bundle: &'a FileBundle,
        seg: &Segment,
    ) -> Result<bool, String> {
        let Segment::Lines { start, lines } = seg else {
            return Ok(false);
        };
        let open_len = if self.file_opened[bi] {
            0
        } else {
            bundle.label.len() + 3
        };
        let (mut acc, mut best) = (0usize, 0usize);
        for (idx, line) in lines.iter().enumerate() {
            acc += line.len();
            let take = idx + 1;
            let next_info = (bundle.path.as_str(), start + take + 1, start + lines.len());
            let ft = format_slice_footer(
                self.omitted_lines - take,
                self.omitted_spans,
                self.misses_len,
                Some(next_info),
            );
            let hdr = span_hdr_len(start + 1, start + take);
            if self.out_bytes + open_len + hdr + acc + ft.len() > self.max_bytes {
                break;
            }
            best = take;
        }
        if best == 0 {
            let first_len = lines.first().map_or(0, String::len);
            return Err(format!(
                "first line is {first_len} bytes (> {}B run_command limit); pass explicit --budget",
                self.max_bytes
            ));
        }
        let hdr = span_hdr_len(start + 1, start + best);
        let body: usize = lines[..best].iter().map(String::len).sum();
        self.chosen[bi][si] = Some((*start, *start + best));
        self.file_opened[bi] = true;
        self.out_bytes += open_len + hdr + body;
        self.sent += best;
        self.omitted_lines -= best;
        self.first_omitted = Some((&bundle.path, start + best + 1, start + lines.len()));
        Ok(true)
    }
}

fn render_packed_bundles(
    bundles: &[FileBundle],
    chosen: &[Vec<Option<(usize, usize)>>],
    cap: usize,
) -> (String, EmittedBundles) {
    let mut text = String::with_capacity(cap);
    let mut emitted = Vec::new();
    for (bi, b) in bundles.iter().enumerate() {
        let mut file_spans = Vec::new();
        for (si, seg) in b.segments.iter().enumerate() {
            let Some((ea, eb)) = chosen[bi][si] else {
                continue;
            };
            if file_spans.is_empty() {
                let _ = writeln!(text, "@ {}", b.label);
            }
            render_chosen_segment(&mut text, seg, ea, eb);
            file_spans.push((ea, eb));
        }
        if !file_spans.is_empty() {
            emitted.push((bi, file_spans));
        }
    }
    (text, emitted)
}

fn render_chosen_segment(out: &mut String, seg: &Segment, ea: usize, eb: usize) {
    match seg {
        Segment::Marker { text: m, .. } => out.push_str(m),
        Segment::Lines { start, lines } => {
            let _ = writeln!(out, "{}:{}", start + 1, eb);
            for line in &lines[..eb - ea] {
                out.push_str(line);
            }
        }
    }
}

fn append_packed_misses_and_footer(text: &mut String, st: &PackCursor<'_>, misses: &[String]) {
    let mut shown = 0usize;
    for (idx, miss) in misses.iter().enumerate() {
        let rem_misses = misses.len() - (idx + 1);
        let ft_len = if st.omitted_spans == 0 && rem_misses == 0 {
            0
        } else {
            format_slice_footer(
                st.omitted_lines,
                st.omitted_spans,
                rem_misses,
                st.first_omitted,
            )
            .len()
        };
        if text.len() + miss.len() + 1 + ft_len > st.max_bytes {
            break;
        }
        let _ = writeln!(text, "{miss}");
        shown += 1;
    }
    let omitted_misses = misses.len() - shown;
    if st.omitted_spans > 0 || omitted_misses > 0 {
        text.push_str(&format_slice_footer(
            st.omitted_lines,
            st.omitted_spans,
            omitted_misses,
            st.first_omitted,
        ));
    }
}

/// Packs `gather` segments into `<= max_bytes` on whole-segment (or first oversized whole-line) boundaries.
pub(crate) fn pack_ag_slices(
    bundles: &[FileBundle],
    misses: &[String],
    max_bytes: usize,
) -> Result<PackedSlices, String> {
    let mut st = PackCursor {
        chosen: bundles
            .iter()
            .map(|b| vec![None; b.segments.len()])
            .collect(),
        file_opened: vec![false; bundles.len()],
        out_bytes: 0,
        sent: 0,
        reused: 0,
        shifted: 0,
        omitted_lines: bundles
            .iter()
            .flat_map(|b| &b.segments)
            .map(Segment::line_count)
            .sum(),
        omitted_spans: bundles.iter().map(|b| b.segments.len()).sum(),
        misses_len: misses.len(),
        max_bytes,
        first_omitted: None,
    };
    'outer: for (bi, b) in bundles.iter().enumerate() {
        for (si, seg) in b.segments.iter().enumerate() {
            let open_len = if st.file_opened[bi] {
                0
            } else {
                b.label.len() + 3
            };
            let (seg_len, seg_lines) = (seg.rendered_len(), seg.line_count());
            let (sa, sb) = seg.span();
            let cand_spans = st.omitted_spans - 1;
            let next_after = st
                .first_omitted
                .or_else(|| next_unemitted(bundles, &st.chosen, bi, si));
            let ft_len = if cand_spans == 0 && misses.is_empty() {
                0
            } else {
                format_slice_footer(
                    st.omitted_lines - seg_lines,
                    cand_spans,
                    misses.len(),
                    next_after,
                )
                .len()
            };
            if st.out_bytes + open_len + seg_len + ft_len <= max_bytes {
                st.out_bytes += open_len + seg_len;
                st.accept_full(bi, si, seg);
                continue;
            }
            if st.sent == 0 && st.try_trim_first(bi, si, b, seg)? {
                break 'outer;
            }
            if st.first_omitted.is_none() {
                st.first_omitted = Some((&b.path, sa + 1, sb));
            }
        }
    }
    if st.sent == 0 && st.reused == 0 {
        return Err(format!(
            "output exceeds {max_bytes}B run_command limit with no packable lines; pass explicit --budget"
        ));
    }
    let (mut text, emitted) =
        render_packed_bundles(bundles, &st.chosen, st.out_bytes.min(max_bytes));
    append_packed_misses_and_footer(&mut text, &st, misses);
    if text.len() > max_bytes {
        return Err(format!(
            "packed output is {} bytes (> {max_bytes}B run_command limit); pass explicit --budget",
            text.len()
        ));
    }
    Ok(PackedSlices {
        text,
        emitted,
        sent: st.sent,
        reused: st.reused,
        shifted: st.shifted,
    })
}

fn next_unemitted<'a>(
    bundles: &'a [FileBundle],
    chosen: &[Vec<Option<(usize, usize)>>],
    cur_bi: usize,
    cur_si: usize,
) -> Option<(&'a str, usize, usize)> {
    for (bi, b) in bundles.iter().enumerate().skip(cur_bi) {
        let start_si = if bi == cur_bi { cur_si + 1 } else { 0 };
        for (si, seg) in b.segments.iter().enumerate().skip(start_si) {
            if chosen[bi][si].is_none() {
                let (sa, sb) = seg.span();
                return Some((&b.path, sa + 1, sb));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gather_seg::build_segment;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn explicit_budget_flag_respects_values_and_double_dash() {
        let bf = ["--budget"];
        let vf = ["--session", "--context", "--tokenizer"];
        assert!(has_explicit_budget_flag(
            &os(&["a.rs:1-2", "--budget", "8000"]),
            &bf,
            &vf
        ));
        assert!(has_explicit_budget_flag(
            &os(&["--budget=4096", "a.rs:1-2"]),
            &bf,
            &vf
        ));
        assert!(!has_explicit_budget_flag(
            &os(&["--session", "--budget", "a.rs:1-2"]),
            &bf,
            &vf
        ));
        assert!(!has_explicit_budget_flag(
            &os(&["--", "--budget", "8000"]),
            &bf,
            &vf
        ));
    }

    #[test]
    fn pack_slices_trims_first_oversized_span_with_marker_prefix() {
        let lines: Vec<String> = (1..=300)
            .map(|i| format!("let val_{i:03} = \"payload_padding_{i:03}_abcdefghij\";"))
            .collect();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let marker = build_segment(&refs, 0, 5, Some(0)).expect("marker");
        let tail = build_segment(&refs, 5, 300, None).expect("tail");
        let bundles = vec![FileBundle {
            path: "src/big.rs".into(),
            label: "big.rs".into(),
            lines,
            segments: vec![marker, tail],
        }];
        let packed = pack_ag_slices(&bundles, &[], AG_RUN_COMMAND_MAX_BYTES).expect("pack");
        assert!(packed.text.len() <= AG_RUN_COMMAND_MAX_BYTES);
        let emitted = &packed.emitted[0].1;
        assert_eq!(emitted[0], (0, 5));
        let (ts, te) = emitted[1];
        assert!(ts == 5 && te > 100 && te < 300, "tail=({ts},{te})");
        assert!(
            packed
                .text
                .starts_with(&format!("@ big.rs\n= 1:5\n6:{te}\n6|"))
        );
        assert!(
            packed
                .text
                .contains(&format!("next: src/big.rs:{}-300]\n", te + 1))
        );
    }
}
