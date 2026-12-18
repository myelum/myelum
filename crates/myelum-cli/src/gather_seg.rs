//! Rendered segment types for `gather` spans and AG auto-packing.

use std::fmt::Write as _;

use crate::gather_cache::Verified;

/// One rendered segment of a `gather` span (0-based `[start, end)`).
pub(crate) enum Segment {
    Marker {
        start: usize,
        end: usize,
        shifted: bool,
        text: String,
    },
    Lines {
        start: usize,
        lines: Vec<String>,
    },
}

impl Segment {
    pub(crate) fn span(&self) -> (usize, usize) {
        match self {
            Self::Marker { start, end, .. } => (*start, *end),
            Self::Lines { start, lines } => (*start, *start + lines.len()),
        }
    }

    pub(crate) fn line_count(&self) -> usize {
        let (a, b) = self.span();
        b.saturating_sub(a)
    }

    pub(crate) fn render_into(&self, out: &mut String) {
        match self {
            Self::Marker { text, .. } => out.push_str(text),
            Self::Lines { start, lines } => {
                let _ = writeln!(out, "{}:{}", start + 1, start + lines.len());
                for line in lines {
                    out.push_str(line);
                }
            }
        }
    }

    pub(crate) fn rendered_len(&self) -> usize {
        match self {
            Self::Marker { text, .. } => text.len(),
            Self::Lines { start, lines } => {
                span_hdr_len(start + 1, start + lines.len())
                    + lines.iter().map(String::len).sum::<usize>()
            }
        }
    }
}

pub(crate) struct FileBundle {
    pub(crate) path: String,
    pub(crate) label: String,
    pub(crate) lines: Vec<String>,
    pub(crate) segments: Vec<Segment>,
}

fn decimal_digits(mut n: usize) -> usize {
    let mut d = 1usize;
    while n >= 10 {
        n /= 10;
        d += 1;
    }
    d
}

pub(crate) fn span_hdr_len(start_1: usize, end_1: usize) -> usize {
    decimal_digits(start_1) + 1 + decimal_digits(end_1) + 1
}

/// Builds a single rendered segment for `[a, b)` (0-based), or `None` if empty.
pub(crate) fn build_segment(
    lines: &[&str],
    a: usize,
    b: usize,
    original: Option<usize>,
) -> Option<Segment> {
    if a >= b {
        return None;
    }
    if let Some(old) = original {
        let text = if old == a {
            format!("= {}:{b}\n", a + 1)
        } else {
            format!("= {}:{b} <- {}:{}\n", a + 1, old + 1, old + (b - a))
        };
        Some(Segment::Marker {
            start: a,
            end: b,
            shifted: old != a,
            text,
        })
    } else {
        let rendered = lines[a..b]
            .iter()
            .enumerate()
            .map(|(i, line)| format!("{}|{line}\n", a + 1 + i))
            .collect();
        Some(Segment::Lines {
            start: a,
            lines: rendered,
        })
    }
}

/// Splits a `[start, end)` window into ordered uncached and cached segments.
pub(crate) fn window_segments(
    lines: &[&str],
    known: &[Verified],
    start: usize,
    end: usize,
) -> Vec<Segment> {
    let mut out = Vec::new();
    let mut at = start;
    for &Verified {
        start: a,
        end: b,
        original,
    } in known
    {
        if a >= end {
            break;
        }
        if b <= at {
            continue;
        }
        let next = a.max(at);
        if let Some(seg) = build_segment(lines, at, next, None) {
            out.push(seg);
        }
        if let Some(seg) = build_segment(lines, next, b.min(end), Some(original + (next - a))) {
            out.push(seg);
        }
        at = b.min(end);
        if at == end {
            break;
        }
    }
    if let Some(seg) = build_segment(lines, at, end, None) {
        out.push(seg);
    }
    out
}
