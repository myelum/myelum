//! Reconciled per-section token ledger and final assembly for `myelum context`.
//!
//! Every figure comes from `engram_lens::estimate_tokens`, and these invariants hold:
//! `emitted == sum(section used) + framing_overhead <= requested`, `used <= allocated`, and
//! `sum(allocated) <= requested`. Memory, skeleton, and blast sections are allocated exactly what
//! they use (`cap` records their ceiling) so that all surplus flows to packed code.

use engram_lens::estimate_tokens;
use serde_json::{Value, json};

const PRELUDE_HEADER: &str = "=== STABLE CONTEXT PRELUDE ===\n";
const DYNAMIC_HEADER: &str = "=== DYNAMIC CONTEXT ===\n";
const SECTION_HEADERS: &str = "\n## Packed Code\n\n\n## Hot Memories\n\n\n## Blast Radius\n";

/// One budgeted body of the context packet (headers are accounted as framing).
#[derive(Clone, Debug, Default)]
pub(super) struct Section {
    pub text: String,
    pub cap: usize,
    /// Anything was clipped or omitted from this section.
    pub truncated: bool,
    /// The loss was caused by the token budget, so a larger one would return more.
    pub budget_clipped: bool,
}

impl Section {
    pub(super) fn used(&self) -> usize {
        estimate_tokens(&self.text)
    }

    pub(super) fn mark_budget_clipped(&mut self) {
        self.truncated = true;
        self.budget_clipped = true;
    }

    fn pop_line(&mut self) -> bool {
        if self.text.is_empty() {
            return false;
        }
        let keep = self.text.rfind('\n').unwrap_or(0);
        self.text.truncate(keep);
        self.mark_budget_clipped();
        true
    }
}

#[derive(Debug, Default)]
pub(super) struct Sections {
    pub pinned: Section,
    pub skeletons: Section,
    pub code: Section,
    pub hot: Section,
    pub blast: Section,
}

impl Sections {
    /// `(json key, ledger-line label, section)` in emission order.
    fn named(&self) -> [(&'static str, &'static str, &Section); 5] {
        [
            ("pinned_memories", "pinned", &self.pinned),
            ("code_skeletons", "skel", &self.skeletons),
            ("packed_code", "code", &self.code),
            ("hot_memories", "hot", &self.hot),
            ("blast_radius", "blast", &self.blast),
        ]
    }

    pub(super) fn any_budget_clipped(&self) -> bool {
        self.named().iter().any(|(_, _, s)| s.budget_clipped)
    }
}

/// The finished packet: byte-stable prelude, dynamic tail, and the accounting behind both.
#[derive(Debug)]
pub(super) struct Assembled {
    pub prelude: String,
    pub dynamic: String,
    pub text: String,
    pub sections: Sections,
    pub requested: usize,
    /// The last-resort trim had to cut finished sections.
    pub final_trimmed: bool,
}

impl Assembled {
    pub(super) fn truncated(&self) -> bool {
        self.final_trimmed || self.sections.named().iter().any(|(_, _, s)| s.truncated)
    }

    pub(super) fn ledger_json(&self) -> Value {
        let emitted = estimate_tokens(&self.text);
        let mut sections = serde_json::Map::new();
        let mut used_total = 0usize;
        for (key, _, section) in self.sections.named() {
            let used = section.used();
            used_total = used_total.saturating_add(used);
            // Only packed code keeps its unused grant; every other surplus was handed to it.
            let allocated = if key == "packed_code" {
                section.cap
            } else {
                used
            };
            sections.insert(
                key.to_owned(),
                json!({
                    "allocated": allocated,
                    "used": used,
                    "cap": section.cap,
                    "truncated": section.truncated,
                }),
            );
        }
        sections.insert(
            "framing_overhead".to_owned(),
            json!({ "used": emitted.saturating_sub(used_total) }),
        );
        json!({
            "requested_tokens": self.requested,
            "emitted_tokens": emitted,
            "headroom_tokens": self.requested.saturating_sub(emitted),
            "truncated": self.truncated(),
            "sections": sections,
        })
    }
}

/// Byte-stable prelude: depends only on pinned memories and companion skeletons.
pub(super) fn render_prelude(pinned: &str, skeletons: &str) -> String {
    if pinned.is_empty() && skeletons.is_empty() {
        return String::new();
    }
    let mut out = String::from(PRELUDE_HEADER);
    if !pinned.is_empty() {
        out.push_str("## Pinned Memories\n");
        out.push_str(pinned);
        out.push('\n');
    }
    if !skeletons.is_empty() {
        if !pinned.is_empty() {
            out.push('\n');
        }
        out.push_str("## Code Skeletons\n");
        out.push_str(skeletons);
    }
    out.trim_end().to_owned()
}

/// Worst-case tokens of the dynamic header, ledger line, and section headings.
pub(super) fn dynamic_framing_tokens(requested: usize) -> usize {
    let n = requested;
    let worst = format!(
        "{DYNAMIC_HEADER}<!-- budget: used={n}/{n} tok (pinned={n} skel={n} code={n} hot={n} \
         blast={n}) truncated=false clipped=pinned,skel,code,hot,blast -->{SECTION_HEADERS}"
    );
    estimate_tokens(&worst)
}

#[derive(Clone, Copy)]
struct Frame {
    header: bool,
    ledger: bool,
    marker: bool,
    final_trimmed: bool,
}

impl Frame {
    /// Packed code must never disappear without a visible marker, trimmed here or earlier.
    fn shows_marker(self, sections: &Sections) -> bool {
        let code_missing = sections.code.truncated && sections.code.text.is_empty();
        self.marker && (self.final_trimmed || code_missing)
    }
}

/// Join prelude and sections strictly within `requested`, trimming only with an explicit marker.
pub(super) fn assemble(mut prelude: String, mut sections: Sections, requested: usize) -> Assembled {
    if estimate_tokens(&join(&prelude, "")) > requested {
        drop_prelude(&mut prelude, &mut sections);
    }
    let mut frame = Frame {
        header: true,
        ledger: true,
        marker: true,
        final_trimmed: false,
    };
    loop {
        let (dynamic, text) = render_with_ledger(&prelude, &sections, requested, frame);
        if estimate_tokens(&text) <= requested {
            let any_trunc =
                frame.final_trimmed || sections.named().iter().any(|(_, _, s)| s.truncated);
            let (dynamic, text) =
                ensure_truncation_visible(&prelude, dynamic, text, requested, any_trunc);
            return Assembled {
                prelude,
                dynamic,
                text,
                sections,
                requested,
                final_trimmed: frame.final_trimmed,
            };
        }
        frame.final_trimmed = true;
        shrink(&mut prelude, &mut sections, &mut frame);
    }
}

fn ensure_truncation_visible(
    prelude: &str,
    dynamic: String,
    text: String,
    requested: usize,
    any_truncated: bool,
) -> (String, String) {
    if !text.is_empty() || !any_truncated {
        return (dynamic, text);
    }
    let fallback = compact_truncation_marker(requested);
    let joined = join(prelude, &fallback);
    if estimate_tokens(&joined) <= requested {
        (fallback, joined)
    } else {
        (fallback.clone(), fallback)
    }
}

/// Non-empty truncation marker guaranteed to fit within `requested` tokens (even for 1..=10).
fn compact_truncation_marker(requested: usize) -> String {
    let candidates = [
        format!("// [context truncated to fit budget_tokens={requested}]"),
        format!("// [truncated; budget_tokens={requested}]"),
        "// [truncated]".to_owned(),
    ];
    for c in &candidates {
        if estimate_tokens(c) <= requested {
            return c.clone();
        }
    }
    let cap = requested.saturating_mul(4);
    let base = "// [truncated]";
    let mut end = cap.min(base.len());
    while end > 0 && !base.is_char_boundary(end) {
        end -= 1;
    }
    base[..end].to_owned()
}

/// Give up one piece, least valuable first: blast, hot, code lines, then framing.
fn shrink(prelude: &mut String, sections: &mut Sections, frame: &mut Frame) {
    if sections.blast.pop_line() || sections.hot.pop_line() || sections.code.pop_line() {
        return;
    }
    if frame.ledger {
        frame.ledger = false;
    } else if frame.header {
        frame.header = false;
    } else if !prelude.is_empty() {
        drop_prelude(prelude, sections);
    } else {
        frame.marker = false;
    }
}

fn drop_prelude(prelude: &mut String, sections: &mut Sections) {
    prelude.clear();
    for section in [&mut sections.pinned, &mut sections.skeletons] {
        if !section.text.is_empty() {
            section.text.clear();
            section.mark_budget_clipped();
        }
    }
}

/// The ledger line states the total that includes itself, so iterate to a fixed point.
fn render_with_ledger(
    prelude: &str,
    sections: &Sections,
    requested: usize,
    frame: Frame,
) -> (String, String) {
    let mut stated = 0usize;
    let mut out = (String::new(), String::new());
    for _ in 0..6 {
        let line = ledger_line(sections, stated, requested, frame.final_trimmed);
        let dynamic = render_dynamic(sections, &line, requested, frame);
        let text = join(prelude, &dynamic);
        let actual = estimate_tokens(&text);
        out = (dynamic, text);
        if actual == stated {
            break;
        }
        stated = actual;
    }
    out
}

fn ledger_line(sections: &Sections, used: usize, requested: usize, final_trimmed: bool) -> String {
    let named = sections.named();
    let parts: Vec<String> = named
        .iter()
        .map(|(_, label, s)| format!("{label}={}", s.used()))
        .collect();
    let clipped: Vec<&str> = named
        .iter()
        .filter(|(_, _, s)| s.truncated)
        .map(|(_, label, _)| *label)
        .collect();
    let truncated = final_trimmed || !clipped.is_empty();
    let suffix = if clipped.is_empty() {
        String::new()
    } else {
        format!(" clipped={}", clipped.join(","))
    };
    format!(
        "<!-- budget: used={used}/{requested} tok ({}) truncated={truncated}{suffix} -->",
        parts.join(" ")
    )
}

fn render_dynamic(sections: &Sections, line: &str, requested: usize, frame: Frame) -> String {
    let mut out = String::new();
    if frame.header {
        out.push_str(DYNAMIC_HEADER);
    }
    if frame.ledger {
        out.push_str(line);
        out.push('\n');
    }
    let bodies = [
        ("## Packed Code\n", &sections.code),
        ("\n## Hot Memories\n", &sections.hot),
        ("\n## Blast Radius\n", &sections.blast),
    ];
    for (heading, section) in bodies {
        if !section.text.trim().is_empty() {
            out.push_str(heading);
            out.push_str(section.text.trim_end());
            out.push('\n');
        }
    }
    if frame.shows_marker(sections) {
        out.push_str(&format!(
            "// [context truncated to fit budget_tokens={requested}]"
        ));
    }
    out.trim_end().to_owned()
}

fn join(prelude: &str, dynamic: &str) -> String {
    let mut out = String::from(prelude);
    if !dynamic.is_empty() {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(dynamic);
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out
}
