//! Boot candidate partitioning, scope filtering, and heat-based memory ranking.

use std::collections::BTreeSet;

use crate::contract::{
    BootHandoffHint, BootHotItem, DomainError, ErrorCode, MemoryKind, OutcomeCounts,
    VerificationStatus, count_tokens,
};
use crate::core::boot::{
    BOOT_HANDOFF_MAX_BYTES, BOOT_HANDOFF_MAX_NEXT_STEPS, BOOT_HANDOFF_MAX_TOKENS,
    BOOT_HANDOFF_SUMMARY_FALLBACK_BYTES, BOOT_HANDOFF_SUMMARY_MIN_BYTES,
    BOOT_HANDOFF_VERIFICATION_MAX_BYTES, BootCandidate, BootHandoffCandidate, BootScope,
};
use crate::core::heat::{BOOT_MIN_HEAT, PIN_HEAT, compute_heat_with_outcomes};

/// Partitions active memories into sorted mandatory pins and heat-ranked ordinary candidates.
/// Global boot drops scoped pins and returns their count (H5); story/epic boots demote them
/// to ordinary rows exactly as in 1.5.
pub(crate) fn partition_and_rank(
    memories: &[BootCandidate],
    scope: &BootScope,
    as_of_secs: i64,
) -> (Vec<BootHotItem>, Vec<BootHotItem>, u32) {
    let mut pins: Vec<BootHotItem> = Vec::new();
    let mut scoped_rows: Vec<(u16, i64, BootHotItem)> = Vec::new();
    let mut global_rows: Vec<(u16, i64, BootHotItem)> = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut scoped_omitted: u32 = 0;

    for m in memories {
        if !seen_ids.insert(m.id.as_str()) {
            continue;
        }
        let path = (m.kind == MemoryKind::File)
            .then(|| m.evidence_path.clone())
            .flatten();
        if m.pinned && !m.scoped {
            pins.push(hot_row(m, PIN_HEAT, path, true));
            continue;
        }
        if m.pinned && matches!(scope, BootScope::Global) {
            scoped_omitted = scoped_omitted.saturating_add(1);
            continue;
        }
        // Scoped pins in story/epic boots fall through to the ordinary 1.5 demotion path.
        // Outcome scaling never applies to pins, even demoted ones (B1).
        let outcomes = if m.pinned {
            OutcomeCounts::default()
        } else {
            m.outcomes
        };
        let heat = compute_heat_with_outcomes(m.kind, false, m.last_touch, as_of_secs, outcomes);
        if heat < BOOT_MIN_HEAT {
            continue;
        }
        let item = hot_row(m, heat, path, false);
        classify_ordinary_memory(
            scope,
            m.story.as_deref(),
            (heat, m.last_touch, item),
            &mut scoped_rows,
            &mut global_rows,
        );
    }

    pins.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
    let rank_cmp = |a: &(u16, i64, BootHotItem), b: &(u16, i64, BootHotItem)| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.id.as_bytes().cmp(b.2.id.as_bytes()))
    };
    scoped_rows.sort_by(rank_cmp);
    global_rows.sort_by(rank_cmp);

    let mut ordinary = Vec::with_capacity(scoped_rows.len() + global_rows.len());
    ordinary.extend(scoped_rows.into_iter().map(|(_, _, item)| item));
    ordinary.extend(global_rows.into_iter().map(|(_, _, item)| item));
    (pins, ordinary, scoped_omitted)
}

/// Builds one boot row; a leading `title + "\n"` is stripped from text when present, keeping
/// the original text for the exact 1.5 budget fallback.
pub(crate) fn hot_row(
    m: &BootCandidate,
    heat: u16,
    path: Option<String>,
    pinned: bool,
) -> BootHotItem {
    let stripped = m
        .title
        .as_ref()
        .and_then(|title| m.text.strip_prefix(&format!("{title}\n")));
    let (text, legacy_text) = match stripped {
        Some(rest) => (rest.to_owned(), Some(m.text.clone())),
        None => (m.text.clone(), None),
    };
    BootHotItem {
        id: m.id.clone(),
        kind: m.kind,
        text,
        heat,
        path,
        title: m.title.clone(),
        pinned,
        origin: (m.origin != "agent").then(|| m.origin.clone()),
        verification_status: (m.verification != VerificationStatus::Unverified)
            .then_some(m.verification),
        contradicted_by: m.contradicted_by.clone(),
        legacy_text,
    }
}

fn classify_ordinary_memory(
    scope: &BootScope,
    story: Option<&str>,
    entry: (u16, i64, BootHotItem),
    scoped_rows: &mut Vec<(u16, i64, BootHotItem)>,
    global_rows: &mut Vec<(u16, i64, BootHotItem)>,
) {
    match scope {
        BootScope::Global => global_rows.push(entry),
        BootScope::Story { story_id } => {
            if story == Some(story_id.as_str()) {
                scoped_rows.push(entry);
            } else if story.is_none() {
                global_rows.push(entry);
            }
        }
        BootScope::Epic { epic_id, story_ids } => {
            let is_scoped = story.is_some_and(|s| s == epic_id.as_str() || story_ids.contains(s));
            if is_scoped {
                scoped_rows.push(entry);
            } else if story.is_none() {
                global_rows.push(entry);
            }
        }
    }
}

/// Keeps only the first `cap` ranked rows that come from unpinned `agent` memories and returns
/// how many were dropped. Demoted scoped pins and other origins are never counted or dropped.
pub(crate) fn cap_agent_rows(
    rows: &mut Vec<BootHotItem>,
    memories: &[BootCandidate],
    cap: u16,
) -> u32 {
    if cap == 0 {
        return 0;
    }
    let capped_ids: BTreeSet<&str> = memories
        .iter()
        .filter(|m| !m.pinned && m.origin == "agent")
        .map(|m| m.id.as_str())
        .collect();
    let mut seen: u32 = 0;
    rows.retain(|row| {
        if !capped_ids.contains(row.id.as_str()) {
            return true;
        }
        seen = seen.saturating_add(1);
        seen <= u32::from(cap)
    });
    seen.saturating_sub(u32::from(cap))
}

/// Builds the rich handoff hint and its summary-only degradation tiers.
pub(crate) fn build_handoff_tiers(
    c: &BootHandoffCandidate,
) -> (BootHandoffHint, Vec<BootHandoffHint>) {
    let rich = BootHandoffHint {
        id: c.id.clone(),
        at: c.at.clone(),
        story: c.story.clone(),
        branch: c.branch.clone(),
        summary: c.summary.clone(),
        next_steps: c
            .next_steps
            .iter()
            .take(BOOT_HANDOFF_MAX_NEXT_STEPS)
            .cloned()
            .collect(),
        verification: c
            .verification
            .as_deref()
            .map(|v| truncate_utf8_bytes(v, BOOT_HANDOFF_VERIFICATION_MAX_BYTES)),
        tier: c.tier,
    };
    let mut fallbacks = Vec::with_capacity(2);
    for max_bytes in [
        BOOT_HANDOFF_SUMMARY_FALLBACK_BYTES,
        BOOT_HANDOFF_SUMMARY_MIN_BYTES,
    ] {
        let fb = BootHandoffHint {
            id: c.id.clone(),
            at: c.at.clone(),
            story: c.story.clone(),
            branch: c.branch.clone(),
            summary: truncate_utf8_bytes(&c.summary, max_bytes),
            next_steps: Vec::new(),
            verification: None,
            tier: c.tier,
        };
        if fb != rich && fallbacks.last() != Some(&fb) {
            fallbacks.push(fb);
        }
    }
    (rich, fallbacks)
}

/// Checks whether a serialized handoff hint fits both byte and token ceilings, short-circuiting
/// BPE when UTF-8 bytes alone already prove fit.
pub(crate) fn hint_within_cap(hint: &BootHandoffHint) -> Result<bool, DomainError> {
    let json = serde_json::to_string(hint)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "handoff hint encode failed"))?;
    let bytes = json.len();
    if bytes > BOOT_HANDOFF_MAX_BYTES {
        return Ok(false);
    }
    if bytes <= BOOT_HANDOFF_MAX_TOKENS {
        return Ok(true);
    }
    Ok(count_tokens(&json) <= BOOT_HANDOFF_MAX_TOKENS)
}

/// Truncates `s` to at most `max_bytes` UTF-8 bytes along a Unicode scalar boundary.
#[must_use]
pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}
