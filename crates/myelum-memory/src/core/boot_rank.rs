//! Boot candidate partitioning, scope filtering, and heat-based memory ranking.

use std::collections::BTreeSet;

use crate::contract::{
    BootHandoffHint, BootHotItem, DomainError, ErrorCode, MemoryKind, VerificationStatus,
    count_tokens,
};
use crate::core::boot::{
    BOOT_HANDOFF_MAX_BYTES, BOOT_HANDOFF_MAX_NEXT_STEPS, BOOT_HANDOFF_MAX_TOKENS,
    BOOT_HANDOFF_SUMMARY_FALLBACK_BYTES, BOOT_HANDOFF_SUMMARY_MIN_BYTES,
    BOOT_HANDOFF_VERIFICATION_MAX_BYTES, BootCandidate, BootHandoffCandidate,
};
use crate::core::boot_scope::{BootScopePlan, MemoryAffinity};
use crate::core::heat::{BOOT_MIN_HEAT, PIN_HEAT, compute_heat_with_outcomes};

/// Partitions active memories into mandatory pins and context-scoped heat-ranked ordinary items.
///
/// Pinned global memories and unscoped/global/safety-tagged memories are always preserved.
/// Unpinned project-tagged memories with zero overlap against an active handoff or explicit
/// focus/tags are filtered or demoted so unrelated sub-projects do not crowd the boot packet.
pub(crate) fn partition_and_rank_scoped(
    memories: &[BootCandidate],
    as_of_secs: i64,
    latest_handoff: Option<&BootHandoffCandidate>,
    focus: Option<&str>,
    focus_tags: &[String],
) -> (Vec<BootHotItem>, Vec<BootHotItem>, u32) {
    let scope = BootScopePlan::build(memories, latest_handoff, focus, focus_tags);
    let mut pins: Vec<BootHotItem> = Vec::new();
    let mut ordinary_rows: Vec<(u8, u16, bool, i64, BootHotItem)> = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut scoped_omitted: u32 = 0;

    for m in memories {
        if !seen_ids.insert(m.id.as_str()) {
            continue;
        }
        let path = (m.kind == MemoryKind::File)
            .then(|| m.evidence_path.clone())
            .flatten();
        if m.pinned {
            if m.scoped {
                scoped_omitted = scoped_omitted.saturating_add(1);
            } else {
                pins.push(hot_row(m, PIN_HEAT, path, true));
            }
            continue;
        }
        let heat = compute_heat_with_outcomes(m.kind, false, m.last_touch, as_of_secs, m.outcomes);
        if heat < BOOT_MIN_HEAT {
            continue;
        }
        let (tier, is_on_topic) = match scope.classify(m) {
            MemoryAffinity::OnTopic => (1u8, true),
            MemoryAffinity::Global => (1u8, false),
            MemoryAffinity::OffTopicDemote => (0u8, false),
            MemoryAffinity::OffTopicDrop => {
                scoped_omitted = scoped_omitted.saturating_add(1);
                continue;
            }
        };
        let item = hot_row(m, heat, path, false);
        ordinary_rows.push((tier, heat, is_on_topic, m.last_touch, item));
    }

    pins.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
    ordinary_rows.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| a.4.id.as_bytes().cmp(b.4.id.as_bytes()))
    });

    let ordinary = ordinary_rows
        .into_iter()
        .map(|(_, _, _, _, item)| item)
        .collect();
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

/// Keeps the full summary and whole steps in order before degrading to summary prefixes.
pub(crate) fn build_handoff_tiers(
    c: &BootHandoffCandidate,
) -> (BootHandoffHint, Vec<BootHandoffHint>) {
    let hint = |summary, next_steps, verification| BootHandoffHint {
        id: c.id.clone(),
        at: c.at.clone(),
        story: c.story.clone(),
        branch: c.branch.clone(),
        summary,
        next_steps,
        verification,
        tier: c.tier,
    };
    let rich = hint(
        c.summary.clone(),
        c.next_steps
            .iter()
            .take(BOOT_HANDOFF_MAX_NEXT_STEPS)
            .cloned()
            .collect(),
        c.verification
            .as_deref()
            .map(|v| truncate_utf8_bytes(v, BOOT_HANDOFF_VERIFICATION_MAX_BYTES)),
    );
    let mut fallbacks = Vec::with_capacity(rich.next_steps.len() + 2);
    for keep in (1..=rich.next_steps.len()).rev() {
        // Without verification the longest prefix is already rich.
        if keep == rich.next_steps.len() && rich.verification.is_none() {
            continue;
        }
        fallbacks.push(hint(
            c.summary.clone(),
            rich.next_steps[..keep].to_vec(),
            None,
        ));
    }
    for max_bytes in [
        BOOT_HANDOFF_SUMMARY_FALLBACK_BYTES,
        BOOT_HANDOFF_SUMMARY_MIN_BYTES,
    ] {
        let fb = hint(truncate_utf8_bytes(&c.summary, max_bytes), Vec::new(), None);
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
