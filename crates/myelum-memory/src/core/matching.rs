//! RT4a: match ranking and trimming rules.

use std::collections::BTreeSet;

use crate::contract::{
    DomainError, EffectiveBudget, EnvelopeOk, ErrorCode, ErrorDetails, MatchData, MatchItem,
    MatchReason, WIRE_VERSION, encode_envelope_with_lf, fits, retry_hint,
};
use crate::core::boot::truncate_utf8_bytes;

/// Most rows one `match` answers with.
const MAX_MATCH_ITEMS: usize = 8;
/// Most UTF-8 bytes of one row's text.
const MAX_MATCH_TEXT_BYTES: usize = 400;

/// One memory that speaks about the matched path, with its full text, before ranking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchCandidate {
    pub item: MatchItem,
    pub heat: u16,
}

/// Returns `true` when a memory's `scope_paths` apply to a story's touched/tracked paths.
/// Unscoped memories (`scope_paths.is_empty()`) are global and always match.
#[must_use]
pub fn scope_matches_story_paths(scope_paths: &[String], story_paths: &BTreeSet<String>) -> bool {
    if scope_paths.is_empty() {
        return true;
    }
    for scope in scope_paths {
        let prefix = scope.trim_end_matches('/');
        if prefix.is_empty() {
            return true;
        }
        for path in story_paths {
            if path == prefix
                || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
            {
                return true;
            }
        }
    }
    false
}

/// Drops the revisions in `exclude`, orders the rest by tier, heat and id, and keeps at most eight
/// rows of at most 400 text bytes. `omitted` counts the rows past the cap, never excluded ones.
#[must_use]
pub fn rank_matches(mut candidates: Vec<MatchCandidate>, exclude: &[String]) -> MatchData {
    candidates.retain(|c| !exclude.contains(&c.item.rev));
    candidates.sort_by(|a, b| {
        tier(&a.item)
            .cmp(&tier(&b.item))
            .then_with(|| b.heat.cmp(&a.heat))
            .then_with(|| a.item.id.cmp(&b.item.id))
    });
    let mut seen = std::collections::BTreeSet::new(); // A memory shows once, at its best tier.
    candidates.retain(|c| seen.insert(c.item.id.clone()));
    let omitted = candidates.len().saturating_sub(MAX_MATCH_ITEMS);
    MatchData {
        items: candidates
            .into_iter()
            .take(MAX_MATCH_ITEMS)
            .map(|c| trimmed(c.item))
            .collect(),
        omitted: u32::try_from(omitted).unwrap_or(u32::MAX),
    }
}

/// Lower tiers come first: a dead end, the file's own anchored rows, then scope.
fn tier(item: &MatchItem) -> u8 {
    match item.reason {
        MatchReason::DeadEnd => 0,
        MatchReason::Anchor => 1,
        MatchReason::Scope => 2,
    }
}

/// A row shows its title once (as boot does), then at most 400 bytes of the text.
fn trimmed(mut item: MatchItem) -> MatchItem {
    let body = item
        .title
        .as_deref()
        .and_then(|title| item.text.strip_prefix(title)?.strip_prefix('\n'));
    item.text = truncate_utf8_bytes(body.unwrap_or(&item.text), MAX_MATCH_TEXT_BYTES);
    item
}

/// Encodes the answer inside `budget`: drops lowest-ranked rows into `omitted` as needed. Fails
/// when not even the first row fits, so a small budget never reads as "nothing to know".
/// `truncated` is set for any drop, and when `incomplete` says rows may be missing.
pub fn pack_match_envelope(
    mut data: MatchData,
    incomplete: bool,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    loop {
        let env = EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            truncated: incomplete || data.omitted > 0,
            data: &data,
        };
        let (encoded, meas) = encode_envelope_with_lf(&env)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "match encode failed"))?;
        if fits(meas, budget) {
            return Ok(encoded);
        }
        if data.items.len() <= 1 {
            let needed = retry_hint(meas);
            return Err(DomainError::new(
                ErrorCode::BudgetTooSmall,
                "match payload exceeds budget",
            )
            .with_details(ErrorDetails {
                needed_tokens: Some(needed.tokens),
                needed_bytes: Some(needed.bytes),
                ..ErrorDetails::default()
            }));
        }
        data.items.pop();
        data.omitted = data.omitted.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{MatchCandidate, rank_matches, scope_matches_story_paths};
    use crate::contract::{MatchData, MatchItem, MatchReason, MemoryKind};

    fn row(id: &str, reason: MatchReason, heat: u16) -> MatchCandidate {
        MatchCandidate {
            item: MatchItem {
                id: id.to_owned(),
                rev: format!("rev-{id}"),
                kind: MemoryKind::Finding,
                title: None,
                text: format!("text {id}"),
                reason,
            },
            heat,
        }
    }

    fn anchored_rows(total: usize) -> Vec<MatchCandidate> {
        (0..total)
            .map(|n| row(&format!("M-{n}"), MatchReason::Anchor, 5))
            .collect()
    }

    fn ids(data: &MatchData) -> Vec<&str> {
        data.items.iter().map(|i| i.id.as_str()).collect()
    }

    #[test]
    fn tier_beats_heat_and_heat_beats_id() {
        let data = rank_matches(
            vec![
                row("A-SCOPE", MatchReason::Scope, 1_000),
                row("B-ANCHOR", MatchReason::Anchor, 10),
                row("C-ANCHOR", MatchReason::Anchor, 20),
                row("D-ANCHOR", MatchReason::Anchor, 20),
                row("E-ANCHOR", MatchReason::Anchor, 30),
                row("F-DEAD", MatchReason::DeadEnd, 1),
            ],
            &[],
        );
        let expected = [
            "F-DEAD", "E-ANCHOR", "C-ANCHOR", "D-ANCHOR", "B-ANCHOR", "A-SCOPE",
        ];
        assert_eq!(ids(&data), expected);
    }

    #[test]
    fn cap_counts_the_rows_past_eight() {
        for (total, shown, omitted) in [(7, 7, 0), (8, 8, 0), (9, 8, 1)] {
            let data = rank_matches(anchored_rows(total), &[]);
            let counts = (data.items.len(), data.omitted);
            assert_eq!(counts, (shown, omitted), "{total}");
        }
    }

    #[test]
    fn excluded_revs_are_dropped_before_the_cap() {
        let exclude = ["rev-M-0".to_owned(), "rev-absent".to_owned()];
        let data = rank_matches(anchored_rows(9), &exclude);
        assert_eq!(data.items.len(), 8);
        assert_eq!(data.items[0].id, "M-1");
        assert_eq!(data.omitted, 0);
    }

    #[test]
    fn a_memory_shows_once_at_its_best_tier_before_the_cap() {
        let mut candidates = anchored_rows(8);
        candidates.push(row("M-0", MatchReason::Scope, 5));
        candidates.push(row("M-1", MatchReason::Scope, 900));
        candidates.push(row("Z", MatchReason::Scope, 900));
        let data = rank_matches(candidates, &[]);
        assert_eq!(data.omitted, 1, "only Z is past the cap");
        assert!(
            data.items.iter().all(|i| i.reason == MatchReason::Anchor),
            "{data:?}"
        );
    }

    #[test]
    fn text_is_cut_at_400_bytes() {
        for (len, kept) in [(399, 399), (400, 400), (401, 400)] {
            let mut c = row("M", MatchReason::Anchor, 5);
            c.item.text = "x".repeat(len);
            let data = rank_matches(vec![c], &[]);
            assert_eq!(data.items[0].text.len(), kept, "{len}");
        }
    }

    #[test]
    fn only_a_whole_title_line_is_stripped() {
        for (text, shown) in [
            ("Title\nBody.", "Body."),
            ("Title and more.", "Title and more."),
            ("Other\nBody.", "Other\nBody."),
        ] {
            let mut c = row("M", MatchReason::Anchor, 5);
            c.item.title = Some("Title".to_owned());
            c.item.text = text.to_owned();
            let data = rank_matches(vec![c], &[]);
            assert_eq!(data.items[0].text, shown, "{text:?}");
        }
    }

    #[test]
    fn scope_prefix_matching_is_segment_aware() {
        let story_paths: BTreeSet<String> = [
            "crates/navo-fs/src/durable_replace.rs".to_owned(),
            "crates/navo-fs-extra/lib.rs".to_owned(),
        ]
        .into_iter()
        .collect();

        assert!(scope_matches_story_paths(&[], &story_paths));
        assert!(scope_matches_story_paths(
            &["crates/navo-fs".to_owned()],
            &story_paths
        ));
        assert!(scope_matches_story_paths(
            &["crates/navo-fs/src/durable_replace.rs".to_owned()],
            &story_paths
        ));
        assert!(!scope_matches_story_paths(
            &["crates/navo-ui".to_owned()],
            &story_paths
        ));

        let only_extra: BTreeSet<String> = ["crates/navo-fs-extra/lib.rs".to_owned()]
            .into_iter()
            .collect();
        assert!(
            !scope_matches_story_paths(&["crates/navo-fs".to_owned()], &only_extra),
            "prefix crates/navo-fs must not match sibling directory crates/navo-fs-extra"
        );
    }
}
