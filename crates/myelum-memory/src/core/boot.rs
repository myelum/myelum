//! Pure budget-packed `boot` packet assembly and graceful `latestHandoff` degradation.

use std::collections::BTreeSet;

use crate::contract::{
    BootData, BootFocus, BootHandoffHint, BootHotItem, BootReadyItem, DomainError, EffectiveBudget,
    ErrorCode, ErrorDetails, HandoffTier, MIN_BUDGET_BYTES, MIN_BUDGET_TOKENS, MemoryKind,
    OutcomeCounts, VerificationStatus, format_utc_timestamp,
};
use crate::core::boot_pack::{PreparedHotCache, measure_boot, pack_ordinary_hot, try_fit_boot};
pub use crate::core::boot_rank::truncate_utf8_bytes;
use crate::core::boot_rank::{
    build_handoff_tiers, cap_agent_rows, hint_within_cap, partition_and_rank,
};

/// Maximum ready stories offered to global/epic `boot` (`v1.2`).
pub const BOOT_MAX_READY_STORIES: usize = 5;
/// Maximum reference tokens permitted for the `latestHandoff` hint inside `boot`.
pub const BOOT_HANDOFF_MAX_TOKENS: usize = 1_536;
/// Maximum UTF-8 bytes permitted for the `latestHandoff` hint inside `boot`.
pub const BOOT_HANDOFF_MAX_BYTES: usize = 12_288;
/// Maximum `nextSteps` entries offered in the rich `latestHandoff` hint.
pub const BOOT_HANDOFF_MAX_NEXT_STEPS: usize = 3;
/// Maximum UTF-8 bytes of `verification` offered in the rich `latestHandoff` hint.
pub const BOOT_HANDOFF_VERIFICATION_MAX_BYTES: usize = 512;
/// First summary degradation prefix ceiling in UTF-8 bytes.
pub const BOOT_HANDOFF_SUMMARY_FALLBACK_BYTES: usize = 1_024;
/// Final summary degradation prefix ceiling in UTF-8 bytes before omission.
pub const BOOT_HANDOFF_SUMMARY_MIN_BYTES: usize = 120;

/// Active memory record projected for pure boot/decay ranking, including v1.6 row labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootCandidate {
    pub id: String,
    pub kind: MemoryKind,
    pub text: String,
    pub pinned: bool,
    pub last_touch: i64,
    pub story: Option<String>,
    pub evidence_path: Option<String>,
    pub title: Option<String>,
    pub origin: String,
    pub verification: VerificationStatus,
    /// True when the revision carries `scopePaths`; scoped pins leave the global pin tier.
    pub scoped: bool,
    pub draft: bool,
    pub expires_at: Option<i64>,
    pub outcomes: OutcomeCounts,
    pub contradicted_by: Vec<String>,
}

/// Optional boot scope resolved against the selected snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootScope {
    Global,
    Story {
        story_id: String,
    },
    Epic {
        epic_id: String,
        story_ids: BTreeSet<String>,
    },
}

/// Live unresolved handoff fields fetched for the single winning row before budget packing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootHandoffCandidate {
    pub id: String,
    pub at: String,
    pub story: Option<String>,
    pub branch: Option<String>,
    pub summary: String,
    pub next_steps: Vec<String>,
    pub verification: Option<String>,
    pub tier: HandoffTier,
}

/// Pure inputs required to pack a deterministic boot packet.
#[derive(Debug, Clone)]
pub struct BootPackInput {
    pub snapshot: String,
    pub as_of_secs: i64,
    pub scope: BootScope,
    pub focus: Option<BootFocus>,
    pub latest_handoff: Option<BootHandoffCandidate>,
    pub ready_stories: Vec<BootReadyItem>,
    pub active_memories: Vec<BootCandidate>,
    /// `bootAgentRows`: most rows from unpinned `agent` memories; 0 disables the cap.
    pub agent_row_cap: u16,
    pub budget: EffectiveBudget,
}

pub(crate) struct PackState {
    pub(crate) data: BootData,
    pub(crate) best_encoded: String,
    pub(crate) truncated: bool,
    pub(crate) budget: EffectiveBudget,
}

struct OptionalInputs<'a> {
    focus: Option<BootFocus>,
    ready_stories: Vec<BootReadyItem>,
    latest_handoff: Option<&'a BootHandoffCandidate>,
    ordinary: &'a [BootHotItem],
    early_exit_on_truncate: bool,
}

/// Packs the deterministic `boot` envelope in strict priority order under exact token/byte caps:
/// mandatory pins -> focus -> first ready story -> live `latestHandoff` -> remaining ready -> hot.
pub fn pack_boot_envelope(input: BootPackInput) -> Result<String, DomainError> {
    let as_of = format_utc_timestamp(input.as_of_secs);
    let (pins, mut ordinary, scoped_omitted) =
        partition_and_rank(&input.active_memories, &input.scope, input.as_of_secs);
    let agent_rows_omitted =
        cap_agent_rows(&mut ordinary, &input.active_memories, input.agent_row_cap);
    let pin_count = pins.len();
    let has_optional = input.focus.is_some()
        || !input.ready_stories.is_empty()
        || input.latest_handoff.is_some()
        || !ordinary.is_empty();

    let base = BootData {
        snapshot: input.snapshot,
        as_of,
        hot: Vec::new(),
        ready: Vec::new(),
        focus: None,
        latest_handoff: None,
        scoped_omitted,
        agent_rows_omitted,
    };
    let mut st = init_mandatory_pack(base.clone(), pins, has_optional, input.budget)?;
    let init_truncated = st.truncated;
    let mut hot_cache = PreparedHotCache::new(ordinary.len());
    let fallbacks = pack_optional_items(
        &mut st,
        OptionalInputs {
            focus: input.focus.clone(),
            ready_stories: input.ready_stories.clone(),
            latest_handoff: input.latest_handoff.as_ref(),
            ordinary: &ordinary,
            early_exit_on_truncate: !init_truncated,
        },
        &mut hot_cache,
    )?;
    if !st.truncated {
        return Ok(st.best_encoded);
    }
    if init_truncated {
        if !st.best_encoded.is_empty() {
            return Ok(st.best_encoded);
        }
        return finalize_truncated_boot(st.data, pin_count, fallbacks, st.budget);
    }
    // An omission is required, so the final envelope carries truncated:true. Repack in strict
    // priority order with that final flag: an item that failed only because truncated:false
    // costs one extra byte must be reconsidered instead of silently dropped.
    let mut final_hot = st.data.hot;
    final_hot.truncate(pin_count);
    let final_data = BootData {
        hot: final_hot,
        scoped_omitted: st.data.scoped_omitted,
        agent_rows_omitted: st.data.agent_rows_omitted,
        ..base
    };
    let best_encoded = try_fit_boot(&final_data, true, input.budget)?.unwrap_or_default();
    let mut final_st = PackState {
        data: final_data,
        best_encoded,
        truncated: true,
        budget: input.budget,
    };
    let fallbacks = pack_optional_items(
        &mut final_st,
        OptionalInputs {
            focus: input.focus,
            ready_stories: input.ready_stories,
            latest_handoff: input.latest_handoff.as_ref(),
            ordinary: &ordinary,
            early_exit_on_truncate: false,
        },
        &mut hot_cache,
    )?;
    if !final_st.best_encoded.is_empty() {
        return Ok(final_st.best_encoded);
    }
    finalize_truncated_boot(final_st.data, pin_count, fallbacks, input.budget)
}

/// Greedy optional-item packing in strict priority order, measuring with the state's current
/// `truncated` flag; returns the unused handoff degradation tiers for final fallback.
fn pack_optional_items(
    st: &mut PackState,
    opts: OptionalInputs<'_>,
    hot_cache: &mut PreparedHotCache,
) -> Result<Vec<BootHandoffHint>, DomainError> {
    if let Some(focus) = opts.focus {
        st.data.focus = Some(focus);
        if let Some(enc) = try_fit_boot(&st.data, st.truncated, st.budget)? {
            st.best_encoded = enc;
        } else {
            st.data.focus = None;
            st.truncated = true;
            if opts.early_exit_on_truncate {
                return Ok(Vec::new());
            }
        }
    }

    let mut ready_iter = opts.ready_stories.into_iter();
    if let Some(first_ready) = ready_iter.next() {
        try_push_ready(st, first_ready)?;
        if opts.early_exit_on_truncate && st.truncated {
            return Ok(Vec::new());
        }
    }
    let handoff_fallbacks =
        pack_handoff_hint(st, opts.latest_handoff, opts.early_exit_on_truncate)?;
    if opts.early_exit_on_truncate && st.truncated {
        return Ok(Vec::new());
    }
    for ready in ready_iter {
        try_push_ready(st, ready)?;
        if opts.early_exit_on_truncate && st.truncated {
            return Ok(Vec::new());
        }
    }
    pack_ordinary_hot(st, opts.ordinary, hot_cache, opts.early_exit_on_truncate)?;
    Ok(handoff_fallbacks)
}

fn try_fit_mandatory(
    data: &BootData,
    has_optional: bool,
    budget: EffectiveBudget,
) -> Result<Option<PackState>, DomainError> {
    if let Some(enc) = try_fit_boot(data, false, budget)? {
        return Ok(Some(PackState {
            data: data.clone(),
            best_encoded: enc,
            truncated: false,
            budget,
        }));
    }
    if has_optional && let Some(enc) = try_fit_boot(data, true, budget)? {
        return Ok(Some(PackState {
            data: data.clone(),
            best_encoded: enc,
            truncated: true,
            budget,
        }));
    }
    Ok(None)
}

fn init_mandatory_pack(
    mut data: BootData,
    pins: Vec<BootHotItem>,
    has_optional: bool,
    budget: EffectiveBudget,
) -> Result<PackState, DomainError> {
    let mut empty_floor = data.clone();
    empty_floor.scoped_omitted = 0;
    empty_floor.agent_rows_omitted = 0;
    let empty_fits = try_fit_boot(&empty_floor, false, budget)?.is_some()
        || (has_optional && try_fit_boot(&empty_floor, true, budget)?.is_some());
    if !empty_fits {
        empty_floor.hot = pins.iter().map(BootHotItem::to_v15_shape).collect();
        let meas = measure_boot(&empty_floor, has_optional)?;
        return Err(budget_too_small_error(meas.tokens, meas.bytes));
    }

    data.hot = pins;
    if let Some(st) = try_fit_mandatory(&data, has_optional, budget)? {
        return Ok(st);
    }
    // Strip optional v1.6 metadata first while preserving `pinned: true` for downstream tools.
    data.hot = data
        .hot
        .iter()
        .map(BootHotItem::to_compact_keeping_pin)
        .collect();
    if let Some(st) = try_fit_mandatory(&data, has_optional, budget)? {
        return Ok(st);
    }
    // v1.6 row labels (including `pinned:true`) can push legacy pins over the cap; fall back to
    // the admitted 1.5 row shape.
    data.hot = data.hot.iter().map(BootHotItem::to_v15_shape).collect();
    if let Some(st) = try_fit_mandatory(&data, has_optional, budget)? {
        return Ok(st);
    }
    // Legacy pin sets admitted before v1.7.2 reserved counter headroom may overflow when
    // `scopedOmitted`/`agentRowsOmitted` are emitted. Dropping those counters degrades the
    // response, so mark `truncated: true` rather than claiming an untruncated packet.
    let mut dropped_counters = false;
    if data.scoped_omitted > 0 || data.agent_rows_omitted > 0 {
        data.scoped_omitted = 0;
        data.agent_rows_omitted = 0;
        dropped_counters = true;
        if let Some(enc) = try_fit_boot(&data, true, budget)? {
            return Ok(PackState {
                data,
                best_encoded: enc,
                truncated: true,
                budget,
            });
        }
    }
    let meas = measure_boot(&data, has_optional || dropped_counters)?;
    Err(pins_over_budget_error(meas.tokens, meas.bytes))
}

fn try_push_ready(st: &mut PackState, item: BootReadyItem) -> Result<(), DomainError> {
    st.data.ready.push(item);
    if let Some(enc) = try_fit_boot(&st.data, st.truncated, st.budget)? {
        st.best_encoded = enc;
    } else {
        st.data.ready.pop();
        st.truncated = true;
    }
    Ok(())
}

fn pack_handoff_hint(
    st: &mut PackState,
    candidate: Option<&BootHandoffCandidate>,
    early_exit_on_truncate: bool,
) -> Result<Vec<BootHandoffHint>, DomainError> {
    let Some(cand) = candidate else {
        return Ok(Vec::new());
    };
    let (rich, fallbacks) = build_handoff_tiers(cand);
    if hint_within_cap(&rich)? {
        st.data.latest_handoff = Some(rich);
        if let Some(enc) = try_fit_boot(&st.data, st.truncated, st.budget)? {
            st.best_encoded = enc;
            return Ok(fallbacks);
        }
    }
    st.truncated = true;
    if early_exit_on_truncate {
        st.data.latest_handoff = None;
        return Ok(Vec::new());
    }
    for (idx, fb) in fallbacks.iter().enumerate() {
        if !hint_within_cap(fb)? {
            continue;
        }
        st.data.latest_handoff = Some(fb.clone());
        if let Some(enc) = try_fit_boot(&st.data, true, st.budget)? {
            st.best_encoded = enc;
            return Ok(fallbacks[idx + 1..].to_vec());
        }
    }
    st.data.latest_handoff = None;
    Ok(Vec::new())
}

fn finalize_truncated_boot(
    mut data: BootData,
    pin_count: usize,
    handoff_fallbacks: Vec<BootHandoffHint>,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    if let Some(enc) = try_fit_boot(&data, true, budget)? {
        return Ok(enc);
    }
    while data.hot.len() > pin_count {
        data.hot.pop();
        if let Some(enc) = try_fit_boot(&data, true, budget)? {
            return Ok(enc);
        }
    }
    while data.ready.len() > 1 {
        data.ready.pop();
        if let Some(enc) = try_fit_boot(&data, true, budget)? {
            return Ok(enc);
        }
    }
    if data.latest_handoff.is_some() {
        for fb in handoff_fallbacks {
            if !hint_within_cap(&fb)? {
                continue;
            }
            data.latest_handoff = Some(fb);
            if let Some(enc) = try_fit_boot(&data, true, budget)? {
                return Ok(enc);
            }
        }
        data.latest_handoff = None;
        if let Some(enc) = try_fit_boot(&data, true, budget)? {
            return Ok(enc);
        }
    }
    if !data.ready.is_empty() {
        data.ready.clear();
        if let Some(enc) = try_fit_boot(&data, true, budget)? {
            return Ok(enc);
        }
    }
    if data.focus.is_some() {
        data.focus = None;
        if let Some(enc) = try_fit_boot(&data, true, budget)? {
            return Ok(enc);
        }
    }
    let meas = measure_boot(&data, true)?;
    let empty = BootData {
        snapshot: data.snapshot,
        as_of: data.as_of,
        hot: Vec::new(),
        ready: Vec::new(),
        focus: None,
        latest_handoff: None,
        scoped_omitted: data.scoped_omitted,
        agent_rows_omitted: data.agent_rows_omitted,
    };
    if try_fit_boot(&empty, true, budget)?.is_some() {
        Err(pins_over_budget_error(meas.tokens, meas.bytes))
    } else {
        Err(budget_too_small_error(meas.tokens, meas.bytes))
    }
}

fn budget_too_small_error(needed_tokens: usize, needed_bytes: usize) -> DomainError {
    DomainError::new(
        ErrorCode::BudgetTooSmall,
        "mandatory boot envelope exceeds budget",
    )
    .with_details(ErrorDetails {
        needed_tokens: Some(needed_tokens.max(MIN_BUDGET_TOKENS)),
        needed_bytes: Some(needed_bytes.max(MIN_BUDGET_BYTES)),
        ..ErrorDetails::default()
    })
}

fn pins_over_budget_error(needed_tokens: usize, needed_bytes: usize) -> DomainError {
    DomainError::new(ErrorCode::PinsOverBudget, "active pins exceed boot budget").with_details(
        ErrorDetails {
            needed_tokens: Some(needed_tokens.max(MIN_BUDGET_TOKENS)),
            needed_bytes: Some(needed_bytes.max(MIN_BUDGET_BYTES)),
            ..ErrorDetails::default()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{
        EnvelopeOk, MIN_BUDGET_BYTES, MIN_BUDGET_TOKENS, TicketKind, WIRE_VERSION, count_tokens,
        encode_envelope_with_lf,
    };
    use proptest::prelude::*;

    fn base_input() -> BootPackInput {
        BootPackInput {
            snapshot: "a".repeat(64),
            as_of_secs: 1_795_700_000,
            scope: BootScope::Global,
            focus: None,
            latest_handoff: None,
            ready_stories: Vec::new(),
            active_memories: Vec::new(),
            agent_row_cap: 0,
            budget: EffectiveBudget {
                tokens: 32_768,
                bytes: 262_144,
            },
        }
    }

    fn pin_candidate(text: String) -> BootCandidate {
        BootCandidate {
            id: "P1".to_owned(),
            kind: MemoryKind::Invariant,
            text,
            pinned: true,
            last_touch: 1_795_700_000,
            story: None,
            evidence_path: None,
            title: None,
            origin: "agent".to_owned(),
            verification: VerificationStatus::Unverified,
            scoped: false,
            draft: false,
            expires_at: None,
            outcomes: OutcomeCounts::default(),
            contradicted_by: Vec::new(),
        }
    }

    fn ordinary_candidate(
        id: &str,
        kind: MemoryKind,
        text: &str,
        story: Option<String>,
    ) -> BootCandidate {
        BootCandidate {
            id: id.to_owned(),
            kind,
            text: text.to_owned(),
            pinned: false,
            last_touch: 1_795_700_000,
            story,
            evidence_path: None,
            title: None,
            origin: "agent".to_owned(),
            verification: VerificationStatus::Unverified,
            scoped: false,
            draft: false,
            expires_at: None,
            outcomes: OutcomeCounts::default(),
            contradicted_by: Vec::new(),
        }
    }

    fn empty_boot_data(snapshot: &str, as_of: &str) -> BootData {
        BootData {
            snapshot: snapshot.to_owned(),
            as_of: as_of.to_owned(),
            hot: Vec::new(),
            ready: Vec::new(),
            focus: None,
            latest_handoff: None,
            scoped_omitted: 0,
            agent_rows_omitted: 0,
        }
    }

    #[test]
    fn budget_error_retry_hints_clamp_to_wire_floors_in_both_dimensions() {
        // Byte-only overflow: token-cheap but byte-heavy pin overflows a 512-byte cap while
        // its measured token need stays below the 128-token wire floor.
        let mut byte_only = base_input();
        byte_only.active_memories = vec![pin_candidate("a".repeat(400))];
        byte_only.budget = EffectiveBudget {
            tokens: 32_768,
            bytes: 512,
        };
        let err = pack_boot_envelope(byte_only.clone()).unwrap_err();
        assert_eq!(err.code, ErrorCode::PinsOverBudget);
        let d = err.details.as_ref().unwrap();
        assert!(
            d.needed_tokens.unwrap() >= MIN_BUDGET_TOKENS,
            "byte-only overflow must not suggest sub-floor neededTokens: {d:?}"
        );
        assert!(d.needed_bytes.unwrap() > 512);
        let mut retry = byte_only;
        retry.budget = EffectiveBudget {
            tokens: d.needed_tokens.unwrap(),
            bytes: d.needed_bytes.unwrap(),
        };
        assert!(pack_boot_envelope(retry).is_ok());

        // Token-only overflow: dense punctuation pin overflows a 128-token cap while its
        // measured byte need stays below the 512-byte wire floor.
        let mut token_only = base_input();
        token_only.active_memories = vec![pin_candidate("!@#$%^&*()".repeat(26))];
        token_only.budget = EffectiveBudget {
            tokens: 128,
            bytes: 2_000,
        };
        let err = pack_boot_envelope(token_only.clone()).unwrap_err();
        assert_eq!(err.code, ErrorCode::PinsOverBudget);
        let d = err.details.as_ref().unwrap();
        assert!(d.needed_tokens.unwrap() > 128);
        assert!(
            d.needed_bytes.unwrap() >= MIN_BUDGET_BYTES,
            "token-only overflow must not suggest sub-floor neededBytes: {d:?}"
        );
        let mut retry = token_only;
        retry.budget = EffectiveBudget {
            tokens: d.needed_tokens.unwrap(),
            bytes: d.needed_bytes.unwrap(),
        };
        assert!(pack_boot_envelope(retry).is_ok());

        // BudgetTooSmall (empty envelope cannot fit) also clamps both retry dimensions.
        let mut tiny = base_input();
        tiny.budget = EffectiveBudget {
            tokens: 10,
            bytes: 50,
        };
        let err = pack_boot_envelope(tiny.clone()).unwrap_err();
        assert_eq!(err.code, ErrorCode::BudgetTooSmall);
        let d = err.details.as_ref().unwrap();
        assert!(d.needed_tokens.unwrap() >= MIN_BUDGET_TOKENS);
        assert!(d.needed_bytes.unwrap() >= MIN_BUDGET_BYTES);
        tiny.budget = EffectiveBudget {
            tokens: d.needed_tokens.unwrap(),
            bytes: d.needed_bytes.unwrap(),
        };
        assert!(pack_boot_envelope(tiny).is_ok());
    }

    /// Exact byte budget of `data` encoded with the final `truncated: true` flag.
    fn true_flag_boundary_budget(data: &BootData) -> EffectiveBudget {
        let meas = measure_boot(data, true).unwrap();
        EffectiveBudget {
            tokens: 32_768,
            bytes: meas.bytes,
        }
    }

    #[test]
    fn optional_items_failing_by_one_byte_under_false_are_kept_under_final_true() {
        let t0 = 1_795_700_000;
        let snapshot = "a".repeat(64);
        let as_of = format_utc_timestamp(t0);

        // Focus: fits with truncated:true but exceeds the cap by exactly 1 byte with false.
        let focus = BootFocus {
            kind: TicketKind::Story,
            id: "S1".to_owned(),
            title: "Boundary focus story".to_owned(),
        };
        let with_focus = BootData {
            focus: Some(focus.clone()),
            ..empty_boot_data(&snapshot, &as_of)
        };
        let mut input = base_input();
        input.focus = Some(focus);
        input.budget = true_flag_boundary_budget(&with_focus);
        let enc = pack_boot_envelope(input).unwrap();
        let v: serde_json::Value = serde_json::from_str(&enc).unwrap();
        assert_eq!(v["truncated"], true);
        assert_eq!(
            v["data"]["focus"]["id"], "S1",
            "focus failing by 1 byte under truncated:false must be kept under final true: {enc}"
        );
        assert_eq!(enc.len(), true_flag_boundary_budget(&with_focus).bytes);

        // First ready story: same 1-byte boundary.
        let ready = BootReadyItem {
            id: "S2".to_owned(),
            title: "Boundary ready story".to_owned(),
            epic: "E1".to_owned(),
            priority: 2,
        };
        let with_ready = BootData {
            ready: vec![ready.clone()],
            ..empty_boot_data(&snapshot, &as_of)
        };
        let mut input = base_input();
        input.ready_stories = vec![ready];
        input.budget = true_flag_boundary_budget(&with_ready);
        let enc = pack_boot_envelope(input).unwrap();
        let v: serde_json::Value = serde_json::from_str(&enc).unwrap();
        assert_eq!(v["truncated"], true);
        assert_eq!(
            v["data"]["ready"][0]["id"], "S2",
            "first ready failing by 1 byte under false must be kept under final true: {enc}"
        );

        // Rich handoff hint: same 1-byte boundary.
        let cand = BootHandoffCandidate {
            id: "7".to_owned(),
            at: as_of.clone(),
            story: None,
            branch: None,
            summary: "Boundary handoff summary".to_owned(),
            next_steps: vec!["next".to_owned()],
            verification: Some("ok".to_owned()),
            tier: HandoffTier::Rich,
        };
        let (rich, _) = build_handoff_tiers(&cand);
        let with_hint = BootData {
            latest_handoff: Some(rich),
            ..empty_boot_data(&snapshot, &as_of)
        };
        let mut input = base_input();
        input.latest_handoff = Some(cand);
        input.budget = true_flag_boundary_budget(&with_hint);
        let enc = pack_boot_envelope(input).unwrap();
        let v: serde_json::Value = serde_json::from_str(&enc).unwrap();
        assert_eq!(v["truncated"], true);
        assert_eq!(
            v["data"]["latestHandoff"]["id"], "7",
            "rich hint failing by 1 byte under false must be kept under final true: {enc}"
        );
    }

    #[test]
    fn boot_story_scope_excludes_other_stories_and_enforces_exact_budget() {
        let t0 = 1_795_700_000;
        let input = BootPackInput {
            snapshot: "a".repeat(64),
            as_of_secs: t0,
            scope: BootScope::Story {
                story_id: "S42".to_owned(),
            },
            focus: Some(BootFocus {
                kind: TicketKind::Story,
                id: "S42".to_owned(),
                title: "Test same-size edits".to_owned(),
            }),
            latest_handoff: None,
            ready_stories: Vec::new(),
            active_memories: vec![
                {
                    let mut inv1 = pin_candidate("Never drop user data".to_owned());
                    inv1.id = "INV1".to_owned();
                    inv1.last_touch = t0 - 86_400 * 500;
                    inv1
                },
                ordinary_candidate(
                    "D_OTHER",
                    MemoryKind::Decision,
                    "Belongs to another story",
                    Some("S99".to_owned()),
                ),
                ordinary_candidate(
                    "D_S42",
                    MemoryKind::Decision,
                    "Verify live bytes even when size and mtime match",
                    Some("S42".to_owned()),
                ),
                ordinary_candidate("D_GLOBAL", MemoryKind::Decision, "Global decision", None),
            ],
            agent_row_cap: 0,
            budget: EffectiveBudget {
                tokens: 500,
                bytes: 2_048,
            },
        };
        let encoded = pack_boot_envelope(input).unwrap();
        assert!(encoded.contains("INV1"));
        assert!(encoded.contains("D_S42"));
        assert!(encoded.contains("D_GLOBAL"));
        assert!(!encoded.contains("D_OTHER"));
        assert!(count_tokens(&encoded) <= 500);
        assert!(encoded.len() <= 2_048);
    }

    #[test]
    fn empty_envelope_failure_returns_budget_too_small_while_pin_overflow_returns_pins_over_budget()
    {
        let t0 = 1_795_700_000;
        let tiny_empty = BootPackInput {
            snapshot: "a".repeat(64),
            as_of_secs: t0,
            scope: BootScope::Global,
            focus: None,
            latest_handoff: None,
            ready_stories: Vec::new(),
            active_memories: Vec::new(),
            agent_row_cap: 0,
            budget: EffectiveBudget {
                tokens: 10,
                bytes: 50,
            },
        };
        let err_empty = pack_boot_envelope(tiny_empty).unwrap_err();
        assert_eq!(err_empty.code, ErrorCode::BudgetTooSmall);
        let d_empty = err_empty.details.as_ref().unwrap();
        let retry_empty = pack_boot_envelope(BootPackInput {
            snapshot: "a".repeat(64),
            as_of_secs: t0,
            scope: BootScope::Global,
            focus: None,
            latest_handoff: None,
            ready_stories: Vec::new(),
            active_memories: Vec::new(),
            agent_row_cap: 0,
            budget: EffectiveBudget {
                tokens: d_empty.needed_tokens.unwrap(),
                bytes: d_empty.needed_bytes.unwrap(),
            },
        });
        assert!(retry_empty.is_ok());

        let pin_input = BootPackInput {
            snapshot: "a".repeat(64),
            as_of_secs: t0,
            scope: BootScope::Global,
            focus: None,
            latest_handoff: None,
            ready_stories: Vec::new(),
            active_memories: vec![BootCandidate {
                id: "P1".to_owned(),
                kind: MemoryKind::Invariant,
                text: "W".repeat(400),
                pinned: true,
                last_touch: t0,
                story: None,
                evidence_path: None,
                title: None,
                origin: "agent".to_owned(),
                verification: VerificationStatus::Unverified,
                scoped: false,
                draft: false,
                expires_at: None,
                outcomes: OutcomeCounts::default(),
                contradicted_by: Vec::new(),
            }],
            agent_row_cap: 0,
            budget: EffectiveBudget {
                tokens: 128,
                bytes: 512,
            },
        };
        let err_pin = pack_boot_envelope(pin_input.clone()).unwrap_err();
        assert_eq!(err_pin.code, ErrorCode::PinsOverBudget);
        let d_pin = err_pin.details.as_ref().unwrap();
        let mut retry_pin = pin_input;
        retry_pin.budget = EffectiveBudget {
            tokens: d_pin.needed_tokens.unwrap(),
            bytes: d_pin.needed_bytes.unwrap(),
        };
        assert!(pack_boot_envelope(retry_pin).is_ok());
    }

    #[test]
    fn hint_cap_1536_tokens_degrades_oversize_rich_hint_even_under_max_budget() {
        let t0 = 1_795_700_000;
        let dense_summary = "a!b@".repeat(1_024); // 4,096 B, >2,000 tokens
        let encoded = pack_boot_envelope(BootPackInput {
            snapshot: "a".repeat(64),
            as_of_secs: t0,
            scope: BootScope::Global,
            focus: None,
            latest_handoff: Some(BootHandoffCandidate {
                id: "1".to_owned(),
                at: format_utc_timestamp(t0),
                story: None,
                branch: None,
                summary: dense_summary.clone(),
                next_steps: vec!["step 1".to_owned()],
                verification: Some("ok".to_owned()),
                tier: HandoffTier::Rich,
            }),
            ready_stories: Vec::new(),
            active_memories: Vec::new(),
            agent_row_cap: 0,
            budget: EffectiveBudget {
                tokens: 32_768,
                bytes: 262_144,
            },
        })
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(v["truncated"], true);
        let hint = &v["data"]["latestHandoff"];
        let hint_str = serde_json::to_string(hint).unwrap();
        assert!(count_tokens(&hint_str) <= BOOT_HANDOFF_MAX_TOKENS);
        assert!(hint_str.len() <= BOOT_HANDOFF_MAX_BYTES);
        assert!(hint["summary"].as_str().unwrap().len() <= BOOT_HANDOFF_SUMMARY_FALLBACK_BYTES);
        assert!(hint.get("nextSteps").is_none());
    }

    #[test]
    fn hot_loop_byte_impossible_candidates_are_skipped_without_losing_fitting_items() {
        // Nearly-full packet: pins fill the byte budget so every 500-byte hot candidate is
        // byte-impossible; a final tiny candidate must still be considered and packed.
        let mut input = base_input();
        input.active_memories = vec![pin_candidate("a".repeat(3_000))];
        for i in 0..50 {
            input.active_memories.push(BootCandidate {
                id: format!("H{i:02}"),
                kind: MemoryKind::Finding,
                text: "b".repeat(500),
                pinned: false,
                last_touch: input.as_of_secs,
                story: None,
                evidence_path: None,
                title: None,
                origin: "agent".to_owned(),
                verification: VerificationStatus::Unverified,
                scoped: false,
                draft: false,
                expires_at: None,
                outcomes: OutcomeCounts::default(),
                contradicted_by: Vec::new(),
            });
        }
        input.active_memories.push(BootCandidate {
            id: "H_TINY".to_owned(),
            kind: MemoryKind::Finding,
            text: "tiny".to_owned(),
            pinned: false,
            last_touch: input.as_of_secs,
            story: None,
            evidence_path: None,
            title: None,
            origin: "agent".to_owned(),
            verification: VerificationStatus::Unverified,
            scoped: false,
            draft: false,
            expires_at: None,
            outcomes: OutcomeCounts::default(),
            contradicted_by: Vec::new(),
        });
        let pins_only = BootData {
            snapshot: input.snapshot.clone(),
            as_of: format_utc_timestamp(input.as_of_secs),
            hot: vec![BootHotItem {
                id: "P1".to_owned(),
                kind: MemoryKind::Invariant,
                text: "a".repeat(3_000),
                heat: crate::core::heat::PIN_HEAT,
                path: None,
                title: None,
                pinned: true,
                origin: None,
                verification_status: None,
                contradicted_by: Vec::new(),
                legacy_text: None,
            }],
            ready: Vec::new(),
            focus: None,
            latest_handoff: None,
            scoped_omitted: 0,
            agent_rows_omitted: 0,
        };
        let pins_bytes = measure_boot(&pins_only, true).unwrap().bytes;
        input.budget = EffectiveBudget {
            tokens: 32_768,
            bytes: pins_bytes + 60,
        };
        let enc = pack_boot_envelope(input).unwrap();
        assert!(enc.len() <= pins_bytes + 60);
        assert!(
            enc.contains("H_TINY"),
            "tiny fitting candidate must survive byte pruning: {enc}"
        );
        assert!(!enc.contains("H00"));
    }

    fn encoded_false(data: &BootData) -> String {
        encode_envelope_with_lf(&EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            data,
            truncated: false,
        })
        .unwrap()
        .0
    }

    #[test]
    fn v16_agent_row_cap_count_survives_budget_truncation() {
        let mut input = base_input();
        let text = "long agent row ".repeat(20);
        for id in ["F1", "F2", "F3"] {
            input
                .active_memories
                .push(ordinary_candidate(id, MemoryKind::Finding, &text, None));
        }
        input.agent_row_cap = 2;
        input.budget = EffectiveBudget {
            tokens: 32_768,
            bytes: 600,
        };
        let encoded = pack_boot_envelope(input).unwrap();
        let env: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(env["truncated"], true, "{env}");
        assert_eq!(env["data"]["hot"].as_array().unwrap().len(), 1, "{env}");
        assert_eq!(env["data"]["agentRowsOmitted"], 1, "{env}");
    }

    #[test]
    fn v16_pins_fall_back_to_15_row_shape_only_when_rich_shape_overflows() {
        let t0 = 1_795_700_000;
        let title = "A long pin title adding many bytes and tokens to the row".to_owned();
        let mut rich = pin_candidate(format!("{title}\nBody line stays."));
        rich.title = Some(title.clone());
        rich.origin = "owner".to_owned();
        rich.verification = VerificationStatus::Verified;

        let rich_row = BootHotItem {
            id: "P1".to_owned(),
            kind: MemoryKind::Invariant,
            text: "Body line stays.".to_owned(),
            heat: crate::core::heat::PIN_HEAT,
            path: None,
            title: Some(title.clone()),
            pinned: true,
            origin: Some("owner".to_owned()),
            verification_status: Some(VerificationStatus::Verified),
            contradicted_by: Vec::new(),
            legacy_text: Some(format!("{title}\nBody line stays.")),
        };
        let rich_data = BootData {
            snapshot: "a".repeat(64),
            as_of: format_utc_timestamp(t0),
            hot: vec![rich_row.clone()],
            ready: Vec::new(),
            focus: None,
            latest_handoff: None,
            scoped_omitted: 0,
            agent_rows_omitted: 0,
        };
        // The 1.5 fallback must restore the title line: 1.5 printed the full stored text.
        let legacy_data = BootData {
            hot: vec![BootHotItem {
                id: "P1".to_owned(),
                kind: MemoryKind::Invariant,
                text: format!("{title}\nBody line stays."),
                heat: crate::core::heat::PIN_HEAT,
                path: None,
                title: None,
                pinned: false,
                origin: None,
                verification_status: None,
                contradicted_by: Vec::new(),
                legacy_text: None,
            }],
            ..rich_data.clone()
        };
        let rich_meas = measure_boot(&rich_data, false).unwrap();
        let legacy_meas = measure_boot(&legacy_data, false).unwrap();
        assert!(
            rich_meas.bytes > legacy_meas.bytes && rich_meas.tokens > legacy_meas.tokens,
            "v1.6 labels must cost bytes and tokens: {rich_meas:?} vs {legacy_meas:?}"
        );
        let rich_enc = encoded_false(&rich_data);
        let legacy_enc = encoded_false(&legacy_data);

        let mut input = base_input();
        input.active_memories = vec![rich];

        // Ample budget: the rich v1.6 row shape is emitted verbatim.
        input.budget = EffectiveBudget {
            tokens: rich_meas.tokens,
            bytes: rich_meas.bytes,
        };
        assert_eq!(pack_boot_envelope(input.clone()).unwrap(), rich_enc);

        // Tight budget: only the 1.5 shape fits, so pins emit in that shape without error.
        input.budget = EffectiveBudget {
            tokens: legacy_meas.tokens,
            bytes: legacy_meas.bytes,
        };
        assert_eq!(pack_boot_envelope(input.clone()).unwrap(), legacy_enc);

        // Below the 1.5 floor the packer still reports pins_over_budget with the fallback floor hint.
        input.budget = EffectiveBudget {
            tokens: legacy_meas.tokens,
            bytes: legacy_meas.bytes - 1,
        };
        let err = pack_boot_envelope(input).unwrap_err();
        assert_eq!(err.code, ErrorCode::PinsOverBudget);
        let details = err.details.expect("retry details");
        assert_eq!(
            details.needed_bytes,
            Some(legacy_meas.bytes.max(MIN_BUDGET_BYTES))
        );
    }

    #[test]
    fn v172_three_global_pins_plus_scoped_pin_fit_admission_cap_and_report_accurate_fallback_hint()
    {
        use crate::contract::{
            PIN_ADMISSION_MAX_BYTES, PIN_ADMISSION_MAX_TOKENS, check_pin_admission,
        };

        let make_global = |id: &str, len: usize| {
            let mut text = String::with_capacity(len);
            text.push('a');
            text.extend(std::iter::repeat_n(' ', len - 1));
            assert_eq!(text.len(), len);
            let mut c = pin_candidate(text);
            c.id = id.to_owned();
            c
        };

        let p1 = make_global("P1", 4_096);
        let p2 = make_global("P2", 4_096);
        let p3 = make_global("P3", 3_765);
        let mut scoped_pin = pin_candidate("Scoped pin note".to_owned());
        scoped_pin.id = "PS1".to_owned();
        scoped_pin.scoped = true;

        // Future admission now reserves counter headroom, so this pre-v1.7.2 legacy witness is
        // rejected for new commits while still booting cleanly with `truncated: true` if already stored.
        let v15_pins: Vec<BootHotItem> = [&p1, &p2, &p3]
            .iter()
            .map(|c| BootHotItem {
                id: c.id.clone(),
                kind: c.kind,
                text: c.text.clone(),
                heat: crate::core::heat::PIN_HEAT,
                path: None,
                title: None,
                pinned: false,
                origin: None,
                verification_status: None,
                contradicted_by: Vec::new(),
                legacy_text: None,
            })
            .collect();
        let over = check_pin_admission(&v15_pins).unwrap_err();
        assert!(over.bytes > PIN_ADMISSION_MAX_BYTES);

        let mut input = base_input();
        input.active_memories = vec![p1, p2, p3, scoped_pin];

        // Legacy global boot at the exact 1,536 / 12,288 ceiling succeeds AND marks `truncated: true`
        // because `scopedOmitted` had to be dropped to fit.
        input.budget = EffectiveBudget {
            tokens: PIN_ADMISSION_MAX_TOKENS,
            bytes: PIN_ADMISSION_MAX_BYTES,
        };
        let encoded = pack_boot_envelope(input.clone()).expect("legacy pins must fit boot");
        assert_eq!(encoded.len(), PIN_ADMISSION_MAX_BYTES - 1);
        assert!(count_tokens(&encoded) <= PIN_ADMISSION_MAX_TOKENS);
        let parsed: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(parsed["truncated"], true, "{parsed}");
        assert_eq!(parsed["data"]["hot"].as_array().unwrap().len(), 3);
        assert!(parsed["data"].get("scopedOmitted").is_none());

        // 1 byte below the degraded floor: error hint reports the exact 12,287-byte degraded floor.
        input.budget = EffectiveBudget {
            tokens: PIN_ADMISSION_MAX_TOKENS,
            bytes: PIN_ADMISSION_MAX_BYTES - 2,
        };
        let err = pack_boot_envelope(input.clone()).unwrap_err();
        assert_eq!(err.code, ErrorCode::PinsOverBudget);
        let details = err.details.expect("retry details");
        assert_eq!(details.needed_bytes, Some(PIN_ADMISSION_MAX_BYTES - 1));
        input.budget = EffectiveBudget {
            tokens: details.needed_tokens.unwrap(),
            bytes: details.needed_bytes.unwrap(),
        };
        let retried = pack_boot_envelope(input.clone()).unwrap();
        let retried_json: serde_json::Value = serde_json::from_str(&retried).unwrap();
        assert_eq!(retried_json["truncated"], true);

        // Under default ample budget, `scopedOmitted` is preserved with `truncated: false`.
        input.budget = EffectiveBudget {
            tokens: 4_096,
            bytes: 32_768,
        };
        let ample = pack_boot_envelope(input).unwrap();
        let ample_json: serde_json::Value = serde_json::from_str(&ample).unwrap();
        assert_eq!(ample_json["truncated"], false);
        assert_eq!(ample_json["data"]["scopedOmitted"], 1);
    }

    #[test]
    fn v172_hint_within_cap_fast_path_matches_exact_tokenization() {
        let cases = vec![
            String::new(),
            "short summary".to_owned(),
            "a".repeat(1_400),
            "a".repeat(1_536),
            " ".repeat(4_000),
            "x!y@".repeat(450),
            "x!y@".repeat(900),
            "🚀日本語 ".repeat(600),
            "z".repeat(BOOT_HANDOFF_MAX_BYTES),
        ];
        for summary in cases {
            let hint = BootHandoffHint {
                id: "42".to_owned(),
                at: "2026-12-06T00:00:00Z".to_owned(),
                story: None,
                branch: Some("main".to_owned()),
                summary,
                next_steps: Vec::new(),
                verification: None,
                tier: HandoffTier::Rich,
            };
            let json = serde_json::to_string(&hint).unwrap();
            let expected = json.len() <= BOOT_HANDOFF_MAX_BYTES
                && count_tokens(&json) <= BOOT_HANDOFF_MAX_TOKENS;
            assert_eq!(
                hint_within_cap(&hint).unwrap(),
                expected,
                "bytes={}",
                json.len()
            );
        }
    }

    proptest! {
        #[test]
        fn proptest_admitted_pins_always_fit_global_boot_with_scoped_omitted_and_agent_cap(
            texts in prop::collection::vec("[a-zA-Z0-9 \"\\\\\\n\\t🚀é]{1,120}", 1..=6),
            scoped_count in 0usize..=4,
            ordinary_count in 0usize..=4,
            agent_cap in 0u16..=3,
        ) {
            use crate::contract::{
                PIN_ADMISSION_MAX_BYTES, PIN_ADMISSION_MAX_TOKENS, check_pin_admission,
            };
            let t0 = 1_795_700_000;
            let mut active = Vec::new();
            let mut v15_pins = Vec::new();
            for (idx, text) in texts.into_iter().enumerate() {
                let id = format!("GP{idx}");
                let mut c = pin_candidate(text.clone());
                c.id = id.clone();
                c.origin = "owner".to_owned();
                c.verification = VerificationStatus::Verified;
                active.push(c);
                v15_pins.push(BootHotItem {
                    id,
                    kind: MemoryKind::Invariant,
                    text,
                    heat: crate::core::heat::PIN_HEAT,
                    path: None,
                    title: None,
                    pinned: false,
                    origin: None,
                    verification_status: None,
                    contradicted_by: Vec::new(),
                    legacy_text: None,
                });
            }
            v15_pins.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
            for idx in 0..scoped_count {
                let mut sc = pin_candidate(format!("scoped pin {idx}"));
                sc.id = format!("SP{idx}");
                sc.scoped = true;
                active.push(sc);
            }
            for idx in 0..ordinary_count {
                active.push(ordinary_candidate(
                    &format!("ORD{idx}"),
                    MemoryKind::Finding,
                    "ordinary candidate",
                    None,
                ));
            }
            if check_pin_admission(&v15_pins).is_ok() {
                let mut input = base_input();
                input.as_of_secs = t0;
                input.active_memories = active;
                input.agent_row_cap = agent_cap;
                input.budget = EffectiveBudget {
                    tokens: PIN_ADMISSION_MAX_TOKENS,
                    bytes: PIN_ADMISSION_MAX_BYTES,
                };
                let encoded = pack_boot_envelope(input).expect("admitted pins must fit global boot");
                prop_assert!(encoded.len() <= PIN_ADMISSION_MAX_BYTES);
                prop_assert!(count_tokens(&encoded) <= PIN_ADMISSION_MAX_TOKENS);
            }
        }

        #[test]
        fn proptest_pins_over_budget_retry_hints_always_succeed_for_escaped_unicode(
            text in "[a-zA-Z0-9 \"\\\\\\n\\t🚀é日本語]{40,220}",
            has_opt in any::<bool>(),
            tight_tokens in 50usize..120,
            tight_bytes in 200usize..350,
        ) {
            let t0 = 1_795_700_000;
            let mut active = vec![BootCandidate {
                id: "PIN1".to_owned(),
                kind: MemoryKind::Invariant,
                text,
                pinned: true,
                last_touch: t0,
                story: None,
                evidence_path: None,
                title: None,
                origin: "agent".to_owned(),
                verification: VerificationStatus::Unverified,
                scoped: false,
                draft: false,
                expires_at: None,
                outcomes: OutcomeCounts::default(),
                contradicted_by: Vec::new(),
            }];
            if has_opt {
                active.push(BootCandidate {
                    id: "OPT1".to_owned(),
                    kind: MemoryKind::Decision,
                    text: "Optional memory candidate".to_owned(),
                    pinned: false,
                    last_touch: t0,
                    story: None,
                    evidence_path: None,
                    title: None,
                    origin: "agent".to_owned(),
                    verification: VerificationStatus::Unverified,
                    scoped: false,
                    draft: false,
                    expires_at: None,
                    outcomes: OutcomeCounts::default(),
                    contradicted_by: Vec::new(),
                });
            }
            let input = BootPackInput {
                snapshot: "a".repeat(64),
                as_of_secs: t0,
                scope: BootScope::Global,
                focus: None,
                latest_handoff: None,
                ready_stories: Vec::new(),
                active_memories: active,
                agent_row_cap: 0,
                budget: EffectiveBudget {
                    tokens: tight_tokens,
                    bytes: tight_bytes,
                },
            };
            match pack_boot_envelope(input.clone()) {
                Ok(enc) => {
                    prop_assert!(count_tokens(&enc) <= tight_tokens);
                    prop_assert!(enc.len() <= tight_bytes);
                }
                Err(err) => {
                    prop_assert!(matches!(err.code, ErrorCode::PinsOverBudget | ErrorCode::BudgetTooSmall));
                    let details = err.details.expect("retry details must be populated");
                    let retry_budget = EffectiveBudget {
                        tokens: details.needed_tokens.unwrap(),
                        bytes: details.needed_bytes.unwrap(),
                    };
                    let mut retry = input;
                    retry.budget = retry_budget;
                    let ok = pack_boot_envelope(retry);
                    prop_assert!(ok.is_ok(), "retrying with exact neededTokens/neededBytes failed: {ok:?}");
                    let enc = ok.unwrap();
                    prop_assert!(count_tokens(&enc) <= retry_budget.tokens);
                    prop_assert!(enc.len() <= retry_budget.bytes);
                }
            }
        }
    }

    fn ref_count_tokens(s: &str) -> usize {
        static REF_BPE: std::sync::LazyLock<tiktoken_rs::CoreBPE> =
            std::sync::LazyLock::new(|| tiktoken_rs::cl100k_base().expect("ref cl100k"));
        REF_BPE.encode_ordinary(s).len()
    }

    fn ref_fit_boot(data: &BootData, truncated: bool, budget: EffectiveBudget) -> Option<String> {
        let mut json = serde_json::to_string(&EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            data,
            truncated,
        })
        .unwrap();
        json.push('\n');
        (json.len() <= budget.bytes && ref_count_tokens(&json) <= budget.tokens).then_some(json)
    }

    fn ref_hint_within_cap(hint: &BootHandoffHint) -> bool {
        let json = serde_json::to_string(hint).unwrap();
        json.len() <= BOOT_HANDOFF_MAX_BYTES && ref_count_tokens(&json) <= BOOT_HANDOFF_MAX_TOKENS
    }

    fn ref_pack_handoff(
        st: &mut PackState,
        candidate: Option<&BootHandoffCandidate>,
    ) -> Vec<BootHandoffHint> {
        let Some(cand) = candidate else {
            return Vec::new();
        };
        let (rich, fallbacks) = build_handoff_tiers(cand);
        if ref_hint_within_cap(&rich) {
            st.data.latest_handoff = Some(rich);
            if let Some(enc) = ref_fit_boot(&st.data, st.truncated, st.budget) {
                st.best_encoded = enc;
                return fallbacks;
            }
        }
        st.truncated = true;
        for (idx, fb) in fallbacks.iter().enumerate() {
            if !ref_hint_within_cap(fb) {
                continue;
            }
            st.data.latest_handoff = Some(fb.clone());
            if let Some(enc) = ref_fit_boot(&st.data, true, st.budget) {
                st.best_encoded = enc;
                return fallbacks[idx + 1..].to_vec();
            }
        }
        st.data.latest_handoff = None;
        Vec::new()
    }

    fn ref_push_ready(st: &mut PackState, item: BootReadyItem) {
        st.data.ready.push(item);
        if let Some(enc) = ref_fit_boot(&st.data, st.truncated, st.budget) {
            st.best_encoded = enc;
        } else {
            st.data.ready.pop();
            st.truncated = true;
        }
    }

    fn ref_pack_optional(
        st: &mut PackState,
        focus: Option<BootFocus>,
        ready_stories: Vec<BootReadyItem>,
        latest_handoff: Option<&BootHandoffCandidate>,
        ordinary: &[BootHotItem],
    ) -> Vec<BootHandoffHint> {
        if let Some(focus) = focus {
            st.data.focus = Some(focus);
            if let Some(enc) = ref_fit_boot(&st.data, st.truncated, st.budget) {
                st.best_encoded = enc;
            } else {
                st.data.focus = None;
                st.truncated = true;
            }
        }
        let mut ready_iter = ready_stories.into_iter();
        if let Some(first) = ready_iter.next() {
            ref_push_ready(st, first);
        }
        let fallbacks = ref_pack_handoff(st, latest_handoff);
        for ready in ready_iter {
            ref_push_ready(st, ready);
        }
        for item in ordinary {
            st.data.hot.push(item.clone());
            if let Some(enc) = ref_fit_boot(&st.data, st.truncated, st.budget) {
                st.best_encoded = enc;
            } else {
                st.data.hot.pop();
                st.truncated = true;
            }
        }
        fallbacks
    }

    /// Verbatim reference naive O(N^2) boot packer using `tiktoken_rs::cl100k_base()` directly
    /// to prove byte-for-byte equivalence of the optimized incremental packer.
    fn reference_naive_pack_boot(input: BootPackInput) -> Result<String, DomainError> {
        let as_of = format_utc_timestamp(input.as_of_secs);
        let (pins, mut ordinary, scoped_omitted) =
            partition_and_rank(&input.active_memories, &input.scope, input.as_of_secs);
        let agent_rows_omitted =
            cap_agent_rows(&mut ordinary, &input.active_memories, input.agent_row_cap);
        let pin_count = pins.len();
        let has_optional = input.focus.is_some()
            || !input.ready_stories.is_empty()
            || input.latest_handoff.is_some()
            || !ordinary.is_empty();
        let base = BootData {
            snapshot: input.snapshot,
            as_of,
            hot: Vec::new(),
            ready: Vec::new(),
            focus: None,
            latest_handoff: None,
            scoped_omitted,
            agent_rows_omitted,
        };
        let mut st = init_mandatory_pack(base.clone(), pins, has_optional, input.budget)?;
        let init_truncated = st.truncated;
        let fallbacks = ref_pack_optional(
            &mut st,
            input.focus.clone(),
            input.ready_stories.clone(),
            input.latest_handoff.as_ref(),
            &ordinary,
        );
        if !st.truncated {
            return Ok(st.best_encoded);
        }
        if init_truncated {
            return finalize_truncated_boot(st.data, pin_count, fallbacks, st.budget);
        }
        let mut final_hot = st.data.hot;
        final_hot.truncate(pin_count);
        let final_data = BootData {
            hot: final_hot,
            scoped_omitted: st.data.scoped_omitted,
            agent_rows_omitted: st.data.agent_rows_omitted,
            ..base
        };
        let best_encoded = ref_fit_boot(&final_data, true, input.budget).unwrap_or_default();
        let mut final_st = PackState {
            data: final_data,
            best_encoded,
            truncated: true,
            budget: input.budget,
        };
        let fallbacks = ref_pack_optional(
            &mut final_st,
            input.focus,
            input.ready_stories,
            input.latest_handoff.as_ref(),
            &ordinary,
        );
        finalize_truncated_boot(final_st.data, pin_count, fallbacks, input.budget)
    }

    #[test]
    fn boot_incremental_matches_naive_on_adversarial_tail_shapes() {
        let mut input = base_input();
        let tails = [
            ("P1", true, Some("owner "), None, vec![]),
            ("P2", true, Some("owner  "), None, vec![]),
            ("H1", false, Some(""), Some("title!!!"), vec![]),
            ("H2", false, Some(" "), None, vec!["C1".to_owned()]),
            ("H3", false, Some("a'"), None, vec![]),
            ("H4", false, Some("foo\u{00A0}"), None, vec![]),
            ("H5", false, Some("🚀"), Some("t"), vec![]),
            ("H6", false, None, None, vec![]),
        ];
        for (idx, (id, pinned, origin, title, contradicted_by)) in tails.into_iter().enumerate() {
            let mut c = if pinned {
                pin_candidate(format!("pin body {idx} with \"quotes\" and \\backslash"))
            } else {
                ordinary_candidate(
                    id,
                    MemoryKind::Finding,
                    &format!("ordinary item {idx} {}", "xyz ".repeat(idx * 8 + 1)),
                    None,
                )
            };
            c.id = id.to_owned();
            c.last_touch = input.as_of_secs - (idx as i64) * 100;
            if let Some(o) = origin {
                c.origin = o.to_owned();
            }
            c.title = title.map(str::to_owned);
            c.contradicted_by = contradicted_by;
            input.active_memories.push(c);
        }
        // Sweep tight token and byte caps across exact boundaries.
        for tokens in [128, 180, 220, 260, 320, 450, 1024] {
            for bytes in [512, 700, 900, 1100, 1400, 4096] {
                let mut case = input.clone();
                case.budget = EffectiveBudget { tokens, bytes };
                let got = pack_boot_envelope(case.clone());
                let want = reference_naive_pack_boot(case);
                assert_eq!(got, want, "mismatch at tokens={tokens} bytes={bytes}");
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn proptest_optimized_boot_matches_naive_reference_byte_for_byte(
            pin_texts in prop::collection::vec("[a-zA-Z0-9 !?\"'\\\\🚀]{1,60}", 0..=3),
            ord_specs in prop::collection::vec(
                (
                    "[a-zA-Z0-9 !?\"'\\\\\\n\\t🚀日]{1,180}",
                    prop::option::of("[a-zA-Z0-9 !?']{0,20}"),
                    prop::option::of(prop_oneof![
                        Just("agent".to_owned()),
                        Just("owner".to_owned()),
                        Just("owner ".to_owned()),
                        Just("  ".to_owned()),
                        Just("a'".to_owned()),
                        Just("!".repeat(12)),
                    ]),
                    any::<bool>(),
                ),
                0..=18,
            ),
            has_focus in any::<bool>(),
            ready_count in 0usize..=4,
            has_handoff in any::<bool>(),
            handoff_len in 10usize..=160,
            agent_cap in prop_oneof![Just(0u16), 1u16..=6],
            max_tokens in 128usize..=900,
            max_bytes in 512usize..=4_500,
        ) {
            let t0 = 1_795_700_000;
            let mut active = Vec::new();
            for (i, text) in pin_texts.into_iter().enumerate() {
                let mut p = pin_candidate(text);
                p.id = format!("P{i:02}");
                active.push(p);
            }
            for (i, (text, title, origin, verified)) in ord_specs.into_iter().enumerate() {
                let mut c = ordinary_candidate(
                    &format!("M{i:02}"),
                    if i % 2 == 0 { MemoryKind::Finding } else { MemoryKind::Decision },
                    &text,
                    None,
                );
                c.last_touch = t0 - (i as i64) * 3_600;
                c.title = title;
                if let Some(o) = origin {
                    c.origin = o;
                }
                if verified {
                    c.verification = VerificationStatus::Verified;
                }
                active.push(c);
            }
            let ready_stories = (0..ready_count)
                .map(|i| BootReadyItem {
                    id: format!("S{i}"),
                    title: format!("Ready story {i}"),
                    epic: "E1".to_owned(),
                    priority: (i as u8) + 1,
                })
                .collect();
            let focus = has_focus.then(|| BootFocus {
                kind: TicketKind::Story,
                id: "S0".to_owned(),
                title: "Focused story".to_owned(),
            });
            let latest_handoff = has_handoff.then(|| BootHandoffCandidate {
                id: "7".to_owned(),
                at: format_utc_timestamp(t0),
                story: None,
                branch: Some("main".to_owned()),
                summary: "s!".repeat(handoff_len),
                next_steps: vec!["step one".to_owned(), "step two".to_owned()],
                verification: Some("verified ok".to_owned()),
                tier: HandoffTier::Rich,
            });
            let input = BootPackInput {
                snapshot: "a".repeat(64),
                as_of_secs: t0,
                scope: BootScope::Global,
                focus,
                latest_handoff,
                ready_stories,
                active_memories: active,
                agent_row_cap: agent_cap,
                budget: EffectiveBudget {
                    tokens: max_tokens,
                    bytes: max_bytes,
                },
            };
            let got = pack_boot_envelope(input.clone());
            let want = reference_naive_pack_boot(input);
            prop_assert_eq!(got, want);
        }
    }

    #[test]
    fn inv_xcrate_1_tight_budget_compacts_pin_metadata_while_preserving_pinned_flag() {
        let mut pin = pin_candidate("Keep every safety guardrail intact.".to_owned());
        pin.id = "INV-PIN-1".to_owned();
        pin.title = Some("Very long explanatory title that exceeds a tight boot budget".to_owned());
        pin.origin = "security-audit-team-origin-tag".to_owned();
        pin.verification = VerificationStatus::Verified;

        let mut input = base_input();
        input.active_memories = vec![pin];

        // Measure full v1.6 pin envelope (with title/origin/verificationStatus) vs compact-with-pin.
        let full_encoded = pack_boot_envelope(input.clone()).expect("ample budget fits");
        let full_bytes = full_encoded.len();
        let full_tokens = count_tokens(&full_encoded);

        // Tighten budget below full v1.6 pin row, while leaving plenty of headroom for
        // `to_compact_keeping_pin()` (drops title/origin/verificationStatus, keeps `pinned: true`).
        input.budget = EffectiveBudget {
            tokens: full_tokens,
            bytes: full_bytes.saturating_sub(20),
        };
        let compact_encoded =
            pack_boot_envelope(input).expect("compact pin row keeping pinned:true must fit");
        let parsed: serde_json::Value = serde_json::from_str(&compact_encoded).unwrap();
        let hot = parsed["data"]["hot"].as_array().unwrap();
        assert_eq!(hot.len(), 1);
        assert_eq!(
            hot[0]["pinned"],
            serde_json::Value::Bool(true),
            "tight-budget fallback must preserve pinned:true when compact row fits: {parsed}"
        );
        assert!(hot[0].get("origin").is_none());
        assert!(hot[0].get("verificationStatus").is_none());
    }
}
