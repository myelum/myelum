//! Memory commit change handlers (put, touch, archive, restore, pin, outcome, promote), revision
//! preimage reconstruction, link resolution, and commit-time pin admission.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, Transaction, params};

use crate::contract::{
    BootHotItem, ChangeOp, DomainError, ErrorCode, ErrorDetails, MemoryKind, MemoryOutcome,
    OutcomeCounts, PIN_ADMISSION_MAX_BYTES, PIN_ADMISSION_MAX_TOKENS, VerificationStatus,
    check_pin_admission, parse_utc_timestamp, validate_sha256_hex,
};
use crate::core::heat::PIN_HEAT;
use crate::core::ledger::{MemoryRevPreimage, bucket_index};
use crate::store::commit_v16::{
    confirmed_refusal, dedup_target, dedups_puts, find_duplicate, record_duplicate, report_similar,
};
use crate::store::ledger::decode_hex_hash;
use crate::store::ledger_commit::CommitMutState;
use crate::store::ledger_sets::{
    StoredMemoryRev, insert_memory_rev, intern_memory_text, load_memory_rev,
};

/// Highest value an outcome counter reaches; later reports leave it there.
const MAX_OUTCOME_COUNT: u32 = 1_000_000;

/// Applies `memory.touch`, `memory.archive`, and `memory.restore` commit changes.
pub(crate) fn apply_memory_lifecycle(
    tx: &Transaction<'_>,
    op: &ChangeOp,
    now_secs: i64,
    st: &mut CommitMutState<'_>,
) -> Result<(), DomainError> {
    match op {
        ChangeOp::MemoryTouch { id } => {
            let (id, prev_rev) = find_active(st, id)?;
            let prev = load_memory_rev(tx, &prev_rev)?;
            let rev = insert_memory_rev(
                tx,
                &preimage_from_stored(&prev, false, now_secs),
                prev.text_id,
            )?;
            st.touched_active.insert(bucket_index(&id));
            st.active_map.insert(id, rev);
            st.applied.memories_touched = st.applied.memories_touched.saturating_add(1);
        }
        ChangeOp::MemoryArchive { id } => {
            let prev_rev = st
                .active_map
                .remove(id)
                .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "active memory not found"))?;
            let prev = load_memory_rev(tx, &prev_rev)?;
            let rev = insert_memory_rev(
                tx,
                &preimage_from_stored(&prev, true, prev.last_touch),
                prev.text_id,
            )?;
            let bidx = bucket_index(id);
            st.archived
                .ensure_bucket_mut(tx, bidx)?
                .insert(id.clone(), rev);
            st.touched_active.insert(bidx);
            st.touched_archived.insert(bidx);
            st.applied.memories_archived = st.applied.memories_archived.saturating_add(1);
        }
        ChangeOp::MemoryRestore { id } => {
            let bidx = bucket_index(id);
            let prev_rev = st
                .archived
                .ensure_bucket_mut(tx, bidx)?
                .remove(id)
                .ok_or_else(|| {
                    DomainError::new(ErrorCode::NotFound, "archived memory not found")
                })?;
            let prev = load_memory_rev(tx, &prev_rev)?;
            // Spec 103 & 135: restore reactivates the same observation without reheating lastTouch.
            let rev = insert_memory_rev(
                tx,
                &preimage_from_stored(&prev, false, prev.last_touch),
                prev.text_id,
            )?;
            st.active_map.insert(id.clone(), rev);
            st.touched_active.insert(bidx);
            st.touched_archived.insert(bidx);
            st.applied.memories_restored = st.applied.memories_restored.saturating_add(1);
        }
        _ => {}
    }
    Ok(())
}

/// Applies a `memory.put` commit change after checking archive status and resolving its links.
/// Under the provisional rule, a new id that repeats an active memory only touches that memory.
pub(crate) fn apply_memory_put(
    tx: &Transaction<'_>,
    op: &ChangeOp,
    now_secs: i64,
    st: &mut CommitMutState<'_>,
) -> Result<(), DomainError> {
    let ChangeOp::MemoryPut {
        id,
        kind,
        text,
        pinned,
        story,
        origin,
        verification_status,
        evidence,
        supersedes,
        contradicts,
        scope_paths,
        title,
        extra_evidence,
        draft,
        expires_at,
        session,
        predicate,
    } = op
    else {
        return Ok(());
    };
    if st.archived.contains(tx, id)? {
        return Err(DomainError::new(
            ErrorCode::InvalidTransition,
            "memory is archived; use memory.restore explicitly",
        )
        .with_transition("archived", vec!["memory.restore".to_owned()], None));
    }
    let expires_at_secs = parse_future_expiry(expires_at.as_deref(), now_secs)?;
    let supersedes = resolve_links(tx, st, supersedes)?;
    let contradicts = resolve_links(tx, st, contradicts)?;
    let (text_id, text_hash) = intern_memory_text(tx, text)?;
    let next = MemoryRevPreimage {
        id: id.clone(),
        kind: *kind,
        text_hash,
        story: story.clone(),
        archived: false,
        pinned: *pinned,
        last_touch: now_secs,
        origin: origin.clone(),
        verification_status: *verification_status,
        evidence: evidence.clone(),
        supersedes,
        contradicts,
        scope_paths: crate::core::ledger::normalize_scope_paths(scope_paths),
        title: title.clone(),
        extra_evidence: extra_evidence.clone(),
        draft: *draft,
        expires_at: expires_at_secs,
        session: session.clone(),
        outcomes: OutcomeCounts::default(),
        predicate: predicate.clone(),
    };
    if dedups_puts(&st.applied)
        && !st.active_map.contains_key(id)
        && let Some(existing) = find_duplicate(tx, st.active_map, &next, now_secs)?
    {
        record_duplicate(&mut st.applied, id, existing.clone());
        let touch = ChangeOp::MemoryTouch { id: existing };
        return apply_memory_lifecycle(tx, &touch, now_secs, st);
    }
    store_put(tx, st, &next, (text_id, text))
}

/// Stores a put's revision and adds its receipt rows: the draft listing and similar ids.
fn store_put(
    tx: &Transaction<'_>,
    st: &mut CommitMutState<'_>,
    next: &MemoryRevPreimage,
    (text_id, text): (i64, &str),
) -> Result<(), DomainError> {
    let rev = insert_memory_rev(tx, next, text_id)?;
    st.active_map.insert(next.id.clone(), rev);
    st.touched_active.insert(bucket_index(&next.id));
    st.applied.memories_put = st.applied.memories_put.saturating_add(1);
    if dedups_puts(&st.applied) {
        // An earlier duplicate put of this id moved it to `deduplicated`; now it is stored.
        st.applied
            .deduplicated
            .retain(|row| row.requested != next.id);
        if !st.applied.drafted.contains(&next.id) {
            st.applied.drafted.push(next.id.clone());
        }
    }
    report_similar(tx, st.active_map, &mut st.applied, (&next.id, text))
}

/// Parses a put's `expiresAt`, which must lie after `now_secs`.
fn parse_future_expiry(
    expires_at: Option<&str>,
    now_secs: i64,
) -> Result<Option<i64>, DomainError> {
    let Some(exp) = expires_at else {
        return Ok(None);
    };
    let secs = parse_utc_timestamp(exp, "memory.expiresAt")?;
    if secs <= now_secs {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "expiresAt is in the past",
        ));
    }
    Ok(Some(secs))
}

/// Applies `memory.pin`: a new revision of an active memory that differs only in `pinned` and
/// `last_touch`. The owner pin policy has already run for the whole commit.
pub(crate) fn apply_memory_pin(
    tx: &Transaction<'_>,
    op: &ChangeOp,
    now_secs: i64,
    st: &mut CommitMutState<'_>,
) -> Result<(), DomainError> {
    let ChangeOp::MemoryPin { id, pinned } = op else {
        return Ok(());
    };
    let prev = load_active_memory(tx, st, id)?;
    if prev.draft {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "drafts cannot be pinned",
        ));
    }
    // Reached through a deduplicated put: the target is confirmed, and the pre-write pin policy
    // only saw the requested id.
    if prev.id != *id {
        return Err(confirmed_refusal());
    }
    let mut next = preimage_from_stored(&prev, false, now_secs);
    next.pinned = *pinned;
    replace_active_memory(tx, st, &next, prev.text_id)
}

/// Applies `memory.outcome`: one counter goes up and `contradicted` marks the memory disputed.
/// `lastTouch` stays, so feedback never reheats a memory.
pub(crate) fn apply_memory_outcome(
    tx: &Transaction<'_>,
    op: &ChangeOp,
    st: &mut CommitMutState<'_>,
) -> Result<(), DomainError> {
    let ChangeOp::MemoryOutcomeOp { id, outcome } = op else {
        return Ok(());
    };
    let prev = load_active_memory(tx, st, id)?;
    let mut next = preimage_from_stored(&prev, false, prev.last_touch);
    record_outcome(&mut next, *outcome);
    replace_active_memory(tx, st, &next, prev.text_id)
}

/// Counts one report on its saturating counter; `contradicted` also disputes the memory.
fn record_outcome(next: &mut MemoryRevPreimage, outcome: MemoryOutcome) {
    let counter = match outcome {
        MemoryOutcome::Used => &mut next.outcomes.used,
        MemoryOutcome::Ignored => &mut next.outcomes.ignored,
        MemoryOutcome::Contradicted => {
            next.verification_status = VerificationStatus::Disputed;
            &mut next.outcomes.contradicted
        }
    };
    *counter = counter.saturating_add(1).min(MAX_OUTCOME_COUNT);
}

/// Applies `memory.promote`: clears `draft` and `expiresAt` and keeps `lastTouch`; an expired draft
/// qualifies. A non-draft stays as it is. The provisional operator gate has already run.
pub(crate) fn apply_memory_promote(
    tx: &Transaction<'_>,
    op: &ChangeOp,
    st: &mut CommitMutState<'_>,
) -> Result<(), DomainError> {
    let ChangeOp::MemoryPromote { id } = op else {
        return Ok(());
    };
    let prev = load_active_memory(tx, st, id)?;
    if !prev.draft {
        return Ok(());
    }
    let mut next = preimage_from_stored(&prev, false, prev.last_touch);
    next.draft = false;
    next.expires_at = None;
    check_promoted_shape(&next)?;
    replace_active_memory(tx, st, &next, prev.text_id)
}

/// The one `memory.put` rule that dropping the expiry can break (see `contract::validate_ops`): a
/// `dead_end` needs `expiresAt` or an evidence pointer.
fn check_promoted_shape(next: &MemoryRevPreimage) -> Result<(), DomainError> {
    if next.kind == MemoryKind::DeadEnd && next.evidence.is_none() && next.extra_evidence.is_empty()
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "memory kind 'dead_end' requires an evidence pointer to be promoted",
        ));
    }
    Ok(())
}

/// The active memory `id` names in the in-commit state, as `(its id, revision)`: `id` itself, else
/// the memory a deduplicated put of `id` landed on earlier in this commit.
fn find_active(st: &CommitMutState<'_>, id: &str) -> Result<(String, [u8; 32]), DomainError> {
    let named = match dedup_target(&st.applied, id) {
        Some(existing) if !st.active_map.contains_key(id) => existing,
        _ => id,
    };
    let rev = st
        .active_map
        .get(named)
        .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "active memory not found"))?;
    Ok((named.to_owned(), *rev))
}

/// Loads the revision of the active memory `id` names; its `id` differs after a dedup redirect.
fn load_active_memory(
    tx: &Transaction<'_>,
    st: &CommitMutState<'_>,
    id: &str,
) -> Result<StoredMemoryRev, DomainError> {
    let (_, rev) = find_active(st, id)?;
    load_memory_rev(tx, &rev)
}

/// Stores `next` as its memory's active revision and counts it as touched.
fn replace_active_memory(
    tx: &Transaction<'_>,
    st: &mut CommitMutState<'_>,
    next: &MemoryRevPreimage,
    text_id: i64,
) -> Result<(), DomainError> {
    let rev = insert_memory_rev(tx, next, text_id)?;
    st.active_map.insert(next.id.clone(), rev);
    st.touched_active.insert(bucket_index(&next.id));
    st.applied.memories_touched = st.applied.memories_touched.saturating_add(1);
    Ok(())
}

/// Converts a hydrated `StoredMemoryRev` back into its canonical hash preimage.
#[must_use]
pub fn preimage_from_stored(
    m: &StoredMemoryRev,
    archived: bool,
    last_touch: i64,
) -> MemoryRevPreimage {
    MemoryRevPreimage {
        id: m.id.clone(),
        kind: m.kind,
        text_hash: m.text_hash,
        story: m.story.clone(),
        archived,
        pinned: m.pinned,
        last_touch,
        origin: m.origin.clone(),
        verification_status: m.verification_status,
        evidence: m.evidence.clone(),
        supersedes: m.supersedes.clone(),
        contradicts: m.contradicts.clone(),
        scope_paths: m.scope_paths.clone(),
        title: m.title.clone(),
        extra_evidence: m.extra_evidence.clone(),
        draft: m.draft,
        expires_at: m.expires_at,
        session: m.session.clone(),
        outcomes: m.outcomes,
        predicate: m.predicate.clone(),
    }
}

/// Turns `supersedes`/`contradicts` values into the revision hashes the preimage stores (B1).
fn resolve_links(
    tx: &Transaction<'_>,
    st: &mut CommitMutState<'_>,
    links: &[String],
) -> Result<Vec<String>, DomainError> {
    links
        .iter()
        .map(|link| resolve_link(tx, st, link))
        .collect()
}

/// A 64-hex value naming a stored revision stays. Anything else is a memory id and resolves to its
/// current revision, active or archived, in the in-commit state.
fn resolve_link(
    tx: &Transaction<'_>,
    st: &mut CommitMutState<'_>,
    link: &str,
) -> Result<String, DomainError> {
    if is_stored_revision(tx, link)? {
        return Ok(link.to_owned());
    }
    let current = match st.active_map.get(link) {
        Some(rev) => Some(*rev),
        None => {
            let bucket = st.archived.ensure_bucket_mut(tx, bucket_index(link))?;
            bucket.get(link).copied()
        }
    };
    current.map(hex::encode).ok_or_else(|| {
        DomainError::new(
            ErrorCode::NotFound,
            "referenced memory revision does not exist",
        )
    })
}

fn is_stored_revision(tx: &Transaction<'_>, link: &str) -> Result<bool, DomainError> {
    if validate_sha256_hex(link, "memory link").is_err() {
        return Ok(false);
    }
    let rev_hash = decode_hex_hash(link)?;
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM memory_rev WHERE rev = ?1",
            params![rev_hash.as_slice()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "revision link lookup failed"))?;
    Ok(exists.is_some())
}

/// Enforces the commit-time global pin token and byte admission ceiling.
pub(crate) fn validate_pins_on_commit(
    tx: &Transaction<'_>,
    active_map: &BTreeMap<String, [u8; 32]>,
) -> Result<(), DomainError> {
    let mut pins: Vec<BootHotItem> = Vec::new();
    for rev in active_map.values() {
        let m = load_memory_rev(tx, rev)?;
        if !m.pinned || !m.scope_paths.is_empty() {
            continue;
        }
        let path = (m.kind == MemoryKind::File)
            .then(|| m.evidence.as_ref().map(|e| e.path.clone()))
            .flatten();
        pins.push(BootHotItem {
            id: m.id,
            kind: m.kind,
            text: m.text,
            heat: PIN_HEAT,
            path,
            title: None,
            pinned: false,
            origin: None,
            verification_status: None,
            contradicted_by: Vec::new(),
            legacy_text: None,
        });
    }
    pins.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
    check_pin_admission(&pins).map_err(|needed| {
        DomainError::new(
            ErrorCode::PinLimit,
            format!(
                "active pins exceed commit-time admission limit ({PIN_ADMISSION_MAX_TOKENS} tokens / {PIN_ADMISSION_MAX_BYTES} bytes)"
            ),
        )
        .with_details(ErrorDetails {
            needed_tokens: Some(needed.tokens),
            needed_bytes: Some(needed.bytes),
            ..ErrorDetails::default()
        })
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v16_outcome_counters_saturate_at_one_million() {
        let mut next = MemoryRevPreimage {
            id: "D1".to_owned(),
            kind: MemoryKind::Decision,
            text_hash: [0; 32],
            story: None,
            archived: false,
            pinned: false,
            last_touch: 0,
            origin: "agent".to_owned(),
            verification_status: VerificationStatus::Verified,
            evidence: None,
            supersedes: Vec::new(),
            contradicts: Vec::new(),
            scope_paths: Vec::new(),
            title: None,
            extra_evidence: Vec::new(),
            draft: false,
            expires_at: None,
            session: None,
            outcomes: OutcomeCounts {
                used: MAX_OUTCOME_COUNT - 2,
                ignored: MAX_OUTCOME_COUNT - 1,
                contradicted: MAX_OUTCOME_COUNT,
            },
            predicate: None,
        };
        record_outcome(&mut next, MemoryOutcome::Used);
        record_outcome(&mut next, MemoryOutcome::Ignored);
        assert_eq!(next.verification_status, VerificationStatus::Verified);
        record_outcome(&mut next, MemoryOutcome::Contradicted);
        assert_eq!(next.verification_status, VerificationStatus::Disputed);
        let expected = OutcomeCounts {
            used: MAX_OUTCOME_COUNT - 1,
            ignored: MAX_OUTCOME_COUNT,
            contradicted: MAX_OUTCOME_COUNT,
        };
        assert_eq!(next.outcomes, expected);
    }
}
