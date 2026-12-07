//! Per-operation validators: memory puts, rollback and history reads, leases, and inspect.

use crate::contract::fields::validate_path;
use crate::contract::requests::{
    ActivityArgs, ChangeOp, ClaimArgs, ClaimsArgs, CommitArgs, DiffArgs, HeartbeatArgs,
    HistoryArgs, InspectArgs, ReleaseArgs, ReleaseClaimSpec, RollbackArgs,
};
use crate::contract::types::{
    DomainError, ErrorCode, EvidenceRef, InspectKind, InspectView, MAX_CHANGES_PER_COMMIT,
    MAX_LEASE_TTL_SECONDS, MAX_MEMORY_LINKS, MIN_LEASE_TTL_SECONDS, MemoryKind,
    format_utc_timestamp, limits, parse_nonneg_decimal_id, parse_positive_decimal_id,
    parse_utc_timestamp, validate_evidence_span, validate_limit, validate_logical_id,
    validate_relative_path, validate_sha256_hex, validate_tagged_blob, validate_text,
    validate_uuid,
};
use crate::contract::validate_v11::{validate_ticket_patch, validate_ticket_put};

/// Maximum `extraEvidence` pointers on one `memory.put` (`v1.6`).
const MAX_EXTRA_EVIDENCE: usize = 7;

/// Validates `commit` args, each change, and the optional claim release.
pub(super) fn validate_commit(a: &mut CommitArgs) -> Result<(), DomainError> {
    validate_sha256_hex(&a.expect_head, "expectHead")?;
    if !a.dry_run || !a.request_id.is_empty() {
        a.request_id = validate_uuid(&a.request_id, "requestId")?;
    }
    validate_text(&a.message, "message", limits::COMMIT_MESSAGE, false, true)?;
    if let Some(actor) = &a.actor {
        validate_text(actor, "actor", limits::SHORT_LABEL, false, true)?;
    }
    if a.changes.len() > MAX_CHANGES_PER_COMMIT {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("commit changes exceed limit of {MAX_CHANGES_PER_COMMIT}"),
        ));
    }
    for change in &mut a.changes {
        validate_change_op(change)?;
    }
    if let Some(rc) = &mut a.release_claim {
        validate_release_claim_spec(rc)?;
    }
    Ok(())
}

/// Validates a `releaseClaim` block and canonicalizes `run`.
pub(super) fn validate_release_claim_spec(rc: &mut ReleaseClaimSpec) -> Result<(), DomainError> {
    validate_logical_id(&rc.story, "releaseClaim.story")?;
    parse_positive_decimal_id(&rc.claim_id, "releaseClaim.claimId")?;
    rc.run = validate_uuid(&rc.run, "releaseClaim.run")?;
    Ok(())
}

/// Validates one commit change according to its type, canonicalizing wire values in place.
pub(super) fn validate_change_op(change: &mut ChangeOp) -> Result<(), DomainError> {
    match change {
        ChangeOp::MemoryPut { .. } => validate_memory_put(change),
        ChangeOp::MemoryTouch { id }
        | ChangeOp::MemoryArchive { id }
        | ChangeOp::MemoryRestore { id }
        | ChangeOp::MemoryPin { id, .. }
        | ChangeOp::MemoryOutcomeOp { id, .. }
        | ChangeOp::MemoryPromote { id }
        | ChangeOp::TicketArchive { id } => validate_logical_id(id, "id"),
        ChangeOp::TicketPut { .. } => validate_ticket_put(change),
        ChangeOp::TicketPatch { .. } => validate_ticket_patch(change),
        ChangeOp::EdgeAdd { story, requires } | ChangeOp::EdgeRemove { story, requires } => {
            validate_logical_id(story, "edge.story")?;
            validate_logical_id(requires, "edge.requires")?;
            if story == requires {
                return Err(DomainError::new(
                    ErrorCode::CycleDetected,
                    "self-edge is forbidden",
                ));
            }
            Ok(())
        }
    }
}

/// Validates `memory.put` fields, scope paths, evidence, and revision links.
pub(super) fn validate_memory_put(change: &mut ChangeOp) -> Result<(), DomainError> {
    let ChangeOp::MemoryPut {
        id,
        kind,
        text,
        story,
        origin,
        evidence,
        supersedes,
        contradicts,
        scope_paths,
        ..
    } = change
    else {
        return Ok(());
    };
    validate_logical_id(id, "memory.id")?;
    validate_text(text, "memory.text", limits::MEMORY_TEXT, true, true)?;
    validate_text(origin, "memory.origin", limits::SHORT_LABEL, false, true)?;
    if let Some(st) = story {
        validate_logical_id(st, "memory.story")?;
    }
    if scope_paths.len() > 16 {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "memory.scopePaths exceeds limit of 16 entries",
        ));
    }
    for sp in scope_paths {
        let trimmed = sp.trim_end_matches('/');
        validate_relative_path(trimmed, "memory.scopePaths")?;
    }
    if *kind == MemoryKind::File && evidence.is_none() {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "memory kind 'file' requires evidence",
        ));
    }
    if let Some(ev) = evidence {
        validate_evidence(ev)?;
    }
    if supersedes.len() + contradicts.len() > MAX_MEMORY_LINKS {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("supersedes + contradicts exceeds {MAX_MEMORY_LINKS} links"),
        ));
    }
    for link in supersedes {
        validate_memory_link(link, "memory.supersedes")?;
    }
    for link in contradicts {
        validate_memory_link(link, "memory.contradicts")?;
    }
    validate_put_v16_fields(change)
}

/// A link is a 64-hex revision hash or a memory id; the store decides which a 64-hex value names.
fn validate_memory_link(link: &str, field: &str) -> Result<(), DomainError> {
    validate_sha256_hex(link, field).or_else(|_| validate_logical_id(link, field))
}

/// v1.6 `memory.put` rules: title, extra evidence, draft, expiry, session, and predicate.
/// Normalizes `expiresAt` to the canonical UTC spelling of the stored seconds before hashing.
fn validate_put_v16_fields(change: &mut ChangeOp) -> Result<(), DomainError> {
    let ChangeOp::MemoryPut {
        kind,
        pinned,
        evidence,
        title,
        extra_evidence,
        draft,
        expires_at,
        session,
        predicate,
        ..
    } = change
    else {
        return Ok(());
    };
    if let Some(title) = title {
        validate_text(title, "memory.title", limits::TITLE, false, true)?;
    }
    if extra_evidence.len() > MAX_EXTRA_EVIDENCE {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("memory.extraEvidence exceeds limit of {MAX_EXTRA_EVIDENCE} entries"),
        ));
    }
    for ev in extra_evidence.iter() {
        validate_evidence(ev)?;
    }
    if *draft && *pinned {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "draft memories cannot be pinned",
        ));
    }
    if let Some(exp) = expires_at {
        let secs = parse_utc_timestamp(exp, "memory.expiresAt")?;
        *exp = format_utc_timestamp(secs);
    }
    if let Some(sess) = session {
        validate_text(sess, "memory.session", limits::SESSION_FIELD, false, true)?;
        if !sess
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "memory.session must contain only portable ASCII [A-Za-z0-9_.:-]",
            ));
        }
    }
    if let Some(pred) = predicate {
        if *kind != MemoryKind::Invariant {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "memory.predicate is only allowed on kind 'invariant'",
            ));
        }
        pred.validate()?;
    }
    if *kind == MemoryKind::DeadEnd
        && expires_at.is_none()
        && evidence.is_none()
        && extra_evidence.is_empty()
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "memory kind 'dead_end' requires expiresAt or an evidence pointer",
        ));
    }
    Ok(())
}

/// Evidence pointer rules for wire input, secret screening included.
fn validate_evidence(ev: &EvidenceRef) -> Result<(), DomainError> {
    check_evidence(ev, true)
}

/// Integrity rules for a stored pointer. Never screens for secrets: a stricter detector must
/// not turn old rows into `Corrupt`.
pub(crate) fn validate_stored_evidence(ev: &EvidenceRef) -> Result<(), DomainError> {
    check_evidence(ev, false)
}

fn check_evidence(ev: &EvidenceRef, screen_secrets: bool) -> Result<(), DomainError> {
    validate_path(&ev.path, "evidence.path", screen_secrets)?;
    if let Some(sym) = &ev.symbol {
        let max = limits::SYMBOL_NAME;
        validate_text(sym, "evidence.symbol", max, false, screen_secrets)?;
    }
    validate_tagged_blob(&ev.blob, "evidence.blob")?;
    validate_evidence_span(ev.first_line, ev.last_line, ev.span_hash.as_deref())?;
    Ok(())
}

/// Validates `rollback` args and canonicalizes `requestId`.
pub(super) fn validate_rollback(a: &mut RollbackArgs) -> Result<(), DomainError> {
    validate_sha256_hex(&a.expect_head, "expectHead")?;
    a.request_id = validate_uuid(&a.request_id, "requestId")?;
    validate_sha256_hex(&a.target, "target")?;
    if let Some(actor) = &a.actor {
        validate_text(actor, "actor", limits::SHORT_LABEL, false, true)?;
    }
    Ok(())
}

/// Validates `history` read args.
pub(super) fn validate_history(a: &HistoryArgs) -> Result<(), DomainError> {
    if let Some(s) = &a.snapshot {
        validate_sha256_hex(s, "snapshot")?;
    }
    validate_limit(a.limit)?;
    Ok(())
}

/// Validates `diff` read args.
pub(super) fn validate_diff(a: &DiffArgs) -> Result<(), DomainError> {
    validate_sha256_hex(&a.from, "from")?;
    validate_sha256_hex(&a.to, "to")?;
    validate_limit(a.limit)?;
    Ok(())
}

/// Validates an optional lease TTL override (`30..=7200` seconds).
fn validate_lease_ttl(ttl: Option<i64>) -> Result<(), DomainError> {
    if let Some(secs) = ttl
        && !(MIN_LEASE_TTL_SECONDS..=MAX_LEASE_TTL_SECONDS).contains(&secs)
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("ttlSeconds must be in [{MIN_LEASE_TTL_SECONDS}, {MAX_LEASE_TTL_SECONDS}]"),
        ));
    }
    Ok(())
}

/// Validates `claim` args and canonicalizes its UUIDs.
pub(super) fn validate_claim(a: &mut ClaimArgs) -> Result<(), DomainError> {
    validate_logical_id(&a.story, "story")?;
    a.request_id = validate_uuid(&a.request_id, "requestId")?;
    a.run = validate_uuid(&a.run, "run")?;
    validate_text(&a.turn, "turn", limits::SESSION_FIELD, false, true)?;
    validate_text(&a.session, "session", limits::SESSION_FIELD, false, true)?;
    validate_text(&a.harness, "harness", limits::SHORT_LABEL, false, true)?;
    validate_text(&a.model, "model", limits::SESSION_FIELD, false, true)?;
    validate_lease_ttl(a.ttl_seconds)?;
    Ok(())
}

/// Validates `heartbeat` args and canonicalizes `run`.
pub(super) fn validate_heartbeat(a: &mut HeartbeatArgs) -> Result<(), DomainError> {
    validate_logical_id(&a.story, "story")?;
    parse_positive_decimal_id(&a.claim_id, "claimId")?;
    a.run = validate_uuid(&a.run, "run")?;
    if a.beat_seq == 0 {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "beatSeq must be >= 1",
        ));
    }
    if let Some(model) = &a.model {
        validate_text(model, "model", limits::SESSION_FIELD, false, true)?;
    }
    validate_lease_ttl(a.ttl_seconds)?;
    Ok(())
}

/// Validates `release` args and canonicalizes its UUIDs.
pub(super) fn validate_release(a: &mut ReleaseArgs) -> Result<(), DomainError> {
    validate_logical_id(&a.story, "story")?;
    parse_positive_decimal_id(&a.claim_id, "claimId")?;
    a.run = validate_uuid(&a.run, "run")?;
    a.request_id = validate_uuid(&a.request_id, "requestId")?;
    Ok(())
}

/// Validates `claims` read args.
pub(super) fn validate_claims(a: &ClaimsArgs) -> Result<(), DomainError> {
    if let Some(st) = &a.story {
        validate_logical_id(st, "story")?;
    }
    if a.active_only && a.state == Some(crate::contract::ClaimState::Stale) {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "activeOnly conflicts with state=stale",
        ));
    }
    validate_limit(a.limit)?;
    Ok(())
}

/// Validates `activity` read args.
pub(super) fn validate_activity(a: &ActivityArgs) -> Result<(), DomainError> {
    if let Some(after) = &a.after_event_id {
        parse_nonneg_decimal_id(after, "afterEventId")?;
    }
    if let Some(st) = &a.story {
        validate_logical_id(st, "story")?;
    }
    validate_limit(a.limit)?;
    Ok(())
}

/// Validates `inspect` args, including the view and kind pairing.
pub(super) fn validate_inspect(a: &InspectArgs) -> Result<(), DomainError> {
    if let Some(s) = &a.snapshot {
        validate_sha256_hex(s, "snapshot")?;
    }
    validate_logical_id(&a.id, "id")?;
    if a.view == InspectView::Story && a.kind != InspectKind::Ticket {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "inspect view:'story' requires kind:'ticket'",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::types::VerificationStatus;
    use crate::contract::types_v16::{Predicate, PredicateKind};
    use serde_json::json;

    fn put() -> ChangeOp {
        ChangeOp::MemoryPut {
            id: "INV-1".to_owned(),
            kind: MemoryKind::Invariant,
            text: "body".to_owned(),
            pinned: false,
            story: None,
            origin: "agent".to_owned(),
            verification_status: VerificationStatus::default(),
            evidence: None,
            supersedes: Vec::new(),
            contradicts: Vec::new(),
            scope_paths: Vec::new(),
            title: None,
            extra_evidence: Vec::new(),
            draft: false,
            expires_at: None,
            session: None,
            predicate: None,
        }
    }

    fn ev(path: &str) -> EvidenceRef {
        EvidenceRef {
            path: path.to_owned(),
            symbol: None,
            blob: "sha1:0123456789abcdef0123456789abcdef01234567".to_owned(),
            first_line: None,
            last_line: None,
            span_hash: None,
        }
    }

    #[test]
    fn v16_put_title_limit_and_newline() {
        let mut op = put();
        if let ChangeOp::MemoryPut { title, .. } = &mut op {
            *title = Some("a".repeat(160));
        }
        assert!(validate_change_op(&mut op).is_ok());
        if let ChangeOp::MemoryPut { title, .. } = &mut op {
            *title = Some("a".repeat(161));
        }
        assert_eq!(
            validate_change_op(&mut op).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        if let ChangeOp::MemoryPut { title, .. } = &mut op {
            *title = Some("two\nlines".to_owned());
        }
        assert_eq!(
            validate_change_op(&mut op).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn v16_put_extra_evidence_limit_and_span_rules() {
        let mut op = put();
        if let ChangeOp::MemoryPut { extra_evidence, .. } = &mut op {
            *extra_evidence = (0..7).map(|i| ev(&format!("src/f{i}.rs"))).collect();
        }
        assert!(validate_change_op(&mut op).is_ok());
        if let ChangeOp::MemoryPut { extra_evidence, .. } = &mut op {
            extra_evidence.push(ev("src/over.rs"));
        }
        assert_eq!(
            validate_change_op(&mut op).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        // FD7 evidence span rules apply to extraEvidence items too.
        let mut bad = ev("src/x.rs");
        bad.span_hash = Some("a".repeat(64));
        if let ChangeOp::MemoryPut { extra_evidence, .. } = &mut op {
            *extra_evidence = vec![bad];
        }
        assert_eq!(
            validate_change_op(&mut op).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn v16_put_dead_end_needs_expiry_or_evidence() {
        let mut op = put();
        if let ChangeOp::MemoryPut { kind, .. } = &mut op {
            *kind = MemoryKind::DeadEnd;
        }
        assert_eq!(
            validate_change_op(&mut op).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        if let ChangeOp::MemoryPut { expires_at, .. } = &mut op {
            *expires_at = Some("2099-01-01T00:00:00Z".to_owned());
        }
        assert!(validate_change_op(&mut op).is_ok());
        if let ChangeOp::MemoryPut {
            expires_at,
            evidence,
            ..
        } = &mut op
        {
            *expires_at = None;
            *evidence = Some(ev("src/dead.rs"));
        }
        assert!(validate_change_op(&mut op).is_ok());
    }

    #[test]
    fn v16_put_predicate_only_on_invariant() {
        let pred = Predicate {
            kind: PredicateKind::PathExists,
            path: "src/a.rs".to_owned(),
            symbol: None,
            literal: None,
        };
        let mut op = put();
        if let ChangeOp::MemoryPut { predicate, .. } = &mut op {
            *predicate = Some(pred.clone());
        }
        assert!(validate_change_op(&mut op).is_ok());
        if let ChangeOp::MemoryPut { kind, .. } = &mut op {
            *kind = MemoryKind::Decision;
        }
        assert_eq!(
            validate_change_op(&mut op).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn v16_put_draft_and_pinned_conflict() {
        let mut op = put();
        if let ChangeOp::MemoryPut { draft, pinned, .. } = &mut op {
            *draft = true;
            *pinned = true;
        }
        assert_eq!(
            validate_change_op(&mut op).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        if let ChangeOp::MemoryPut { pinned, .. } = &mut op {
            *pinned = false;
        }
        assert!(validate_change_op(&mut op).is_ok());
    }

    #[test]
    fn v16_put_session_charset_and_length() {
        let mut op = put();
        if let ChangeOp::MemoryPut { session, .. } = &mut op {
            *session = Some("a".repeat(128));
        }
        assert!(validate_change_op(&mut op).is_ok());
        if let ChangeOp::MemoryPut { session, .. } = &mut op {
            *session = Some("a".repeat(129));
        }
        assert_eq!(
            validate_change_op(&mut op).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        if let ChangeOp::MemoryPut { session, .. } = &mut op {
            *session = Some("bad session!".to_owned());
        }
        assert_eq!(
            validate_change_op(&mut op).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        if let ChangeOp::MemoryPut { session, .. } = &mut op {
            *session = Some("ok_1.2:a-b".to_owned());
        }
        assert!(validate_change_op(&mut op).is_ok());
    }

    #[test]
    fn v16_put_expires_at_must_be_utc() {
        let mut op = put();
        if let ChangeOp::MemoryPut { expires_at, .. } = &mut op {
            *expires_at = Some("2099-01-01T00:00:00+02:00".to_owned());
        }
        assert_eq!(
            validate_change_op(&mut op).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        if let ChangeOp::MemoryPut { expires_at, .. } = &mut op {
            *expires_at = Some("2099-01-01T00:00:00Z".to_owned());
        }
        assert!(validate_change_op(&mut op).is_ok());
    }

    #[test]
    fn v16_put_expires_at_normalizes_leap_spelling() {
        let mut op = put();
        if let ChangeOp::MemoryPut { expires_at, .. } = &mut op {
            *expires_at = Some("2099-01-01T23:59:60Z".to_owned());
        }
        validate_change_op(&mut op).unwrap();
        if let ChangeOp::MemoryPut { expires_at, .. } = &op {
            assert_eq!(
                expires_at.as_deref(),
                Some("2099-01-01T23:59:59Z"),
                "validated args must carry the canonical spelling of the stored seconds"
            );
        }
    }

    #[test]
    fn v16_new_change_ops_validate_id() {
        for mut op in [
            ChangeOp::MemoryPin {
                id: "INV-1".to_owned(),
                pinned: true,
            },
            ChangeOp::MemoryOutcomeOp {
                id: "INV-1".to_owned(),
                outcome: crate::contract::types_v16::MemoryOutcome::Used,
            },
            ChangeOp::MemoryPromote {
                id: "INV-1".to_owned(),
            },
        ] {
            assert!(validate_change_op(&mut op).is_ok());
        }
        let mut bad = ChangeOp::MemoryPin {
            id: "bad id".to_owned(),
            pinned: true,
        };
        assert_eq!(
            validate_change_op(&mut bad).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn v16_put_wire_defaults_decode() {
        let mut op: ChangeOp = serde_json::from_value(json!({
            "type": "memory.put", "id": "INV-1", "kind": "invariant", "text": "body"
        }))
        .unwrap();
        assert!(validate_change_op(&mut op).is_ok());
    }
}
