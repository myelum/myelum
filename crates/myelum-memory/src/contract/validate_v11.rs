//! v1.1 wire boundary validators for `ticket.patch`, `handoff`, and `handoff_save`.

use crate::contract::budget::{
    MAX_BUDGET_BYTES, MAX_BUDGET_TOKENS, count_tokens, encode_envelope_with_lf,
};
use crate::contract::cursor::{CursorPayload, encode_cursor};
use crate::contract::requests::{ChangeOp, HandoffArgs, HandoffSaveArgs};
use crate::contract::responses::{HandoffData, HandoffItem};
use crate::contract::types::{
    DEFAULT_HANDOFF_LIMIT, DomainError, EnvelopeOk, ErrorCode, ErrorDetails, StoryStatus,
    TicketKind, WIRE_VERSION, limits, parse_positive_decimal_id, validate_limit_with_default,
    validate_logical_id, validate_relative_path, validate_tagged_blob, validate_text,
    validate_uuid,
};

/// High-token placeholder 64-hex digest used to bound worst-case single-item read envelopes.
const WORST_CASE_HEX64: &str = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0";

/// Validates `ChangeOp::TicketPut` field rules, priority bounds, and secret screening.
pub(super) fn validate_ticket_put(change: &ChangeOp) -> Result<(), DomainError> {
    let ChangeOp::TicketPut {
        id,
        kind,
        title,
        epic,
        status,
        priority,
        owner,
        acceptance,
    } = change
    else {
        return Ok(());
    };
    validate_logical_id(id, "ticket.id")?;
    validate_text(title, "ticket.title", limits::TITLE, false, true)?;
    match kind {
        TicketKind::Epic => {
            if epic.is_some()
                || status.is_some()
                || priority.is_some()
                || owner.is_some()
                || acceptance.is_some()
            {
                return Err(DomainError::new(
                    ErrorCode::InvalidInput,
                    "epics cannot carry epic, status, priority, owner, or acceptance",
                ));
            }
        }
        TicketKind::Story => {
            let epic_id = epic
                .as_deref()
                .ok_or_else(|| DomainError::new(ErrorCode::InvalidInput, "story requires epic"))?;
            validate_logical_id(epic_id, "ticket.epic")?;
            let st = status.ok_or_else(|| {
                DomainError::new(ErrorCode::InvalidInput, "story requires status")
            })?;
            let prio = priority.ok_or_else(|| {
                DomainError::new(ErrorCode::InvalidInput, "story requires priority")
            })?;
            if prio > 3 {
                return Err(DomainError::new(
                    ErrorCode::InvalidInput,
                    "story priority must be in 0..=3",
                ));
            }
            if let Some(own) = owner {
                validate_text(own, "ticket.owner", limits::SHORT_LABEL, false, true)?;
            }
            if let Some(acc) = acceptance {
                validate_text(acc, "ticket.acceptance", limits::ACCEPTANCE, true, true)?;
            }
            if st == StoryStatus::Doing && owner.is_none() {
                return Err(DomainError::new(
                    ErrorCode::InvalidTransition,
                    "doing story requires owner",
                )
                .with_transition(
                    "status=doing, owner=none",
                    vec!["todo".to_owned(), "doing with owner".to_owned()],
                    Some("add --owner <name>"),
                ));
            }
            if st == StoryStatus::Done && acceptance.is_none() {
                return Err(DomainError::new(
                    ErrorCode::InvalidTransition,
                    "done story requires acceptance notes",
                )
                .with_transition(
                    "status=done, acceptance=none",
                    vec!["doing".to_owned(), "done with acceptance".to_owned()],
                    Some("add --acceptance <text>"),
                ));
            }
        }
    }
    Ok(())
}

/// Maximum completed bullet entries in one handoff checkpoint.
pub const MAX_HANDOFF_COMPLETED: usize = 24;
/// Maximum next-step entries in one handoff checkpoint.
pub const MAX_HANDOFF_NEXT_STEPS: usize = 24;
/// Maximum touched file paths in one handoff checkpoint.
pub const MAX_HANDOFF_FILES: usize = 64;
/// Maximum open questions in one handoff checkpoint.
pub const MAX_HANDOFF_QUESTIONS: usize = 12;
/// Maximum structured verification checks in one handoff checkpoint.
pub const MAX_HANDOFF_CHECKS: usize = 32;
/// Maximum tracked files per individual verification check.
pub const MAX_CHECK_FILES: usize = 16;

/// Validates `ChangeOp::TicketPatch` field constraints and secret screening.
pub(super) fn validate_ticket_patch(change: &ChangeOp) -> Result<(), DomainError> {
    let ChangeOp::TicketPatch {
        id,
        title,
        status,
        priority,
        owner,
        acceptance,
    } = change
    else {
        return Ok(());
    };
    validate_logical_id(id, "ticket.id")?;
    if title.is_none()
        && status.is_none()
        && priority.is_none()
        && owner.is_none()
        && acceptance.is_none()
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "ticket.patch requires at least one field to update",
        ));
    }
    if let Some(t) = title {
        validate_text(t, "ticket.title", limits::TITLE, false, true)?;
    }
    if let Some(prio) = priority
        && *prio > 3
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "story priority must be in 0..=3",
        ));
    }
    if let Some(own) = owner {
        validate_text(own, "ticket.owner", limits::SHORT_LABEL, false, true)?;
    }
    if let Some(acc) = acceptance {
        validate_text(acc, "ticket.acceptance", limits::ACCEPTANCE, true, true)?;
    }
    Ok(())
}

/// Validates `handoff` read query arguments.
pub(super) fn validate_handoff(a: &HandoffArgs) -> Result<(), DomainError> {
    if let Some(id) = &a.id {
        parse_positive_decimal_id(id, "id")?;
        if a.story.is_some() || a.include_resolved || a.cursor.is_some() || a.limit.is_some() {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "handoff id cannot be combined with story, includeResolved, cursor, or limit",
            ));
        }
    }
    if let Some(st) = &a.story {
        validate_logical_id(st, "story")?;
    }
    validate_limit_with_default(a.limit, DEFAULT_HANDOFF_LIMIT)?;
    Ok(())
}

/// Validates `handoff_save` payload limits, path confinement grammar, and secret screening.
pub(super) fn validate_handoff_save(a: &mut HandoffSaveArgs) -> Result<(), DomainError> {
    a.request_id = validate_uuid(&a.request_id, "requestId")?;
    if let Some(n) = a.token_count
        && n > i64::MAX as u64
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "handoff.tokenCount exceeds the wire-safe integer range (i64::MAX)",
        ));
    }
    validate_handoff_identity(a)?;
    validate_text(
        &a.summary,
        "handoff.summary",
        limits::HANDOFF_SUMMARY,
        true,
        true,
    )?;
    validate_bounded_list(
        &a.completed,
        MAX_HANDOFF_COMPLETED,
        "handoff.completed",
        limits::HANDOFF_ITEM,
    )?;
    validate_bounded_list(
        &a.next_steps,
        MAX_HANDOFF_NEXT_STEPS,
        "handoff.nextSteps",
        limits::HANDOFF_ITEM,
    )?;
    if a.touched_files.len() > MAX_HANDOFF_FILES {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("handoff.touchedFiles exceeds limit of {MAX_HANDOFF_FILES}"),
        ));
    }
    for path in &a.touched_files {
        validate_relative_path(path, "handoff.touchedFiles")?;
    }
    validate_bounded_list(
        &a.open_questions,
        MAX_HANDOFF_QUESTIONS,
        "handoff.openQuestions",
        limits::HANDOFF_ITEM,
    )?;
    if let Some(ver) = &a.verification {
        validate_text(
            ver,
            "handoff.verification",
            limits::HANDOFF_VERIFICATION,
            true,
            true,
        )?;
    }
    if let Some(notes) = &a.notes {
        validate_text(notes, "handoff.notes", limits::HANDOFF_NOTES, true, true)?;
    }
    if let Some(git_head) = &a.git_head {
        validate_git_commit_hex(git_head)?;
    }
    validate_tracked_files(&a.tracked_files)?;
    validate_handoff_checks(&a.checks)?;
    if let Some(sup) = &a.supersedes_id {
        parse_positive_decimal_id(sup, "handoff.supersedesId")?;
    }
    if a.supersede_latest && a.supersedes_id.is_some() {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "handoff.supersedeLatest cannot combine with handoff.supersedesId",
        ));
    }
    Ok(())
}

/// Validates the optional scope and identity labels (`story`, `branch`, `session`,
/// `continuesSession`, `harness`, `model`) used for handoff scoping and supersede matching.
fn validate_handoff_identity(a: &HandoffSaveArgs) -> Result<(), DomainError> {
    if let Some(st) = &a.story {
        validate_logical_id(st, "handoff.story")?;
    }
    if let Some(br) = &a.branch {
        validate_text(br, "handoff.branch", limits::SESSION_FIELD, false, true)?;
    }
    if let Some(sess) = &a.session {
        validate_text(sess, "handoff.session", limits::SESSION_FIELD, false, true)?;
    }
    if let Some(cont) = &a.continues_session {
        validate_text(
            cont,
            "handoff.continuesSession",
            limits::SESSION_FIELD,
            false,
            true,
        )?;
    }
    if let Some(h) = &a.harness {
        validate_text(h, "handoff.harness", limits::SHORT_LABEL, false, true)?;
    }
    if let Some(m) = &a.model {
        validate_text(m, "handoff.model", limits::SESSION_FIELD, false, true)?;
    }
    Ok(())
}

fn validate_git_commit_hex(val: &str) -> Result<(), DomainError> {
    let valid_len = val.len() == 40 || val.len() == 64;
    let valid_hex = val
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid_len || !valid_hex {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "handoff.gitHead must be 40 or 64 lowercase hex characters",
        ));
    }
    Ok(())
}

fn validate_tracked_files(files: &[crate::contract::TrackedFileRef]) -> Result<(), DomainError> {
    if files.len() > MAX_HANDOFF_FILES {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("handoff.trackedFiles exceeds limit of {MAX_HANDOFF_FILES}"),
        ));
    }
    for f in files {
        validate_relative_path(&f.path, "handoff.trackedFiles.path")?;
        validate_tagged_blob(&f.blob, "handoff.trackedFiles.blob")?;
    }
    Ok(())
}

fn validate_handoff_checks(checks: &[crate::contract::HandoffCheck]) -> Result<(), DomainError> {
    if checks.len() > MAX_HANDOFF_CHECKS {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("handoff.checks exceeds limit of {MAX_HANDOFF_CHECKS}"),
        ));
    }
    for check in checks {
        validate_text(
            &check.name,
            "handoff.checks.name",
            limits::SHORT_LABEL,
            false,
            true,
        )?;
        if let Some(p) = &check.platform {
            validate_text(
                p,
                "handoff.checks.platform",
                limits::SHORT_LABEL,
                false,
                true,
            )?;
        }
        if let Some(cmd) = &check.command {
            validate_text(
                cmd,
                "handoff.checks.command",
                limits::HANDOFF_ITEM,
                false,
                true,
            )?;
        }
        if let Some(cov) = &check.coverage {
            validate_text(
                cov,
                "handoff.checks.coverage",
                limits::HANDOFF_ITEM,
                false,
                true,
            )?;
        }
        if let Some(rep) = &check.reported_by {
            validate_text(
                rep,
                "handoff.checks.reportedBy",
                limits::SHORT_LABEL,
                false,
                true,
            )?;
        }
        if check.files.len() > MAX_CHECK_FILES {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("handoff.checks.files exceeds limit of {MAX_CHECK_FILES}"),
            ));
        }
        for path in &check.files {
            validate_relative_path(path, "handoff.checks.files")?;
        }
    }
    Ok(())
}

fn validate_bounded_list(
    items: &[String],
    max_items: usize,
    field: &str,
    max_item_bytes: usize,
) -> Result<(), DomainError> {
    if items.len() > max_items {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} exceeds limit of {max_items}"),
        ));
    }
    for item in items {
        validate_text(item, field, max_item_bytes, false, true)?;
    }
    Ok(())
}

/// Rejects any `handoff_save` whose worst-case single-item read envelope (accounting for
/// `resolvedAt`, max decimal IDs, paging cursor, and arbitrary future 64-hex hashes) exceeds
/// `MAX_BUDGET_TOKENS` or `MAX_BUDGET_BYTES` so an unreadable checkpoint is never persisted.
pub fn validate_handoff_readable_within_server_max(
    args: &HandoffSaveArgs,
) -> Result<(), DomainError> {
    let max_id = i64::MAX.to_string();
    // Worst-case encoded cursor: base64 length grows monotonically with the raw JSON length,
    // maximized by the longest epoch spelling (i64::MIN, 20 chars) and a 19-digit decimal key.
    let mut worst_cursor = String::new();
    for epoch in [i64::MAX, i64::MIN] {
        let cursor = encode_cursor(&CursorPayload {
            v: 1,
            op: "handoff".to_owned(),
            filter_hash: "ffffffffffffffff".to_owned(),
            snapshot: None,
            as_of: None,
            incarnation: None,
            generation: None,
            epoch: Some(epoch),
            key: max_id.clone(),
        })
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "cursor encode failed"))?;
        if cursor.len() >= worst_cursor.len() {
            worst_cursor = cursor;
        }
    }
    // Equal-length base64 strings can differ in cl100k_base token counts, so one sample is not
    // an upper bound. Charge every variable cursor byte as one token AND one byte (cl100k never
    // emits more ordinary tokens than UTF-8 bytes), mirroring the BOOT_PREFIX_MAX_BYTES method.
    let cursor_token_headroom = worst_cursor
        .len()
        .saturating_sub(count_tokens(&worst_cursor));
    // Two arbitrary future 64-hex snapshot/head hashes: charge 128 bytes as tokens.
    let hex_headroom = 128usize.saturating_sub(count_tokens(WORST_CASE_HEX64).saturating_mul(2));
    let mut worst_tokens = 0usize;
    let mut worst_bytes = 0usize;
    for drifted in [false, true] {
        let item = worst_case_handoff_item(args, &max_id, drifted);
        let env = EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            data: HandoffData {
                head: WORST_CASE_HEX64.to_owned(),
                epoch: max_id.clone(),
                items: vec![item],
                next_cursor: Some(worst_cursor.clone()),
            },
            truncated: true,
        };
        let (_, meas) = encode_envelope_with_lf(&env)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "handoff encode failed"))?;
        worst_tokens = worst_tokens.max(
            meas.tokens
                .saturating_add(cursor_token_headroom)
                .saturating_add(hex_headroom),
        );
        worst_bytes = worst_bytes.max(meas.bytes);
    }
    if worst_tokens > MAX_BUDGET_TOKENS || worst_bytes > MAX_BUDGET_BYTES {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!(
                "handoff exceeds maximum readable single-item envelope ({MAX_BUDGET_TOKENS} tokens / {MAX_BUDGET_BYTES} bytes)"
            ),
        )
        .with_details(ErrorDetails {
            needed_tokens: Some(worst_tokens),
            needed_bytes: Some(worst_bytes),
            ..ErrorDetails::default()
        }));
    }
    Ok(())
}

fn worst_case_handoff_item(args: &HandoffSaveArgs, max_id: &str, drifted: bool) -> HandoffItem {
    HandoffItem {
        handoff_id: max_id.to_owned(),
        created_at: "2099-12-31T23:59:59Z".to_owned(),
        snapshot: WORST_CASE_HEX64.to_owned(),
        snapshot_drifted: drifted,
        epoch: max_id.to_owned(),
        story: args.story.clone(),
        branch: args.branch.clone(),
        session: args.session.clone(),
        harness: args.harness.clone(),
        model: args.model.clone(),
        token_count: args.token_count,
        summary: args.summary.clone(),
        completed: args.completed.clone(),
        next_steps: args.next_steps.clone(),
        touched_files: args.touched_files.clone(),
        open_questions: args.open_questions.clone(),
        verification: args.verification.clone(),
        notes: args.notes.clone(),
        git_head: args.git_head.clone(),
        tracked_files: args.tracked_files.clone(),
        checks: args.checks.clone(),
        supersedes_id: args.supersedes_id.clone(),
        resolved_at: Some("2099-12-31T23:59:59Z".to_owned()),
        tier: args.tier.unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dense near-limit payload: 59 high-token paths plus a 1-token-per-byte summary knob.
    fn dense_args(pad: usize) -> HandoffSaveArgs {
        HandoffSaveArgs {
            request_id: "12000000-0000-4000-8000-000000000090".to_owned(),
            story: None,
            branch: None,
            session: None,
            harness: None,
            model: None,
            token_count: None,
            summary: "x!y@".repeat(512 + pad),
            completed: Vec::new(),
            next_steps: Vec::new(),
            touched_files: vec!["a/b/".repeat(255) + "f.rs"; 59],
            open_questions: Vec::new(),
            verification: None,
            notes: None,
            git_head: None,
            tracked_files: Vec::new(),
            checks: Vec::new(),
            supersedes_id: None,
            supersede_latest: false,
            continues_session: None,
            tier: None,
        }
    }

    /// Replicates the OLD sample-cursor bound (all-`f` filter hash, epoch `i64::MAX`) to prove
    /// the reviewed flaw: equal-length base64 cursors can carry more tokens than the sample.
    fn old_sample_cursor_bound(args: &HandoffSaveArgs) -> usize {
        let max_id = i64::MAX.to_string();
        let sample = encode_cursor(&CursorPayload {
            v: 1,
            op: "handoff".to_owned(),
            filter_hash: "ffffffffffffffff".to_owned(),
            snapshot: None,
            as_of: None,
            incarnation: None,
            generation: None,
            epoch: Some(i64::MAX),
            key: max_id.clone(),
        })
        .unwrap();
        let hex_headroom = 64usize.saturating_sub(count_tokens(WORST_CASE_HEX64)) * 2;
        let mut worst = 0usize;
        for drifted in [false, true] {
            let env = EnvelopeOk {
                v: WIRE_VERSION,
                ok: true,
                data: HandoffData {
                    head: WORST_CASE_HEX64.to_owned(),
                    epoch: max_id.clone(),
                    items: vec![worst_case_handoff_item(args, &max_id, drifted)],
                    next_cursor: Some(sample.clone()),
                },
                truncated: true,
            };
            let (_, meas) = encode_envelope_with_lf(&env).unwrap();
            worst = worst.max(meas.tokens.saturating_add(hex_headroom));
        }
        worst
    }

    #[test]
    fn readability_guard_uses_proven_cursor_bound_not_one_base64_sample() {
        // Binary-search the smallest 4-byte summary pad the guard rejects.
        let (mut lo, mut hi) = (0usize, 512usize);
        assert!(validate_handoff_readable_within_server_max(&dense_args(lo)).is_ok());
        assert!(validate_handoff_readable_within_server_max(&dense_args(hi)).is_err());
        while lo + 1 < hi {
            let mid = (lo + hi) / 2;
            if validate_handoff_readable_within_server_max(&dense_args(mid)).is_ok() {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let rejected = dense_args(hi);
        let err = validate_handoff_readable_within_server_max(&rejected).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        let needed = err.details.unwrap().needed_tokens.unwrap();
        assert!(needed > MAX_BUDGET_TOKENS);
        // The old single-sample bound still rated this row readable: the proven variable-cursor
        // upper bound must close that gap (equal-length base64 differs in cl100k token counts).
        let old_bound = old_sample_cursor_bound(&rejected);
        assert!(
            old_bound <= MAX_BUDGET_TOKENS,
            "expected the old sample-cursor guard to accept this row (old bound {old_bound})"
        );
        // The near-limit accepted row stays accepted.
        assert!(validate_handoff_readable_within_server_max(&dense_args(lo)).is_ok());
    }

    #[test]
    fn handoff_save_rejects_token_count_above_i64_max_before_hashing() {
        let mut args = dense_args(0);
        args.summary = "ok".to_owned();
        args.touched_files = Vec::new();
        args.token_count = Some(i64::MAX as u64);
        let mut a = args.clone();
        assert!(validate_handoff_save(&mut a).is_ok());
        a.token_count = Some(i64::MAX as u64 + 1);
        assert_eq!(
            validate_handoff_save(&mut a).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        a.token_count = Some(u64::MAX);
        assert_eq!(
            validate_handoff_save(&mut a).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn handoff_save_rejects_supersede_latest_combined_with_supersedes_id() {
        let mut a = dense_args(0);
        a.summary = "ok".to_owned();
        a.touched_files = Vec::new();
        a.supersede_latest = true;
        assert!(validate_handoff_save(&mut a).is_ok());
        a.supersedes_id = Some("1".to_owned());
        assert_eq!(
            validate_handoff_save(&mut a).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn handoff_save_continues_session_follows_session_field_rules() {
        let mut a = dense_args(0);
        a.summary = "ok".to_owned();
        a.touched_files = Vec::new();
        a.continues_session = Some("sess-0".to_owned());
        assert!(validate_handoff_save(&mut a).is_ok());
        a.continues_session = Some("x".repeat(limits::SESSION_FIELD + 1));
        assert_eq!(
            validate_handoff_save(&mut a).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        a.continues_session = Some("ghp_0123456789abcdef0123456789abcdef0123".to_owned());
        assert_eq!(
            validate_handoff_save(&mut a).unwrap_err().code,
            ErrorCode::SecretBlocked
        );
    }
}
