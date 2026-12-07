//! Ticket `ticket.put` / `ticket.patch` mutation handlers and workflow transition enforcement.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, Transaction, params};

use crate::contract::{
    ChangeOp, CommitAppliedSummary, DomainError, ErrorCode, StoryStatus, TicketAppliedSummary,
    TicketKind,
};
use crate::core::ledger::bucket_index;
use crate::core::tickets::TicketRecord;
use crate::store::ledger_sets::insert_ticket_rev;

/// Shared mutable ticket set handles passed into `ticket.put` / `ticket.patch`.
pub(super) struct TicketMutView<'a> {
    pub ticket_rev_map: &'a mut BTreeMap<String, [u8; 32]>,
    pub tickets: &'a mut BTreeMap<String, TicketRecord>,
    pub touched_tickets: &'a mut BTreeSet<u8>,
    pub applied: &'a mut CommitAppliedSummary,
}

/// Applies `ChangeOp::TicketPut`, enforcing non-reuse of archived IDs and kind stability.
pub(super) fn apply_ticket_put(
    tx: &Transaction<'_>,
    op: &ChangeOp,
    view: &mut TicketMutView<'_>,
) -> Result<(), DomainError> {
    let ChangeOp::TicketPut {
        id,
        kind,
        title,
        epic,
        status,
        priority,
        owner,
        acceptance,
    } = op
    else {
        return Ok(());
    };
    if !view.tickets.contains_key(id) {
        check_new_ticket_id_eligibility(tx, id, *kind)?;
    }
    if let Some(existing) = view.tickets.get(id) {
        if existing.kind != *kind {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                "cannot change ticket kind between epic and story",
            )
            .with_transition(
                format!("kind={}", existing.kind.as_str()),
                vec![existing.kind.as_str().to_owned()],
                Some("create a new ticket instead"),
            ));
        }
        validate_story_status_edge(existing.status, *status)?;
    }
    let rec = TicketRecord {
        id: id.clone(),
        kind: *kind,
        epic: epic.clone(),
        title: title.clone(),
        priority: *priority,
        owner: owner.clone(),
        acceptance: acceptance.clone(),
        status: *status,
    };
    let rev = insert_ticket_rev(tx, &rec)?;
    view.applied.tickets.push(TicketAppliedSummary {
        id: id.clone(),
        action: "put".to_owned(),
        status: rec.status,
    });
    view.tickets.insert(id.clone(), rec);
    view.ticket_rev_map.insert(id.clone(), rev);
    view.touched_tickets.insert(bucket_index(id));
    Ok(())
}

/// Applies `ChangeOp::TicketPatch`, merging only supplied fields while preserving transition rules.
pub(super) fn apply_ticket_patch(
    tx: &Transaction<'_>,
    op: &ChangeOp,
    view: &mut TicketMutView<'_>,
) -> Result<(), DomainError> {
    let ChangeOp::TicketPatch {
        id,
        title,
        status,
        priority,
        owner,
        acceptance,
    } = op
    else {
        return Ok(());
    };
    let existing = view
        .tickets
        .get(id)
        .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "ticket not found"))?
        .clone();
    if existing.kind == TicketKind::Epic
        && (status.is_some() || priority.is_some() || owner.is_some() || acceptance.is_some())
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "epics can only patch title",
        ));
    }
    let merged = TicketRecord {
        id: existing.id.clone(),
        kind: existing.kind,
        epic: existing.epic.clone(),
        title: title.clone().unwrap_or(existing.title),
        priority: priority.or(existing.priority),
        owner: owner.clone().or(existing.owner),
        acceptance: acceptance.clone().or(existing.acceptance),
        status: status.or(existing.status),
    };
    if merged.kind == TicketKind::Story {
        validate_story_status_edge(existing.status, merged.status)?;
        if merged.status == Some(StoryStatus::Doing) && merged.owner.is_none() {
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
        if merged.status == Some(StoryStatus::Done) && merged.acceptance.is_none() {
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
    let rev = insert_ticket_rev(tx, &merged)?;
    view.applied.tickets.push(TicketAppliedSummary {
        id: id.clone(),
        action: "patch".to_owned(),
        status: merged.status,
    });
    view.tickets.insert(id.clone(), merged);
    view.ticket_rev_map.insert(id.clone(), rev);
    view.touched_tickets.insert(bucket_index(id));
    Ok(())
}

fn check_new_ticket_id_eligibility(
    tx: &Transaction<'_>,
    id: &str,
    kind: TicketKind,
) -> Result<(), DomainError> {
    let was_archived: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM archived_ticket_ids WHERE logical_id = ?1",
            params![id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "archived ticket lookup failed"))?;
    if was_archived.is_some() {
        return Err(DomainError::new(
            ErrorCode::InvalidTransition,
            "cannot reuse archived ticket ID",
        ));
    }
    let prev_kind: Option<String> = tx
        .query_row(
            "SELECT kind FROM ticket_rev WHERE logical_id = ?1 LIMIT 1",
            params![id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "ticket kind history lookup failed"))?;
    if let Some(pk) = prev_kind
        && TicketKind::parse_str(&pk)? != kind
    {
        return Err(DomainError::new(
            ErrorCode::InvalidTransition,
            "cannot reuse logical ticket ID with a different kind",
        ));
    }
    Ok(())
}

/// Enforces `ARCHITECTURE.md:105`: stories move `todo -> doing -> done` and reopen explicitly to `todo`.
fn validate_story_status_edge(
    old_status: Option<StoryStatus>,
    new_status: Option<StoryStatus>,
) -> Result<(), DomainError> {
    let (Some(old), Some(new)) = (old_status, new_status) else {
        return Ok(());
    };
    let allowed = matches!(
        (old, new),
        (StoryStatus::Todo, StoryStatus::Todo | StoryStatus::Doing)
            | (
                StoryStatus::Doing,
                StoryStatus::Todo | StoryStatus::Doing | StoryStatus::Done
            )
            | (StoryStatus::Done, StoryStatus::Done | StoryStatus::Todo)
    );
    if !allowed {
        let targets = match old {
            StoryStatus::Todo => vec!["todo", "doing"],
            StoryStatus::Doing => vec!["todo", "doing", "done"],
            StoryStatus::Done => vec!["done", "todo"],
        };
        return Err(DomainError::new(
            ErrorCode::InvalidTransition,
            "invalid story status transition; move todo -> doing -> done or reopen to todo",
        )
        .with_transition(
            format!("status={}", old.as_str()),
            targets.into_iter().map(str::to_owned).collect(),
            None,
        ));
    }
    Ok(())
}
