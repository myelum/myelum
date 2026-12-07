//! History, diff, lease, activity, inspect, and commit subcommand mappers for `cli_map`.

use crate::contract::{
    ActivityArgs, ClaimArgs, ClaimState, ClaimsArgs, CommitArgs, DiffArgs, DomainError, ErrorCode,
    HeartbeatArgs, HistoryArgs, InspectArgs, InspectKind, InspectView, LeaseMode, OperationV1,
    PruneClaimsArgs, ReleaseArgs, ReleaseClaimSpec,
};
use crate::transport::cli_args::{
    CliClaimState, CliInspectKind, CliInspectView, CliLeaseMode, Command,
};
use crate::transport::cli_handoff::map_handoff_cmd;
use crate::transport::cli_ops::{new_uuid_v4, read_commit_changes_stdin};

pub(super) fn map_history_and_lease_cmd(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::History {
            snapshot,
            limit,
            cursor,
        } => Ok(OperationV1::History(HistoryArgs {
            snapshot,
            limit,
            cursor,
        })),
        Command::Diff {
            from,
            to,
            limit,
            cursor,
        } => Ok(OperationV1::Diff(DiffArgs {
            from,
            to,
            limit,
            cursor,
        })),
        Command::Claim(a) => Ok(OperationV1::Claim(ClaimArgs {
            story: a.story,
            request_id: a.request_id.unwrap_or_else(new_uuid_v4),
            run: a.run,
            turn: a.turn,
            session: a.session,
            harness: a.harness,
            model: a.model,
            lease_mode: match a.lease_mode {
                CliLeaseMode::Timer => LeaseMode::Timer,
                CliLeaseMode::Event => LeaseMode::Event,
            },
            ttl_seconds: a.ttl,
        })),
        Command::Heartbeat(a) => Ok(OperationV1::Heartbeat(HeartbeatArgs {
            story: a.story,
            claim_id: a.claim_id,
            run: a.run,
            beat_seq: a.beat_seq,
            model: a.model,
            ttl_seconds: a.ttl,
        })),
        other => map_release_and_inspect_cmd(other),
    }
}

fn map_release_and_inspect_cmd(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::Release(a) => Ok(OperationV1::Release(ReleaseArgs {
            story: a.story,
            claim_id: a.claim_id,
            run: a.run,
            request_id: a.request_id.unwrap_or_else(new_uuid_v4),
        })),
        Command::Claims(a) if a.prune => Ok(OperationV1::PruneClaims(PruneClaimsArgs {
            story: a.story,
            older_than_seconds: a.older_than,
        })),
        Command::Claims(a) => Ok(OperationV1::Claims(ClaimsArgs {
            story: a.story,
            state: a.state.map(|s| match s {
                CliClaimState::Active => ClaimState::Active,
                CliClaimState::Stale => ClaimState::Stale,
            }),
            active_only: a.active,
            limit: a.limit,
            cursor: a.cursor,
        })),
        Command::PruneClaims { story, older_than } => {
            Ok(OperationV1::PruneClaims(PruneClaimsArgs {
                story,
                older_than_seconds: older_than,
            }))
        }
        Command::Activity {
            after_event_id,
            story,
            limit,
        } => Ok(OperationV1::Activity(ActivityArgs {
            after_event_id,
            story,
            limit,
        })),
        Command::Inspect {
            kind,
            id_pos,
            id_flag,
            snapshot,
            verify_evidence,
            view,
        } => Ok(map_inspect_cmd(
            kind,
            id_pos,
            id_flag,
            snapshot,
            verify_evidence,
            view,
        )),
        other => map_handoff_cmd(other),
    }
}

fn map_inspect_cmd(
    kind: Option<CliInspectKind>,
    id_pos: Option<String>,
    id_flag: Option<String>,
    snapshot: Option<String>,
    verify_evidence: bool,
    view: Option<CliInspectView>,
) -> OperationV1 {
    let resolved_view = match view {
        Some(CliInspectView::Story) => InspectView::Story,
        Some(CliInspectView::Default) => InspectView::Default,
        None if matches!(kind, Some(CliInspectKind::Story)) => InspectView::Story,
        None => InspectView::Default,
    };
    // A ticket-only view must not fail validation on a memory attempt (FR1 fix).
    let resolved_kind = match kind.unwrap_or(match resolved_view {
        InspectView::Story => CliInspectKind::Ticket,
        InspectView::Default => CliInspectKind::Memory,
    }) {
        CliInspectKind::Memory => InspectKind::Memory,
        CliInspectKind::Ticket | CliInspectKind::Story | CliInspectKind::Epic => {
            InspectKind::Ticket
        }
    };
    OperationV1::Inspect(InspectArgs {
        snapshot,
        kind: resolved_kind,
        id: id_pos.or(id_flag).unwrap_or_default(),
        verify_evidence,
        view: resolved_view,
    })
}

pub(super) fn build_commit_op(
    message: String,
    expect_head: String,
    request_id: String,
    actor: Option<String>,
    flags: (bool, bool),
    release: (Option<String>, Option<String>, Option<String>),
) -> Result<OperationV1, DomainError> {
    let (empty, dry_run) = flags;
    let release_claim = match release {
        (None, None, None) => None,
        (Some(story), Some(claim_id), Some(run)) => Some(ReleaseClaimSpec {
            story,
            claim_id,
            run,
        }),
        _ => {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "release-story, release-claim-id, and release-run must be passed together",
            ));
        }
    };
    let changes = read_commit_changes_stdin(empty)?;
    Ok(OperationV1::Commit(CommitArgs {
        expect_head,
        request_id,
        message,
        actor,
        changes,
        release_claim,
        dry_run,
    }))
}
