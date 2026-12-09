//! Maps parsed `engram` subcommands and their stdin payloads into `OperationV1`.

use crate::contract::{
    BootArgs, DecayArgs, DomainError, ErrorCode, ImpactArgs, IndexArgs, MatchArgs,
    MemorySearchArgs, MemorySetStatus, OperationV1, OutlineArgs, RecallArgs, RollbackArgs,
};
use crate::transport::cli_args::{CliMemStatus, Command};
use crate::transport::cli_map_ops::{build_commit_op, map_history_and_inspect_cmd};
use crate::transport::cli_ops::new_uuid_v4;

/// Converts one non-operator subcommand into its wire operation (reads stdin where flagged).
pub(super) fn command_to_operation(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::Boot { .. } | Command::MemorySearch(_) | Command::Decay(_) => {
            map_ledger_read_cmd(command)
        }
        Command::Recall { .. } => map_recall_cmd(command),
        Command::Match { path, exclude } => Ok(OperationV1::Match(MatchArgs { path, exclude })),
        Command::Impact(a) => Ok(OperationV1::Impact(ImpactArgs {
            paths: a.paths,
            blast: a.blast,
        })),
        Command::Outline { .. } | Command::Index(_) | Command::Commit(_) | Command::Rollback(_) => {
            map_source_and_write_cmd(command)
        }
        _ => map_history_and_inspect_cmd(command),
    }
}

fn map_ledger_read_cmd(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::Boot { snapshot, as_of } => Ok(OperationV1::Boot(BootArgs { snapshot, as_of })),
        Command::MemorySearch(a) => Ok(OperationV1::MemorySearch(MemorySearchArgs {
            query: a.query_pos.or(a.query_flag).unwrap_or_default(),
            snapshot: a.snapshot,
            kind: a.kind.map(Into::into),
            story: a.story,
            path: a.path,
            status: match a.status {
                CliMemStatus::Active => MemorySetStatus::Active,
                CliMemStatus::Archived => MemorySetStatus::Archived,
            },
            limit: a.limit,
            cursor: a.cursor,
        })),
        Command::Decay(a) => Ok(OperationV1::Decay(DecayArgs {
            snapshot: a.snapshot,
            as_of: a.as_of,
            kind: a.kind.map(Into::into),
            limit: a.limit,
            cursor: a.cursor,
        })),
        _ => Err(DomainError::new(
            ErrorCode::InternalError,
            "unexpected command",
        )),
    }
}

/// `recall` searches code symbols, or with `--memories` the ledger (the `memory_search` op).
/// Without a query, `recall --path P` is the outline of P (v1.6 FR1).
fn map_recall_cmd(command: Command) -> Result<OperationV1, DomainError> {
    let Command::Recall {
        query_pos,
        query_flag,
        path,
        include_calls,
        graph,
        body,
        limit,
        cursor,
        memories,
        kind,
    } = command
    else {
        return Err(DomainError::new(
            ErrorCode::InternalError,
            "unexpected command",
        ));
    };
    let Some(query) = query_pos.or(query_flag) else {
        if graph || body {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "--graph and --body need a query",
            ));
        }
        if let Some(path) = path {
            return Ok(OperationV1::Outline(OutlineArgs {
                path,
                include_calls,
                limit,
                cursor,
            }));
        }
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "recall requires a query or --path",
        ));
    };
    Ok(if memories {
        // clap rejects `--path`, `--include-calls`, `--graph` and `--body` here, so none can be
        // dropped silently.
        OperationV1::MemorySearch(MemorySearchArgs {
            query,
            snapshot: None,
            kind: kind.map(Into::into),
            story: None,
            path: None,
            status: MemorySetStatus::Active,
            limit,
            cursor,
        })
    } else {
        OperationV1::Recall(RecallArgs {
            query,
            path,
            include_calls,
            limit,
            cursor,
            graph,
            body,
        })
    })
}

fn map_source_and_write_cmd(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::Outline {
            path_pos,
            path_flag,
            include_calls,
            limit,
            cursor,
        } => Ok(OperationV1::Outline(OutlineArgs {
            path: path_pos.or(path_flag).unwrap_or_default(),
            include_calls,
            limit,
            cursor,
        })),
        Command::Index(a) => Ok(OperationV1::Index(IndexArgs {
            path: a.path_pos.or(a.path_flag),
            cursor: a.cursor,
            all: a.all,
        })),
        Command::Commit(a) => {
            let a = *a;
            build_commit_op(
                a.message,
                a.expect_head,
                match a.request_id {
                    Some(id) => id,
                    None if a.dry_run => String::new(),
                    None => new_uuid_v4(),
                },
                a.actor,
                (a.empty, a.dry_run),
            )
        }
        Command::Rollback(a) => Ok(OperationV1::Rollback(RollbackArgs {
            expect_head: a.expect_head,
            request_id: a.request_id,
            target: a.target,
            actor: a.actor,
        })),
        _ => Err(DomainError::new(
            ErrorCode::InternalError,
            "unexpected command",
        )),
    }
}
