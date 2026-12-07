//! Maps parsed `engram` subcommands and their stdin payloads into `OperationV1`.

use crate::contract::{
    BootArgs, BriefArgs, DecayArgs, DomainError, ErrorCode, ImpactArgs, IndexArgs, MatchArgs,
    MemorySearchArgs, MemorySetStatus, OperationV1, OutlineArgs, ReadyArgs, RecallArgs, ResumeArgs,
    RollbackArgs,
};
use crate::transport::cli_args::{CliBriefFormat, CliMemStatus, Command};
use crate::transport::cli_map_ops::{build_commit_op, map_history_and_lease_cmd};
use crate::transport::cli_ops::new_uuid_v4;

/// Converts one non-operator subcommand into its wire operation (reads stdin where flagged).
pub(super) fn command_to_operation(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::Resume { .. } | Command::Brief { .. } => map_story_cmd(command),
        Command::Boot { .. } | Command::MemorySearch(_) | Command::Decay(_) | Command::Ready(_) => {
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
        _ => map_history_and_lease_cmd(command),
    }
}

fn map_story_cmd(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::Resume {
            story,
            snapshot,
            as_of,
        } => Ok(OperationV1::Resume(ResumeArgs {
            story,
            snapshot,
            as_of,
        })),
        other => map_brief_cmd(other),
    }
}

/// `brief` takes a task, a story or neither (the dirty tree); `--resume` turns a story into its
/// resume packet. `--format md` asks a story brief for its Markdown; the transport renders the
/// other two itself.
fn map_brief_cmd(command: Command) -> Result<OperationV1, DomainError> {
    let Command::Brief {
        task,
        story,
        snapshot,
        as_of,
        markdown,
        resume,
        format,
        commits,
    } = command
    else {
        return Err(DomainError::new(
            ErrorCode::InternalError,
            "unexpected command",
        ));
    };
    let md = format == CliBriefFormat::Md;
    let reject = |msg: &str| Err(DomainError::new(ErrorCode::InvalidInput, msg));
    if md && resume {
        return reject("format md does not apply to --resume");
    }
    if resume {
        // clap requires --story with --resume.
        return Ok(OperationV1::Resume(ResumeArgs {
            story: story.unwrap_or_default(),
            snapshot,
            as_of,
        }));
    }
    Ok(OperationV1::Brief(BriefArgs {
        markdown: markdown || (md && story.is_some()),
        story,
        snapshot,
        as_of,
        task,
        body: false,
        commits,
    }))
}

fn map_ledger_read_cmd(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::Boot {
            snapshot,
            as_of,
            story,
            epic,
        } => Ok(OperationV1::Boot(BootArgs {
            snapshot,
            as_of,
            story,
            epic,
        })),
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
        Command::Ready(a) => Ok(OperationV1::Ready(ReadyArgs {
            snapshot: a.snapshot,
            epic: a.epic,
            depth: a.depth,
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
/// Without a query, `recall --path P` is the outline of P (v1.6 FR1) and `recall --story S`
/// behaves like `brief --story S`; with a query and `--story S`, code recall searches S's files
/// first and `--memories` filters by S.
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
        story,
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
        if cursor.is_some() {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "--cursor requires a query or --path",
            ));
        }
        if kind.is_some() {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "--kind requires a query",
            ));
        }
        // clap requires at least one of query, --path, or --story; here only --story is set.
        return Ok(OperationV1::Brief(BriefArgs {
            story,
            snapshot: None,
            as_of: None,
            markdown: false,
            task: None,
            body: false,
            commits: false,
        }));
    };
    Ok(if memories {
        // clap rejects `--path`, `--include-calls`, `--graph` and `--body` here, so none can be
        // dropped silently.
        OperationV1::MemorySearch(MemorySearchArgs {
            query,
            snapshot: None,
            kind: kind.map(Into::into),
            story,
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
            story,
        })
    })
}

fn map_outline_cmd(
    path_pos: Option<String>,
    path_flag: Option<String>,
    include_calls: bool,
    limit: Option<usize>,
    cursor: Option<String>,
    story: Option<String>,
) -> Result<OperationV1, DomainError> {
    if let Some(path) = path_pos.or(path_flag) {
        return Ok(OperationV1::Outline(OutlineArgs {
            path,
            include_calls,
            limit,
            cursor,
        }));
    }
    if cursor.is_some() {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "--cursor requires a file path",
        ));
    }
    Ok(OperationV1::Brief(BriefArgs {
        story,
        snapshot: None,
        as_of: None,
        markdown: false,
        task: None,
        body: false,
        commits: false,
    }))
}

fn map_source_and_write_cmd(command: Command) -> Result<OperationV1, DomainError> {
    match command {
        Command::Outline {
            path_pos,
            path_flag,
            include_calls,
            limit,
            cursor,
            story,
        } => map_outline_cmd(path_pos, path_flag, include_calls, limit, cursor, story),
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
                (a.release_story, a.release_claim_id, a.release_run),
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
