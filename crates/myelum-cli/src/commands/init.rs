//! First-class `myelum init` subcommand: initializes the project ledger and runs initial L2
//! worktree indexing in one command.

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use engram::app::{AppDispatcher, Capabilities, Clock, SystemClock};
use engram::contract::{
    DomainError, ErrorCode, IndexArgs, OperationV1, RequestBudget, RequestV1, WIRE_VERSION,
};
use engram::source::git::inspect_git_worktree;
use engram::store::ledger::LedgerStore;
use engram::store::{
    ProjectPaths, build_project_paths, compute_project_key, compute_root_id, resolve_data_dir,
};
use engram::transport::cli_ops::{emit_domain_error, emit_ok_json, write_stdout};
use serde_json::{Value, json};

#[derive(Debug, Parser)]
#[command(
    name = "myelum init",
    about = "Initialize project ledger and build the initial L2 code index"
)]
struct InitCli {
    /// Target repository or worktree root directory (defaults to current working directory)
    #[arg(long)]
    root: Option<PathBuf>,

    /// Register the enclosing Git worktree only when eligible; otherwise skip (exit 0)
    #[arg(long, conflicts_with_all = ["index", "no_index"])]
    auto: bool,

    /// Run full L2 indexing after ledger initialization (enabled by default)
    #[arg(long, conflicts_with = "no_index")]
    index: bool,

    /// Skip the initial L2 code indexing pass (ledger registration only)
    #[arg(long, conflicts_with = "index")]
    no_index: bool,
}

/// Dispatch `myelum init [--root DIR] [--auto | --index | --no-index]`.
pub fn run(subargs: &[OsString]) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 1);
    argv.push(OsString::from("myelum init"));
    argv.extend(subargs.iter().cloned());

    let parsed = match InitCli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };

    if parsed.auto {
        return run_auto_init(parsed.root);
    }

    match run_init_and_index(parsed.root, !parsed.no_index) {
        Ok(InitOutcome::Ok(data)) => emit_ok_json(data),
        Ok(InitOutcome::PassthroughError {
            json_with_lf,
            exit_code,
        }) => {
            if write_stdout(&json_with_lf).is_err() {
                return ExitCode::from(ErrorCode::IoError.exit_code());
            }
            ExitCode::from(exit_code)
        }
        Err(err) => emit_domain_error(&err),
    }
}

enum InitOutcome {
    Ok(Value),
    PassthroughError { json_with_lf: String, exit_code: u8 },
}

fn run_auto_init(root_arg: Option<PathBuf>) -> ExitCode {
    let mut argv = Vec::with_capacity(5);
    argv.push(OsString::from("engram"));
    argv.push(OsString::from("init"));
    argv.push(OsString::from("--auto"));
    if let Some(root) = root_arg {
        argv.push(OsString::from("--root"));
        argv.push(root.into_os_string());
    }
    engram::transport::cli::run_cli_from_args(argv)
}

fn run_init_and_index(
    root_arg: Option<PathBuf>,
    run_index: bool,
) -> Result<InitOutcome, DomainError> {
    let data_dir = resolve_data_dir()?;
    let canonical_root = resolve_init_target(root_arg)?;
    let (paths, mut data) = register_root(data_dir, canonical_root)?;

    if !run_index {
        return Ok(InitOutcome::Ok(data));
    }

    let mut dispatcher = AppDispatcher::open(paths, Capabilities::full(), Arc::new(SystemClock))?;
    let req = RequestV1 {
        v: WIRE_VERSION,
        op: OperationV1::Index(IndexArgs {
            path: None,
            cursor: None,
            all: true,
        }),
        budget: RequestBudget::default(),
    };
    let res = dispatcher.dispatch(req);
    if !res.ok {
        return Ok(InitOutcome::PassthroughError {
            json_with_lf: res.json_with_lf,
            exit_code: res.exit_code,
        });
    }
    let parsed: Value = serde_json::from_str(&res.json_with_lf).map_err(|_| {
        DomainError::new(
            ErrorCode::InternalError,
            "failed parsing L2 index response envelope",
        )
    })?;
    if let Some(index_data) = parsed.get("data") {
        data["index"] = index_data.clone();
    }
    Ok(InitOutcome::Ok(data))
}

fn resolve_init_target(root_arg: Option<PathBuf>) -> Result<PathBuf, DomainError> {
    let target = match root_arg {
        Some(path) => path,
        None => std::env::current_dir()
            .map_err(|_| DomainError::new(ErrorCode::IoError, "cannot read current directory"))?,
    };
    let canonical = fs::canonicalize(&target)
        .map_err(|_| DomainError::new(ErrorCode::NotFound, "init root directory does not exist"))?;
    if !canonical.is_dir() {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "init --root must be a directory",
        ));
    }
    Ok(canonical)
}

fn register_root(
    data_dir: PathBuf,
    canonical_root: PathBuf,
) -> Result<(ProjectPaths, Value), DomainError> {
    let git_info = inspect_git_worktree(&canonical_root);
    let project_key = compute_project_key(git_info.common_dir.as_deref(), &canonical_root);
    let root_id = compute_root_id(&canonical_root);
    let paths = build_project_paths(data_dir, project_key, root_id.clone(), canonical_root);
    let now = SystemClock.now_utc_secs();
    let (project_id, head, created) = LedgerStore::init_or_register_root(&paths, now)?;
    let data = json!({
        "projectId": project_id,
        "rootId": root_id,
        "head": head,
        "created": created
    });
    Ok((paths, data))
}
