//! Operator CLI commands (`init`, `status`, `check`, `backup`, `restore`, `migrate`)
//! and bounded stdin/stdout helpers (never exposed over MCP, `ARCHITECTURE.md:59`).

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use serde_json::json;
use uuid::Uuid;

use crate::app::{AppDispatcher, Capabilities, Clock, SystemClock};
use crate::contract::{
    DomainError, EnvelopeOk, ErrorCode, OperationV1, WIRE_VERSION, encode_envelope_with_lf,
    format_error_envelope,
};
use crate::source::git::{compute_worktree_baseline, inspect_git_worktree};
use crate::store::ledger::LedgerStore;
use crate::store::migrations::{run_operator_migrate, run_operator_restore};
use crate::store::{
    ProjectPaths, build_project_paths, compute_project_key, compute_root_id, is_data_dir_read_only,
    resolve_data_dir, resolve_registered_root,
};
pub use crate::transport::cli_handoff::{auto_checkpoint, auto_checkpoint_until};
pub use crate::transport::cli_io::{
    parse_cli_handoff_checks, read_bounded_memory_text_file, read_bounded_notes_file,
    read_bounded_notes_stdin, read_bounded_stdin, read_commit_changes_stdin,
    read_handoff_save_stdin,
};
use crate::transport::mcp::{McpRouter, run_stdio_loop};

/// Writes exact bytes to stdout and flushes, propagating I/O failures.
pub fn write_stdout(text: &str) -> Result<(), io::Error> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

/// Writes a compact diagnostic code line to stderr (never echoes request bodies or secrets).
pub fn write_stderr_code(code: &str, msg: &str) {
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "engram[{code}]: {msg}");
}

/// Emits a domain error envelope on stdout and returns its stable exit code.
pub fn emit_domain_error(err: &DomainError) -> ExitCode {
    let envelope = format_error_envelope(err, None);
    if write_stdout(&envelope).is_err() {
        return ExitCode::from(ErrorCode::IoError.exit_code());
    }
    ExitCode::from(err.code.exit_code())
}

/// Emits an operator success envelope on stdout and returns exit 0.
pub fn emit_ok_json(data: serde_json::Value) -> ExitCode {
    let env = EnvelopeOk {
        v: WIRE_VERSION,
        ok: true,
        data,
        truncated: false,
    };
    match encode_envelope_with_lf(&env) {
        Ok((s, _)) => {
            if write_stdout(&s).is_err() {
                return ExitCode::from(ErrorCode::IoError.exit_code());
            }
            ExitCode::SUCCESS
        }
        Err(_) => emit_domain_error(&DomainError::new(
            ErrorCode::InternalError,
            "failed encoding operator response",
        )),
    }
}

/// Generates a canonical lowercase hyphenated UUIDv4 for CLI write shorthands.
#[must_use]
pub fn new_uuid_v4() -> String {
    Uuid::new_v4().hyphenated().to_string()
}

/// Resolves bound registered `ProjectPaths` from explicit `--root` or current working directory.
pub fn resolve_bound_paths(explicit_root: Option<&Path>) -> Result<ProjectPaths, DomainError> {
    let data_dir = resolve_data_dir()?;
    let target = match explicit_root {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir()
            .map_err(|_| DomainError::new(ErrorCode::IoError, "cannot read current directory"))?,
    };
    resolve_registered_root(&data_dir, &target)
}

/// Opens the dispatcher. A read op on a read-only data directory falls back to read-only
/// capabilities, as if `--read-only` were passed; writes and cache refresh keep failing.
pub fn open_dispatcher(
    paths: ProjectPaths,
    read_only: bool,
    op: &OperationV1,
) -> Result<AppDispatcher, DomainError> {
    if matches!(op, OperationV1::Sync(_))
        || matches!(op, OperationV1::Impact(args) if args.blast || args.reverse)
    {
        return AppDispatcher::open_strict_read_only_gated(paths, Arc::new(SystemClock));
    }
    if read_only {
        return AppDispatcher::open(paths, Capabilities::read_only(), Arc::new(SystemClock));
    }
    match AppDispatcher::open(paths.clone(), Capabilities::full(), Arc::new(SystemClock)) {
        Err(err)
            if is_data_dir_read_only(&err)
                && !op.requires_write()
                && !op.requires_cache_refresh() =>
        {
            AppDispatcher::open(paths, Capabilities::read_only(), Arc::new(SystemClock))
        }
        other => other,
    }
}

/// Operator `engram init [--root DIR]`.
pub fn cmd_init(root_arg: Option<PathBuf>) -> ExitCode {
    match plain_init(root_arg, resolve_data_dir()) {
        Ok(val) => emit_ok_json(val),
        Err(err) => emit_domain_error(&err),
    }
}

/// Plain `init` keeps 1.5's error order: a data-directory error comes before a missing root.
fn plain_init(
    root_arg: Option<PathBuf>,
    data_dir: Result<PathBuf, DomainError>,
) -> Result<serde_json::Value, DomainError> {
    let data_dir = data_dir?;
    init_root(data_dir, init_target(root_arg)?)
}

/// Canonical directory named by `init --root` (default: the current directory).
pub(super) fn init_target(root_arg: Option<PathBuf>) -> Result<PathBuf, DomainError> {
    let target = match root_arg {
        Some(p) => p,
        None => std::env::current_dir()
            .map_err(|_| DomainError::new(ErrorCode::IoError, "cannot read current directory"))?,
    };
    let canonical_root = fs::canonicalize(&target)
        .map_err(|_| DomainError::new(ErrorCode::NotFound, "init root directory does not exist"))?;
    if !canonical_root.is_dir() {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "init --root must be a directory",
        ));
    }
    Ok(canonical_root)
}

/// Creates the project ledger if absent, registers `canonical_root`, and returns `init`'s data.
pub(super) fn init_root(
    data_dir: PathBuf,
    canonical_root: PathBuf,
) -> Result<serde_json::Value, DomainError> {
    let git_info = inspect_git_worktree(&canonical_root);
    let project_key = compute_project_key(git_info.common_dir.as_deref(), &canonical_root);
    let root_id = compute_root_id(&canonical_root);
    let paths = build_project_paths(data_dir, project_key, root_id.clone(), canonical_root);
    let now = SystemClock.now_utc_secs();
    let (project_id, head, created) = LedgerStore::init_or_register_root(&paths, now)?;
    Ok(json!({
        "projectId": project_id,
        "rootId": root_id,
        "head": head,
        "created": created
    }))
}

/// Registers the enclosing Git worktree when eligible, returning the `data` payload in-process.
pub fn init_auto_value(root_arg: Option<PathBuf>) -> Result<serde_json::Value, DomainError> {
    crate::transport::cli_init::init_auto(root_arg)
}

/// Initializes or registers `root_arg` in-process, returning the `data` payload.
pub fn init_root_value(root_arg: Option<PathBuf>) -> Result<serde_json::Value, DomainError> {
    plain_init(root_arg, resolve_data_dir())
}

/// Inspects live status for `root_arg` in-process (verifying actual DB accessibility).
pub fn status_value(
    root_arg: Option<&Path>,
    read_only: bool,
) -> Result<serde_json::Value, DomainError> {
    let paths = resolve_bound_paths(root_arg)?;
    let git = inspect_git_worktree(&paths.root_path);
    let live_baseline = compute_worktree_baseline(&paths.root_path, &git);
    let store = match LedgerStore::open_with_mode(paths.clone(), read_only) {
        Err(err) if !read_only && is_data_dir_read_only(&err) => {
            LedgerStore::open_with_mode(paths, true)?
        }
        other => other?,
    };
    let st = store.status_with_baseline(SystemClock.now_utc_secs(), Some(&live_baseline))?;
    serde_json::to_value(st)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "status serialize failed"))
}

/// Operator `engram status [--root DIR]`.
pub fn cmd_status(root_arg: Option<&Path>, read_only: bool) -> ExitCode {
    match status_value(root_arg, read_only) {
        Ok(val) => emit_ok_json(val),
        Err(err) => emit_domain_error(&err),
    }
}

/// Operator `engram check [--root DIR]` (under `--read-only`, runs every read-only check and
/// skips SQLite's writable FTS5 `integrity-check` command).
pub fn cmd_check(root_arg: Option<&Path>, read_only: bool) -> ExitCode {
    match resolve_bound_paths(root_arg).and_then(|paths| check_ledger(paths, read_only)) {
        Ok(val) => emit_ok_json(val),
        Err(err) => emit_domain_error(&err),
    }
}

/// Deep check behind `engram check`. The operator asked for a check, so the open always runs
/// the real `PRAGMA quick_check` instead of trusting the ledger's change stamp.
pub(crate) fn check_ledger(
    paths: ProjectPaths,
    read_only: bool,
) -> Result<serde_json::Value, DomainError> {
    let store = LedgerStore::open_with_full_check(paths, read_only)?;
    if read_only {
        let verified_snapshots = store.deep_check_read_only()?;
        return Ok(json!({
            "integrity": "ok",
            "verifiedSnapshots": verified_snapshots,
            "ftsCheckSkipped": true,
            "note": "FTS5 integrity-check skipped under --read-only"
        }));
    }
    let verified_snapshots = store.deep_check()?;
    Ok(json!({
        "integrity": "ok",
        "verifiedSnapshots": verified_snapshots
    }))
}

/// Operator `engram backup --out FILE [--root DIR]`.
pub fn cmd_backup(root_arg: Option<&Path>, out_file: &Path, read_only: bool) -> ExitCode {
    let res = (|| -> Result<serde_json::Value, DomainError> {
        let paths = resolve_bound_paths(root_arg)?;
        let store = LedgerStore::open_with_mode(paths, read_only)?;
        store.backup(out_file)?;
        Ok(json!({
            "backupPath": out_file.to_string_lossy(),
            "ledgerOnly": true
        }))
    })();
    match res {
        Ok(val) => emit_ok_json(val),
        Err(err) => emit_domain_error(&err),
    }
}

/// Operator `engram restore --from BACKUP --dest-dir NEW_DIR`.
pub fn cmd_restore(from_backup: &Path, dest_dir: &Path) -> ExitCode {
    match run_operator_restore(from_backup, dest_dir, SystemClock.now_utc_secs()) {
        Ok(new_epoch) => emit_ok_json(json!({
            "destDir": dest_dir.to_string_lossy(),
            "newEpoch": new_epoch.to_string()
        })),
        Err(err) => emit_domain_error(&err),
    }
}

/// Operator `engram migrate --backup-dir DIR [--root DIR]`.
pub fn cmd_migrate(root_arg: Option<&Path>, backup_dir: &Path) -> ExitCode {
    let res = (|| -> Result<serde_json::Value, DomainError> {
        let paths = resolve_bound_paths(root_arg)?;
        let (applied, backup_path) = run_operator_migrate(
            &paths.ledger_db,
            &paths.maintenance_lock,
            backup_dir,
            SystemClock.now_utc_secs(),
        )?;
        Ok(json!({
            "appliedMigrations": applied,
            "backupPath": backup_path
        }))
    })();
    match res {
        Ok(val) => emit_ok_json(val),
        Err(err) => emit_domain_error(&err),
    }
}

/// Launches the stdio MCP `2025-06-18` server.
///
/// With explicit `--root DIR`, the server is pinned fail-closed to that root.
/// Without `--root`, the server runs in dynamic multi-root mode (always listing enabled tools and
/// resolving registered roots via `arguments.root`, MCP `roots/list`, or startup `cwd`).
/// Any startup fault other than `UnregisteredRoot` (such as a corrupt ledger) exits non-zero.
pub fn cmd_mcp(root_arg: Option<&Path>, allow_cache_refresh: bool, allow_write: bool) -> ExitCode {
    let caps = Capabilities {
        allow_cache_refresh,
        allow_write,
        operator: false,
    };
    #[cfg(target_os = "linux")]
    let worker = crate::transport::mcp_reload::is_worker_mode();
    #[cfg(not(target_os = "linux"))]
    let worker = false;
    let mut router = match open_mcp_router(root_arg, caps, worker) {
        Ok(r) => r,
        Err(err) => {
            write_stderr_code("startup", &err.message);
            return ExitCode::from(err.code.exit_code());
        }
    };
    let stdin = io::stdin();
    let stdout = io::stdout();
    #[cfg(target_os = "linux")]
    let loop_res = if worker {
        crate::transport::mcp_reload::run_worker_loop(&mut router, stdin.lock(), stdout.lock())
    } else if crate::transport::mcp_reload::is_hot_reload_enabled() {
        crate::transport::mcp_reload::run_hot_reload_stdio_loop(
            &mut router,
            stdin.lock(),
            stdout.lock(),
        )
    } else {
        if crate::transport::mcp::is_stale_binary() {
            write_stderr_code(
                "stale_binary",
                "running binary was replaced on disk (/proc/self/exe deleted) while MYELUM_MCP_HOT_RELOAD is disabled; restart MCP server to load updated binary",
            );
        }
        run_stdio_loop(&mut router, stdin.lock(), stdout.lock())
    };
    #[cfg(not(target_os = "linux"))]
    let loop_res = run_stdio_loop(&mut router, stdin.lock(), stdout.lock());

    if let Err(err) = loop_res {
        write_stderr_code("mcp_io", &err.to_string());
        return ExitCode::from(ErrorCode::IoError.exit_code());
    }
    ExitCode::SUCCESS
}

fn open_mcp_router(
    root_arg: Option<&Path>,
    caps: Capabilities,
    quiet_unbound: bool,
) -> Result<McpRouter, DomainError> {
    if let Some(explicit) = root_arg {
        let opened = resolve_bound_paths(Some(explicit))
            .and_then(|paths| AppDispatcher::open(paths, caps, Arc::new(SystemClock)));
        return match opened {
            Ok(dispatcher) => Ok(McpRouter::pinned(
                explicit.to_path_buf(),
                caps,
                Some(dispatcher),
            )),
            Err(err) if err.code == ErrorCode::UnregisteredRoot => {
                if !quiet_unbound {
                    write_stderr_code("unbound", &err.message);
                }
                Ok(McpRouter::pinned(explicit.to_path_buf(), caps, None))
            }
            Err(err) => Err(err),
        };
    }

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let opened = resolve_bound_paths(None).and_then(|paths| {
        let root_path = paths.root_path.clone();
        AppDispatcher::open(paths, caps, Arc::new(SystemClock)).map(|d| (root_path, d))
    });
    match opened {
        Ok(pair) => Ok(McpRouter::dynamic(cwd, caps, Some(pair))),
        Err(err) if err.code == ErrorCode::UnregisteredRoot => {
            if !quiet_unbound {
                write_stderr_code("unbound", &err.message);
            }
            Ok(McpRouter::dynamic(cwd, caps, None))
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit test assertion on an error value")]
mod tests {
    use super::*;

    #[test]
    fn plain_init_reports_a_data_dir_error_before_a_missing_root() {
        let no_data_dir = DomainError::new(ErrorCode::IoError, "no data directory");
        let missing = Some(PathBuf::from("/nonexistent/engram-root"));
        let err = plain_init(missing, Err(no_data_dir)).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError, "{}", err.message);
    }
}
