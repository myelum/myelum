//! `myelum trust [--revoke|--status] [--path <file>]` subcommand.
//!
//! Pins, inspects, or revokes SHA-256 trust for project-local `myelum.toml` files
//! in `~/.local/share/myelum/trusted-configs.json` (mode `0600`, crash-safe atomic replace).

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use myelum_core::{
    expand_tilde_path, find_project_config_for_anchor, inspect_trusted_config, pin_trusted_config,
    resolve_trust_store_path, revoke_trusted_config, scrub_home_paths,
};
use serde_json::json;

use crate::dispatch::emit_cli_error;

#[derive(Debug, Parser)]
#[command(
    name = "myelum trust",
    about = "Pin, inspect, or revoke SHA-256 trust for a project-local myelum.toml"
)]
struct TrustCli {
    /// Revoke trust for the target myelum.toml
    #[arg(long, conflicts_with = "status")]
    revoke: bool,

    /// Inspect trust status without modifying ~/.local/share/myelum/trusted-configs.json
    #[arg(long, conflicts_with = "revoke")]
    status: bool,

    /// Explicit path to myelum.toml (defaults to nearest project myelum.toml up to Git root)
    #[arg(long)]
    path: Option<PathBuf>,
}

/// Dispatch `myelum trust [--revoke|--status] [--path <file>]`.
pub fn run(subargs: &[OsString]) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 1);
    argv.push(OsString::from("myelum trust"));
    argv.extend(subargs.iter().cloned());

    let parsed = match TrustCli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };

    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => return emit_cli_error(&format!("failed to read cwd: {err}")),
    };
    let target = match parsed.path {
        Some(raw) => expand_tilde_path(&raw),
        None => find_project_config_for_anchor(&cwd, None)
            .unwrap_or_else(|| cwd.join(myelum_core::config::PROJECT_CONFIG_FILENAME)),
    };
    let store_path = resolve_trust_store_path();

    if parsed.revoke {
        return run_revoke(&target, &store_path);
    }
    if parsed.status {
        return run_status(&target, &store_path);
    }
    run_pin(&target, &store_path)
}

fn run_pin(target: &std::path::Path, store_path: &std::path::Path) -> ExitCode {
    match pin_trusted_config(target, store_path) {
        Ok(pinned) => {
            let payload = json!({
                "ok": true,
                "action": "trusted",
                "path": scrub_home_paths(&pinned.canonical_path.display().to_string()),
                "sha256": pinned.sha256,
                "sensitive_fields": pinned.sensitive_fields,
                "store_path": scrub_home_paths(&store_path.display().to_string()),
            });
            emit_json_stdout(&payload)
        }
        Err(err) => emit_cli_error(&err),
    }
}

fn run_revoke(target: &std::path::Path, store_path: &std::path::Path) -> ExitCode {
    match revoke_trusted_config(target, store_path) {
        Ok((resolved, was_trusted)) => {
            let payload = json!({
                "ok": true,
                "action": "revoked",
                "path": scrub_home_paths(&resolved.display().to_string()),
                "was_trusted": was_trusted,
                "store_path": scrub_home_paths(&store_path.display().to_string()),
            });
            emit_json_stdout(&payload)
        }
        Err(err) => emit_cli_error(&err),
    }
}

fn run_status(target: &std::path::Path, store_path: &std::path::Path) -> ExitCode {
    match inspect_trusted_config(target, store_path) {
        Ok((check, sensitive_fields)) => {
            let payload = json!({
                "ok": true,
                "status": check.state,
                "path": scrub_home_paths(&check.canonical_path.display().to_string()),
                "sha256": check.actual_sha256,
                "pinned_sha256": check.pinned_sha256,
                "sensitive_fields": sensitive_fields,
                "store_path": scrub_home_paths(&store_path.display().to_string()),
            });
            emit_json_stdout(&payload)
        }
        Err(err) => emit_cli_error(&err),
    }
}

fn emit_json_stdout(payload: &serde_json::Value) -> ExitCode {
    match serde_json::to_string_pretty(payload) {
        Ok(text) => {
            let _ = writeln!(io::stdout(), "{text}");
            ExitCode::SUCCESS
        }
        Err(err) => emit_cli_error(&format!("failed to serialize trust output: {err}")),
    }
}
