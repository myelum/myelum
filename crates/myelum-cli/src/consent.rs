//! Explicit System-1 reflex egress consent management (`myelum consent`).
//!
//! Stores user consent in `~/.config/myelum/reflex-consent.toml` (mode `0600`),
//! completely separate from `config.toml` and project `myelum.toml` so `myelum`
//! v2.0.x binaries remain 100% compatible.

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use myelum_core::{
    NO_EGRESS_PATHS, ReflexMode, resolve_consent_path, revoke_reflex_consent, save_reflex_consent,
    scrub_home_paths,
};
use serde_json::json;

use crate::dispatch::{RuntimeContext, emit_cli_error};
use crate::reflex_bridge::consent_status_json;

/// Human-facing hint printed by `myelum doctor` and `myelum consent`.
pub const CONSENT_MANAGE_HINT: &str = "run `myelum consent set local` (127.0.0.1 only), \
     `myelum consent set remote`, `myelum consent set off`, or pass `--reflex=local|remote|off`";

#[derive(Debug, Parser)]
#[command(
    name = "myelum consent",
    about = "Inspect or configure explicit reflex egress consent (stored separately from config.toml)"
)]
struct ConsentCli {
    #[command(subcommand)]
    action: Option<ConsentAction>,

    /// Output human-readable summary instead of JSON (for default status view)
    #[arg(long)]
    human: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Off,
    Local,
    Remote,
}

impl From<ModeArg> for ReflexMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Off => Self::Off,
            ModeArg::Local => Self::Local,
            ModeArg::Remote => Self::Remote,
        }
    }
}

#[derive(Debug, Subcommand)]
enum ConsentAction {
    /// Inspect saved reflex consent and effective egress permit for the current workspace
    #[command(alias = "status")]
    Show {
        /// Output human-readable summary instead of JSON
        #[arg(long)]
        human: bool,
    },
    /// Save explicit reflex egress consent (off, local for 127.0.0.1 only, or remote)
    Set {
        /// Consent level to save in ~/.config/myelum/reflex-consent.toml
        #[arg(value_enum)]
        mode: ModeArg,
    },
    /// Remove the saved reflex consent file (returns to default off)
    Revoke,
}

/// Dispatch `myelum consent [show|status|set <off|local|remote>|revoke]`.
pub fn run(subargs: &[OsString], ctx: Option<&RuntimeContext>) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 1);
    argv.push(OsString::from("myelum consent"));
    argv.extend(subargs.iter().cloned());

    let parsed = match ConsentCli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };

    match parsed.action {
        None => show_consent(ctx, parsed.human),
        Some(ConsentAction::Show { human }) => show_consent(ctx, human || parsed.human),
        Some(ConsentAction::Set { mode }) => set_consent(ReflexMode::from(mode)),
        Some(ConsentAction::Revoke) => revoke_consent(),
    }
}

fn set_consent(mode: ReflexMode) -> ExitCode {
    let path = match resolve_consent_path() {
        Ok(p) => p,
        Err(err) => return emit_cli_error(&err),
    };
    if let Err(err) = save_reflex_consent(&path, mode) {
        return emit_cli_error(&err);
    }
    let payload = json!({
        "ok": true,
        "mode": mode.as_str(),
        "path": scrub_home_paths(&path.display().to_string()),
        "v2_0_compatible": true,
        "note": "Saved to separate consent file; config.toml and myelum.toml were not modified.",
    });
    let _ = writeln!(io::stdout(), "{payload}");
    ExitCode::SUCCESS
}

fn revoke_consent() -> ExitCode {
    let path = match resolve_consent_path() {
        Ok(p) => p,
        Err(err) => return emit_cli_error(&err),
    };
    let revoked = match revoke_reflex_consent(&path) {
        Ok(r) => r,
        Err(err) => return emit_cli_error(&err),
    };
    let payload = json!({
        "ok": true,
        "revoked": revoked,
        "mode": ReflexMode::Off.as_str(),
        "path": scrub_home_paths(&path.display().to_string()),
    });
    let _ = writeln!(io::stdout(), "{payload}");
    ExitCode::SUCCESS
}

fn show_consent(ctx: Option<&RuntimeContext>, human: bool) -> ExitCode {
    let Some(ctx) = ctx else {
        return emit_cli_error("failed to load runtime context for consent inspection");
    };
    let consent = consent_status_json(ctx, false);
    if human {
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "myelum reflex consent");
        let _ = writeln!(
            out,
            "  saved_mode:       {} (present={}, trusted={})",
            consent["saved_mode"].as_str().unwrap_or("off"),
            consent["saved_present"].as_bool().unwrap_or(false),
            consent["saved_trusted"].as_bool().unwrap_or(false),
        );
        let _ = writeln!(
            out,
            "  effective_permit: {} (mode={}, source={})",
            consent["effective_permit"].as_str().unwrap_or("denied"),
            consent["effective_mode"].as_str().unwrap_or("off"),
            consent["source"].as_str().unwrap_or("default_off"),
        );
        let _ = writeln!(
            out,
            "  consent_path:     {}",
            consent["consent_path"].as_str().unwrap_or("unknown")
        );
        if let Some(reason) = consent["denial_reason"].as_str() {
            let _ = writeln!(out, "  denial_reason:    {reason}");
        }
        if let Some(err) = consent["error"].as_str() {
            let _ = writeln!(out, "  consent_error:    {err}");
        }
        let _ = writeln!(out, "  sentinel_paths:   {}", NO_EGRESS_PATHS.join(", "));
        let _ = writeln!(out, "  manage:           {CONSENT_MANAGE_HINT}");
        return ExitCode::SUCCESS;
    }

    let payload = json!({
        "ok": ctx.loaded.saved_consent.error.is_none(),
        "consent": consent,
        "sentinel_paths": NO_EGRESS_PATHS,
    });
    match serde_json::to_string_pretty(&payload) {
        Ok(text) => {
            let _ = writeln!(io::stdout(), "{text}");
            if ctx.loaded.saved_consent.error.is_none() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(err) => emit_cli_error(&format!("failed to serialize consent status: {err}")),
    }
}
