//! `myelum config` (`show`, `init`) and `myelum doctor` diagnostics.
//!
//! Never prints secrets or raw `$HOME` paths; performs read-only SQLite checks.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use engram::app::{AppDispatcher, SystemClock};
use engram::transport::cli_ops::resolve_bound_paths;
use myelum_core::{
    NO_EGRESS_PATHS, SentinelCheck, expand_tilde_path, offline_env_reason_with_env,
    render_default_config_toml, scrub_home_paths, trace_cwd_and_pwd_sentinel_with,
    trace_no_egress_sentinel,
};
use serde_json::{Value, json};

use crate::consent::CONSENT_MANAGE_HINT;
use crate::dispatch::{RuntimeContext, emit_cli_error};
use crate::reflex_bridge::{
    build_egress_explain_json, consent_status_json, format_api_key_presence,
    print_egress_explain_human, reflex_status_json,
};

#[derive(Debug, Parser)]
#[command(name = "myelum config", about = "Inspect or initialize myelum.toml")]
struct ConfigCli {
    #[command(subcommand)]
    action: ConfigAction,
}

#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// Print effective configuration and provenance (never prints secrets)
    Show {
        /// Output human-readable summary instead of JSON
        #[arg(long)]
        human: bool,
    },
    /// Write a starter myelum.toml file
    Init {
        /// Destination file path (defaults to ./myelum.toml)
        #[arg(long, default_value = "myelum.toml")]
        path: PathBuf,
        /// Overwrite an existing configuration file
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Parser)]
#[command(
    name = "myelum doctor",
    about = "Inspect compiled features, effective config, egress sentinel, and SQLite health"
)]
struct DoctorCli {
    /// Optional project root to check for SQLite ledger and .engram/no-egress
    #[arg(long)]
    root: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long)]
    json: bool,

    /// Explain resolved provider, endpoint, api_key_env, config sources, trust, proxy, and sentinel walk
    #[arg(long)]
    explain_egress: bool,
}

/// Dispatch `myelum config <show|init>`.
pub fn run_config(subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 1);
    argv.push(OsString::from("myelum config"));
    argv.extend(subargs.iter().cloned());

    let parsed = match ConfigCli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };

    match parsed.action {
        ConfigAction::Show { human } => show_config(ctx, human),
        ConfigAction::Init { path, force } => init_config(&path, force),
    }
}

fn show_config(ctx: &RuntimeContext, human: bool) -> ExitCode {
    let source = ctx
        .loaded
        .source_path
        .as_ref()
        .map(|p| scrub_home_paths(&p.display().to_string()));
    let reasons = ctx.offline_reasons();
    let reflex = reflex_status_json(ctx, false);
    let consent = consent_status_json(ctx, false);

    if human {
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "myelum {}", env!("CARGO_PKG_VERSION"));
        let _ = writeln!(
            out,
            "  source: {}",
            source.as_deref().unwrap_or("<defaults>")
        );
        let _ = writeln!(out, "  offline: {}", ctx.effective_offline());
        let _ = writeln!(
            out,
            "  reflex_compiled: {}  reflex_enabled: {}",
            cfg!(feature = "reflex"),
            ctx.effective_reflex_enabled()
        );
        let _ = writeln!(out, "  visual_enabled: {}", ctx.effective_visual_enabled());
        let _ = writeln!(
            out,
            "  default_budget_tokens: {}",
            ctx.loaded.config.default_budget_tokens
        );
        let _ = writeln!(
            out,
            "  preflight_timeout_ms: {}",
            ctx.loaded.config.preflight_timeout_ms
        );
        let _ = writeln!(
            out,
            "  reflex: provider={} decision_model={} extract_model={} base_url={} api_key_env={} api_key_present={}",
            reflex["provider"].as_str().unwrap_or("none"),
            reflex["decision_model"].as_str().unwrap_or("none"),
            reflex["extract_model"].as_str().unwrap_or("none"),
            reflex["base_url"].as_str().unwrap_or("none"),
            reflex["api_key_env"].as_str().unwrap_or("none"),
            format_api_key_presence(&reflex["api_key_present"]),
        );
        let _ = writeln!(
            out,
            "  consent: permit={} saved_mode={} source={} path={}",
            consent["effective_permit"].as_str().unwrap_or("denied"),
            consent["saved_mode"].as_str().unwrap_or("off"),
            consent["source"].as_str().unwrap_or("default_off"),
            consent["consent_path"].as_str().unwrap_or("unknown"),
        );
        return ExitCode::SUCCESS;
    }

    let payload = json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "source_path": source,
        "reflex_compiled": cfg!(feature = "reflex"),
        "effective": {
            "offline": ctx.effective_offline(),
            "reflex_enabled": ctx.effective_reflex_enabled(),
            "visual_enabled": ctx.effective_visual_enabled(),
            "default_budget_tokens": ctx.loaded.config.default_budget_tokens,
            "preflight_timeout_ms": ctx.loaded.config.preflight_timeout_ms,
            "reflex": reflex,
            "consent": consent,
        },
        "offline_reasons": reasons,
    });
    match serde_json::to_string_pretty(&payload) {
        Ok(text) => {
            let _ = writeln!(io::stdout(), "{text}");
            ExitCode::SUCCESS
        }
        Err(err) => emit_cli_error(&format!("failed to serialize config: {err}")),
    }
}

fn init_config(path: &Path, force: bool) -> ExitCode {
    let expanded = expand_tilde_path(path);
    let path = expanded.as_path();
    if path.exists() && !force {
        return emit_cli_error(&format!(
            "config file already exists at {}; pass --force to overwrite",
            path.display()
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(err) = fs::create_dir_all(parent)
    {
        return emit_cli_error(&format!(
            "failed to create parent directory {}: {err}",
            parent.display()
        ));
    }
    if let Err(err) = fs::write(path, render_default_config_toml()) {
        return emit_cli_error(&format!("failed to write config {}: {err}", path.display()));
    }
    let payload = json!({
        "ok": true,
        "written": scrub_home_paths(&path.display().to_string()),
    });
    let _ = writeln!(io::stdout(), "{payload}");
    ExitCode::SUCCESS
}

/// Dispatch `myelum doctor`.
pub fn run_doctor(subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 1);
    argv.push(OsString::from("myelum doctor"));
    argv.extend(subargs.iter().cloned());

    let parsed = match DoctorCli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };

    let target_dir = match parsed.root.clone() {
        Some(dir) => dir,
        None => match std::env::current_dir() {
            Ok(dir) => dir,
            Err(err) => return emit_cli_error(&format!("failed to read cwd: {err}")),
        },
    };

    let sentinel_trace = if parsed.root.is_none() {
        trace_cwd_and_pwd_sentinel_with(&target_dir, |name| std::env::var_os(name))
    } else {
        trace_no_egress_sentinel(&target_dir)
    };
    let sentinel_json = format_sentinel_status(&sentinel_trace.check);
    let env_offline = offline_env_reason_with_env(|name| std::env::var_os(name));
    let sqlite_check = check_sqlite_readonly(parsed.root.as_deref());
    let (overall_ok, report, explain) = build_doctor_report(
        ctx,
        &sentinel_trace,
        &sentinel_json,
        env_offline.as_deref(),
        &sqlite_check,
        parsed.explain_egress,
    );

    let exit_code = if overall_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    };

    if parsed.json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => {
                let _ = writeln!(io::stdout(), "{text}");
                return exit_code;
            }
            Err(err) => return emit_cli_error(&format!("failed to serialize doctor JSON: {err}")),
        }
    }

    print_doctor_human(
        &report,
        &sentinel_json,
        env_offline.as_deref(),
        &sqlite_check,
        explain.as_ref(),
    );
    exit_code
}

fn build_doctor_report(
    ctx: &RuntimeContext,
    sentinel_trace: &myelum_core::SentinelTrace,
    sentinel_json: &Value,
    env_offline: Option<&str>,
    sqlite_check: &Value,
    explain_egress: bool,
) -> (bool, Value, Option<Value>) {
    let sqlite_ok = sqlite_check["ok"].as_bool().unwrap_or(false);
    let consent_ok = ctx.loaded.saved_consent.error.is_none();
    let overall_ok = sqlite_ok && !ctx.loaded.project_trust.blocked && consent_ok;
    let source = ctx
        .loaded
        .source_path
        .as_ref()
        .map(|p| scrub_home_paths(&p.display().to_string()));
    let reflex = reflex_status_json(ctx, sentinel_trace.check.is_blocked());
    let consent = consent_status_json(ctx, sentinel_trace.check.is_blocked());
    let explain = explain_egress.then(|| {
        build_egress_explain_json(ctx, &reflex, sentinel_json, sentinel_trace, env_offline)
    });
    let mut report = json!({
        "ok": overall_ok,
        "version": env!("CARGO_PKG_VERSION"),
        "features": {
            "memory": true,
            "lens": true,
            "reflex": cfg!(feature = "reflex"),
        },
        "config": {
            "source_path": source,
            "offline": ctx.effective_offline() || sentinel_trace.check.is_blocked(),
            "reflex_enabled": ctx.effective_reflex_enabled(),
            "visual_enabled": ctx.effective_visual_enabled(),
            "default_budget_tokens": ctx.loaded.config.default_budget_tokens,
            "preflight_timeout_ms": ctx.loaded.config.preflight_timeout_ms,
        },
        "reflex": reflex,
        "egress": {
            "sentinel": sentinel_json,
            "sentinel_paths": NO_EGRESS_PATHS,
            "env_offline_reason": env_offline,
            "consent": consent,
        },
        "sqlite": sqlite_check,
    });
    if let Some(ref explain_val) = explain
        && let Some(obj) = report.as_object_mut()
    {
        obj.insert("egress_explain".to_owned(), explain_val.clone());
    }
    (overall_ok, report, explain)
}

fn print_doctor_human(
    report: &Value,
    sentinel_json: &Value,
    env_offline: Option<&str>,
    sqlite_check: &Value,
    explain: Option<&Value>,
) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "myelum doctor v{}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(
        out,
        "  features: memory=on lens=on reflex={}",
        if cfg!(feature = "reflex") {
            "on"
        } else {
            "off (air-gapped)"
        }
    );
    let _ = writeln!(
        out,
        "  config:   offline={} reflex_enabled={} visual_enabled={} source={}",
        report["config"]["offline"].as_bool().unwrap_or(false),
        report["config"]["reflex_enabled"]
            .as_bool()
            .unwrap_or(false),
        report["config"]["visual_enabled"]
            .as_bool()
            .unwrap_or(false),
        report["config"]["source_path"]
            .as_str()
            .unwrap_or("<defaults>")
    );
    let _ = writeln!(
        out,
        "  reflex:   provider={} decision_model={} extract_model={} base_url={} api_key_env={} api_key_present={}",
        report["reflex"]["provider"].as_str().unwrap_or("none"),
        report["reflex"]["decision_model"]
            .as_str()
            .unwrap_or("none"),
        report["reflex"]["extract_model"].as_str().unwrap_or("none"),
        report["reflex"]["base_url"].as_str().unwrap_or("none"),
        report["reflex"]["api_key_env"].as_str().unwrap_or("none"),
        format_api_key_presence(&report["reflex"]["api_key_present"]),
    );
    let consent = &report["egress"]["consent"];
    let _ = writeln!(
        out,
        "  egress:   sentinel={} env_offline={} permit={} mode={}",
        sentinel_json["status"].as_str().unwrap_or("unknown"),
        env_offline.unwrap_or("none"),
        consent["effective_permit"].as_str().unwrap_or("denied"),
        consent["effective_mode"].as_str().unwrap_or("off"),
    );
    let _ = writeln!(
        out,
        "  consent:  saved={} source={} path={} ({})",
        consent["saved_mode"].as_str().unwrap_or("off"),
        consent["source"].as_str().unwrap_or("default_off"),
        consent["consent_path"].as_str().unwrap_or("unknown"),
        CONSENT_MANAGE_HINT,
    );
    let _ = writeln!(
        out,
        "  sqlite:   status={}",
        sqlite_check["status"].as_str().unwrap_or("unknown")
    );
    if let Some(explain_val) = explain {
        print_egress_explain_human(&mut out, explain_val);
    }
}

fn format_sentinel_status(check: &SentinelCheck) -> Value {
    match check {
        SentinelCheck::Clear => json!({ "status": "clear", "blocked": false }),
        SentinelCheck::Found(path) => json!({
            "status": "blocked",
            "blocked": true,
            "path": scrub_home_paths(&path.display().to_string()),
        }),
        SentinelCheck::Indeterminate { path, reason } => json!({
            "status": "indeterminate",
            "blocked": true,
            "path": scrub_home_paths(&path.display().to_string()),
            "reason": scrub_home_paths(reason),
        }),
    }
}

fn check_sqlite_readonly(root: Option<&Path>) -> Value {
    let paths = match resolve_bound_paths(root) {
        Ok(p) => p,
        Err(err) => {
            return json!({
                "status": "unregistered",
                "ok": true,
                "detail": scrub_home_paths(&err.message),
            });
        }
    };
    match AppDispatcher::open_strict_read_only(paths, Arc::new(SystemClock)) {
        Ok(_) => json!({
            "status": "healthy",
            "ok": true,
            "mode": "read_only",
        }),
        Err(err) => json!({
            "status": "error",
            "ok": false,
            "detail": scrub_home_paths(&err.message),
        }),
    }
}
