//! Universal project-agnostic bridge between Myelum (`brief`/`verify`) and Evalkit v0.1.0.

mod detect;
mod fs_safe;
mod report;
mod scaffold;

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use engram::app::{AppDispatcher, Capabilities, SystemClock};
use engram::contract::{
    ChangeOp, CommitArgs, MemoryKind, OperationV1, RequestBudget, RequestV1, VerificationStatus,
    WIRE_VERSION, validate_request,
};
use engram::transport::cli_ops::{new_uuid_v4, resolve_bound_paths};
use myelum_core::tokens::Tokenizer;
use serde_json::json;

use crate::dispatch::emit_cli_error;
use detect::detect_repo_profile;
use fs_safe::{atomic_write_eval_toml, resolve_abs_root};
use report::{VerifiedReport, run_evalkit, verify_eval_report};
use scaffold::render_eval_toml;

/// Run `myelum verify --eval [--pack <PACK>] [--root <DIR>|<DIR>] [--json]`.
pub(crate) fn run_eval_check(args: &[OsString], offline: bool) -> ExitCode {
    let opts = match parse_eval_opts(args) {
        Ok(o) => o,
        Err(msg) => return emit_cli_error(&msg),
    };
    let mut cmd_args = vec!["check".to_owned(), opts.root.to_string_lossy().into_owned()];
    for p in &opts.packs {
        cmd_args.push("--pack".to_owned());
        cmd_args.push(p.clone());
    }
    cmd_args.push("--json".to_owned());
    execute_verified_eval(&cmd_args, &opts, offline, false)
}

/// Run `myelum verify --eval-release [--pack <PACK>] [--record] [--root <DIR>|<DIR>] [--json]`.
pub(crate) fn run_eval_release(args: &[OsString], offline: bool) -> ExitCode {
    let opts = match parse_eval_opts(args) {
        Ok(o) => o,
        Err(msg) => return emit_cli_error(&msg),
    };
    let mut cmd_args = vec![
        "run".to_owned(),
        opts.root.to_string_lossy().into_owned(),
        "--release".to_owned(),
    ];
    for p in &opts.packs {
        cmd_args.push("--pack".to_owned());
        cmd_args.push(p.clone());
    }
    cmd_args.push("--json".to_owned());
    execute_verified_eval(&cmd_args, &opts, offline, true)
}

/// Run `myelum verify --eval-init [--force] [--dry-run] [--root <DIR>|<DIR>] [--json]`.
pub(crate) fn run_eval_init(args: &[OsString], _offline: bool) -> ExitCode {
    let opts = match parse_eval_opts(args) {
        Ok(o) => o,
        Err(msg) => return emit_cli_error(&msg),
    };
    let root_ok = fs::symlink_metadata(&opts.root)
        .is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink());
    if !root_ok {
        return emit_cli_error("target --root must be an existing non-symlink directory");
    }
    let profile = detect_repo_profile(&opts.root);
    let toml_text = render_eval_toml(&profile);
    let dest = opts.root.join("eval.toml");

    if !opts.dry_run
        && let Err(err) =
            atomic_write_eval_toml(&opts.root, "eval.toml", toml_text.as_bytes(), opts.force)
    {
        return emit_cli_error(&err);
    }

    if opts.json {
        let payload = json!({
            "ok": true,
            "project": profile.project,
            "packs": profile.packs,
            "path": dest.to_string_lossy(),
            "written": !opts.dry_run,
            "loc_exceptions": profile.loc_exceptions.len(),
            "external_pins": profile.external_pins.len(),
            "detection_incomplete": profile.detection_incomplete,
            "toml": opts.dry_run.then_some(toml_text),
        });
        let _ = writeln!(io::stdout(), "{payload}");
    } else if opts.dry_run {
        if profile.detection_incomplete {
            let _ = writeln!(
                io::stderr(),
                "warning: repository detection reached walk cap; review generated eval.toml"
            );
        }
        let _ = io::stdout().write_all(toml_text.as_bytes());
    } else {
        if profile.detection_incomplete {
            let _ = writeln!(
                io::stderr(),
                "warning: repository detection reached walk cap; review generated eval.toml"
            );
        }
        let _ = writeln!(
            io::stdout(),
            "Initialized {} for project={} packs={:?}",
            dest.display(),
            profile.project,
            profile.packs
        );
    }
    ExitCode::SUCCESS
}

/// Run `myelum brief --cards [<PACK>] [--budget <TOKENS>] [--root <DIR>] [--json]`.
pub(crate) fn run_brief_cards(args: &[OsString], tokenizer: Option<Tokenizer>) -> ExitCode {
    let opts = match parse_card_opts(args) {
        Ok(o) => o,
        Err(msg) => return emit_cli_error(&msg),
    };
    let (packs, detection_incomplete) = match opts.pack {
        Some(p) => (vec![p], false),
        None => {
            let profile = detect_repo_profile(&opts.root);
            (profile.packs, profile.detection_incomplete)
        }
    };
    let tok = tokenizer.unwrap_or_default();
    let mut rendered = String::new();
    let mut used_fallback = false;
    for pack in &packs {
        let chunk = match run_evalkit(&["cards".to_owned(), pack.clone()], &opts.root, true) {
            Ok(out) if out.exit_code == Some(0) && !out.stdout.is_empty() => {
                String::from_utf8_lossy(&out.stdout).into_owned()
            }
            _ => {
                used_fallback = true;
                fallback_card(pack).to_owned()
            }
        };
        if !rendered.is_empty() {
            rendered.push('\n');
        }
        rendered.push_str(&chunk);
    }
    let bounded = truncate_to_token_budget(&rendered, tok, opts.budget);
    let token_count = tok.count(&bounded);
    if opts.json {
        let payload = json!({
            "ok": true,
            "packs": packs,
            "tokens": token_count,
            "budget": opts.budget,
            "fallback": used_fallback,
            "detection_incomplete": detection_incomplete,
            "cards": bounded,
        });
        let _ = writeln!(io::stdout(), "{payload}");
    } else {
        if detection_incomplete {
            let _ = writeln!(
                io::stderr(),
                "warning: repository detection reached walk cap; card pack list may be incomplete"
            );
        }
        let _ = io::stdout().write_all(bounded.as_bytes());
        if !bounded.ends_with('\n') {
            let _ = io::stdout().write_all(b"\n");
        }
    }
    ExitCode::SUCCESS
}

fn execute_verified_eval(
    cmd_args: &[String],
    opts: &EvalOpts,
    offline: bool,
    release: bool,
) -> ExitCode {
    let out = match run_evalkit(cmd_args, &opts.root, offline) {
        Ok(o) => o,
        Err(msg) => return emit_cli_error(&msg),
    };
    if out.exit_code == Some(2) {
        let detail = out.stderr.trim();
        let msg = if detail.is_empty() {
            "evalkit configuration or usage error"
        } else {
            detail
        };
        return emit_cli_error(msg);
    }
    let verified = match verify_eval_report(&out.stdout) {
        Ok(v) => v,
        Err(msg) => {
            let payload = json!({ "ok": false, "error": msg });
            let _ = writeln!(io::stderr(), "{payload}");
            return ExitCode::from(1);
        }
    };
    let ok = verified.verdict == "GO"
        && (!release || (verified.sabotage_verified && verified.unfalsifiable_count == 0));

    if opts.record && release {
        if !ok {
            let payload =
                json!({ "ok": false, "error": "refusing to --record non-GO release gate" });
            let _ = writeln!(io::stderr(), "{payload}");
            return ExitCode::from(1);
        }
        if let Err(msg) = record_release_finding(&opts.root, &verified) {
            let payload = json!({ "ok": false, "error": msg });
            let _ = writeln!(io::stderr(), "{payload}");
            return ExitCode::from(1);
        }
    }

    if opts.json {
        let _ = writeln!(io::stdout(), "{}", verified.pretty_json);
    } else {
        let _ = writeln!(
            io::stdout(),
            "evalkit verdict={} sabotage_verified={} unfalsifiable={} sha256={}",
            verified.verdict,
            verified.sabotage_verified,
            verified.unfalsifiable_count,
            verified.report_sha256
        );
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn record_release_finding(root: &Path, report: &VerifiedReport) -> Result<(), String> {
    let paths = resolve_bound_paths(Some(root)).map_err(|e| format!("engram root error: {e}"))?;
    let mut dispatcher = AppDispatcher::open(paths, Capabilities::full(), Arc::new(SystemClock))
        .map_err(|e| format!("engram open error: {e}"))?;
    let head = dispatcher
        .head_hash()
        .map_err(|e| format!("engram head error: {e}"))?;
    let id = format!("F-{}", &report.report_sha256[..8]);
    let short_sha = &report.git_sha[..report.git_sha.len().min(12)];
    let title = format!("Evalkit {} {}", report.verdict, short_sha);
    let text = format!(
        "git_sha={} diff_sha256={} verdict={} sabotage_verified={} report_sha256={}",
        report.git_sha,
        report.diff_sha256,
        report.verdict,
        report.sabotage_verified,
        report.report_sha256
    );
    let req = validate_request(RequestV1 {
        v: WIRE_VERSION,
        op: OperationV1::Commit(CommitArgs {
            expect_head: head,
            request_id: new_uuid_v4(),
            message: format!("evalkit release gate {}", report.verdict),
            actor: None,
            changes: vec![ChangeOp::MemoryPut {
                id,
                kind: MemoryKind::Finding,
                text,
                pinned: false,
                story: None,
                origin: "agent".to_owned(),
                verification_status: VerificationStatus::Verified,
                evidence: None,
                supersedes: Vec::new(),
                contradicts: Vec::new(),
                scope_paths: Vec::new(),
                title: Some(title),
                extra_evidence: Vec::new(),
                draft: false,
                expires_at: None,
                session: None,
            }],
            dry_run: false,
        }),
        budget: RequestBudget::default(),
    })
    .map_err(|e| format!("engram validation error: {e}"))?;
    let res = dispatcher.dispatch(req);
    if res.exit_code != 0 {
        return Err(format!("engram commit failed (exit {})", res.exit_code));
    }
    Ok(())
}

fn truncate_to_token_budget(text: &str, tok: Tokenizer, budget: usize) -> String {
    if tok.count(text) <= budget {
        return text.to_owned();
    }
    let mut out = String::new();
    for line in text.lines() {
        let cand = if out.is_empty() {
            line.to_owned()
        } else {
            format!("{out}\n{line}")
        };
        if tok.count(&cand) > budget {
            break;
        }
        out = cand;
    }
    out
}

fn fallback_card(pack: &str) -> &'static str {
    match pack {
        "systems" => {
            "# Systems Card: root-confined openat/NOFOLLOW, WAL safety, ORDER BY on SQL LIMIT, clock inside lock."
        }
        "ml_gpu" => {
            "# ML/GPU Card: finite dtype checks, exact replay bounds, fail-closed abort proofs."
        }
        "bench_hygiene" => {
            "# Bench Hygiene Card: honest imputation, tie-aware DCG, strict JSON SHA-256 pin manifests."
        }
        "web_ui" => {
            "# Web UI Card: strict schema sync, bounded build artifacts, headless accessibility verification."
        }
        "agent_guard" => {
            "# Agent Guard Card: route/playbook sync, offline fail-closed egress, strict cost floor."
        }
        _ => {
            "# Universal Card: falsifiable sabotage gates (F1), strict finite JSON (F2), fail-closed firewalls (F3), <=450 NBNC LOC (F10)."
        }
    }
}

struct EvalOpts {
    root: PathBuf,
    packs: Vec<String>,
    force: bool,
    dry_run: bool,
    record: bool,
    json: bool,
}

fn parse_eval_opts(args: &[OsString]) -> Result<EvalOpts, String> {
    let mut root: Option<PathBuf> = None;
    let mut packs = Vec::new();
    let (mut force, mut dry_run, mut record, mut json) = (false, false, false, false);
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i]
            .to_str()
            .ok_or_else(|| "arguments must be valid UTF-8".to_owned())?;
        match tok {
            "--force" => force = true,
            "--dry-run" => dry_run = true,
            "--record" => record = true,
            "--json" => json = true,
            "--root" => {
                let val = args.get(i + 1).ok_or("--root requires a directory path")?;
                root = Some(PathBuf::from(val));
                i += 1;
            }
            "--pack" => {
                let val = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or("--pack requires a pack name")?;
                packs.push(val.to_owned());
                i += 1;
            }
            t if t.starts_with('-') => return Err(format!("unknown eval flag: {t}")),
            _ if root.is_none() => root = Some(PathBuf::from(&args[i])),
            t => return Err(format!("unexpected positional argument: {t}")),
        }
        i += 1;
    }
    let resolved = resolve_abs_root(root)?;
    Ok(EvalOpts {
        root: resolved,
        packs,
        force,
        dry_run,
        record,
        json,
    })
}

struct CardOpts {
    root: PathBuf,
    pack: Option<String>,
    budget: usize,
    json: bool,
}

fn parse_card_opts(args: &[OsString]) -> Result<CardOpts, String> {
    let mut root: Option<PathBuf> = None;
    let mut pack: Option<String> = None;
    let mut budget = 600usize;
    let mut json = false;
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i]
            .to_str()
            .ok_or_else(|| "arguments must be valid UTF-8".to_owned())?;
        match tok {
            "--json" => json = true,
            "--root" => {
                let val = args.get(i + 1).ok_or("--root requires a directory path")?;
                root = Some(PathBuf::from(val));
                i += 1;
            }
            "--budget" | "--max-tokens" => {
                let raw = args
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or("--budget requires a positive integer")?;
                budget = raw
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or("--budget must be a positive integer")?;
                i += 1;
            }
            t if t.starts_with('-') => return Err(format!("unknown --cards flag: {t}")),
            p if pack.is_none() => pack = Some(p.to_owned()),
            t => return Err(format!("unexpected positional argument: {t}")),
        }
        i += 1;
    }
    let resolved = resolve_abs_root(root)?;
    Ok(CardOpts {
        root: resolved,
        pack,
        budget,
        json,
    })
}
