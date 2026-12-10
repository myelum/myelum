//! Offline pure-integer commit defect risk scoring (`myelum guard risk`).
//!
//! Strictly read-only, zero-egress, zero-unsafe, zero-float, bounded input (`2 MiB`).
//! Advisory/shadow by default (exit 0 on valid diffs); exit 1 only with `--fail-on-high` on `"high"`.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use myelum_core::HostTarget;
use myelum_valence::{
    DEFAULT_WARN_THRESHOLD_BPS, MAX_GUARD_STDIN_BYTES, RiskBand, RiskReport, ValenceProfile,
    parse_threshold_bps, score_and_explain_diff,
};
use serde_json::json;

use crate::guard::emit_error;
use crate::guard_risk_explain::{RiskExplanation, explain_risk};

const RISK_HELP: &str = "\
myelum guard risk - Score unified diff defect risk offline with pure-integer VALENCE v1.0

USAGE:
  myelum guard risk --stdin [--root <PATH>] [--json] [--model small|nano] [--warn-threshold 0.65] [--fail-on-high]

FLAGS:
  --stdin                     Read unified git diff bytes from stdin (bounded to 2 MiB)
  --root <PATH>               Optional confined workspace root for cfg/crate/verifyCmd grounding
  --json                      Emit stable JSON (`schema: \"myelum.guard.risk.v1\"`)
  --model <small|nano>        Select embedded weights: `small` (51.6 KiB, default) or `nano` (7.6 KiB)
  --warn-threshold <0..1>     High-risk probability cutoff (default 0.65; pure integer parsing)
  --fail-on-high              Exit with code 1 when band == \"high\" (default: shadow exit 0)
  -h, --help                  Print this help message
";

#[derive(Clone, Debug)]
struct RiskOptions {
    use_stdin: bool,
    root: Option<PathBuf>,
    json: bool,
    profile: ValenceProfile,
    warn_threshold_bps: u16,
    fail_on_high: bool,
    help: bool,
}

impl Default for RiskOptions {
    fn default() -> Self {
        Self {
            use_stdin: false,
            root: None,
            json: false,
            profile: ValenceProfile::Small,
            warn_threshold_bps: DEFAULT_WARN_THRESHOLD_BPS,
            fail_on_high: false,
            help: false,
        }
    }
}

fn parse_model(raw: &str) -> Result<ValenceProfile, String> {
    ValenceProfile::parse_cli(raw)
        .ok_or_else(|| format!("unknown --model '{raw}'; expected 'small' or 'nano'"))
}

fn parse_args(args: &[OsString]) -> Result<RiskOptions, String> {
    let mut opts = RiskOptions::default();
    let mut i = 0usize;
    while i < args.len() {
        let Some(tok) = args[i].to_str() else {
            return Err("non-UTF-8 argument passed to `myelum guard risk`".to_owned());
        };
        if let Some(val) = tok.strip_prefix("--model=") {
            opts.profile = parse_model(val)?;
            i += 1;
            continue;
        }
        if let Some(val) = tok.strip_prefix("--warn-threshold=") {
            opts.warn_threshold_bps = parse_threshold_bps(val)?;
            i += 1;
            continue;
        }
        if let Some(val) = tok.strip_prefix("--root=") {
            opts.root = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        match tok {
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            "--stdin" => opts.use_stdin = true,
            "--root" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--root requires a directory path".to_owned());
                };
                opts.root = Some(PathBuf::from(val));
            }
            "--json" => opts.json = true,
            "--fail-on-high" => opts.fail_on_high = true,
            "--model" => {
                i += 1;
                let Some(val) = args.get(i).and_then(|s| s.to_str()) else {
                    return Err("--model requires 'small' or 'nano'".to_owned());
                };
                opts.profile = parse_model(val)?;
            }
            "--warn-threshold" => {
                i += 1;
                let Some(val) = args.get(i).and_then(|s| s.to_str()) else {
                    return Err(
                        "--warn-threshold requires a decimal value in [0.0, 1.0]".to_owned()
                    );
                };
                opts.warn_threshold_bps = parse_threshold_bps(val)?;
            }
            other => {
                return Err(format!("unknown flag '{other}' for `myelum guard risk`"));
            }
        }
        i += 1;
    }
    Ok(opts)
}

fn read_bounded_stdin_bytes(limit: usize) -> Result<Vec<u8>, String> {
    let cap = (limit as u64).saturating_add(1);
    let mut buf = Vec::new();
    io::stdin()
        .lock()
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed reading stdin: {err}"))?;
    Ok(buf)
}

fn emit_report(report: &RiskReport, exp: &RiskExplanation, elapsed_us: u64, as_json: bool) {
    if as_json {
        let payload = json!({
            "ok": true,
            "schema": "myelum.guard.risk.v1",
            "model": report.profile.wire_name(),
            "logit_q16": report.logit_q16,
            "prob_q16": report.prob_q16,
            "prob_bps": report.prob_bps,
            "band": report.band.as_str(),
            "effective_band": exp.effective_band,
            "recommend_escalate": report.recommend_escalate,
            "needs_attention": exp.needs_attention,
            "truncation_flags": report.truncation_flags,
            "elapsed_us": elapsed_us,
            "factors": exp.factors,
            "untested_platforms": exp.untested_platforms,
            "verify_cmd": exp.verify_cmd,
        });
        let _ = writeln!(io::stdout(), "{payload}");
    } else {
        let pct_whole = report.prob_bps / 100;
        let pct_frac = report.prob_bps % 100;
        let _ = writeln!(
            io::stdout(),
            "risk band={} effective_band={} prob={pct_whole}.{pct_frac:02}% (prob_q16={} logit_q16={}) model={} escalate={} needs_attention={} trunc=0x{:02x} elapsed_us={elapsed_us}",
            report.band.as_str(),
            exp.effective_band,
            report.prob_q16,
            report.logit_q16,
            report.profile.wire_name(),
            report.recommend_escalate,
            exp.needs_attention,
            report.truncation_flags,
        );
        for factor in &exp.factors {
            let _ = writeln!(io::stdout(), "  - [{}] {}", factor.id, factor.summary);
        }
        let _ = writeln!(io::stdout(), "  verify: {}", exp.verify_cmd);
    }
}

/// Entrypoint for `myelum guard risk ...`.
pub(crate) fn run(args: &[OsString]) -> ExitCode {
    let opts = match parse_args(args) {
        Ok(o) => o,
        Err(msg) => return emit_error(&msg),
    };
    if opts.help {
        let _ = io::stdout().write_all(RISK_HELP.as_bytes());
        return ExitCode::SUCCESS;
    }
    if !opts.use_stdin {
        return emit_error("`myelum guard risk` requires --stdin");
    }
    if let Some(ref p) = opts.root
        && !p.is_dir()
    {
        return emit_error("guard risk --root target must be a directory");
    }
    let raw = match read_bounded_stdin_bytes(MAX_GUARD_STDIN_BYTES) {
        Ok(bytes) => bytes,
        Err(msg) => return emit_error(&msg),
    };
    let t0 = Instant::now();
    let (report, attribution) =
        match score_and_explain_diff(&raw, opts.profile, opts.warn_threshold_bps) {
            Ok(pair) => pair,
            Err(err) => return emit_error(&format!("valence scoring failed: {err}")),
        };
    let exp = explain_risk(
        &raw,
        &report,
        &attribution,
        opts.root.as_deref(),
        HostTarget::current(),
    );
    let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    emit_report(&report, &exp, elapsed_us, opts.json);
    if opts.fail_on_high && report.band == RiskBand::High {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
