//! Offline pure-integer commit defect risk scoring (`myelum guard risk` and `myelum noci`).
//!
//! Strictly read-only, zero-egress, zero-unsafe, zero-float, bounded input (`2 MiB`).
//! Advisory/shadow by default (exit 0 on valid diffs); exit 1 only with `--fail-on-high` on `"high"`.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use myelum_core::HostTarget;
use myelum_noci::{
    DEFAULT_WARN_THRESHOLD_BPS, MAX_GUARD_STDIN_BYTES, NociProfile, RiskReport,
    SCHEMA_NOCI_TRIAGE_V1, TriageMode, TriageReport, parse_threshold_bps, prob_q16_to_bps,
    score_and_explain_diff, select_auto_profile, triage_unified_diff,
};
use serde_json::json;

use crate::guard::emit_error;
use crate::guard_risk_explain::{RiskExplanation, explain_risk};

const RISK_HELP: &str = "\
myelum guard risk - Score unified diff defect risk offline with pure-integer Noci (Valence v2)

USAGE:
  myelum guard risk --stdin [--root <PATH>] [--json] [--model auto|small|nano|v11-small|v11-nano] [--warn-threshold 0.65] [--fail-on-high] [--triage]

FLAGS:
  --stdin                     Read unified git diff bytes from stdin (bounded to 2 MiB)
  --root <PATH>               Optional confined workspace root for cfg/crate/verifyCmd grounding
  --json                      Emit stable JSON (`schema: \"myelum.guard.risk.v1\"`, or `myelum.noci.triage.v1` with `--triage`)
  --model <PROFILE>           Embedded weights: `auto` (default; V11 polyglot, V10 Java-only), `small`, `nano`, `v11-small`, `v11-nano`
  --warn-threshold <0..1>     High-risk probability cutoff (default 0.65; pure integer parsing)
  --fail-on-high              Exit with code 1 when effective_band == \"high\" (default: shadow exit 0)
  --triage                    Fast exact BnB ODT triage without explanation or ablation overhead
  -h, --help                  Print this help message
";

const NOCI_HELP: &str = "\
myelum noci - Pure-integer sub-millisecond diff defect risk and exact BnB triage (zero-egress)

USAGE:
  myelum noci --stdin [--root <PATH>] [--json] [--model auto|small|nano|v11-small|v11-nano] [--warn-threshold 0.65] [--fail-on-high] [--triage]

FLAGS:
  --stdin                     Read unified git diff bytes from stdin (bounded to 2 MiB)
  --root <PATH>               Optional confined workspace root for cfg/crate/verifyCmd grounding
  --json                      Emit stable JSON (`myelum.guard.risk.v1` or `myelum.noci.triage.v1`)
  --model <PROFILE>           Embedded weights: `auto` (default; V11 polyglot, V10 Java-only), `small`, `nano`, `v11-small`, `v11-nano`
  --warn-threshold <0..1>     High-risk probability cutoff (default 0.65; pure integer parsing)
  --fail-on-high              Exit with code 1 when effective_band == \"high\" (default: shadow exit 0)
  --triage                    Fast exact spread-sorted ODT Branch-and-Bound triage (skips explanation)
  -h, --help                  Print this help message
";

#[derive(Clone, Copy, Debug)]
struct CommandSpec {
    label: &'static str,
    help: &'static str,
}

const GUARD_RISK_SPEC: CommandSpec = CommandSpec {
    label: "myelum guard risk",
    help: RISK_HELP,
};

const NOCI_SPEC: CommandSpec = CommandSpec {
    label: "myelum noci",
    help: NOCI_HELP,
};

#[derive(Clone, Debug)]
struct RiskOptions {
    use_stdin: bool,
    root: Option<PathBuf>,
    json: bool,
    profile: Option<NociProfile>,
    warn_threshold_bps: u16,
    fail_on_high: bool,
    triage: bool,
    help: bool,
}

impl Default for RiskOptions {
    fn default() -> Self {
        Self {
            use_stdin: false,
            root: None,
            json: false,
            profile: None,
            warn_threshold_bps: DEFAULT_WARN_THRESHOLD_BPS,
            fail_on_high: false,
            triage: false,
            help: false,
        }
    }
}

fn parse_model(raw: &str) -> Result<Option<NociProfile>, String> {
    if raw == "auto" {
        return Ok(None);
    }
    NociProfile::parse_cli(raw).map(Some).ok_or_else(|| {
        format!(
            "unknown --model '{raw}'; expected 'auto', 'small', 'nano', 'v11-small', or 'v11-nano'"
        )
    })
}

fn parse_args(args: &[OsString], label: &str) -> Result<RiskOptions, String> {
    let mut opts = RiskOptions::default();
    let mut i = 0usize;
    while i < args.len() {
        let Some(tok) = args[i].to_str() else {
            return Err(format!("non-UTF-8 argument passed to `{label}`"));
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
            "--triage" => opts.triage = true,
            "--model" => {
                i += 1;
                let Some(val) = args.get(i).and_then(|s| s.to_str()) else {
                    return Err(
                        "--model requires 'auto', 'small', 'nano', 'v11-small', or 'v11-nano'"
                            .to_owned(),
                    );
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
                return Err(format!("unknown flag '{other}' for `{label}`"));
            }
        }
        i += 1;
    }
    Ok(opts)
}

fn read_bounded_stdin_bytes(limit: usize) -> Result<Vec<u8>, String> {
    let cap = (limit as u64).saturating_add(1);
    let mut buf = Vec::with_capacity(64 * 1024);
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

fn emit_triage(report: &TriageReport, elapsed_us: u64, as_json: bool) {
    let sc = &report.score;
    let lo_bps = prob_q16_to_bps(sc.prob_lo_u16);
    let hi_bps = prob_q16_to_bps(sc.prob_hi_u16);
    if as_json {
        let payload = json!({
            "ok": true,
            "schema": SCHEMA_NOCI_TRIAGE_V1,
            "model": report.profile.wire_name(),
            "mode": report.mode.mode_name(),
            "band": sc.band.as_str(),
            "is_high": sc.is_high,
            "exact_full": sc.exact_full,
            "trees_evaluated": sc.trees_evaluated,
            "trees_total": sc.trees_total,
            "mlp_q16": sc.mlp_q16,
            "logit_lo_q16": sc.logit_lo_q16,
            "logit_hi_q16": sc.logit_hi_q16,
            "prob_lo_q16": sc.prob_lo_u16,
            "prob_hi_q16": sc.prob_hi_u16,
            "prob_lo_bps": lo_bps,
            "prob_hi_bps": hi_bps,
            "truncation_flags": report.truncation_flags,
            "files_seen": report.files_seen,
            "hunks_seen": report.hunks_seen,
            "elapsed_us": elapsed_us,
        });
        let _ = writeln!(io::stdout(), "{payload}");
    } else {
        let _ = writeln!(
            io::stdout(),
            "noci triage band={} is_high={} trees={}/{} prob=[{}.{:02}%,{}.{:02}%] model={} mode={} trunc=0x{:02x} elapsed_us={elapsed_us}",
            sc.band.as_str(),
            sc.is_high,
            sc.trees_evaluated,
            sc.trees_total,
            lo_bps / 100,
            lo_bps % 100,
            hi_bps / 100,
            hi_bps % 100,
            report.profile.wire_name(),
            report.mode.mode_name(),
            report.truncation_flags,
        );
    }
}

fn run_with_spec(args: &[OsString], spec: CommandSpec) -> ExitCode {
    let opts = match parse_args(args, spec.label) {
        Ok(o) => o,
        Err(msg) => return emit_error(&msg),
    };
    if opts.help {
        let _ = io::stdout().write_all(spec.help.as_bytes());
        return ExitCode::SUCCESS;
    }
    if !opts.use_stdin {
        return emit_error(&format!(
            "`{0}` requires --stdin. Try git diff HEAD | {0} --stdin",
            spec.label
        ));
    }
    if let Some(ref p) = opts.root
        && !p.is_dir()
    {
        return emit_error(&format!("{} --root target must be a directory", spec.label));
    }
    let raw = match read_bounded_stdin_bytes(MAX_GUARD_STDIN_BYTES) {
        Ok(bytes) => bytes,
        Err(msg) => return emit_error(&msg),
    };
    let profile = opts.profile.unwrap_or_else(|| select_auto_profile(&raw));
    let t0 = Instant::now();
    if opts.triage {
        let mode = if opts.fail_on_high {
            TriageMode::FailOnHigh(opts.warn_threshold_bps)
        } else {
            TriageMode::Band(opts.warn_threshold_bps)
        };
        let report = match triage_unified_diff(&raw, profile, mode) {
            Ok(rep) => rep,
            Err(err) => return emit_error(&format!("noci triage failed: {err}")),
        };
        let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        emit_triage(&report, elapsed_us, opts.json);
        return if opts.fail_on_high && report.score.is_high {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        };
    }

    let (report, attribution) = match score_and_explain_diff(&raw, profile, opts.warn_threshold_bps)
    {
        Ok(pair) => pair,
        Err(err) => return emit_error(&format!("noci scoring failed: {err}")),
    };
    let root = opts.root.or_else(crate::guard::default_git_cwd);
    let exp = explain_risk(
        &raw,
        &report,
        &attribution,
        root.as_deref(),
        HostTarget::current(),
    );
    let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    emit_report(&report, &exp, elapsed_us, opts.json);
    if opts.fail_on_high && exp.effective_band == "high" {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// Entrypoint for `myelum guard risk ...`.
pub(crate) fn run(args: &[OsString]) -> ExitCode {
    run_with_spec(args, GUARD_RISK_SPEC)
}

/// Entrypoint for `myelum noci ...`.
pub(crate) fn run_noci(args: &[OsString]) -> ExitCode {
    run_with_spec(args, NOCI_SPEC)
}
