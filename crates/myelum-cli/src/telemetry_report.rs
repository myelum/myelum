//! Measured token-savings, hit-rate, and median-latency reporting (`myelum telemetry report`).
//!
//! Reads the project's WAL `telemetry.db` strictly read-only without creating files when absent.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, value_parser};
use engram::app::{Clock, SystemClock};
use engram::contract::fields::format_utc_timestamp;
use engram::core::telemetry::{
    TelemetryKind, TelemetryOutcomeRow, TelemetryRow, summarize_events_with_outcomes,
};
use engram::store::outcomes::load_outcomes;
use engram::store::telemetry::load_telemetry_rows;
use engram::transport::cli_ops::resolve_bound_paths;
use serde::Serialize;

use crate::dispatch::emit_cli_error;

const SECS_PER_DAY: u64 = 86_400;

#[derive(Debug, Parser)]
#[command(
    name = "myelum telemetry report",
    about = "Report measured token savings, hit rates, and median latencies from telemetry.db"
)]
struct ReportArgs {
    /// Explicit registered project root (defaults to current working directory)
    #[arg(long)]
    root: Option<PathBuf>,

    /// Rolling lookback window in days (default: all recorded history)
    #[arg(long, value_name = "DAYS", value_parser = value_parser!(u64).range(1..=3650))]
    days: Option<u64>,

    /// Emit structured JSON (`myelum.telemetry.report.v1`)
    #[arg(long)]
    json: bool,

    /// Emit compact single-line JSON (implies `--json`)
    #[arg(long)]
    compact: bool,
}

#[derive(Debug, Serialize)]
struct BucketReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'static str>,
    events: u64,
    hits: u64,
    hit_rate_pct: f64,
    raw_tokens: u64,
    emitted_tokens: u64,
    saved_tokens: u64,
    reduction_pct: f64,
    median_latency_ms: u64,
    p95_latency_ms: u64,
}

#[derive(Debug, Serialize)]
struct OutcomeReport {
    total: u64,
    passed_first_gate: u64,
    first_gate_pass_rate_pct: f64,
    avg_terra_rounds: f64,
    total_ci_failures: u64,
}

#[derive(Debug, Serialize)]
struct TelemetryReport {
    ok: bool,
    schema: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    days: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    since: Option<String>,
    totals: BucketReport,
    by_kind: Vec<BucketReport>,
    outcomes: OutcomeReport,
}

/// Entrypoint for `myelum telemetry report [--json] [--days <N>]`.
pub fn run(subargs: &[OsString]) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 1);
    argv.push(OsString::from("myelum telemetry report"));
    argv.extend(subargs.iter().cloned());

    let args = match ReportArgs::try_parse_from(argv) {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };

    let paths = match resolve_bound_paths(args.root.as_deref()) {
        Ok(p) => p,
        Err(err) => return emit_cli_error(&err.message),
    };
    let since_secs = args.days.map(|days| {
        let delta = i64::try_from(days.saturating_mul(SECS_PER_DAY)).unwrap_or(i64::MAX);
        SystemClock.now_utc_secs().saturating_sub(delta)
    });

    let rows = match load_telemetry_rows(&paths.project_dir, None, since_secs, true) {
        Ok(r) => r,
        Err(err) => return emit_cli_error(&err.message),
    };
    let outcomes = match load_outcomes(&paths.project_dir, None, since_secs, true) {
        Ok(o) => o,
        Err(err) => return emit_cli_error(&err.message),
    };

    let report = build_report(&rows, &outcomes, args.days, since_secs);
    if args.json || args.compact {
        let rendered = if args.compact {
            serde_json::to_string(&report)
        } else {
            serde_json::to_string_pretty(&report)
        };
        match rendered {
            Ok(text) => {
                let _ = writeln!(io::stdout(), "{text}");
                ExitCode::SUCCESS
            }
            Err(err) => emit_cli_error(&format!("failed to serialize telemetry report: {err}")),
        }
    } else {
        let text = render_text_report(&report);
        let _ = io::stdout().write_all(text.as_bytes());
        ExitCode::SUCCESS
    }
}

fn build_report(
    rows: &[TelemetryRow],
    outcomes: &[TelemetryOutcomeRow],
    days: Option<u64>,
    since_secs: Option<i64>,
) -> TelemetryReport {
    let mut overall = BucketAcc::default();
    let mut by_kind_map: BTreeMap<TelemetryKind, BucketAcc> = BTreeMap::new();
    for row in rows {
        overall.add(row);
        by_kind_map.entry(row.kind).or_default().add(row);
    }

    let totals = overall.finish(None, None);
    let by_kind = by_kind_map
        .into_iter()
        .map(|(kind, acc)| acc.finish(Some(kind.as_str()), Some(stage_label(kind))))
        .collect();

    let summary = summarize_events_with_outcomes(rows, outcomes, since_secs, 0);
    let outcome_report = OutcomeReport {
        total: summary.outcomes.total,
        passed_first_gate: summary.outcomes.passed_first_gate,
        first_gate_pass_rate_pct: summary.outcomes.first_gate_pass_rate_pct,
        avg_terra_rounds: summary.outcomes.avg_terra_rounds,
        total_ci_failures: summary.outcomes.total_ci_failures,
    };

    TelemetryReport {
        ok: true,
        schema: "myelum.telemetry.report.v1",
        days,
        since: since_secs.map(format_utc_timestamp),
        totals,
        by_kind,
        outcomes: outcome_report,
    }
}

#[derive(Default)]
struct BucketAcc {
    events: u64,
    hits: u64,
    raw_tokens: u64,
    emitted_tokens: u64,
    latencies: Vec<u64>,
}

impl BucketAcc {
    fn add(&mut self, row: &TelemetryRow) {
        self.events = self.events.saturating_add(1);
        if row.raw_tokens > row.emitted_tokens {
            self.hits = self.hits.saturating_add(1);
        }
        self.raw_tokens = self.raw_tokens.saturating_add(row.raw_tokens);
        self.emitted_tokens = self.emitted_tokens.saturating_add(row.emitted_tokens);
        self.latencies.push(row.latency_ms);
    }

    fn finish(mut self, kind: Option<&'static str>, label: Option<&'static str>) -> BucketReport {
        self.latencies.sort_unstable();
        let saved = self.raw_tokens.saturating_sub(self.emitted_tokens);
        BucketReport {
            kind,
            label,
            events: self.events,
            hits: self.hits,
            hit_rate_pct: pct_1dp(self.hits, self.events),
            raw_tokens: self.raw_tokens,
            emitted_tokens: self.emitted_tokens,
            saved_tokens: saved,
            reduction_pct: pct_1dp(saved, self.raw_tokens),
            median_latency_ms: median_u64(&self.latencies),
            p95_latency_ms: p95_u64(&self.latencies),
        }
    }
}

fn render_text_report(report: &TelemetryReport) -> String {
    let mut out = String::new();
    let window = match report.days {
        Some(1) => "last 1 day".to_owned(),
        Some(n) => format!("last {n} days"),
        None => "all time".to_owned(),
    };
    let _ = writeln!(out, "myelum telemetry report ({window})");
    if report.totals.events == 0 {
        out.push_str("No telemetry events recorded yet.\n");
        return out;
    }

    let _ = writeln!(
        out,
        "Totals: events={} hits={} ({:.1}%) raw={} emitted={} saved={} ({:.1}% reduction) median={}ms p95={}ms",
        report.totals.events,
        report.totals.hits,
        report.totals.hit_rate_pct,
        report.totals.raw_tokens,
        report.totals.emitted_tokens,
        report.totals.saved_tokens,
        report.totals.reduction_pct,
        report.totals.median_latency_ms,
        report.totals.p95_latency_ms,
    );
    out.push('\n');
    let _ = writeln!(
        out,
        "{:<18} {:>6} {:>9} {:>10} {:>10} {:>10} {:>8} {:>8}",
        "Stage", "Events", "Hit Rate", "Raw Tok", "Emit Tok", "Saved Tok", "Saved%", "Med ms"
    );
    for bucket in &report.by_kind {
        let label = bucket.label.or(bucket.kind).unwrap_or("unknown");
        let _ = writeln!(
            out,
            "{:<18} {:>6} {:>8.1}% {:>10} {:>10} {:>10} {:>7.1}% {:>6}ms",
            label,
            bucket.events,
            bucket.hit_rate_pct,
            bucket.raw_tokens,
            bucket.emitted_tokens,
            bucket.saved_tokens,
            bucket.reduction_pct,
            bucket.median_latency_ms,
        );
    }
    if report.outcomes.total > 0 {
        let _ = writeln!(
            out,
            "\nOutcomes: total={} first_gate_pass={}/{} ({:.1}%) avg_rounds={:.2} ci_failures={}",
            report.outcomes.total,
            report.outcomes.passed_first_gate,
            report.outcomes.total,
            report.outcomes.first_gate_pass_rate_pct,
            report.outcomes.avg_terra_rounds,
            report.outcomes.total_ci_failures,
        );
    }
    out
}

fn stage_label(kind: TelemetryKind) -> &'static str {
    match kind {
        TelemetryKind::Pack => "engram-lens pack",
        TelemetryKind::CiSlice => "ci-slice",
        TelemetryKind::Rerank => "decide rerank",
        TelemetryKind::BatchPreflight => "preflight",
        TelemetryKind::PreflightDiff => "preflight-diff",
        TelemetryKind::Route => "decide route",
        TelemetryKind::Extract => "decide extract",
        TelemetryKind::VisualCheck => "visual-check",
    }
}

fn pct_1dp(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        return 0.0;
    }
    ((part as f64 / whole as f64) * 1000.0).round() / 10.0
}

fn median_u64(sorted: &[u64]) -> u64 {
    let n = sorted.len();
    if n == 0 {
        return 0;
    }
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        sorted[n / 2 - 1].midpoint(sorted[n / 2])
    }
}

/// Nearest-rank 95th percentile (`ceil(0.95 * n)` 1-based rank, clamped to `0..n`).
fn p95_u64(sorted: &[u64]) -> u64 {
    let n = sorted.len();
    if n == 0 {
        return 0;
    }
    let idx = n
        .saturating_mul(95)
        .div_ceil(100)
        .saturating_sub(1)
        .min(n - 1);
    sorted[idx]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_and_p95_handle_empty_odd_and_even_slices() {
        assert_eq!(median_u64(&[]), 0);
        assert_eq!(median_u64(&[10]), 10);
        assert_eq!(median_u64(&[10, 20, 90]), 20);
        assert_eq!(median_u64(&[8, 10, 14, 20, 90, 240]), 17);
        assert_eq!(p95_u64(&[]), 0);
        assert_eq!(p95_u64(&[42]), 42);
        assert_eq!(p95_u64(&[10, 90]), 90);
        assert_eq!(p95_u64(&[8, 10, 14, 20, 90, 240]), 240);
        let twenty: Vec<u64> = (1..=20).collect();
        assert_eq!(p95_u64(&twenty), 19);
        let hundred: Vec<u64> = (1..=100).collect();
        assert_eq!(p95_u64(&hundred), 95);
    }
}
