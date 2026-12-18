//! Deterministic Stage-0 CI/build/test log slicer (`engram-lens ci-slice`).
//!
//! 100% offline, zero-ML, zero-network: streams input incrementally with bounded memory
//! and deadline enforcement, strips ANSI/progress noise, short-circuits only unambiguous
//! clean or empty logs, and emits a bounded `ir.v1` envelope or plain text window.

mod ansi;
mod detect;
mod envelope;
mod green;
mod hints;
mod io_stream;
mod noise;
mod retain;
mod scanner;

use crate::read::{Limits, open_regular};
use clap::{Args, ValueEnum};
use envelope::{build_window, render_bounded_json, render_text};
pub(crate) use io_stream::write_stdout_with_deadline;
use io_stream::{scan_file, scan_stdin};
use scanner::Scanner;
use std::{
    io,
    path::{Path, PathBuf},
    time::Instant,
};

pub(crate) const DEFAULT_SLICE_LINES: usize = 250;
pub(crate) const HARD_MAX_SLICE_LINES: usize = 250;
pub(crate) const DEFAULT_SLICE_BYTES: usize = 24_000;
const MAX_STREAM_BYTES: usize = 128 * 1024 * 1024;

/// Slice a verbose CI, compiler, or test log into a bounded failure window (`ir.v1`).
#[derive(Args)]
pub(crate) struct CiSliceArgs {
    /// Output format: compact `ir.v1` JSON (`ir`), pretty JSON (`json`), or plain text (`text`).
    #[arg(long, value_enum, default_value = "ir")]
    pub format: SliceFormat,
    /// Optional log file path; reads piped stdin when omitted or `-`.
    pub path: Option<PathBuf>,
}

impl CiSliceArgs {
    pub(crate) fn reads_stdin(&self) -> bool {
        self.path.as_deref().is_none_or(|p| p == Path::new("-"))
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum SliceFormat {
    Ir,
    Json,
    Text,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct FailureHints {
    pub error_code: Option<String>,
    pub primary_file: Option<String>,
    pub line_number: Option<u64>,
    pub failing_test: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct RetainedLine {
    pub line_no: usize,
    pub seg_idx: usize,
    pub text: String,
    pub priority: u8,
}

impl RetainedLine {
    pub(crate) fn plain(line_no: usize, seg_idx: usize, text: String) -> Self {
        Self {
            line_no,
            seg_idx,
            text,
            priority: 0,
        }
    }

    pub(crate) fn marker(text: String) -> Self {
        Self::plain(0, 0, text)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Anchor {
    pub kind: &'static str,
    pub line: usize,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Empty,
    Clean,
    Failure,
    Unknown,
}

impl Outcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Clean => "clean",
            Self::Failure => "failure",
            Self::Unknown => "unknown",
        }
    }
}

pub(crate) struct SliceStats {
    pub input_lines: usize,
    pub input_bytes: usize,
    pub kept_lines: usize,
    pub kept_bytes: usize,
    pub dropped_lines: usize,
    pub ansi_stripped: bool,
    pub truncated: bool,
    pub truncation_reasons: Vec<&'static str>,
    pub approx_raw_tokens: usize,
    pub approx_emitted_tokens: usize,
    pub input_sha256: String,
}

impl SliceStats {
    pub(crate) fn add_reason(&mut self, reason: &'static str) {
        self.truncated = true;
        if !self.truncation_reasons.contains(&reason) {
            self.truncation_reasons.push(reason);
        }
    }
}

pub(crate) struct ScanOutput {
    pub input_lines: usize,
    pub input_bytes: usize,
    pub non_ws_lines: usize,
    pub stream_capped: bool,
    pub line_capped: bool,
    pub retained_line_clipped: bool,
    pub cr_segments_clipped: bool,
    pub plain_field_clipped: bool,
    pub ansi_stripped: bool,
    pub malformed_escape: bool,
    pub stripped_control: bool,
    pub completed_clean: bool,
    pub unexplained_lines: usize,
    pub input_sha256: String,
    pub plain_hints: FailureHints,
    pub anchors: Vec<Anchor>,
    pub retained: (Vec<RetainedLine>, bool),
    pub green_tail: Vec<RetainedLine>,
    pub unknown_tail: Vec<RetainedLine>,
}

pub(crate) struct SliceResult {
    pub stage0_resolved: bool,
    pub outcome: Outcome,
    pub failure: FailureHints,
    pub stats: SliceStats,
    pub anchors: Vec<Anchor>,
    pub window: String,
}

/// Stream the input with deadline enforcement, slice deterministically, and render output.
pub(crate) fn run(args: &CiSliceArgs, limits: Limits, deadline: Instant) -> io::Result<String> {
    let max_lines = limits.lines.clamp(1, HARD_MAX_SLICE_LINES);
    let max_bytes = limits.bytes.max(1);
    let mut scanner = Scanner::new(MAX_STREAM_BYTES);
    match args.path.as_deref() {
        Some(p) if p != Path::new("-") => {
            let mut file = open_regular(p)?;
            scan_file(&mut file, &mut scanner, deadline)?;
        }
        _ => scan_stdin(&mut scanner, deadline)?,
    }
    check_deadline(deadline)?;
    let (mut result, window_lines) = assemble_result(scanner.into_output(), max_lines, max_bytes);
    check_deadline(deadline)?;
    let rendered = match args.format {
        SliceFormat::Ir => render_bounded_json(
            &mut result,
            &window_lines,
            max_lines,
            max_bytes,
            false,
            deadline,
        )?,
        SliceFormat::Json => render_bounded_json(
            &mut result,
            &window_lines,
            max_lines,
            max_bytes,
            true,
            deadline,
        )?,
        SliceFormat::Text => render_text(&result, &window_lines, max_lines, max_bytes),
    };
    check_deadline(deadline)?;
    Ok(rendered)
}

fn assemble_result(
    scan: ScanOutput,
    max_lines: usize,
    max_bytes: usize,
) -> (SliceResult, Vec<RetainedLine>) {
    let input_truncated = scan.stream_capped || scan.line_capped;
    let clean_ok = !input_truncated
        && !scan.malformed_escape
        && !scan.stripped_control
        && !scan.cr_segments_clipped
        && !scan.plain_field_clipped;
    let (mut stage0_resolved, outcome, failure, anchors, window_lines, extra_trunc) =
        if scan.non_ws_lines == 0 && clean_ok {
            no_failure(true, Outcome::Empty, Vec::new(), false)
        } else if !scan.anchors.is_empty() {
            (
                false,
                Outcome::Failure,
                scan.plain_hints,
                scan.anchors,
                scan.retained.0,
                scan.retained.1 || scan.retained_line_clipped,
            )
        } else if scan.completed_clean && scan.unexplained_lines == 0 && clean_ok {
            no_failure(true, Outcome::Clean, scan.green_tail, false)
        } else {
            let clipped = scan.non_ws_lines > scan.unknown_tail.len() || scan.retained_line_clipped;
            no_failure(false, Outcome::Unknown, scan.unknown_tail, clipped)
        };

    let (window, win_trunc) = build_window(&window_lines, max_lines, max_bytes);
    if stage0_resolved
        && (extra_trunc || win_trunc || scan.cr_segments_clipped || scan.plain_field_clipped)
    {
        stage0_resolved = false;
    }
    let kept_lines = if window.is_empty() {
        0
    } else {
        window.lines().count()
    };
    let kept_bytes = window.len();
    let mut stats = SliceStats {
        input_lines: scan.input_lines,
        input_bytes: scan.input_bytes,
        kept_lines,
        kept_bytes,
        dropped_lines: scan.input_lines.saturating_sub(kept_lines),
        ansi_stripped: scan.ansi_stripped,
        truncated: false,
        truncation_reasons: Vec::new(),
        approx_raw_tokens: scan.input_bytes.div_ceil(4),
        approx_emitted_tokens: kept_bytes.div_ceil(4),
        input_sha256: scan.input_sha256,
    };
    if scan.stream_capped {
        stats.add_reason("stream");
    }
    if scan.line_capped {
        stats.add_reason("line");
    }
    if extra_trunc || win_trunc || scan.cr_segments_clipped {
        stats.add_reason("window");
    }
    if scan.plain_field_clipped {
        stats.add_reason("field");
    }
    let result = SliceResult {
        stage0_resolved,
        outcome,
        failure,
        stats,
        anchors,
        window,
    };
    (result, window_lines)
}

type OutcomeTuple = (
    bool,
    Outcome,
    FailureHints,
    Vec<Anchor>,
    Vec<RetainedLine>,
    bool,
);

fn no_failure(
    resolved: bool,
    outcome: Outcome,
    lines: Vec<RetainedLine>,
    extra_trunc: bool,
) -> OutcomeTuple {
    (
        resolved,
        outcome,
        FailureHints::default(),
        Vec::new(),
        lines,
        extra_trunc,
    )
}

/// Slice in-memory log bytes deterministically into compact `ir.v1` JSON without touching disk.
pub(crate) fn run_bytes_ir(
    input: &[u8],
    max_lines: usize,
    max_bytes: usize,
    deadline: Instant,
) -> io::Result<String> {
    let max_lines = max_lines.clamp(1, HARD_MAX_SLICE_LINES);
    let max_bytes = max_bytes.max(1);
    let mut scanner = Scanner::new(MAX_STREAM_BYTES);
    let mut cursor = io::Cursor::new(input);
    scan_file(&mut cursor, &mut scanner, deadline)?;
    check_deadline(deadline)?;
    let (mut result, window_lines) = assemble_result(scanner.into_output(), max_lines, max_bytes);
    check_deadline(deadline)?;
    let rendered = render_bounded_json(
        &mut result,
        &window_lines,
        max_lines,
        max_bytes,
        false,
        deadline,
    )?;
    check_deadline(deadline)?;
    Ok(rendered)
}

pub(crate) fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "ci-slice timed out",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ansi::clean_line;
    use std::{fmt::Write as _, time::Duration};

    fn slice_mem(input: &[u8], max_lines: usize, max_bytes: usize) -> SliceResult {
        slice_mem_with_cap(input, max_lines, max_bytes, MAX_STREAM_BYTES)
    }

    fn slice_mem_with_cap(
        input: &[u8],
        max_lines: usize,
        max_bytes: usize,
        stream_cap: usize,
    ) -> SliceResult {
        let mut scanner = Scanner::new(stream_cap);
        let deadline = Instant::now() + Duration::from_secs(10);
        let _ = scanner.feed_chunk(input, deadline).unwrap();
        let (mut res, lines) = assemble_result(scanner.into_output(), max_lines, max_bytes);
        let _ =
            render_bounded_json(&mut res, &lines, max_lines, max_bytes, false, deadline).unwrap();
        res
    }

    #[test]
    fn ansi_osc_cr_and_malformed_escapes_preserve_diagnostics() {
        let raw = "\x1b[1;32mBuilding\x1b[0m\r\x1b]8;;file:///a.rs\x07\x1b[31merror[E0425]\x1b[0m: missing\x1b]8;;\x1b\\";
        let c = clean_line(raw);
        assert!(c.had_ansi && !c.malformed_escape);
        assert_eq!(c.text, "error[E0425]: missing");

        let bad_osc = "warning: ok\n\x1b]8;;unterminated error: failed\nFinished `dev` profile\n";
        let res = slice_mem(bad_osc.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
        assert!(!res.stage0_resolved);
        assert_ne!(res.outcome, Outcome::Clean);
        assert!(res.window.contains("error: failed"));

        let esc_utf8 = clean_line("\x1b🚀 ok");
        assert!(esc_utf8.malformed_escape);
        assert_eq!(esc_utf8.text, "🚀 ok");
    }

    #[test]
    fn p0_1_warnings_and_partial_success_never_hide_failures() {
        for sample in [
            "warning: harmless\nSIGSEGV\n",
            "Finished `dev` profile in 0.1s\nDiff in src/lib.rs:\n",
            "test result: ok. 12 passed; 0 failed\nexit status: 1\n",
            "Finished `dev` profile in 0.1s\nunexplained novel tool crash\n",
            "warning: lonely warning with no completion\n",
        ] {
            let res = slice_mem(sample.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
            assert!(
                !res.stage0_resolved && res.outcome != Outcome::Clean,
                "sample must NOT resolve clean: {sample:?} -> {:?} resolved={}",
                res.outcome,
                res.stage0_resolved
            );
        }
    }

    #[test]
    fn p0_2_truncated_stream_never_resolves_clean_or_empty() {
        let log = "Finished `dev` profile in 0.1s\npadding padding\nerror: tail fail\n";
        let res = slice_mem_with_cap(log.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES, 40);
        assert!(res.stats.truncated);
        assert!(!res.stage0_resolved);
        assert_ne!(res.outcome, Outcome::Clean);
    }

    #[test]
    fn oversized_line_caps_at_16k_and_never_resolves_clean_or_empty() {
        let mut spaces_only = vec![b' '; 20_000];
        spaces_only.push(b'\n');
        let res_sp = slice_mem(&spaces_only, DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
        assert!(!res_sp.stage0_resolved);
        assert_eq!(res_sp.outcome, Outcome::Unknown);
        assert!(res_sp.stats.truncated);
        assert!(res_sp.stats.truncation_reasons.contains(&"line"));

        let mut after_clean = b"Finished `dev` profile in 0.1s\n".to_vec();
        after_clean.extend_from_slice(&vec![b'x'; 20_000]);
        after_clean.extend_from_slice(b" tail\n");
        let res_ac = slice_mem(&after_clean, DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
        assert!(!res_ac.stage0_resolved);
        assert_ne!(res_ac.outcome, Outcome::Clean);
        assert!(res_ac.stats.truncated);
        assert!(res_ac.stats.truncation_reasons.contains(&"line"));
    }

    #[test]
    fn windows_drive_paths_and_clippy_deny_codes_are_extracted() {
        let win_log = "FAIL [ 0.01s] navo::fs win_test\nthread 'background_worker' panicked at C:\\work\\navo\\src\\fs.rs:88:\nERROR_ACCESS_DENIED\n";
        let res = slice_mem(win_log.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
        assert_eq!(res.outcome, Outcome::Failure);
        assert_eq!(
            res.failure.error_code.as_deref(),
            Some("ERROR_ACCESS_DENIED")
        );
        assert_eq!(
            res.failure.primary_file.as_deref(),
            Some("C:/work/navo/src/fs.rs")
        );
        assert_eq!(res.failure.line_number, Some(88));
        assert_eq!(res.failure.failing_test.as_deref(), Some("win_test"));

        let worker_only = "thread 'background_worker' panicked at src/worker.rs:12:5:\nboom\n";
        let wres = slice_mem(
            worker_only.as_bytes(),
            DEFAULT_SLICE_LINES,
            DEFAULT_SLICE_BYTES,
        );
        assert_eq!(wres.failure.failing_test, None);

        let clippy_log = "error: used `unwrap()` on a `Result` value\n  --> src/app.rs:19:5\n   = note: `-D clippy::unwrap-used` implied by `-D warnings`\n";
        let cres = slice_mem(
            clippy_log.as_bytes(),
            DEFAULT_SLICE_LINES,
            DEFAULT_SLICE_BYTES,
        );
        assert_eq!(cres.outcome, Outcome::Failure);
        assert_eq!(
            cres.failure.error_code.as_deref(),
            Some("clippy::unwrap_used")
        );
        assert_eq!(cres.failure.primary_file.as_deref(), Some("src/app.rs"));
        assert_eq!(cres.failure.line_number, Some(19));
    }

    #[test]
    fn ten_thousand_line_log_slices_under_budget_and_fast() {
        let mut log = String::with_capacity(700_000);
        for i in 0..9_990 {
            let _ = writeln!(log, "   Compiling dep_{i:04} v0.1.0 (/w/dep_{i:04})");
        }
        log.push_str("error[E0308]: mismatched types\n  --> src/lib.rs:42:9\n");
        let start = Instant::now();
        let res = slice_mem(log.as_bytes(), DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);
        let elapsed = start.elapsed();
        assert_eq!(res.outcome, Outcome::Failure);
        assert_eq!(res.failure.error_code.as_deref(), Some("E0308"));
        assert!(res.stats.kept_lines <= DEFAULT_SLICE_LINES);
        assert!(
            elapsed.as_millis() < 250,
            "unexpectedly slow even in unoptimized debug build: {elapsed:?}"
        );
    }

    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn prop_scanner_chunk_invariance_and_budget_bounds(
            lines in proptest::collection::vec(
                prop_oneof![
                    Just("   Compiling dep v0.1.0 (/w/dep)".to_owned()),
                    Just("error[E0308]: mismatched types".to_owned()),
                    Just("  --> src/lib.rs:42:5".to_owned()),
                    Just("warning: unused variable".to_owned()),
                    Just("\x1b[31mFAIL [ 0.1s ] crate::t\x1b[0m".to_owned()),
                    "[a-zA-Z0-9 _:./-]{0,64}",
                ],
                0..40,
            ),
            split_step in 1usize..=64,
        ) {
            let joined = lines.join("\n") + "\n";
            let bytes = joined.as_bytes();
            let whole = slice_mem(bytes, DEFAULT_SLICE_LINES, DEFAULT_SLICE_BYTES);

            let deadline = Instant::now() + std::time::Duration::from_secs(10);
            let mut scanner = Scanner::new(MAX_STREAM_BYTES);
            for chunk in bytes.chunks(split_step) {
                scanner.feed_chunk(chunk, deadline).expect("feed");
            }
            let (chunked, _) = assemble_result(
                scanner.into_output(),
                DEFAULT_SLICE_LINES,
                DEFAULT_SLICE_BYTES,
            );

            prop_assert_eq!(whole.outcome, chunked.outcome);
            prop_assert_eq!(whole.window, chunked.window);
            prop_assert_eq!(whole.stats.input_sha256, chunked.stats.input_sha256);
            prop_assert!(chunked.stats.kept_lines <= DEFAULT_SLICE_LINES);
            prop_assert!(chunked.stats.kept_bytes <= DEFAULT_SLICE_BYTES);
        }
    }
}
