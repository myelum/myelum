//! Structured non-silent language coverage diagnostics for `myelum map`.
//!
//! When `myelum map` finds zero supported source files (for example in a Go-only or
//! docs-only repository), it exits with status code 3, writes no HTML output, and emits
//! clear machine-readable JSON (with `--json`) plus human-readable stderr diagnostics.

use std::io::{self, Write};
use std::process::ExitCode;

use myelum_core::language::{SUPPORTED_LANGUAGE_IDS, ScanDiagnostics, format_unsupported_counts};
use serde_json::{Value, json};

/// Stable exit status for `myelum map` when zero supported source files are available.
pub(crate) const EXIT_NO_SUPPORTED_SOURCES: u8 = 3;

/// Typed error returned while building a repository map.
#[derive(Debug)]
pub(crate) enum MapBuildError {
    /// Repository contained zero usable supported source files; layout and HTML are skipped.
    NoSupportedSources(ScanDiagnostics),
    /// Input validation or filesystem error (maps to exit code 2).
    Other(String),
}

/// Stable error code for a zero-supported-source map invocation.
#[must_use]
pub(crate) fn empty_map_error_code(diag: &ScanDiagnostics) -> &'static str {
    if diag.has_unsupported() {
        "unsupported_languages"
    } else if diag.supported_candidates > 0 {
        "unreadable_sources"
    } else {
        "empty_repository"
    }
}

/// Builds the structured v1 error JSON envelope for a zero-supported-source map run.
#[must_use]
pub(crate) fn build_empty_map_json(diag: &ScanDiagnostics) -> Value {
    let code = empty_map_error_code(diag);
    let message = build_empty_map_message(diag);
    json!({
        "v": 1,
        "ok": false,
        "error": {
            "code": code,
            "message": message,
            "details": {
                "supported_files": diag.supported_files,
                "supported_candidates": diag.supported_candidates,
                "supported_languages": SUPPORTED_LANGUAGE_IDS,
                "unsupported_languages": diag.unsupported_languages,
                "html_written": false,
            }
        }
    })
}

/// Formats a crisp human-readable diagnostic for stderr explaining why no map was written.
#[must_use]
pub(crate) fn format_empty_map_stderr(diag: &ScanDiagnostics) -> String {
    let code = empty_map_error_code(diag);
    let detected = format_unsupported_counts(&diag.unsupported_languages);
    let supported = SUPPORTED_LANGUAGE_IDS.join(", ");
    let mut out = format!(
        "error[{code}]: myelum map found 0 supported source files (no HTML written)\n  detected unsupported languages: {detected}\n  supported languages: {supported}\n"
    );
    if diag.supported_candidates > 0 {
        out.push_str(&format!(
            "  skipped supported candidates (unreadable/oversize/non-UTF-8): {}\n",
            diag.supported_candidates
        ));
    }
    out
}

/// Emits non-silent diagnostics for zero supported source files and returns exit code 3.
pub(crate) fn emit_no_supported_sources(diag: &ScanDiagnostics, json_output: bool) -> ExitCode {
    let stderr_msg = format_empty_map_stderr(diag);
    let _ = io::stderr().write_all(stderr_msg.as_bytes());
    if json_output {
        let payload = build_empty_map_json(diag);
        let _ = writeln!(io::stdout(), "{payload}");
    }
    ExitCode::from(EXIT_NO_SUPPORTED_SOURCES)
}

/// Emits a concise stderr coverage warning when a mapped repository also contains
/// recognized unsupported source languages.
pub(crate) fn emit_mixed_coverage_warning(diag: &ScanDiagnostics) {
    if !diag.has_unsupported() {
        return;
    }
    let summary = format_unsupported_counts(&diag.unsupported_languages);
    let _ = writeln!(
        io::stderr(),
        "warning: myelum map skipped unsupported languages: {summary}"
    );
}

fn build_empty_map_message(diag: &ScanDiagnostics) -> String {
    if diag.has_unsupported() {
        format!(
            "No supported source files were found (detected unsupported languages: {})",
            format_unsupported_counts(&diag.unsupported_languages)
        )
    } else if diag.supported_candidates > 0 {
        format!(
            "No readable supported source files were found ({} candidate(s) exceeded size or UTF-8 limits)",
            diag.supported_candidates
        )
    } else {
        "No supported source files were found in repository".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_map_json_and_stderr_report_go_counts_and_no_html_written() {
        let mut diag = ScanDiagnostics::default();
        for _ in 0..82 {
            diag.record_unsupported("go");
        }
        assert_eq!(empty_map_error_code(&diag), "unsupported_languages");

        let val = build_empty_map_json(&diag);
        assert_eq!(val["v"], 1);
        assert_eq!(val["ok"], false);
        assert_eq!(val["error"]["code"], "unsupported_languages");
        assert_eq!(val["error"]["details"]["supported_files"], 0);
        assert_eq!(val["error"]["details"]["html_written"], false);
        assert_eq!(val["error"]["details"]["unsupported_languages"]["go"], 82);

        let stderr = format_empty_map_stderr(&diag);
        assert!(stderr.contains("error[unsupported_languages]"));
        assert!(stderr.contains("go (82)"));
        assert!(stderr.contains("no HTML written"));
    }

    #[test]
    fn docs_only_and_unreadable_sources_select_distinct_error_codes() {
        let empty = ScanDiagnostics::default();
        assert_eq!(empty_map_error_code(&empty), "empty_repository");

        let mut unreadable = ScanDiagnostics::default();
        unreadable.record_supported_candidate();
        assert_eq!(empty_map_error_code(&unreadable), "unreadable_sources");
        let stderr = format_empty_map_stderr(&unreadable);
        assert!(stderr.contains("skipped supported candidates"));
    }
}
