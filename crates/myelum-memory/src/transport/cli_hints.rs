//! v1.6 FR1: bounded CLI parse-error text and recovery hints (`details.hint`, errors only).
//! Hints never reach successful envelopes or the raw `request` wire passthrough.

use std::ffi::OsString;
use std::process::ExitCode;

use clap::error::{ContextKind, ErrorKind};
use serde::Deserialize;

use crate::contract::{
    BudgetProfile, DEFAULT_OP_BYTES, DEFAULT_OP_TOKENS, DomainError, EffectiveBudget,
    EnvelopeMeasurement, ErrorBody, ErrorCode, ErrorDetails, InspectKind, OperationV1, RequestV1,
    detect_secret, encode_envelope_with_lf, fits, format_error_envelope, resolve_budget,
};
use crate::transport::cli_ops::{emit_domain_error, write_stdout};

/// Path hint for CLI outline failures about a missing or unsupported path.
pub(super) const OUTLINE_PATH_HINT: &str =
    "paths are relative to the repository root; new files need engram admin index --all";
/// Hint when neither a memory nor a ticket has the inspected id.
pub(super) const NO_MEMORY_OR_TICKET_HINT: &str = "no memory or ticket has this id";

const BARE_RECALL_HINT: &str =
    "recall needs a query (engram recall <symbol>) or a file (engram recall --path <file>)";
const MEMORY_SEARCH_HINT: &str = "memory-search needs --query <text>";
const FALLBACK_MESSAGE: &str = "invalid CLI arguments";
const MAX_PARSE_LINES: usize = 12;
const MAX_PARSE_BYTES: usize = 1_024;

/// Sanitizes full clap text: control chars except `\n` become spaces, ≤ 12 lines, ≤ 1 KiB.
/// Secret-looking text falls back to the fixed message.
pub(super) fn shape_parse_text(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect();
    if clean.is_empty() || detect_secret(&clean).is_some() {
        return FALLBACK_MESSAGE.to_owned();
    }
    cap_text(&clean, MAX_PARSE_LINES, MAX_PARSE_BYTES)
}

/// Caps text at `max_lines` lines and `max_bytes` UTF-8 bytes, appending `…` when cut.
fn cap_text(text: &str, max_lines: usize, max_bytes: usize) -> String {
    let line_end: usize = text
        .split_inclusive('\n')
        .take(max_lines)
        .map(str::len)
        .sum();
    let cut = line_end < text.len();
    let kept = text[..line_end].trim_end_matches('\n');
    if !cut && kept.len() <= max_bytes {
        return kept.to_owned();
    }
    let room = max_bytes.saturating_sub('…'.len_utf8());
    let end = kept.floor_char_boundary(room.min(kept.len()));
    format!("{}…", &kept[..end])
}

/// Hint for a missing-required-argument failure, keyed by the subcommand in clap's usage line.
pub(super) fn missing_arg_hint(err: &clap::Error) -> Option<&'static str> {
    if err.kind() != ErrorKind::MissingRequiredArgument {
        return None;
    }
    let usage = err.get(ContextKind::Usage)?.to_string();
    let command = usage.lines().next()?.split_whitespace().nth(2)?;
    match command {
        "recall" => Some(BARE_RECALL_HINT),
        "memory-search" => Some(MEMORY_SEARCH_HINT),
        _ => None,
    }
}

/// Emits one parse error inside the argv budget: the clap text shrinks (char boundary, `…`)
/// until the whole envelope fits; the hint drops only if it still does not fit.
pub(super) fn emit_parse_error(
    message: String,
    hint: Option<&'static str>,
    argv: &[OsString],
) -> ExitCode {
    let budget = argv_budget(argv);
    let (message, hint) = fit_parse_message(&message, hint, budget);
    let err = parse_error(message, hint);
    match encode_envelope_with_lf(&err.to_envelope(true)) {
        Ok((json, _)) => {
            if write_stdout(&json).is_err() {
                return ExitCode::from(ErrorCode::IoError.exit_code());
            }
            ExitCode::from(ErrorCode::InvalidInput.exit_code())
        }
        Err(_) => emit_domain_error(&DomainError::new(ErrorCode::InvalidInput, FALLBACK_MESSAGE)),
    }
}

/// Builds the invalid-input parse error with an optional hint.
fn parse_error(message: String, hint: Option<&'static str>) -> DomainError {
    let err = DomainError::new(ErrorCode::InvalidInput, message);
    match hint {
        Some(hint) => err.with_details(ErrorDetails {
            hint: Some(hint.to_owned()),
            ..ErrorDetails::default()
        }),
        None => err,
    }
}

/// Reads budget flags from raw argv after clap failed (last occurrence wins; `--` stops the
/// scan). Unreadable or below-floor values fall back to the standard default budget.
fn argv_budget(argv: &[OsString]) -> EffectiveBudget {
    let (mut tokens, mut bytes) = (None, None);
    let mut args = argv.iter().skip(1);
    while let Some(arg) = args.next() {
        let Some(text) = arg.to_str() else { continue };
        if text == "--" {
            break;
        }
        let (name, inline) = text
            .split_once('=')
            .map_or((text, None), |(n, v)| (n, Some(v)));
        let value = match name {
            "--budget" | "--max-tokens" | "--budget-bytes" | "--max-bytes" => {
                inline.or_else(|| args.next().and_then(|v| v.to_str()))
            }
            _ => continue,
        };
        let Ok(parsed) = value.unwrap_or_default().parse::<usize>() else {
            continue;
        };
        match name {
            "--budget" | "--max-tokens" => tokens = Some(parsed),
            _ => bytes = Some(parsed),
        }
    }
    resolve_budget(tokens, bytes, BudgetProfile::Standard).unwrap_or(EffectiveBudget {
        tokens: DEFAULT_OP_TOKENS,
        bytes: DEFAULT_OP_BYTES,
    })
}

/// Shrinks the message until the envelope fits, keeping the hint; drops the hint only as a
/// last resort. The 512-byte server floor always leaves room for the bare skeleton.
fn fit_parse_message(
    message: &str,
    hint: Option<&'static str>,
    budget: EffectiveBudget,
) -> (String, Option<&'static str>) {
    if let Some(fitted) = shrink_to_fit(message, hint, budget) {
        return (fitted, hint);
    }
    if hint.is_some()
        && let Some(fitted) = shrink_to_fit(message, None, budget)
    {
        return (fitted, None);
    }
    (String::new(), None)
}

/// Cuts the message at char boundaries (appending `…`) until the whole envelope fits.
fn shrink_to_fit(
    message: &str,
    hint: Option<&'static str>,
    budget: EffectiveBudget,
) -> Option<String> {
    let mut cap = message.len();
    loop {
        let candidate = cap_bytes(message, cap);
        if fits(measure_parse_envelope(&candidate, hint), budget) {
            return Some(candidate);
        }
        if cap == 0 {
            return None;
        }
        let overhead = measure_parse_envelope("", hint);
        let room = budget.bytes.saturating_sub(overhead.bytes);
        cap = room.min(cap * 3 / 4).min(cap - 1);
    }
}

fn measure_parse_envelope(message: &str, hint: Option<&'static str>) -> EnvelopeMeasurement {
    encode_envelope_with_lf(&parse_error(message.to_owned(), hint).to_envelope(true))
        .map(|(_, meas)| meas)
        .unwrap_or(EnvelopeMeasurement {
            tokens: 0,
            bytes: 0,
        })
}

/// Caps text at `max_bytes` UTF-8 bytes on a char boundary, appending `…` when cut.
fn cap_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let ellipsis = '…'.len_utf8();
    if max_bytes < ellipsis {
        return text[..text.floor_char_boundary(max_bytes)].to_owned();
    }
    let end = text.floor_char_boundary(max_bytes - ellipsis);
    format!("{}…", &text[..end])
}

/// Wire error body of an emitted envelope (our own output, so plain serde decoding is enough).
#[derive(Deserialize)]
struct WireError {
    error: ErrorBody,
}

fn parse_error_body(json: &str) -> Option<ErrorBody> {
    serde_json::from_str::<WireError>(json)
        .ok()
        .map(|w| w.error)
}

/// True when the envelope is the memory-missing inspect error: the only trigger for the
/// ticket fallback (snapshot or other `not_found` errors pass through unchanged).
pub(super) fn is_memory_not_found(json: &str) -> bool {
    is_not_found_message(json, "memory not found in snapshot")
}

/// True when the envelope is the ticket-missing inspect error (combined-hint condition).
pub(super) fn is_ticket_not_found(json: &str) -> bool {
    is_not_found_message(json, "ticket not found in snapshot")
}

fn is_not_found_message(json: &str, message: &str) -> bool {
    parse_error_body(json)
        .is_some_and(|body| body.code == ErrorCode::NotFound && body.message == message)
}

/// Re-encodes an error envelope with `hint` added, staying within the dispatch budget.
pub(super) fn with_hint(json: String, hint: &str, budget: Option<EffectiveBudget>) -> String {
    match parse_error_body(&json) {
        Some(body) => encode_with_hint(body, hint, budget),
        None => json,
    }
}

/// Attaches the path hint to CLI outline failures about a missing or unsupported path.
pub(super) fn outline_path_hint(json: String, budget: Option<EffectiveBudget>) -> String {
    let Some(body) = parse_error_body(&json) else {
        return json;
    };
    let path_failure = body.code == ErrorCode::NotFound
        || (body.code == ErrorCode::InvalidInput
            && body.message == "unsupported source language extension for outline");
    if path_failure {
        encode_with_hint(body, OUTLINE_PATH_HINT, budget)
    } else {
        json
    }
}

fn encode_with_hint(body: ErrorBody, hint: &str, budget: Option<EffectiveBudget>) -> String {
    let details = ErrorDetails {
        hint: Some(hint.to_owned()),
        ..body.details.unwrap_or_default()
    };
    let err = DomainError::new(body.code, body.message).with_details(details);
    format_error_envelope(&err, budget)
}

/// Clones an inspect request as the ticket retry for the kind-less CLI form.
pub(super) fn ticket_retry(req: &RequestV1) -> RequestV1 {
    let mut retry = req.clone();
    if let OperationV1::Inspect(args) = &mut retry.op {
        args.kind = InspectKind::Ticket;
    }
    retry
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{InspectArgs, InspectView, RequestBudget, WIRE_VERSION};
    use crate::transport::cli_args::Cli;
    use clap::Parser;

    #[test]
    fn shape_parse_text_keeps_short_text_and_replaces_control_chars() {
        let shaped = shape_parse_text("  error: bad\tflag\x01\nUsage: engram ready  ");
        assert_eq!(shaped, "error: bad flag \nUsage: engram ready");
    }

    #[test]
    fn shape_parse_text_caps_lines_and_bytes_with_ellipsis() {
        let many_lines = (1..=20)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let shaped = shape_parse_text(&many_lines);
        assert_eq!(shaped.lines().count(), 12);
        assert!(shaped.ends_with('…'));
        assert!(shaped.starts_with("line 1\n"));
        assert!(!shaped.contains("line 13"));

        let long = "x".repeat(4096);
        let shaped = shape_parse_text(&long);
        assert!(shaped.len() <= 1024, "{}", shaped.len());
        assert!(shaped.ends_with('…'));

        // A multibyte char straddling the cut must not split; the result stays valid UTF-8.
        let wide = "é".repeat(1024);
        let shaped = shape_parse_text(&wide);
        assert!(shaped.len() <= 1024);
        assert!(shaped.ends_with('…'));
    }

    #[test]
    fn shape_parse_text_falls_back_on_secret_or_empty() {
        let secret = "error: invalid value '-----BEGIN RSA PRIVATE KEY-----AAAA' for '--budget'";
        assert_eq!(shape_parse_text(secret), "invalid CLI arguments");
        assert_eq!(shape_parse_text("   "), "invalid CLI arguments");
    }

    #[test]
    fn missing_arg_hint_matches_the_bare_search_verbs() {
        for (argv, want) in [
            (&["engram", "recall"][..], BARE_RECALL_HINT),
            (&["engram", "memory-search"], MEMORY_SEARCH_HINT),
            (&["engram", "--read-only", "recall"], BARE_RECALL_HINT),
        ] {
            let err = Cli::try_parse_from(argv).expect_err("must fail");
            assert_eq!(missing_arg_hint(&err), Some(want), "{argv:?}");
        }
        // Other failures and other commands carry no missing-argument hint.
        let err = Cli::try_parse_from(["engram", "outline", "--bogus"]).expect_err("must fail");
        assert_eq!(missing_arg_hint(&err), None);
        let err = Cli::try_parse_from(["engram", "inspect"]).expect_err("must fail");
        assert_eq!(missing_arg_hint(&err), None);
    }

    #[test]
    fn inspect_fallback_triggers_only_on_the_memory_missing_error() {
        let memory = format_error_envelope(
            &DomainError::new(ErrorCode::NotFound, "memory not found in snapshot"),
            None,
        );
        assert!(is_memory_not_found(&memory));
        assert!(!is_ticket_not_found(&memory));
        let ticket = format_error_envelope(
            &DomainError::new(ErrorCode::NotFound, "ticket not found in snapshot"),
            None,
        );
        assert!(is_ticket_not_found(&ticket));
        assert!(!is_memory_not_found(&ticket));
        // Other not_found errors (unknown snapshot) never trigger the fallback or hint.
        let snapshot = format_error_envelope(
            &DomainError::new(ErrorCode::NotFound, "snapshot not found"),
            None,
        );
        assert!(!is_memory_not_found(&snapshot));
        assert!(!is_ticket_not_found(&snapshot));
    }

    #[test]
    fn with_hint_preserves_code_and_message_and_respects_budget() {
        let err = DomainError::new(ErrorCode::NotFound, "source file not found");
        let json = format_error_envelope(&err, None);
        let hinted = with_hint(json.clone(), NO_MEMORY_OR_TICKET_HINT, None);
        let body = parse_error_body(&hinted).expect("error body");
        assert_eq!(body.code, ErrorCode::NotFound);
        assert_eq!(body.message, "source file not found");
        assert_eq!(
            body.details.expect("details").hint.as_deref(),
            Some(NO_MEMORY_OR_TICKET_HINT)
        );
        // A budget too small for the hint drops details instead of overflowing.
        let tight = EffectiveBudget {
            tokens: 128,
            bytes: 128,
        };
        let dropped = with_hint(json.clone(), NO_MEMORY_OR_TICKET_HINT, Some(tight));
        assert!(!dropped.contains("hint"), "{dropped}");
        // Non-error JSON passes through untouched.
        assert_eq!(
            with_hint("{\"ok\":true}".to_owned(), "h", None),
            "{\"ok\":true}"
        );
    }

    #[test]
    fn outline_path_hint_only_decorates_path_failures() {
        let missing = format_error_envelope(
            &DomainError::new(ErrorCode::NotFound, "source file not found"),
            None,
        );
        let hinted = outline_path_hint(missing, None);
        assert!(hinted.contains(OUTLINE_PATH_HINT), "{hinted}");

        let unsupported = format_error_envelope(
            &DomainError::new(
                ErrorCode::InvalidInput,
                "unsupported source language extension for outline",
            ),
            None,
        );
        assert!(outline_path_hint(unsupported, None).contains(OUTLINE_PATH_HINT));

        let unrelated = format_error_envelope(
            &DomainError::new(ErrorCode::InvalidInput, "outline cursor is stale"),
            None,
        );
        assert_eq!(outline_path_hint(unrelated.clone(), None), unrelated);
    }

    #[test]
    fn argv_budget_reads_flags_last_wins_and_stops_at_double_dash() {
        let argv: Vec<OsString> = [
            "engram",
            "--budget-bytes",
            "512",
            "--max-tokens=256",
            "--budget-bytes",
            "768",
            "--",
            "--budget-bytes",
            "999",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        let budget = argv_budget(&argv);
        assert_eq!(budget.bytes, 768);
        assert_eq!(budget.tokens, 256);
    }

    #[test]
    fn argv_budget_defaults_on_missing_unreadable_or_below_floor() {
        for argv in [
            vec!["engram"],
            vec!["engram", "--budget-bytes", "bogus"],
            vec!["engram", "--budget-bytes", "100"],
            vec!["engram", "--budget-bytes"],
        ] {
            let argv: Vec<OsString> = argv.iter().map(OsString::from).collect();
            let budget = argv_budget(&argv);
            assert_eq!(budget.bytes, DEFAULT_OP_BYTES, "{argv:?}");
            assert_eq!(budget.tokens, DEFAULT_OP_TOKENS, "{argv:?}");
        }
    }

    #[test]
    fn fit_parse_message_shrinks_with_hint_then_drops_it_only_when_needed() {
        let message = "x".repeat(900);
        let budget = EffectiveBudget {
            tokens: 4096,
            bytes: 512,
        };
        let (fitted, hint) = fit_parse_message(&message, Some(BARE_RECALL_HINT), budget);
        assert_eq!(hint, Some(BARE_RECALL_HINT));
        assert!(fitted.ends_with('…'), "{fitted}");
        assert!(fits(measure_parse_envelope(&fitted, hint), budget));
        // A budget too small for skeleton+hint drops the hint but keeps cut clap text.
        let tiny = EffectiveBudget {
            tokens: 128,
            bytes: 150,
        };
        let (fitted, hint) = fit_parse_message(&message, Some(BARE_RECALL_HINT), tiny);
        assert_eq!(hint, None);
        assert!(fits(measure_parse_envelope(&fitted, None), tiny));
        // Token-bound budgets shrink the message too.
        let diverse = "lorem ipsum dolor sit amet ".repeat(60);
        let token_bound = EffectiveBudget {
            tokens: 128,
            bytes: 32768,
        };
        let (fitted, hint) = fit_parse_message(&diverse, None, token_bound);
        assert!(fits(measure_parse_envelope(&fitted, hint), token_bound));
        assert!(fitted.ends_with('…'));
    }

    #[test]
    fn ticket_retry_switches_only_the_kind() {
        let req = RequestV1 {
            v: WIRE_VERSION,
            op: OperationV1::Inspect(InspectArgs {
                snapshot: None,
                kind: InspectKind::Memory,
                id: "UPD-0".to_owned(),
                verify_evidence: false,
                view: InspectView::Default,
            }),
            budget: RequestBudget {
                tokens: None,
                bytes: None,
            },
        };
        let retry = ticket_retry(&req);
        let OperationV1::Inspect(args) = retry.op else {
            panic!("retry must stay an inspect op");
        };
        assert_eq!(args.kind, InspectKind::Ticket);
        assert_eq!(args.id, "UPD-0");
    }
}
