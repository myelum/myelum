//! CLI shorthand `engram remember`: validates inputs, resolves live evidence (line ranges or an
//! `--anchor` span) and HEAD, and dispatches one atomic `commit`: a put, or an `--outcome`.

use std::env::VarError;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use uuid::Uuid;

use crate::app::{AppDispatcher, Capabilities, DispatchResult, SystemClock};
use crate::contract::{
    ChangeOp, CommitArgs, DomainError, ErrorCode, EvidenceRef, MemoryKind, MemoryOutcome,
    OperationV1, Predicate, PredicateKind, RequestBudget, RequestV1, VerificationStatus,
    WIRE_VERSION, limits, resolve_budget, validate_logical_id, validate_relative_path,
    validate_request, validate_text,
};
use crate::transport::cli_args::CliRememberArgs;
use crate::transport::cli_hints::with_hint;
use crate::transport::cli_ops::{
    emit_domain_error, new_uuid_v4, read_bounded_memory_text_file, resolve_bound_paths,
    write_stdout,
};

/// One `evidence` pointer plus the seven `extraEvidence` slots of `memory.put`.
const MAX_EVIDENCE_POINTERS: usize = 8;

/// CLI shorthand `engram unpin --id <ID>`: builds one atomic `commit` with `memory.pin`
/// (`pinned: false`) against live HEAD and auto-generated UUIDv4 `requestId` (v1.6.2).
pub(super) fn cmd_unpin(
    root_arg: Option<&Path>,
    budget: RequestBudget,
    id: String,
    message: Option<String>,
    expect_head: Option<String>,
    request_id: Option<String>,
) -> ExitCode {
    match run_unpin(root_arg, budget, id, message, expect_head, request_id) {
        Ok(res) => {
            if write_stdout(&res.json_with_lf).is_err() {
                return ExitCode::from(ErrorCode::IoError.exit_code());
            }
            ExitCode::from(res.exit_code)
        }
        Err(err) => emit_domain_error(&err),
    }
}

fn run_unpin(
    root_arg: Option<&Path>,
    budget: RequestBudget,
    id: String,
    message: Option<String>,
    expect_head: Option<String>,
    request_id: Option<String>,
) -> Result<DispatchResult, DomainError> {
    validate_logical_id(&id, "memory.id")?;
    let paths = resolve_bound_paths(root_arg)?;
    let mut dispatcher = AppDispatcher::open(paths, Capabilities::full(), Arc::new(SystemClock))?;
    let pin_hint = format!("pins need the owner: ask the owner to run engram admin pin {id} --off");
    let header = CommitHeader {
        expect_head,
        request_id,
        message: message.unwrap_or_else(|| format!("unpin {id}")),
    };
    let change = ChangeOp::MemoryPin { id, pinned: false };
    let req = commit_request(&dispatcher, header, change, budget)?;
    Ok(dispatch_put(&mut dispatcher, req, Some(&pin_hint)))
}

/// CLI shorthand `engram remember`: validates inputs, resolves live evidence blobs and HEAD when
/// omitted, and dispatches a standard atomic `commit` request.
pub(super) fn cmd_remember(
    root_arg: Option<&Path>,
    budget: RequestBudget,
    args: CliRememberArgs,
) -> ExitCode {
    match run_remember(root_arg, budget, args) {
        Ok(res) => {
            if write_stdout(&res.json_with_lf).is_err() {
                return ExitCode::from(ErrorCode::IoError.exit_code());
            }
            ExitCode::from(res.exit_code)
        }
        Err(err) => emit_domain_error(&err),
    }
}

fn run_remember(
    root_arg: Option<&Path>,
    budget: RequestBudget,
    args: CliRememberArgs,
) -> Result<DispatchResult, DomainError> {
    match args.outcome {
        Some(outcome) => run_outcome(root_arg, budget, args, outcome),
        None => run_put(root_arg, budget, args),
    }
}

/// `--outcome`: commits one `memory.outcome` on the memory named by `--id`.
fn run_outcome(
    root_arg: Option<&Path>,
    budget: RequestBudget,
    args: CliRememberArgs,
    outcome: MemoryOutcome,
) -> Result<DispatchResult, DomainError> {
    let id = required(args.id, "--id")?;
    let paths = resolve_bound_paths(root_arg)?;
    let mut dispatcher = AppDispatcher::open(paths, Capabilities::full(), Arc::new(SystemClock))?;
    let default_message = || format!("remember {id}: outcome {}", outcome.as_str());
    let header = CommitHeader {
        expect_head: args.expect_head,
        request_id: args.request_id,
        message: args.message.unwrap_or_else(default_message),
    };
    let change = ChangeOp::MemoryOutcomeOp { id, outcome };
    let req = commit_request(&dispatcher, header, change, budget)?;
    Ok(dispatcher.dispatch(req))
}

/// Without `--outcome`: commits one `memory.put`.
fn run_put(
    root_arg: Option<&Path>,
    budget: RequestBudget,
    args: CliRememberArgs,
) -> Result<DispatchResult, DomainError> {
    let kind: MemoryKind = required(args.kind, "--kind")?.into();
    let title = required(args.title, "--title")?;
    let body = match args.text_file {
        Some(path) => read_bounded_memory_text_file(&path)?,
        None => args.text.unwrap_or_default(),
    };
    validate_text(&title, "remember.title", limits::TITLE, false, true)?;
    validate_text(&body, "memory.text", limits::MEMORY_TEXT, true, true)?;
    let clean_tags = parse_remember_tags(&args.tags)?;
    let parsed_ev = parse_all_evidence_specs(&args.evidence)?;
    let anchor = args.anchor.as_deref().map(parse_anchor_spec).transpose()?;
    let predicate = args.predicate.as_deref().map(parse_predicate_spec);
    let predicate = predicate.transpose()?;
    let session = session_label(args.session)?;
    let id = match args.id {
        Some(explicit) => {
            validate_logical_id(&explicit, "memory.id")?;
            explicit
        }
        None => generate_memory_id(kind),
    };

    let paths = resolve_bound_paths(root_arg)?;
    let mut dispatcher = AppDispatcher::open(paths, Capabilities::full(), Arc::new(SystemClock))?;
    let (primary_evidence, extra_evidence, verification_status) =
        resolve_put_evidence(&dispatcher, anchor, &parsed_ev)?;
    // The refused put wrote nothing, so the owner can pin only after an unpinned rerun.
    let pin_hint = args.pin.then(|| {
        format!(
            "pins need the owner: rerun without --pin, then the owner runs engram admin pin {id}"
        )
    });
    let default_message = || format!("remember {id}: {title}");
    let header = CommitHeader {
        expect_head: args.expect_head,
        request_id: args.request_id,
        message: args.message.unwrap_or_else(default_message),
    };
    let change = ChangeOp::MemoryPut {
        id,
        kind,
        text: format_remember_text(&title, &body, &clean_tags),
        pinned: args.pin,
        story: args.story,
        origin: "agent".to_owned(),
        verification_status,
        evidence: primary_evidence,
        supersedes: Vec::new(),
        contradicts: Vec::new(),
        scope_paths: args.scope,
        title: Some(title),
        extra_evidence,
        draft: false,
        expires_at: None,
        session,
        predicate,
    };
    let req = commit_request(&dispatcher, header, change, budget)?;
    Ok(dispatch_put(&mut dispatcher, req, pin_hint.as_deref()))
}

/// The commit fields every `remember` form takes from its flags.
struct CommitHeader {
    expect_head: Option<String>,
    request_id: Option<String>,
    message: String,
}

/// Wraps one change in a validated `commit`, defaulting `expectHead` to live HEAD and
/// `requestId` to a fresh UUIDv4.
fn commit_request(
    dispatcher: &AppDispatcher,
    header: CommitHeader,
    change: ChangeOp,
    budget: RequestBudget,
) -> Result<RequestV1, DomainError> {
    let expect_head = match header.expect_head {
        Some(h) => h,
        None => dispatcher.head_hash()?,
    };
    validate_request(RequestV1 {
        v: WIRE_VERSION,
        op: OperationV1::Commit(CommitArgs {
            expect_head,
            request_id: header.request_id.unwrap_or_else(new_uuid_v4),
            message: header.message,
            actor: None,
            changes: vec![change],
            release_claim: None,
            dry_run: false,
        }),
        budget,
    })
}

/// Dispatches a put; a `pinPolicy=owner` refusal of `--pin` also names the owner command.
fn dispatch_put(
    dispatcher: &mut AppDispatcher,
    req: RequestV1,
    pin_hint: Option<&str>,
) -> DispatchResult {
    let profile = req.op.budget_profile();
    let hint_budget = resolve_budget(req.budget.tokens, req.budget.bytes, profile).ok();
    let mut res = dispatcher.dispatch(req);
    if let Some(hint) = pin_hint
        && is_pin_policy_refusal(&res.json_with_lf)
    {
        res.json_with_lf = with_hint(res.json_with_lf, hint, hint_budget);
    }
    res
}

/// True for the pin-policy refusal only; other `permission_denied` causes get no pin hint.
fn is_pin_policy_refusal(json: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(json).is_ok_and(|envelope| {
        envelope["error"]["message"]
            .as_str()
            .is_some_and(|message| message.starts_with("pinPolicy=owner:"))
    })
}

/// Unwraps a flag clap already requires, without a panic path.
fn required<T>(value: Option<T>, flag: &str) -> Result<T, DomainError> {
    value.ok_or_else(|| {
        DomainError::new(
            ErrorCode::InvalidInput,
            format!("remember {flag} is required"),
        )
    })
}

/// `--session`, else a non-empty `ENGRAM_SESSION`. A bad value reaches validation and fails the
/// write, so the session write cap is never skipped in silence.
fn session_label(flag: Option<String>) -> Result<Option<String>, DomainError> {
    if flag.is_some() {
        return Ok(flag);
    }
    match std::env::var("ENGRAM_SESSION") {
        Ok(value) => Ok((!value.is_empty()).then_some(value)),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(DomainError::new(
            ErrorCode::InvalidInput,
            "ENGRAM_SESSION must be valid UTF-8",
        )),
    }
}

/// `--anchor` parts: path, symbol and the optional `@LINE`.
type AnchorSpec<'a> = (&'a str, &'a str, Option<u32>);

/// Splits `--anchor PATH#SYMBOL[@LINE]`; `span_for` validates the path and symbol.
fn parse_anchor_spec(raw: &str) -> Result<AnchorSpec<'_>, DomainError> {
    let Some((path, rest)) = raw.split_once('#') else {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "anchor must use PATH#SYMBOL[@LINE] format",
        ));
    };
    match rest.rsplit_once('@') {
        Some((symbol, line)) => Ok((path, symbol, Some(parse_positive_line_number(line)?))),
        None => Ok((path, rest, None)),
    }
}

/// Splits `--predicate TYPE:PATH[#SYMBOL]`, or `literal_absent:PATH=LITERAL`, into an inert
/// predicate; request validation applies the per-type field rules.
fn parse_predicate_spec(raw: &str) -> Result<Predicate, DomainError> {
    let malformed = || {
        DomainError::new(
            ErrorCode::InvalidInput,
            "predicate must use TYPE:PATH[#SYMBOL] or literal_absent:PATH=LITERAL",
        )
    };
    let (kind, target) = raw.split_once(':').ok_or_else(malformed)?;
    let kind = PredicateKind::parse_str(kind)?;
    let (path, symbol, literal) = if kind == PredicateKind::LiteralAbsent {
        let (path, literal) = target.split_once('=').ok_or_else(malformed)?;
        (path, None, Some(literal))
    } else {
        match target.split_once('#') {
            Some((path, symbol)) => (path, Some(symbol), None),
            None => (target, None, None),
        }
    };
    Ok(Predicate {
        kind,
        path: path.to_owned(),
        symbol: symbol.map(str::to_owned),
        literal: literal.map(str::to_owned),
    })
}

/// Resolves the live pointers: an `--anchor` span leads, and every `--evidence` spec follows it.
fn resolve_put_evidence(
    dispatcher: &AppDispatcher,
    anchor: Option<AnchorSpec<'_>>,
    specs: &[(String, u32, u32)],
) -> Result<(Option<EvidenceRef>, Vec<EvidenceRef>, VerificationStatus), DomainError> {
    let (primary, mut extras, status) = resolve_remember_evidence(dispatcher, specs)?;
    let Some((path, symbol, line)) = anchor else {
        return Ok((primary, extras, status));
    };
    let anchored = dispatcher.resolve_anchor(path, symbol, line)?;
    extras.splice(0..0, primary);
    Ok((Some(anchored), extras, VerificationStatus::Verified))
}

fn generate_memory_id(kind: MemoryKind) -> String {
    let prefix = match kind {
        MemoryKind::Finding => "F",
        MemoryKind::Decision => "DEC",
        MemoryKind::Invariant => "INV",
        MemoryKind::Blocker => "BLK",
        MemoryKind::File => "FILE",
        MemoryKind::DeadEnd => "DE",
    };
    let raw = Uuid::new_v4().simple().to_string();
    format!("{prefix}-{}", &raw[..8])
}

fn parse_remember_tags(raw_tags: &[String]) -> Result<Vec<String>, DomainError> {
    let mut clean = Vec::with_capacity(raw_tags.len());
    for raw in raw_tags {
        let tag = raw.trim();
        if tag.is_empty() {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "remember --tags entries must be non-empty",
            ));
        }
        validate_text(tag, "remember.tags", limits::SHORT_LABEL, false, true)?;
        clean.push(tag.to_owned());
    }
    Ok(clean)
}

fn parse_all_evidence_specs(raw_specs: &[String]) -> Result<Vec<(String, u32, u32)>, DomainError> {
    if raw_specs.len() > MAX_EVIDENCE_POINTERS {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("at most {MAX_EVIDENCE_POINTERS} --evidence pointers"),
        ));
    }
    let mut parsed = Vec::with_capacity(raw_specs.len());
    for raw in raw_specs {
        parsed.push(parse_evidence_spec(raw)?);
    }
    Ok(parsed)
}

fn parse_evidence_spec(raw: &str) -> Result<(String, u32, u32), DomainError> {
    let Some((path, span)) = raw.rsplit_once(':') else {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "evidence must use PATH:START-END format",
        ));
    };
    validate_relative_path(path, "evidence.path")?;
    let Some((start_s, end_s)) = span.split_once('-') else {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "evidence line range must use START-END format",
        ));
    };
    let start = parse_positive_line_number(start_s)?;
    let end = parse_positive_line_number(end_s)?;
    if end < start {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "evidence line range must satisfy start <= end",
        ));
    }
    Ok((path.to_owned(), start, end))
}

fn parse_positive_line_number(raw: &str) -> Result<u32, DomainError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "evidence line numbers must be positive base-10 integers",
        ));
    }
    let val: u32 = raw.parse().map_err(|_| {
        DomainError::new(ErrorCode::InvalidInput, "evidence line number out of range")
    })?;
    if val == 0 {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "evidence line numbers must be >= 1",
        ));
    }
    Ok(val)
}

/// Resolves every spec against live bytes: the first becomes `evidence`, the rest
/// `extraEvidence`, each carrying its line span.
fn resolve_remember_evidence(
    dispatcher: &AppDispatcher,
    specs: &[(String, u32, u32)],
) -> Result<(Option<EvidenceRef>, Vec<EvidenceRef>, VerificationStatus), DomainError> {
    let mut primary = None;
    let mut extras = Vec::new();
    for (path, start, end) in specs {
        let mut ev = dispatcher.source().resolve_evidence(path, *start, *end)?;
        ev.first_line = Some(*start);
        ev.last_line = Some(*end);
        if primary.is_none() {
            primary = Some(ev);
        } else {
            extras.push(ev);
        }
    }
    let status = if primary.is_some() {
        VerificationStatus::Verified
    } else {
        VerificationStatus::Unverified
    };
    Ok((primary, extras, status))
}

fn format_remember_text(title: &str, body: &str, tags: &[String]) -> String {
    let mut out = format!("{title}\n{body}");
    if !tags.is_empty() {
        out.push_str("\n[tags: ");
        out.push_str(&tags.join(", "));
        out.push(']');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::parse_evidence_spec;
    use crate::contract::ErrorCode;

    #[test]
    fn parse_evidence_spec_parses_valid_path_and_range() {
        let (path, start, end) = parse_evidence_spec("src/lib.rs:12-34").unwrap();
        assert_eq!(path, "src/lib.rs");
        assert_eq!(start, 12);
        assert_eq!(end, 34);
    }

    #[test]
    fn parse_evidence_spec_uses_last_colon_for_span_split() {
        let err = parse_evidence_spec("docs/notes:v2.md:12-34").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(
            err.message.contains("evidence.path"),
            "expected path validation error, got: {}",
            err.message
        );
    }

    #[test]
    fn parse_evidence_spec_rejects_inverted_range() {
        let err = parse_evidence_spec("src/lib.rs:20-10").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
    }
}
