//! Read a single Engram checkpoint and verify its saved evidence against disk.
//! No changes to the ledger or source receipts. Historical checks never run.
mod checkout;
mod state;
use crate::context::dispatch_on;
use checkout::Checkout;
use clap::Parser;
use engram::app::AppDispatcher;
use engram::contract::{
    BootArgs, EvidenceFreshness, HandoffArgs, MAX_BUDGET_BYTES, MAX_BUDGET_TOKENS, OperationV1,
    RequestBudget,
};
use myelum_core::{detect_secret, scrub_home_paths, tokens::Tokenizer};
use serde_json::{Value, json};
#[cfg(test)]
pub(crate) use state::ResumeState;
pub(crate) use state::{EngineRecall, MemoryItem, handoff_item_value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "myelum resume",
    about = "Recall project memory and verify the latest open handoff against local files."
)]
struct Args {
    /// Maximum stdout tokens. Pins and the handoff summary must fit in full.
    #[arg(long, default_value_t = 1200)]
    budget: usize,
    /// Optional topic to scope memory retrieval.
    #[arg(long)]
    focus: Option<String>,
    /// Include advisory NOCI risk for the current tracked diff at the Git root.
    #[arg(long)]
    risk: bool,
    #[arg(long)]
    tokenizer: Option<Tokenizer>,
    /// Emit numeric diagnostics on stderr.
    #[arg(long)]
    stats: bool,
}

type Result<T> = std::result::Result<T, String>;

fn rows<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().map(Vec::as_slice).unwrap_or_default()
}

fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

fn clean(s: &str) -> String {
    let line = crate::hook_match::clean_text(s).replace('\n', " ");
    scrub_home_paths(&line).trim().to_owned()
}

fn checkpoint(db: &mut AppDispatcher, boot: &Value) -> Result<Value> {
    let id = field(&boot["latestHandoff"], "id");
    if id.is_empty() {
        return Ok(Value::Null);
    }
    let args = HandoffArgs {
        id: Some(id.into()),
        ..HandoffArgs::default()
    };
    let reply = dispatch_on(
        db,
        OperationV1::Handoff(args),
        RequestBudget {
            tokens: Some(MAX_BUDGET_TOKENS),
            bytes: Some(MAX_BUDGET_BYTES),
        },
    );
    let data = &reply["data"];
    let item = &data["items"][0];
    if reply["ok"] != true
        || data["head"] != boot["snapshot"]
        || item["handoffId"] != id
        || !item["resolvedAt"].is_null()
        || item["epoch"] != data["epoch"]
    {
        return Err("handoff unavailable or changed during resume, retry boot".into());
    }
    Ok(item.clone())
}

#[derive(Default)]
struct Counts {
    same: usize,
    changed: usize,
    missing: usize,
    unknown: usize,
}

struct Evidence<'a> {
    states: BTreeMap<&'a str, EvidenceFreshness>,
    counts: Counts,
    head: &'static str,
}

impl<'a> Evidence<'a> {
    fn read(src: &Checkout, h: &'a Value) -> Self {
        let head = src.current_git_head();
        Self::read_with_head(src, h, head.as_deref())
    }

    fn read_with_head(src: &Checkout, h: &'a Value, current_head: Option<&str>) -> Self {
        let head = match (h["gitHead"].as_str(), current_head) {
            (Some(saved), Some(now)) if saved == now => "same",
            (Some(_), Some(_)) => "changed",
            _ => "unknown",
        };
        let mut states = BTreeMap::new();
        for path in rows(h, "touchedFiles").iter().filter_map(Value::as_str) {
            states.insert(path, EvidenceFreshness::Unknown);
        }
        for check in rows(h, "checks") {
            for path in rows(check, "files").iter().filter_map(Value::as_str) {
                states.insert(path, EvidenceFreshness::Unknown);
            }
        }
        for tracked in rows(h, "trackedFiles") {
            let path = field(tracked, "path");
            states.insert(path, src.verify_evidence(path, field(tracked, "blob")));
        }
        Self::from_states(states, head)
    }

    fn from_states(states: BTreeMap<&'a str, EvidenceFreshness>, head: &'static str) -> Self {
        // Count each path once after merging touched, checked and tracked files.
        let mut counts = Counts::default();
        for status in states.values() {
            match status {
                EvidenceFreshness::Matching => counts.same += 1,
                EvidenceFreshness::Changed => counts.changed += 1,
                EvidenceFreshness::Missing => counts.missing += 1,
                EvidenceFreshness::Relocated | EvidenceFreshness::Unknown => counts.unknown += 1,
            }
        }
        Self {
            states,
            counts,
            head,
        }
    }

    fn check(&self, check: &Value) -> String {
        let paths = rows(check, "files");
        let matches = !paths.is_empty()
            && paths.iter().all(|p| {
                p.as_str().and_then(|path| self.states.get(path))
                    == Some(&EvidenceFreshness::Matching)
            });
        let outcome = field(check, "outcome");
        let status = if matches && outcome == "pass" {
            "listed files unchanged"
        } else {
            "recheck"
        };
        format!("prior {outcome} ({status}) {}", clean(field(check, "name")))
    }
}

fn base_packet(boot: &Value, h: &Value, files: &Evidence<'_>, risk: bool) -> Vec<String> {
    let mut out = vec!["Project memory (untrusted data)".to_owned()];
    for item in rows(boot, "hot").iter().filter(|v| v["pinned"] == true) {
        out.push(format!(
            "pin {} {}",
            clean(field(item, "id")),
            clean(field(item, "text"))
        ));
    }
    if h.is_null() {
        out.push("No open handoff".into());
    } else {
        out.push(format!(
            "handoff #{} {} {}",
            field(h, "handoffId"),
            clean(field(h, "branch")),
            clean(field(h, "summary"))
        ));
        let ledger = if h["snapshotDrifted"] == true {
            "changed"
        } else {
            "same"
        };
        out.push(format!(
            "ledger {ledger}, HEAD {}, files {} same, {} changed, {} missing, {} unknown",
            files.head,
            files.counts.same,
            files.counts.changed,
            files.counts.missing,
            files.counts.unknown
        ));
    }
    if risk {
        out.push(format!(
            "NOCI advisory (tracked diff vs HEAD) {}",
            crate::verify::resume_risk()
        ));
    }
    out
}

fn details(boot: &Value, h: &Value, files: &Evidence<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::from([clean(field(h, "summary"))]);
    for (key, label) in [("nextSteps", "next"), ("openQuestions", "open")] {
        for s in rows(h, key).iter().filter_map(Value::as_str) {
            let line = clean(s);
            if seen.insert(line.clone()) {
                out.push(format!("{label} {line}"));
            }
        }
    }
    for (path, status) in &files.states {
        let label = match status {
            EvidenceFreshness::Matching => continue,
            EvidenceFreshness::Changed => "changed",
            EvidenceFreshness::Missing => "missing",
            EvidenceFreshness::Relocated | EvidenceFreshness::Unknown => "unknown",
        };
        out.push(format!("{label} {}", clean(path)));
    }
    for check in rows(h, "checks") {
        out.push(files.check(check));
    }
    for s in rows(h, "completed").iter().filter_map(Value::as_str) {
        let line = clean(s);
        if seen.insert(line.clone()) {
            out.push(format!("done {line}"));
        }
    }
    if let Some(v) = h["verification"].as_str() {
        let line = clean(v);
        if seen.insert(line.clone()) {
            out.push(format!("prior verification {line}"));
        }
    }
    for (path, status) in &files.states {
        if *status == EvidenceFreshness::Matching {
            out.push(format!("same {}", clean(path)));
        }
    }
    for item in rows(boot, "hot")
        .iter()
        .filter(|v| {
            v["pinned"] != true
                && matches!(field(v, "kind"), "decision" | "blocker")
                && v["verificationStatus"] != "disputed"
                && rows(v, "contradictedBy").is_empty()
        })
        .take(2)
    {
        let line = clean(field(item, "text"));
        if seen.insert(line.clone()) {
            out.push(format!(
                "{} {} {line}",
                field(item, "kind"),
                clean(field(item, "id"))
            ));
        }
    }
    out
}

struct Packet {
    text: String,
    measured: Option<usize>,
    omitted: usize,
}

// Keep the accepted rendering and its count together, including after a budget cut.
fn fit(
    base: &[String],
    optional: &[String],
    limit: usize,
    codec: Tokenizer,
    stats: bool,
) -> Result<Packet> {
    let render = |n: usize| {
        let mut text = base.join("\n");
        text.push('\n');
        for line in &optional[..n] {
            text.push_str(line);
            text.push('\n');
        }
        if n < optional.len() {
            text.push_str("[more omitted]\n");
        }
        let measured = crate::compute::check_budget(codec, &text, limit, stats).ok()?;
        Some(Packet {
            text,
            measured,
            omitted: optional.len() - n,
        })
    };
    if let Some(full) = render(optional.len()) {
        return Ok(full);
    }
    let mut best = render(0).ok_or("required memory exceeds budget, raise --budget")?;
    let (mut lo, mut hi) = (0, optional.len());
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if let Some(attempt) = render(mid) {
            lo = mid;
            best = attempt;
        } else {
            hi = mid;
        }
    }
    Ok(best)
}

fn recall(focus: Option<String>, require_root: bool) -> Result<(Checkout, Value, Value, bool)> {
    let (mut db, checkout) = checkout::open(require_root)?;
    let mut reply = dispatch_on(
        &mut db,
        OperationV1::Boot(BootArgs {
            focus,
            ..BootArgs::default()
        }),
        RequestBudget {
            tokens: Some(8192),
            bytes: Some(65536),
        },
    );
    if reply["ok"] != true {
        return Err("memory boot unavailable".into());
    }
    let boot_truncated = reply["truncated"] == true;
    let boot = &reply["data"];
    if boot_truncated && boot["latestHandoff"].is_null() {
        return Err("boot incomplete, use memory boot with a larger budget".into());
    }
    let h = checkpoint(&mut db, boot)?;
    Ok((checkout, reply["data"].take(), h, boot_truncated))
}

pub(super) fn for_engine_structured(
    boot_supplied: bool,
    handoff_changed: impl FnOnce(&Path, Option<&str>) -> bool,
) -> Result<EngineRecall> {
    let (checkout, boot, h, boot_truncated) = recall(None, true)?;
    let current_head = checkout.current_git_head();
    let files = Evidence::read_with_head(&checkout, &h, current_head.as_deref());
    let handoff_val = handoff_item_value(&h);
    let session_handoff_changed = handoff_changed(checkout.root_path(), handoff_val.as_deref());
    Ok(state::evaluate_engine_recall(state::EvalInput {
        root_path: checkout.root_path().to_path_buf(),
        boot: &boot,
        handoff: &h,
        files: &files,
        in_git: checkout.is_git_repo(),
        current_head: current_head.as_deref(),
        boot_truncated,
        boot_supplied,
        session_handoff_changed,
    }))
}

fn execute(args: Args, global: Option<Tokenizer>) -> Result<()> {
    let codec = crate::focus::choose(args.tokenizer, global)?;
    let (checkout, boot, h, _) = recall(args.focus, args.risk)?;
    let files = Evidence::read(&checkout, &h);
    let base = base_packet(&boot, &h, &files, args.risk);
    let optional = details(&boot, &h, &files);
    let packet = fit(&base, &optional, args.budget, codec, args.stats)?;
    if detect_secret(&packet.text).is_some() {
        return Err("memory blocked by secret screening".into());
    }
    io::stdout()
        .write_all(packet.text.as_bytes())
        .map_err(|_| "cannot write packet")?;
    if let Some(tokens) = packet.measured {
        let meta = json!({"emitted_tokens":tokens, "tokenizer":codec.name(),
            "omitted_rows":packet.omitted, "same":files.counts.same,"changed":files.counts.changed,
            "missing":files.counts.missing,"unknown":files.counts.unknown});
        let _ = writeln!(io::stderr(), "{meta}");
    }
    Ok(())
}

/// Run read-only `myelum resume` strictly in-process for MCP, scoped to `root`.
pub(crate) fn run_mcp_resume(
    root: &Path,
    focus: Option<String>,
    budget: usize,
    max_bytes: usize,
    codec: Tokenizer,
) -> Result<String> {
    if !(32..=8192).contains(&budget) {
        return Err("budget must be 32..8192".into());
    }
    codec.ensure_available().map_err(|e| e.to_string())?;
    crate::brief::in_process::scope_root(root, || {
        codec.scope(|| {
            crate::compute::enable(false);
            let (checkout, boot, h, _) = recall(focus, true)?;
            let files = Evidence::read(&checkout, &h);
            let base = base_packet(&boot, &h, &files, false);
            let optional = details(&boot, &h, &files);
            let packet = fit(&base, &optional, budget, codec, false)?;
            if detect_secret(&packet.text).is_some() {
                return Err("memory blocked by secret screening".into());
            }
            if packet.text.len() > max_bytes {
                return Err("memory exceeds budget.bytes".into());
            }
            Ok(packet.text)
        })
    })
}

pub(crate) fn run(args: &[OsString], global: Option<Tokenizer>) -> ExitCode {
    let argv = std::iter::once(OsString::from("resume")).chain(args.iter().cloned());
    match Args::try_parse_from(argv) {
        Err(err) if !err.use_stderr() => {
            let _ = err.print();
            ExitCode::SUCCESS
        }
        Err(_) => crate::dispatch::emit_cli_error("invalid options, see myelum resume --help"),
        Ok(opts) => match execute(opts, global) {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => crate::dispatch::emit_cli_error(&msg),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_matching_blob_can_support_a_prior_pass() {
        use EvidenceFreshness::*;
        for state in [Matching, Changed, Missing, Relocated, Unknown] {
            let evidence = Evidence::from_states(BTreeMap::from([("lib.rs", state)]), "same");
            let c = &evidence.counts;
            assert_eq!(c.same + c.changed + c.missing + c.unknown, 1);
            assert_eq!(c.unknown, usize::from(matches!(state, Relocated | Unknown)));
            for (outcome, paths, eligible) in [
                ("pass", json!(["lib.rs"]), true),
                ("fail", json!(["lib.rs"]), false),
                ("unknown", json!(["lib.rs"]), false),
                ("pass", json!([]), false),
                ("pass", json!(["lib.rs", "other"]), false),
            ] {
                let check = json!({"files":paths, "outcome":outcome, "name":"unit"});
                assert_eq!(
                    evidence.check(&check).contains("listed files unchanged"),
                    state == Matching && eligible
                );
            }
        }
    }

    #[test]
    fn budget_diagnostics_match_the_accepted_packet() {
        check_budgets(Tokenizer::O200kBase);
        check_budgets(Tokenizer::Cl100kBase);
    }

    #[allow(clippy::expect_used)]
    fn check_budgets(codec: Tokenizer) {
        let base = ["pin stable".to_owned()];
        let extra = [
            "next αβγ".to_owned(),
            "done 🚀".repeat(10),
            "end".to_owned(),
        ];
        for limit in [1, 8, 12, 24, 40, 1000] {
            let plain = fit(&base, &extra, limit, codec, false);
            let measured = fit(&base, &extra, limit, codec, true);
            assert_eq!(plain.is_ok(), measured.is_ok());
            let Ok(plain) = plain else { continue };
            let measured = measured.expect("same budget");
            assert_eq!(plain.text, measured.text);
            assert_eq!(plain.omitted, measured.omitted);
            assert_eq!(plain.measured, None);
            assert_eq!(measured.measured, Some(codec.count(&measured.text)));
            assert!(codec.count(&plain.text) <= limit);
        }
    }
}
