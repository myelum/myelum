//! Read a single Engram checkpoint and verify its saved evidence against disk.
//! No changes to the ledger or source receipts. Historical checks never run.
use crate::context::{dispatch_on, open_gated_ro_dispatcher};
use clap::Parser;
use engram::app::AppDispatcher;
use engram::contract::{
    BootArgs, EvidenceFreshness, HandoffArgs, MAX_BUDGET_BYTES, MAX_BUDGET_TOKENS, OperationV1,
    RequestBudget,
};
use myelum_core::{detect_secret, scrub_home_paths, tokens::Tokenizer};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, Write};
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
    fn read(db: &AppDispatcher, h: &'a Value) -> Self {
        let src = db.source();
        let head = match (h["gitHead"].as_str(), src.current_git_head()) {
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

fn recall(focus: Option<String>, require_root: bool) -> Result<(AppDispatcher, Value, Value)> {
    let root = std::env::current_dir().map_err(|_| "working directory unavailable")?;
    if require_root
        && !engram::transport::cli_ops::resolve_bound_paths(Some(&root))
            .is_ok_and(|paths| paths.root_path == root)
    {
        return Err("run resume --risk at the registered project root".into());
    }
    let mut db =
        open_gated_ro_dispatcher(Some(&root)).map_err(|_| "registered memory unavailable")?;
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
    let boot = &reply["data"];
    if reply["truncated"] == true && boot["latestHandoff"].is_null() {
        return Err("boot incomplete, use memory boot with a larger budget".into());
    }
    let h = checkpoint(&mut db, boot)?;
    Ok((db, reply["data"].take(), h))
}

pub(super) fn for_engine(
    codec: Tokenizer,
    limit: usize,
    boot_supplied: bool,
) -> Result<(String, BTreeSet<String>)> {
    let (db, boot, h) = recall(None, true)?;
    let files = Evidence::read(&db, &h);
    let drift = files
        .states
        .iter()
        .filter(|(_, v)| **v == EvidenceFreshness::Changed)
        .map(|(p, _)| (*p).to_owned())
        .collect();
    let mut base = base_packet(&boot, &h, &files, false);
    let mut optional = details(&boot, &h, &files);
    if boot_supplied {
        base.retain(|s| s.starts_with("ledger "));
        optional.retain(|s| {
            !["next ", "decision ", "blocker "]
                .iter()
                .any(|p| s.starts_with(p))
        });
    }
    let empty =
        h.is_null() && !base.iter().any(|row| row.starts_with("pin ")) && optional.is_empty();
    let text = if empty {
        String::new()
    } else {
        fit(&base, &optional, limit, codec, false)
            .map(|p| p.text)
            .unwrap_or_else(|_| {
                "Memory exceeds allocation. Use myelum resume with a larger budget.\n".into()
            })
    };
    Ok((text, drift))
}

fn execute(args: Args, global: Option<Tokenizer>) -> Result<()> {
    let codec = crate::focus::choose(args.tokenizer, global)?;
    let (db, boot, h) = recall(args.focus, args.risk)?;
    let files = Evidence::read(&db, &h);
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
