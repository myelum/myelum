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

struct Evidence<'a> {
    states: BTreeMap<&'a str, &'static str>,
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
            states.insert(path, "unknown");
        }
        for check in rows(h, "checks") {
            for path in rows(check, "files").iter().filter_map(Value::as_str) {
                states.insert(path, "unknown");
            }
        }
        for tracked in rows(h, "trackedFiles") {
            let path = field(tracked, "path");
            let state = match src.verify_evidence(path, field(tracked, "blob")) {
                EvidenceFreshness::Matching => "same",
                EvidenceFreshness::Changed => "changed",
                EvidenceFreshness::Missing => "missing",
                _ => "unknown",
            };
            states.insert(path, state);
        }
        Self { states, head }
    }

    fn count(&self, state: &str) -> usize {
        self.states.values().filter(|s| **s == state).count()
    }

    fn check(&self, check: &Value) -> String {
        let paths = rows(check, "files");
        let matches = !paths.is_empty()
            && paths
                .iter()
                .all(|p| p.as_str().and_then(|path| self.states.get(path)) == Some(&"same"));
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
            files.count("same"),
            files.count("changed"),
            files.count("missing"),
            files.count("unknown")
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
        if *status != "same" {
            out.push(format!("{status} {}", clean(path)));
        }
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
        if *status == "same" {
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

// Keep complete rows. Binary search a prefix to bound re-tokenization work.
fn fit(
    base: &[String],
    optional: &[String],
    limit: usize,
    codec: Tokenizer,
) -> Result<(String, usize)> {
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
        text
    };
    let fits = |s: &str| s.len() <= limit || crate::compute::count(codec, s) <= limit;
    let full = render(optional.len());
    if fits(&full) {
        return Ok((full, 0));
    }
    let mut best = render(0);
    if !fits(&best) {
        return Err("required memory exceeds budget, raise --budget".into());
    }
    let (mut lo, mut hi) = (0, optional.len());
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        let attempt = render(mid);
        if fits(&attempt) {
            lo = mid;
            best = attempt;
        } else {
            hi = mid;
        }
    }
    Ok((best, optional.len() - lo))
}

fn execute(args: Args, global: Option<Tokenizer>) -> Result<()> {
    let codec = crate::focus::choose(args.tokenizer, global)?;
    let root = std::env::current_dir().map_err(|_| "working directory unavailable")?;
    if args.risk
        && !engram::transport::cli_ops::resolve_bound_paths(Some(&root))
            .is_ok_and(|paths| paths.root_path == root)
    {
        return Err("run resume --risk at the registered project root".into());
    }
    let mut db =
        open_gated_ro_dispatcher(Some(&root)).map_err(|_| "registered memory unavailable")?;
    let reply = dispatch_on(
        &mut db,
        OperationV1::Boot(BootArgs {
            focus: args.focus,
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
    let files = Evidence::read(&db, &h);
    let base = base_packet(boot, &h, &files, args.risk);
    let optional = details(boot, &h, &files);
    let (packet, omitted) = fit(&base, &optional, args.budget, codec)?;
    if detect_secret(&packet).is_some() {
        return Err("memory blocked by secret screening".into());
    }
    io::stdout()
        .write_all(packet.as_bytes())
        .map_err(|_| "cannot write packet")?;
    if args.stats {
        let meta = json!({"emitted_tokens":crate::compute::count(codec,&packet), "tokenizer":codec.name(),
            "omitted_rows":omitted, "same":files.count("same"),"changed":files.count("changed"),
            "missing":files.count("missing"),"unknown":files.count("unknown")});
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
