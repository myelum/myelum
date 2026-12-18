//! Prepare a bounded task-specific first read from local files, without an inference call.
mod adaptive;
pub(crate) mod in_process;
use crate::brief_policy::{self, Policy};
use crate::brief_rank::{self, Hit, Query};
use crate::predict::gaps;
use crate::{engine::Engine, gather_cache::Ledger};
use adaptive::{CacheWindow, bundle};
use clap::Parser;
use engram::source::{
    discovery::enumerate_eligible_files,
    git::inspect_git_worktree,
    paths::{RootHandle, read_confined_file},
};
pub(crate) use in_process::{
    BriefRequest, active_cwd, run_boot_supplied_drift_only, run_in_process,
};
use myelum_core::tokens::Tokenizer;
use serde_json::json;
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    ffi::OsString,
    fmt::Write as _,
    io::{self, Write},
    process::ExitCode,
};

#[derive(Parser)]
#[command(
    name = "myelum brief",
    about = "Pick relevant definitions, local dependencies and examples without a model call.",
    after_help = crate::help_text::BRIEF_CANONICAL_MODES
)]
struct Args {
    /// Identifiers, qualified names or file names. Prefer the actual names from the task.
    #[arg(required_unless_present="task_stdin",num_args=1..=24)]
    terms: Vec<String>,
    /// Extract identifiers locally from up to 16 KiB of task text on stdin. Empty on low confidence.
    #[arg(long, conflicts_with = "terms")]
    task_stdin: bool,
    /// Restrict discovery to these relative paths. Also allows unknown text formats.
    #[arg(long="file",action=clap::ArgAction::Append)]
    files: Vec<String>,
    /// Exact maximum stdout tokens, including paths and line numbers.
    #[arg(long, visible_alias = "max-tokens", default_value_t = 1800)]
    budget: usize,
    /// Record the delivered lines for subsequent gather calls in this conversation.
    #[arg(long)]
    session: Option<String>,
    /// Use the same environment session as gather when no explicit --session is given.
    #[arg(long)]
    session_env: bool,
    /// Defaults to auto for --task-stdin and always for explicit requests.
    #[arg(long, value_enum)]
    policy: Option<Policy>,
    /// In auto mode, include short local dependencies of the selected declarations.
    #[arg(long)]
    follow_up: bool,
    /// Add at most one short, unambiguous helper called from multiple selected lines.
    #[arg(long, conflicts_with = "follow_up")]
    predict: bool,
    /// Include up to two direct local helpers, even for single calls. Implies auto by default.
    #[arg(long, conflicts_with_all = ["follow_up", "predict"])]
    bundle: bool,
    /// Previous turn cached/total input. Use 0/0 if unknown. Adjust only optional context.
    #[arg(long, requires = "bundle", value_name = "CACHED/TOTAL")]
    cache_window: Option<CacheWindow>,
    /// Join verified Engram memory, handoff, NOCI and Lens test hints to the first read.
    #[arg(long)]
    engine: bool,
    /// Host already supplied the Engram boot. Include only live evidence and additional details.
    #[arg(long, requires = "engine")]
    boot_supplied: bool,
    /// Report counts on stderr. With --cache-window include a fixed workflow hint.
    #[arg(long)]
    stats: bool,
}

type Result<T> = std::result::Result<T, String>;
struct Source {
    path: String,
    text: String,
    score: u16,
}
#[derive(Default)]
struct Scan {
    visited: usize,
    bytes: usize,
    limited: bool,
    sources: Vec<Source>,
}

pub(crate) use brief_policy::{eligible, safe};

fn discover(q: &Query, files: &[String], engine: Option<&Engine>) -> Result<Scan> {
    let cwd = active_cwd().map_err(|_| "working directory unavailable")?;
    let identity =
        engram::store::path_fs_identity(&cwd).map_err(|_| "cannot verify working directory")?;
    let git = inspect_git_worktree(&cwd);
    let root = RootHandle::open(cwd, &identity).map_err(|_| "cannot open working directory")?;
    let mut paths: Vec<String> = if files.is_empty() {
        enumerate_eligible_files(&root, &git)
            .into_iter()
            .map(|(p, _)| p)
            .filter(|p| safe(p))
            .collect()
    } else {
        if files.len() > 48 || !files.iter().all(|p| safe(p) && p.match_indices('/').all(|(i,_)|
            matches!(std::fs::symlink_metadata(root.path().join(&p[..i]).join(".git")),Err(e) if e.kind()==io::ErrorKind::NotFound))) {
            return Err("invalid --file scope".into());
        }
        files.to_vec()
    };
    // Exact prompt affinity still wins. Prefer files with live changes on ties.
    paths.sort_by_cached_key(|p| {
        (
            Reverse(q.affinity(p)),
            !engine.is_some_and(|e| e.relevant(p)),
            p.clone(),
        )
    });
    paths.dedup();
    let mut scan = Scan::default();
    for path in paths {
        if scan.visited >= 384 || scan.bytes >= 12 * 1024 * 1024 {
            scan.limited = true;
            break;
        }
        scan.visited += 1;
        let Ok(read) = read_confined_file(&root, &path, true, Some(git.common_dir.as_deref()))
        else {
            continue;
        };
        scan.bytes += read.bytes.len();
        let Ok(text) = String::from_utf8(read.bytes) else {
            continue;
        };
        if text.contains('\0') {
            continue;
        }
        let score = q.file_score(&path, &text);
        if score > 0 && eligible(&text) {
            scan.sources.push(Source { path, text, score });
        }
    }
    scan.sources.sort_by_key(|src| Reverse(src.score));
    scan.limited |= scan.sources.len() > 24;
    scan.sources.truncate(24);
    Ok(scan)
}

pub(crate) type Windows = BTreeMap<usize, Vec<(usize, usize)>>;
fn insert(windows: &mut Windows, h: Hit) -> bool {
    let spans = windows.entry(h.file).or_default();
    if spans.iter().any(|&(a, b)| a <= h.start && b >= h.end) {
        return false;
    }
    let mut lo = h.start;
    let mut hi = h.end;
    spans.retain(|&(a, b)| {
        if a > hi || b < lo {
            return true;
        }
        lo = lo.min(a);
        hi = hi.max(b);
        false
    });
    spans.push((lo, hi));
    spans.sort_unstable();
    true
}

fn print_windows(sources: &[Source], lines: &[Vec<&str>], windows: &Windows) -> String {
    let mut out = String::new();
    for (&index, spans) in windows {
        let _ = writeln!(out, "@ {}", sources[index].path);
        for &(a, b) in spans {
            let _ = writeln!(out, "{}:{b}", a + 1);
            for line in &lines[index][a..b] {
                let _ = writeln!(out, "{line}");
            }
        }
    }
    out
}

fn select(
    sources: &[Source],
    q: &Query,
    codec: Tokenizer,
    args: &Args,
    auto: bool,
    engine: Option<&mut Engine>,
) -> (String, Windows, &'static str) {
    let mut predictions = crate::predict::Signals::new(auto && (args.predict || args.bundle));
    let mut related = Vec::new();
    let mut known = Windows::new();
    let mut evidence = Vec::new();
    let mut hits = Vec::new();
    let mut lines = Vec::new();
    for (i, s) in sources.iter().enumerate() {
        hits.extend(brief_rank::rank(
            (i, &s.path, &s.text),
            q,
            &mut evidence,
            &mut related,
            &mut predictions,
        ));
        lines.push(s.text.lines().collect::<Vec<_>>());
    }
    let mut required = 2;
    if auto {
        if evidence.len() >= 4096 {
            return (String::new(), Windows::new(), "too_many_matches");
        }
        let mut anchors = brief_policy::unique(evidence);
        if brief_policy::distinct(&anchors) < 2 {
            return (String::new(), Windows::new(), "insufficient_definitions");
        }
        if let Some(engine) = engine {
            for h in &anchors {
                engine.target(&sources[h.file].path);
            }
            // The two-file confidence check above includes previously verified definitions.
            required = 1;
        }
        if args.session.is_some() && !args.bundle {
            let mut ledger = Ledger::open(args.session.as_deref());
            anchors.retain(|h| {
                let ranges = known
                    .entry(h.file)
                    .or_insert_with(|| ledger.known(&sources[h.file].path, &lines[h.file]));
                !ranges.iter().any(|&(a, b)| a <= h.start && b >= h.end)
            });
            if brief_policy::distinct(&anchors) < required {
                return (String::new(), Windows::new(), "already_covered");
            }
        }
        hits = gaps(anchors, &known);
    }
    let (mut text, mut chosen) = pack(sources, &lines, hits, args.budget, codec, Windows::new());
    if auto && chosen.len() < required {
        return (String::new(), Windows::new(), "budget_or_layout");
    }
    if auto && args.bundle {
        return bundle(sources, &lines, args, codec, &predictions, (text, chosen));
    }
    if auto && args.predict {
        related = predictions.pick(&chosen).into_iter().collect();
    }
    let mut expanded = false;
    if auto && (args.follow_up || args.predict) && !related.is_empty() {
        related.retain(|h| chosen.contains_key(&h.file));
        let extra = gaps(related, &known);
        if !extra.is_empty() {
            let size = crate::compute::count(codec, &text);
            let cap = if args.predict {
                (size / 4).min(96)
            } else {
                (size / 2).min(320)
            };
            let budget = args.budget.min(size + cap);
            let (extended, windows) = pack(sources, &lines, extra, budget, codec, chosen.clone());
            if !extended.is_empty() {
                expanded = args.predict;
                text = extended;
                chosen = windows;
            }
        }
    }
    let reason = brief_policy::reason(text.is_empty(), expanded, auto);
    (text, chosen, reason)
}

fn pack(
    sources: &[Source],
    lines: &[Vec<&str>],
    mut hits: Vec<Hit>,
    budget: usize,
    codec: Tokenizer,
    mut chosen: Windows,
) -> (String, Windows) {
    let mut text = String::new();
    hits.sort_by_key(|h| (Reverse(h.score), h.file, h.start));
    let resolved = hits.iter().any(|h| h.score >= 185);

    let mut accepted = 0;
    for h in hits.into_iter().take(128) {
        if accepted >= 22 || (chosen.len() >= 8 && !chosen.contains_key(&h.file)) {
            continue;
        }
        if (resolved && h.score < 145) || (!resolved && h.score < 57) {
            continue;
        }
        if lines[h.file][h.start..h.end].iter().any(|s| s.len() > 1600) {
            continue;
        }
        let mut next = chosen.clone();
        if !insert(&mut next, h) {
            continue;
        }
        let next_text = print_windows(sources, lines, &next);
        let max_bytes = budget.saturating_mul(codec.max_bytes_per_token());
        if next_text.len() > max_bytes || crate::compute::count(codec, &next_text) > budget {
            continue;
        }
        text = next_text;
        chosen = next;
        accepted += 1;
    }
    (text, chosen)
}

fn remember(
    scope: Option<&str>,
    sources: &[Source],
    windows: &Windows,
    metadata: Option<Ledger>,
) -> bool {
    if scope.is_none() || (windows.is_empty() && metadata.is_none()) {
        return false;
    }
    let mut ledger = metadata.unwrap_or_else(|| Ledger::open(scope));
    for (&index, spans) in windows {
        let source = &sources[index];
        let lines = source.text.lines().collect::<Vec<_>>();
        for &(from, to) in spans {
            ledger.remember(&source.path, &lines, from, to);
        }
    }
    ledger.save().is_some()
}

fn execute(mut args: Args, codec: Tokenizer) -> Result<()> {
    codec.ensure_available().map_err(|err| err.to_string())?;
    if (args.session_env || args.engine) && args.session.is_none() {
        args.session = crate::gather_cache::environment_scope();
    }
    if !(32..=8192).contains(&args.budget) {
        return Err("budget must be 32..8192".into());
    }
    let task = brief_policy::task(args.task_stdin, &args.terms)?;
    let q = Query::parse(&task, args.task_stdin);
    let policy = args.policy.unwrap_or(if args.task_stdin || args.bundle {
        Policy::Auto
    } else {
        Policy::Always
    });
    let skipped = policy.preflight(&q, &task, &args.files);
    let limit = args.budget;
    let mut engine = if args.engine {
        Engine::prepare(
            policy,
            &task,
            args.session.as_deref(),
            codec,
            &mut args.budget,
            args.boot_supplied,
        )?
    } else {
        None
    };
    let scan = if skipped.is_some() {
        Scan::default()
    } else {
        discover(&q, &args.files, engine.as_ref())?
    };
    let (mut text, windows, reason) = if let Some(reason) = skipped {
        (String::new(), Windows::new(), reason)
    } else {
        select(
            &scan.sources,
            &q,
            codec,
            &args,
            policy == Policy::Auto,
            engine.as_mut(),
        )
    };
    if let Some(e) = &mut engine {
        e.finish(
            windows.keys().map(|i| scan.sources[*i].path.clone()),
            &mut text,
            codec,
            limit,
        )?;
    }
    brief_policy::emit(args.task_stdin, policy, &text)?;
    let reused = engine.as_ref().map_or(0, |e| e.reused);
    let diagnostics = engine.as_ref().filter(|_| args.stats).map(Engine::stats);
    let saved = remember(
        args.session.as_deref(),
        &scan.sources,
        &windows,
        engine.and_then(Engine::receipts),
    );
    if args.stats {
        let mut stats = json!({"decision":if text.is_empty(){"skip"}else{"emit"},"reason":reason,"scanned":scan.visited,"limited":scan.limited,"scored":scan.sources.len(),
        "compute":crate::compute::stats(),"selected":windows.len(),"saved":saved,"emitted_tokens":crate::compute::count(codec,&text),"tokenizer":codec.name()});
        if let Some(window) = args.cache_window {
            window.annotate(&mut stats, reason, policy);
        }
        if args.engine {
            stats["reused_sections"] = json!(reused);
            stats["engine"] = json!(diagnostics);
        }
        let _ = writeln!(io::stderr(), "{stats}");
    }
    Ok(())
}

pub(crate) fn run(args: &[OsString], global: Option<Tokenizer>) -> ExitCode {
    let argv = std::iter::once(OsString::from("brief")).chain(args.iter().cloned());
    match Args::try_parse_from(argv) {
        Err(err) if !err.use_stderr() => {
            let _ = err.print();
            ExitCode::SUCCESS
        }
        Err(err) => {
            use clap::error::{ContextKind, ContextValue, ErrorKind};
            if err.kind() == ErrorKind::UnknownArgument
                && let Some(ContextValue::String(raw)) = err.get(ContextKind::InvalidArg)
                && let Some(flag) = raw.split('=').next().and_then(|s| s.strip_prefix("--"))
                && !flag.is_empty()
                && flag.len() <= 32
                && flag.bytes().all(|c| c.is_ascii_lowercase() || c == b'-')
                && myelum_core::detect_secret(flag).is_none()
            {
                let hint = if flag == "root" {
                    "run myelum brief from the project root"
                } else {
                    "see myelum brief --help"
                };
                return crate::dispatch::emit_cli_error(&format!(
                    "unknown option '--{flag}' for brief, {hint}"
                ));
            }
            crate::dispatch::emit_cli_error("invalid options, see myelum brief --help")
        }
        Ok(opts) => match execute(opts, global.unwrap_or(Tokenizer::O200kBase)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => crate::dispatch::emit_cli_error(&msg),
        },
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn pack_accepts_high_compression_64_space_lines_at_budget_300() {
        let line = " ".repeat(64);
        let body = (0..100)
            .map(|_| line.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let sources = vec![Source {
            path: "pad.txt".into(),
            text: body,
            score: 200,
        }];
        let lines: Vec<Vec<&str>> = sources.iter().map(|s| s.text.lines().collect()).collect();
        let hits = vec![Hit {
            file: 0,
            start: 0,
            end: 100,
            score: 200,
        }];
        let (text, chosen) = pack(
            &sources,
            &lines,
            hits,
            300,
            Tokenizer::O200kBase,
            Windows::new(),
        );
        assert!(text.len() > 6_400, "candidate should exceed 6400 bytes");
        assert!(
            chosen.contains_key(&0),
            "high-compression block must be accepted"
        );
        assert!(Tokenizer::O200kBase.count(&text) <= 300);
    }

    #[test]
    fn pack_enforces_exact_ceilings_and_overflow_safety() {
        for codec in [
            Tokenizer::Reference,
            Tokenizer::O200kBase,
            Tokenizer::Gemma4,
        ] {
            let body = "pub fn alpha_one() -> usize {\n    let x = 42;\n    x + 1\n}\n".to_owned();
            let sources = vec![Source {
                path: "a.rs".into(),
                text: body,
                score: 200,
            }];
            let lines: Vec<Vec<&str>> = sources.iter().map(|s| s.text.lines().collect()).collect();
            let hit = Hit {
                file: 0,
                start: 0,
                end: 4,
                score: 200,
            };
            let rendered = print_windows(&sources, &lines, &Windows::from([(0, vec![(0, 4)])]));
            let exact = crate::compute::count(codec, &rendered);
            assert!(exact > 1);

            let (ok_text, ok_win) = pack(&sources, &lines, vec![hit], exact, codec, Windows::new());
            assert_eq!(ok_text, rendered, "exact budget must accept for {codec:?}");
            assert_eq!(ok_win.len(), 1);

            let (rej_text, rej_win) = pack(
                &sources,
                &lines,
                vec![hit],
                exact - 1,
                codec,
                Windows::new(),
            );
            assert!(
                rej_text.is_empty() && rej_win.is_empty(),
                "exact - 1 must reject for {codec:?}"
            );

            let (max_text, _) = pack(
                &sources,
                &lines,
                vec![hit],
                usize::MAX,
                codec,
                Windows::new(),
            );
            assert_eq!(max_text, rendered);
        }
    }

    #[test]
    fn pack_counts_newline_adjacent_bpe_merges_exactly() {
        let body = "fn a() {}\n\n\nfn b() {}\n".to_owned();
        let sources = vec![Source {
            path: "m.rs".into(),
            text: body,
            score: 200,
        }];
        let lines: Vec<Vec<&str>> = sources.iter().map(|s| s.text.lines().collect()).collect();
        let h1 = Hit {
            file: 0,
            start: 0,
            end: 2,
            score: 200,
        };
        let h2 = Hit {
            file: 0,
            start: 2,
            end: 4,
            score: 190,
        };
        let merged = print_windows(&sources, &lines, &Windows::from([(0, vec![(0, 4)])]));
        let exact_merged = Tokenizer::O200kBase.count(&merged);
        let (got, _) = pack(
            &sources,
            &lines,
            vec![h1, h2],
            exact_merged,
            Tokenizer::O200kBase,
            Windows::new(),
        );
        assert_eq!(got, merged);
        assert!(Tokenizer::O200kBase.count(&got) <= exact_merged);
    }
}
