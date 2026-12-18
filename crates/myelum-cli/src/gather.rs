//! Gather multiple focused source intervals in a single bounded local call.
use crate::{
    focus,
    gather_cache::{Ledger, Verified},
};
use clap::Parser;
use myelum_core::{detect_secret, tokens::Tokenizer};
use serde_json::json;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::process::ExitCode;

type Span = (usize, usize);
type Result<T> = std::result::Result<T, String>;

#[derive(Parser)]
#[command(
    name = "myelum gather",
    about = "Read related source intervals. Merge overlaps, verify repeat reads, and keep source local.",
    after_help = crate::help_text::GATHER_CANONICAL_MODES
)]
pub(crate) struct Args {
    /// Relative PATH:SYMBOL, PATH:Parent::symbol@LINE, PATH:10-30 or PATH:?literal. Use :QUERY to repeat the last path.
    #[arg(required=true, num_args=1..=48)]
    pub(crate) selectors: Vec<String>,
    /// Resolve each path as a unique source path suffix and show its full relative path.
    #[arg(long)]
    pub(crate) suffix: bool,
    /// Session-local reuse. Defaults to MYELUM_READ_SESSION or the harness conversation id, if set.
    #[arg(long)]
    pub(crate) session: Option<String>,
    /// Return all requested source even when it has been seen.
    #[arg(long)]
    pub(crate) fresh: bool,
    /// Neither consult nor change saved receipts.
    #[arg(long, conflicts_with = "session")]
    pub(crate) no_cache: bool,
    /// Keep resolvable queries on lookup misses. Strict errors still apply to files and budgets.
    #[arg(long)]
    pub(crate) batch: bool,
    /// Include N lines on each side.
    #[arg(long, default_value_t = 0)]
    pub(crate) context: usize,
    /// Exact maximum stdout tokens. Failure never acknowledges hidden source.
    #[arg(long, default_value_t = 4096)]
    pub(crate) budget: usize,
    #[arg(long)]
    pub(crate) tokenizer: Option<Tokenizer>,
    /// Print aggregate counts on stderr, excluding the stats themselves.
    #[arg(long)]
    pub(crate) stats: bool,
}

pub(crate) struct Group<'a> {
    pub(crate) path: &'a str,
    pub(crate) queries: Vec<(usize, &'a str)>,
}

pub(crate) fn source_paths() -> Result<Vec<String>> {
    use engram::source::{
        discovery::enumerate_eligible_files_with_cache, git::inspect_git_worktree,
        paths::RootHandle, policy::RepoIgnoreCache,
    };
    let cwd = crate::brief::active_cwd().map_err(|_| "working directory unavailable")?;
    let identity =
        engram::store::path_fs_identity(&cwd).map_err(|_| "cannot verify working directory")?;
    let root = RootHandle::open(cwd, &identity).map_err(|_| "cannot open working directory")?;
    let git = inspect_git_worktree(root.path());
    let mut cache = RepoIgnoreCache::new(root.path(), git.common_dir.as_deref());
    let inventory = enumerate_eligible_files_with_cache(&root, &git, &mut cache);
    if !inventory.is_complete() {
        return Err("incomplete source discovery, use explicit paths".into());
    }
    Ok(inventory
        .entries
        .into_iter()
        .map(|(p, _)| p)
        .filter(|p| crate::brief::safe(p))
        .collect())
}

fn unique_suffix<'a>(paths: &'a [String], suffix: &str, id: usize) -> Result<&'a str> {
    if suffix
        .split('/')
        .any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(format!("invalid suffix in selection {id}"));
    }
    let mut matches = paths.iter().filter(|p| {
        p.strip_suffix(suffix)
            .is_some_and(|s| s.is_empty() || s.ends_with('/'))
    });
    let path = matches
        .next()
        .ok_or_else(|| format!("no eligible path in selection {id}, use an explicit path"))?;
    if matches.next().is_some() {
        return Err(format!(
            "ambiguous path in selection {id}, include more directories"
        ));
    }
    Ok(path)
}

pub(crate) fn groups<'a>(
    selectors: &'a [String],
    paths: Option<&'a [String]>,
) -> Result<Vec<Group<'a>>> {
    let mut groups: Vec<Group<'_>> = Vec::new();
    let mut previous = None;
    for (i, s) in selectors.iter().enumerate() {
        let (file, spec) = s.split_once(':').ok_or("expected PATH:QUERY")?;
        let path = if file.is_empty() {
            previous.ok_or("first selection requires a path")?
        } else {
            file.strip_prefix("./").unwrap_or(file)
        };
        if path.is_empty()
            || path.len() > 512
            || path.contains(char::is_control)
            || std::path::Path::new(path).is_absolute()
            || path == "-"
            || spec.is_empty()
            || spec.len() > 512
            || detect_secret(path).is_some()
        {
            return Err(format!("invalid selection {}", i + 1));
        }
        let path = match paths {
            Some(paths) if !file.is_empty() => unique_suffix(paths, path, i + 1)?,
            _ => path,
        };
        previous = Some(path);
        if let Some(g) = groups.iter_mut().find(|g| g.path == path) {
            g.queries.push((i + 1, spec));
        } else {
            groups.push(Group {
                path,
                queries: vec![(i + 1, spec)],
            });
        }
    }
    Ok(groups)
}

// Only abbreviate the presentation. Cache keys always use the requested path.
fn label<'a>(path: &'a str, groups: &[Group<'_>]) -> &'a str {
    let name = std::path::Path::new(path).file_name();
    if groups
        .iter()
        .any(|g| g.path != path && std::path::Path::new(g.path).file_name() == name)
    {
        return path;
    }
    name.and_then(|s| s.to_str()).unwrap_or(path)
}

fn parse_range(s: &str) -> Option<Span> {
    let (a, b) = s.split_once('-')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

type Index = std::result::Result<Vec<crate::compute::Decl>, &'static str>;

fn resolve_one(
    path: &str,
    src: &str,
    lines: &[&str],
    args: &Args,
    index: &mut Option<Index>,
    (id, spec): (usize, &str),
) -> Result<Vec<Span>> {
    let context = args.context;
    let mut ranges = Vec::new();
    let mut add = |a: usize, b: usize| -> Result<()> {
        if a == 0 || b < a || b > lines.len() {
            return Err(format!("invalid range in selection {id}"));
        }
        if ranges.len() >= 4096 {
            return Err("too many matches, narrow your selectors".into());
        }
        ranges.push((
            (a - 1).saturating_sub(context),
            b.saturating_add(context).min(lines.len()),
        ));
        Ok(())
    };
    if let Some((a, b)) = parse_range(spec) {
        if spec == "1-1048576" && lines.is_empty() {
            return Err(format!("empty file in selection {id}"));
        }
        // If a window extends past EOF, return its valid part and the actual bounds.
        add(a, b.min(lines.len()))?;
    } else if let Some(needle) = spec.strip_prefix('?') {
        if needle.is_empty() {
            return Err("empty literal".into());
        }
        let mut found = false;
        for (i, _) in lines.iter().enumerate().filter(|(_, l)| l.contains(needle)) {
            add(i + 1, i + 1)?;
            found = true;
        }
        if !found {
            return Err(format!("no match in selection {id}"));
        }
    } else {
        let symbols = index
            .get_or_insert_with(|| crate::compute::declarations(path, src, !args.no_cache))
            .as_ref()
            .map_err(|msg| (*msg).to_string())?;
        let (query, at) = spec
            .rsplit_once('@')
            .and_then(|(q, n)| Some((q, Some(n.parse::<u32>().ok()?))))
            .unwrap_or((spec, None));
        let (scope, name) = query
            .rsplit_once("::")
            .or_else(|| query.rsplit_once('.'))
            .map_or((None, query), |(p, n)| (Some(p), n));
        let mut matches = symbols.iter().filter(|s| {
            !s.is_call
                && s.name == name
                && scope.is_none_or(|p| {
                    s.enclosing_symbol
                        .as_deref()
                        .is_some_and(|enc| enc == p || crate::brief_rank::owner_name(enc) == p)
                })
                && at.is_none_or(|n| s.first_line == n)
        });
        let sym = matches.next().ok_or_else(|| {
            if let Some(java) = path.strip_suffix(".java")
                && let Some(owner) = scope.or_else(||java.rsplit('/').next())
                && let Some(parent) = engram::source::parser::java_superclass(src,owner)
                && [parent,name].iter().all(|s| !s.is_empty() && s.len()<=64 &&
                    s.bytes().all(|b|b.is_ascii_alphanumeric() || b == b'_') && detect_secret(s).is_none())
            {
                return format!("no declaration in selection {id}, possibly inherited. Try myelum brief {parent}.{name}");
            }
            format!("no declaration in selection {id}, use ?literal or lines")
        })?;
        if let Some(other) = matches.next() {
            return Err(format!(
                "selection {id} ambiguous, use @{} or @{}",
                sym.first_line, other.first_line
            ));
        }
        add(sym.first_line as usize, sym.last_line as usize)?;
    }
    Ok(ranges)
}

fn resolve(
    group: &Group<'_>,
    src: &str,
    lines: &[&str],
    args: &Args,
    misses: &mut Vec<String>,
) -> Result<Vec<Span>> {
    let mut index = None;
    let mut ranges = Vec::new();
    for &(id, spec) in &group.queries {
        match resolve_one(group.path, src, lines, args, &mut index, (id, spec)) {
            Ok(selected) => {
                if ranges.len() + selected.len() > 4096 {
                    return Err("too many matches, narrow your selectors".into());
                }
                ranges.extend(selected);
            }
            Err(msg) if args.batch => misses.push(format!("! {id}: {msg}")),
            Err(msg) => return Err(msg),
        }
    }
    ranges.sort_unstable();
    let mut union: Vec<Span> = Vec::new();
    for (a, b) in ranges {
        if let Some(last) = union.last_mut().filter(|e| e.1 >= a) {
            last.1 = last.1.max(b);
        } else {
            union.push((a, b));
        }
    }
    Ok(union)
}

#[derive(Default)]
pub(crate) struct Packet {
    pub(crate) text: String,
    pub(crate) sent: usize,
    pub(crate) reused: usize,
    pub(crate) shifted: usize,
    pub(crate) misses: Vec<String>,
    bytes: usize,
}

impl Packet {
    fn emit(&mut self, lines: &[&str], a: usize, b: usize, original: Option<usize>) {
        if a >= b {
            return;
        }
        if let Some(old) = original {
            if old == a {
                let _ = writeln!(self.text, "= {}:{b}", a + 1);
            } else {
                let _ = writeln!(
                    self.text,
                    "= {}:{b} <- {}:{}",
                    a + 1,
                    old + 1,
                    old + (b - a)
                );
                self.shifted += b - a;
            }
            self.reused += b - a;
        } else {
            let _ = writeln!(self.text, "{}:{b}", a + 1);
            for (i, line) in lines[a..b].iter().enumerate() {
                let _ = writeln!(self.text, "{}|{line}", a + 1 + i);
            }
            self.sent += b - a;
        }
    }

    fn window(&mut self, lines: &[&str], known: &[Verified], start: usize, end: usize) {
        let mut at = start;
        for &Verified {
            start: a,
            end: b,
            original,
        } in known
        {
            if a >= end {
                break;
            }
            if b <= at {
                continue;
            }
            let next = a.max(at);
            self.emit(lines, at, next, None);
            self.emit(lines, next, b.min(end), Some(original + (next - a)));
            at = b.min(end);
            if at == end {
                break;
            }
        }
        self.emit(lines, at, end, None);
    }

    pub(crate) fn append(
        &mut self,
        group: &Group<'_>,
        label: &str,
        args: &Args,
        ledger: &mut Ledger,
    ) -> Result<()> {
        let src = focus::read_text(group.path)?;
        self.bytes += src.len();
        if self.bytes > 8 * 1024 * 1024 {
            return Err("combined sources exceed 8 MiB".into());
        }
        let lines = src.lines().collect::<Vec<_>>();
        let spans = resolve(group, &src, &lines, args, &mut self.misses)?;
        if spans.is_empty() {
            return Ok(());
        }
        let known = if args.fresh {
            Vec::new()
        } else {
            ledger.verified(group.path, &lines, &spans)
        };
        let _ = writeln!(self.text, "@ {label}");
        for (start, end) in spans {
            self.window(&lines, &known, start, end);
            ledger.remember(group.path, &lines, start, end);
        }
        Ok(())
    }
}

fn execute(args: Args, global: Option<Tokenizer>, explicit_budget: bool) -> Result<()> {
    let codec = focus::choose(args.tokenizer, global)?;
    let scope = if args.no_cache {
        None
    } else {
        args.session
            .clone()
            .or_else(crate::gather_cache::environment_scope)
    };
    let mut ledger = Ledger::open(scope.as_deref());
    let paths = args.suffix.then(source_paths).transpose()?;
    let groups = groups(&args.selectors, paths.as_deref())?;
    let mut packet = Packet::default();
    for group in &groups {
        let header = if args.suffix {
            group.path
        } else {
            label(group.path, &groups)
        };
        packet.append(group, header, &args, &mut ledger)?;
    }
    if packet.text.is_empty() {
        return Err(packet.misses.join("\n"));
    }
    for miss in &packet.misses {
        let _ = writeln!(packet.text, "{miss}");
    }
    if detect_secret(&packet.text).is_some() {
        return Err("selection blocked by secret screening".into());
    }
    crate::gather_guard::check_ag_slice_cap(&packet.text, explicit_budget)?;
    let measured = crate::compute::check_budget(codec, &packet.text, args.budget, args.stats)?;
    let mut output = io::stdout().lock();
    output
        .write_all(packet.text.as_bytes())
        .and_then(|_| output.flush())
        .map_err(|_| "cannot write response")?;
    let saved = ledger.save().is_some();
    if let Some(tokens) = measured {
        let meta = json!({"misses":packet.misses.len(),"files":groups.len(),"selectors":args.selectors.len(),"emitted_tokens":tokens,
            "tokenizer":codec.name(),"sent_lines":packet.sent,"reused_lines":packet.reused,"shifted_lines":packet.shifted,
            "compute":crate::compute::stats(),"cache":ledger.enabled(),"saved":saved});
        let _ = writeln!(io::stderr(), "{meta}");
    }
    Ok(())
}

pub(crate) fn run(args: &[OsString], global: Option<Tokenizer>) -> ExitCode {
    let explicit_budget = crate::gather_guard::has_explicit_budget_flag(
        args,
        &["--budget"],
        &["--session", "--context", "--tokenizer"],
    );
    let argv = std::iter::once(OsString::from("gather")).chain(args.iter().cloned());
    match Args::try_parse_from(argv) {
        Err(err) if !err.use_stderr() => {
            let _ = err.print();
            ExitCode::SUCCESS
        }
        Err(_) => crate::dispatch::emit_cli_error("invalid options, see myelum gather --help"),
        Ok(opts) => match execute(opts, global, explicit_budget) {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => crate::dispatch::emit_cli_error(&msg),
        },
    }
}
