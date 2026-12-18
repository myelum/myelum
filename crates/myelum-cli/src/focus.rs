//! Ledger-free local reads. AST declarations come from the same extractor as outline.
//! All languages and data formats can use explicit lines or a literal match.
use clap::Parser;
use engram::source::paths::{MAX_SOURCE_FILE_BYTES, RootHandle, read_confined_file};
use myelum_core::{detect_secret, sha256_hex, supported_language_for_path, tokens::Tokenizer};
use serde_json::json;
use std::{
    ffi::OsString,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
#[command(
    name = "myelum tokens",
    about = "Count ordinary UTF-8 tokens locally. No text is echoed."
)]
struct Count {
    /// File under the working directory or '-' for standard input.
    #[arg(default_value = "-")]
    path: String,
    #[arg(long)]
    json: bool,
    /// Stream length-prefixed UTF-8 requests on stdin for a persistent local meter.
    #[arg(long, conflicts_with = "json")]
    worker: bool,
    #[arg(long)]
    tokenizer: Option<Tokenizer>,
    /// Compile an offline HuggingFace tokenizer.json into a validated .mbt v1 table.
    #[arg(
        long,
        value_name = "TOKENIZER_JSON",
        requires = "out",
        conflicts_with = "worker"
    )]
    compile_vocab: Option<PathBuf>,
    /// Output path for --compile-vocab (written atomically with 0600 permissions).
    #[arg(
        long,
        value_name = "MBT_OUT",
        requires = "compile_vocab",
        conflicts_with = "worker"
    )]
    out: Option<PathBuf>,
}

#[derive(Parser)]
#[command(
    name = "myelum focus",
    about = "Read one verified selection or list declarations. Use --find or --lines for any text format."
)]
struct Focus {
    /// File under the working directory. Use '-' to read standard input.
    path: String,
    /// Select a registered language for extensionless input, e.g. kotlin or python.
    #[arg(long,conflicts_with_all=["lines","find"])]
    language: Option<String>,
    /// Declaration name, optionally qualified as Parent::name.
    #[arg(long, group = "selector")]
    symbol: Option<String>,
    /// Inclusive one-based line range, e.g. 20:40.
    #[arg(long, group = "selector")]
    lines: Option<String>,
    /// Literal substring of a line.
    #[arg(long, group = "selector")]
    find: Option<String>,
    /// Select a match by its one-based starting line.
    #[arg(long)]
    at: Option<usize>,
    /// Lines to include on each side of a match.
    #[arg(long, default_value_t = 0)]
    context: usize,
    /// Maximum tokens in stdout, including line labels and the final LF.
    #[arg(long, default_value_t = 2048)]
    budget: usize,
    #[arg(long)]
    tokenizer: Option<Tokenizer>,
    /// Suppress previously seen output when its SHA-256 is unchanged.
    #[arg(long)]
    known: Option<String>,
    /// Emit one FIRST:LAST header and the selected source (default).
    #[arg(long, conflicts_with = "numbered")]
    compact: bool,
    /// Use the original N|source format on every line.
    #[arg(long)]
    numbered: bool,
    /// Report counts and the selection SHA-256 on stderr.
    #[arg(long)]
    stats: bool,
}

pub(crate) fn run(command: &str, args: &[OsString], global: Option<Tokenizer>) -> ExitCode {
    let argv = std::iter::once(OsString::from(command)).chain(args.iter().cloned());
    let result = if command == "tokens" {
        Count::try_parse_from(argv).map(|opt| count(opt, global))
    } else {
        Focus::try_parse_from(argv).map(|opt| focus(opt, global))
    };
    match result {
        Err(err) if !err.use_stderr() => {
            let _ = err.print();
            ExitCode::SUCCESS
        }
        Err(_) => crate::dispatch::emit_cli_error(&format!(
            "invalid options, see myelum {command} --help"
        )),
        Ok(Err(message)) => crate::dispatch::emit_cli_error(&message),
        Ok(Ok(text)) => {
            if io::stdout().lock().write_all(text.as_bytes()).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

pub(crate) fn read_text(path: &str) -> Result<String, String> {
    let bytes = if path == "-" {
        let mut data = Vec::new();
        io::stdin()
            .lock()
            .take(MAX_SOURCE_FILE_BYTES + 1)
            .read_to_end(&mut data)
            .map_err(|_| "stdin read failed")?;
        if data.len() as u64 > MAX_SOURCE_FILE_BYTES {
            return Err("input exceeds 1 MiB".into());
        }
        data
    } else {
        let cwd = crate::brief::active_cwd().map_err(|_| "working directory unavailable")?;
        let rel = Path::new(path)
            .strip_prefix(&cwd)
            .unwrap_or(Path::new(path));
        let rel = rel
            .strip_prefix(".")
            .unwrap_or(rel)
            .to_str()
            .ok_or("invalid path")?;
        let identity =
            engram::store::path_fs_identity(&cwd).map_err(|_| "cannot verify working directory")?;
        let root = RootHandle::open(cwd, &identity).map_err(|_| "cannot open working directory")?;
        read_confined_file(&root, rel, true, Some(None))
            .map_err(|reason| format!("cannot read confined file ({reason:?})"))?
            .bytes
    };
    if bytes.contains(&0) {
        return Err("binary input is not supported".into());
    }
    String::from_utf8(bytes).map_err(|_| "expected UTF-8 text".into())
}

pub(crate) fn choose(
    local: Option<Tokenizer>,
    global: Option<Tokenizer>,
) -> Result<Tokenizer, String> {
    if local.is_some() && global.is_some() {
        return Err("specify --tokenizer only once".into());
    }
    let codec = local.or(global).unwrap_or(Tokenizer::O200kBase);
    codec.ensure_available().map_err(|err| err.to_string())?;
    Ok(codec)
}

fn count(opt: Count, global: Option<Tokenizer>) -> Result<String, String> {
    if let (Some(vocab), Some(out)) = (&opt.compile_vocab, &opt.out) {
        if opt.path != "-" || opt.tokenizer.is_some() || global.is_some() {
            return Err("--compile-vocab cannot be combined with a path or --tokenizer".into());
        }
        return crate::tokens_compile::compile_hf_vocab(vocab, out, opt.json);
    }
    let tokenizer = choose(opt.tokenizer, global)?;
    if opt.worker {
        if opt.path != "-" {
            return Err("--worker only accepts framed input on stdin".into());
        }
        crate::token_worker::serve(tokenizer).map_err(|_| "invalid or interrupted token stream")?;
        return Ok(String::new());
    }
    let source = read_text(&opt.path)?;
    let tokens = crate::compute::count(tokenizer, &source);
    Ok(if opt.json {
        format!(
            "{}\n",
            json!({"tokenizer":tokenizer.name(),"tokens":tokens,"bytes":source.len()})
        )
    } else {
        format!("{tokens}\n")
    })
}

fn focus(opt: Focus, global: Option<Tokenizer>) -> Result<String, String> {
    let tokenizer = choose(opt.tokenizer, global)?;
    let source = read_text(&opt.path)?;
    let text = select(&source, &opt)?;
    if detect_secret(&text).is_some() {
        return Err("selected text blocked by secret screening".into());
    }
    let fingerprint = sha256_hex(text.as_bytes());
    let unchanged = opt.known.as_ref() == Some(&fingerprint);
    let output = if unchanged {
        "unchanged\n"
    } else {
        text.as_str()
    };
    if let Some(used) = crate::compute::check_budget(tokenizer, output, opt.budget, opt.stats)? {
        let raw = crate::compute::count(tokenizer, &source);
        let selected = if unchanged {
            crate::compute::count(tokenizer, &text)
        } else {
            used
        };
        let stats = json!({
            "tokenizer":tokenizer.name(), "source_tokens":raw, "selection_tokens":selected,
            "emitted_tokens":used, "delta_tokens":raw as i64-used as i64,
            "repeat_delta_tokens":selected as i64-used as i64,
            "sha256":fingerprint, "unchanged":unchanged, "compute":crate::compute::stats()
        });
        let _ = writeln!(io::stderr(), "{stats}");
    }
    Ok(if unchanged { output.to_owned() } else { text })
}

fn select(src: &str, opt: &Focus) -> Result<String, String> {
    use std::fmt::Write as _;
    if opt.at.is_some() && opt.find.is_none() && opt.symbol.is_none() {
        return Err("--at requires --find or --symbol".into());
    }
    let lines = src.lines().collect::<Vec<_>>();
    let (start, end) = if let Some(spec) = &opt.lines {
        let pair = spec
            .split_once(':')
            .and_then(|(a, b)| Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?)));
        pair.filter(|&(start, end)| start > 0 && start <= end && end <= lines.len())
            .ok_or("expected --lines FIRST:LAST within file")?
    } else if let Some(needle) = &opt.find {
        if needle.is_empty() {
            return Err("empty --find".into());
        }
        single(
            lines
                .iter()
                .enumerate()
                .filter(|(_, l)| l.contains(needle))
                .map(|(i, _)| (i + 1, i + 1)),
            opt.at,
        )?
    } else {
        let lang = match &opt.language {
            Some(id) => myelum_core::SUPPORTED_LANGUAGES
                .iter()
                .copied()
                .find(|lang| lang.id().eq_ignore_ascii_case(id)),
            None => supported_language_for_path(&opt.path),
        }
        .ok_or("no registered parser, use --find or --lines")?;
        let symbols = if opt.language.is_some() {
            crate::compute::parse_lang(lang, src)
        } else {
            crate::compute::declarations(&opt.path, src, true)
        }
        .map_err(|why| format!("outline unavailable ({why:?}), use --find or --lines"))?;
        let decls = symbols.iter().filter(|s| !s.is_call);
        let Some(symbol) = &opt.symbol else {
            let mut list = String::new();
            for s in decls {
                let parent = s
                    .enclosing_symbol
                    .as_deref()
                    .map_or_else(String::new, |v| format!("{v}::"));
                let _ = writeln!(list, "{}:{} {parent}{}", s.first_line, s.last_line, s.name);
            }
            if list.is_empty() {
                return Err("no declarations found, use --find or --lines".into());
            }
            return Ok(list);
        };
        let (scope, name) = symbol
            .rsplit_once("::")
            .map_or((None, symbol.as_str()), |(p, n)| (Some(p), n));
        single(
            decls
                .filter(|s| {
                    s.name == name && scope.is_none_or(|p| s.enclosing_symbol.as_deref() == Some(p))
                })
                .map(|s| (s.first_line as usize, s.last_line as usize)),
            opt.at,
        )?
    };
    Ok(render(&lines, start, end, opt))
}

fn render(lines: &[&str], start: usize, end: usize, opt: &Focus) -> String {
    use std::fmt::Write as _;
    let from = start.saturating_sub(1).saturating_sub(opt.context);
    let to = end.saturating_add(opt.context).min(lines.len());
    let mut result = String::new();
    if !opt.numbered {
        let _ = writeln!(result, "{}:{to}", from + 1);
    }
    for (i, line) in lines.iter().enumerate().take(to).skip(from) {
        if !opt.numbered {
            let _ = writeln!(result, "{line}");
        } else {
            let _ = writeln!(result, "{}|{line}", i + 1);
        }
    }
    result
}

fn single(
    matches: impl Iterator<Item = (usize, usize)>,
    at: Option<usize>,
) -> Result<(usize, usize), String> {
    let mut matches = matches.filter(|&(start, _)| at.is_none_or(|i| i == start));
    let first = matches.next().ok_or("no matching declaration or line")?;
    if let Some(second) = matches.next() {
        return Err(format!(
            "multiple matches starting at {} and {}, choose --at LINE",
            first.0, second.0
        ));
    }
    Ok(first)
}
