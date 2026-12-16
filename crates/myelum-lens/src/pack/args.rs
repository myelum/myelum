//! CLI arguments and target specification parsing for `engram-lens pack`.

use clap::{
    Args, ValueEnum,
    builder::{OsStringValueParser, TypedValueParser as _},
    value_parser,
};
#[cfg(unix)]
use std::ffi::OsStr;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    str::FromStr,
};

pub const DEFAULT_BUDGET_TOKENS: u32 = 2_500;

/// Pack target symbols and AST-folded caller signatures within a deterministic token budget.
#[derive(Args)]
pub struct PackArgs {
    /// Target file (`path`) or target symbol (`path:symbol`); repeatable.
    #[arg(
        long = "target",
        alias = "targets",
        value_name = "PATH[:SYMBOL]",
        value_parser = OsStringValueParser::new().try_map(TargetSpec::from_os),
    )]
    pub targets: Vec<TargetSpec>,
    /// Caller file whose items are folded to 1-line AST signatures; repeatable.
    #[arg(long = "caller", alias = "callers", value_name = "PATH")]
    pub callers: Vec<PathBuf>,
    /// Symbol to look for in callers; repeatable.
    #[arg(long = "symbol")]
    pub symbols: Vec<String>,
    /// Explicit caller source lines (`path:line[,line...]`); repeatable.
    #[arg(
        long = "call-site-lines",
        value_name = "PATH:LINES",
        value_parser = OsStringValueParser::new().try_map(CallSiteLines::from_os),
    )]
    pub call_sites: Vec<CallSiteLines>,
    /// Keep target items overlapping changes from this Git revision.
    #[arg(long, value_name = "REV")]
    pub since: Option<String>,
    /// Emit target signatures only.
    #[arg(skip)]
    pub skeleton: bool,
    /// Strict prompt budget (v1 bytes/4 by default, or myelum --tokenizer before pack).
    #[arg(
        long = "budget-tokens",
        default_value_t = DEFAULT_BUDGET_TOKENS,
        value_parser = value_parser!(u32).range(1..=1_000_000),
    )]
    pub budget_tokens: u32,
    /// Output format: plain text (`text`) or structured JSON (`json`).
    #[arg(long, value_enum, default_value = "text")]
    pub format: PackFormat,
    /// Optional workspace root directory; rejects traversal and symlink escapes outside it.
    #[arg(long, value_name = "DIR")]
    pub root: Option<PathBuf>,
    /// Prefix copied source lines with their 1-based line number (`N: `, as `read` prints it).
    /// Headers, folded signatures, markers and skeletons stay unnumbered.
    #[arg(long = "line-numbers")]
    pub line_numbers: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallSiteLines {
    pub path: PathBuf,
    pub lines: Vec<usize>,
}

impl CallSiteLines {
    /// Parses `PATH:LINE[,LINE...]` from an OS argument without rejecting non-UTF-8 Unix paths.
    pub fn from_os(raw: OsString) -> Result<Self, &'static str> {
        parse_call_site_os(raw)
    }
}

impl FromStr for CallSiteLines {
    type Err = &'static str;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        parse_call_site_str(raw)
    }
}

fn parse_positive_lines(lines: &str, invalid: &'static str) -> Result<Vec<usize>, &'static str> {
    lines
        .split(',')
        .map(|line| {
            line.parse::<usize>()
                .ok()
                .filter(|n| *n != 0)
                .ok_or(invalid)
        })
        .collect()
}

fn parse_call_site_str(raw: &str) -> Result<CallSiteLines, &'static str> {
    let invalid = "expected call-site lines as PATH:LINE[,LINE...]";
    let (path, lines) = raw.rsplit_once(':').ok_or(invalid)?;
    let lines = parse_positive_lines(lines, invalid)?;
    if path.is_empty() {
        return Err(invalid);
    }
    Ok(CallSiteLines {
        path: path.into(),
        lines,
    })
}

#[cfg(unix)]
fn parse_call_site_os(raw: OsString) -> Result<CallSiteLines, &'static str> {
    use std::os::unix::ffi::OsStrExt;
    let invalid = "expected call-site lines as PATH:LINE[,LINE...]";
    let bytes = raw.as_bytes();
    let colon = bytes.iter().rposition(|&b| b == b':').ok_or(invalid)?;
    let path_bytes = &bytes[..colon];
    if path_bytes.is_empty() {
        return Err(invalid);
    }
    let lines_str = std::str::from_utf8(&bytes[colon + 1..]).map_err(|_| invalid)?;
    let lines = parse_positive_lines(lines_str, invalid)?;
    Ok(CallSiteLines {
        path: PathBuf::from(OsStr::from_bytes(path_bytes)),
        lines,
    })
}

#[cfg(not(unix))]
fn parse_call_site_os(raw: OsString) -> Result<CallSiteLines, &'static str> {
    let invalid = "expected call-site lines as PATH:LINE[,LINE...]";
    let text = raw.to_str().ok_or(invalid)?;
    parse_call_site_str(text)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum PackFormat {
    Text,
    Json,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetSpec {
    pub raw: OsString,
    pub path: PathBuf,
    pub symbol: Option<String>,
}

impl TargetSpec {
    /// Parses `PATH[:SYMBOL]` from an OS argument while preserving raw non-UTF-8 Unix path bytes.
    pub fn from_os(raw: OsString) -> Result<Self, String> {
        parse_target_os(raw)
    }

    /// The single target-resolution rule shared by `pack`, `myelum context` (impact and packing)
    /// and `preflight --pack`: when the whole raw spec names an existing regular file confined
    /// to `canon_root` (the literal file `a:foo` beside `a`), it is that file with no symbol;
    /// otherwise the parsed `PATH[:SYMBOL]` split stands. `canon_root` must be canonical.
    #[must_use]
    pub fn with_literal_precedence(&self, canon_root: &Path) -> Self {
        if self.symbol.is_some() && is_confined_file(Path::new(&self.raw), canon_root) {
            return Self {
                raw: self.raw.clone(),
                path: PathBuf::from(&self.raw),
                symbol: None,
            };
        }
        self.clone()
    }
}

fn is_confined_file(raw: &Path, canon_root: &Path) -> bool {
    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        canon_root.join(raw)
    };
    candidate
        .canonicalize()
        .is_ok_and(|canon| canon.starts_with(canon_root) && canon.is_file())
}

impl FromStr for TargetSpec {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        parse_target_str(raw)
    }
}

fn parse_target_str(raw: &str) -> Result<TargetSpec, String> {
    if raw.is_empty() {
        return Err("target specification cannot be empty".to_owned());
    }
    // Only split on a single `:` (not `::`) occurring after the last path separator so
    // Windows drive/verbatim prefixes (`C:\`, `\\?\C:\`), colon-containing directories
    // (`dir:v1/lib.rs:foo`), and 1-char Unix filenames (`a:foo`, `a:Engine::start`) all parse cleanly.
    let search_from = raw.rfind(['/', '\\']).map_or(0, |idx| idx + 1);
    let Some(rel_colon) = find_last_single_colon_bytes(&raw.as_bytes()[search_from..]) else {
        return Ok(TargetSpec {
            raw: OsString::from(raw),
            path: PathBuf::from(raw),
            symbol: None,
        });
    };
    let colon = search_from + rel_colon;
    let path_part = &raw[..colon];
    let sym_part = &raw[colon + 1..];
    if path_part.is_empty() || path_part.ends_with(['/', '\\']) {
        if sym_part.starts_with('(') {
            return Ok(TargetSpec {
                raw: OsString::from(raw),
                path: PathBuf::from(raw),
                symbol: None,
            });
        }
        return Err("target path before ':' cannot be empty".to_owned());
    }
    if sym_part.is_empty() {
        return Err("target symbol after ':' cannot be empty".to_owned());
    }
    Ok(TargetSpec {
        raw: OsString::from(raw),
        path: PathBuf::from(path_part),
        symbol: Some(sym_part.to_owned()),
    })
}

#[cfg(unix)]
fn parse_target_os(raw: OsString) -> Result<TargetSpec, String> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return Err("target specification cannot be empty".to_owned());
    }
    let search_from = bytes
        .iter()
        .rposition(|&b| b == b'/' || b == b'\\')
        .map_or(0, |idx| idx + 1);
    let Some(rel_colon) = find_last_single_colon_bytes(&bytes[search_from..]) else {
        let path = PathBuf::from(&raw);
        return Ok(TargetSpec {
            raw,
            path,
            symbol: None,
        });
    };
    let colon = search_from + rel_colon;
    let path_bytes = &bytes[..colon];
    let sym_bytes = &bytes[colon + 1..];
    if path_bytes.is_empty() || matches!(path_bytes.last(), Some(b'/' | b'\\')) {
        if sym_bytes.starts_with(b"(") {
            let path = PathBuf::from(&raw);
            return Ok(TargetSpec {
                raw,
                path,
                symbol: None,
            });
        }
        return Err("target path before ':' cannot be empty".to_owned());
    }
    if sym_bytes.is_empty() {
        return Err("target symbol after ':' cannot be empty".to_owned());
    }
    let Ok(sym_str) = std::str::from_utf8(sym_bytes) else {
        let path = PathBuf::from(&raw);
        return Ok(TargetSpec {
            raw,
            path,
            symbol: None,
        });
    };
    let path = PathBuf::from(OsStr::from_bytes(path_bytes));
    let symbol = Some(sym_str.to_owned());
    Ok(TargetSpec { raw, path, symbol })
}

#[cfg(not(unix))]
fn parse_target_os(raw: OsString) -> Result<TargetSpec, String> {
    if raw.is_empty() {
        return Err("target specification cannot be empty".to_owned());
    }
    match raw.to_str() {
        Some(text) => parse_target_str(text),
        None => {
            let path = PathBuf::from(&raw);
            Ok(TargetSpec {
                raw,
                path,
                symbol: None,
            })
        }
    }
}

fn find_last_single_colon_bytes(bytes: &[u8]) -> Option<usize> {
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] == b':' {
            let prev_colon = i > 0 && bytes[i - 1] == b':';
            let next_colon = i + 1 < bytes.len() && bytes[i + 1] == b':';
            if !prev_colon && !next_colon {
                return Some(i);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn literal_colon_filenames_take_precedence_over_symbol_split() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("a"), "fn foo() {}\n").unwrap();
        let parsed: TargetSpec = "a:foo".parse().unwrap();
        assert_eq!(parsed.path, PathBuf::from("a"));
        // Only `a` exists: the symbol split stands.
        assert_eq!(parsed.with_literal_precedence(&root), parsed);
        std::fs::write(root.join("a:foo"), "literal\n").unwrap();
        let literal = parsed.with_literal_precedence(&root);
        assert_eq!(literal.path, PathBuf::from("a:foo"));
        assert_eq!(literal.symbol, None);
        // Whole-file specs and missing literals are left untouched.
        let whole: TargetSpec = "a".parse().unwrap();
        assert_eq!(whole.with_literal_precedence(&root), whole);
        let missing: TargetSpec = "a:bar".parse().unwrap();
        assert_eq!(
            missing.with_literal_precedence(&root).path,
            PathBuf::from("a")
        );
    }

    #[test]
    fn target_spec_parses_file_symbol_qualified_and_windows_paths() {
        let whole: TargetSpec = "src/lib.rs".parse().unwrap();
        assert_eq!(whole.path, PathBuf::from("src/lib.rs"));
        assert_eq!(whole.symbol, None);

        let sym: TargetSpec = "src/lib.rs:compute".parse().unwrap();
        assert_eq!(sym.path, PathBuf::from("src/lib.rs"));
        assert_eq!(sym.symbol.as_deref(), Some("compute"));

        let qualified: TargetSpec = "src/lib.rs:Engine::start".parse().unwrap();
        assert_eq!(qualified.path, PathBuf::from("src/lib.rs"));
        assert_eq!(qualified.symbol.as_deref(), Some("Engine::start"));

        let win: TargetSpec = r"C:\work\app\src\main.rs:run".parse().unwrap();
        assert_eq!(win.path, PathBuf::from(r"C:\work\app\src\main.rs"));
        assert_eq!(win.symbol.as_deref(), Some("run"));

        assert!("src/lib.rs:".parse::<TargetSpec>().is_err());
        assert!(":symbol".parse::<TargetSpec>().is_err());
        assert!("".parse::<TargetSpec>().is_err());
    }

    #[test]
    fn target_spec_handles_one_char_files_colons_in_dirs_and_verbatim_paths() {
        let one_char: TargetSpec = "a:foo".parse().unwrap();
        assert_eq!(one_char.path, PathBuf::from("a"));
        assert_eq!(one_char.symbol.as_deref(), Some("foo"));

        let one_char_qual: TargetSpec = "a:Engine::start".parse().unwrap();
        assert_eq!(one_char_qual.path, PathBuf::from("a"));
        assert_eq!(one_char_qual.symbol.as_deref(), Some("Engine::start"));

        let verbatim: TargetSpec = r"\\?\C:\foo\bar.rs:sym".parse().unwrap();
        assert_eq!(verbatim.path, PathBuf::from(r"\\?\C:\foo\bar.rs"));
        assert_eq!(verbatim.symbol.as_deref(), Some("sym"));

        let verbatim_whole: TargetSpec = r"\\?\C:\foo\bar.rs".parse().unwrap();
        assert_eq!(verbatim_whole.path, PathBuf::from(r"\\?\C:\foo\bar.rs"));
        assert_eq!(verbatim_whole.symbol, None);

        let colon_dir: TargetSpec = "dir:v1/lib.rs:foo".parse().unwrap();
        assert_eq!(colon_dir.path, PathBuf::from("dir:v1/lib.rs"));
        assert_eq!(colon_dir.symbol.as_deref(), Some("foo"));

        let colon_dir_whole: TargetSpec = "dir:v1/lib.rs".parse().unwrap();
        assert_eq!(colon_dir_whole.path, PathBuf::from("dir:v1/lib.rs"));
        assert_eq!(colon_dir_whole.symbol, None);

        let magic_whole: TargetSpec = ":(glob)foo.rs".parse().unwrap();
        assert_eq!(magic_whole.path, PathBuf::from(":(glob)foo.rs"));
        assert_eq!(magic_whole.symbol, None);

        let magic_sub: TargetSpec = "sub/:(glob)foo.rs".parse().unwrap();
        assert_eq!(magic_sub.path, PathBuf::from("sub/:(glob)foo.rs"));
        assert_eq!(magic_sub.symbol, None);

        let magic_sym: TargetSpec = ":(glob)foo.rs:target".parse().unwrap();
        assert_eq!(magic_sym.path, PathBuf::from(":(glob)foo.rs"));
        assert_eq!(magic_sym.symbol.as_deref(), Some("target"));
    }

    #[cfg(unix)]
    #[test]
    fn os_parsers_preserve_non_utf8_unix_bytes_in_targets_and_call_sites() {
        use std::os::unix::ffi::OsStrExt;

        let whole =
            TargetSpec::from_os(OsStr::from_bytes(b"src/bad\xff.rs").to_os_string()).unwrap();
        assert_eq!(
            whole.path,
            PathBuf::from(OsStr::from_bytes(b"src/bad\xff.rs"))
        );
        assert_eq!(whole.symbol, None);

        let with_sym =
            TargetSpec::from_os(OsStr::from_bytes(b"src/bad\xff.rs:Engine::run").to_os_string())
                .unwrap();
        assert_eq!(
            with_sym.path,
            PathBuf::from(OsStr::from_bytes(b"src/bad\xff.rs"))
        );
        assert_eq!(with_sym.symbol.as_deref(), Some("Engine::run"));

        let non_utf8_after_colon =
            TargetSpec::from_os(OsStr::from_bytes(b"src/foo:bar\xff.rs").to_os_string()).unwrap();
        assert_eq!(
            non_utf8_after_colon.path,
            PathBuf::from(OsStr::from_bytes(b"src/foo:bar\xff.rs"))
        );
        assert_eq!(non_utf8_after_colon.symbol, None);

        let cs =
            CallSiteLines::from_os(OsStr::from_bytes(b"src/caller\xff.rs:12,34").to_os_string())
                .unwrap();
        assert_eq!(
            cs.path,
            PathBuf::from(OsStr::from_bytes(b"src/caller\xff.rs"))
        );
        assert_eq!(cs.lines, vec![12, 34]);
    }
}
