//! Cross-line lexical state for syntax-clean clip boundaries in `engram-lens pack`.
//!
//! One scanner walks the whole kept prefix, carrying block comments (nested in Rust), string
//! literals (Rust multi-line and raw strings, JS template literals, Python triple quotes) and
//! attribute or decorator argument lists across lines, so a cut never lands inside any of them
//! and never ends on trivia (blank lines, comments, attributes) that dangles without its item.

use super::lexical_ts::{
    js_clean_prefixes, js_cond_keyword, js_regex_keyword, regex_allowed, skip_regex,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lang {
    Rust,
    Js,
    Python,
    Plain,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Open {
    Clean,
    /// Block comment nesting depth (JS comments never nest past 1).
    Comment(usize),
    /// String literal closed by `quote` (three of them when `triple`).
    Str {
        quote: u8,
        triple: bool,
        multiline: bool,
    },
    /// Rust raw string closed by `"` plus this many `#`.
    Raw(usize),
}

/// Whether a line carries real code, or only trivia that dangles without the item after it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Code,
    Trivia,
}

/// Precomputed clean cut lengths for every prefix `lines[..k]` of a block.
pub(crate) struct CleanCuts {
    prefixes: Vec<usize>,
}

impl CleanCuts {
    /// Analyzes `lines` (index 0 is the location header) once so any prefix budget can query its
    /// syntax-clean cut in O(1). For syntactically valid JS/TS/JSX/TSX blocks, uses tree-sitter
    /// directly; otherwise falls back to the cross-line lexical scanner.
    pub(crate) fn analyze(lines: &[&str], language: &str) -> Self {
        if let Some(prefixes) = js_clean_prefixes(lines, language) {
            return Self { prefixes };
        }
        let mut lexer = Lexer::new(language);
        let mut prefixes = Vec::with_capacity(lines.len() + 1);
        prefixes.push(1);
        if !lines.is_empty() {
            prefixes.push(1);
        }
        let mut best = 1;
        for (idx, line) in lines.iter().enumerate().skip(1) {
            if lexer.line(line.as_bytes()) == Kind::Code && lexer.is_clean() {
                best = idx + 1;
            }
            prefixes.push(best);
        }
        Self { prefixes }
    }

    /// Clean cut length within `lines[..k]`, never below 1 (the header line).
    pub(crate) fn cut_within(&self, k: usize) -> usize {
        self.prefixes
            .get(k)
            .copied()
            .unwrap_or_else(|| self.prefixes.last().copied().unwrap_or(1))
    }
}

/// Number of leading `lines` (index 0 is the location header) to keep so the cut lands outside
/// every string, block comment and attribute, right after the last line of real code. Never
/// below 1, so a header that fits is always kept.
#[cfg(test)]
pub(crate) fn clean_cut(lines: &[&str], language: &str) -> usize {
    CleanCuts::analyze(lines, language).cut_within(lines.len())
}

struct Lexer {
    lang: Lang,
    open: Open,
    /// Bracket depth inside an attribute or decorator argument list.
    attr_depth: usize,
    /// Kind of the line that opened whatever is still open.
    carry: Kind,
    /// JS: open `(` stack marking whether each paren belongs to `if`/`while`/`for`/`with`.
    cond_parens: Vec<bool>,
    /// JS: open `{` stack marking whether each brace opens an expression object literal.
    brace_expr: Vec<bool>,
    /// JS: the preceding token was a control-flow keyword expecting a `(...)` condition.
    pending_cond_kw: bool,
    /// JS: the preceding token expects a statement block (`else`/`do`/`try`/`finally`/`=>`).
    expect_block_brace: bool,
    /// JS: last significant byte outside literals and comments, carried across lines.
    prev: u8,
    /// JS: whether `/` starts a regex literal rather than division, carried across lines.
    allow_regex: bool,
}

impl Lexer {
    fn new(language: &str) -> Self {
        let lang = match language {
            "rust" => Lang::Rust,
            "typescript" | "tsx" | "javascript" | "jsx" => Lang::Js,
            "python" => Lang::Python,
            _ => Lang::Plain,
        };
        Self {
            lang,
            open: Open::Clean,
            attr_depth: 0,
            carry: Kind::Trivia,
            cond_parens: Vec::new(),
            brace_expr: Vec::new(),
            pending_cond_kw: false,
            expect_block_brace: false,
            prev: 0,
            allow_regex: true,
        }
    }

    fn is_clean(&self) -> bool {
        self.open == Open::Clean && self.attr_depth == 0
    }

    /// Scans one line, carrying open constructs to the next, and classifies it.
    fn line(&mut self, b: &[u8]) -> Kind {
        if self.lang == Lang::Plain {
            let blank = b.iter().all(u8::is_ascii_whitespace);
            return if blank { Kind::Trivia } else { Kind::Code };
        }
        let continuing = !self.is_clean();
        let mut kind = if continuing { self.carry } else { Kind::Trivia };
        let mut in_attr = self.attr_depth > 0;
        let mut i = 0;
        if !continuing && let Some(after) = self.attribute_start(b) {
            (i, in_attr) = (after, true);
        }
        let mut escaped_eol = false;
        while i < b.len() {
            match self.open {
                Open::Comment(depth) => {
                    i = self.skip_comment(b, i, depth);
                    continue;
                }
                Open::Str { quote, triple, .. } => {
                    (i, escaped_eol) = self.skip_string(b, i, quote, triple);
                    continue;
                }
                Open::Raw(hashes) => {
                    i = self.skip_raw(b, i, hashes);
                    continue;
                }
                Open::Clean => {}
            }
            let c = b[i];
            if c.is_ascii_whitespace() {
                i += 1;
                if in_attr && self.attr_depth == 0 {
                    in_attr = false;
                }
                continue;
            }
            let pair = b.get(i..i + 2);
            if (self.lang == Lang::Python && c == b'#')
                || (self.lang != Lang::Python && pair == Some(b"//"))
            {
                break;
            }
            if self.lang != Lang::Python && pair == Some(b"/*") {
                self.open = Open::Comment(1);
                i += 2;
                continue;
            }
            if in_attr {
                match c {
                    b'(' | b'[' | b'{' => self.attr_depth += 1,
                    b')' | b']' | b'}' => {
                        self.attr_depth = self.attr_depth.saturating_sub(1);
                        // A Rust attribute ends with its closing bracket.
                        in_attr = self.attr_depth > 0 || self.lang != Lang::Rust;
                    }
                    _ if self.attr_depth > 0 || is_name_byte(c) || c == b'.' => {}
                    _ => in_attr = false,
                }
                if in_attr {
                    if let Some(len) = self.string_start(b, i) {
                        i += len;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                if matches!(c, b')' | b']' | b'}') {
                    i += 1;
                    continue;
                }
            }
            kind = Kind::Code;
            if let Some(len) = self.string_start(b, i) {
                i += len;
                self.prev = b'"';
                self.allow_regex = false;
                self.pending_cond_kw = false;
                self.expect_block_brace = false;
            } else if self.lang == Lang::Js && is_name_byte(c) {
                let start = i;
                while i < b.len() && is_name_byte(b[i]) {
                    i += 1;
                }
                let word = &b[start..i];
                let not_prop = self.prev != b'.';
                self.allow_regex = not_prop && js_regex_keyword(word);
                self.pending_cond_kw = (not_prop && js_cond_keyword(word))
                    || (self.pending_cond_kw && word == b"await");
                self.expect_block_brace =
                    not_prop && matches!(word, b"else" | b"do" | b"try" | b"finally");
                self.prev = b[i - 1];
            } else if c == b'/' && self.lang == Lang::Js && self.allow_regex {
                i = skip_regex(b, i);
                self.prev = b'/';
                self.allow_regex = false;
                self.pending_cond_kw = false;
                self.expect_block_brace = false;
            } else if self.lang == Lang::Js && matches!(pair, Some(b"++" | b"--")) {
                // Postfix `++`/`--` keeps `allow_regex = false` (so `/` still divides);
                // prefix `++`/`--` keeps `allow_regex = true`.
                self.prev = c;
                self.pending_cond_kw = false;
                self.expect_block_brace = false;
                i += 2;
            } else if self.lang == Lang::Js && pair == Some(b"=>") {
                self.prev = b'>';
                self.allow_regex = true;
                self.pending_cond_kw = false;
                self.expect_block_brace = true;
                i += 2;
            } else if self.lang == Lang::Js && b.get(i..i + 3) == Some(b"...") {
                self.prev = b',';
                self.allow_regex = true;
                self.pending_cond_kw = false;
                self.expect_block_brace = false;
                i += 3;
            } else {
                if self.lang == Lang::Js {
                    if c == b'(' {
                        self.cond_parens.push(self.pending_cond_kw);
                        self.pending_cond_kw = false;
                        self.expect_block_brace = false;
                        self.allow_regex = true;
                    } else if c == b')' {
                        self.allow_regex = self.cond_parens.pop().unwrap_or(false);
                        self.pending_cond_kw = false;
                        self.expect_block_brace = true;
                    } else if c == b'{' {
                        let is_expr = self.allow_regex
                            && !self.expect_block_brace
                            && !matches!(self.prev, 0 | b'{' | b'}' | b';' | b')');
                        self.brace_expr.push(is_expr);
                        self.pending_cond_kw = false;
                        self.expect_block_brace = false;
                        self.allow_regex = true;
                    } else if c == b'}' {
                        let is_expr = self.brace_expr.pop().unwrap_or(false);
                        self.allow_regex = !is_expr;
                        self.pending_cond_kw = false;
                        self.expect_block_brace = false;
                    } else {
                        self.allow_regex = regex_allowed(c);
                        self.pending_cond_kw = false;
                        self.expect_block_brace = false;
                    }
                } else {
                    self.allow_regex = regex_allowed(c);
                }
                self.prev = c;
                i += 1;
            }
        }
        if let Open::Str {
            multiline: false, ..
        } = self.open
            && !escaped_eol
        {
            self.open = Open::Clean;
        }
        self.carry = kind;
        kind
    }

    /// At a clean line start, the index just past an attribute or decorator name.
    fn attribute_start(&self, b: &[u8]) -> Option<usize> {
        let start = b.iter().position(|c| !c.is_ascii_whitespace())?;
        let rest = &b[start..];
        match self.lang {
            Lang::Rust if rest.starts_with(b"#[") => Some(start + 1),
            Lang::Rust if rest.starts_with(b"#![") => Some(start + 2),
            Lang::Js | Lang::Python if rest.first() == Some(&b'@') => {
                let name = rest[1..]
                    .iter()
                    .take_while(|&&c| is_name_byte(c) || c == b'.')
                    .count();
                Some(start + 1 + name)
            }
            _ => None,
        }
    }

    /// Opens a string literal at `i` when one starts there; returns the bytes consumed.
    fn string_start(&mut self, b: &[u8], i: usize) -> Option<usize> {
        let c = b[i];
        match self.lang {
            Lang::Rust if c == b'r' && raw_prefix_ok(b, i) => {
                let hashes = b[i + 1..].iter().take_while(|&&h| h == b'#').count();
                if b.get(i + 1 + hashes) != Some(&b'"') {
                    return None;
                }
                self.open = Open::Raw(hashes);
                Some(hashes + 2)
            }
            Lang::Rust if c == b'\'' => char_literal_len(b, i),
            Lang::Rust | Lang::Js | Lang::Python if matches!(c, b'"' | b'\'' | b'`') => {
                let triple = self.lang == Lang::Python && b.get(i + 1..i + 3) == Some(&[c, c]);
                let multiline = triple || self.lang == Lang::Rust || c == b'`';
                if c == b'`' && self.lang != Lang::Js {
                    return None;
                }
                self.open = Open::Str {
                    quote: c,
                    triple,
                    multiline,
                };
                Some(if triple { 3 } else { 1 })
            }
            _ => None,
        }
    }

    fn skip_comment(&mut self, b: &[u8], mut i: usize, mut depth: usize) -> usize {
        while i < b.len() {
            let pair = b.get(i..i + 2);
            if pair == Some(b"*/") {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    self.open = Open::Clean;
                    return i;
                }
            } else if self.lang == Lang::Rust && pair == Some(b"/*") {
                depth += 1;
                i += 2;
            } else {
                i += 1;
            }
        }
        self.open = Open::Comment(depth);
        i
    }

    /// Advances through a string body; also reports a backslash escaping the line end.
    fn skip_string(&mut self, b: &[u8], mut i: usize, quote: u8, triple: bool) -> (usize, bool) {
        while i < b.len() {
            if b[i] == b'\\' {
                if i + 1 >= b.len() {
                    return (b.len(), true);
                }
                i += 2;
            } else if b[i] == quote && (!triple || b.get(i + 1..i + 3) == Some(&[quote, quote])) {
                self.open = Open::Clean;
                return (i + if triple { 3 } else { 1 }, false);
            } else {
                i += 1;
            }
        }
        (i, false)
    }

    fn skip_raw(&mut self, b: &[u8], mut i: usize, hashes: usize) -> usize {
        while i < b.len() {
            let closes = b[i] == b'"'
                && b.get(i + 1..i + 1 + hashes)
                    .is_some_and(|h| h.iter().all(|&c| c == b'#'));
            if closes {
                self.open = Open::Clean;
                return i + 1 + hashes;
            }
            i += 1;
        }
        i
    }
}

fn is_name_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

/// `r` starts a raw string only as `r"`, `r#"`, `br"` or `br#"`, never inside an identifier.
fn raw_prefix_ok(b: &[u8], i: usize) -> bool {
    let before = |k: usize| i.checked_sub(k).map(|j| b[j]);
    match before(1) {
        None => true,
        Some(b'b') => before(2).is_none_or(|c| !is_name_byte(c)),
        Some(c) => !is_name_byte(c),
    }
}

/// Length of a Rust char literal at `i` (`'a'`, `'\n'`, `'\u{1F600}'`), `None` for a lifetime.
fn char_literal_len(b: &[u8], i: usize) -> Option<usize> {
    if b.get(i + 1) == Some(&b'\\') {
        let close = b[i + 2..].iter().take(10).position(|&c| c == b'\'')?;
        return Some(close + 3);
    }
    let width = match *b.get(i + 1)? {
        0..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        _ => 4,
    };
    (b.get(i + 1 + width) == Some(&b'\'')).then_some(width + 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cut(lang: &str, body: &[&str]) -> usize {
        let mut lines = vec!["// header"];
        lines.extend_from_slice(body);
        clean_cut(&lines, lang)
    }

    #[test]
    fn block_comments_opened_after_code_are_never_cut_inside() {
        let body = [
            "fn a() {}",
            "let x = 1; /*",
            "interior line",
            "more interior",
        ];
        assert_eq!(cut("rust", &body), 2);
        let closed = ["fn a() {}", "let x = 1; /*", "interior", "*/"];
        assert_eq!(cut("rust", &closed), 5);
        // Rust comments nest: one `*/` does not close two `/*`.
        let nested = [
            "let a = 1; /* outer /* inner */",
            "still outer",
            "*/ let b = 2;",
        ];
        assert_eq!(cut("rust", &nested), 4);
        assert_eq!(cut("rust", &nested[..2]), 1);
        // JS comments do not nest.
        let js = ["let a = 1; /* x /* y */", "let b = 2;"];
        assert_eq!(cut("typescript", &js), 3);
    }

    #[test]
    fn multiline_strings_and_attributes_carry_across_lines() {
        let rust = [
            "fn a() {}",
            "#[doc = \"multi",
            "  line ] ) text\"]",
            "#[cfg(any(",
            "    feature = r#\"x\"# /* ) */,",
            "))]",
        ];
        assert_eq!(cut("rust", &rust), 2);
        let string = [
            "fn a() {}",
            "let s = \"open",
            "/* not a comment",
            "close\";",
        ];
        assert_eq!(cut("rust", &string), 5);
        assert_eq!(cut("rust", &string[..3]), 2);
        let raw = ["let r = r##\"a \"# b", "c\"##;"];
        assert_eq!(cut("rust", &raw), 3);
        let py = [
            "x = 1",
            "y = '''doc",
            "# not a comment",
            "'''",
            "@deco(",
            "  ')',",
            ")",
        ];
        assert_eq!(cut("python", &py), 5);
        let ts = [
            "a();",
            "@Input() name: string;",
            "@Component({",
            "  t: `x",
            "})`,",
            "})",
        ];
        assert_eq!(cut("typescript", &ts), 3);
        let regex = ["s = s.replace(/\\/*$/, '');", "@cache"];
        assert_eq!(cut("javascript", &regex), 2);
        // Regex after keywords like `return` must not open a fake string and hide `/*`.
        let kw_regex = [
            "function f() {",
            "  return /[\"]/ ; /*",
            "  still inside comment",
            "  more comment",
        ];
        assert_eq!(cut("javascript", &kw_regex), 2);
        let kw_regex_closed = [
            "function f() {",
            "  return /* inline */ /[\"]/; /*",
            "  comment body",
            "  */",
            "}",
        ];
        assert_eq!(cut("javascript", &kw_regex_closed), 6);
        // Property named `return` still divides rather than starting a regex.
        let prop_div = ["const x = obj.return / 2; /*", "inside comment"];
        assert_eq!(cut("javascript", &prop_div), 1);
        // Regex immediately following a control-flow condition `if (...)`, `while (...)`, `for await (...)`.
        let if_regex = [
            "function check(ok, value) {",
            "  if (ok) /[\"]/.test(value); /*",
            "  inside comment",
            "  still comment",
        ];
        assert_eq!(cut("javascript", &if_regex), 2);
        let if_regex_closed = [
            "function check(ok, value) {",
            "  if (",
            "    ok && (value != null)",
            "  ) /[\"]/.test(value); /*",
            "  comment body",
            "  */",
            "}",
        ];
        assert_eq!(cut("javascript", &if_regex_closed), 8);
        let for_await_regex = [
            "async function run(xs) {",
            "  for await (const x of xs) /[\"]/.test(x); /*",
            "  inside comment",
        ];
        assert_eq!(cut("javascript", &for_await_regex), 2);
        // Plain expression paren still divides, including across a line break.
        let expr_div = ["const r = (a + b) / 2; /*", "inside comment"];
        assert_eq!(cut("javascript", &expr_div), 1);
        let multiline_expr_div = [
            "function sample(a, b) {",
            "  const value = (a + b)",
            "    / 2; /*",
            "    first line of the comment",
            "    second line of the comment",
        ];
        assert_eq!(cut("javascript", &multiline_expr_div), 3);
        let multiline_prop_div = [
            "function sample(obj) {",
            "  const value = obj.",
            "    return / 2; /*",
            "    inside comment",
        ];
        assert_eq!(cut("javascript", &multiline_prop_div), 3);
        let multiline_if_regex = [
            "function check(ok, value) {",
            "  if (ok)",
            "    /[\"]/.test(value); /*",
            "    inside comment",
        ];
        assert_eq!(cut("javascript", &multiline_if_regex), 3);
        // Postfix `++` and `--` end an expression, so a following `/` divides (same or next line).
        let postfix_inc = ["const y = x++ / 2; /*", "inside comment"];
        assert_eq!(cut("javascript", &postfix_inc), 1);
        let postfix_dec = ["const y = x-- / 2; /*", "inside comment"];
        assert_eq!(cut("javascript", &postfix_dec), 1);
        let multiline_postfix_inc = [
            "function step(x) {",
            "  const y = x++",
            "    / 2; /*",
            "    inside comment",
        ];
        assert_eq!(cut("javascript", &multiline_postfix_inc), 3);
        let multiline_postfix_dec = [
            "function step(x) {",
            "  const y = x--",
            "    / 2; /*",
            "    inside comment",
        ];
        assert_eq!(cut("javascript", &multiline_postfix_dec), 3);
        // Postfix `++` followed by binary `+` still allows a regex literal.
        let postfix_plus_regex = [
            "function step(x, s) {",
            "  const y = x++ + /[\"]/.test(s); /*",
            "  inside comment",
        ];
        assert_eq!(cut("javascript", &postfix_plus_regex), 2);
        // Object-literal `{}` ends an expression, so `/` divides; statement block `{}` allows regex.
        let obj_div = [
            "function sample() {",
            "  const y = {} / 2; /*",
            "  inside comment",
        ];
        assert_eq!(cut("javascript", &obj_div), 2);
        let obj_div_closed = [
            "function sample() {",
            "  const y = { a: 1 } / 2; /*",
            "  inside comment",
            "  */",
            "  return y;",
            "}",
        ];
        assert_eq!(cut("javascript", &obj_div_closed), 7);
        let block_then_regex = [
            "function sample(ok, s) {",
            "  if (ok) { run(); }",
            "  /[\"]/.test(s); /*",
            "  inside comment",
        ];
        assert_eq!(cut("javascript", &block_then_regex), 3);
    }

    #[test]
    fn lifetimes_chars_and_plain_text_classify_cleanly() {
        let rust = [
            "fn f<'a>(x: &'a str) -> char { '\\u{1F600}' }",
            "",
            "// tail",
        ];
        assert_eq!(cut("rust", &rust), 2);
        assert_eq!(cut("rust", &["let c = '\"';", "let d = 2;"]), 3);
        assert_eq!(cut("markdown", &["# Title", "text /* x", "", ""]), 3);
        assert_eq!(cut("rust", &["", "// only trivia"]), 1);
    }
}
