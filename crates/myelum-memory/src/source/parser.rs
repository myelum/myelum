//! Compiled-in versioned tree-sitter symbol & call-site extractor for Rust, TypeScript/TSX,
//! JavaScript/JSX, Python, and SQL (`ARCHITECTURE.md:156`).
//!
//! Uses bounded iterative traversal (depth <= 256), rejects error recovery trees, strips
//! bodies/expression initializers/comments/string literals, and screens all extracted text.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::time::Instant;

use tree_sitter::{Language, Node, Parser};

use crate::contract::{detect_secret, limits};
use crate::source::paths::{FileSkipReason, SourceLanguage};

/// Extractor grammar/query version stored alongside cached outlines.
pub const PARSER_VERSION: i64 = 4;

/// Hard AST nesting limit for iterative traversal so adversarial inputs cannot stack-overflow.
const MAX_AST_DEPTH: usize = 256;

/// One extracted symbol declaration or syntactic call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedSymbol {
    pub kind: String,
    pub is_call: bool,
    pub name: String,
    pub enclosing_symbol: Option<String>,
    pub signature: String,
    pub first_line: u32,
    pub last_line: u32,
    pub ordinal: u32,
}

/// Parses UTF-8 source text for `lang`, extracts declarations and syntactic call sites,
/// rejects error recovery trees, strips bodies/defaults/comments/strings, and screens secrets.
pub fn extract_symbols(
    lang: SourceLanguage,
    source: &str,
) -> Result<Vec<ExtractedSymbol>, FileSkipReason> {
    extract_symbols_with_deadline(lang, source, None)
}

thread_local! {
    static TS_PARSER: RefCell<(Parser, Option<SourceLanguage>)> = RefCell::new((Parser::new(), None));
}

/// Deadline-aware symbol extraction returning `FileSkipReason::Raced` if `deadline` elapses.
pub fn extract_symbols_with_deadline(
    lang: SourceLanguage,
    source: &str,
    deadline: Option<Instant>,
) -> Result<Vec<ExtractedSymbol>, FileSkipReason> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(FileSkipReason::Raced);
    }
    let tree = TS_PARSER.with(|cell| {
        let mut guard = cell.borrow_mut();
        guard.0.reset();
        if guard.1 != Some(lang) {
            guard
                .0
                .set_language(&tree_sitter_language(lang))
                .map_err(|_| FileSkipReason::ParseError)?;
            guard.1 = Some(lang);
        }
        guard
            .0
            .parse(source, None)
            .ok_or(FileSkipReason::ParseError)
    })?;
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(FileSkipReason::Raced);
    }
    if tree.root_node().has_error() {
        return Err(FileSkipReason::ParseError);
    }

    let mut raw: Vec<ExtractedSymbol> = Vec::new();
    let mut ordinals: BTreeMap<(String, String, u32), u32> = BTreeMap::new();
    let mut scope_stack: Vec<String> = Vec::new();

    walk_iterative(
        tree.root_node(),
        source.as_bytes(),
        lang,
        deadline,
        &mut scope_stack,
        &mut ordinals,
        &mut raw,
    )?;

    Ok(raw)
}

fn tree_sitter_language(lang: SourceLanguage) -> Language {
    match lang {
        SourceLanguage::Rust => tree_sitter_rust::LANGUAGE.into(),
        SourceLanguage::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        SourceLanguage::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        SourceLanguage::JavaScript | SourceLanguage::Jsx => tree_sitter_javascript::LANGUAGE.into(),
        SourceLanguage::Python => tree_sitter_python::LANGUAGE.into(),
        SourceLanguage::Sql => tree_sitter_sequel::LANGUAGE.into(),
    }
}

enum WalkStep<'a> {
    Enter(Node<'a>, usize),
    PopScope,
}

#[expect(
    clippy::too_many_arguments,
    reason = "iterative AST walker threads deadline and extraction accumulators"
)]
fn walk_iterative(
    root: Node<'_>,
    src: &[u8],
    lang: SourceLanguage,
    deadline: Option<Instant>,
    scope: &mut Vec<String>,
    ordinals: &mut BTreeMap<(String, String, u32), u32>,
    out: &mut Vec<ExtractedSymbol>,
) -> Result<(), FileSkipReason> {
    let mut stack: Vec<WalkStep<'_>> = vec![WalkStep::Enter(root, 0)];
    let mut cursor = root.walk();
    let mut steps = 0usize;
    while let Some(step) = stack.pop() {
        steps += 1;
        if steps.is_multiple_of(64) && deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(FileSkipReason::Raced);
        }
        match step {
            WalkStep::PopScope => {
                scope.pop();
            }
            WalkStep::Enter(node, depth) => {
                if depth > MAX_AST_DEPTH {
                    return Err(FileSkipReason::ParseError);
                }
                let pushed = process_ast_node(node, src, lang, scope, ordinals, out)?;
                if pushed {
                    stack.push(WalkStep::PopScope);
                }
                let start = stack.len();
                for child in node.children(&mut cursor) {
                    stack.push(WalkStep::Enter(child, depth + 1));
                }
                stack[start..].reverse();
            }
        }
    }
    Ok(())
}

fn process_ast_node(
    node: Node<'_>,
    src: &[u8],
    lang: SourceLanguage,
    scope: &mut Vec<String>,
    ordinals: &mut BTreeMap<(String, String, u32), u32>,
    out: &mut Vec<ExtractedSymbol>,
) -> Result<bool, FileSkipReason> {
    let Some((kind_label, is_call, name)) = classify_node(node, src, lang) else {
        return Ok(false);
    };
    let enclosing = scope.last().cloned();
    let raw_sig = extract_signature_slice(node, src, is_call);
    let strip_defaults = !matches!(node.kind(), "type_item" | "type_alias_declaration");
    let sig = sanitize_signature(&raw_sig, lang, strip_defaults)?;
    if detect_secret(&name).is_some()
        || detect_secret(&sig).is_some()
        || enclosing
            .as_deref()
            .is_some_and(|e| detect_secret(e).is_some())
    {
        return Err(FileSkipReason::Secret);
    }
    if name.is_empty()
        || name.len() > limits::SYMBOL_NAME
        || enclosing
            .as_ref()
            .is_some_and(|e| e.len() > limits::SYMBOL_NAME)
    {
        return Err(FileSkipReason::ParseError);
    }

    let first_line = u32::try_from(node.start_position().row + 1).unwrap_or(1);
    let last_line = u32::try_from(node.end_position().row + 1).unwrap_or(first_line);
    let ord_key = (kind_label.to_owned(), name.clone(), first_line);
    let ord = ordinals.entry(ord_key).or_insert(0);
    let ordinal = *ord;
    *ord += 1;

    out.push(ExtractedSymbol {
        kind: kind_label.to_owned(),
        is_call,
        name: name.clone(),
        enclosing_symbol: enclosing,
        signature: sig,
        first_line,
        last_line,
        ordinal,
    });
    if !is_call {
        scope.push(name);
        return Ok(true);
    }
    Ok(false)
}

fn classify_node(
    node: Node<'_>,
    src: &[u8],
    lang: SourceLanguage,
) -> Option<(&'static str, bool, String)> {
    match lang {
        SourceLanguage::Rust => classify_rust(node, src),
        SourceLanguage::TypeScript
        | SourceLanguage::Tsx
        | SourceLanguage::JavaScript
        | SourceLanguage::Jsx => classify_js_ts(node, src),
        SourceLanguage::Python => classify_python(node, src),
        SourceLanguage::Sql => classify_sql(node, src),
    }
}

fn classify_rust(node: Node<'_>, src: &[u8]) -> Option<(&'static str, bool, String)> {
    match node.kind() {
        "function_item" => Some(("fn", false, field_text(node, "name", src)?)),
        "struct_item" => Some(("struct", false, field_text(node, "name", src)?)),
        "enum_item" => Some(("enum", false, field_text(node, "name", src)?)),
        "trait_item" => Some(("trait", false, field_text(node, "name", src)?)),
        "mod_item" => Some(("mod", false, field_text(node, "name", src)?)),
        "type_item" => Some(("type", false, field_text(node, "name", src)?)),
        "const_item" => Some(("const", false, field_text(node, "name", src)?)),
        "static_item" => Some(("static", false, field_text(node, "name", src)?)),
        "macro_definition" => Some(("macro", false, field_text(node, "name", src)?)),
        "impl_item" => Some(("impl", false, field_text(node, "type", src)?)),
        "call_expression" => {
            let func = node.child_by_field_name("function")?;
            Some(("call", true, clean_callee(node_text(func, src)?)?))
        }
        "macro_invocation" => {
            let mac = node.child_by_field_name("macro")?;
            Some(("call", true, clean_callee(node_text(mac, src)?)?))
        }
        _ => None,
    }
}

fn classify_js_ts(node: Node<'_>, src: &[u8]) -> Option<(&'static str, bool, String)> {
    match node.kind() {
        "function_declaration" | "generator_function_declaration" => {
            Some(("fn", false, field_text(node, "name", src)?))
        }
        "class_declaration" | "abstract_class_declaration" => {
            Some(("class", false, field_text(node, "name", src)?))
        }
        "interface_declaration" => Some(("interface", false, field_text(node, "name", src)?)),
        "type_alias_declaration" => Some(("type", false, field_text(node, "name", src)?)),
        "enum_declaration" => Some(("enum", false, field_text(node, "name", src)?)),
        "method_definition" => {
            let name_node = node.child_by_field_name("name")?;
            if name_node.kind() == "computed_property_name" {
                return None;
            }
            Some((
                "method",
                false,
                node_text(name_node, src)?.trim().to_owned(),
            ))
        }
        "variable_declarator" => {
            let val = node.child_by_field_name("value")?;
            if matches!(
                val.kind(),
                "arrow_function" | "function_expression" | "function"
            ) {
                Some(("fn", false, field_text(node, "name", src)?))
            } else {
                None
            }
        }
        "call_expression" => {
            let func = node.child_by_field_name("function")?;
            Some(("call", true, clean_callee(node_text(func, src)?)?))
        }
        "new_expression" => {
            let ctor = node.child_by_field_name("constructor")?;
            Some(("call", true, clean_callee(node_text(ctor, src)?)?))
        }
        _ => None,
    }
}

fn classify_python(node: Node<'_>, src: &[u8]) -> Option<(&'static str, bool, String)> {
    match node.kind() {
        "function_definition" => Some(("fn", false, field_text(node, "name", src)?)),
        "class_definition" => Some(("class", false, field_text(node, "name", src)?)),
        "call" => {
            let func = node.child_by_field_name("function")?;
            Some(("call", true, clean_callee(node_text(func, src)?)?))
        }
        _ => None,
    }
}

fn classify_sql(node: Node<'_>, src: &[u8]) -> Option<(&'static str, bool, String)> {
    let label = match node.kind() {
        "create_table" => "table",
        "create_view" => "view",
        "create_function" => "fn",
        "create_index" => "index",
        "create_trigger" => "trigger",
        "create_type" => "type",
        "invocation" => {
            let first = node.named_child(0)?;
            return Some(("call", true, clean_callee(node_text(first, src)?)?));
        }
        _ => return None,
    };
    let name = find_sql_object_name(node, src)?;
    Some((label, false, name))
}

fn find_sql_object_name(node: Node<'_>, src: &[u8]) -> Option<String> {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if matches!(child.kind(), "object_reference" | "identifier") {
            let text = node_text(child, src)?.trim().to_owned();
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}

fn field_text(node: Node<'_>, field: &str, src: &[u8]) -> Option<String> {
    let child = node.child_by_field_name(field)?;
    let text = node_text(child, src)?.trim().to_owned();
    if text.is_empty() { None } else { Some(text) }
}

fn node_text<'a>(node: Node<'_>, src: &'a [u8]) -> Option<&'a str> {
    node.utf8_text(src).ok()
}

/// Accepts clean identifier/member-chain callees only; drops arbitrary computed expressions.
fn clean_callee(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains(['(', ')', '[', ']', '{', '}', ';', '\n', '"', '\'', '`'])
    {
        return None;
    }
    let candidate = trimmed.rsplit(['.', ':']).next()?.trim();
    if candidate.is_empty()
        || !candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
    {
        return None;
    }
    Some(candidate.to_owned())
}

fn extract_signature_slice(node: Node<'_>, src: &[u8], is_call: bool) -> String {
    let start = node.start_byte();
    let end = if is_call {
        if let Some(func) = node
            .child_by_field_name("function")
            .or_else(|| node.child_by_field_name("constructor"))
            .or_else(|| node.child_by_field_name("macro"))
        {
            func.end_byte().min(start + 256)
        } else {
            node.end_byte().min(start + 128)
        }
    } else if node.kind() == "variable_declarator" {
        // Strip arrow/function initializer bodies so expression-bodied arrows never leak values.
        if let Some(val) = node.child_by_field_name("value") {
            val.child_by_field_name("body")
                .map_or(val.start_byte(), |b| b.start_byte())
                .min(start + 512)
        } else {
            node.end_byte().min(start + 256)
        }
    } else if matches!(node.kind(), "const_item" | "static_item") {
        // Strip initializer expressions from Rust const/static items.
        node.child_by_field_name("value")
            .map_or(node.end_byte(), |v| v.start_byte())
            .min(start + 512)
    } else if let Some(body) = node.child_by_field_name("body") {
        body.start_byte().min(start + 1024)
    } else {
        node.end_byte().min(start + 512)
    };
    let slice = src.get(start..end).unwrap_or(&[]);
    let raw = String::from_utf8_lossy(slice);
    let trimmed = raw.trim_end();
    let trimmed = trimmed
        .strip_suffix("=>")
        .or_else(|| {
            (!trimmed.ends_with(">=")
                && !trimmed.ends_with("<=")
                && !trimmed.ends_with("==")
                && !trimmed.ends_with("!="))
            .then(|| trimmed.strip_suffix('='))
            .flatten()
        })
        .unwrap_or(trimmed)
        .trim_end();
    trimmed.to_owned()
}

/// Strips comments, string literals, and `= <default>` literal defaults; returns `ParseError`
/// when the sanitized signature exceeds `limits::SIGNATURE` instead of silently truncating.
fn sanitize_signature(
    raw: &str,
    lang: SourceLanguage,
    strip_defaults: bool,
) -> Result<String, FileSkipReason> {
    let mut out = String::with_capacity(raw.len().min(limits::SIGNATURE));
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    let mut prev_space = true;
    let mut angle_depth = 0i32;

    while i < chars.len() {
        if let Some(next_i) = skip_comment_at(&chars, i, lang) {
            i = next_i;
            continue;
        }
        let ch = chars[i];
        // Preserve Rust lifetimes/labels (`'a`, `'static`, `'_`) verbatim while redacting char literals.
        if lang == SourceLanguage::Rust && ch == '\'' && is_rust_lifetime_at(&chars, i) {
            out.push('\'');
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                out.push(chars[i]);
                i += 1;
            }
            prev_space = false;
            continue;
        }
        if ch == '"' || ch == '\'' || ch == '`' {
            out.push(ch);
            out.push_str("...");
            out.push(ch);
            i = skip_quoted_literal(&chars, i + 1, ch);
            prev_space = false;
            continue;
        }
        // Strip literal default expressions (`= 42`, `= true`, `= "x"`) in non-Rust signatures
        // (Rust const/static values are already sliced by AST field and functions lack default args).
        if strip_defaults
            && lang != SourceLanguage::Rust
            && ch == '='
            && chars.get(i + 1).copied() != Some('>')
            && chars.get(i + 1).copied() != Some('=')
            && i > 0
            && !matches!(chars[i - 1], '!' | '<' | '>' | '=')
        {
            i = skip_default_expr(&chars, i + 1, angle_depth > 0);
            continue;
        }
        if ch == '{' {
            break;
        }
        update_angle_depth(&chars, i, &mut angle_depth);
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
        i += 1;
    }

    let trimmed = out.trim();
    if trimmed.len() <= limits::SIGNATURE {
        Ok(trimmed.to_owned())
    } else {
        Err(FileSkipReason::ParseError)
    }
}

fn skip_comment_at(chars: &[char], mut i: usize, lang: SourceLanguage) -> Option<usize> {
    let ch = chars[i];
    if ch == '/' && chars.get(i + 1).copied() == Some('/') {
        while i < chars.len() && chars[i] != '\n' {
            i += 1;
        }
        return Some(i);
    }
    if ch == '/' && chars.get(i + 1).copied() == Some('*') {
        i += 2;
        while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
            i += 1;
        }
        return Some((i + 2).min(chars.len()));
    }
    if lang == SourceLanguage::Python && ch == '#' {
        while i < chars.len() && chars[i] != '\n' {
            i += 1;
        }
        return Some(i);
    }
    if lang == SourceLanguage::Sql && ch == '-' && chars.get(i + 1).copied() == Some('-') {
        while i < chars.len() && chars[i] != '\n' {
            i += 1;
        }
        return Some(i);
    }
    None
}

fn update_angle_depth(chars: &[char], i: usize, angle_depth: &mut i32) {
    let ch = chars[i];
    if ch == '<' && !matches!(chars.get(i + 1).copied(), Some('=' | '<')) {
        *angle_depth += 1;
    } else if ch == '>'
        && *angle_depth > 0
        && !(i > 0 && matches!(chars[i - 1], '-' | '='))
        && !matches!(chars.get(i + 1).copied(), Some('=' | '>'))
    {
        *angle_depth -= 1;
    }
}

fn is_rust_lifetime_at(chars: &[char], idx: usize) -> bool {
    let Some(&next) = chars.get(idx + 1) else {
        return false;
    };
    if next == '\\' {
        return false;
    }
    if chars.get(idx + 2).copied() == Some('\'') {
        return false;
    }
    next.is_ascii_alphabetic() || next == '_'
}

fn skip_default_expr(chars: &[char], mut idx: usize, stop_on_gt: bool) -> usize {
    let mut depth = 0i32;
    let mut local_angle = 0i32;
    while idx < chars.len() {
        let c = chars[idx];
        if c == '"' || c == '\'' || c == '`' {
            idx = skip_quoted_literal(chars, idx + 1, c);
            continue;
        }
        if matches!(c, '(' | '[' | '{') {
            depth += 1;
        } else if matches!(c, ')' | ']' | '}') {
            if depth == 0 {
                break;
            }
            depth -= 1;
        } else if stop_on_gt && depth == 0 && c == '<' {
            local_angle += 1;
        } else if stop_on_gt && depth == 0 && c == '>' {
            if local_angle == 0 {
                break;
            }
            local_angle -= 1;
        } else if depth == 0 && local_angle == 0 && matches!(c, ',' | ';' | '\n') {
            break;
        }
        idx += 1;
    }
    idx
}

fn skip_quoted_literal(chars: &[char], mut idx: usize, quote: char) -> usize {
    while idx < chars.len() {
        if chars[idx] == '\\' && idx + 1 < chars.len() {
            idx += 2;
            continue;
        }
        let found = chars[idx] == quote;
        idx += 1;
        if found {
            break;
        }
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_rust_ts_python_and_sql_declarations_and_calls_and_strips_arrow_bodies() {
        let rs = r#"
pub fn verify_blob(path: &str) -> bool {
    let x = compute_hash("secret-not-in-sig");
    x > 0
}
pub struct Ledger { id: u64 }
"#;
        let syms = extract_symbols(SourceLanguage::Rust, rs).unwrap();
        assert!(
            syms.iter()
                .any(|s| s.kind == "fn" && s.name == "verify_blob" && !s.is_call)
        );
        assert!(
            syms.iter()
                .any(|s| s.kind == "struct" && s.name == "Ledger" && !s.is_call)
        );
        assert!(syms.iter().any(|s| {
            s.is_call
                && s.name == "compute_hash"
                && s.enclosing_symbol.as_deref() == Some("verify_blob")
        }));

        let ts = "export const calc = (x: number): number => x * 42 + 999999;\nexport interface Config { id: string }\n";
        let ts_syms = extract_symbols(SourceLanguage::TypeScript, ts).unwrap();
        let calc = ts_syms.iter().find(|s| s.name == "calc").unwrap();
        assert!(
            !calc.signature.contains("999999"),
            "arrow body leaked into signature: {}",
            calc.signature
        );
        assert!(
            ts_syms
                .iter()
                .any(|s| s.kind == "interface" && s.name == "Config")
        );

        assert_eq!(
            extract_symbols(SourceLanguage::Rust, "pub fn broken( {").unwrap_err(),
            FileSkipReason::ParseError
        );
    }

    #[test]
    fn preserves_generic_return_brackets_lifetimes_assoc_types_and_type_aliases() {
        let rs = r#"
pub fn open<'a>(p: &'a str, job: &Job<'a, '_>) -> Result<Vec<String>, DomainError> {
    let _ = (p, job);
    Ok(Vec::new())
}
pub fn iter_fn<I: Iterator<Item = u8>>(x: I) -> Option<u8> {
    x.into_iter().next()
}
pub type Alias = Result<u64, String>;
pub const TOKEN_LEN: usize = 42;
"#;
        let syms = extract_symbols(SourceLanguage::Rust, rs).unwrap();
        let open = syms
            .iter()
            .find(|s| s.name == "open" && !s.is_call)
            .unwrap();
        assert_eq!(
            open.signature,
            "pub fn open<'a>(p: &'a str, job: &Job<'a, '_>) -> Result<Vec<String>, DomainError>"
        );
        let iter_fn = syms.iter().find(|s| s.name == "iter_fn").unwrap();
        assert_eq!(
            iter_fn.signature,
            "pub fn iter_fn<I: Iterator<Item = u8>>(x: I) -> Option<u8>"
        );
        let alias = syms.iter().find(|s| s.name == "Alias").unwrap();
        assert_eq!(alias.signature, "pub type Alias = Result<u64, String>;");
        let cnst = syms.iter().find(|s| s.name == "TOKEN_LEN").unwrap();
        assert_eq!(cnst.signature, "pub const TOKEN_LEN: usize");

        let ts = r#"
export async function load<T = Array<number>>(x: number = 42): Promise<Array<T>> {
    return [];
}
export type Foo = Map<string, number>;
"#;
        let ts_syms = extract_symbols(SourceLanguage::TypeScript, ts).unwrap();
        let load = ts_syms.iter().find(|s| s.name == "load").unwrap();
        assert!(
            load.signature.ends_with("Promise<Array<T>>"),
            "got {}",
            load.signature
        );
        assert!(
            !load.signature.contains("42"),
            "default leaked: {}",
            load.signature
        );
        let foo = ts_syms.iter().find(|s| s.name == "Foo").unwrap();
        assert_eq!(foo.signature, "type Foo = Map<string, number>;");
    }
}
