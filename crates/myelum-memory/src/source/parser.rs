//! Versioned symbol and call-site extraction for the shared Myelum language registry.
//!
//! Uses bounded iterative traversal (depth <= 256), rejects error recovery trees, strips
//! bodies/expression initializers/comments/string literals, and screens all extracted text.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ops::ControlFlow;
use std::time::Instant;

use tree_sitter::{Language, Node, ParseOptions, Parser};

use crate::contract::{detect_secret, limits};
use crate::source::paths::{FileSkipReason, SourceLanguage};
use crate::source::signature::{extract_signature_slice, sanitize_signature};
use crate::source::sql_parser::extract_sql_symbols;

/// Extractor grammar/query version stored alongside cached outlines.
pub const PARSER_VERSION: i64 = 12;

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
    if lang == SourceLanguage::Sql {
        return extract_sql_symbols(source, deadline);
    }
    let mut tree = parse_tree_sitter_with_deadline(lang, source, deadline)?;
    if lang == SourceLanguage::Kotlin
        && let Some(retry) = myelum_syntax::kotlin::retry_source(tree.root_node(), source)
    {
        tree = parse_tree_sitter_with_deadline(lang, &retry, deadline)?;
    }
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(FileSkipReason::Raced);
    }
    if tree.root_node().has_error() {
        return Err(FileSkipReason::ParseError);
    }

    let mut raw: Vec<ExtractedSymbol> = Vec::new();
    let mut ordinals: HashMap<(&'static str, &str, u32), u32> = HashMap::new();
    let mut scope_stack: Vec<&str> = Vec::new();

    walk_iterative(
        tree.root_node(),
        source.as_bytes(),
        lang,
        deadline,
        &mut scope_stack,
        &mut ordinals,
        &mut raw,
    )?;
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(FileSkipReason::Raced);
    }

    Ok(raw)
}

/// Direct Java superclass for a missing selector. Match only a top-level class
/// and never infer that it implements the requested method.
#[must_use]
pub fn java_superclass<'a>(source: &'a str, owner: &str) -> Option<&'a str> {
    let tree = parse_tree_sitter_with_deadline(SourceLanguage::Java, source, None).ok()?;
    let root = tree.root_node();
    let mut cursor = root.walk();
    let bytes = source.as_bytes();
    let mut classes = root.named_children(&mut cursor).filter(|n| {
        n.kind() == "class_declaration"
            && n.child_by_field_name("name")
                .and_then(|s| s.utf8_text(bytes).ok())
                == Some(owner)
    });
    let class = classes.next()?;
    if classes.next().is_some() || class.has_error() {
        return None;
    }
    let mut ty = class.child_by_field_name("superclass")?.named_child(0)?;
    if ty.kind() == "generic_type" {
        ty = ty.named_child(0)?;
    }
    if ty.kind() == "scoped_type_identifier" {
        ty = ty.named_child(ty.named_child_count().checked_sub(1)? as u32)?;
    }
    (ty.kind() == "type_identifier")
        .then(|| ty.utf8_text(bytes).ok())
        .flatten()
}

fn parse_tree_sitter_with_deadline(
    lang: SourceLanguage,
    source: &str,
    deadline: Option<Instant>,
) -> Result<tree_sitter::Tree, FileSkipReason> {
    let ts_lang = tree_sitter_language(lang).ok_or(FileSkipReason::Unsupported)?;
    TS_PARSER.with(|cell| {
        let mut guard = cell.borrow_mut();
        guard.0.reset();
        if guard.1 != Some(lang) {
            guard
                .0
                .set_language(&ts_lang)
                .map_err(|_| FileSkipReason::ParseError)?;
            guard.1 = Some(lang);
        }
        let Some(dl) = deadline else {
            return guard
                .0
                .parse(source, None)
                .ok_or(FileSkipReason::ParseError);
        };
        let bytes = source.as_bytes();
        let mut timed_out = false;
        let mut progress = |_state: &tree_sitter::ParseState| {
            if Instant::now() >= dl {
                timed_out = true;
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        };
        let opts = ParseOptions::new().progress_callback(&mut progress);
        let mut read = |offset: usize, _| {
            if offset < bytes.len() {
                &bytes[offset..]
            } else {
                &[]
            }
        };
        let parsed = guard.0.parse_with_options(&mut read, None, Some(opts));
        if timed_out {
            guard.0.reset();
            return Err(FileSkipReason::Raced);
        }
        parsed.ok_or(FileSkipReason::ParseError)
    })
}

fn tree_sitter_language(lang: SourceLanguage) -> Option<Language> {
    match lang {
        SourceLanguage::Rust => Some(tree_sitter_rust::LANGUAGE.into()),
        SourceLanguage::TypeScript => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        SourceLanguage::Tsx => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        SourceLanguage::JavaScript | SourceLanguage::Jsx => {
            Some(tree_sitter_javascript::LANGUAGE.into())
        }
        SourceLanguage::Python => Some(tree_sitter_python::LANGUAGE.into()),
        other => myelum_syntax::grammar(other),
    }
}

enum WalkStep<'a> {
    Enter(Node<'a>, usize),
    PopScope,
}

type ClassifiedNode<'a> = (&'static str, bool, &'a str, Option<usize>);

#[expect(
    clippy::too_many_arguments,
    reason = "iterative AST walker threads deadline and extraction accumulators"
)]
fn walk_iterative<'a>(
    root: Node<'_>,
    src: &'a [u8],
    lang: SourceLanguage,
    deadline: Option<Instant>,
    scope: &mut Vec<&'a str>,
    ordinals: &mut HashMap<(&'static str, &'a str, u32), u32>,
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
                // Preserve exact depth limit even when the child at depth `MAX_AST_DEPTH + 1` is
                // an anonymous token skipped by `named_children`.
                if depth == MAX_AST_DEPTH && node.child_count() > 0 {
                    return Err(FileSkipReason::ParseError);
                }
                if pushed {
                    stack.push(WalkStep::PopScope);
                }
                if node.named_child_count() == 0 {
                    continue;
                }
                let start = stack.len();
                for child in node.named_children(&mut cursor) {
                    stack.push(WalkStep::Enter(child, depth + 1));
                }
                stack[start..].reverse();
            }
        }
    }
    Ok(())
}

fn process_ast_node<'a>(
    node: Node<'_>,
    src: &'a [u8],
    lang: SourceLanguage,
    scope: &mut Vec<&'a str>,
    ordinals: &mut HashMap<(&'static str, &'a str, u32), u32>,
    out: &mut Vec<ExtractedSymbol>,
) -> Result<bool, FileSkipReason> {
    let Some((kind_label, is_call, name, callee_end)) = classify_node(node, src, lang) else {
        return Ok(false);
    };
    // Every `enclosing` entry on `scope` already passed `detect_secret` and `limits::SYMBOL_NAME`
    // when pushed, so re-screening it on nested declarations and call sites is redundant.
    let enclosing = scope.last().copied();
    let raw_sig = extract_signature_slice(node, src, is_call, callee_end);
    let strip_defaults = !matches!(node.kind(), "type_item" | "type_alias_declaration");
    let sig = sanitize_signature(&raw_sig, lang, strip_defaults)?.text;
    if detect_secret(name).is_some() || (sig != name && detect_secret(&sig).is_some()) {
        return Err(FileSkipReason::Secret);
    }
    if name.is_empty() || name.len() > limits::SYMBOL_NAME {
        return Err(FileSkipReason::ParseError);
    }

    let first_line = u32::try_from(node.start_position().row + 1).unwrap_or(1);
    let last_line = u32::try_from(node.end_position().row + 1).unwrap_or(first_line);
    let ord = ordinals.entry((kind_label, name, first_line)).or_insert(0);
    let ordinal = *ord;
    *ord += 1;

    out.push(ExtractedSymbol {
        kind: kind_label.to_owned(),
        is_call,
        name: name.to_owned(),
        enclosing_symbol: enclosing.map(str::to_owned),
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

fn classify_node<'a>(
    node: Node<'_>,
    src: &'a [u8],
    lang: SourceLanguage,
) -> Option<ClassifiedNode<'a>> {
    match lang {
        SourceLanguage::Rust => classify_rust(node, src),
        SourceLanguage::TypeScript
        | SourceLanguage::Tsx
        | SourceLanguage::JavaScript
        | SourceLanguage::Jsx => classify_js_ts(node, src),
        SourceLanguage::Python => classify_python(node, src),
        _ => {
            if let Some(decl) = myelum_syntax::declaration(node, src) {
                Some((decl.kind, false, decl.name, Some(decl.end)))
            } else {
                let func = myelum_syntax::callee(node)?;
                Some((
                    "call",
                    true,
                    clean_callee(node_text(func, src)?)?,
                    Some(func.end_byte()),
                ))
            }
        }
    }
}

fn classify_rust<'a>(node: Node<'_>, src: &'a [u8]) -> Option<ClassifiedNode<'a>> {
    match node.kind() {
        "function_item" => Some(("fn", false, field_text(node, "name", src)?, None)),
        "struct_item" => Some(("struct", false, field_text(node, "name", src)?, None)),
        "enum_item" => Some(("enum", false, field_text(node, "name", src)?, None)),
        "trait_item" => Some(("trait", false, field_text(node, "name", src)?, None)),
        "mod_item" => Some(("mod", false, field_text(node, "name", src)?, None)),
        "type_item" => Some(("type", false, field_text(node, "name", src)?, None)),
        "const_item" => Some(("const", false, field_text(node, "name", src)?, None)),
        "static_item" => Some(("static", false, field_text(node, "name", src)?, None)),
        "macro_definition" => Some(("macro", false, field_text(node, "name", src)?, None)),
        "impl_item" => Some(("impl", false, field_text(node, "type", src)?, None)),
        "call_expression" => {
            let func = node.child_by_field_name("function")?;
            Some((
                "call",
                true,
                clean_callee(node_text(func, src)?)?,
                Some(func.end_byte()),
            ))
        }
        "macro_invocation" => {
            let mac = node.child_by_field_name("macro")?;
            Some((
                "call",
                true,
                clean_callee(node_text(mac, src)?)?,
                Some(mac.end_byte()),
            ))
        }
        _ => None,
    }
}

fn classify_js_ts<'a>(node: Node<'_>, src: &'a [u8]) -> Option<ClassifiedNode<'a>> {
    match node.kind() {
        "function_declaration" | "generator_function_declaration" => {
            Some(("fn", false, field_text(node, "name", src)?, None))
        }
        "class_declaration" | "abstract_class_declaration" => {
            Some(("class", false, field_text(node, "name", src)?, None))
        }
        "interface_declaration" => Some(("interface", false, field_text(node, "name", src)?, None)),
        "type_alias_declaration" => Some(("type", false, field_text(node, "name", src)?, None)),
        "enum_declaration" => Some(("enum", false, field_text(node, "name", src)?, None)),
        "method_definition" => {
            let name_node = node.child_by_field_name("name")?;
            if name_node.kind() == "computed_property_name" {
                return None;
            }
            Some(("method", false, node_text(name_node, src)?.trim(), None))
        }
        "variable_declarator" => {
            let val = node.child_by_field_name("value")?;
            if matches!(
                val.kind(),
                "arrow_function" | "function_expression" | "function"
            ) {
                Some(("fn", false, field_text(node, "name", src)?, None))
            } else {
                None
            }
        }
        "call_expression" => {
            let func = node.child_by_field_name("function")?;
            Some((
                "call",
                true,
                clean_callee(node_text(func, src)?)?,
                Some(func.end_byte()),
            ))
        }
        "new_expression" => {
            let ctor = node.child_by_field_name("constructor")?;
            Some((
                "call",
                true,
                clean_callee(node_text(ctor, src)?)?,
                Some(ctor.end_byte()),
            ))
        }
        _ => None,
    }
}

fn classify_python<'a>(node: Node<'_>, src: &'a [u8]) -> Option<ClassifiedNode<'a>> {
    match node.kind() {
        "function_definition" => Some(("fn", false, field_text(node, "name", src)?, None)),
        "class_definition" => Some(("class", false, field_text(node, "name", src)?, None)),
        "call" => {
            let func = node.child_by_field_name("function")?;
            Some((
                "call",
                true,
                clean_callee(node_text(func, src)?)?,
                Some(func.end_byte()),
            ))
        }
        _ => None,
    }
}

fn field_text<'a>(node: Node<'_>, field: &str, src: &'a [u8]) -> Option<&'a str> {
    let child = node.child_by_field_name(field)?;
    let text = node_text(child, src)?.trim();
    if text.is_empty() { None } else { Some(text) }
}

fn node_text<'a>(node: Node<'_>, src: &'a [u8]) -> Option<&'a str> {
    node.utf8_text(src).ok()
}

/// Accepts clean identifier/member-chain callees only; drops arbitrary computed expressions.
pub(crate) fn clean_callee(raw: &str) -> Option<&str> {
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
    Some(candidate)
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

    #[test]
    fn max_ast_depth_rejects_anonymous_tokens_beyond_256() {
        // Each nested `(` adds 1 AST depth; the innermost `(`/`1`/`)` tokens sit at depth > 256.
        let deep = format!(
            "fn f() {{ let _ = {}1{}; }}",
            "(".repeat(260),
            ")".repeat(260)
        );
        assert_eq!(
            extract_symbols(SourceLanguage::Rust, &deep).unwrap_err(),
            FileSkipReason::ParseError
        );
    }
}
