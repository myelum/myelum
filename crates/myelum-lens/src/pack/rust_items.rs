//! Signature folds for Rust leaf items (functions, records, constants, macros).

use super::fold::{
    FoldCtx, SigStyle, Trivia, byte_slice, collapse_signature_for, extract_body_safety_comments,
    line_count, node_slice,
};
use std::fmt::Write as _;
use tree_sitter::Node;

const MAX_INLINE_RECORD_BYTES: usize = 160;
const MAX_INLINE_RECORD_MEMBERS: usize = 4;
const MAX_SKELETON_NAMES: usize = 8;
const MAX_INLINE_MACRO_BYTES: usize = 140;

pub(super) fn collapse(raw: &str) -> String {
    collapse_signature_for(raw, SigStyle::Rust)
}

pub(super) fn item_name(node: Node<'_>, src: &str) -> Option<String> {
    if node.kind() == "impl_item" {
        return node
            .child_by_field_name("type")
            .and_then(|n| extract_type_ident(n, src));
    }
    let text = node_slice(node.child_by_field_name("name")?, src).trim();
    (!text.is_empty()).then(|| text.to_owned())
}

pub(super) fn extract_type_ident(node: Node<'_>, src: &str) -> Option<String> {
    match node.kind() {
        "generic_type" | "reference_type" | "pointer_type" => node
            .child_by_field_name("type")
            .and_then(|inner| extract_type_ident(inner, src)),
        "scoped_type_identifier" => node
            .child_by_field_name("name")
            .map(|n| node_slice(n, src).trim().to_owned())
            .filter(|s| !s.is_empty()),
        "parenthesized_type" => (0..node.child_count())
            .filter_map(|i| node.child(i))
            .filter(Node::is_named)
            .find_map(|child| extract_type_ident(child, src)),
        "type_identifier" | "primitive_type" => {
            let text = node_slice(node, src).trim();
            (!text.is_empty()).then(|| text.to_owned())
        }
        _ => {
            let raw = node_slice(node, src).trim();
            let base = raw.split('<').next().unwrap_or(raw).trim();
            let short = base.rsplit("::").next().unwrap_or(base).trim();
            (!short.is_empty()).then(|| short.to_owned())
        }
    }
}

pub(super) fn fold_function(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    let Some(body) = node.child_by_field_name("body") else {
        trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
        let _ = write!(out, "{indent}{}", collapse(node_slice(node, ctx.src)));
        return out;
    };
    let body_safety = extract_body_safety_comments(node_slice(body, ctx.src), SigStyle::Rust);
    trivia.write_header(&mut out, ctx.display_path, line, indent, &body_safety, "//");
    let sig = collapse(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
    let _ = write!(
        out,
        "{indent}{sig} {{ /* ... {} lines{} */ }}",
        line_count(body),
        ctx.fold_word()
    );
    out
}

pub(super) fn fold_simple(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let _ = write!(out, "{indent}{}", collapse(node_slice(node, ctx.src)));
    out
}

pub(super) fn fold_const(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let full = collapse(node_slice(node, ctx.src));
    if full.len() <= 140 && line_count(node) == 1 {
        let _ = write!(out, "{indent}{full}");
        return out;
    }
    if let Some(val) = node.child_by_field_name("value") {
        let prefix = collapse(byte_slice(ctx.src, node.start_byte(), val.start_byte()));
        let _ = write!(
            out,
            "{indent}{prefix} /* ... {} lines{} */;",
            line_count(val),
            ctx.fold_word()
        );
        return out;
    }
    let _ = write!(out, "{indent}{full}");
    out
}

pub(super) fn fold_macro(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let name = node
        .child_by_field_name("name")
        .map_or("_", |n| node_slice(n, ctx.src).trim());
    let _ = write!(
        out,
        "{indent}macro_rules! {name} {{ /* ... {} lines{} */ }}",
        line_count(node),
        ctx.fold_word()
    );
    out
}

pub(super) fn fold_record(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
    member_kind: &str,
    label: &str,
) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let Some(body) = node.child_by_field_name("body") else {
        let _ = write!(out, "{indent}{}", collapse(node_slice(node, ctx.src)));
        return out;
    };
    let compact = collapse(node_slice(node, ctx.src));
    if body.kind() == "ordered_field_declaration_list" {
        let mut cursor = body.walk();
        let field_count = body.children_by_field_name("type", &mut cursor).count();
        if compact.len() <= MAX_INLINE_RECORD_BYTES && field_count <= MAX_INLINE_RECORD_MEMBERS {
            let _ = write!(out, "{indent}{compact}");
            return out;
        }
        let header = collapse(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
        let tail = collapse(byte_slice(ctx.src, body.end_byte(), node.end_byte()));
        let tail_sep = if tail.is_empty() || tail.starts_with(';') {
            ""
        } else {
            " "
        };
        let _ = write!(
            out,
            "{indent}{header}(/* ... {field_count} fields */){tail_sep}{tail}"
        );
        return out;
    }
    let mut names = Vec::new();
    for i in 0..body.child_count() {
        if let Some(child) = body.child(i)
            && child.kind() == member_kind
            && let Some(n) = child.child_by_field_name("name")
        {
            names.push(node_slice(n, ctx.src).trim());
        }
    }
    if compact.len() <= MAX_INLINE_RECORD_BYTES && names.len() <= MAX_INLINE_RECORD_MEMBERS {
        let _ = write!(out, "{indent}{compact}");
        return out;
    }
    let header = collapse(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
    let summary = if names.len() <= MAX_SKELETON_NAMES {
        names.join(", ")
    } else {
        format!(
            "{}, /* ... {} {label} total */",
            names[..MAX_SKELETON_NAMES].join(", "),
            names.len()
        )
    };
    let _ = write!(out, "{indent}{header} {{ {summary} }}");
    out
}

/// The macro invocation behind an item-position macro statement, if `node` is one.
pub(super) fn macro_call(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "macro_invocation" => Some(node),
        "expression_statement" => node
            .named_child(0)
            .filter(|inner| inner.kind() == "macro_invocation"),
        _ => None,
    }
}

/// Folds an item-position macro call (`thread_local! { ... }`) to its name and line count.
pub(super) fn fold_macro_call(
    node: Node<'_>,
    call: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let compact = collapse(node_slice(node, ctx.src));
    if line_count(node) == 1 && compact.len() <= MAX_INLINE_MACRO_BYTES {
        let _ = write!(out, "{indent}{compact}");
        return out;
    }
    let name = call
        .child_by_field_name("macro")
        .map_or("_", |n| node_slice(n, ctx.src).trim());
    let _ = write!(
        out,
        "{indent}{name}! {{ /* ... {} lines{} */ }}",
        line_count(node),
        ctx.fold_word()
    );
    out
}

/// Folds a `#[cfg(test)]` module to one line.
pub(super) fn fold_test_mod(
    node: Node<'_>,
    body: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> String {
    let line = node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let header = collapse(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
    let _ = write!(
        out,
        "{indent}{header} {{ /* ... {} lines{} */ }}",
        line_count(body),
        ctx.fold_word()
    );
    out
}
