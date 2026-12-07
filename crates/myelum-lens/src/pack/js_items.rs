//! Signature folds for TypeScript/JavaScript leaf items.

use super::fold::{
    FoldCtx, SigStyle, Trivia, byte_slice, collapse_signature_for, extract_body_safety_comments,
    line_count, node_slice,
};
use std::fmt::Write as _;
use tree_sitter::Node;

pub(super) fn collapse(raw: &str) -> String {
    collapse_signature_for(raw, SigStyle::Js)
}

pub(super) fn join_prefix(prefix: &str, sig: &str) -> String {
    if prefix.is_empty() {
        sig.to_owned()
    } else {
        format!("{prefix} {sig}")
    }
}

pub(super) fn fold_fn(
    (span_node, decl_node): (Node<'_>, Node<'_>),
    prefix: &str,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> String {
    let line = span_node.start_position().row + 1;
    let mut out = String::new();
    let Some(body) = decl_node.child_by_field_name("body") else {
        trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
        let _ = write!(out, "{indent}{}", collapse(node_slice(span_node, ctx.src)));
        return out;
    };
    let body_safety = extract_body_safety_comments(node_slice(body, ctx.src), SigStyle::Js);
    trivia.write_header(&mut out, ctx.display_path, line, indent, &body_safety, "//");
    let sig = collapse(byte_slice(
        ctx.src,
        decl_node.start_byte(),
        body.start_byte(),
    ));
    let head = join_prefix(prefix, &sig);
    let _ = write!(
        out,
        "{indent}{head} {{ /* ... {} lines{} */ }}",
        line_count(body),
        ctx.fold_word()
    );
    out
}

pub(super) fn fold_var(
    (span_node, decl_node): (Node<'_>, Node<'_>),
    prefix: &str,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> Option<String> {
    let line = span_node.start_position().row + 1;
    let declarators: Vec<Node<'_>> = (0..decl_node.child_count())
        .filter_map(|i| decl_node.child(i))
        .filter(|c| c.kind() == "variable_declarator")
        .collect();
    if declarators.is_empty() {
        return None;
    }
    let mut body_safety = Vec::new();
    let mut rendered = Vec::with_capacity(declarators.len());
    let mut folded_any = false;
    for declarator in &declarators {
        let (piece, was_folded) =
            fold_declarator(*declarator, ctx.src, ctx.fold_word(), &mut body_safety);
        folded_any |= was_folded;
        rendered.push(piece);
    }
    if !folded_any {
        let compact = collapse(node_slice(span_node, ctx.src));
        if compact.len() <= 140 {
            let mut out = String::new();
            trivia.write_header(&mut out, ctx.display_path, line, indent, &body_safety, "//");
            let _ = write!(out, "{indent}{compact}");
            return Some(out);
        }
    }
    let kw = collapse(byte_slice(
        ctx.src,
        decl_node.start_byte(),
        declarators[0].start_byte(),
    ));
    let head = join_prefix(prefix, &kw);
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &body_safety, "//");
    let suffix = if declarators.len() > 1 || !rendered[0].ends_with('}') {
        ";"
    } else {
        ""
    };
    let _ = write!(out, "{indent}{head} {}{suffix}", rendered.join(", "));
    Some(out)
}

fn fold_declarator(
    declarator: Node<'_>,
    src: &str,
    fold_word: &str,
    safety: &mut Vec<String>,
) -> (String, bool) {
    if let Some(val) = declarator.child_by_field_name("value")
        && matches!(
            val.kind(),
            "arrow_function" | "function_expression" | "generator_function"
        )
        && let Some(body) = val.child_by_field_name("body")
    {
        safety.extend(extract_body_safety_comments(
            node_slice(body, src),
            SigStyle::Js,
        ));
        let sig = collapse(byte_slice(src, declarator.start_byte(), body.start_byte()));
        if body.kind() == "statement_block" {
            return (
                format!(
                    "{sig} {{ /* ... {} lines{fold_word} */ }}",
                    line_count(body)
                ),
                true,
            );
        }
        let compact = collapse(node_slice(declarator, src));
        if compact.len() <= 140 && line_count(body) == 1 {
            return (compact, false);
        }
        return (
            format!("{sig} /* ... {} lines{fold_word} */", line_count(body)),
            true,
        );
    }
    let compact = collapse(node_slice(declarator, src));
    if compact.len() <= 100 && line_count(declarator) == 1 {
        return (compact, false);
    }
    if let Some(val) = declarator.child_by_field_name("value") {
        let lhs = collapse(byte_slice(src, declarator.start_byte(), val.start_byte()));
        return (
            format!("{lhs} /* ... {} lines{fold_word} */", line_count(val)),
            true,
        );
    }
    (compact, false)
}

pub(super) fn fold_compact(
    (span_node, decl_node): (Node<'_>, Node<'_>),
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> String {
    let line = span_node.start_position().row + 1;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let compact = collapse(node_slice(span_node, ctx.src));
    if compact.len() <= 180 {
        let _ = write!(out, "{indent}{compact}");
    } else if let Some(body) = decl_node.child_by_field_name("body") {
        let head = collapse(byte_slice(
            ctx.src,
            span_node.start_byte(),
            body.start_byte(),
        ));
        let _ = write!(
            out,
            "{indent}{head} {{ /* ... {} lines{} */ }}",
            line_count(body),
            ctx.fold_word()
        );
    } else {
        let _ = write!(out, "{indent}{compact}");
    }
    out
}
