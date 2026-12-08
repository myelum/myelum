//! Deterministic tree-sitter AST folding for TypeScript/TSX and JavaScript/JSX files.

use super::elide::{LeafSpan, emit_leaf};
use super::fold::{
    FoldCtx, Gutter, PackedBlock, SigStyle, Trivia, append_children, byte_slice, check_deadline,
    format_indented_full_block, hidden_by, hidden_in, join_enclosing, match_target_symbol,
    node_slice, within_depth,
};
use super::js_items::{collapse, fold_compact, fold_fn, fold_var, join_prefix};
use super::omit::{OmitKind, OmitRun};
use std::{collections::BTreeSet, fmt::Write as _, io};
use tree_sitter::Node;

#[derive(Clone, Copy)]
struct Scope<'a> {
    enclosing: Option<&'a str>,
    indent: &'a str,
    depth: usize,
}

pub(crate) fn fold_tree(
    root: Node<'_>,
    ctx: FoldCtx<'_>,
    blocks: &mut Vec<PackedBlock>,
    found: &mut BTreeSet<String>,
) -> io::Result<()> {
    let scope = Scope {
        enclosing: None,
        indent: "",
        depth: 0,
    };
    walk_container(root, ctx, scope, blocks, found)
}

fn walk_container(
    container: Node<'_>,
    ctx: FoldCtx<'_>,
    scope: Scope<'_>,
    blocks: &mut Vec<PackedBlock>,
    found: &mut BTreeSet<String>,
) -> io::Result<()> {
    if !within_depth(scope.depth) {
        return Ok(());
    }
    let mut trivia = Trivia::default();
    let mut omitted = OmitRun::new(ctx, scope.indent, SigStyle::Js);
    for i in 0..container.child_count() {
        if i % 64 == 0 {
            check_deadline(ctx.deadline)?;
        }
        let Some(node) = container.child(i) else {
            continue;
        };
        match node.kind() {
            "comment" => {
                trivia.push_comment(node, ctx.src, false);
                continue;
            }
            "decorator" => {
                trivia.push_tag(node, ctx.src, SigStyle::Js);
                continue;
            }
            "import_statement" => {
                trivia.reset();
                omitted.push(node, OmitKind::Imports, blocks);
                continue;
            }
            "{" | "}" | ";" => {
                trivia.reset();
                continue;
            }
            _ => {}
        }
        trivia.detach_if_blank(node, ctx.src);
        let item_trivia = std::mem::take(&mut trivia);
        match render_item(node, &item_trivia, ctx, scope, found)? {
            Some(block) => {
                omitted.flush(blocks);
                blocks.push(block);
            }
            None if node.is_named() => omitted.push(node, OmitKind::Other, blocks),
            None => {}
        }
    }
    omitted.flush(blocks);
    Ok(())
}

fn unwrap_modifiers<'a>(node: Node<'a>, src: &str) -> Option<(Node<'a>, Node<'a>, String)> {
    let mut decl = node;
    for _ in 0..2 {
        match decl.kind() {
            "export_statement" => {
                decl = decl.child_by_field_name("declaration").or_else(|| {
                    (0..decl.child_count())
                        .filter_map(|i| decl.child(i))
                        .find(|c| c.is_named() && c.kind() != "decorator")
                })?;
            }
            "ambient_declaration" => {
                let inner = (0..decl.child_count())
                    .filter_map(|i| decl.child(i))
                    .find(|c| {
                        c.is_named()
                            && !matches!(c.kind(), "comment" | "decorator" | "property_identifier")
                    })?;
                if inner.kind() == "statement_block" {
                    break;
                }
                decl = inner;
            }
            _ => break,
        }
    }
    let prefix = if decl.id() == node.id() {
        String::new()
    } else {
        collapse(byte_slice(src, node.start_byte(), decl.start_byte()))
    };
    Some((node, decl, prefix))
}

fn leaf(
    nodes: (Node<'_>, Node<'_>),
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
    name: Option<&str>,
    fold: impl FnOnce() -> String,
) -> PackedBlock {
    let (span_node, decl_node) = nodes;
    let head_end = decl_node
        .child_by_field_name("body")
        .map(|b| b.start_position().row + 1);
    let span = LeafSpan::new(span_node, trivia.start(), head_end, name);
    emit_leaf(ctx, &span, indent, SigStyle::Js, fold)
}

fn render_item(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    scope: Scope<'_>,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<PackedBlock>> {
    let Some((span_node, decl_node, prefix)) = unwrap_modifiers(node, ctx.src) else {
        return Ok(None);
    };

    let names = item_names(decl_node, ctx.src);
    let mut matched_any = false;
    for sym in &names {
        if scope.depth == 0 {
            ctx.declare(sym);
        }
        if match_target_symbol(ctx.mode, sym, scope.enclosing, found) {
            matched_any = true;
        }
    }
    if matched_any {
        return Ok(Some(emit_full(span_node, trivia, ctx, scope.indent)));
    }
    let primary_name = names.first().map(String::as_str);
    let indent = scope.indent;
    let nodes = (span_node, decl_node);

    match decl_node.kind() {
        "function_declaration" | "generator_function_declaration" | "method_definition" => {
            Ok(Some(leaf(nodes, trivia, ctx, indent, primary_name, || {
                fold_fn(nodes, &prefix, trivia, ctx, indent)
            })))
        }
        "lexical_declaration" | "variable_declaration" => {
            let Some(folded) = fold_var(nodes, &prefix, trivia, ctx, indent) else {
                return Ok(None);
            };
            Ok(Some(leaf(nodes, trivia, ctx, indent, primary_name, || {
                folded
            })))
        }
        "class_declaration"
        | "abstract_class_declaration"
        | "internal_module"
        | "module"
        | "ambient_declaration" => {
            let child_enc = join_enclosing(scope.enclosing, primary_name);
            let next = Scope {
                enclosing: child_enc.as_deref(),
                ..scope
            };
            fold_container(nodes, &prefix, trivia, ctx, next, found)
        }
        "interface_declaration"
        | "enum_declaration"
        | "type_alias_declaration"
        | "function_signature"
        | "abstract_method_signature"
        | "method_signature"
        | "public_field_definition"
        | "field_definition" => Ok(Some(leaf(nodes, trivia, ctx, indent, primary_name, || {
            fold_compact(nodes, trivia, ctx, indent)
        }))),
        _ => Ok(None),
    }
}

fn item_names(node: Node<'_>, src: &str) -> Vec<String> {
    if let Some(n) = node.child_by_field_name("name") {
        let text = node_slice(n, src).trim();
        if !text.is_empty() {
            return vec![text.to_owned()];
        }
    }
    if matches!(node.kind(), "lexical_declaration" | "variable_declaration") {
        let mut names = Vec::new();
        for i in 0..node.child_count() {
            if let Some(decl) = node.child(i)
                && decl.kind() == "variable_declarator"
                && let Some(n) = decl.child_by_field_name("name")
            {
                let text = node_slice(n, src).trim();
                if !text.is_empty() {
                    names.push(text.to_owned());
                }
            }
        }
        return names;
    }
    if node.kind() == "ambient_declaration" {
        for i in 0..node.child_count() {
            if let Some(ch) = node.child(i)
                && ch.kind() == "property_identifier"
            {
                let text = node_slice(ch, src).trim();
                if !text.is_empty() {
                    return vec![text.to_owned()];
                }
            }
        }
    }
    Vec::new()
}

fn emit_full(span_node: Node<'_>, trivia: &Trivia, ctx: FoldCtx<'_>, indent: &str) -> PackedBlock {
    let start_byte = trivia.start_byte.unwrap_or(span_node.start_byte());
    let start_line = trivia
        .start_line
        .unwrap_or(span_node.start_position().row + 1);
    let end_line = span_node.end_position().row + 1;
    let text = format_indented_full_block(
        ctx.src,
        start_byte,
        span_node.end_byte(),
        ctx.display_path,
        start_line,
        end_line,
        indent,
        "//",
    );
    PackedBlock::verbatim(text, start_line, end_line).numbered(ctx.aux.numbered, ctx.display_path)
}

fn fold_container(
    (span_node, decl_node): (Node<'_>, Node<'_>),
    prefix: &str,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    scope: Scope<'_>,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<PackedBlock>> {
    let line = span_node.start_position().row + 1;
    let first = trivia.start_line.unwrap_or(line);
    let last = span_node.end_position().row + 1;
    let indent = scope.indent;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let body = decl_node.child_by_field_name("body").or_else(|| {
        (0..decl_node.child_count())
            .filter_map(|i| decl_node.child(i))
            .find(|c| c.kind() == "statement_block")
    });
    let Some(body) = body else {
        let _ = write!(out, "{indent}{}", collapse(node_slice(span_node, ctx.src)));
        let hidden = hidden_by(&out, first, last);
        return Ok(Some(PackedBlock::folded(out).covering(first, last, hidden)));
    };
    let sig = collapse(byte_slice(
        ctx.src,
        decl_node.start_byte(),
        body.start_byte(),
    ));
    let head = join_prefix(prefix, &sig);
    let child_indent = format!("{indent}  ");
    let mut inner = Vec::new();
    let before = found.len();
    let child_scope = Scope {
        indent: &child_indent,
        depth: scope.depth + 1,
        ..scope
    };
    walk_container(body, ctx, child_scope, &mut inner, found)?;
    let has_target = found.len() > before || inner.iter().any(|b| b.is_target);
    if has_target {
        let (targets, siblings): (Vec<_>, Vec<_>) = inner.into_iter().partition(|b| b.is_target);
        inner = targets.into_iter().chain(siblings).collect();
    }
    let hidden = hidden_in(&inner);
    let mut gutter = Gutter::after_header(ctx.display_path);
    if inner.is_empty() {
        let _ = write!(out, "{indent}{head} {{}}");
    } else {
        let _ = writeln!(out, "{indent}{head} {{");
        gutter = append_children(&mut out, &inner, ctx.display_path);
        let _ = write!(out, "{indent}}}");
    }
    let block = if has_target {
        PackedBlock::target(out)
    } else {
        PackedBlock::folded(out)
    };
    Ok(Some(
        block.covering(first, last, hidden).with_gutter(gutter),
    ))
}
