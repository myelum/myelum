//! Deterministic tree-sitter AST folding for Rust source files.

use super::elide::{LeafSpan, emit_leaf};
use super::fold::{
    FoldCtx, Gutter, PackedBlock, SigStyle, Trivia, append_children, byte_slice, check_deadline,
    format_indented_full_block, hidden_by, hidden_in, join_enclosing, match_target_symbol,
    node_slice, within_depth,
};
use super::omit::{OmitKind, OmitRun};
use super::rust_items::{
    collapse, extract_type_ident, fold_const, fold_function, fold_macro, fold_macro_call,
    fold_record, fold_simple, fold_test_mod, item_name, macro_call,
};
use std::{collections::BTreeSet, fmt::Write as _, io};
use tree_sitter::Node;

#[derive(Clone, Copy)]
struct Scope<'a> {
    enclosing: Option<&'a str>,
    alt_enclosing: Option<&'a str>,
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
        alt_enclosing: None,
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
    let mut omitted = OmitRun::new(ctx, scope.indent, SigStyle::Rust);
    for i in 0..container.child_count() {
        if i % 64 == 0 {
            check_deadline(ctx.deadline)?;
        }
        let Some(node) = container.child(i) else {
            continue;
        };
        match node.kind() {
            "line_comment" | "block_comment" => {
                trivia.push_comment(node, ctx.src, true);
                continue;
            }
            "attribute_item" => {
                trivia.push_tag(node, ctx.src, SigStyle::Rust);
                continue;
            }
            "inner_attribute_item" | "empty_statement" | "{" | "}" | ";" => {
                trivia.reset();
                continue;
            }
            "use_declaration" | "extern_crate_declaration" => {
                trivia.reset();
                omitted.push(node, OmitKind::Uses, blocks);
                continue;
            }
            _ => {}
        }
        trivia.detach_if_blank(node, ctx.src);
        let item_trivia = std::mem::take(&mut trivia);
        match render_item(node, &item_trivia, ctx, scope, found)? {
            Some(rendered) => {
                omitted.flush(blocks);
                blocks.push(rendered);
            }
            None if node.is_named() => omitted.push(node, OmitKind::Other, blocks),
            None => {}
        }
    }
    omitted.flush(blocks);
    Ok(())
}

/// Renders a leaf item through the ladder: full, windowed around kept lines, or folded.
fn leaf(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    scope: Scope<'_>,
    fold: impl FnOnce() -> String,
) -> PackedBlock {
    let name = item_name(node, ctx.src);
    let head_end = node
        .child_by_field_name("body")
        .map(|body| body.start_position().row + 1);
    let span =
        LeafSpan::new(node, trivia.start(), head_end, name.as_deref()).test(trivia.marks_test());
    emit_leaf(ctx, &span, scope.indent, SigStyle::Rust, fold)
}

fn render_item(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    scope: Scope<'_>,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<PackedBlock>> {
    let name = item_name(node, ctx.src);
    if let Some(ref sym) = name {
        if scope.depth == 0 {
            ctx.declare(sym);
        }
        let m1 = match_target_symbol(ctx.mode, sym, scope.enclosing, found);
        let m2 = scope
            .alt_enclosing
            .is_some_and(|alt| match_target_symbol(ctx.mode, sym, Some(alt), found));
        if m1 || m2 {
            return Ok(Some(emit_full_item(node, trivia, ctx, scope.indent)));
        }
    }

    let indent = scope.indent;
    let block = match node.kind() {
        "function_item" => leaf(node, trivia, ctx, scope, || {
            fold_function(node, trivia, ctx, indent)
        }),
        "function_signature_item" | "type_item" | "associated_type" => {
            leaf(node, trivia, ctx, scope, || {
                fold_simple(node, trivia, ctx, indent)
            })
        }
        "struct_item" | "union_item" => leaf(node, trivia, ctx, scope, || {
            fold_record(node, trivia, ctx, indent, "field_declaration", "fields")
        }),
        "enum_item" => leaf(node, trivia, ctx, scope, || {
            fold_record(node, trivia, ctx, indent, "enum_variant", "variants")
        }),
        "const_item" | "static_item" => leaf(node, trivia, ctx, scope, || {
            fold_const(node, trivia, ctx, indent)
        }),
        "macro_definition" => leaf(node, trivia, ctx, scope, || {
            fold_macro(node, trivia, ctx, indent)
        }),
        "trait_item" | "foreign_mod_item" => {
            let child_enc = join_enclosing(scope.enclosing, name.as_deref());
            let next = Scope {
                enclosing: child_enc.as_deref(),
                alt_enclosing: None,
                ..scope
            };
            return fold_container(node, trivia, ctx, next, found);
        }
        "impl_item" => return fold_impl(node, trivia, ctx, scope, found),
        "mod_item" => return fold_mod_item(node, trivia, ctx, scope, found),
        _ => {
            let Some(call) = macro_call(node) else {
                return Ok(None);
            };
            leaf(node, trivia, ctx, scope, || {
                fold_macro_call(node, call, trivia, ctx, indent)
            })
        }
    };
    Ok(Some(block))
}

fn fold_impl(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    scope: Scope<'_>,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<PackedBlock>> {
    let type_name = node
        .child_by_field_name("type")
        .and_then(|n| extract_type_ident(n, ctx.src));
    let trait_name = node
        .child_by_field_name("trait")
        .and_then(|n| extract_type_ident(n, ctx.src));
    let type_enc = join_enclosing(scope.enclosing, type_name.as_deref());
    let trait_enc = trait_name
        .as_deref()
        .and_then(|t| join_enclosing(scope.enclosing, Some(t)));
    let next = Scope {
        enclosing: type_enc.as_deref(),
        alt_enclosing: trait_enc.as_deref(),
        ..scope
    };
    fold_container(node, trivia, ctx, next, found)
}

fn emit_full_item(node: Node<'_>, trivia: &Trivia, ctx: FoldCtx<'_>, indent: &str) -> PackedBlock {
    let start_byte = trivia.start_byte.unwrap_or(node.start_byte());
    let start_line = trivia.start_line.unwrap_or(node.start_position().row + 1);
    let end_line = node.end_position().row + 1;
    let text = format_indented_full_block(
        ctx.src,
        start_byte,
        node.end_byte(),
        ctx.display_path,
        start_line,
        end_line,
        indent,
        "//",
    );
    PackedBlock::verbatim(text, start_line, end_line).numbered(ctx.aux.numbered, ctx.display_path)
}

fn fold_container(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    scope: Scope<'_>,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<PackedBlock>> {
    let line = node.start_position().row + 1;
    let (first, last) = (
        trivia.start_line.unwrap_or(line),
        node.end_position().row + 1,
    );
    let indent = scope.indent;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "//");
    let Some(body) = node.child_by_field_name("body") else {
        let _ = write!(out, "{indent}{}", collapse(node_slice(node, ctx.src)));
        let hidden = hidden_by(&out, first, last);
        return Ok(Some(PackedBlock::folded(out).covering(first, last, hidden)));
    };
    let header = collapse(byte_slice(ctx.src, node.start_byte(), body.start_byte()));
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
        let _ = write!(out, "{indent}{header} {{}}");
    } else {
        let _ = writeln!(out, "{indent}{header} {{");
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

fn fold_mod_item(
    node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    scope: Scope<'_>,
    found: &mut BTreeSet<String>,
) -> io::Result<Option<PackedBlock>> {
    let indent = scope.indent;
    let Some(body) = node.child_by_field_name("body") else {
        return Ok(Some(leaf(node, trivia, ctx, scope, || {
            fold_simple(node, trivia, ctx, indent)
        })));
    };
    let mod_name = item_name(node, ctx.src);
    let child_enc = join_enclosing(scope.enclosing, mod_name.as_deref());
    let next = Scope {
        enclosing: child_enc.as_deref(),
        alt_enclosing: None,
        ..scope
    };
    if !trivia.has_cfg_test {
        return fold_container(node, trivia, ctx, next, found);
    }
    // A test module opens up only when a requested target symbol lives inside it.
    if ctx.mode.has_target_symbols() {
        let before = found.len();
        let expanded = fold_container(node, trivia, ctx, next, found)?;
        if found.len() > before {
            return Ok(expanded);
        }
    }
    Ok(Some(leaf(node, trivia, ctx, scope, || {
        fold_test_mod(node, body, trivia, ctx, indent)
    })))
}
