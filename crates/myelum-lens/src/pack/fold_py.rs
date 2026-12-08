//! Deterministic tree-sitter AST folding for Python source files.

use super::elide::{LeafSpan, emit_leaf};
use super::fold::{
    FoldCtx, Gutter, PackedBlock, SigStyle, Trivia, append_children, byte_slice, check_deadline,
    collapse_signature_for, extract_body_safety_comments, format_indented_full_block, hidden_by,
    hidden_in, join_enclosing, line_count, match_target_symbol, node_slice, within_depth,
};
use super::omit::{OmitKind, OmitRun};
use std::{collections::BTreeSet, fmt::Write as _, io};
use tree_sitter::Node;

#[derive(Clone, Copy)]
struct Scope<'a> {
    enclosing: Option<&'a str>,
    indent: &'a str,
    depth: usize,
}

fn collapse(raw: &str) -> String {
    collapse_signature_for(raw, SigStyle::Python)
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
    let mut omitted = OmitRun::new(ctx, scope.indent, SigStyle::Python);
    for i in 0..container.child_count() {
        if i % 64 == 0 {
            check_deadline(ctx.deadline)?;
        }
        let Some(node) = container.child(i) else {
            continue;
        };
        if node.kind() == "comment" {
            trivia.push_comment(node, ctx.src, false);
            continue;
        }
        if matches!(node.kind(), "import_statement" | "import_from_statement") {
            trivia.reset();
            omitted.push(node, OmitKind::Imports, blocks);
            continue;
        }
        trivia.detach_if_blank(node, ctx.src);
        let mut item_trivia = std::mem::take(&mut trivia);
        let (span_node, def_node) = if node.kind() == "decorated_definition" {
            for j in 0..node.child_count() {
                if let Some(ch) = node.child(j)
                    && ch.kind() == "decorator"
                {
                    item_trivia.push_tag(ch, ctx.src, SigStyle::Python);
                }
            }
            let Some(def) = node.child_by_field_name("definition") else {
                continue;
            };
            (node, def)
        } else {
            (node, node)
        };

        let name = def_node
            .child_by_field_name("name")
            .map(|n| node_slice(n, ctx.src).trim().to_owned())
            .filter(|s| !s.is_empty());

        if let Some(ref sym) = name {
            if scope.depth == 0 {
                ctx.declare(sym);
            }
            if match_target_symbol(ctx.mode, sym, scope.enclosing, found) {
                omitted.flush(blocks);
                blocks.push(emit_full(span_node, &item_trivia, ctx, scope.indent));
                continue;
            }
        }

        match def_node.kind() {
            "function_definition" => {
                omitted.flush(blocks);
                let head_end = def_node.child_by_field_name("body").map(|body| {
                    body.start_position()
                        .row
                        .max(span_node.start_position().row + 1)
                });
                let span = LeafSpan::new(span_node, item_trivia.start(), head_end, name.as_deref());
                blocks.push(emit_leaf(
                    ctx,
                    &span,
                    scope.indent,
                    SigStyle::Python,
                    || fold_fn(span_node, def_node, &item_trivia, ctx, scope.indent),
                ));
            }
            "class_definition" => {
                omitted.flush(blocks);
                let child_enc = join_enclosing(scope.enclosing, name.as_deref());
                let next = Scope {
                    enclosing: child_enc.as_deref(),
                    ..scope
                };
                blocks.push(fold_class(
                    span_node,
                    def_node,
                    &item_trivia,
                    ctx,
                    next,
                    found,
                )?);
            }
            _ if node.is_named() => omitted.push(node, OmitKind::Other, blocks),
            _ => {}
        }
    }
    omitted.flush(blocks);
    Ok(())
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
        "#",
    );
    PackedBlock::verbatim(text, start_line, end_line).numbered(ctx.aux.numbered, ctx.display_path)
}

fn fold_fn(
    span_node: Node<'_>,
    def_node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    indent: &str,
) -> String {
    let line = span_node.start_position().row + 1;
    let mut out = String::new();
    let Some(body) = def_node.child_by_field_name("body") else {
        trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "#");
        let _ = write!(out, "{indent}{}", collapse(node_slice(def_node, ctx.src)));
        return out;
    };
    let body_safety = extract_body_safety_comments(node_slice(body, ctx.src), SigStyle::Python);
    trivia.write_header(&mut out, ctx.display_path, line, indent, &body_safety, "#");
    let mut sig = collapse(byte_slice(
        ctx.src,
        def_node.start_byte(),
        body.start_byte(),
    ));
    if !sig.ends_with(':') {
        sig.push(':');
    }
    let _ = write!(
        out,
        "{indent}{sig} ... # {} lines{}",
        line_count(body),
        ctx.fold_word()
    );
    out
}

fn fold_class(
    span_node: Node<'_>,
    def_node: Node<'_>,
    trivia: &Trivia,
    ctx: FoldCtx<'_>,
    scope: Scope<'_>,
    found: &mut BTreeSet<String>,
) -> io::Result<PackedBlock> {
    let line = span_node.start_position().row + 1;
    let first = trivia.start_line.unwrap_or(line);
    let last = span_node.end_position().row + 1;
    let indent = scope.indent;
    let mut out = String::new();
    trivia.write_header(&mut out, ctx.display_path, line, indent, &[], "#");
    let Some(body) = def_node.child_by_field_name("body") else {
        let _ = write!(out, "{indent}{}", collapse(node_slice(def_node, ctx.src)));
        let hidden = hidden_by(&out, first, last);
        return Ok(PackedBlock::folded(out).covering(first, last, hidden));
    };
    let mut header = collapse(byte_slice(
        ctx.src,
        def_node.start_byte(),
        body.start_byte(),
    ));
    if !header.ends_with(':') {
        header.push(':');
    }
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
    let hidden = if inner.is_empty() {
        line_count(body)
    } else {
        hidden_in(&inner)
    };
    let mut gutter = Gutter::after_header(ctx.display_path);
    if inner.is_empty() {
        let _ = write!(
            out,
            "{indent}{header} ... # {} lines{}",
            line_count(body),
            ctx.fold_word()
        );
    } else {
        let _ = writeln!(out, "{indent}{header}");
        gutter = append_children(&mut out, &inner, ctx.display_path);
        out.pop();
    }
    let block = if has_target {
        PackedBlock::target(out)
    } else {
        PackedBlock::folded(out)
    };
    Ok(block.covering(first, last, hidden).with_gutter(gutter))
}
