//! Shared declaration traversal for the additional compiled grammars.
use std::{collections::BTreeSet, io};
use tree_sitter::Node;

use super::elide::{LeafSpan, emit_leaf};
use super::fold::{
    FoldCtx, PackedBlock, SigStyle, check_deadline, format_full_block, join_enclosing, line_count,
    match_target_symbol, node_slice, within_depth,
};

pub(super) fn fold_tree(
    root: Node<'_>,
    ctx: FoldCtx<'_>,
    blocks: &mut Vec<PackedBlock>,
    found: &mut BTreeSet<String>,
) -> io::Result<()> {
    visit(root, ctx, blocks, found, 0, None)
}

fn visit(
    n: Node<'_>,
    ctx: FoldCtx<'_>,
    blocks: &mut Vec<PackedBlock>,
    found: &mut BTreeSet<String>,
    depth: usize,
    scope: Option<&str>,
) -> io::Result<()> {
    check_deadline(ctx.deadline)?;
    if !within_depth(depth) {
        return Err(io::Error::other("pack: declaration nesting too deep"));
    }
    let mut child_scope = None;
    if let Some(decl) = myelum_syntax::declaration(n, ctx.src.as_bytes()) {
        let start = n.start_position().row + 1;
        let end = n.end_position().row + 1;
        if scope.is_none() {
            ctx.declare(decl.name);
        }
        if match_target_symbol(ctx.mode, decl.name, scope, found) {
            if n.has_error() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "selected declaration has syntax errors",
                ));
            }
            let full = format_full_block(ctx.display_path, start, end, node_slice(n, ctx.src));
            blocks.push(
                PackedBlock::verbatim(full, start, end)
                    .numbered(ctx.aux.numbered, ctx.display_path),
            );
            return Ok(());
        }
        let head = ctx.src.get(n.start_byte()..decl.end).unwrap_or(decl.name);
        let sig = || {
            format!(
                "// {}:{start} {} … // {} lines{}",
                ctx.display_path,
                head.split_whitespace().collect::<Vec<_>>().join(" "),
                line_count(n),
                ctx.fold_word()
            )
        };
        let symbol_only = matches!(ctx.mode, super::fold::FileMode::TargetSymbols(_));
        if !decl.container && !symbol_only {
            let span = LeafSpan::new(n, None, None, Some(decl.name));
            blocks.push(emit_leaf(ctx, &span, "", SigStyle::Js, sig));
            return Ok(());
        }
        if !symbol_only {
            blocks.push(PackedBlock::folded(sig()));
        }
        child_scope = join_enclosing(scope, Some(decl.name));
    }
    let mut cursor = n.walk();
    for child in n.named_children(&mut cursor) {
        visit(
            child,
            ctx,
            blocks,
            found,
            depth + 1,
            child_scope.as_deref().or(scope),
        )?;
    }
    Ok(())
}
