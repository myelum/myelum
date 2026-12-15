//! Identifier reference discovery for `engram-lens pack` callers and ladder ranking.

use super::fold::{Lang, check_deadline, node_slice};
use std::{collections::BTreeSet, io, time::Instant};

pub(crate) fn is_ident_kind(lang: Lang, kind: &str) -> bool {
    match lang {
        Lang::Rust => matches!(
            kind,
            "identifier" | "type_identifier" | "field_identifier" | "shorthand_field_identifier"
        ),
        Lang::TypeScript | Lang::Tsx | Lang::JavaScript | Lang::Jsx => matches!(
            kind,
            "identifier"
                | "property_identifier"
                | "type_identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ),
        Lang::Python => kind == "identifier",
        Lang::Extended(_) => matches!(
            kind,
            "simple_identifier"
                | "identifier"
                | "field_identifier"
                | "type_identifier"
                | "name"
                | "constant"
        ),
        Lang::Unsupported => false,
    }
}

pub(crate) fn collect_tree_references(
    root: tree_sitter::Node<'_>,
    src: &str,
    lang: Lang,
    names: &BTreeSet<String>,
    out: &mut BTreeSet<usize>,
    deadline: Instant,
) -> io::Result<()> {
    let mut cursor = root.walk();
    let mut steps = 0usize;
    loop {
        steps += 1;
        if steps.is_multiple_of(4096) {
            check_deadline(deadline)?;
        }
        let node = cursor.node();
        if is_ident_kind(lang, node.kind()) {
            let text = node_slice(node, src).trim();
            if names.contains(text) {
                out.insert(node.start_position().row + 1);
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return Ok(());
            }
        }
    }
}

pub(crate) fn collect_text_references(
    src: &str,
    names: &BTreeSet<String>,
    out: &mut BTreeSet<usize>,
    deadline: Instant,
) -> io::Result<()> {
    for (idx, line) in src.lines().enumerate() {
        if idx.is_multiple_of(512) {
            check_deadline(deadline)?;
        }
        for token in line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if !token.is_empty() && names.contains(token) {
                out.insert(idx + 1);
                break;
            }
        }
    }
    Ok(())
}
