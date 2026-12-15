#![forbid(unsafe_code)]
//! Structural adapters shared by Memory's verified outlines and Lens's symbol selector.
//! Only inspect syntax nodes. No guessed declarations based on line prefixes.

pub mod kotlin;

use myelum_core::SourceLanguage as Lang;
use tree_sitter::{Language, Node};

pub fn grammar(lang: Lang) -> Option<Language> {
    Some(match lang {
        Lang::Kotlin => tree_sitter_kotlin_sg::LANGUAGE.into(),
        Lang::Java => tree_sitter_java::LANGUAGE.into(),
        Lang::Go => tree_sitter_go::LANGUAGE.into(),
        Lang::C => tree_sitter_c::LANGUAGE.into(),
        Lang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        Lang::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
        Lang::Ruby => tree_sitter_ruby::LANGUAGE.into(),
        Lang::Php => tree_sitter_php::LANGUAGE_PHP.into(),
        Lang::Swift => tree_sitter_swift::LANGUAGE.into(),
        _ => return None,
    })
}

#[derive(Clone, Copy)]
pub struct Decl<'a> {
    pub kind: &'static str,
    pub name: &'a str,
    pub end: usize,
    pub container: bool,
}

fn direct<'a>(node: Node<'a>, kinds: &[&str]) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|n| kinds.contains(&n.kind()))
}

fn c_name(mut n: Node<'_>) -> Option<Node<'_>> {
    for _ in 0..32 {
        if matches!(
            n.kind(),
            "identifier" | "field_identifier" | "operator_name" | "destructor_name"
        ) {
            return Some(n);
        }
        n = n
            .child_by_field_name("declarator")
            .or_else(|| n.child_by_field_name("name"))
            .or_else(|| {
                (n.kind() == "parenthesized_declarator")
                    .then(|| n.named_child(0))
                    .flatten()
            })?;
    }
    None
}

pub fn declaration<'a>(n: Node<'_>, src: &'a [u8]) -> Option<Decl<'a>> {
    if n.kind() == "property_declaration"
        && n.parent()
            .is_some_and(|p| matches!(p.kind(), "source_file" | "class_body"))
    {
        let binding = direct(n, &["variable_declaration"])?;
        let name = direct(binding, &["simple_identifier"])?
            .utf8_text(src)
            .ok()?
            .trim_matches('`');
        if name.is_empty() || name.contains(['\n', '\r']) {
            return None;
        }
        return Some(Decl {
            kind: "property",
            name,
            end: binding.end_byte(),
            container: false,
        });
    }
    let (kind, container) = match n.kind() {
        "function_declaration"
        | "function_definition"
        | "method_declaration"
        | "local_function_statement"
        | "singleton_method"
        | "method"
        | "constructor_declaration"
        | "protocol_function_declaration" => ("fn", false),
        "class_declaration" | "record_declaration" | "class_specifier" | "class" => ("class", true),
        "object_declaration" | "companion_object" => ("object", true),
        "struct_declaration" | "struct_specifier" => ("struct", true),
        "enum_declaration" | "enum_specifier" => ("enum", true),
        "module" | "namespace_definition" | "namespace_declaration" => ("module", true),
        "interface_declaration" | "protocol_declaration" => ("interface", true),
        "type_spec" | "type_alias" | "typealias_declaration" => ("type", false),
        _ => return None,
    };
    let id = n
        .child_by_field_name("name")
        .or_else(|| n.child_by_field_name("declarator").and_then(c_name))
        .or_else(|| direct(n, &["simple_identifier", "type_identifier"]))?;
    if id.is_missing() || id.has_error() {
        return None;
    }
    let name = id.utf8_text(src).ok()?.trim_matches('`');
    if name.is_empty() || name.contains(['\n', '\r']) {
        return None;
    }
    let body = n.child_by_field_name("body").or_else(|| {
        direct(
            n,
            &[
                "class_body",
                "enum_class_body",
                "function_body",
                "block",
                "arrow_expression_clause",
                "field_declaration_list",
                "compound_statement",
                "body_statement",
                "declaration_list",
                "statements",
            ],
        )
    });
    let end = body.map_or_else(
        || {
            if container || matches!(n.kind(), "type_spec" | "type_alias") {
                id.end_byte()
            } else {
                n.end_byte()
            }
        },
        |body| body.start_byte(),
    );
    Some(Decl {
        kind,
        name,
        end,
        container,
    })
}

pub fn callee(n: Node<'_>) -> Option<Node<'_>> {
    match n.kind() {
        "call_expression" | "invocation_expression" | "function_call_expression" => n
            .child_by_field_name("function")
            .or_else(|| n.named_child(0)),
        "method_invocation" | "member_call_expression" | "scoped_call_expression" => {
            n.child_by_field_name("name")
        }
        "call" => n.child_by_field_name("method"),
        _ => None,
    }
}
