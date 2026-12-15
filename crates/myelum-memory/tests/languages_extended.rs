#![allow(clippy::expect_used, reason = "test fixtures must parse")]
use engram::source::{parser::extract_symbols, paths::FileSkipReason};
use myelum_core::SourceLanguage::*;

#[test]
fn shared_grammars_index_declarations_and_exclude_bodies() {
    for (lang, src) in [
        (Kotlin, "class Panel { fun update(): Int = 987654 }\n"),
        (Java, "class Panel { int update() { return 987654; } }"),
        (Go, "package main\nfunc update() int { return 987654 }\n"),
        (C, "int *update(void) { return 987654; }"),
        (Cpp, "struct Panel { int update() { return 987654; } };"),
        (CSharp, "class Panel { int update() => 987654; }"),
        (Ruby, "class Panel\n  def update\n    987654\n  end\nend\n"),
        (
            Php,
            "<?php class Panel { function update() { return 987654; } }",
        ),
        (
            Swift,
            "struct Panel { func update() -> Int { return 987654 } }\n",
        ),
    ] {
        let symbols = extract_symbols(lang, src).expect("valid source");
        assert!(
            symbols.iter().any(|d| !d.is_call && d.name == "update"),
            "{lang:?} missing update"
        );
        for s in symbols {
            assert!(!s.signature.contains("987654"), "{lang:?} body leaked");
        }
    }
}

#[test]
fn kotlin_extensions_overloads_calls_and_source_locations() {
    let src = "package sample\nobject Panel {\n  @JvmStatic\n  fun String.title(text: String = \"omitted\") = paint(text)\n  fun title(n: Int) { paint(n) }\n}\n";
    let syms = extract_symbols(Kotlin, src).expect("valid Kotlin");
    let matches = syms
        .iter()
        .filter(|s| s.name == "title")
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 2);
    assert_eq!((matches[0].first_line, matches[0].last_line), (3, 4));
    assert_eq!(matches[0].enclosing_symbol.as_deref(), Some("Panel"));
    assert!(!matches[0].signature.contains("omitted"));
    assert!(!matches[0].signature.contains("paint"));
    assert_eq!(
        syms.iter()
            .filter(|s| s.is_call
                && s.name == "paint"
                && s.enclosing_symbol.as_deref() == Some("title"))
            .count(),
        2
    );
}

#[test]
fn kotlin_retry_preserves_original_offsets_and_rejects_broken_trees() {
    let src = "class Inline { fun tick() {} }\nfun update(where: String) {\n    if (where == \"a\") tick()\n    val box = get() as Box\n    (box.child<View>(\"label\")).text = where\n}\n";
    let symbols = extract_symbols(Kotlin, src).expect("valid inline Kotlin");
    assert!(
        symbols
            .iter()
            .any(|s| s.name == "tick" && s.first_line == 1)
    );
    assert!(
        symbols
            .iter()
            .any(|s| s.name == "update" && s.last_line == 6 && s.signature.contains("where"))
    );
    assert_eq!(
        extract_symbols(Kotlin, "class Broken { fun missing( { }").expect_err("broken Kotlin"),
        FileSkipReason::ParseError
    );
}
