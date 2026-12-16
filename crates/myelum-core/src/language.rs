//! Single-source language classification and capability registry shared across Myelum crates.
//!
//! Unifies file-extension mapping between `myelum-memory` (tree-sitter indexing/outline)
//! and `myelum-cli` (`myelum map`), and classifies known unsupported source languages so
//! callers receive explicit, non-silent diagnostics instead of silent empty output.

use std::collections::BTreeMap;
use std::fmt::Display;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Capabilities supported for a classified language in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LanguageCapabilities {
    pub index: bool,
    pub pack: bool,
    pub map: bool,
    pub imports: bool,
    pub rules: bool,
}

/// Classification of one path or extension against the unified language registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathLanguage {
    /// Recognized source language supported by this build.
    Supported(SourceLanguage),
    /// Recognized programming language without compiled-in support (canonical lowercase id).
    Unsupported(&'static str),
    /// Non-source file (documentation, config, data, binary, or no extension).
    NonSource,
}

// Keep classification, diagnostics, map tags and the public inventory in lockstep.
macro_rules! languages {
    ($($kind:ident => ($id:literal, $tag:literal, [$($ext:literal),+])) ,+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub enum SourceLanguage { $(#[serde(rename=$id)] $kind),+ }
        pub const SUPPORTED_LANGUAGES: &[SourceLanguage] = &[$(SourceLanguage::$kind),+];
        pub const SUPPORTED_LANGUAGE_IDS: &[&str] = &[$($id),+];
        pub const SUPPORTED_EXTENSIONS: &[&str] = &[$($($ext),+),+];
        impl SourceLanguage {
            #[must_use]
            pub const fn id(self) -> &'static str { match self { $(Self::$kind => $id),+ } }
            #[must_use]
            pub const fn map_family_tag(self) -> &'static str { match self { $(Self::$kind => $tag),+ } }
            #[must_use]
            pub const fn extensions(self) -> &'static [&'static str] { match self { $(Self::$kind => &[$($ext),+]),+ } }
        }
        fn match_supported_ext(ext: &str) -> Option<SourceLanguage> {
            match ext { $($($ext)|+ => Some(SourceLanguage::$kind),)+ _ => None }
        }
    };
}

languages! {
    Rust => ("rust","rs",["rs"]),
    TypeScript => ("typescript","ts",["ts","mts","cts"]),
    Tsx => ("tsx","ts",["tsx"]),
    JavaScript => ("javascript","ts",["js","mjs","cjs"]),
    Jsx => ("jsx","ts",["jsx"]),
    Python => ("python","py",["py","pyi"]),
    Sql => ("sql","sql",["sql"]),
    Kotlin => ("kotlin","kt",["kt","kts"]),
    Java => ("java","java",["java"]),
    Go => ("go","go",["go"]),
    C => ("c","c",["c","h"]),
    Cpp => ("cpp","cpp",["cc","cpp","cxx","c++","hh","hpp","hxx","h++"]),
    CSharp => ("csharp","cs",["cs","csx"]),
    Ruby => ("ruby","rb",["rb","rake","gemspec"]),
    Php => ("php","php",["php","phtml"]),
    Swift => ("swift","swift",["swift"]),
}

impl SourceLanguage {
    /// Honest capability matrix for this language in the current build.
    #[must_use]
    pub const fn capabilities(self) -> LanguageCapabilities {
        match self {
            Self::Rust
            | Self::TypeScript
            | Self::Tsx
            | Self::JavaScript
            | Self::Jsx
            | Self::Python => LanguageCapabilities {
                index: true,
                pack: true,
                map: true,
                imports: true,
                rules: true,
            },
            _ => LanguageCapabilities {
                index: true,
                pack: true,
                map: true,
                imports: false,
                rules: false,
            },
        }
    }
}

impl PathLanguage {
    /// Returns the supported language if this classification is `Supported`.
    #[must_use]
    pub const fn supported(self) -> Option<SourceLanguage> {
        match self {
            Self::Supported(lang) => Some(lang),
            Self::Unsupported(_) | Self::NonSource => None,
        }
    }

    /// Returns the canonical lowercase identifier if this classification is `Unsupported`.
    #[must_use]
    pub const fn unsupported_id(self) -> Option<&'static str> {
        match self {
            Self::Unsupported(id) => Some(id),
            Self::Supported(_) | Self::NonSource => None,
        }
    }

    /// Returns the build capability matrix for this classification.
    #[must_use]
    pub const fn capabilities(self) -> LanguageCapabilities {
        match self {
            Self::Supported(lang) => lang.capabilities(),
            Self::Unsupported(_) | Self::NonSource => LanguageCapabilities {
                index: false,
                pack: false,
                map: false,
                imports: false,
                rules: false,
            },
        }
    }
}

/// Structured language coverage diagnostics captured during a repository walk or scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanDiagnostics {
    pub candidates: usize,
    pub supported_candidates: usize,
    pub supported_files: usize,
    pub unsupported_languages: BTreeMap<String, usize>,
    pub parse_failures: usize,
    pub excluded: usize,
    pub incomplete: bool,
}

impl ScanDiagnostics {
    /// Records one supported candidate file discovered before read/parse filtering.
    pub fn record_supported_candidate(&mut self) {
        self.candidates = self.candidates.saturating_add(1);
        self.supported_candidates = self.supported_candidates.saturating_add(1);
    }

    /// Records one recognized unsupported source file discovered after exclusion filtering.
    pub fn record_unsupported(&mut self, language_id: &str) {
        self.candidates = self.candidates.saturating_add(1);
        let count = self
            .unsupported_languages
            .entry(language_id.to_owned())
            .or_insert(0);
        *count = count.saturating_add(1);
    }

    /// Returns `true` when at least one known unsupported source language file was detected.
    #[must_use]
    pub fn has_unsupported(&self) -> bool {
        !self.unsupported_languages.is_empty()
    }

    /// Formats deterministic `"lang (count)"` summary text (e.g. `"dart (82), scala (4)"`).
    #[must_use]
    pub fn format_unsupported_summary(&self) -> String {
        format_unsupported_counts(&self.unsupported_languages)
    }
}

/// Formats an ordered language-count map as `"dart (82), scala (4)"` (or `"none"` when empty).
#[must_use]
pub fn format_unsupported_counts<V: Copy + Display>(counts: &BTreeMap<String, V>) -> String {
    if counts.is_empty() {
        return "none".to_owned();
    }
    let mut out = String::new();
    for (idx, (lang, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(lang);
        out.push_str(" (");
        out.push_str(&count.to_string());
        out.push(')');
    }
    out
}

/// Classifies a single file extension (without leading dot, ASCII case-insensitive).
#[must_use]
pub fn classify_extension(ext: &str) -> PathLanguage {
    if ext.is_empty() || ext.len() > 16 || !ext.is_ascii() {
        return PathLanguage::NonSource;
    }
    let mut buf = [0u8; 16];
    for (dst, &b) in buf.iter_mut().zip(ext.as_bytes()) {
        *dst = b.to_ascii_lowercase();
    }
    let Ok(lower) = std::str::from_utf8(&buf[..ext.len()]) else {
        return PathLanguage::NonSource;
    };
    if let Some(supported) = match_supported_ext(lower) {
        return PathLanguage::Supported(supported);
    }
    match match_unsupported_ext(lower) {
        Some(id) => PathLanguage::Unsupported(id),
        None => PathLanguage::NonSource,
    }
}

fn match_unsupported_ext(ext: &str) -> Option<&'static str> {
    match ext {
        "zig" => Some("zig"),
        "scala" | "sc" => Some("scala"),
        "dart" => Some("dart"),
        "lua" => Some("lua"),
        "ex" | "exs" => Some("elixir"),
        "erl" | "hrl" => Some("erlang"),
        "hs" | "lhs" => Some("haskell"),
        "ml" | "mli" => Some("ocaml"),
        "fs" | "fsi" | "fsx" => Some("fsharp"),
        "clj" | "cljs" | "cljc" => Some("clojure"),
        "groovy" | "gradle" => Some("groovy"),
        "m" | "mm" => Some("objc"),
        "pl" | "pm" => Some("perl"),
        "r" | "rmd" => Some("r"),
        "jl" => Some("julia"),
        "nim" => Some("nim"),
        "sol" => Some("solidity"),
        "proto" => Some("protobuf"),
        "vue" => Some("vue"),
        "svelte" => Some("svelte"),
        "elm" => Some("elm"),
        "gleam" => Some("gleam"),
        "odin" => Some("odin"),
        "cr" => Some("crystal"),
        "pas" | "pp" => Some("pascal"),
        "f90" | "f95" | "f03" | "f08" | "for" => Some("fortran"),
        "cob" | "cbl" => Some("cobol"),
        "asm" => Some("assembly"),
        "sh" | "bash" | "zsh" | "fish" => Some("shell"),
        "ps1" | "psm1" => Some("powershell"),
        "tf" | "tfvars" => Some("hcl"),
        _ => None,
    }
}

/// Classifies a file path by its filename extension (dotfiles like `.go` return `NonSource`).
#[must_use]
pub fn classify_path(path: &str) -> PathLanguage {
    let Some(ext) = Path::new(path).extension().and_then(|e| e.to_str()) else {
        return PathLanguage::NonSource;
    };
    classify_extension(ext)
}

/// Maps a file path to its compiled-in supported `SourceLanguage`, if supported.
#[must_use]
pub fn supported_language_for_path(path: &str) -> Option<SourceLanguage> {
    classify_path(path).supported()
}

/// Maps a file path to its canonical unsupported language identifier, if recognized as unsupported.
#[must_use]
pub fn unsupported_language_for_path(path: &str) -> Option<&'static str> {
    classify_path(path).unsupported_id()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_extensions_map_consistently_and_case_insensitively() {
        let cases = [
            ("src/lib.rs", SourceLanguage::Rust, "rs"),
            ("src/LIB.RS", SourceLanguage::Rust, "rs"),
            ("src/a.ts", SourceLanguage::TypeScript, "ts"),
            ("src/a.mts", SourceLanguage::TypeScript, "ts"),
            ("src/a.cts", SourceLanguage::TypeScript, "ts"),
            ("src/a.tsx", SourceLanguage::Tsx, "ts"),
            ("src/a.js", SourceLanguage::JavaScript, "ts"),
            ("src/a.mjs", SourceLanguage::JavaScript, "ts"),
            ("src/a.cjs", SourceLanguage::JavaScript, "ts"),
            ("src/a.jsx", SourceLanguage::Jsx, "ts"),
            ("src/a.py", SourceLanguage::Python, "py"),
            ("src/a.pyi", SourceLanguage::Python, "py"),
            ("db/schema.sql", SourceLanguage::Sql, "sql"),
            ("db/SCHEMA.SQL", SourceLanguage::Sql, "sql"),
        ];
        for &lang in SUPPORTED_LANGUAGES {
            for ext in lang.extensions() {
                let name = format!("Example.{}", ext.to_ascii_uppercase());
                assert_eq!(supported_language_for_path(&name), Some(lang));
                assert_eq!(unsupported_language_for_path(&name), None);
            }
        }
        for (path, expected, tag) in cases {
            assert_eq!(
                supported_language_for_path(path),
                Some(expected),
                "unexpected supported language for {path}"
            );
            assert_eq!(expected.map_family_tag(), tag);
            assert!(expected.capabilities().index);
            assert!(expected.capabilities().map);
            assert_eq!(unsupported_language_for_path(path), None);
        }
    }

    #[test]
    fn unsupported_languages_and_non_source_files_classify_cleanly() {
        let unsupported = [("build.zig", "zig")];
        for (path, expected_id) in unsupported {
            assert_eq!(
                classify_path(path),
                PathLanguage::Unsupported(expected_id),
                "expected unsupported {expected_id} for {path}"
            );
            assert!(!classify_path(path).capabilities().index);
            assert!(!classify_path(path).capabilities().map);
        }

        for non_source in [
            "README.md",
            "docs/guide.txt",
            "Cargo.toml",
            "go.mod",
            "go.sum",
            "package.json",
            "Makefile",
            ".go",
            ".rs",
            "config.yaml",
        ] {
            assert_eq!(
                classify_path(non_source),
                PathLanguage::NonSource,
                "expected NonSource for {non_source}"
            );
        }
    }

    #[test]
    fn scan_diagnostics_formats_sorted_summary() {
        let mut diag = ScanDiagnostics::default();
        assert_eq!(diag.format_unsupported_summary(), "none");
        diag.record_unsupported("zig");
        diag.record_unsupported("dart");
        diag.record_unsupported("dart");
        diag.record_supported_candidate();
        assert_eq!(diag.candidates, 4);
        assert_eq!(diag.supported_candidates, 1);
        assert_eq!(diag.format_unsupported_summary(), "dart (2), zig (1)");
    }
}
