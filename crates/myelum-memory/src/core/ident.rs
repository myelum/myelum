//! Pure identifier and path sub-word splitter feeding the L2 `symbol_fts.parts` and
//! `file_path_fts.path_parts` columns.

use std::collections::BTreeSet;

/// Splits an identifier on non-alphanumeric separators (`_`, `$`, `::`), case boundaries
/// (`camelCase`, `PascalCase`, `ACRONYMWord`) and letter/digit boundaries; parts are lower-cased.
#[must_use]
pub fn split_identifier(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut parts = Vec::new();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            flush_part(&mut parts, &mut cur);
            continue;
        }
        let prev = i.checked_sub(1).map(|j| chars[j]);
        if prev.is_some_and(|p| is_part_boundary(p, c, chars.get(i + 1).copied())) {
            flush_part(&mut parts, &mut cur);
        }
        cur.extend(c.to_lowercase());
    }
    flush_part(&mut parts, &mut cur);
    parts
}

/// Returns the space-joined parts stored in `symbol_fts.parts`, or an empty string when the
/// parts add nothing beyond the `name` column's own single lower-cased token.
#[must_use]
pub fn identifier_parts_text(name: &str) -> String {
    if name.is_ascii() {
        return identifier_parts_ascii(name);
    }
    let joined = split_identifier(name).join(" ");
    if joined == name.to_lowercase() {
        String::new()
    } else {
        joined
    }
}

fn identifier_parts_ascii(name: &str) -> String {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return String::new();
    }
    // Single-pass scan for pure ASCII identifiers: avoids `Vec<char>` + `Vec<String>` allocations
    // and returns `String::new()` with zero heap allocation when `name` is already a single token.
    let mut needs_split = false;
    let mut prev_alnum = false;
    for (i, &b) in bytes.iter().enumerate() {
        if !b.is_ascii_alphanumeric() {
            needs_split = true;
            break;
        }
        if prev_alnum && is_ascii_part_boundary(bytes[i - 1], b, bytes.get(i + 1).copied()) {
            needs_split = true;
            break;
        }
        prev_alnum = true;
    }
    if !needs_split {
        return String::new();
    }
    let mut out = String::with_capacity(bytes.len() + 4);
    let mut in_part = false;
    for (i, &b) in bytes.iter().enumerate() {
        if !b.is_ascii_alphanumeric() {
            in_part = false;
            continue;
        }
        let boundary =
            in_part && is_ascii_part_boundary(bytes[i - 1], b, bytes.get(i + 1).copied());
        if (!in_part || boundary) && !out.is_empty() {
            out.push(' ');
        }
        out.push(b.to_ascii_lowercase() as char);
        in_part = true;
    }
    if out.is_empty() || out.eq_ignore_ascii_case(name) {
        String::new()
    } else {
        out
    }
}

fn is_ascii_part_boundary(prev: u8, c: u8, next: Option<u8>) -> bool {
    prev.is_ascii_digit() != c.is_ascii_digit()
        || (prev.is_ascii_lowercase() && c.is_ascii_uppercase())
        || (prev.is_ascii_uppercase()
            && c.is_ascii_uppercase()
            && next.is_some_and(|n| n.is_ascii_lowercase()))
}

/// Splits a relative file path on `/`, `.`, `_`, `-` and camelCase/digit boundaries via
/// [`split_identifier`], lowercases, deduplicates in first-seen order, and space-joins them.
#[must_use]
pub fn path_parts_text(rel_path: &str) -> String {
    let parts = split_identifier(rel_path);
    let mut seen = BTreeSet::new();
    let mut out = String::new();
    for part in &parts {
        if seen.insert(part.as_str()) {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(part);
        }
    }
    out
}

fn is_part_boundary(prev: char, c: char, next: Option<char>) -> bool {
    if !prev.is_alphanumeric() {
        return false;
    }
    prev.is_numeric() != c.is_numeric()
        || (prev.is_lowercase() && c.is_uppercase())
        || (prev.is_uppercase() && c.is_uppercase() && next.is_some_and(char::is_lowercase))
}

fn flush_part(parts: &mut Vec<String>, cur: &mut String) {
    if !cur.is_empty() {
        parts.push(std::mem::take(cur));
    }
}

#[cfg(test)]
mod tests {
    use super::{identifier_parts_text, path_parts_text, split_identifier as split};

    #[test]
    fn splits_snake_case() {
        assert_eq!(split("handle_initialize"), ["handle", "initialize"]);
        assert_eq!(
            split("MAX_RECALL_CANDIDATES"),
            ["max", "recall", "candidates"]
        );
    }

    #[test]
    fn splits_camel_and_pascal_case() {
        assert_eq!(split("resolveRootPath"), ["resolve", "root", "path"]);
        assert_eq!(split("SessionState"), ["session", "state"]);
    }

    #[test]
    fn splits_acronym_before_word() {
        assert_eq!(split("parseHTTPRequest"), ["parse", "http", "request"]);
        assert_eq!(split("HTTPServer"), ["http", "server"]);
        assert_eq!(split("getID"), ["get", "id"]);
    }

    #[test]
    fn splits_letter_digit_boundaries() {
        assert_eq!(split("decode_utf8Bytes"), ["decode", "utf", "8", "bytes"]);
        assert_eq!(split("v2Name"), ["v", "2", "name"]);
        assert_eq!(split("sha256"), ["sha", "256"]);
    }

    #[test]
    fn ignores_leading_trailing_and_repeated_separators() {
        assert_eq!(split("__init__"), ["init"]);
        assert_eq!(split("_private__name_"), ["private", "name"]);
        assert_eq!(split("Foo::bar"), ["foo", "bar"]);
        assert!(split("___").is_empty());
        assert!(split("").is_empty());
    }

    #[test]
    fn parts_text_is_empty_when_redundant_with_name() {
        assert_eq!(identifier_parts_text("initialize"), "");
        assert_eq!(identifier_parts_text("Initialize"), "");
        assert_eq!(identifier_parts_text("__init__"), "init");
        assert_eq!(
            identifier_parts_text("handle_initialize"),
            "handle initialize"
        );
        for sample in [
            "",
            "___",
            "a",
            "A",
            "123",
            "sha256",
            "v2Name",
            "HTTPServer",
            "parseHTTPRequest",
            "getID",
            "Foo::bar",
            "MAX_RECALL_CANDIDATES",
            "_private__name_",
            "decode_utf8Bytes",
            "ALLCAPS",
            "aB",
            "ABc",
        ] {
            let joined = split(sample).join(" ");
            let expected = if joined == sample.to_lowercase() {
                String::new()
            } else {
                joined
            };
            assert_eq!(
                identifier_parts_text(sample),
                expected,
                "ASCII fast-path mismatch on {sample:?}"
            );
        }
    }

    #[test]
    fn path_parts_splits_separators_camel_case_and_dedups() {
        assert_eq!(
            path_parts_text("src/sheet/tokenCache-loader_v2.rs"),
            "src sheet token cache loader v 2 rs"
        );
        assert_eq!(
            path_parts_text("src/auth/auth_service.test.ts"),
            "src auth service test ts"
        );
        assert_eq!(path_parts_text("a/b/A.rs"), "a b rs");
        assert_eq!(path_parts_text("///---___"), "");
        assert_eq!(path_parts_text(""), "");
    }
}
