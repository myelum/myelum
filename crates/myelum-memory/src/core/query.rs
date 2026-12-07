//! FR2a: relaxed recall query terms (stop words dropped, identifier parts added) for the single
//! labeled retry after a zero-hit literal first page.

use std::collections::BTreeSet;

use crate::core::ident::split_identifier;

/// Common English words dropped from relaxed retry terms; identifier parts are never filtered.
pub const STOP_WORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "do", "does", "find", "for", "from", "how",
    "in", "into", "is", "it", "me", "of", "on", "or", "show", "that", "the", "this", "to", "was",
    "what", "when", "where", "which", "who", "why", "with",
];

/// Builds the ORed term list for one relaxed recall retry: lower-cased whitespace terms minus
/// stop words, each kept term plus its [`split_identifier`] parts (parts are never stop-filtered),
/// deduped in first-seen order. `None` when no term remains, or the retry would repeat the literal
/// query: one distinct term, nothing dropped, nothing split. Two or more terms ORed are a different
/// query from the literal AND.
#[must_use]
pub fn relaxed_terms(q: &str) -> Option<Vec<String>> {
    let (out, dropped) = split_terms(q);
    // A split adds a second term, so a single term with nothing dropped is the literal one.
    if out.is_empty() || (out.len() == 1 && !dropped) {
        return None;
    }
    Some(out)
}

/// The one term [`relaxed_terms`] refuses because relaxing leaves it unchanged. Only symbol
/// recall retries it: that retry also searches file path parts.
#[must_use]
pub fn lone_term(q: &str) -> Option<String> {
    let (mut out, dropped) = split_terms(q);
    if out.len() == 1 && !dropped {
        out.pop()
    } else {
        None
    }
}

/// The deduped relaxed terms of `q`, and whether a stop word was dropped.
fn split_terms(q: &str) -> (Vec<String>, bool) {
    let mut out: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut dropped = false;
    for raw in q.split_whitespace() {
        let term = raw.to_lowercase();
        if STOP_WORDS.contains(&term.as_str()) {
            dropped = true;
            continue;
        }
        // Split the caller's spelling before lowercasing: case boundaries vanish otherwise.
        let parts = split_identifier(raw);
        for t in std::iter::once(term).chain(parts) {
            if seen.insert(t.clone()) {
                out.push(t);
            }
        }
    }
    (out, dropped)
}

#[cfg(test)]
mod tests {
    use super::{lone_term, relaxed_terms};

    fn terms(q: &str) -> Vec<String> {
        relaxed_terms(q).unwrap_or_default()
    }

    #[test]
    fn drops_stop_words_and_keeps_content_terms() {
        assert_eq!(
            terms("move tab into new workspace"),
            ["move", "tab", "new", "workspace"]
        );
        assert_eq!(terms("find the sheet loader"), ["sheet", "loader"]);
        assert_eq!(terms("find loader"), ["loader"]);
    }

    #[test]
    fn adds_identifier_parts_without_stop_filtering_them() {
        assert_eq!(
            terms("move_tab_to_workspace"),
            ["move_tab_to_workspace", "move", "tab", "to", "workspace"]
        );
        assert_eq!(
            terms("parse_HTTP_request"),
            ["parse_http_request", "parse", "http", "request"]
        );
        assert_eq!(terms("init_index"), ["init_index", "init", "index"]);
    }

    #[test]
    fn splits_the_original_spelling_before_lowercasing() {
        assert_eq!(terms("loadCache"), ["loadcache", "load", "cache"]);
        assert_eq!(terms("ReadCache"), ["readcache", "read", "cache"]);
        assert_eq!(terms("readCACHE"), ["readcache", "read", "cache"]);
        assert_eq!(terms("HTTPServer"), ["httpserver", "http", "server"]);
    }

    #[test]
    fn ors_distinct_words_when_nothing_is_dropped_or_split() {
        assert_eq!(terms("move tab"), ["move", "tab"]);
        assert_eq!(terms("Sheet  loader"), ["sheet", "loader"]);
        // Punctuation inside one word splits it, so the OR retry differs from the literal AND.
        assert_eq!(terms("cart.total"), ["cart.total", "cart", "total"]);
    }

    #[test]
    fn none_when_the_retry_would_repeat_the_literal_query() {
        assert!(relaxed_terms("loader").is_none());
        assert!(relaxed_terms("tab Tab").is_none());
        assert!(relaxed_terms("->").is_none());
    }

    #[test]
    fn none_when_no_terms_remain_or_query_empty() {
        assert!(relaxed_terms("the and of").is_none());
        assert!(relaxed_terms("").is_none());
        assert!(relaxed_terms("   ").is_none());
    }

    #[test]
    fn lone_term_only_when_relaxing_changes_nothing() {
        assert_eq!(lone_term("Cart").as_deref(), Some("cart"));
        for q in ["move tab", "move_tab", "find loader", "the", ""] {
            assert!(lone_term(q).is_none(), "{q}");
        }
    }

    #[test]
    fn dedups_in_first_seen_order() {
        assert_eq!(terms("the tab tab"), ["tab"]);
        assert_eq!(terms("tab move_tab"), ["tab", "move_tab", "move"]);
    }
}
