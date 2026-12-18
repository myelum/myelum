//! Exact identifiers first, one hop of local references second. No model or repository writes.

use myelum_core::supported_language_for_path;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Default)]
pub(super) struct Query {
    files: BTreeSet<String>,
    // Larger weights come from explicit terms, qualified names and code formatting.
    names: BTreeMap<String, u16>,
    owners: BTreeSet<(String, String)>,
    words: BTreeSet<String>,
}

fn ident(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c| !ident(c)).filter(|w| !w.is_empty())
}

fn identifier(name: &str) -> bool {
    name.len() > 1
        && name
            .trim_start_matches('_')
            .starts_with(char::is_alphabetic)
}

fn stem(path: &str) -> &str {
    Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn owner_for<'a>(path: &'a str, owner: Option<&'a str>) -> &'a str {
    match owner {
        Some(s) if path.ends_with(".rs") => owner_name(s),
        Some(s) => s,
        None => stem(path),
    }
}

pub(super) fn owner_name(raw: &str) -> &str {
    let head = raw.split('<').next().unwrap_or(raw).trim();
    let trim_wrap = |c: char| matches!(c, '(' | ')' | '&' | '*') || c.is_whitespace();
    let mut s = head.trim_matches(trim_wrap);
    loop {
        let next = if let Some(rest) = s.strip_prefix('\'') {
            rest.trim_start_matches(ident)
        } else if let Some(rest) = s
            .strip_prefix("mut")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            rest
        } else if let Some(rest) = s
            .strip_prefix("const")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            rest
        } else {
            break;
        };
        s = next.trim_matches(trim_wrap);
    }
    s.rsplit("::").next().unwrap_or(s).trim()
}

impl Query {
    pub fn parse(text: &str, automatic: bool) -> Self {
        let mut q = Self::default();
        for field in text.split_whitespace().take(1024) {
            let code = field.contains('`');
            for part in field.split(|c| !ident(c) && c != '.' && c != ':') {
                q.part(part, field, automatic && !code);
            }
        }
        // Plain prose never triggers an automatic read.
        if automatic
            && q.files.is_empty()
            && q.owners.is_empty()
            && !q.names.values().any(|&v| v >= 7)
        {
            q.names.clear();
        }
        q
    }

    fn part(&mut self, part: &str, field: &str, automatic: bool) {
        let key = part.trim_matches(['.', ':']);
        if key.is_empty() || key.len() > 160 {
            return;
        }
        if supported_language_for_path(key).is_some() && key.contains('.') {
            self.files.insert(key.to_owned());
            self.add(stem(key), 6);
            return;
        }
        let parts: Vec<_> = words(key).collect();
        for pair in parts.windows(2) {
            if pair.iter().all(|n| identifier(n)) {
                self.owners.insert((pair[0].to_owned(), pair[1].to_owned()));
                self.add(pair[0], 6);
                self.add(pair[1], 9);
            }
        }
        for name in parts {
            if !identifier(name) {
                continue;
            }
            let tail = name.chars().skip(1);
            let strong = (tail.clone().any(char::is_uppercase)
                && name.chars().any(char::is_lowercase))
                || name.contains('_');
            let weight = if !automatic {
                10
            } else if strong || field.contains(&format!("{name}(")) {
                7
            } else if name.starts_with(char::is_uppercase)
                && name.len() >= 4
                && name.chars().any(char::is_lowercase)
            {
                3
            } else {
                0
            };
            if weight > 0 {
                self.add(name, weight);
            }
            if name.len() >= 4 {
                self.words.insert(name.to_lowercase());
            }
            self.words.extend(
                engram::core::ident::split_identifier(name)
                    .into_iter()
                    .filter(|sub| sub.len() >= 4),
            );
        }
    }

    fn add(&mut self, name: &str, weight: u16) {
        if self.names.len() < 64 && name.len() >= 2 {
            let entry = self.names.entry(name.to_string()).or_default();
            *entry = (*entry).max(weight);
        }
    }

    pub fn empty(&self) -> bool {
        self.names.is_empty()
    }

    pub fn specific(&self) -> usize {
        self.names.values().filter(|&&w| w >= 7).count()
    }

    pub fn symbol_names(&self) -> Vec<&str> {
        self.names.keys().map(String::as_str).collect()
    }

    pub fn matches_raw_bytes(&self, haystack: &[u8]) -> bool {
        self.names
            .keys()
            .any(|name| contains_subslice(haystack, name.as_bytes()))
    }

    pub fn record_defined_names(&self, text: &str, out: &mut BTreeSet<String>) {
        for (name, &w) in &self.names {
            if w >= 7 && !out.contains(name) && text_defines_symbol(text, name) {
                out.insert(name.clone());
            }
        }
    }

    pub fn has_all_strong_definitions(&self, defined: &BTreeSet<String>) -> bool {
        let strong = self.names.iter().filter(|&(_, &w)| w >= 7).count();
        strong > 0
            && self
                .names
                .iter()
                .all(|(k, &w)| w < 7 || defined.contains(k))
    }

    pub fn affinity(&self, path: &str) -> u16 {
        if self.files.contains(base(path)) {
            return 80;
        }
        let exact = self.names.get(stem(path)).copied().unwrap_or_default() * 5;
        let mut matched = BTreeSet::new();
        for part in engram::core::ident::split_identifier(path) {
            let skip = matches!(
                part.as_str(),
                "crates" | "tests" | "test" | "main" | "core" | "util" | "utils" | "common"
            );
            if part.len() >= 4 && !skip && self.words.contains(&part) {
                matched.insert(part);
            }
        }
        exact.max((matched.len().min(2) as u16) * 25)
    }

    pub fn file_score(&self, path: &str, text: &str) -> u16 {
        let mut score = self.affinity(path);
        let matches = words(text)
            .filter_map(|s| self.names.get_key_value(s))
            .collect::<BTreeMap<_, _>>();
        let definition = matches.keys().any(|k| text_defines_symbol(text, k));
        if definition {
            score += 45;
        }
        if score == 0 && !matches.values().any(|&&v| v >= 6) && matches.len() < 2 {
            return 0;
        }
        for weight in matches.values() {
            score += **weight;
        }
        score
    }

    fn line_score(&self, line: &str) -> u16 {
        words(line)
            .filter_map(|s| self.names.get_key_value(s))
            .collect::<BTreeMap<_, _>>()
            .values()
            .map(|&&n| n)
            .take(5)
            .sum()
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return false;
    };
    if needle.len() > haystack.len() {
        return false;
    }
    let last_start = haystack.len() - needle.len();
    let mut i = 0;
    while i <= last_start {
        if haystack[i] == first && haystack[i + 1..i + needle.len()] == *rest {
            return true;
        }
        i += 1;
    }
    false
}

fn text_defines_symbol(text: &str, name: &str) -> bool {
    const PREFIXES: [&str; 10] = [
        "class ",
        "struct ",
        "enum ",
        "type ",
        "interface ",
        "def ",
        "fn ",
        "fun ",
        "func ",
        "function ",
    ];
    PREFIXES.iter().any(|prefix| {
        let pat = format!("{prefix}{name}");
        text.match_indices(&pat).any(|(idx, _)| {
            text[idx + pat.len()..]
                .chars()
                .next()
                .is_none_or(|c| !ident(c))
        })
    })
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Hit {
    pub score: u16,
    pub file: usize,
    pub start: usize,
    pub end: usize,
}

// All offsets are zero-based, end-exclusive. Always return whole lines.
fn hit(file: usize, score: u16, start: usize, end: usize) -> Hit {
    Hit {
        file,
        score,
        start,
        end,
    }
}

fn window_end(lines: &[&str], start: usize, end: usize, is_type: bool) -> usize {
    if is_type {
        let header = &lines[start..end.min(start + 6)];
        let count = header
            .iter()
            .position(|line| line.contains('{') || line.trim_end().ends_with(':'))
            .map_or(header.len(), |n| n + 1);
        return start + count;
    }
    if end - start > 42 { start + 9 } else { end }
}

fn declarations(
    file: usize,
    path: &str,
    text: &str,
    lines: usize,
    predictions: &mut crate::predict::Signals,
) -> Vec<crate::compute::Decl> {
    let index = crate::compute::declarations(path, text, true).unwrap_or_default();
    predictions.observe(file, &index, lines);
    index
        .into_iter()
        .filter(|s| {
            !s.is_call
                && s.first_line > 0
                && s.first_line <= s.last_line
                && s.last_line as usize <= lines
        })
        .take(2048)
        .collect()
}

pub(super) fn rank(
    source: (usize, &str, &str),
    q: &Query,
    evidence: &mut Vec<(String, Hit)>,
    related: &mut Vec<Hit>,
    predictions: &mut crate::predict::Signals,
) -> Vec<Hit> {
    let (file, path, text) = source;
    let lines: Vec<_> = text.lines().collect();
    let mut hits = Vec::new();
    if lines.is_empty() {
        return hits;
    }
    let affinity = q.affinity(path);
    let declarations = declarations(file, path, text, lines.len(), predictions);
    let mut linked = BTreeSet::new();
    for sym in &declarations {
        let Some(&weight) = q.names.get(&sym.name) else {
            continue;
        };
        let start = sym.first_line as usize - 1;
        let end = sym.last_line as usize;
        let owner = owner_for(path, sym.enclosing_symbol.as_deref());
        let qualified = q.owners.contains(&(owner.to_owned(), sym.name.clone()));
        if !qualified && q.owners.iter().any(|(_, name)| name == &sym.name) {
            continue;
        }
        let score = if qualified {
            540
        } else {
            185 + weight * 12 + affinity
        };
        let is_type = matches!(
            sym.kind.as_str(),
            "class" | "struct" | "object" | "interface" | "enum" | "trait" | "impl"
        );
        let until = window_end(&lines, start, end, is_type);
        let primary = hit(file, score, start, until);
        if !is_type && (qualified || weight >= 7) && evidence.len() < 4096 {
            let key = if qualified {
                format!("{owner}.{}", sym.name)
            } else {
                sym.name.clone()
            };
            evidence.push((key, primary));
        }
        hits.push(primary);
        if until > start + 5 {
            hits.push(hit(file, score - 2, start, start + 4));
        }
        if !is_type && (qualified || weight >= 6) {
            linked.extend(
                lines[start..until]
                    .iter()
                    .flat_map(|line| words(line))
                    .filter(|s| s.len() > 3)
                    .take(512usize.saturating_sub(linked.len())),
            );
        }
    }
    for sym in &declarations {
        let start = sym.first_line as usize - 1;
        let end = sym.last_line as usize;
        if linked.contains(sym.name.as_str())
            && !q.names.contains_key(&sym.name)
            && end - start <= 28
        {
            let helper = hit(file, 185 + affinity, start, end);
            hits.push(helper);
            if related.len() < 4096 {
                related.push(helper);
            }
        }
    }
    if affinity >= 60 {
        hits.push(hit(file, 145, 0, lines.len().min(5)));
    }
    let defined = hits.iter().any(|h| h.score >= 185);
    hits.extend(
        references(file, affinity, &lines, q)
            .into_iter()
            .filter(|h| !defined || h.score >= 185),
    );
    hits
}

fn references(file: usize, affinity: u16, lines: &[&str], q: &Query) -> Vec<Hit> {
    let mut refs = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if line.len() > 420
            || ["//", "#", "/*", "*"]
                .iter()
                .any(|p| line.trim_start().starts_with(p))
        {
            continue;
        }
        let signal = q.line_score(line);
        if signal == 0 {
            continue;
        }
        let lower = line.to_lowercase();
        let other = words(&lower)
            .filter(|s| q.words.contains(*s))
            .take(5)
            .count() as u16;
        let score = 35 + affinity.min(60) + signal * 4 + other * 3;
        refs.push(hit(
            file,
            score,
            i.saturating_sub(1),
            (i + 3).min(lines.len()),
        ));
    }
    refs.sort_by_key(|h| (std::cmp::Reverse(h.score), h.start));
    refs.truncate(3);
    refs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_generic_scoped_and_wrapped_owner_names() {
        assert_eq!(owner_name("Owner"), "Owner");
        assert_eq!(owner_name("Owner<B>"), "Owner");
        assert_eq!(owner_name("Owner<'a, B>"), "Owner");
        assert_eq!(owner_name("crate::broker::Owner<B>"), "Owner");
        assert_eq!(owner_name("&'a mut Owner<B>"), "Owner");
        assert_eq!(owner_name("*const Owner<B>"), "Owner");
        assert_eq!(owner_name("Wrapper<Owner<B>>"), "Wrapper");
        assert_eq!(owner_name("OwnerBox<B>"), "OwnerBox");
        assert_eq!(owner_name("Other<B>"), "Other");
        assert_eq!(owner_name("mut_owner"), "mut_owner");
    }

    #[test]
    fn matches_qualified_method_on_generic_rust_impl_with_body() {
        let src = "\
pub trait Broker {}

pub struct Owner<B> {
    broker: B,
}

impl<B: Broker> Owner<B> {
    pub fn method(&self) -> usize {
        let step = 41;
        step + 1
    }

    pub fn unrelated(&self) -> usize {
        999
    }
}
";
        let lines: Vec<_> = src.lines().collect();
        for automatic in [false, true] {
            let q = Query::parse("Owner.method", automatic);
            let mut evidence = Vec::new();
            let mut related = Vec::new();
            let mut signals = crate::predict::Signals::new(false);
            let hits = rank(
                (0, "service.rs", src),
                &q,
                &mut evidence,
                &mut related,
                &mut signals,
            );
            let method_hit = hits.iter().find(|h| h.score == 540);
            assert!(
                method_hit.is_some(),
                "expected qualified method hit (automatic={automatic})"
            );
            if let Some(h) = method_hit {
                let body = lines[h.start..h.end].join("\n");
                assert!(body.contains("pub fn method(&self) -> usize"));
                assert!(body.contains("step + 1"));
                assert!(!body.contains("unrelated"));
                assert!(
                    evidence
                        .iter()
                        .any(|(key, ev)| key == "Owner.method" && *ev == *h)
                );
            }
        }
    }

    #[test]
    fn matches_scoped_and_trait_generic_rust_impl_owners() {
        let src = "\
impl<B: Broker> pkg::Owner<B> {
    pub fn method(&self) -> usize {
        11
    }
}
impl<B: Broker> Service for Owner<B> {
    fn handle(&self) -> usize {
        12
    }
}
";
        let lines: Vec<_> = src.lines().collect();
        for (query, expected_body) in [("Owner.method", "11"), ("Owner.handle", "12")] {
            let q = Query::parse(query, false);
            let mut evidence = Vec::new();
            let mut related = Vec::new();
            let mut signals = crate::predict::Signals::new(false);
            let hits = rank(
                (0, "service.rs", src),
                &q,
                &mut evidence,
                &mut related,
                &mut signals,
            );
            let qualified = hits.iter().find(|h| h.score == 540);
            assert!(qualified.is_some(), "missing qualified hit for {query}");
            if let Some(h) = qualified {
                let body = lines[h.start..h.end].join("\n");
                assert!(body.contains(expected_body));
            }
        }
    }

    #[test]
    fn rejects_wrong_generic_owner_impls() {
        let src = "\
pub struct Other<B> {
    broker: B,
}

impl<B: Broker> Other<B> {
    pub fn method(&self) -> usize {
        777
    }
}

impl<B: Broker> OwnerBox<B> {
    pub fn method(&self) -> usize {
        778
    }
}

impl<B: Broker> Wrapper<Owner<B>> {
    pub fn method(&self) -> usize {
        779
    }
}
";
        let q = Query::parse("Owner.method", false);
        let mut evidence = Vec::new();
        let mut related = Vec::new();
        let mut signals = crate::predict::Signals::new(false);
        let hits = rank(
            (0, "other.rs", src),
            &q,
            &mut evidence,
            &mut related,
            &mut signals,
        );
        assert!(hits.iter().all(|h| h.score < 185));
        assert!(evidence.is_empty());
    }
}
