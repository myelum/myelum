//! Canonical memory tag tables, footer/trailing `[tags: ...]` parser, and project-scope
//! classification shared across `myelum-memory` (`boot_scope`) and `myelum-reflex` (`envelope`).
//!
//! Pure, zero SQL, zero filesystem, zero env, zero clock, zero vendor/harness names.

use std::collections::BTreeSet;

/// Explicit global or safety shield tags (strictly sorted lowercase).
///
/// Any memory carrying one of these tags anywhere in its tag list is unconditionally shielded from
/// cross-project boot filtering and reflex retention pruning.
pub const SHIELD_GLOBAL_TAGS: &[&str] = &[
    "all-projects",
    "data-safety",
    "global",
    "invariant",
    "safety",
    "security",
    "universal",
    "workspace",
];

/// Leading preference/style shield tags (strictly sorted lowercase).
///
/// When one of these tags appears before any non-generic (project) tag (e.g.
/// `[tags: prefs, style, rollover, openrouter, decision-models]` or
/// `[tags: prefs, carbon, agyw, pi-ultra]`), the memory is treated as a universal preference rather
/// than project-scoped. When a project tag comes first (e.g. `[tags: spinor-cpu, prefs, style]`),
/// it remains scoped to that project.
pub const LEADING_SHIELD_TAGS: &[&str] = &["pref", "preferences", "prefs", "style"];

/// Generic cross-cutting category tags that do not scope a memory to one sub-project
/// (strictly sorted lowercase). Intentionally omits `"eval"` so `[tags: eval, ...]` can still
/// match evaluation contexts.
pub const GENERIC_CATEGORY_TAGS: &[&str] = &[
    "a11y",
    "agent",
    "agents",
    "architecture",
    "audit",
    "benchmark",
    "benchmarks",
    "blocker",
    "build",
    "ci",
    "cli",
    "config",
    "conventions",
    "debug",
    "debugging",
    "decision",
    "design",
    "doc",
    "docs",
    "env",
    "finding",
    "format",
    "git",
    "harness",
    "infra",
    "invariants",
    "judge",
    "lint",
    "logging",
    "meta",
    "ops",
    "perf",
    "performance",
    "pref",
    "preferences",
    "prefs",
    "process",
    "quality",
    "release",
    "review",
    "rules",
    "setup",
    "style",
    "telemetry",
    "test",
    "testing",
    "tests",
    "tooling",
    "tools",
    "ux",
    "workflow",
];

/// True when normalized lowercase `tag` is an unconditional global or safety retention shield.
#[must_use]
pub fn is_shield_global_tag(tag: &str) -> bool {
    SHIELD_GLOBAL_TAGS.binary_search(&tag).is_ok()
}

/// True when normalized lowercase `tag` acts as a universal preference shield when leading.
#[must_use]
pub fn is_leading_shield_tag(tag: &str) -> bool {
    LEADING_SHIELD_TAGS.binary_search(&tag).is_ok()
}

/// True when normalized lowercase `tag` is a generic cross-cutting tag (not a sub-project scope).
#[must_use]
pub fn is_generic_tag(tag: &str) -> bool {
    is_shield_global_tag(tag) || GENERIC_CATEGORY_TAGS.binary_search(&tag).is_ok()
}

/// Extracts normalized lowercase CSV tags from `[tags: a, b, c]` blocks in `text`, preserving
/// first-seen order while deduplicating.
///
/// Only parses `[tags: ...]` blocks that appear in:
/// 1. A pure bracketed footer line (trimmed line consists solely of one or more `[...]` blocks
///    separated by whitespace), or
/// 2. Trailing consecutive `[...]` block(s) at the very end of `text`.
///
/// Inline mentions inside prose (e.g. `"Mentioned [tags: security] inline in prose"`) are ignored.
#[must_use]
pub fn extract_memory_tags(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for line in text.lines() {
        extract_pure_bracket_line(line.trim(), &mut seen, &mut out);
    }
    extract_trailing_brackets(text.trim_end(), &mut seen, &mut out);

    out
}

/// Returns project/domain-specific tags from normalized lowercase `tags`, or an empty `Vec` if the
/// memory is globally shielded, leading-pref shielded, or carries only generic tags.
#[must_use]
pub fn project_tags(tags: &[String]) -> Vec<String> {
    if tags.iter().any(|t| is_shield_global_tag(t)) {
        return Vec::new();
    }
    for t in tags {
        if is_leading_shield_tag(t) {
            return Vec::new();
        }
        if !is_generic_tag(t) {
            break;
        }
    }
    tags.iter()
        .filter(|t| !is_generic_tag(t))
        .cloned()
        .collect()
}

/// True when normalized lowercase `tags` scope a memory to at least one specific sub-project.
#[must_use]
pub fn has_project_scoped_tags(tags: &[String]) -> bool {
    !project_tags(tags).is_empty()
}

fn extract_pure_bracket_line(trimmed: &str, seen: &mut BTreeSet<String>, out: &mut Vec<String>) {
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return;
    }
    let mut rest = trimmed;
    let mut inners = Vec::new();
    while !rest.is_empty() {
        let Some(after_open) = rest.strip_prefix('[') else {
            return;
        };
        let Some(close) = after_open.find(']') else {
            return;
        };
        let inner = &after_open[..close];
        if inner.contains('[') {
            return;
        }
        inners.push(inner);
        rest = after_open[close + 1..].trim_start();
    }
    for inner in inners {
        parse_tags_block(inner, seen, out);
    }
}

fn extract_trailing_brackets(
    trimmed_end: &str,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) {
    let mut cur = trimmed_end;
    let mut peeled = Vec::new();
    while let Some(before_close) = cur.strip_suffix(']') {
        let Some(open) = before_close.rfind('[') else {
            break;
        };
        let inner = &before_close[open + 1..];
        if inner.contains([']', '\n', '\r']) {
            break;
        }
        let prefix = &before_close[..open];
        if !prefix.is_empty() && !prefix.ends_with(char::is_whitespace) && !prefix.ends_with(']') {
            break;
        }
        peeled.push(inner);
        cur = prefix.trim_end_matches(|c: char| c.is_whitespace() && c != '\n' && c != '\r');
    }
    for inner in peeled.into_iter().rev() {
        parse_tags_block(inner, seen, out);
    }
}

fn parse_tags_block(inner: &str, seen: &mut BTreeSet<String>, out: &mut Vec<String>) {
    if let Some((label, raw_tags)) = inner.split_once(':')
        && label.trim().eq_ignore_ascii_case("tags")
    {
        for raw in raw_tags.split(',') {
            let norm = raw.trim().to_lowercase();
            if !norm.is_empty() && seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_tag_tables_are_strictly_sorted_lowercase() {
        for (name, slice) in [
            ("SHIELD_GLOBAL_TAGS", SHIELD_GLOBAL_TAGS),
            ("LEADING_SHIELD_TAGS", LEADING_SHIELD_TAGS),
            ("GENERIC_CATEGORY_TAGS", GENERIC_CATEGORY_TAGS),
        ] {
            assert!(!slice.is_empty(), "{name} must not be empty");
            for item in slice {
                assert_eq!(
                    *item,
                    item.to_ascii_lowercase(),
                    "{name} non-lowercase: {item}"
                );
            }
            for pair in slice.windows(2) {
                assert!(pair[0] < pair[1], "{name} not strictly sorted: {:?}", pair);
            }
        }
        for tag in SHIELD_GLOBAL_TAGS {
            assert!(
                GENERIC_CATEGORY_TAGS.binary_search(tag).is_err(),
                "SHIELD_GLOBAL_TAGS and GENERIC_CATEGORY_TAGS must be disjoint; duplicate: {tag}"
            );
            assert!(
                is_generic_tag(tag),
                "shield global tag {tag} must still count as generic via is_generic_tag"
            );
        }
        assert!(
            !is_generic_tag("eval"),
            "eval must stay outside GENERIC_CATEGORY_TAGS so [tags: eval, ...] matches eval contexts"
        );
    }

    #[test]
    fn extract_memory_tags_folds_unicode_case() {
        let tags = extract_memory_tags("Unicode tag note\n[tags: Ünï, Café]");
        assert_eq!(tags, vec!["ünï", "café"]);
        assert_eq!(project_tags(&tags), vec!["ünï", "café"]);
    }

    #[test]
    fn extract_and_project_tags_match_live_hub_rules() {
        // Universal prefs (leading prefs/style) -> empty project_tags.
        let p1 = extract_memory_tags(
            "OpenRouter Decision Models only.\n[tags: prefs, style, rollover, openrouter, decision-models]",
        );
        assert_eq!(
            p1,
            vec![
                "prefs",
                "style",
                "rollover",
                "openrouter",
                "decision-models"
            ]
        );
        assert!(project_tags(&p1).is_empty());
        assert!(!has_project_scoped_tags(&p1));

        // Trailing-on-line universal prefs -> parsed and shielded.
        let p2 = extract_memory_tags(
            "Always run Carbon via agyw, never pi-ultra API pool. [tags: prefs, carbon, agyw, pi-ultra]",
        );
        assert_eq!(p2, vec!["prefs", "carbon", "agyw", "pi-ultra"]);
        assert!(project_tags(&p2).is_empty());

        // Project-first with trailing prefs/style -> still project-scoped to spinor-cpu.
        let spinor = extract_memory_tags("Spinor report style.\n[tags: spinor-cpu, prefs, style]");
        assert_eq!(spinor, vec!["spinor-cpu", "prefs", "style"]);
        assert_eq!(project_tags(&spinor), vec!["spinor-cpu"]);
        assert!(has_project_scoped_tags(&spinor));

        // Trailing-on-line project tags -> parsed and scoped.
        let winvm = extract_memory_tags(
            "...bounce console session to restore 96 DPI cleanly. [tags: winvm, dpi, testing, navo]",
        );
        assert_eq!(winvm, vec!["winvm", "dpi", "testing", "navo"]);
        assert_eq!(project_tags(&winvm), vec!["winvm", "dpi", "navo"]);

        // Global/safety/universal/invariant shields anywhere in tags -> empty project_tags.
        for shielded in [
            "Sec\n[tags: winvm, security]",
            "Universal\n[tags: universal, rollover]",
            "Inv\n[tags: winvm, invariant]",
            "Body\n[meta: v1] [tags: misc, invariant]",
            "Body\n[tags: navo, data-safety]",
        ] {
            let tags = extract_memory_tags(shielded);
            assert!(!tags.is_empty(), "expected tags in {shielded:?}");
            assert!(
                project_tags(&tags).is_empty(),
                "expected shielded empty project_tags for {shielded:?}, got {:?}",
                project_tags(&tags)
            );
        }

        // Inline prose tags MUST NOT match.
        assert!(extract_memory_tags("Mentioned [tags: security] inline in prose").is_empty());
        assert!(extract_memory_tags("[tags: security] at start of prose").is_empty());
        assert!(extract_memory_tags("Untagged repo invariant").is_empty());

        // Deduplication preserves first-seen order.
        let dedup =
            extract_memory_tags("Body\n[tags: spinor-cpu, prefs] [tags: prefs, avx2, spinor-cpu]");
        assert_eq!(dedup, vec!["spinor-cpu", "prefs", "avx2"]);
    }
}
