//! Deterministic, zero-ML context-aware project-tag scoping for `boot` ranking.
//!
//! Prevents unpinned project-scoped invariants (e.g. `[tags: winvm, navo, testing]` or
//! `[tags: spinor-cpu, prefs, style]`) from crowding unrelated sessions in shared memory hubs,
//! while preserving 100% of pinned invariants, global/prefs/safety invariants, untagged repo
//! memories, and backwards-compatible default ranking when no active session context exists.

use std::collections::BTreeSet;

use crate::core::boot::{BootCandidate, BootHandoffCandidate};

/// Explicit global or safety shield tags: any item carrying one is never treated as cross-project.
const SHIELD_GLOBAL_TAGS: &[&str] = &[
    "all-projects",
    "data-safety",
    "global",
    "safety",
    "security",
    "universal",
    "workspace",
];

/// Generic cross-cutting category tags that do not scope a memory to one sub-project.
const GENERIC_CATEGORY_TAGS: &[&str] = &[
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
    "invariant",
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

/// Generic hardware/tech suffixes excluded from standalone compound-tag prefix matching
/// (so `spinor-cpu` does not falsely match a `VALENCE CPU` handoff via `cpu`).
const GENERIC_COMPOUND_PARTS: &[&str] = &[
    "api", "app", "async", "bin", "cli", "client", "cloud", "core", "cpu", "db", "dev", "gpu",
    "hook", "hooks", "io", "lib", "linux", "local", "macos", "mcp", "node", "pkg", "python",
    "remote", "run", "rust", "script", "scripts", "server", "src", "sync", "test", "tool", "ui",
    "v1", "v2", "vm", "web", "windows",
];

/// Common lowercase English/code stopwords ignored when extracting active session context.
const CONTEXT_STOPWORDS: &[&str] = &[
    "about", "add", "after", "all", "also", "and", "any", "are", "been", "before", "being", "both",
    "but", "can", "check", "done", "each", "false", "first", "fix", "for", "from", "get", "had",
    "has", "have", "into", "just", "keep", "last", "made", "make", "more", "most", "must", "new",
    "next", "none", "not", "now", "null", "old", "only", "onto", "out", "over", "pass", "per",
    "run", "see", "set", "should", "some", "step", "steps", "still", "such", "than", "that", "the",
    "then", "this", "true", "under", "update", "use", "used", "using", "verified", "via", "was",
    "were", "what", "when", "where", "which", "while", "will", "with", "work", "yet",
];

const GENERIC_BRANCHES: &[&str] = &["dev", "develop", "head", "main", "master"];

/// Affinity classification for an unpinned boot candidate under the active session context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemoryAffinity {
    /// Project-scoped tag or evidence path explicitly matches the active session context.
    OnTopic,
    /// Global, safety-shielded, generic/prefs-only, or untagged memory (always retained).
    Global,
    /// Unrelated project-scoped memory under weak context signal (demoted below OnTopic/Global).
    OffTopicDemote,
    /// Unrelated project-scoped memory under strong active context (filtered out of `boot.hot`).
    OffTopicDrop,
}

/// Active session context derived deterministically from explicit focus/tags and `latestHandoff`.
#[derive(Debug, Default)]
pub(crate) struct BootScopeContext {
    words: BTreeSet<String>,
    subwords: BTreeSet<String>,
    explicit_tags: BTreeSet<String>,
    has_explicit_focus: bool,
    has_named_scope: bool,
}

impl BootScopeContext {
    /// Builds context tokens from optional `latestHandoff`, explicit `--focus`, and `--tag` list.
    #[must_use]
    pub(crate) fn from_inputs(
        latest_handoff: Option<&BootHandoffCandidate>,
        focus: Option<&str>,
        focus_tags: &[String],
    ) -> Self {
        let mut ctx = Self::default();
        if let Some(f) = focus
            && !f.trim().is_empty()
        {
            ctx.ingest_text(f);
            ctx.has_explicit_focus = !ctx.words.is_empty() || !ctx.subwords.is_empty();
        }
        for raw_tag in focus_tags {
            let norm = raw_tag.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                ctx.explicit_tags.insert(norm.clone());
                ctx.ingest_text(&norm);
                ctx.has_explicit_focus = true;
            }
        }
        if let Some(h) = latest_handoff {
            ctx.ingest_handoff(h);
        }
        ctx
    }

    fn ingest_handoff(&mut self, h: &BootHandoffCandidate) {
        if let Some(story) = h.story.as_deref()
            && !story.trim().is_empty()
        {
            self.ingest_text(story);
            self.has_named_scope = true;
        }
        if let Some(branch) = h.branch.as_deref() {
            let norm = branch.trim().to_ascii_lowercase();
            if !norm.is_empty() && !GENERIC_BRANCHES.contains(&norm.as_str()) {
                self.ingest_text(branch);
                self.has_named_scope = true;
            }
        }
        self.ingest_text(&h.summary);
        for step in &h.next_steps {
            self.ingest_text(step);
        }
        if let Some(ver) = h.verification.as_deref() {
            self.ingest_text(ver);
        }
    }

    /// True when explicit focus/tags or a non-trivial handoff provides active topic context.
    #[must_use]
    pub(crate) fn is_active(&self) -> bool {
        if self.has_explicit_focus {
            return true;
        }
        self.has_named_scope || self.words.len() >= 2
    }

    fn ingest_text(&mut self, text: &str) {
        for_each_token(text, |tok| self.ingest_token(tok));
    }

    fn ingest_token(&mut self, tok: &str) {
        let trimmed = tok.trim_matches(['.', '_', '/', '-']);
        if trimmed.len() >= 2 {
            let lower = trimmed.to_ascii_lowercase();
            if !is_stopword(&lower) {
                self.words.insert(lower);
            }
        }
        for seg in tok.split(['_', '.', '/', '-']).filter(|s| s.len() >= 2) {
            let lower = seg.to_ascii_lowercase();
            if !is_stopword(&lower) {
                self.subwords.insert(lower);
            }
        }
    }
}

/// Precomputed scoping plan for one `boot` candidate set.
pub(crate) struct BootScopePlan {
    ctx: BootScopeContext,
    active: bool,
    strong_signal: bool,
}

impl BootScopePlan {
    /// Builds a deterministic scoping plan from active memories and session context.
    #[must_use]
    pub(crate) fn build(
        memories: &[BootCandidate],
        latest_handoff: Option<&BootHandoffCandidate>,
        focus: Option<&str>,
        focus_tags: &[String],
    ) -> Self {
        let ctx = BootScopeContext::from_inputs(latest_handoff, focus, focus_tags);
        if !ctx.is_active() {
            return Self {
                ctx,
                active: false,
                strong_signal: false,
            };
        }

        let mut namespaces: BTreeSet<String> = BTreeSet::new();
        let mut has_on_topic = false;

        for m in memories {
            if m.pinned {
                continue;
            }
            let tags = extract_memory_tags(&m.text);
            let ptags = project_tags(&tags);
            if let Some(primary) = ptags.first() {
                namespaces.insert(primary.clone());
            }
            if !has_on_topic
                && (ptags.iter().any(|t| tag_matches_context(t, &ctx))
                    || evidence_matches_context(m.evidence_path.as_deref(), &ctx)
                    || text_overlaps_context(m.title.as_deref(), &m.text, &ctx))
            {
                has_on_topic = true;
            }
        }

        let strong_signal = ctx.has_explicit_focus || has_on_topic || namespaces.len() >= 2;
        Self {
            ctx,
            active: true,
            strong_signal,
        }
    }

    /// Classifies one unpinned candidate memory under this scoping plan.
    #[must_use]
    pub(crate) fn classify(&self, m: &BootCandidate) -> MemoryAffinity {
        if !self.active || m.pinned {
            return MemoryAffinity::Global;
        }
        let tags = extract_memory_tags(&m.text);
        let ptags = project_tags(&tags);
        if ptags.is_empty() {
            return MemoryAffinity::Global;
        }
        if ptags.iter().any(|t| tag_matches_context(t, &self.ctx))
            || evidence_matches_context(m.evidence_path.as_deref(), &self.ctx)
        {
            return MemoryAffinity::OnTopic;
        }
        if self.strong_signal {
            MemoryAffinity::OffTopicDrop
        } else {
            MemoryAffinity::OffTopicDemote
        }
    }
}

/// Extracts normalized lowercase tags from `[tags: a, b, c]` segments in `text`.
#[must_use]
pub fn extract_memory_tags(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut rest = text;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        let Some(close) = after.find(']') else {
            break;
        };
        let inner = &after[..close];
        if let Some((label, raw_tags)) = inner.split_once(':')
            && label.trim().eq_ignore_ascii_case("tags")
        {
            push_csv_tags(raw_tags, &mut seen, &mut out);
        }
        rest = &after[close + 1..];
    }
    out
}

fn push_csv_tags(raw_tags: &str, seen: &mut BTreeSet<String>, out: &mut Vec<String>) {
    for raw in raw_tags.split(',') {
        let norm = raw.trim().to_ascii_lowercase();
        if !norm.is_empty() && seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
}

/// Returns project/domain-specific tags, or empty if the item is global/safety-shielded or generic.
#[must_use]
pub fn project_tags(tags: &[String]) -> Vec<String> {
    if tags.iter().any(|t| is_shield_global_tag(t)) {
        return Vec::new();
    }
    tags.iter()
        .filter(|t| !is_generic_tag(t))
        .cloned()
        .collect()
}

/// True when `tag` is an explicit global or safety retention shield.
#[must_use]
pub fn is_shield_global_tag(tag: &str) -> bool {
    SHIELD_GLOBAL_TAGS.binary_search(&tag).is_ok()
}

/// True when `tag` is a generic cross-cutting tag (not a sub-project scope).
#[must_use]
pub fn is_generic_tag(tag: &str) -> bool {
    is_shield_global_tag(tag) || GENERIC_CATEGORY_TAGS.binary_search(&tag).is_ok()
}

fn tag_matches_context(tag: &str, ctx: &BootScopeContext) -> bool {
    if ctx.explicit_tags.contains(tag) || ctx.words.contains(tag) {
        return true;
    }
    let has_sep = tag.contains(['-', '_', '/', '.']);
    if !has_sep {
        return ctx.subwords.contains(tag);
    }
    let parts: Vec<&str> = tag
        .split(['-', '_', '/', '.'])
        .filter(|p| p.len() >= 2)
        .collect();
    if !parts.is_empty() && parts.iter().all(|p| ctx.subwords.contains(*p)) {
        return true;
    }
    parts.into_iter().any(|p| {
        p.len() >= 4
            && !is_generic_tag(p)
            && GENERIC_COMPOUND_PARTS.binary_search(&p).is_err()
            && (ctx.words.contains(p) || ctx.subwords.contains(p))
    })
}

fn evidence_matches_context(evidence_path: Option<&str>, ctx: &BootScopeContext) -> bool {
    let Some(path) = evidence_path else {
        return false;
    };
    let lower = path.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if ctx.words.contains(&lower) {
        return true;
    }
    lower
        .rsplit('/')
        .next()
        .is_some_and(|base| base.len() >= 4 && ctx.words.contains(base))
}

fn text_overlaps_context(title: Option<&str>, text: &str, ctx: &BootScopeContext) -> bool {
    let mut matched = BTreeSet::new();
    if let Some(t) = title {
        collect_context_overlaps(t, ctx, &mut matched);
    }
    collect_context_overlaps(text, ctx, &mut matched);
    matched.len() >= 2
}

fn collect_context_overlaps(src: &str, ctx: &BootScopeContext, matched: &mut BTreeSet<String>) {
    for_each_token(src, |tok| {
        let trimmed = tok.trim_matches(['.', '_', '/', '-']);
        if trimmed.len() < 3 {
            return;
        }
        let lower = trimmed.to_ascii_lowercase();
        if !is_stopword(&lower)
            && !is_generic_tag(&lower)
            && (ctx.words.contains(&lower) || ctx.subwords.contains(&lower))
        {
            matched.insert(lower);
        }
    });
}

fn is_stopword(word: &str) -> bool {
    CONTEXT_STOPWORDS.binary_search(&word).is_ok()
}

fn for_each_token(text: &str, mut f: impl FnMut(&str)) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && !is_tok_byte(bytes[i]) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && is_tok_byte(bytes[i]) {
            i += 1;
        }
        if i > start + 1 {
            f(&text[start..i]);
        }
    }
}

#[inline]
fn is_tok_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_lookup_tables_are_strictly_sorted_lowercase() {
        for (name, slice) in [
            ("SHIELD_GLOBAL_TAGS", SHIELD_GLOBAL_TAGS),
            ("GENERIC_CATEGORY_TAGS", GENERIC_CATEGORY_TAGS),
            ("GENERIC_COMPOUND_PARTS", GENERIC_COMPOUND_PARTS),
            ("CONTEXT_STOPWORDS", CONTEXT_STOPWORDS),
            ("GENERIC_BRANCHES", GENERIC_BRANCHES),
        ] {
            for pair in slice.windows(2) {
                assert!(pair[0] < pair[1], "{name} not sorted: {:?}", pair);
                assert_eq!(pair[0], pair[0].to_ascii_lowercase());
            }
        }
    }

    #[test]
    fn project_tags_separates_project_scoped_from_global_and_safety_shielded() {
        assert_eq!(
            project_tags(&extract_memory_tags(
                "WinVM rule\n[tags: winvm, navo, testing]"
            )),
            vec!["winvm", "navo"]
        );
        assert_eq!(
            project_tags(&extract_memory_tags(
                "Spinor rule\n[tags: spinor-cpu, prefs, style]"
            )),
            vec!["spinor-cpu"]
        );
        assert!(project_tags(&extract_memory_tags("Prefs\n[tags: prefs, style]")).is_empty());
        assert!(project_tags(&extract_memory_tags("Sec\n[tags: winvm, security]")).is_empty());
        assert!(project_tags(&extract_memory_tags("Global\n[tags: navo, global]")).is_empty());
        assert!(project_tags(&extract_memory_tags("Untagged repo invariant")).is_empty());
    }
}
