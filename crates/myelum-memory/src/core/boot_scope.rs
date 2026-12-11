//! Deterministic, zero-ML context-aware project-tag scoping for `boot` ranking.
//!
//! Prevents unpinned project-scoped invariants (e.g. `[tags: winvm, navo, testing]` or
//! `[tags: spinor-cpu, prefs, style]`) from crowding unrelated sessions in shared memory hubs,
//! while preserving 100% of pinned invariants, global/prefs/safety invariants, untagged repo
//! memories, and backwards-compatible default ranking when no active session context exists.

use std::collections::BTreeSet;

pub use myelum_core::memory_tags::{
    extract_memory_tags, is_generic_tag, is_shield_global_tag, project_tags,
};

use crate::core::boot::{BootCandidate, BootHandoffCandidate};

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
            let norm = raw_tag.trim().to_lowercase();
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
        if trimmed.chars().nth(1).is_some() {
            let lower = trimmed.to_lowercase();
            if !is_stopword(&lower) {
                self.words.insert(lower);
            }
        }
        for seg in tok
            .split(['_', '.', '/', '-'])
            .filter(|s| s.chars().nth(1).is_some())
        {
            let lower = seg.to_lowercase();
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

        let mut has_on_topic = false;
        for m in memories {
            if m.pinned {
                continue;
            }
            let tags = extract_memory_tags(&m.text);
            let ptags = project_tags(&tags);
            if ptags.is_empty() {
                continue;
            }
            if ptags.iter().any(|t| tag_matches_context(t, &ctx))
                || evidence_matches_context(m.evidence_path.as_deref(), &ctx)
            {
                has_on_topic = true;
                break;
            }
        }

        let strong_signal = has_on_topic || !ctx.explicit_tags.is_empty();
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
        .filter(|p| p.chars().nth(1).is_some())
        .collect();
    if !parts.is_empty() && parts.iter().all(|p| ctx.subwords.contains(*p)) {
        return true;
    }
    parts.into_iter().any(|p| {
        p.chars().nth(3).is_some()
            && !is_generic_tag(p)
            && GENERIC_COMPOUND_PARTS.binary_search(&p).is_err()
            && (ctx.words.contains(p) || ctx.subwords.contains(p))
    })
}

fn evidence_matches_context(evidence_path: Option<&str>, ctx: &BootScopeContext) -> bool {
    let Some(path) = evidence_path else {
        return false;
    };
    let lower = path.trim().to_lowercase();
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

fn is_stopword(word: &str) -> bool {
    CONTEXT_STOPWORDS.binary_search(&word).is_ok()
}

fn for_each_token(text: &str, mut f: impl FnMut(&str)) {
    let mut start: Option<usize> = None;
    for (idx, ch) in text.char_indices() {
        if is_tok_char(ch) {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take()
            && text[s..idx].chars().nth(1).is_some()
        {
            f(&text[s..idx]);
        }
    }
    if let Some(s) = start
        && text[s..].chars().nth(1).is_some()
    {
        f(&text[s..]);
    }
}

#[inline]
fn is_tok_char(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '_' | '.' | '/' | '-')
}

#[cfg(test)]
mod tests {
    use crate::contract::{HandoffTier, MemoryKind, OutcomeCounts, VerificationStatus};

    use super::*;

    fn cand(id: &str, kind: MemoryKind, text: &str) -> BootCandidate {
        BootCandidate {
            id: id.to_owned(),
            kind,
            text: text.to_owned(),
            pinned: false,
            last_touch: 1_000,
            evidence_path: None,
            title: None,
            origin: "agent".to_owned(),
            verification: VerificationStatus::Unverified,
            scoped: false,
            draft: false,
            expires_at: None,
            outcomes: OutcomeCounts::default(),
            contradicted_by: Vec::new(),
        }
    }

    fn handoff(summary: &str) -> BootHandoffCandidate {
        BootHandoffCandidate {
            id: "1".to_owned(),
            at: "2026-12-11T00:00:00Z".to_owned(),
            story: None,
            branch: None,
            summary: summary.to_owned(),
            next_steps: Vec::new(),
            verification: None,
            tier: HandoffTier::Rich,
        }
    }

    #[test]
    fn static_lookup_tables_are_strictly_sorted_lowercase() {
        for (name, slice) in [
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
    fn generic_handoff_matching_zero_project_namespaces_demotes_instead_of_dropping() {
        let winvm = cand(
            "INV-WINVM",
            MemoryKind::Invariant,
            "Win11 DPI scaling note. [tags: winvm, dpi, testing, navo]",
        );
        let spinor = cand(
            "INV-SPINOR",
            MemoryKind::Invariant,
            "Spinor reporting style.\n[tags: spinor-cpu, prefs, style]",
        );
        let prefs = cand(
            "INV-PREFS",
            MemoryKind::Invariant,
            "OpenRouter Decision Models only.\n[tags: prefs, style, rollover, openrouter, decision-models]",
        );
        // Even with 2+ project namespaces and prose overlapping the handoff ("workspace", "build"),
        // zero project tags match the generic handoff -> OffTopicDemote (never OffTopicDrop).
        let h = handoff("Reviewed workspace build warnings and cleanup tasks");
        let all = [winvm.clone(), spinor.clone(), prefs.clone()];
        let plan = BootScopePlan::build(&all, Some(&h), None, &[]);
        assert_eq!(plan.classify(&prefs), MemoryAffinity::Global);
        assert_eq!(plan.classify(&winvm), MemoryAffinity::OffTopicDemote);
        assert_eq!(plan.classify(&spinor), MemoryAffinity::OffTopicDemote);
    }

    #[test]
    fn strong_signal_from_on_topic_match_or_explicit_tags_drops_unrelated_projects() {
        let valence = cand(
            "DEC-VAL",
            MemoryKind::Decision,
            "Gemma-4 calibration on A100.\n[tags: valence, r6, m3]",
        );
        let winvm = cand(
            "INV-WINVM",
            MemoryKind::Invariant,
            "Win11 DPI scaling note. [tags: winvm, dpi, testing, navo]",
        );
        let prefs = cand(
            "INV-PREFS",
            MemoryKind::Invariant,
            "Always run Carbon via agyw. [tags: prefs, carbon, agyw, pi-ultra]",
        );
        let h = handoff("VALENCE R6 M3 Gemma-4 calibration sweep on A100 GPU");
        let all = [valence.clone(), winvm.clone(), prefs.clone()];
        let plan = BootScopePlan::build(&all, Some(&h), None, &[]);
        assert_eq!(plan.classify(&valence), MemoryAffinity::OnTopic);
        assert_eq!(plan.classify(&prefs), MemoryAffinity::Global);
        assert_eq!(plan.classify(&winvm), MemoryAffinity::OffTopicDrop);

        // Explicit --tags activates strong_signal even without a matching handoff.
        let tags_plan = BootScopePlan::build(&all, None, None, &["spinor-cpu".to_owned()]);
        assert_eq!(tags_plan.classify(&prefs), MemoryAffinity::Global);
        assert_eq!(tags_plan.classify(&winvm), MemoryAffinity::OffTopicDrop);

        // Unmatched free-text --focus only demotes so semantic rerankers can still match synonyms.
        let focus_plan =
            BootScopePlan::build(&all, None, Some("fix tokenizer crash on empty input"), &[]);
        assert_eq!(focus_plan.classify(&prefs), MemoryAffinity::Global);
        assert_eq!(focus_plan.classify(&winvm), MemoryAffinity::OffTopicDemote);
        assert_eq!(
            focus_plan.classify(&valence),
            MemoryAffinity::OffTopicDemote
        );
    }

    #[test]
    fn unicode_tags_match_case_folded_focus_and_explicit_tags() {
        let uni = cand(
            "INV-UNI",
            MemoryKind::Invariant,
            "Unicode subsystem invariant.\n[tags: Ünï]",
        );
        let other = cand(
            "INV-OTHER",
            MemoryKind::Invariant,
            "Unrelated subsystem invariant.\n[tags: winvm]",
        );
        let all = [uni.clone(), other.clone()];

        for focus in ["Ünï", "ünï"] {
            let plan = BootScopePlan::build(&all, None, Some(focus), &[]);
            assert_eq!(
                plan.classify(&uni),
                MemoryAffinity::OnTopic,
                "focus={focus}"
            );
            assert_eq!(
                plan.classify(&other),
                MemoryAffinity::OffTopicDrop,
                "focus={focus}"
            );
        }

        let tag_plan = BootScopePlan::build(&all, None, None, &["Ünï".to_owned()]);
        assert_eq!(tag_plan.classify(&uni), MemoryAffinity::OnTopic);
        assert_eq!(tag_plan.classify(&other), MemoryAffinity::OffTopicDrop);
    }

    #[test]
    fn build_and_classify_never_self_drop_prose_overlap_memory() {
        let winvm = cand(
            "INV-WINVM",
            MemoryKind::Invariant,
            "Calibration sweep on A100 GPU note. [tags: winvm, navo]",
        );
        let h = handoff("Calibration sweep on A100 GPU");
        let plan = BootScopePlan::build(std::slice::from_ref(&winvm), Some(&h), None, &[]);
        // Because `build` and `classify` share the exact same predicate, prose overlap alone
        // does not flip `strong_signal` on to drop the very memory that triggered it.
        assert_eq!(plan.classify(&winvm), MemoryAffinity::OffTopicDemote);
    }
}
