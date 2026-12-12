//! Pure shared severity and finding schema types for Myelum guard and policy evaluation.
//!
//! Zero SQL, zero HTTP, zero filesystem access, zero `unsafe`.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Unified severity tier for deterministic guard findings and repository policy checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    /// Purely informational measurement or note; never blocks.
    Info,
    /// Advisory hygiene or pre-existing audit finding; never blocks unless escalated by strict policy.
    Warning,
    /// Blocking policy or safety violation; requires confirmation or fails strict checks.
    Error,
    /// Unconditional security or invariant blocker; denies in automated hooks and fails checks.
    Blocker,
}

/// Alias matching the v2.1 architecture specification.
pub type Severity = FindingSeverity;

impl FindingSeverity {
    /// Returns `true` when this severity blocks an operation or check (`Error` or `Blocker`).
    #[must_use]
    pub const fn blocks(self) -> bool {
        matches!(self, Self::Error | Self::Blocker)
    }

    /// Returns `true` when this severity is `Blocker`.
    #[must_use]
    pub const fn is_blocker(self) -> bool {
        matches!(self, Self::Blocker)
    }

    /// Returns `true` when this severity is `Warning`.
    #[must_use]
    pub const fn is_warning(self) -> bool {
        matches!(self, Self::Warning)
    }

    /// Returns `true` when this severity is `Info`.
    #[must_use]
    pub const fn is_info(self) -> bool {
        matches!(self, Self::Info)
    }

    /// Canonical `snake_case` wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Blocker => "blocker",
        }
    }
}

impl fmt::Display for FindingSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Provenance of a rule that produced a [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleOrigin {
    /// Built-in deterministic Myelum guard rule.
    BuiltIn,
    /// Repository-local policy configuration.
    RepoPolicy,
    /// Organization-wide policy configuration.
    OrgPolicy,
}

/// Structured deterministic finding shared across guard and policy evaluators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub rule: String,
    pub path: String,
    pub line: usize,
    pub severity: FindingSeverity,
    pub origin: RuleOrigin,
    pub introduced: bool,
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering_and_blocking_semantics() {
        assert!(FindingSeverity::Info < FindingSeverity::Warning);
        assert!(FindingSeverity::Warning < FindingSeverity::Error);
        assert!(FindingSeverity::Error < FindingSeverity::Blocker);

        assert!(!FindingSeverity::Info.blocks());
        assert!(!FindingSeverity::Warning.blocks());
        assert!(FindingSeverity::Error.blocks());
        assert!(FindingSeverity::Blocker.blocks());

        assert!(FindingSeverity::Info.is_info());
        assert!(FindingSeverity::Warning.is_warning());
        assert!(FindingSeverity::Blocker.is_blocker());
        assert_eq!(FindingSeverity::Blocker.to_string(), "blocker");
        assert_eq!(Severity::Warning.as_str(), "warning");
    }

    #[test]
    fn finding_and_severity_wire_names_are_stable() {
        assert_eq!(FindingSeverity::Info.as_str(), "info");
        assert_eq!(FindingSeverity::Warning.as_str(), "warning");
        assert_eq!(FindingSeverity::Error.as_str(), "error");
        assert_eq!(FindingSeverity::Blocker.as_str(), "blocker");

        let f = Finding {
            rule: "gha_unpinned_action".to_owned(),
            path: ".github/workflows/ci.yml".to_owned(),
            line: 12,
            severity: FindingSeverity::Blocker,
            origin: RuleOrigin::BuiltIn,
            introduced: true,
            detail: "action not pinned to 40-hex SHA".to_owned(),
        };
        assert_eq!(f.rule, "gha_unpinned_action");
        assert!(f.severity.blocks());
        assert!(f.introduced);
        assert_eq!(f.origin, RuleOrigin::BuiltIn);
    }
}
