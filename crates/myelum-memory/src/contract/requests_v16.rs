//! Additive v1.6 wire request argument structs (shared home for new v1.6 operations).

use serde::{Deserialize, Serialize};

use crate::contract::fields::{
    validate_relative_path, validate_sha256_hex, validate_text, validate_uuid,
};
use crate::contract::types::{DomainError, ErrorCode};
use crate::contract::types_v16::{SettingKey, SettingValue, Settings};

/// Default per-section item limit for `review`.
pub const DEFAULT_REVIEW_LIMIT: usize = 50;
/// Maximum per-section item limit for `review`.
pub const MAX_REVIEW_LIMIT: usize = 200;
/// Maximum revision digests in `match.exclude`.
pub const MAX_MATCH_EXCLUDE: usize = 64;
/// Maximum changed file paths accepted by `impact`.
pub const MAX_IMPACT_PATHS: usize = 32;
/// Maximum recent git commits imported by one `capture` call.
pub const MAX_CAPTURE_COMMITS: usize = 20;
/// Maximum UTF-8 byte length of `capture.test.name`.
pub const MAX_CAPTURE_TEST_NAME: usize = 200;
/// Maximum UTF-8 byte length of `quirk_add.text`.
pub const MAX_QUIRK_TEXT: usize = 300;
/// Maximum tag count on `quirk_add`.
pub const MAX_QUIRK_TAGS: usize = 4;
/// Maximum ASCII byte length of one quirk tag.
pub const MAX_QUIRK_TAG_LEN: usize = 32;

/// Arguments for `settings` (read effective project policy settings).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingsArgs {}

impl SettingsArgs {
    /// Validates `settings` arguments (no fields).
    pub fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Arguments for `settings_set` (operator-only project policy update).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingsSetArgs {
    pub request_id: String,
    pub key: SettingKey,
    pub value: String,
}

impl SettingsSetArgs {
    /// Canonicalizes `requestId` and validates `value` against `key` via [`Settings::parse_value`].
    pub fn validate(&mut self) -> Result<SettingValue, DomainError> {
        self.request_id = validate_uuid(&self.request_id, "requestId")?;
        Settings::parse_value(self.key, &self.value)
    }
}

/// Arguments for `review` (operator triage listing of drafts, nominations, and conflicts).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewArgs {
    pub limit: Option<usize>,
}

impl ReviewArgs {
    /// Effective per-section limit (`DEFAULT_REVIEW_LIMIT` when omitted).
    #[must_use]
    pub fn effective_limit(&self) -> usize {
        self.limit.unwrap_or(DEFAULT_REVIEW_LIMIT)
    }

    /// Validates `limit` is in `1..=200` (default `50`).
    pub fn validate(&self) -> Result<(), DomainError> {
        let limit = self.effective_limit();
        if limit == 0 || limit > MAX_REVIEW_LIMIT {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("limit must be in 1..={MAX_REVIEW_LIMIT}"),
            ));
        }
        Ok(())
    }
}

/// Arguments for `handoff_resolve` (close one open session handoff by id).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HandoffResolveArgs {
    pub request_id: String,
    pub id: String,
}

impl HandoffResolveArgs {
    /// Canonicalizes `requestId` and validates `id` against `^[0-9]{1,20}$`.
    pub fn validate(&mut self) -> Result<(), DomainError> {
        self.request_id = validate_uuid(&self.request_id, "requestId")?;
        if self.id.is_empty() || self.id.len() > 20 || !self.id.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "id must match ^[0-9]{1,20}$",
            ));
        }
        Ok(())
    }
}

/// Arguments for `match` (return active memories anchored or scoped to one file path).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MatchArgs {
    pub path: String,
    #[serde(default)]
    pub exclude: Vec<String>,
}

impl MatchArgs {
    /// Validates `path` with evidence path rules and `exclude` (`<= 64` 64-hex digests).
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_relative_path(&self.path, "path")?;
        if self.exclude.len() > MAX_MATCH_EXCLUDE {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("exclude exceeds limit of {MAX_MATCH_EXCLUDE} entries"),
            ));
        }
        for rev in &self.exclude {
            validate_sha256_hex(rev, "exclude")?;
        }
        Ok(())
    }
}

const fn is_false(b: &bool) -> bool {
    !*b
}

/// Arguments for `impact` (emit fixed-template test commands and optional `--blast` radar for changed file paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImpactArgs {
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub blast: bool,
}

impl ImpactArgs {
    /// Validates `paths` contains `1..=32` clean root-relative paths.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.paths.is_empty() || self.paths.len() > MAX_IMPACT_PATHS {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("paths must contain 1..={MAX_IMPACT_PATHS} entries"),
            ));
        }
        for path in &self.paths {
            validate_relative_path(path, "paths")?;
        }
        Ok(())
    }
}

/// Recorded test outcome carried by `capture.test`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureTestOutcome {
    Pass,
    Fail,
}

impl CaptureTestOutcome {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
        }
    }
}

/// Optional test-outcome fact captured into an expiring draft finding.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaptureTestArgs {
    pub name: String,
    pub outcome: CaptureTestOutcome,
    pub path: String,
}

/// Arguments for `capture` (turn recent commits and/or a test outcome into draft findings).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaptureArgs {
    pub request_id: String,
    #[serde(default)]
    pub commits: Option<usize>,
    #[serde(default)]
    pub test: Option<CaptureTestArgs>,
}

impl CaptureArgs {
    /// Canonicalizes `requestId` and validates at least one of `commits` (`1..=20`) or `test`.
    pub fn validate(&mut self) -> Result<(), DomainError> {
        self.request_id = validate_uuid(&self.request_id, "requestId")?;
        if self.commits.is_none() && self.test.is_none() {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "capture requires at least one of commits or test",
            ));
        }
        if let Some(count) = self.commits
            && (count == 0 || count > MAX_CAPTURE_COMMITS)
        {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("commits must be in 1..={MAX_CAPTURE_COMMITS}"),
            ));
        }
        if let Some(test) = &self.test {
            validate_text(&test.name, "test.name", MAX_CAPTURE_TEST_NAME, false, true)?;
            validate_relative_path(&test.path, "test.path")?;
        }
        Ok(())
    }
}

/// Arguments for `quirk_list` (list owner-maintained global machine quirks).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuirkListArgs {}

impl QuirkListArgs {
    /// Validates `quirk_list` arguments (no fields).
    pub fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Arguments for `quirk_add` (append an owner-maintained global machine quirk).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuirkAddArgs {
    pub request_id: String,
    pub text: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl QuirkAddArgs {
    /// Canonicalizes `requestId` and validates `text` (`1..=300` bytes) and `tags` (`<= 4`).
    pub fn validate(&mut self) -> Result<(), DomainError> {
        self.request_id = validate_uuid(&self.request_id, "requestId")?;
        validate_text(&self.text, "text", MAX_QUIRK_TEXT, false, true)?;
        if self.tags.len() > MAX_QUIRK_TAGS {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("tags exceeds limit of {MAX_QUIRK_TAGS} entries"),
            ));
        }
        for tag in &self.tags {
            let valid = !tag.is_empty()
                && tag.len() <= MAX_QUIRK_TAG_LEN
                && tag
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
            if !valid {
                return Err(DomainError::new(
                    ErrorCode::InvalidInput,
                    "each tag must match ^[a-z0-9_-]{1,32}$",
                ));
            }
        }
        Ok(())
    }
}

/// Arguments for `quirk_remove` (delete one owner-maintained global machine quirk by id).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuirkRemoveArgs {
    pub request_id: String,
    pub id: String,
}

impl QuirkRemoveArgs {
    /// Canonicalizes `requestId` and validates `id` against `^Q-[0-9a-f]{8}$`.
    pub fn validate(&mut self) -> Result<(), DomainError> {
        self.request_id = validate_uuid(&self.request_id, "requestId")?;
        let valid = self.id.strip_prefix("Q-").is_some_and(|hex| {
            hex.len() == 8 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        });
        if !valid {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "id must match ^Q-[0-9a-f]{8}$",
            ));
        }
        Ok(())
    }
}

/// Arguments for `prune_claims` (expire and clear stale current-epoch claim leases, v1.6.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PruneClaimsArgs {
    pub story: Option<String>,
    /// Minimum seconds past `expiresAt` before a stale claim is pruned (default `0`: all stale).
    #[serde(default)]
    pub older_than_seconds: Option<i64>,
}

impl PruneClaimsArgs {
    /// Validates optional `story` logical ID and non-negative `olderThanSeconds`.
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(st) = &self.story {
            crate::contract::fields::validate_logical_id(st, "story")?;
        }
        if let Some(secs) = self.older_than_seconds
            && secs < 0
        {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "olderThanSeconds must be >= 0",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::types::ErrorCode;
    use crate::contract::types_v16::AgentWritesPolicy;

    #[test]
    fn settings_set_args_serde_and_validation() {
        let raw = r#"{"requestId":"550e8400-e29b-41d4-a716-446655440000","key":"agentWrites","value":"provisional"}"#;
        let mut args: SettingsSetArgs = serde_json::from_str(raw).unwrap();
        let val = args.validate().unwrap();
        assert_eq!(
            val,
            SettingValue::AgentWrites(AgentWritesPolicy::Provisional)
        );

        let bad_val = r#"{"requestId":"550e8400-e29b-41d4-a716-446655440000","key":"draftTtlDays","value":"0"}"#;
        let mut bad_args: SettingsSetArgs = serde_json::from_str(bad_val).unwrap();
        assert_eq!(
            bad_args.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let unknown = r#"{"requestId":"550e8400-e29b-41d4-a716-446655440000","key":"pinPolicy","value":"owner","extra":1}"#;
        assert!(serde_json::from_str::<SettingsSetArgs>(unknown).is_err());
    }

    const UUID: &str = "550e8400-e29b-41d4-a716-446655440000";

    #[test]
    fn settings_review_and_handoff_resolve_validation() {
        let s: SettingsArgs = serde_json::from_str("{}").unwrap();
        assert!(s.validate().is_ok());
        assert!(serde_json::from_str::<SettingsArgs>(r#"{"x":1}"#).is_err());

        let r_def: ReviewArgs = serde_json::from_str("{}").unwrap();
        assert_eq!(r_def.effective_limit(), 50);
        assert!(r_def.validate().is_ok());
        assert!(ReviewArgs { limit: Some(1) }.validate().is_ok());
        assert!(ReviewArgs { limit: Some(200) }.validate().is_ok());
        assert_eq!(
            ReviewArgs { limit: Some(0) }.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            ReviewArgs { limit: Some(201) }.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let mut hr_ok = HandoffResolveArgs {
            request_id: UUID.to_owned(),
            id: "1".repeat(20),
        };
        assert!(hr_ok.validate().is_ok());
        for bad_id in ["", "123a", "-1", &"9".repeat(21)] {
            let mut hr_bad = HandoffResolveArgs {
                request_id: UUID.to_owned(),
                id: bad_id.to_owned(),
            };
            assert_eq!(hr_bad.validate().unwrap_err().code, ErrorCode::InvalidInput);
        }
    }

    #[test]
    fn match_and_impact_validation() {
        let hex64 = "a".repeat(64);
        assert!(
            MatchArgs {
                path: "src/lib.rs".to_owned(),
                exclude: vec![hex64.clone(); 64],
            }
            .validate()
            .is_ok()
        );
        assert_eq!(
            MatchArgs {
                path: "src/lib.rs".to_owned(),
                exclude: vec![hex64; 65],
            }
            .validate()
            .unwrap_err()
            .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            MatchArgs {
                path: "../escape.rs".to_owned(),
                exclude: vec![],
            }
            .validate()
            .unwrap_err()
            .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            MatchArgs {
                path: "src/lib.rs".to_owned(),
                exclude: vec!["not-hex".to_owned()],
            }
            .validate()
            .unwrap_err()
            .code,
            ErrorCode::InvalidInput
        );

        assert!(
            ImpactArgs {
                paths: vec!["src/lib.rs".to_owned(); 32],
                blast: false,
            }
            .validate()
            .is_ok()
        );
        assert_eq!(
            serde_json::to_value(&ImpactArgs {
                paths: vec!["src/lib.rs".to_owned()],
                blast: false,
            })
            .unwrap(),
            serde_json::json!({ "paths": ["src/lib.rs"] })
        );
        let parsed_blast: ImpactArgs =
            serde_json::from_str(r#"{"paths":["src/lib.rs"],"blast":true}"#).unwrap();
        assert!(parsed_blast.blast);
        assert_eq!(
            ImpactArgs {
                paths: vec![],
                blast: false,
            }
            .validate()
            .unwrap_err()
            .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            ImpactArgs {
                paths: vec!["src/lib.rs".to_owned(); 33],
                blast: false,
            }
            .validate()
            .unwrap_err()
            .code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn capture_validation() {
        let mut cap_empty = CaptureArgs {
            request_id: UUID.to_owned(),
            commits: None,
            test: None,
        };
        assert_eq!(
            cap_empty.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );
        let mut cap_ok = CaptureArgs {
            request_id: UUID.to_owned(),
            commits: Some(20),
            test: Some(CaptureTestArgs {
                name: "x".repeat(200),
                outcome: CaptureTestOutcome::Fail,
                path: "tests/t.rs".to_owned(),
            }),
        };
        assert!(cap_ok.validate().is_ok());
        let mut cap_zero = CaptureArgs {
            request_id: UUID.to_owned(),
            commits: Some(0),
            test: None,
        };
        assert_eq!(
            cap_zero.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );
        let mut cap_over = CaptureArgs {
            request_id: UUID.to_owned(),
            commits: Some(21),
            test: None,
        };
        assert_eq!(
            cap_over.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );
        let mut cap_long_name = CaptureArgs {
            request_id: UUID.to_owned(),
            commits: None,
            test: Some(CaptureTestArgs {
                name: "x".repeat(201),
                outcome: CaptureTestOutcome::Pass,
                path: "tests/t.rs".to_owned(),
            }),
        };
        assert_eq!(
            cap_long_name.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn quirk_args_validation() {
        let ql: QuirkListArgs = serde_json::from_str("{}").unwrap();
        assert!(ql.validate().is_ok());
        assert!(serde_json::from_str::<QuirkListArgs>(r#"{"x":1}"#).is_err());

        let mut qa_ok = QuirkAddArgs {
            request_id: UUID.to_owned(),
            text: "a".repeat(300),
            tags: vec!["rust".to_owned(), "a_b-9".to_owned(), "t".repeat(32)],
        };
        assert!(qa_ok.validate().is_ok());
        let mut qa_long = QuirkAddArgs {
            request_id: UUID.to_owned(),
            text: "a".repeat(301),
            tags: vec![],
        };
        assert_eq!(
            qa_long.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );
        let mut qa_secret = QuirkAddArgs {
            request_id: UUID.to_owned(),
            text: "ghp_0123456789abcdef0123456789abcdef0123".to_owned(),
            tags: vec![],
        };
        assert_eq!(
            qa_secret.validate().unwrap_err().code,
            ErrorCode::SecretBlocked
        );
        let mut qa_many_tags = QuirkAddArgs {
            request_id: UUID.to_owned(),
            text: "ok".to_owned(),
            tags: vec!["a".to_owned(); 5],
        };
        assert_eq!(
            qa_many_tags.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );
        for bad_tag in ["", "Upper", "bad tag", &"a".repeat(33)] {
            let mut qa_bad_tag = QuirkAddArgs {
                request_id: UUID.to_owned(),
                text: "ok".to_owned(),
                tags: vec![bad_tag.to_owned()],
            };
            assert_eq!(
                qa_bad_tag.validate().unwrap_err().code,
                ErrorCode::InvalidInput
            );
        }

        let mut qr_ok = QuirkRemoveArgs {
            request_id: UUID.to_owned(),
            id: "Q-0123abcd".to_owned(),
        };
        assert!(qr_ok.validate().is_ok());
        for bad_id in ["Q-0123ABCd", "M-0123abcd", "Q-0123abc", "Q-0123abcde"] {
            let mut qr_bad = QuirkRemoveArgs {
                request_id: UUID.to_owned(),
                id: bad_id.to_owned(),
            };
            assert_eq!(qr_bad.validate().unwrap_err().code, ErrorCode::InvalidInput);
        }
    }
}
