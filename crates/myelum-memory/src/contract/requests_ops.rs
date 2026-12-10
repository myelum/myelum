//! Wire request argument structs for session handoffs, `handoff_resolve`, `match`, and `impact`.

use serde::{Deserialize, Serialize};

use crate::contract::HandoffTier;
use crate::contract::fields::{validate_relative_path, validate_sha256_hex, validate_uuid};
use crate::contract::types::{DomainError, ErrorCode};

/// Maximum revision digests in `match.exclude`.
pub const MAX_MATCH_EXCLUDE: usize = 64;
/// Maximum changed file paths accepted by `impact`.
pub const MAX_IMPACT_PATHS: usize = 32;

/// Reported outcome of one structured verification check attached to a handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckOutcome {
    Pass,
    Fail,
    Untested,
}

/// One repo-relative file path and its Git working-byte blob digest captured at handoff time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrackedFileRef {
    pub path: String,
    pub blob: String,
}

/// One structured verification record stored on a handoff checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HandoffCheck {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub outcome: CheckOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_by: Option<String>,
}

/// Arguments for `handoff` (read open or historical structured session handoffs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HandoffArgs {
    pub id: Option<String>,
    pub story: Option<String>,
    #[serde(default)]
    pub include_resolved: bool,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

/// Arguments for `handoff_save` (persist a bounded gated session handoff for clean-session resume).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HandoffSaveArgs {
    pub request_id: String,
    #[serde(default)]
    pub story: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub harness: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub token_count: Option<u64>,
    pub summary: String,
    #[serde(default)]
    pub completed: Vec<String>,
    #[serde(default)]
    pub next_steps: Vec<String>,
    #[serde(default)]
    pub touched_files: Vec<String>,
    #[serde(default)]
    pub open_questions: Vec<String>,
    #[serde(default)]
    pub verification: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub git_head: Option<String>,
    #[serde(default)]
    pub tracked_files: Vec<TrackedFileRef>,
    #[serde(default)]
    pub checks: Vec<HandoffCheck>,
    #[serde(default)]
    pub supersedes_id: Option<String>,
    /// Resolves the newest open handoff matching story, branch and session (v1.6, opt-in).
    #[serde(default)]
    pub supersede_latest: bool,
    /// Prior session this checkpoint continues; widens `supersedeLatest` session matching (v1.6).
    #[serde(default)]
    pub continues_session: Option<String>,
    /// Quality tier of this checkpoint; only `auto` joins the request digest (v1.6).
    #[serde(default)]
    pub tier: Option<HandoffTier>,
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

/// Maximum `--error-symbol` entries accepted by `impact --reverse`.
const MAX_IMPACT_ERROR_SYMBOLS: usize = 32;
/// Maximum byte length for one `--error-symbol` identifier.
const MAX_IMPACT_ERROR_SYMBOL_LEN: usize = 128;

/// Arguments for `impact` (emit fixed-template test commands and optional `--blast` / `--reverse` radar).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImpactArgs {
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub blast: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reverse: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub error_symbols: Vec<String>,
}

impl ImpactArgs {
    /// Validates `paths` contains `1..=32` clean root-relative paths and optional error symbols.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.paths.is_empty() || self.paths.len() > MAX_IMPACT_PATHS {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("paths must contain 1..={MAX_IMPACT_PATHS} entries"),
            ));
        }
        for path in &self.paths {
            if self.blast && !self.reverse {
                let _ = crate::core::impact_tests_cfg::parse_impact_target_spec(path)?;
            } else {
                validate_relative_path(path, "paths")?;
            }
        }
        if self.error_symbols.len() > MAX_IMPACT_ERROR_SYMBOLS {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("errorSymbols must contain at most {MAX_IMPACT_ERROR_SYMBOLS} entries"),
            ));
        }
        for sym in &self.error_symbols {
            if sym.is_empty()
                || sym.len() > MAX_IMPACT_ERROR_SYMBOL_LEN
                || sym.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(DomainError::new(
                    ErrorCode::InvalidInput,
                    "errorSymbols entries must be 1..=128 printable bytes",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::types::ErrorCode;

    const UUID: &str = "550e8400-e29b-41d4-a716-446655440000";

    #[test]
    fn handoff_resolve_validation() {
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
                reverse: false,
                error_symbols: vec![],
            }
            .validate()
            .is_ok()
        );
        assert_eq!(
            serde_json::to_value(&ImpactArgs {
                paths: vec!["src/lib.rs".to_owned()],
                blast: false,
                reverse: false,
                error_symbols: vec![],
            })
            .unwrap(),
            serde_json::json!({ "paths": ["src/lib.rs"] })
        );
    }

    #[test]
    fn impact_reverse_validation() {
        let parsed: ImpactArgs = serde_json::from_str(
            r#"{"paths":["src/lib.rs"],"blast":true,"reverse":true,"errorSymbols":["foo"]}"#,
        )
        .unwrap();
        assert!(parsed.blast && parsed.reverse && parsed.error_symbols == vec!["foo"]);
        assert!(parsed.validate().is_ok());
        for bad in [
            ImpactArgs {
                paths: vec![],
                blast: false,
                reverse: false,
                error_symbols: vec![],
            },
            ImpactArgs {
                paths: vec!["src/lib.rs".to_owned(); 33],
                blast: false,
                reverse: false,
                error_symbols: vec![],
            },
            ImpactArgs {
                paths: vec!["src/lib.rs".to_owned()],
                blast: true,
                reverse: true,
                error_symbols: vec![String::new()],
            },
        ] {
            assert_eq!(bad.validate().unwrap_err().code, ErrorCode::InvalidInput);
        }
    }
}
