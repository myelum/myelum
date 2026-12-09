//! Additive v1.6 wire request argument structs (`handoff_resolve`, `match`, `impact`).

use serde::{Deserialize, Serialize};

use crate::contract::fields::{validate_relative_path, validate_sha256_hex, validate_uuid};
use crate::contract::types::{DomainError, ErrorCode};

/// Maximum revision digests in `match.exclude`.
pub const MAX_MATCH_EXCLUDE: usize = 64;
/// Maximum changed file paths accepted by `impact`.
pub const MAX_IMPACT_PATHS: usize = 32;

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
}
