//! Additive v1.6 wire contract types: outcomes, predicates, handoff tiers, and project settings.

use serde::{Deserialize, Serialize};

use crate::contract::fields::{validate_path, validate_text};
use crate::contract::types::{DomainError, ErrorCode, limits};

/// Maximum UTF-8 byte length of a `literal_absent` predicate literal.
pub const MAX_PREDICATE_LITERAL: usize = 256;

/// Explicit feedback outcome recorded against a memory revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryOutcome {
    Used,
    Ignored,
    Contradicted,
}

impl MemoryOutcome {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Used => "used",
            Self::Ignored => "ignored",
            Self::Contradicted => "contradicted",
        }
    }

    /// Parses a canonical wire string into `MemoryOutcome`.
    pub fn parse_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "used" => Ok(Self::Used),
            "ignored" => Ok(Self::Ignored),
            "contradicted" => Ok(Self::Contradicted),
            _ => Err(DomainError::new(
                ErrorCode::InvalidInput,
                "invalid memory outcome",
            )),
        }
    }
}

/// Cumulative outcome counters stored on a memory revision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutcomeCounts {
    #[serde(default)]
    pub used: u32,
    #[serde(default)]
    pub ignored: u32,
    #[serde(default)]
    pub contradicted: u32,
}

impl OutcomeCounts {
    /// Returns true when every outcome counter is zero.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.used == 0 && self.ignored == 0 && self.contradicted == 0
    }
}

/// Built-in non-executing invariant predicate categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PredicateKind {
    SymbolExists,
    SymbolAbsent,
    PathExists,
    PathAbsent,
    LiteralAbsent,
}

impl PredicateKind {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SymbolExists => "symbol_exists",
            Self::SymbolAbsent => "symbol_absent",
            Self::PathExists => "path_exists",
            Self::PathAbsent => "path_absent",
            Self::LiteralAbsent => "literal_absent",
        }
    }

    /// Parses a canonical wire string into `PredicateKind`.
    pub fn parse_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "symbol_exists" => Ok(Self::SymbolExists),
            "symbol_absent" => Ok(Self::SymbolAbsent),
            "path_exists" => Ok(Self::PathExists),
            "path_absent" => Ok(Self::PathAbsent),
            "literal_absent" => Ok(Self::LiteralAbsent),
            _ => Err(DomainError::new(
                ErrorCode::InvalidInput,
                "invalid predicate type",
            )),
        }
    }
}

/// Inert declarative predicate attached to an `invariant` memory revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Predicate {
    #[serde(rename = "type")]
    pub kind: PredicateKind,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub literal: Option<String>,
}

impl Predicate {
    /// Validates `path`, required variant fields, and forbidden extra fields of wire input.
    pub fn validate(&self) -> Result<(), DomainError> {
        self.check(true)
    }

    /// The same shape rules for a stored row, without secret screening.
    pub(crate) fn validate_stored(&self) -> Result<(), DomainError> {
        self.check(false)
    }

    fn check(&self, screen_secrets: bool) -> Result<(), DomainError> {
        validate_path(&self.path, "predicate.path", screen_secrets)?;
        match self.kind {
            PredicateKind::SymbolExists | PredicateKind::SymbolAbsent => {
                let sym = self.symbol.as_deref().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::InvalidInput,
                        "predicate.symbol is required for symbol predicates",
                    )
                })?;
                let max = limits::SYMBOL_NAME;
                validate_text(sym, "predicate.symbol", max, false, screen_secrets)?;
                if self.literal.is_some() {
                    return Err(DomainError::new(
                        ErrorCode::InvalidInput,
                        "predicate.literal is only allowed for literal_absent",
                    ));
                }
            }
            PredicateKind::PathExists | PredicateKind::PathAbsent => {
                if self.symbol.is_some() || self.literal.is_some() {
                    return Err(DomainError::new(
                        ErrorCode::InvalidInput,
                        "path predicates do not accept symbol or literal",
                    ));
                }
            }
            PredicateKind::LiteralAbsent => {
                if self.symbol.is_some() {
                    return Err(DomainError::new(
                        ErrorCode::InvalidInput,
                        "predicate.symbol is only allowed for symbol predicates",
                    ));
                }
                let lit = self.literal.as_deref().ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::InvalidInput,
                        "predicate.literal is required for literal_absent",
                    )
                })?;
                let max = MAX_PREDICATE_LITERAL;
                validate_text(lit, "predicate.literal", max, false, screen_secrets)?;
            }
        }
        Ok(())
    }
}

/// Quality tier for saved handoffs (`rich` always outranks `auto`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffTier {
    #[default]
    Rich,
    Auto,
}

impl HandoffTier {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rich => "rich",
            Self::Auto => "auto",
        }
    }

    /// Parses a canonical wire string into `HandoffTier`.
    pub fn parse_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "rich" => Ok(Self::Rich),
            "auto" => Ok(Self::Auto),
            _ => Err(DomainError::new(
                ErrorCode::InvalidInput,
                "invalid handoff tier",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::types::{
        EvidenceRef, MemoryKind, VerificationStatus, validate_evidence_span,
    };
    use crate::contract::validate::decode_and_validate_request;
    use crate::core::boot::{BootCandidate, pack_boot_envelope};
    use crate::core::heat::kind_decay_params;

    fn valid_sha256() -> String {
        "a".repeat(64)
    }

    fn commit_with_evidence(evidence_json: &str) -> Result<(), DomainError> {
        let head = "0".repeat(64);
        let payload = format!(
            r#"{{"v":1,"op":"commit","args":{{"expectHead":"{head}","requestId":"550e8400-e29b-41d4-a716-446655440000","message":"span test","changes":[{{"type":"memory.put","id":"M1","kind":"finding","text":"hello","evidence":{evidence_json}}}]}}}}"#
        );
        decode_and_validate_request(payload.as_bytes()).map(|_| ())
    }

    #[test]
    fn evidence_ref_v15_json_roundtrips_and_dead_end_parses() {
        let raw_min =
            r#"{"path":"src/lib.rs","blob":"sha1:0123456789abcdef0123456789abcdef01234567"}"#;
        let parsed: EvidenceRef = serde_json::from_str(raw_min).expect("parse 1.5 EvidenceRef");
        assert_eq!(serde_json::to_string(&parsed).expect("serialize"), raw_min);

        let raw_sym = r#"{"path":"src/lib.rs","symbol":"run","blob":"sha1:0123456789abcdef0123456789abcdef01234567"}"#;
        let parsed_sym: EvidenceRef =
            serde_json::from_str(raw_sym).expect("parse 1.5 EvidenceRef with symbol");
        assert_eq!(
            serde_json::to_string(&parsed_sym).expect("serialize"),
            raw_sym
        );

        let kind = MemoryKind::parse_str("dead_end").expect("dead_end must parse");
        assert_eq!(kind, MemoryKind::DeadEnd);
        assert_eq!(kind.as_str(), "dead_end");
        assert_eq!(
            serde_json::to_string(&kind).expect("serialize"),
            "\"dead_end\""
        );
        assert_eq!(
            serde_json::from_str::<MemoryKind>("\"dead_end\"").expect("deserialize"),
            MemoryKind::DeadEnd
        );
    }

    #[test]
    fn evidence_span_validation_rules_and_commit_wiring() {
        let blob = "sha1:0123456789abcdef0123456789abcdef01234567";
        let span = valid_sha256();

        // Valid: no span, lines only, and lines + spanHash at bounds.
        assert!(validate_evidence_span(None, None, None).is_ok());
        assert!(validate_evidence_span(Some(1), Some(1_000_000), None).is_ok());
        assert!(validate_evidence_span(Some(10), Some(10), Some(&span)).is_ok());
        let ok_ev = format!(
            r#"{{"path":"src/lib.rs","blob":"{blob}","firstLine":1,"lastLine":1000000,"spanHash":"{span}"}}"#
        );
        assert!(commit_with_evidence(&ok_ev).is_ok());

        // Rule 1: one line without the other.
        let only_first = format!(r#"{{"path":"src/lib.rs","blob":"{blob}","firstLine":1}}"#);
        assert_eq!(
            commit_with_evidence(&only_first).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        let only_last = format!(r#"{{"path":"src/lib.rs","blob":"{blob}","lastLine":5}}"#);
        assert_eq!(
            commit_with_evidence(&only_last).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Rule 2: first == 0 or first > last.
        let zero_first =
            format!(r#"{{"path":"src/lib.rs","blob":"{blob}","firstLine":0,"lastLine":5}}"#);
        assert_eq!(
            commit_with_evidence(&zero_first).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        let reversed =
            format!(r#"{{"path":"src/lib.rs","blob":"{blob}","firstLine":12,"lastLine":11}}"#);
        assert_eq!(
            commit_with_evidence(&reversed).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Rule 3: last > 1_000_000.
        let too_large =
            format!(r#"{{"path":"src/lib.rs","blob":"{blob}","firstLine":1,"lastLine":1000001}}"#);
        assert_eq!(
            commit_with_evidence(&too_large).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Rule 4: spanHash without lines.
        let hash_no_lines =
            format!(r#"{{"path":"src/lib.rs","blob":"{blob}","spanHash":"{span}"}}"#);
        assert_eq!(
            commit_with_evidence(&hash_no_lines).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Rule 5: spanHash not 64 lowercase hex (short, uppercase, non-hex).
        for bad_hash in ["abcd", &"A".repeat(64), &"g".repeat(64)] {
            let bad_ev = format!(
                r#"{{"path":"src/lib.rs","blob":"{blob}","firstLine":1,"lastLine":2,"spanHash":"{bad_hash}"}}"#
            );
            assert_eq!(
                commit_with_evidence(&bad_ev).unwrap_err().code,
                ErrorCode::InvalidInput
            );
        }

        // Unknown fields stay denied.
        let unknown = format!(r#"{{"path":"src/lib.rs","blob":"{blob}","extra":1}}"#);
        assert!(serde_json::from_str::<EvidenceRef>(&unknown).is_err());
    }

    #[test]
    fn dead_end_decay_and_boot_ordinary_treatment() {
        assert_eq!(kind_decay_params(MemoryKind::DeadEnd), (14 * 1_440, 800));
        let now = 1_795_700_000;
        let input = crate::core::boot::BootPackInput {
            snapshot: "0".repeat(64),
            as_of_secs: now,
            latest_handoff: None,
            active_memories: vec![BootCandidate {
                id: "DE-1".to_owned(),
                kind: MemoryKind::DeadEnd,
                text: "Tried X; failed".to_owned(),
                pinned: false,
                last_touch: now,
                evidence_path: None,
                title: None,
                origin: "agent".to_owned(),
                verification: VerificationStatus::Unverified,
                scoped: false,
                draft: false,
                expires_at: None,
                outcomes: OutcomeCounts::default(),
                contradicted_by: Vec::new(),
            }],
            agent_row_cap: 0,
            budget: crate::contract::EffectiveBudget {
                tokens: 2048,
                bytes: 8192,
            },
        };
        let encoded = pack_boot_envelope(input).expect("pack boot");
        let parsed: serde_json::Value = serde_json::from_str(&encoded).expect("json");
        assert_eq!(parsed["data"]["hot"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["data"]["hot"][0]["kind"], "dead_end");
        assert_eq!(parsed["data"]["hot"][0]["heat"], 800);

        // Once cooled below BOOT_MIN_HEAT, unpinned dead_end drops out like any ordinary memory.
        let cooled = pack_boot_envelope(crate::core::boot::BootPackInput {
            snapshot: "0".repeat(64),
            as_of_secs: now + 100 * 86_400,
            latest_handoff: None,
            active_memories: vec![BootCandidate {
                id: "DE-1".to_owned(),
                kind: MemoryKind::DeadEnd,
                text: "Tried X; failed".to_owned(),
                pinned: false,
                last_touch: now,
                evidence_path: None,
                title: None,
                origin: "agent".to_owned(),
                verification: VerificationStatus::Unverified,
                scoped: false,
                draft: false,
                expires_at: None,
                outcomes: OutcomeCounts::default(),
                contradicted_by: Vec::new(),
            }],
            agent_row_cap: 0,
            budget: crate::contract::EffectiveBudget {
                tokens: 2048,
                bytes: 8192,
            },
        })
        .expect("pack cooled boot");
        let cooled_json: serde_json::Value = serde_json::from_str(&cooled).expect("json");
        assert!(cooled_json["data"]["hot"].as_array().unwrap().is_empty());
    }

    #[test]
    fn outcomes_and_handoff_tier_roundtrip() {
        for (o, s) in [
            (MemoryOutcome::Used, "used"),
            (MemoryOutcome::Ignored, "ignored"),
            (MemoryOutcome::Contradicted, "contradicted"),
        ] {
            assert_eq!(o.as_str(), s);
            assert_eq!(MemoryOutcome::parse_str(s).unwrap(), o);
            assert_eq!(serde_json::to_string(&o).unwrap(), format!("\"{s}\""));
        }
        assert_eq!(
            MemoryOutcome::parse_str("bad").unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let zero = OutcomeCounts::default();
        assert!(zero.is_zero());
        let counts = OutcomeCounts {
            used: 2,
            ignored: 1,
            contradicted: 0,
        };
        assert!(!counts.is_zero());
        let json = serde_json::to_string(&counts).unwrap();
        assert_eq!(
            serde_json::from_str::<OutcomeCounts>(&json).unwrap(),
            counts
        );

        assert_eq!(HandoffTier::default(), HandoffTier::Rich);
        assert_eq!(HandoffTier::parse_str("auto").unwrap(), HandoffTier::Auto);
        assert_eq!(HandoffTier::Auto.as_str(), "auto");
        assert_eq!(
            HandoffTier::parse_str("other").unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn predicate_serde_and_validation() {
        let sym_ok: Predicate =
            serde_json::from_str(r#"{"type":"symbol_exists","path":"src/lib.rs","symbol":"main"}"#)
                .unwrap();
        assert!(sym_ok.validate().is_ok());
        assert_eq!(
            serde_json::to_string(&sym_ok).unwrap(),
            r#"{"type":"symbol_exists","path":"src/lib.rs","symbol":"main"}"#
        );

        let sym_missing = Predicate {
            kind: PredicateKind::SymbolAbsent,
            path: "src/lib.rs".to_owned(),
            symbol: None,
            literal: None,
        };
        assert_eq!(
            sym_missing.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let path_ok = Predicate {
            kind: PredicateKind::PathExists,
            path: "src/lib.rs".to_owned(),
            symbol: None,
            literal: None,
        };
        assert!(path_ok.validate().is_ok());

        let path_bad = Predicate {
            kind: PredicateKind::PathAbsent,
            path: "../escape.rs".to_owned(),
            symbol: None,
            literal: None,
        };
        assert_eq!(
            path_bad.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let path_extra = Predicate {
            kind: PredicateKind::PathExists,
            path: "src/lib.rs".to_owned(),
            symbol: Some("x".to_owned()),
            literal: None,
        };
        assert_eq!(
            path_extra.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let lit_ok = Predicate {
            kind: PredicateKind::LiteralAbsent,
            path: "src/lib.rs".to_owned(),
            symbol: None,
            literal: Some("x".repeat(256)),
        };
        assert!(lit_ok.validate().is_ok());

        let lit_too_long = Predicate {
            kind: PredicateKind::LiteralAbsent,
            path: "src/lib.rs".to_owned(),
            symbol: None,
            literal: Some("x".repeat(257)),
        };
        assert_eq!(
            lit_too_long.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let lit_empty = Predicate {
            kind: PredicateKind::LiteralAbsent,
            path: "src/lib.rs".to_owned(),
            symbol: None,
            literal: Some(String::new()),
        };
        assert_eq!(
            lit_empty.validate().unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }
}
