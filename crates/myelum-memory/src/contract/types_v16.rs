//! Additive v1.6 wire contract types: outcomes, predicates, handoff tiers, and project settings.

use serde::{Deserialize, Serialize};

use crate::contract::fields::{validate_path, validate_text};
use crate::contract::types::{DomainError, ErrorCode, limits};

/// Maximum UTF-8 byte length of a `literal_absent` predicate literal.
pub const MAX_PREDICATE_LITERAL: usize = 256;
/// Maximum allowed `sessionWriteCap` setting value (`0` disables the cap).
pub const MAX_SESSION_WRITE_CAP: u16 = 1_000;
/// Maximum allowed `bootAgentRows` setting value (`0` disables the cap).
pub const MAX_BOOT_AGENT_ROWS: u16 = 50;
/// Minimum allowed `draftTtlDays` setting value.
pub const MIN_DRAFT_TTL_DAYS: u16 = 1;
/// Maximum allowed `draftTtlDays` setting value.
pub const MAX_DRAFT_TTL_DAYS: u16 = 365;
/// Default `draftTtlDays` setting value (`D5`).
pub const DEFAULT_DRAFT_TTL_DAYS: u16 = 14;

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

/// Project policy for agent-authored memory writes (`D5`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentWritesPolicy {
    #[default]
    Legacy,
    Provisional,
}

impl AgentWritesPolicy {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Provisional => "provisional",
        }
    }

    /// Parses a canonical wire string.
    pub fn parse_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "legacy" => Ok(Self::Legacy),
            "provisional" => Ok(Self::Provisional),
            _ => Err(DomainError::new(
                ErrorCode::InvalidInput,
                "agentWrites must be legacy or provisional",
            )),
        }
    }
}

/// Project policy governing who may modify pinned memories (`D5`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinPolicy {
    #[default]
    Open,
    Owner,
}

impl PinPolicy {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Owner => "owner",
        }
    }

    /// Parses a canonical wire string.
    pub fn parse_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "open" => Ok(Self::Open),
            "owner" => Ok(Self::Owner),
            _ => Err(DomainError::new(
                ErrorCode::InvalidInput,
                "pinPolicy must be open or owner",
            )),
        }
    }
}

/// Project opt-in toggle for owner-maintained machine quirks (`D5`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineQuirksPolicy {
    #[default]
    Off,
    On,
}

impl MachineQuirksPolicy {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
        }
    }

    /// Parses a canonical wire string.
    pub fn parse_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "off" => Ok(Self::Off),
            "on" => Ok(Self::On),
            _ => Err(DomainError::new(
                ErrorCode::InvalidInput,
                "machineQuirks must be off or on",
            )),
        }
    }
}

/// Recognized project settings keys stored in the unsealed `settings` table (`D5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SettingKey {
    AgentWrites,
    PinPolicy,
    SessionWriteCap,
    BootAgentRows,
    DraftTtlDays,
    MachineQuirks,
}

impl SettingKey {
    /// All recognized settings keys in canonical display order.
    pub const ALL: [Self; 6] = [
        Self::AgentWrites,
        Self::PinPolicy,
        Self::SessionWriteCap,
        Self::BootAgentRows,
        Self::DraftTtlDays,
        Self::MachineQuirks,
    ];

    /// Canonical camelCase wire key name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentWrites => "agentWrites",
            Self::PinPolicy => "pinPolicy",
            Self::SessionWriteCap => "sessionWriteCap",
            Self::BootAgentRows => "bootAgentRows",
            Self::DraftTtlDays => "draftTtlDays",
            Self::MachineQuirks => "machineQuirks",
        }
    }

    /// Parses a canonical camelCase setting key.
    pub fn parse_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "agentWrites" => Ok(Self::AgentWrites),
            "pinPolicy" => Ok(Self::PinPolicy),
            "sessionWriteCap" => Ok(Self::SessionWriteCap),
            "bootAgentRows" => Ok(Self::BootAgentRows),
            "draftTtlDays" => Ok(Self::DraftTtlDays),
            "machineQuirks" => Ok(Self::MachineQuirks),
            _ => Err(DomainError::new(
                ErrorCode::InvalidInput,
                "unknown setting key",
            )),
        }
    }
}

/// Validated value corresponding to a [`SettingKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingValue {
    AgentWrites(AgentWritesPolicy),
    PinPolicy(PinPolicy),
    SessionWriteCap(u16),
    BootAgentRows(u16),
    DraftTtlDays(u16),
    MachineQuirks(MachineQuirksPolicy),
}

impl SettingValue {
    /// Canonical string representation stored in the `settings` table.
    #[must_use]
    pub fn to_wire_string(self) -> String {
        match self {
            Self::AgentWrites(v) => v.as_str().to_owned(),
            Self::PinPolicy(v) => v.as_str().to_owned(),
            Self::SessionWriteCap(n) | Self::BootAgentRows(n) | Self::DraftTtlDays(n) => {
                n.to_string()
            }
            Self::MachineQuirks(v) => v.as_str().to_owned(),
        }
    }
}

/// Effective project settings with v1.5-compatible defaults (`D5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    pub agent_writes: AgentWritesPolicy,
    pub pin_policy: PinPolicy,
    pub session_write_cap: u16,
    pub boot_agent_rows: u16,
    pub draft_ttl_days: u16,
    pub machine_quirks: MachineQuirksPolicy,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            agent_writes: AgentWritesPolicy::Legacy,
            pin_policy: PinPolicy::Open,
            session_write_cap: 0,
            boot_agent_rows: 0,
            draft_ttl_days: DEFAULT_DRAFT_TTL_DAYS,
            machine_quirks: MachineQuirksPolicy::Off,
        }
    }
}

impl Settings {
    /// Parses and range-checks a wire setting value for `key`.
    pub fn parse_value(key: SettingKey, raw: &str) -> Result<SettingValue, DomainError> {
        match key {
            SettingKey::AgentWrites => Ok(SettingValue::AgentWrites(AgentWritesPolicy::parse_str(
                raw,
            )?)),
            SettingKey::PinPolicy => Ok(SettingValue::PinPolicy(PinPolicy::parse_str(raw)?)),
            SettingKey::SessionWriteCap => Ok(SettingValue::SessionWriteCap(parse_setting_u16(
                raw,
                key.as_str(),
                0,
                MAX_SESSION_WRITE_CAP,
            )?)),
            SettingKey::BootAgentRows => Ok(SettingValue::BootAgentRows(parse_setting_u16(
                raw,
                key.as_str(),
                0,
                MAX_BOOT_AGENT_ROWS,
            )?)),
            SettingKey::DraftTtlDays => Ok(SettingValue::DraftTtlDays(parse_setting_u16(
                raw,
                key.as_str(),
                MIN_DRAFT_TTL_DAYS,
                MAX_DRAFT_TTL_DAYS,
            )?)),
            SettingKey::MachineQuirks => Ok(SettingValue::MachineQuirks(
                MachineQuirksPolicy::parse_str(raw)?,
            )),
        }
    }

    /// Applies one validated [`SettingValue`] onto this settings snapshot.
    pub fn apply(&mut self, value: SettingValue) {
        match value {
            SettingValue::AgentWrites(v) => self.agent_writes = v,
            SettingValue::PinPolicy(v) => self.pin_policy = v,
            SettingValue::SessionWriteCap(n) => self.session_write_cap = n,
            SettingValue::BootAgentRows(n) => self.boot_agent_rows = n,
            SettingValue::DraftTtlDays(n) => self.draft_ttl_days = n,
            SettingValue::MachineQuirks(v) => self.machine_quirks = v,
        }
    }
}

fn parse_setting_u16(raw: &str, field: &str, min: u16, max: u16) -> Result<u16, DomainError> {
    if raw.is_empty()
        || (raw.len() > 1 && raw.starts_with('0'))
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be an integer in {min}..={max}"),
        ));
    }
    let parsed: u16 = raw.parse().map_err(|_| {
        DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be an integer in {min}..={max}"),
        )
    })?;
    if parsed < min || parsed > max {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be in {min}..={max}"),
        ));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::types::{
        EvidenceRef, MemoryKind, VerificationStatus, validate_evidence_span,
    };
    use crate::contract::validate::decode_and_validate_request;
    use crate::core::boot::{BootCandidate, BootScope, pack_boot_envelope};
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
            scope: BootScope::Global,
            focus: None,
            latest_handoff: None,
            ready_stories: vec![],
            active_memories: vec![BootCandidate {
                id: "DE-1".to_owned(),
                kind: MemoryKind::DeadEnd,
                text: "Tried X; failed".to_owned(),
                story: None,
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
            scope: BootScope::Global,
            focus: None,
            latest_handoff: None,
            ready_stories: vec![],
            active_memories: vec![BootCandidate {
                id: "DE-1".to_owned(),
                kind: MemoryKind::DeadEnd,
                text: "Tried X; failed".to_owned(),
                story: None,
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

    #[test]
    fn settings_defaults_parsing_and_ranges() {
        let mut s = Settings::default();
        assert_eq!(s.agent_writes, AgentWritesPolicy::Legacy);
        assert_eq!(s.pin_policy, PinPolicy::Open);
        assert_eq!(s.session_write_cap, 0);
        assert_eq!(s.boot_agent_rows, 0);
        assert_eq!(s.draft_ttl_days, 14);
        assert_eq!(s.machine_quirks, MachineQuirksPolicy::Off);

        for (key, ok_vals, bad_vals) in [
            (
                SettingKey::AgentWrites,
                &["legacy", "provisional"][..],
                &["", "strict", "Legacy"][..],
            ),
            (
                SettingKey::PinPolicy,
                &["open", "owner"][..],
                &["", "admin", "OPEN"][..],
            ),
            (
                SettingKey::SessionWriteCap,
                &["0", "1", "1000"][..],
                &["", "-1", "01", "1001", "abc"][..],
            ),
            (
                SettingKey::BootAgentRows,
                &["0", "50"][..],
                &["", "51", "00"][..],
            ),
            (
                SettingKey::DraftTtlDays,
                &["1", "14", "365"][..],
                &["", "0", "366", "01"][..],
            ),
            (
                SettingKey::MachineQuirks,
                &["off", "on"][..],
                &["", "true", "false"][..],
            ),
        ] {
            assert_eq!(SettingKey::parse_str(key.as_str()).unwrap(), key);
            for ok in ok_vals {
                let v = Settings::parse_value(key, ok).unwrap();
                assert_eq!(v.to_wire_string(), *ok);
                s.apply(v);
            }
            for bad in bad_vals {
                assert_eq!(
                    Settings::parse_value(key, bad).unwrap_err().code,
                    ErrorCode::InvalidInput,
                    "expected InvalidInput for {}={bad}",
                    key.as_str()
                );
            }
        }
    }
}
