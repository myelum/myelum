//! Strict wire request decoding and boundary validation for all 17 v1 operations.

use std::collections::BTreeMap;

use crate::contract::json::{
    CanonicalValue, StrictJsonError, canonical_to_serde_value, parse_strict_json,
};
use crate::contract::requests::{
    BootArgs, BriefArgs, DecayArgs, IndexArgs, InspectArgs, MemorySearchArgs, OperationV1,
    OutlineArgs, ReadyArgs, RecallArgs, RequestBudget, RequestV1, ResumeArgs,
};
use crate::contract::types::{
    DEFAULT_OUTLINE_LIMIT, DomainError, ErrorCode, WIRE_VERSION, limits, parse_utc_timestamp,
    validate_limit, validate_limit_with_default, validate_logical_id, validate_relative_path,
    validate_sha256_hex, validate_text,
};
use crate::contract::validate_ops::{
    validate_activity, validate_claim, validate_claims, validate_commit, validate_diff,
    validate_heartbeat, validate_history, validate_inspect, validate_release, validate_rollback,
};
use crate::contract::validate_v11::{validate_handoff, validate_handoff_save};

/// Decodes raw UTF-8 JSON bytes into a strictly validated `RequestV1`.
pub fn decode_and_validate_request(bytes: &[u8]) -> Result<RequestV1, DomainError> {
    let ast = parse_strict_json(bytes).map_err(map_json_err)?;
    decode_canonical_request(ast)
}

/// Decodes a validated `CanonicalValue` object from MCP `tools/call` (`{args, budget?}`)
/// combined with the operation name derived from the tool name.
pub fn decode_mcp_tool_call(
    op_name: &str,
    arguments: CanonicalValue,
) -> Result<RequestV1, DomainError> {
    let CanonicalValue::Object(mut obj) = arguments else {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "MCP tool arguments must be a JSON object",
        ));
    };
    let args_val = obj
        .remove("args")
        .unwrap_or_else(|| CanonicalValue::Object(BTreeMap::new()));
    let budget_val = obj.remove("budget");
    if !obj.is_empty() {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "unknown field in MCP tool arguments (expected only args and optional budget)",
        ));
    }
    let budget = decode_budget(budget_val)?;
    let op = decode_operation(op_name, args_val)?;
    let req = RequestV1 {
        v: WIRE_VERSION,
        op,
        budget,
    };
    validate_request(req)
}

fn decode_canonical_request(ast: CanonicalValue) -> Result<RequestV1, DomainError> {
    let CanonicalValue::Object(mut obj) = ast else {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "request must be a JSON object",
        ));
    };
    let v_val = obj
        .remove("v")
        .ok_or_else(|| DomainError::new(ErrorCode::InvalidInput, "missing required field: v"))?;
    let CanonicalValue::Int(v_num) = v_val else {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "field v must be an integer",
        ));
    };
    if v_num != i64::from(WIRE_VERSION) {
        return Err(DomainError::new(
            ErrorCode::UnsupportedVersion,
            format!("unsupported wire version {v_num}; expected {WIRE_VERSION}"),
        ));
    }
    let op_val = obj
        .remove("op")
        .ok_or_else(|| DomainError::new(ErrorCode::InvalidInput, "missing required field: op"))?;
    let CanonicalValue::String(op_name) = op_val else {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "field op must be a string",
        ));
    };
    let args_val = obj
        .remove("args")
        .unwrap_or_else(|| CanonicalValue::Object(BTreeMap::new()));
    let budget_val = obj.remove("budget");
    if !obj.is_empty() {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "unknown top-level request field",
        ));
    }
    let budget = decode_budget(budget_val)?;
    let op = decode_operation(&op_name, args_val)?;
    let req = RequestV1 {
        v: WIRE_VERSION,
        op,
        budget,
    };
    validate_request(req)
}

fn decode_budget(budget_val: Option<CanonicalValue>) -> Result<RequestBudget, DomainError> {
    let Some(val) = budget_val else {
        return Ok(RequestBudget::default());
    };
    let bad = || {
        DomainError::new(
            ErrorCode::BudgetTooSmall,
            "Minimum budget is 128 tokens and 512 bytes.",
        )
    };
    let CanonicalValue::Object(mut map) = val else {
        return Err(bad());
    };
    let parse_dim = |v: Option<CanonicalValue>| -> Result<Option<usize>, DomainError> {
        match v {
            None => Ok(None),
            Some(CanonicalValue::Int(n)) if n >= 0 => {
                Ok(Some(usize::try_from(n).unwrap_or(usize::MAX)))
            }
            _ => Err(bad()),
        }
    };
    let tokens = parse_dim(map.remove("tokens"))?;
    let bytes = parse_dim(map.remove("bytes"))?;
    if !map.is_empty() {
        return Err(bad());
    }
    Ok(RequestBudget { tokens, bytes })
}

fn decode_operation(op_name: &str, args_val: CanonicalValue) -> Result<OperationV1, DomainError> {
    let CanonicalValue::Object(ref map) = args_val else {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "field args must be a JSON object",
        ));
    };
    if op_name == "commit" {
        validate_commit_nested_shapes(map)?;
    }
    let sv = canonical_to_serde_value(&args_val);
    if op_name == "inspect" {
        return Ok(OperationV1::Inspect(
            serde_json::from_value::<InspectArgs>(sv).map_err(|e| {
                let msg = crate::contract::types::inspect_deserialize_error(&e.to_string())
                    .unwrap_or("invalid or unknown fields in inspect args");
                DomainError::new(ErrorCode::InvalidInput, msg)
            })?,
        ));
    }
    OperationV1::decode_named(op_name, sv)
}

fn validate_commit_nested_shapes(
    map: &std::collections::BTreeMap<String, CanonicalValue>,
) -> Result<(), DomainError> {
    let is_obj_or_null =
        |v: &CanonicalValue| matches!(v, CanonicalValue::Object(_) | CanonicalValue::Null);
    if map.get("releaseClaim").is_some_and(|v| !is_obj_or_null(v)) {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "releaseClaim must be an object",
        ));
    }
    if let Some(CanonicalValue::Array(items)) = map.get("changes") {
        for item in items {
            let CanonicalValue::Object(cm) = item else {
                return Err(DomainError::new(
                    ErrorCode::InvalidInput,
                    "each change must be an object",
                ));
            };
            if cm.get("evidence").is_some_and(|v| !is_obj_or_null(v)) {
                return Err(DomainError::new(
                    ErrorCode::InvalidInput,
                    "evidence must be an object",
                ));
            }
        }
    }
    Ok(())
}

fn map_json_err(err: StrictJsonError) -> DomainError {
    let msg = match err {
        StrictJsonError::TooLarge => "input payload exceeds 2 MiB limit".to_owned(),
        StrictJsonError::DepthExceeded => "JSON nesting depth exceeds 12".to_owned(),
        StrictJsonError::DuplicateKey(_) => "duplicate JSON key rejected".to_owned(),
        StrictJsonError::InvalidNumber => "non-integer or out-of-range JSON number".to_owned(),
        StrictJsonError::Syntax(_) => "malformed JSON request".to_owned(),
    };
    DomainError::new(ErrorCode::InvalidInput, msg)
}

/// Validates every field grammar, length cap, enum constraint, and secret-screening rule on a `RequestV1`.
pub fn validate_request(mut req: RequestV1) -> Result<RequestV1, DomainError> {
    if req.v != WIRE_VERSION {
        return Err(DomainError::new(
            ErrorCode::UnsupportedVersion,
            format!("unsupported wire version {}", req.v),
        ));
    }
    match &mut req.op {
        OperationV1::Boot(a) => validate_boot(a)?,
        OperationV1::MemorySearch(a) => validate_memory_search(a)?,
        OperationV1::Decay(a) => validate_decay(a)?,
        OperationV1::Ready(a) => validate_ready(a)?,
        OperationV1::Recall(a) => validate_recall(a)?,
        OperationV1::Outline(a) => validate_outline(a)?,
        OperationV1::Index(a) => validate_index(a)?,
        OperationV1::Commit(a) => validate_commit(a)?,
        OperationV1::Rollback(a) => validate_rollback(a)?,
        OperationV1::History(a) => validate_history(a)?,
        OperationV1::Diff(a) => validate_diff(a)?,
        OperationV1::Claim(a) => validate_claim(a)?,
        OperationV1::Heartbeat(a) => validate_heartbeat(a)?,
        OperationV1::Release(a) => validate_release(a)?,
        OperationV1::Claims(a) => validate_claims(a)?,
        OperationV1::Activity(a) => validate_activity(a)?,
        OperationV1::Inspect(a) => validate_inspect(a)?,
        OperationV1::Handoff(a) => validate_handoff(a)?,
        OperationV1::HandoffSave(a) => validate_handoff_save(a)?,
        OperationV1::Resume(a) => validate_resume(a)?,
        OperationV1::Brief(a) => validate_brief(a)?,
        OperationV1::Settings(a) => a.validate()?,
        OperationV1::SettingsSet(a) => {
            let _ = a.validate()?;
        }
        OperationV1::Review(a) => a.validate()?,
        OperationV1::HandoffResolve(a) => a.validate()?,
        OperationV1::Match(a) => a.validate()?,
        OperationV1::Impact(a) => a.validate()?,
        OperationV1::Capture(a) => a.validate()?,
        OperationV1::QuirkList(a) => a.validate()?,
        OperationV1::QuirkAdd(a) => a.validate()?,
        OperationV1::QuirkRemove(a) => a.validate()?,
        OperationV1::PruneClaims(a) => a.validate()?,
    }
    Ok(req)
}

fn validate_resume(a: &ResumeArgs) -> Result<(), DomainError> {
    validate_logical_id(&a.story, "story")?;
    if let Some(s) = &a.snapshot {
        validate_sha256_hex(s, "snapshot")?;
    }
    if let Some(t) = &a.as_of {
        parse_utc_timestamp(t, "asOf")?;
    }
    Ok(())
}

fn validate_brief(a: &BriefArgs) -> Result<(), DomainError> {
    let invalid = |msg: &str| Err(DomainError::new(ErrorCode::InvalidInput, msg));
    if a.commits && a.task.is_none() {
        return invalid("brief commits applies only to a task");
    }
    match (&a.story, &a.task) {
        (Some(story), None) => {
            validate_logical_id(story, "story")?;
            if a.body {
                return invalid("brief body applies only to a task");
            }
        }
        (None, Some(task)) => {
            validate_text(task, "task", limits::QUERY, false, false)?;
            if a.snapshot.is_some() || a.as_of.is_some() || a.markdown {
                return invalid(
                    "a task brief reads the live worktree; snapshot, asOf and markdown do not apply",
                );
            }
        }
        // Neither: the dirty-tree brief.
        (None, None) => {
            if a.body {
                return invalid("brief body applies only to a task");
            }
            if a.snapshot.is_some() || a.as_of.is_some() || a.markdown {
                return invalid(
                    "a brief without story or task reads the live worktree; snapshot, asOf and markdown do not apply",
                );
            }
        }
        (Some(_), Some(_)) => return invalid("brief takes at most one of story and task"),
    }
    if let Some(s) = &a.snapshot {
        validate_sha256_hex(s, "snapshot")?;
    }
    if let Some(t) = &a.as_of {
        parse_utc_timestamp(t, "asOf")?;
    }
    Ok(())
}

fn validate_boot(a: &BootArgs) -> Result<(), DomainError> {
    if let Some(s) = &a.snapshot {
        validate_sha256_hex(s, "snapshot")?;
    }
    if let Some(t) = &a.as_of {
        parse_utc_timestamp(t, "asOf")?;
    }
    if a.story.is_some() && a.epic.is_some() {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "boot story and epic filters are mutually exclusive",
        ));
    }
    if let Some(id) = &a.story {
        validate_logical_id(id, "story")?;
    }
    if let Some(id) = &a.epic {
        validate_logical_id(id, "epic")?;
    }
    Ok(())
}

fn validate_memory_search(a: &MemorySearchArgs) -> Result<(), DomainError> {
    validate_text(&a.query, "query", limits::QUERY, false, false)?;
    if let Some(s) = &a.snapshot {
        validate_sha256_hex(s, "snapshot")?;
    }
    if let Some(st) = &a.story {
        validate_logical_id(st, "story")?;
    }
    if let Some(p) = &a.path {
        validate_relative_path(p, "path")?;
    }
    validate_limit(a.limit)?;
    Ok(())
}

fn validate_decay(a: &DecayArgs) -> Result<(), DomainError> {
    if let Some(s) = &a.snapshot {
        validate_sha256_hex(s, "snapshot")?;
    }
    if let Some(t) = &a.as_of {
        parse_utc_timestamp(t, "asOf")?;
    }
    validate_limit(a.limit)?;
    Ok(())
}

fn validate_ready(a: &ReadyArgs) -> Result<(), DomainError> {
    if let Some(s) = &a.snapshot {
        validate_sha256_hex(s, "snapshot")?;
    }
    if let Some(e) = &a.epic {
        validate_logical_id(e, "epic")?;
    }
    if let Some(d) = a.depth
        && d > 2
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "ready depth must be in 0..=2",
        ));
    }
    validate_limit(a.limit)?;
    Ok(())
}

fn validate_recall(a: &mut RecallArgs) -> Result<(), DomainError> {
    validate_text(&a.query, "query", limits::QUERY, false, false)?;
    if let Some(p) = &mut a.path {
        if let Some(trimmed) = p.strip_suffix('/')
            && !trimmed.is_empty()
            && !trimmed.ends_with('/')
        {
            *p = trimmed.to_owned();
        }
        validate_relative_path(p, "path")?;
    }
    if let Some(story) = &a.story {
        validate_logical_id(story, "story")?;
        if a.cursor.is_some() {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "recall with story does not take a cursor",
            ));
        }
    }
    validate_limit(a.limit)?;
    Ok(())
}

fn validate_outline(a: &OutlineArgs) -> Result<(), DomainError> {
    validate_relative_path(&a.path, "path")?;
    validate_limit_with_default(a.limit, DEFAULT_OUTLINE_LIMIT)?;
    Ok(())
}

fn validate_index(a: &IndexArgs) -> Result<(), DomainError> {
    if a.all && (a.path.is_some() || a.cursor.is_some()) {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "index --all is mutually exclusive with path and cursor",
        ));
    }
    if let Some(p) = &a.path {
        validate_relative_path(p, "path")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_valid_boot_and_rejects_unknown_fields_and_duplicates() {
        let ok = br#"{"v":1,"op":"boot","args":{"asOf":"2026-11-26T12:00:00Z"},"budget":{"tokens":500,"bytes":2048}}"#;
        let req = decode_and_validate_request(ok).unwrap();
        assert_eq!(req.op.op_name(), "boot");

        let dup = br#"{"v":1,"op":"boot","args":{"story":"S1","story":"S2"}}"#;
        assert_eq!(
            decode_and_validate_request(dup).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let extra = br#"{"v":1,"op":"boot","args":{"bogus":1}}"#;
        assert_eq!(
            decode_and_validate_request(extra).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let mutex = br#"{"v":1,"op":"boot","args":{"story":"S1","epic":"E1"}}"#;
        assert_eq!(
            decode_and_validate_request(mutex).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn rejects_secret_in_memory_put_and_requires_evidence_for_file_kind() {
        let head = "0".repeat(64);
        let secret_req = format!(
            r#"{{"v":1,"op":"commit","args":{{"expectHead":"{head}","requestId":"550e8400-e29b-41d4-a716-446655440000","message":"add","changes":[{{"type":"memory.put","id":"D1","kind":"decision","text":"ghp_0123456789abcdef0123456789abcdef0123"}}]}}}}"#
        );
        assert_eq!(
            decode_and_validate_request(secret_req.as_bytes())
                .unwrap_err()
                .code,
            ErrorCode::SecretBlocked
        );

        let file_missing_ev = format!(
            r#"{{"v":1,"op":"commit","args":{{"expectHead":"{head}","requestId":"550e8400-e29b-41d4-a716-446655440000","message":"add","changes":[{{"type":"memory.put","id":"F1","kind":"file","text":"src/main.rs"}}]}}}}"#
        );
        assert_eq!(
            decode_and_validate_request(file_missing_ev.as_bytes())
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }
}
