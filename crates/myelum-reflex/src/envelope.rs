//! Strict Engram v1 envelope validation and safety-tag retention shield (`D911`–`D912`).

use serde_json::Value;

/// Supported Engram wire envelope schema version.
pub const ENGRAM_ENVELOPE_VERSION: u64 = 1;

/// Validate an Engram boot packet fail-closed (`v == 1 && ok == true`) and return `data.hot`.
///
/// Rejects missing/mismatched `v`, non-`true` `ok`, missing `data` object, missing `data.hot`
/// array, or any non-object element inside `data.hot`.
pub fn validate_engram_envelope(packet: &Value) -> Result<Vec<Value>, String> {
    let Some(obj) = packet.as_object() else {
        return Err("boot_json must be a JSON object".to_owned());
    };

    match obj.get("v") {
        Some(v) if v.as_u64() == Some(ENGRAM_ENVELOPE_VERSION) => {}
        Some(other) => {
            return Err(format!(
                "unsupported engram envelope version: expected v == {ENGRAM_ENVELOPE_VERSION}, got {other}"
            ));
        }
        None => {
            return Err(format!(
                "missing engram envelope version: expected v == {ENGRAM_ENVELOPE_VERSION}"
            ));
        }
    }

    match obj.get("ok") {
        Some(ok) if ok.as_bool() == Some(true) => {}
        Some(other) => {
            return Err(format!(
                "engram envelope is not ok: expected ok == true, got {other}"
            ));
        }
        None => {
            return Err("missing engram envelope 'ok' field: expected ok == true".to_owned());
        }
    }

    let Some(data) = obj.get("data").and_then(Value::as_object) else {
        return Err("engram envelope must contain a 'data' object".to_owned());
    };

    let Some(hot) = data.get("hot").and_then(Value::as_array) else {
        return Err("engram envelope 'data' must contain a 'hot' array".to_owned());
    };

    let mut items = Vec::with_capacity(hot.len());
    for (idx, item) in hot.iter().enumerate() {
        if !item.is_object() {
            return Err(format!(
                "engram envelope 'data.hot[{idx}]' must be a JSON object"
            ));
        }
        items.push(item.clone());
    }
    Ok(items)
}

/// Replace `data.hot` inside a validated Engram v1 envelope.
pub fn replace_hot_items(packet: &mut Value, new_hot: Vec<Value>) -> Result<(), String> {
    let Some(obj) = packet.as_object_mut() else {
        return Err("boot_json must be a JSON object".to_owned());
    };
    let Some(data) = obj.get_mut("data").and_then(Value::as_object_mut) else {
        return Err("engram envelope must contain a 'data' object".to_owned());
    };
    data.insert("hot".to_owned(), Value::Array(new_hot));
    Ok(())
}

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

/// Return `true` if a normalized tag grants mandatory retention immunity (`D911`).
pub fn is_protected_tag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "security" | "data-safety" | "invariant" | "global" | "safety"
    )
}

/// Return `true` if `item` carries at least one project/domain-specific tag (and no global/safety
/// shield tag), indicating it is scoped to a specific sub-project rather than universally global.
pub fn has_project_scoped_tags(item: &Value) -> bool {
    let tags = collect_item_tags(item);
    if tags.is_empty() || tags.iter().any(|t| is_protected_tag(t)) {
        return false;
    }
    tags.iter()
        .any(|t| GENERIC_CATEGORY_TAGS.binary_search(&t.as_str()).is_err())
}

/// Return `true` if an Engram hot memory item must never be pruned (`D911`).
///
/// Grants mandatory retention immunity to items with:
/// - `pinned == true`,
/// - any normalized protected tag (`security`, `data-safety`, `invariant`, `global`, `safety`)
///   in a structured `tags` array or `[tags: ...]` footer line inside `text`, or
/// - `kind == "invariant"` (case-insensitive) when it is global/unscoped (not tagged with
///   project-specific tags like `[tags: winvm, navo]` or `[tags: spinor-cpu, prefs, style]`).
pub fn is_protected_memory(item: &Value) -> bool {
    if item.get("pinned").and_then(Value::as_bool).unwrap_or(false) {
        return true;
    }

    if let Some(tags) = item.get("tags").and_then(Value::as_array)
        && tags.iter().filter_map(Value::as_str).any(is_protected_tag)
    {
        return true;
    }

    if let Some(text) = item.get("text").and_then(Value::as_str)
        && has_protected_footer_tag(text)
    {
        return true;
    }

    item.get("kind")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("invariant"))
        && !has_project_scoped_tags(item)
}

fn collect_item_tags(item: &Value) -> Vec<String> {
    let mut tags = Vec::new();
    if let Some(arr) = item.get("tags").and_then(Value::as_array) {
        for raw in arr.iter().filter_map(Value::as_str) {
            let norm = raw.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                tags.push(norm);
            }
        }
    }
    if let Some(text) = item.get("text").and_then(Value::as_str) {
        collect_footer_tags(text, &mut tags);
    }
    tags
}

fn collect_footer_tags(text: &str, out: &mut Vec<String>) {
    for line in text.lines() {
        let mut rest = line.trim();
        if !rest.starts_with('[') || !rest.ends_with(']') {
            continue;
        }
        let mut line_tags = Vec::new();
        let mut valid_footer = true;
        while !rest.is_empty() {
            let Some(after_open) = rest.strip_prefix('[') else {
                valid_footer = false;
                break;
            };
            let Some(close) = after_open.find(']') else {
                valid_footer = false;
                break;
            };
            let inner = &after_open[..close];
            if let Some((label, raw_tags)) = inner.split_once(':')
                && label.trim().eq_ignore_ascii_case("tags")
            {
                for raw in raw_tags.split(',') {
                    let norm = raw.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        line_tags.push(norm);
                    }
                }
            }
            rest = after_open[close + 1..].trim_start();
        }
        if valid_footer {
            out.extend(line_tags);
        }
    }
}

fn has_protected_footer_tag(text: &str) -> bool {
    for line in text.lines() {
        let mut rest = line.trim();
        if !rest.starts_with('[') || !rest.ends_with(']') {
            continue;
        }
        let mut found_protected = false;
        let mut valid_footer = true;
        while !rest.is_empty() {
            let Some(after_open) = rest.strip_prefix('[') else {
                valid_footer = false;
                break;
            };
            let Some(close) = after_open.find(']') else {
                valid_footer = false;
                break;
            };
            let inner = &after_open[..close];
            if let Some((label, raw_tags)) = inner.split_once(':')
                && label.trim().eq_ignore_ascii_case("tags")
                && raw_tags.split(',').any(is_protected_tag)
            {
                found_protected = true;
            }
            rest = after_open[close + 1..].trim_start();
        }
        if valid_footer && found_protected {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn validates_strict_v1_ok_envelopes() {
        let ok_pkt = json!({
            "v": 1,
            "ok": true,
            "data": { "hot": [{ "id": "DEC-1", "text": "hello" }] }
        });
        let items = validate_engram_envelope(&ok_pkt).expect("valid v1 envelope");
        assert_eq!(items.len(), 1);

        assert!(
            validate_engram_envelope(&json!({"v": 1.0, "ok": true, "data": {"hot": []}})).is_err()
        );
        assert!(
            validate_engram_envelope(&json!({"v": true, "ok": true, "data": {"hot": []}})).is_err()
        );
        assert!(
            validate_engram_envelope(&json!({"v": 2, "ok": true, "data": {"hot": []}})).is_err()
        );
        assert!(validate_engram_envelope(&json!({"ok": true, "data": {"hot": []}})).is_err());
        assert!(
            validate_engram_envelope(&json!({"v": 1, "ok": false, "data": {"hot": []}})).is_err()
        );
        assert!(
            validate_engram_envelope(&json!({"v": 1, "ok": "true", "data": {"hot": []}})).is_err()
        );
        assert!(validate_engram_envelope(&json!({"v": 1, "ok": true, "hot": []})).is_err());
        assert!(
            validate_engram_envelope(&json!({"v": 1, "ok": true, "data": {"hot": ["bad"]}}))
                .is_err()
        );
    }

    #[test]
    fn protects_pinned_invariants_and_normalized_tags_without_false_positives() {
        assert!(is_protected_memory(
            &json!({"pinned": true, "kind": "decision", "text": "x"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": "invariant", "text": "x"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": " INVARIANT ", "text": "x"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": "decision", "tags": [" Security "], "text": "x"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": "decision", "tags": ["DATA-SAFETY"], "text": "x"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": "decision", "tags": ["invariant"], "text": "x"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": "decision", "text": "body\n[tags: navo, data-safety, windows]"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": "decision", "text": "body\n[TAGS: INVARIANT]"})
        ));

        assert!(!is_protected_memory(
            &json!({"kind": "decision", "tags": ["security-note", "ui"], "text": "x"})
        ));
        assert!(!is_protected_memory(
            &json!({"kind": "decision", "text": "Mentioned [tags: security] inline in prose"})
        ));
        assert!(!is_protected_memory(
            &json!({"kind": "finding", "pinned": false, "text": "plain note\n[tags: ui, themes]"})
        ));
    }
}
