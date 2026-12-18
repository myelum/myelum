//! Compact text formatting, envelope parsing, and session metadata keys for `gather --outline`.

use std::fmt::Write as _;
use std::path::Path;

use engram::source::paths::{RootHandle, read_confined_file};
use engram::transport::cli_ops::resolve_bound_paths;
use serde_json::Value;

/// Output representation for `myelum gather --outline`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OutlineMode {
    Compact,
    Json,
}

impl OutlineMode {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Json => "json",
        }
    }
}

/// Parsed subset of an `engram outline` JSON response needed for compact rendering and caching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OutlineEnvelope {
    pub(super) path: String,
    pub(super) blob: Option<String>,
    pub(super) is_complete_verified: bool,
    pub(super) coverage: String,
    pub(super) skipped_summary: Vec<String>,
    pub(super) next_cursor: Option<String>,
    pub(super) truncated: bool,
    pub(super) items: Vec<OutlineItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OutlineItem {
    pub(super) kind: String,
    pub(super) name: String,
    pub(super) enclosing_symbol: Option<String>,
    pub(super) first_line: u64,
    pub(super) last_line: u64,
}

/// Context for safe root-confined line counting and root-scoped outline receipt keys.
pub(super) struct OutlineRootCtx {
    pub(super) root_key: String,
    handle: Option<RootHandle>,
}

impl OutlineRootCtx {
    pub(super) fn open(explicit_root: Option<&Path>) -> Self {
        if let Ok(bound) = resolve_bound_paths(explicit_root) {
            let handle = engram::store::path_fs_identity(&bound.root_path)
                .ok()
                .and_then(|id| RootHandle::open(bound.root_path.clone(), &id).ok());
            return Self {
                root_key: bound.root_id,
                handle,
            };
        }
        let fallback = explicit_root
            .map(Path::to_path_buf)
            .or_else(|| crate::brief::active_cwd().ok())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        Self {
            root_key: fallback,
            handle: None,
        }
    }

    /// Reads the confined UTF-8 file under the bound root to report its line count.
    /// Returns `None` on any I/O, confinement, or UTF-8 failure without failing the outline.
    pub(super) fn line_count(&self, rel_path: &str) -> Option<usize> {
        let handle = self.handle.as_ref()?;
        let read = read_confined_file(handle, rel_path, true, None).ok()?;
        let text = std::str::from_utf8(&read.bytes).ok()?;
        Some(text.lines().count())
    }
}

fn normalize_fallback_path(raw: &str) -> String {
    let mut s = raw.trim();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.to_owned()
}

struct CollectedItems {
    items: Vec<OutlineItem>,
    common_path: Option<String>,
    mixed_path: bool,
    common_blob: Option<String>,
    mixed_blob: bool,
}

fn collect_outline_items(raw_items: &[Value]) -> CollectedItems {
    let mut items = Vec::with_capacity(raw_items.len());
    let (mut common_path, mut mixed_path) = (None::<&str>, false);
    let (mut common_blob, mut mixed_blob) = (None::<&str>, false);

    for entry in raw_items {
        update_unique(entry.get("path"), &mut common_path, &mut mixed_path);
        update_unique(entry.get("blob"), &mut common_blob, &mut mixed_blob);
        let first_line = entry.get("firstLine").and_then(Value::as_u64).unwrap_or(0);
        items.push(OutlineItem {
            kind: entry
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("sym")
                .to_owned(),
            name: entry
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            enclosing_symbol: entry
                .get("enclosingSymbol")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            first_line,
            last_line: entry
                .get("lastLine")
                .and_then(Value::as_u64)
                .unwrap_or(first_line),
        });
    }
    CollectedItems {
        items,
        common_path: common_path.map(str::to_owned),
        mixed_path,
        common_blob: common_blob.map(str::to_owned),
        mixed_blob,
    }
}

fn update_unique<'a>(val: Option<&'a Value>, common: &mut Option<&'a str>, mixed: &mut bool) {
    if let Some(s) = val.and_then(Value::as_str)
        && !s.is_empty()
    {
        match *common {
            None => *common = Some(s),
            Some(prev) if prev == s => {}
            Some(_) => *mixed = true,
        }
    } else {
        *mixed = true;
    }
}

/// Parses an `engram outline` JSON line. Never caches mixed-path, mixed-blob, partial,
/// paginated, truncated, or empty-symbol responses (fail-closed, race-free).
pub(super) fn parse_outline_envelope(
    raw: &str,
    fallback_target: &str,
) -> Result<OutlineEnvelope, String> {
    let val: Value =
        serde_json::from_str(raw.trim()).map_err(|_| "invalid JSON from outline".to_owned())?;
    let ok = val.get("ok").and_then(Value::as_bool) == Some(true);
    let truncated = val
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let data = val
        .get("data")
        .ok_or_else(|| "outline response missing data object".to_owned())?;
    let coverage = data
        .get("coverage")
        .and_then(Value::as_str)
        .unwrap_or("partial")
        .to_owned();
    let next_cursor = data
        .get("nextCursor")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let skipped_summary = collect_skipped_summary(data.get("skipped"));
    let raw_items = data
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| "outline response missing items array".to_owned())?;

    let collected = collect_outline_items(raw_items);
    let path = match collected.common_path {
        Some(p) if !collected.mixed_path => p,
        _ => normalize_fallback_path(fallback_target),
    };
    let blob = match collected.common_blob {
        Some(b) if !collected.mixed_blob && !collected.items.is_empty() => Some(b),
        _ => None,
    };
    let is_complete_verified = ok
        && coverage == "verified"
        && next_cursor.is_none()
        && !truncated
        && !collected.mixed_path
        && !collected.mixed_blob
        && blob.is_some();

    Ok(OutlineEnvelope {
        path,
        blob,
        is_complete_verified,
        coverage,
        skipped_summary,
        next_cursor,
        truncated,
        items: collected.items,
    })
}

fn collect_skipped_summary(skipped: Option<&Value>) -> Vec<String> {
    let Some(map) = skipped.and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut parts = Vec::new();
    for (k, v) in map {
        if let Some(n) = v.as_u64()
            && n > 0
        {
            parts.push(format!("{k}={n}"));
        } else if v.as_bool() == Some(true) {
            parts.push(k.clone());
        }
    }
    parts
}

/// Renders a dense, single-line-per-symbol text outline for CLI discovery.
pub(super) fn format_compact_outline(env: &OutlineEnvelope, line_count: Option<usize>) -> String {
    let mut out = String::with_capacity(env.path.len() + env.items.len() * 32 + 24);
    if let Some(n) = line_count {
        let _ = writeln!(out, "@ {} ({n}L)", env.path);
    } else {
        let _ = writeln!(out, "@ {}", env.path);
    }
    if env.items.is_empty() {
        out.push_str("(no symbols)\n");
    } else {
        for item in &env.items {
            if item.last_line > item.first_line {
                let _ = write!(out, "{}-{} ", item.first_line, item.last_line);
            } else {
                let _ = write!(out, "{} ", item.first_line);
            }
            if let Some(ref enc) = item.enclosing_symbol {
                let _ = writeln!(out, "{} {}::{}", item.kind, enc, item.name);
            } else {
                let _ = writeln!(out, "{} {}", item.kind, item.name);
            }
        }
    }
    if env.coverage != "verified" {
        if env.skipped_summary.is_empty() {
            let _ = writeln!(out, "[partial]");
        } else {
            let _ = writeln!(out, "[partial: {}]", env.skipped_summary.join(", "));
        }
    }
    if let Some(ref cursor) = env.next_cursor {
        let _ = writeln!(out, "[next-cursor: {cursor}]");
    }
    if env.truncated {
        out.push_str("[truncated]\n");
    }
    out
}

/// Formats a session delta-cache hit marker in compact text or JSON mode.
pub(super) fn format_unchanged_marker(mode: OutlineMode, path: &str) -> String {
    match mode {
        OutlineMode::Compact => format!("@ {path} = unchanged\n"),
        OutlineMode::Json => format!(
            "{}\n",
            serde_json::json!({
                "v": 1,
                "ok": true,
                "data": {
                    "path": path,
                    "status": "unchanged",
                    "items": [],
                    "coverage": "verified",
                    "skipped": {},
                    "nextCursor": Value::Null,
                },
                "truncated": false,
            })
        ),
    }
}

/// Builds the opaque metadata key for outline session receipts.
/// Hashed with SHA-256 inside `Ledger` so no plaintext path is ever persisted on disk.
pub(super) fn outline_receipt_key(
    root_key: &str,
    mode: OutlineMode,
    include_calls: bool,
    limit: Option<&str>,
    rel_path: &str,
) -> String {
    format!(
        "outline-v1\0{root_key}\0{}\0{}\0{}\0{rel_path}",
        mode.as_str(),
        u8::from(include_calls),
        limit.unwrap_or("")
    )
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample_json() -> String {
        serde_json::json!({
            "v": 1,
            "ok": true,
            "data": {
                "items": [
                    {
                        "path": "src/ag.rs",
                        "blob": "sha1:deadbeef",
                        "kind": "fn",
                        "name": "decode_ag_mcp_arguments",
                        "signature": "fn decode_ag_mcp_arguments(v: &Value) -> Option<Value>",
                        "firstLine": 140,
                        "lastLine": 155
                    },
                    {
                        "path": "src/ag.rs",
                        "blob": "sha1:deadbeef",
                        "kind": "fn",
                        "name": "helper",
                        "enclosingSymbol": "Decoder",
                        "signature": "fn helper(&self)",
                        "firstLine": 157,
                        "lastLine": 157
                    }
                ],
                "coverage": "verified",
                "skipped": {},
                "nextCursor": null
            },
            "truncated": false
        })
        .to_string()
    }

    #[test]
    fn compact_outline_is_dense_and_omits_blob_and_json_overhead() {
        let raw = sample_json();
        let env = parse_outline_envelope(&raw, "./src/ag.rs").expect("parse");
        assert_eq!(env.path, "src/ag.rs");
        assert_eq!(env.blob.as_deref(), Some("sha1:deadbeef"));
        assert!(env.is_complete_verified);
        let compact = format_compact_outline(&env, Some(312));
        assert_eq!(
            compact,
            "@ src/ag.rs (312L)\n140-155 fn decode_ag_mcp_arguments\n157 fn Decoder::helper\n"
        );
        assert!(compact.len() * 4 < raw.len(), "compact={compact} raw={raw}");
        assert!(!compact.contains("sha1:"));
    }

    #[test]
    fn partial_paginated_truncated_and_empty_envelopes_are_never_cacheable() {
        for raw in [
            serde_json::json!({
                "v": 1, "ok": true,
                "data": {"items": [], "coverage": "verified", "skipped": {}, "nextCursor": null},
                "truncated": false
            }),
            serde_json::json!({
                "v": 1, "ok": true,
                "data": {
                    "items": [{"path": "a.rs", "blob": "sha1:1", "kind": "fn", "name": "f", "firstLine": 1, "lastLine": 1}],
                    "coverage": "partial", "skipped": {"busy": 1}, "nextCursor": null
                },
                "truncated": false
            }),
            serde_json::json!({
                "v": 1, "ok": true,
                "data": {
                    "items": [{"path": "a.rs", "blob": "sha1:1", "kind": "fn", "name": "f", "firstLine": 1, "lastLine": 1}],
                    "coverage": "verified", "skipped": {}, "nextCursor": "tok123"
                },
                "truncated": false
            }),
            serde_json::json!({
                "v": 1, "ok": true,
                "data": {
                    "items": [{"path": "a.rs", "blob": "sha1:1", "kind": "fn", "name": "f", "firstLine": 1, "lastLine": 1}],
                    "coverage": "verified", "skipped": {}, "nextCursor": null
                },
                "truncated": true
            }),
        ] {
            let env = parse_outline_envelope(&raw.to_string(), "a.rs").expect("parse");
            assert!(!env.is_complete_verified, "must not cache: {raw}");
        }
        let mixed = serde_json::json!({
            "v": 1, "ok": true,
            "data": {
                "items": [
                    {"path": "a.rs", "blob": "sha1:1", "kind": "fn", "name": "f", "firstLine": 1, "lastLine": 1},
                    {"path": "a.rs", "blob": "sha1:2", "kind": "fn", "name": "g", "firstLine": 2, "lastLine": 2}
                ],
                "coverage": "verified", "skipped": {}, "nextCursor": null
            },
            "truncated": false
        });
        assert!(
            !parse_outline_envelope(&mixed.to_string(), "a.rs")
                .expect("parse")
                .is_complete_verified
        );
    }

    #[test]
    fn unchanged_markers_and_receipt_keys_isolate_mode_and_options() {
        assert_eq!(
            format_unchanged_marker(OutlineMode::Compact, "src/a.rs"),
            "@ src/a.rs = unchanged\n"
        );
        let j: Value =
            serde_json::from_str(&format_unchanged_marker(OutlineMode::Json, "src/a.rs"))
                .expect("json");
        assert_eq!(j["ok"], true);
        assert_eq!(j["data"]["status"], "unchanged");
        assert_eq!(j["data"]["items"], serde_json::json!([]));
        assert_eq!(j["truncated"], false);

        let k_compact = outline_receipt_key("r1", OutlineMode::Compact, false, None, "src/a.rs");
        let k_json = outline_receipt_key("r1", OutlineMode::Json, false, None, "src/a.rs");
        let k_calls = outline_receipt_key("r1", OutlineMode::Compact, true, None, "src/a.rs");
        let k_limit =
            outline_receipt_key("r1", OutlineMode::Compact, false, Some("10"), "src/a.rs");
        let k_root = outline_receipt_key("r2", OutlineMode::Compact, false, None, "src/a.rs");
        assert_ne!(k_compact, k_json);
        assert_ne!(k_compact, k_calls);
        assert_ne!(k_compact, k_limit);
        assert_ne!(k_compact, k_root);
    }
}
