//! Tool schemas and strict argument prechecks for host-registered read-only MCP tools.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::json;

use crate::contract::CanonicalValue;
use crate::transport::mcp_schemas::{McpToolSpec, obj_schema, tool_spec};

pub(crate) const MAX_GATHER_TARGETS: usize = 48;
const MAX_BRIEF_QUERIES: usize = 24;
const DEFAULT_GATHER_TOKENS: usize = 12_000;
const DEFAULT_BRIEF_TOKENS: usize = 1_800;
const DEFAULT_RESUME_TOKENS: usize = 1_200;

#[must_use]
pub(crate) fn build_host_tool_specs() -> Vec<McpToolSpec> {
    vec![
        tool_spec(
            "engram_gather",
            "Use to read one or more files, symbols, line ranges, outlines, or CI logs in a single bounded call with repeat-read receipts.",
            obj_schema(
                json!({
                    "targets": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "maxItems": MAX_GATHER_TARGETS,
                        "description": "Relative PATH:symbol, PATH:Parent::symbol@LINE, PATH:10-40, PATH:?literal, :QUERY (repeat prev path), or bare PATH (whole file, outline, or log)."
                    },
                    "outline": {"type": "boolean", "description": "Return live-verified symbol outlines instead of source slices."},
                    "log": {"type": "boolean", "description": "Slice CI/build/test log file(s) deterministically instead of reading source."},
                    "session": {"type": "string", "description": "Session scope for `= unchanged` repeat-read receipts (in-memory)."},
                    "fresh": {"type": "boolean", "description": "Return all requested source even when previously seen."},
                    "no_cache": {"type": "boolean", "description": "Neither consult nor update saved receipts."},
                    "context": {"type": "integer", "minimum": 0, "maximum": 64, "description": "Lines of context around each matched span."},
                    "suffix": {"type": "boolean", "description": "Resolve each target path as a unique eligible suffix."}
                }),
                &["targets"],
            ),
        ),
        tool_spec(
            "engram_brief",
            "Use to fetch ranked local definitions for task symbols/topics or a read-only checkpoint resume.",
            obj_schema(
                json!({
                    "queries": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "maxItems": MAX_BRIEF_QUERIES,
                        "description": "Identifiers, qualified names, file names, or topics to rank (optional when resume=true)."
                    },
                    "policy": {
                        "type": "string",
                        "enum": ["auto", "always"],
                        "default": "auto",
                        "description": "Default 'auto' skips low-confidence results; 'always' returns best ranked matches."
                    },
                    "session": {"type": "string", "description": "Session scope for in-memory receipt reuse."},
                    "resume": {"type": "boolean", "description": "Return read-only checkpoint/handoff resume check instead of symbol brief."}
                }),
                &[],
            ),
        ),
    ]
}

pub(crate) fn precheck_host_args(
    op_name: &str,
    args_map: &BTreeMap<String, CanonicalValue>,
) -> Result<(usize, Option<String>), String> {
    if op_name == "gather" {
        return precheck_gather_args(args_map);
    }
    precheck_brief_args(args_map)
}

fn precheck_gather_args(
    args_map: &BTreeMap<String, CanonicalValue>,
) -> Result<(usize, Option<String>), String> {
    for k in args_map.keys() {
        if !matches!(
            k.as_str(),
            "targets" | "outline" | "log" | "session" | "fresh" | "no_cache" | "context" | "suffix"
        ) {
            return Err(format!("unknown field '{k}' in engram_gather args"));
        }
    }
    let outline = opt_bool(args_map, "outline")?;
    let log = opt_bool(args_map, "log")?;
    let _ = opt_bool(args_map, "fresh")?;
    let no_cache = opt_bool(args_map, "no_cache")?;
    let _ = opt_bool(args_map, "suffix")?;
    if outline && log {
        return Err("outline and log cannot both be true".to_owned());
    }
    let has_session = validate_opt_session(args_map.get("session"))?;
    if no_cache && has_session {
        return Err("no_cache cannot be combined with session".to_owned());
    }
    if let Some(ctx) = args_map.get("context") {
        let CanonicalValue::Int(n) = ctx else {
            return Err("context must be an integer".to_owned());
        };
        if !(0..=64).contains(n) {
            return Err("context must be between 0 and 64".to_owned());
        }
    }
    let targets = extract_string_list(args_map.get("targets"), "targets", 1, MAX_GATHER_TARGETS)?;
    let abs_hint = if outline || log {
        targets
            .iter()
            .find(|t| Path::new(t.as_str()).is_absolute())
            .cloned()
    } else {
        targets.iter().find_map(|t| {
            if t.starts_with(':') {
                return None;
            }
            let part = t.split_once(':').map_or(t.as_str(), |(p, _)| p);
            Path::new(part).is_absolute().then(|| part.to_owned())
        })
    };
    Ok((DEFAULT_GATHER_TOKENS, abs_hint))
}

fn precheck_brief_args(
    args_map: &BTreeMap<String, CanonicalValue>,
) -> Result<(usize, Option<String>), String> {
    for k in args_map.keys() {
        if !matches!(k.as_str(), "queries" | "policy" | "session" | "resume") {
            return Err(format!("unknown field '{k}' in engram_brief args"));
        }
    }
    let resume = opt_bool(args_map, "resume")?;
    if let Some(pol) = args_map.get("policy") {
        match pol {
            CanonicalValue::String(s) if matches!(s.as_str(), "auto" | "always") => {}
            _ => return Err("policy must be 'auto' or 'always'".to_owned()),
        }
    }
    let _ = validate_opt_session(args_map.get("session"))?;
    let min_q = usize::from(!resume);
    if args_map.contains_key("queries") || !resume {
        let _ = extract_string_list(args_map.get("queries"), "queries", min_q, MAX_BRIEF_QUERIES)?;
    }
    let default_tok = if resume {
        DEFAULT_RESUME_TOKENS
    } else {
        DEFAULT_BRIEF_TOKENS
    };
    Ok((default_tok, None))
}

pub(crate) fn is_true(map: &BTreeMap<String, CanonicalValue>, key: &str) -> bool {
    matches!(map.get(key), Some(CanonicalValue::Bool(true)))
}

fn opt_bool(map: &BTreeMap<String, CanonicalValue>, key: &str) -> Result<bool, String> {
    match map.get(key) {
        None => Ok(false),
        Some(CanonicalValue::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("{key} must be a boolean")),
    }
}

fn validate_opt_session(val: Option<&CanonicalValue>) -> Result<bool, String> {
    let Some(v) = val else {
        return Ok(false);
    };
    let CanonicalValue::String(s) = v else {
        return Err("session must be a string".to_owned());
    };
    if s.is_empty() || s.len() > 256 || s.chars().any(char::is_control) {
        return Err("session must be 1..=256 non-control characters".to_owned());
    }
    Ok(true)
}

pub(crate) fn extract_string_list(
    val: Option<&CanonicalValue>,
    field: &str,
    min_len: usize,
    max_len: usize,
) -> Result<Vec<String>, String> {
    let Some(CanonicalValue::Array(items)) = val else {
        return Err(format!("{field} must be an array of strings"));
    };
    if items.len() < min_len || items.len() > max_len {
        return Err(format!("{field} length must be {min_len}..={max_len}"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let CanonicalValue::String(s) = item else {
            return Err(format!("{field} items must be strings"));
        };
        if s.is_empty() || s.len() > 1024 || s.chars().any(char::is_control) {
            return Err(format!(
                "{field} items must be 1..=1024 non-control characters"
            ));
        }
        out.push(s.clone());
    }
    Ok(out)
}
