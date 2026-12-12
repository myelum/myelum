//! Strict duplicate-key-rejecting TOML parser for `myelum.toml`.

use std::collections::BTreeSet;

use crate::config::{MyelumConfig, normalize_provider_name};
use crate::redact::sanitize_urls_in_text;

/// Parsed `myelum.toml` paired with the exact canonical keys explicitly specified in the file.
pub(crate) struct ParsedConfig {
    pub(crate) config: MyelumConfig,
    pub(crate) present_keys: BTreeSet<&'static str>,
}

/// Strictly parse `myelum.toml`, rejecting duplicate keys, duplicate sections,
/// unknown keys/sections, and invalid types.
pub fn parse_config_toml(input: &str) -> Result<MyelumConfig, String> {
    parse_config_toml_with_keys(input).map(|p| p.config)
}

/// Strictly parse `myelum.toml` and return both the validated config and the set of present keys.
pub(crate) fn parse_config_toml_with_keys(input: &str) -> Result<ParsedConfig, String> {
    let mut cfg = MyelumConfig::default();
    let mut section: Option<String> = None;
    let mut seen_sections = BTreeSet::new();
    let mut seen_keys = BTreeSet::new();

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = parse_section_header(line, line_no)? {
            if !seen_sections.insert(header.clone()) {
                return Err(format!("line {line_no}: duplicate section [{header}]"));
            }
            if !matches!(
                header.as_str(),
                "reflex" | "visual" | "budget" | "preflight"
            ) {
                return Err(format!("line {line_no}: unknown section [{header}]"));
            }
            section = Some(header);
            continue;
        }
        let (raw_key, raw_val) = line
            .split_once('=')
            .ok_or_else(|| format!("line {line_no}: expected 'key = value'"))?;
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.is_empty() || val.is_empty() {
            return Err(format!("line {line_no}: empty key or value"));
        }
        let canonical = canonicalize_key(section.as_deref(), key, line_no)?;
        if !seen_keys.insert(canonical) {
            return Err(format!(
                "line {line_no}: duplicate config key '{canonical}'"
            ));
        }
        apply_key_value(&mut cfg, canonical, val, line_no)?;
    }

    cfg.validate()?;
    Ok(ParsedConfig {
        config: cfg,
        present_keys: seen_keys,
    })
}

/// Overlay only keys present in `present_keys` from `src` onto `dst`, returning the keys actually applied.
///
/// When `monotonic_restrictions` is `true`, an existing `dst.offline = true` cannot be downgraded
/// to `false`, and an existing `dst.reflex_enabled = false` cannot be re-enabled to `true`.
pub(crate) fn overlay_config(
    dst: &mut MyelumConfig,
    src: &MyelumConfig,
    present_keys: &BTreeSet<&'static str>,
    monotonic_restrictions: bool,
) -> BTreeSet<&'static str> {
    let mut applied = BTreeSet::new();
    for &key in present_keys {
        match key {
            "offline" => {
                if monotonic_restrictions && dst.offline && !src.offline {
                    continue;
                }
                dst.offline = src.offline;
            }
            "reflex.enabled" => {
                if monotonic_restrictions && !dst.reflex_enabled && src.reflex_enabled {
                    continue;
                }
                dst.reflex_enabled = src.reflex_enabled;
            }
            "reflex.provider" => dst.reflex.provider.clone_from(&src.reflex.provider),
            "reflex.base_url" => dst.reflex.base_url.clone_from(&src.reflex.base_url),
            "reflex.allow_custom_base_url" => {
                dst.reflex.allow_custom_base_url = src.reflex.allow_custom_base_url;
            }
            "reflex.decision_model" => {
                dst.reflex
                    .decision_model
                    .clone_from(&src.reflex.decision_model);
            }
            "reflex.extract_model" => {
                dst.reflex
                    .extract_model
                    .clone_from(&src.reflex.extract_model);
            }
            "reflex.api_key_env" => dst.reflex.api_key_env.clone_from(&src.reflex.api_key_env),
            "reflex.timeout_ms" => dst.reflex.timeout_ms = src.reflex.timeout_ms,
            "visual.enabled" => dst.visual_enabled = src.visual_enabled,
            "default_budget_tokens" => dst.default_budget_tokens = src.default_budget_tokens,
            "preflight_timeout_ms" => dst.preflight_timeout_ms = src.preflight_timeout_ms,
            _ => continue,
        }
        applied.insert(key);
    }
    applied
}

pub(crate) fn parse_section_header(line: &str, line_no: usize) -> Result<Option<String>, String> {
    if !line.starts_with('[') {
        return Ok(None);
    }
    let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(format!("line {line_no}: malformed section header"));
    };
    let name = inner.trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(format!("line {line_no}: invalid section name"));
    }
    Ok(Some(name.to_owned()))
}

fn canonicalize_key(
    section: Option<&str>,
    raw_key: &str,
    line_no: usize,
) -> Result<&'static str, String> {
    let full = match section {
        Some(sec) => format!("{sec}.{raw_key}"),
        None => raw_key.to_owned(),
    };
    match full.as_str() {
        "offline" => Ok("offline"),
        "reflex.enabled" | "reflex_enabled" => Ok("reflex.enabled"),
        "reflex.provider" => Ok("reflex.provider"),
        "reflex.base_url" => Ok("reflex.base_url"),
        "reflex.allow_custom_base_url" => Ok("reflex.allow_custom_base_url"),
        "reflex.decision_model" => Ok("reflex.decision_model"),
        "reflex.extract_model" => Ok("reflex.extract_model"),
        "reflex.api_key_env" => Ok("reflex.api_key_env"),
        "reflex.timeout_ms" => Ok("reflex.timeout_ms"),
        "visual.enabled" | "visual_enabled" => Ok("visual.enabled"),
        "default_budget_tokens" | "budget.default_tokens" => Ok("default_budget_tokens"),
        "preflight_timeout_ms" | "preflight.timeout_ms" => Ok("preflight_timeout_ms"),
        other => Err(format!(
            "line {line_no}: unknown config key '{}'",
            sanitize_urls_in_text(other)
        )),
    }
}

fn apply_key_value(
    cfg: &mut MyelumConfig,
    canonical: &str,
    raw_val: &str,
    line_no: usize,
) -> Result<(), String> {
    match canonical {
        "offline" => cfg.offline = parse_toml_bool(canonical, raw_val, line_no)?,
        "reflex.enabled" => cfg.reflex_enabled = parse_toml_bool(canonical, raw_val, line_no)?,
        "reflex.provider" => {
            let parsed = parse_toml_string(canonical, raw_val, line_no)?;
            let normalized =
                normalize_provider_name(&parsed).map_err(|err| format!("line {line_no}: {err}"))?;
            cfg.reflex.provider = Some(normalized.to_owned());
        }
        "reflex.base_url" => {
            let parsed = parse_toml_string(canonical, raw_val, line_no)?;
            let trimmed = parsed.trim();
            cfg.reflex.base_url = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            };
        }
        "reflex.allow_custom_base_url" => {
            cfg.reflex.allow_custom_base_url = parse_toml_bool(canonical, raw_val, line_no)?;
        }
        "reflex.decision_model" => {
            cfg.reflex.decision_model = Some(parse_toml_string(canonical, raw_val, line_no)?);
        }
        "reflex.extract_model" => {
            cfg.reflex.extract_model = Some(parse_toml_string(canonical, raw_val, line_no)?);
        }
        "reflex.api_key_env" => {
            cfg.reflex.api_key_env = Some(parse_toml_string(canonical, raw_val, line_no)?);
        }
        "reflex.timeout_ms" => {
            cfg.reflex.timeout_ms = Some(parse_toml_u64(canonical, raw_val, line_no)?);
        }
        "visual.enabled" => cfg.visual_enabled = parse_toml_bool(canonical, raw_val, line_no)?,
        "default_budget_tokens" => {
            cfg.default_budget_tokens = parse_toml_usize(canonical, raw_val, line_no)?;
        }
        "preflight_timeout_ms" => {
            cfg.preflight_timeout_ms = parse_toml_u64(canonical, raw_val, line_no)?;
        }
        other => return Err(format!("line {line_no}: unknown config key '{other}'")),
    }
    Ok(())
}

fn parse_toml_bool(key: &str, raw: &str, line_no: usize) -> Result<bool, String> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!(
            "line {line_no}: expected boolean 'true' or 'false' for '{key}'"
        )),
    }
}

fn parse_toml_u64(key: &str, raw: &str, line_no: usize) -> Result<u64, String> {
    let cleaned = raw.replace('_', "");
    if cleaned.is_empty() || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "line {line_no}: expected unsigned integer for '{key}'"
        ));
    }
    cleaned
        .parse::<u64>()
        .map_err(|err| format!("line {line_no}: invalid integer for '{key}': {err}"))
}

fn parse_toml_usize(key: &str, raw: &str, line_no: usize) -> Result<usize, String> {
    let v = parse_toml_u64(key, raw, line_no)?;
    usize::try_from(v).map_err(|_| format!("line {line_no}: integer out of range for '{key}'"))
}

pub(crate) fn parse_toml_string(key: &str, raw: &str, line_no: usize) -> Result<String, String> {
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        if inner.contains('\'') || inner.chars().any(|c| c.is_control() && c != '\t') {
            return Err(format!(
                "line {line_no}: invalid literal string for '{key}'"
            ));
        }
        return Ok(inner.to_owned());
    }
    let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Err(format!(
            "line {line_no}: expected quoted string for '{key}'"
        ));
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let Some(esc) = chars.next() else {
                return Err(format!("line {line_no}: trailing backslash in string"));
            };
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => {
                    return Err(format!(
                        "line {line_no}: unsupported escape sequence '\\{other}'"
                    ));
                }
            }
        } else if ch == '"' || (ch.is_control() && ch != '\t') {
            return Err(format!("line {line_no}: invalid character in string"));
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

pub(crate) fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..i],
            _ => {}
        }
    }
    line
}
