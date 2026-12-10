//! Pure `path:symbol` parsing, targeted test command synthesis, and `#[cfg]` platform gate
//! extraction for `engram impact --blast`.
//!
//! Zero SQL, filesystem, git subprocess, or system clock access.

use std::collections::{BTreeMap, BTreeSet};

use myelum_core::{HostTarget, scan_rust_platform_spans};

use crate::contract::{
    DomainError, ErrorCode, ImpactCaller, ImpactCfgGate, ImpactCoChange, detect_secret,
    validate_relative_path,
};
use crate::core::impact_blast::{MAX_BLAST_CALLERS, RawCaller, is_test_path};

const MAX_TARGETED_TESTS: usize = 4;
const MAX_CFG_GATES: usize = 6;
const MAX_CALLERS_PER_FILE_PASS: usize = 3;
const MAX_SYMBOL_LEN: usize = 128;

/// Splits an optional `path:symbol` target spec (single `:` after last `/`, ignoring `::`).
/// Validates the path part via `validate_relative_path` and screens the symbol for syntax & secrets.
pub fn parse_impact_target_spec(raw: &str) -> Result<(&str, Option<&str>), DomainError> {
    let search_from = raw.rfind('/').map_or(0, |idx| idx + 1);
    let Some(rel_colon) = find_last_single_colon(&raw.as_bytes()[search_from..]) else {
        validate_relative_path(raw, "paths")?;
        return Ok((raw, None));
    };
    let colon = search_from + rel_colon;
    let path_part = &raw[..colon];
    let sym_part = &raw[colon + 1..];
    validate_relative_path(path_part, "paths")?;
    validate_impact_symbol(sym_part)?;
    Ok((path_part, Some(sym_part)))
}

fn find_last_single_colon(bytes: &[u8]) -> Option<usize> {
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] != b':' {
            continue;
        }
        let prev_colon = i > 0 && bytes[i - 1] == b':';
        let next_colon = i + 1 < bytes.len() && bytes[i + 1] == b':';
        if !prev_colon && !next_colon {
            return Some(i);
        }
    }
    None
}

fn validate_impact_symbol(sym: &str) -> Result<(), DomainError> {
    if sym.is_empty() || sym.len() > MAX_SYMBOL_LEN {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "impact target symbol must be 1..=128 ASCII bytes",
        ));
    }
    if detect_secret(sym).is_some() {
        return Err(DomainError::new(
            ErrorCode::SecretBlocked,
            "paths rejected by secret screening",
        ));
    }
    let segs_ok = sym.split("::").all(|seg| {
        let mut bytes = seg.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        (first.is_ascii_alphabetic() || first == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    });
    if !segs_ok {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "impact target symbol must be a valid identifier (e.g. path:symbol)",
        ));
    }
    Ok(())
}

/// Returns the leaf identifier from a qualified symbol (`Type::method` -> `method`).
#[must_use]
pub fn symbol_leaf_name(sym: &str) -> &str {
    sym.rsplit("::").next().unwrap_or(sym)
}

/// Ranks callers for a `:symbol`-scoped query, preserving cross-file callers plus same-file
/// callers whose `enclosing_symbol != Some(symbol_leaf)` (including inline `#[cfg(test)]` callers).
#[must_use]
pub fn rank_symbol_scoped_callers(
    target_path: &str,
    symbol_leaf: &str,
    live_text: Option<&str>,
    raw: Vec<RawCaller>,
) -> Vec<ImpactCaller> {
    let mut deduped = Vec::new();
    let mut seen = BTreeSet::new();
    for c in raw {
        if c.path == target_path && c.enclosing_symbol.as_deref() == Some(symbol_leaf) {
            continue;
        }
        if !seen.insert((c.path.clone(), c.symbol.clone(), c.line)) {
            continue;
        }
        let is_test = is_test_path(&c.path)
            || (c.path == target_path
                && (c
                    .enclosing_symbol
                    .as_deref()
                    .is_some_and(|e| e.starts_with("test_"))
                    || live_text.is_some_and(|txt| is_line_in_rust_cfg_test(txt, c.line))));
        deduped.push(ImpactCaller {
            path: c.path,
            symbol: c.symbol,
            enclosing_symbol: c.enclosing_symbol,
            line: c.line,
            is_test,
        });
    }
    deduped.sort_by(|a, b| {
        b.is_test
            .cmp(&a.is_test)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });
    let mut per_file: BTreeMap<String, usize> = BTreeMap::new();
    let (mut primary, mut overflow) = (Vec::new(), Vec::new());
    for caller in deduped {
        let count = per_file.entry(caller.path.clone()).or_insert(0);
        if *count < MAX_CALLERS_PER_FILE_PASS {
            *count += 1;
            primary.push(caller);
        } else {
            overflow.push(caller);
        }
    }
    primary.extend(overflow);
    primary.truncate(MAX_BLAST_CALLERS);
    primary
}

fn is_line_in_rust_cfg_test(text: &str, target_line: u32) -> bool {
    let mut in_cfg_test = false;
    let mut pending = false;
    let mut depth = 0i32;
    for (idx, line) in text.lines().enumerate() {
        let ln = (idx + 1) as u32;
        let trimmed = line.trim();
        if trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[cfg(all(test,") {
            pending = true;
            if trimmed.contains('{') {
                depth = brace_delta(trimmed);
                in_cfg_test = depth > 0;
                pending = false;
            }
            if ln == target_line {
                return true;
            }
            continue;
        }
        if pending {
            if ln == target_line {
                return true;
            }
            if trimmed.contains('{') {
                depth = brace_delta(trimmed);
                in_cfg_test = depth > 0;
                pending = false;
            } else if trimmed.ends_with(';') {
                pending = false;
            }
            continue;
        }
        if in_cfg_test {
            if ln == target_line {
                return true;
            }
            depth += brace_delta(trimmed);
            if depth <= 0 {
                in_cfg_test = false;
                depth = 0;
            }
        }
    }
    false
}

fn brace_delta(line: &str) -> i32 {
    let opens = line.bytes().filter(|&b| b == b'{').count() as i32;
    let closes = line.bytes().filter(|&b| b == b'}').count() as i32;
    opens - closes
}

/// Synthesizes up to 4 copy-pasteable narrow test commands from test callers and co-changed tests.
#[must_use]
pub fn synthesize_targeted_tests(
    manifest_rel: Option<&str>,
    ecosystem: Option<&str>,
    base_commands: &[String],
    callers: &[ImpactCaller],
    co_changed: &[ImpactCoChange],
) -> Vec<String> {
    let pkg_dir = manifest_rel.map(parent_dir).unwrap_or("");
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |cmd: String| {
        if out.len() < MAX_TARGETED_TESTS && seen.insert(cmd.clone()) {
            out.push(cmd);
        }
    };

    match ecosystem {
        Some("cargo") => {
            synthesize_cargo_tests(pkg_dir, base_commands, callers, co_changed, &mut push);
        }
        Some("js") => {
            synthesize_js_tests(pkg_dir, base_commands, callers, co_changed, &mut push);
        }
        Some("python") => {
            synthesize_py_tests(pkg_dir, base_commands, callers, co_changed, &mut push);
        }
        _ => {}
    }
    out
}

fn synthesize_cargo_tests(
    pkg_dir: &str,
    base_commands: &[String],
    callers: &[ImpactCaller],
    co_changed: &[ImpactCoChange],
    push: &mut impl FnMut(String),
) {
    let Some((is_nextest, pkg)) = parse_cargo_runner_and_pkg(base_commands) else {
        return;
    };
    let runner = if is_nextest {
        "cargo nextest run"
    } else {
        "cargo test"
    };
    for caller in callers.iter().filter(|c| c.is_test) {
        let rel = strip_prefix_dir(&caller.path, pkg_dir);
        let enc = caller
            .enclosing_symbol
            .as_deref()
            .filter(|s| is_safe_ident(s));
        if let Some(stem) = integration_test_stem(rel) {
            let cmd = match (is_nextest, enc) {
                (true, Some(e)) => format!("{runner} -p {pkg} --test {stem} -E 'test({e})'"),
                (false, Some(e)) => format!("{runner} -p {pkg} --test {stem} {e}"),
                (_, None) => format!("{runner} -p {pkg} --test {stem}"),
            };
            push(cmd);
        } else if let Some(e) = enc {
            let cmd = if is_nextest {
                format!("{runner} -p {pkg} --lib -E 'test({e})'")
            } else {
                format!("{runner} -p {pkg} --lib {e}")
            };
            push(cmd);
        }
    }
    for co in co_changed.iter().filter(|c| c.is_test) {
        let rel = strip_prefix_dir(&co.path, pkg_dir);
        if let Some(stem) = integration_test_stem(rel) {
            push(format!("{runner} -p {pkg} --test {stem}"));
        }
    }
}

fn synthesize_js_tests(
    pkg_dir: &str,
    base_commands: &[String],
    callers: &[ImpactCaller],
    co_changed: &[ImpactCoChange],
    push: &mut impl FnMut(String),
) {
    let first = base_commands.first().map(String::as_str).unwrap_or("");
    let (runner, prefix) = if first.starts_with("bun test") {
        ("bun test", "./")
    } else if first.starts_with("bunx vitest run") {
        ("bunx vitest run", "")
    } else if first.starts_with("npx jest") {
        ("npx jest", "--runTestsByPath ")
    } else {
        return;
    };
    for caller in callers.iter().filter(|c| c.is_test) {
        let rel = strip_prefix_dir(&caller.path, pkg_dir);
        if !is_safe_rel(rel) {
            continue;
        }
        let cmd = match caller
            .enclosing_symbol
            .as_deref()
            .filter(|s| is_safe_ident(s))
        {
            Some(enc) => format!("{runner} {prefix}{rel} -t {enc}"),
            None => format!("{runner} {prefix}{rel}"),
        };
        push(cmd);
    }
    for co in co_changed.iter().filter(|c| c.is_test) {
        let rel = strip_prefix_dir(&co.path, pkg_dir);
        if is_safe_rel(rel) {
            push(format!("{runner} {prefix}{rel}"));
        }
    }
}

fn synthesize_py_tests(
    pkg_dir: &str,
    base_commands: &[String],
    callers: &[ImpactCaller],
    co_changed: &[ImpactCoChange],
    push: &mut impl FnMut(String),
) {
    let first = base_commands.first().map(String::as_str).unwrap_or("");
    let runner = if first.starts_with("uv run pytest") {
        "uv run pytest"
    } else if first.starts_with("python -m pytest") {
        "python -m pytest"
    } else {
        return;
    };
    for caller in callers.iter().filter(|c| c.is_test) {
        let rel = strip_prefix_dir(&caller.path, pkg_dir);
        if !is_safe_rel(rel) {
            continue;
        }
        let cmd = match caller
            .enclosing_symbol
            .as_deref()
            .filter(|s| is_safe_ident(s))
        {
            Some(enc) => format!("{runner} {rel} -k {enc}"),
            None => format!("{runner} {rel}"),
        };
        push(cmd);
    }
    for co in co_changed.iter().filter(|c| c.is_test) {
        let rel = strip_prefix_dir(&co.path, pkg_dir);
        if is_safe_rel(rel) {
            push(format!("{runner} {rel}"));
        }
    }
}

fn parse_cargo_runner_and_pkg(base_commands: &[String]) -> Option<(bool, &str)> {
    let cmd = base_commands.first()?.as_str();
    let (is_nextest, rest) = if let Some(r) = cmd.strip_prefix("cargo nextest run -p ") {
        (true, r)
    } else {
        let r = cmd.strip_prefix("cargo test -p ")?;
        (false, r)
    };
    let pkg = rest.split_whitespace().next()?;
    is_safe_ident(pkg).then_some((is_nextest, pkg))
}

fn integration_test_stem(rel: &str) -> Option<&str> {
    let stem = rel.strip_prefix("tests/")?.strip_suffix(".rs")?;
    (!stem.is_empty() && !stem.contains('/') && is_safe_ident(stem)).then_some(stem)
}

fn is_safe_ident(tok: &str) -> bool {
    !tok.is_empty()
        && !tok.starts_with('-')
        && !tok.starts_with('@')
        && tok
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn is_safe_rel(rel: &str) -> bool {
    !rel.is_empty() && rel.split('/').all(is_safe_ident)
}

fn parent_dir(path: &str) -> &str {
    path.rfind('/').map_or("", |i| &path[..i])
}

fn strip_prefix_dir<'a>(path: &'a str, dir: &str) -> &'a str {
    if dir.is_empty() {
        path
    } else {
        path.strip_prefix(&format!("{dir}/")).unwrap_or(path)
    }
}

/// Extracts bounded deduplicated `#[cfg(...)]` and path-inferred platform gates for an impact item.
#[must_use]
pub fn compute_impact_cfg_gates(
    path: &str,
    live_text: &str,
    host: HostTarget,
) -> Vec<ImpactCfgGate> {
    let mut by_key: BTreeMap<(String, String, bool), ImpactCfgGate> = BTreeMap::new();
    for span in scan_rust_platform_spans(path, live_text, host) {
        let key = (
            span.target_platform.clone(),
            span.gate.clone(),
            span.active_on_host,
        );
        by_key.entry(key).or_insert(ImpactCfgGate {
            target_platform: span.target_platform,
            gate: span.gate,
            active_on_host: span.active_on_host,
            start_line: span.start_line,
            end_line: span.end_line,
        });
    }
    let mut gates: Vec<ImpactCfgGate> = by_key.into_values().collect();
    gates.sort_by(|a, b| {
        a.active_on_host
            .cmp(&b.active_on_host)
            .then_with(|| a.start_line.cmp(&b.start_line))
            .then_with(|| a.gate.cmp(&b.gate))
    });
    gates.truncate(MAX_CFG_GATES);
    gates
}

/// Counts distinct `(path, symbol, line)` tuples across raw caller rows.
#[must_use]
pub fn count_distinct_callers(raw: &[RawCaller]) -> usize {
    raw.iter()
        .map(|c| (c.path.as_str(), c.symbol.as_str(), c.line))
        .collect::<BTreeSet<_>>()
        .len()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn parses_path_symbol_specs_and_rejects_invalid_or_secret_symbols() {
        assert_eq!(
            parse_impact_target_spec("src/lib.rs").unwrap(),
            ("src/lib.rs", None)
        );
        assert_eq!(
            parse_impact_target_spec("crates/a/src/lib.rs:target_fn").unwrap(),
            ("crates/a/src/lib.rs", Some("target_fn"))
        );
        assert_eq!(
            parse_impact_target_spec("src/lib.rs:Engine::start").unwrap(),
            ("src/lib.rs", Some("Engine::start"))
        );
        assert_eq!(symbol_leaf_name("Engine::start"), "start");
        assert!(parse_impact_target_spec("src/bad:1").is_err());
        assert!(parse_impact_target_spec("src/bad:").is_err());
        assert!(parse_impact_target_spec("../escape.rs:foo").is_err());
    }

    #[test]
    fn synthesizes_narrow_nextest_commands_and_extracts_cfg_gates() {
        let callers = vec![ImpactCaller {
            path: "crates/a/tests/menu_it.rs".to_owned(),
            symbol: "target_fn".to_owned(),
            enclosing_symbol: Some("renders_verbs".to_owned()),
            line: 31,
            is_test: true,
        }];
        let cmds = synthesize_targeted_tests(
            Some("crates/a/Cargo.toml"),
            Some("cargo"),
            &["cargo nextest run -p pkg-a".to_owned()],
            &callers,
            &[],
        );
        assert_eq!(
            cmds,
            vec!["cargo nextest run -p pkg-a --test menu_it -E 'test(renders_verbs)'"]
        );

        let gates = compute_impact_cfg_gates(
            "crates/a/src/win/mod.rs",
            "#[cfg(windows)]\npub fn win_fn() {}\n",
            HostTarget::linux(),
        );
        assert!(
            gates
                .iter()
                .any(|g| !g.active_on_host && g.gate == "#[cfg(windows)]")
        );
    }
}
