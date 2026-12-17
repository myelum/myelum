//! Rust lexical stripper and `#[cfg(test)]` block tracker for Thymic Antibodies.

use crate::guard_antibodies::{AntibodyHit, ScanLine, ScanUnit};

pub(crate) fn screen_cargo_toml_unit(unit: &ScanUnit, hits: &mut Vec<AntibodyHit>) {
    if unit.path.contains("myelum-reflex/") {
        return;
    }
    const NET_CRATES: &[&str] = &["ureq", "reqwest", "hyper", "surf", "isahc", "curl"];
    for line in &unit.lines {
        if !line.is_added {
            continue;
        }
        let trimmed = line.raw.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let lhs = trimmed.split('=').next().unwrap_or("").trim();
        let renamed_net =
            extract_toml_package_alias(trimmed).is_some_and(|pkg| NET_CRATES.contains(&pkg));
        if NET_CRATES.contains(&lhs) || renamed_net {
            hits.push(AntibodyHit {
                rule: "ureq_firewall_breach",
                path: unit.path.clone(),
                line: line.line_no,
                detail: "outbound HTTP crate added to air-gapped Cargo.toml",
            });
        }
    }
}

fn extract_toml_package_alias(line: &str) -> Option<&str> {
    let pos = line.find("package")?;
    let after = line[pos + 7..].trim_start().strip_prefix('=')?.trim_start();
    let quote = after.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let rest = &after[1..];
    let end = rest.find(quote as char)?;
    Some(&rest[..end])
}

pub(crate) fn screen_adapter_unit(unit: &ScanUnit, hits: &mut Vec<AntibodyHit>) {
    const REMOVED: &str = "engram telemetry|myelum telemetry|engram resume|myelum resume|\
        engram brief|myelum brief|engram lease|myelum lease|engram recall|myelum recall|\
        engram graph|myelum graph|decide route|decide serve|--enable-visual";
    for line in &unit.lines {
        if !line.is_added {
            continue;
        }
        let trimmed = line.raw.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if REMOVED.split('|').any(|p| trimmed.contains(p))
            || (trimmed.contains("boot ") && trimmed.contains("--story"))
        {
            hits.push(AntibodyHit {
                rule: "removed_cli_adapter",
                path: unit.path.clone(),
                line: line.line_no,
                detail: "adapter invokes removed/legacy CLI subcommand or flag",
            });
        }
    }
}

pub(crate) fn screen_workflow_unit(unit: &ScanUnit, hits: &mut Vec<AntibodyHit>) {
    for line in &unit.lines {
        if !line.is_added {
            continue;
        }
        let trimmed = line.raw.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some(after) = trimmed
            .strip_prefix("uses:")
            .or_else(|| trimmed.strip_prefix("- uses:"))
        else {
            continue;
        };
        let target = after
            .split('#')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(['\'', '"']);
        if target.starts_with("./") || target.starts_with("docker://") {
            continue;
        }
        if let Some((_, git_ref)) = target.split_once('@')
            && !(git_ref.len() == 40 && git_ref.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            hits.push(AntibodyHit {
                rule: "gha_unpinned_action",
                path: unit.path.clone(),
                line: line.line_no,
                detail: "third-party GitHub Action is not pinned to a 40-hex commit SHA",
            });
        }
    }
}

pub(crate) fn screen_generic_unit(unit: &ScanUnit, hits: &mut Vec<AntibodyHit>) {
    if is_test_path(&unit.path)
        || unit.path.ends_with("guard_rules.rs")
        || unit.path.ends_with("guard_lexer.rs")
        || unit.path.ends_with("guard_antibodies.rs")
        || unit.path.ends_with("secrets.rs")
        || unit.path.ends_with("redact.rs")
    {
        return;
    }
    let test_flags = if unit.path.ends_with(".rs") {
        let stripped = strip_rust_lines(&unit.lines);
        hunk_test_flags(&unit.lines, &stripped)
    } else {
        vec![false; unit.lines.len()]
    };
    for (idx, line) in unit.lines.iter().enumerate() {
        if !line.is_added || test_flags[idx] {
            continue;
        }
        let trimmed = line.raw.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        if has_high_confidence_secret(&line.raw) {
            hits.push(AntibodyHit {
                rule: "hardcoded_secret",
                path: unit.path.clone(),
                line: line.line_no,
                detail: "hardcoded secret credential literal detected",
            });
        }
        if has_curl_pipe_shell(&line.raw) {
            hits.push(AntibodyHit {
                rule: "curl_pipe_shell",
                path: unit.path.clone(),
                line: line.line_no,
                detail: "unverified remote curl/wget piped directly into shell",
            });
        }
        if line.raw.contains("env_remove(\"DECIDE_OFFLINE\")")
            || line.raw.contains("env_remove(\"MYELUM_OFFLINE\")")
            || (line.raw.contains("remove_file") && line.raw.contains("no-egress"))
        {
            hits.push(AntibodyHit {
                rule: "no_egress_bypass",
                path: unit.path.clone(),
                line: line.line_no,
                detail: "attempts to strip offline/no-egress guardrail",
            });
        }
    }
}

fn has_high_confidence_secret(raw: &str) -> bool {
    if raw.contains("EXAMPLE") || raw.contains("DUMMY") || raw.contains("REDACTED") {
        return false;
    }
    raw.contains(concat!("-----", "BEGIN RSA PRIVATE KEY-----"))
        || raw.contains(concat!("-----", "BEGIN OPENSSH PRIVATE KEY-----"))
        || raw.contains(concat!("-----", "BEGIN EC PRIVATE KEY-----"))
        || has_prefixed_token(raw, "ghp_", 24)
        || has_prefixed_token(raw, "github_pat_", 24)
        || has_prefixed_token(raw, "sk-proj-", 24)
        || has_prefixed_token(raw, "AKIA", 16)
        || has_prefixed_token(raw, "AIza", 35)
        || has_prefixed_token(raw, "xoxb-", 20)
}

fn has_prefixed_token(raw: &str, prefix: &str, min_tail: usize) -> bool {
    let Some(pos) = raw.find(prefix) else {
        return false;
    };
    raw[pos + prefix.len()..]
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        .count()
        >= min_tail
}

fn has_curl_pipe_shell(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    if !(lower.contains("curl ") || lower.contains("wget ")) {
        return false;
    }
    let mut rest = lower.as_str();
    while let Some(pos) = rest.find('|') {
        rest = &rest[pos + 1..];
        let cmd = rest.trim_start();
        let word = cmd
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '/'))
            .next()
            .unwrap_or("");
        let base = word.rsplit('/').next().unwrap_or(word);
        if matches!(base, "sh" | "bash" | "zsh" | "dash") {
            return true;
        }
    }
    false
}

/// Strips Rust line/block comments, char literals, and normal/raw string literals to spaces while
/// preserving line count and brace structure outside literals.
pub(crate) fn strip_rust_lines(lines: &[ScanLine]) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut block_depth = 0usize;
    let mut raw_hashes: Option<usize> = None;
    let mut in_str = false;
    for (i, line) in lines.iter().enumerate() {
        if i > 0 && line.line_no != lines[i - 1].line_no.saturating_add(1) {
            block_depth = 0;
            raw_hashes = None;
            in_str = false;
        }
        out.push(strip_one_rust_line(
            line.raw.as_bytes(),
            &mut block_depth,
            &mut raw_hashes,
            &mut in_str,
        ));
    }
    out
}

fn strip_one_rust_line(
    bytes: &[u8],
    block_depth: &mut usize,
    raw_hashes: &mut Option<usize>,
    in_str: &mut bool,
) -> String {
    let mut clean = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(hashes) = *raw_hashes {
            if raw_string_ends_at(bytes, i, hashes) {
                *raw_hashes = None;
                push_spaces(&mut clean, 1 + hashes);
                i += 1 + hashes;
            } else {
                clean.push(' ');
                i += 1;
            }
            continue;
        }
        let pair = (bytes[i], bytes.get(i + 1).copied().unwrap_or(0));
        if *block_depth > 0 {
            let adv = step_block_comment(pair, block_depth);
            push_spaces(&mut clean, adv);
            i += adv;
            continue;
        }
        if *in_str {
            let adv = step_string_lit(pair, in_str);
            push_spaces(&mut clean, adv);
            i += adv;
            continue;
        }
        if pair == (b'/', b'/') {
            break;
        }
        if pair == (b'/', b'*') {
            *block_depth = 1;
            clean.push_str("  ");
            i += 2;
            continue;
        }
        if let Some((hashes, adv)) = raw_string_starts_at(bytes, i) {
            *raw_hashes = Some(hashes);
            push_spaces(&mut clean, adv);
            i += adv;
            continue;
        }
        if bytes[i] == b'\''
            && let Some(adv) = char_literal_len(bytes, i)
        {
            push_spaces(&mut clean, adv);
            i += adv;
            continue;
        }
        if bytes[i] == b'"' {
            *in_str = true;
            clean.push(' ');
            i += 1;
            continue;
        }
        clean.push(bytes[i] as char);
        i += 1;
    }
    clean
}

fn char_literal_len(bytes: &[u8], i: usize) -> Option<usize> {
    let next = *bytes.get(i + 1)?;
    if next == b'\\' {
        let mut j = i + 2;
        if j < bytes.len() {
            j += 1;
        }
        while j < bytes.len() && j <= i + 12 {
            if bytes[j] == b'\'' {
                return Some(j - i + 1);
            }
            j += 1;
        }
        return None;
    }
    if bytes.get(i + 2) == Some(&b'\'') {
        return Some(3);
    }
    None
}

fn push_spaces(dst: &mut String, count: usize) {
    for _ in 0..count {
        dst.push(' ');
    }
}

fn raw_string_starts_at(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let start = if bytes[i] == b'r' {
        i + 1
    } else if bytes[i] == b'b' && bytes.get(i + 1) == Some(&b'r') {
        i + 2
    } else {
        return None;
    };
    if i > 0 && is_ident(bytes[i - 1]) {
        return None;
    }
    let mut j = start;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    if bytes.get(j) == Some(&b'"') {
        Some((j - start, (j + 1) - i))
    } else {
        None
    }
}

fn raw_string_ends_at(bytes: &[u8], i: usize, hashes: usize) -> bool {
    if bytes[i] != b'"' || i + hashes >= bytes.len() {
        return false;
    }
    bytes[i + 1..=i + hashes].iter().all(|&b| b == b'#')
}

fn step_block_comment(pair: (u8, u8), depth: &mut usize) -> usize {
    if pair == (b'/', b'*') {
        *depth += 1;
        2
    } else if pair == (b'*', b'/') {
        *depth -= 1;
        2
    } else {
        1
    }
}

fn step_string_lit(pair: (u8, u8), in_str: &mut bool) -> usize {
    if pair.0 == b'\\' && pair.1 != 0 {
        return 2;
    }
    if pair.0 == b'"' {
        *in_str = false;
    }
    1
}

// A gap can contain a closing brace. Never borrow a test scope from a
// previous hunk without the complete matching file.
pub(crate) fn hunk_test_flags(lines: &[ScanLine], stripped: &[String]) -> Vec<bool> {
    let mut flags = Vec::with_capacity(lines.len());
    for hunk in lines.chunk_by(|a, b| b.line_no == a.line_no.saturating_add(1)) {
        let first = flags.len();
        flags.extend(mark_cfg_test_lines(&stripped[first..first + hunk.len()]));
    }
    flags
}

/// Track test-only items after stripping strings and comments. A production
/// item on the same line as the closing brace must still be checked.
pub(crate) fn mark_cfg_test_lines(stripped: &[String]) -> Vec<bool> {
    let mut pending = false;
    let mut depth = 0usize;
    let mut flags = Vec::with_capacity(stripped.len());
    for line in stripped {
        let mut code = line.trim();
        if depth == 0
            && let Some(rest) = strip_cfg_test_attr(code)
        {
            pending = true;
            code = rest.trim();
        }
        if depth == 0 && !pending {
            flags.push(false);
            continue;
        }
        let mut test_only = true;
        for (i, c) in code.char_indices() {
            match c {
                '{' => {
                    depth += 1;
                    pending = false;
                }
                '}' => {
                    depth = depth.saturating_sub(1);
                    pending = false;
                }
                ';' if pending => pending = false,
                _ => continue,
            }
            if depth == 0 && !pending {
                test_only = code[i + 1..].trim().is_empty();
                break;
            }
        }
        flags.push(test_only);
    }
    flags
}

fn strip_cfg_test_attr(trimmed: &str) -> Option<&str> {
    let attr = trimmed.strip_prefix("#[")?;
    let (meta, rest) = attr.split_once(']')?;
    let compact: String = meta.split_whitespace().collect();
    (compact == "cfg(test)" || compact.starts_with("cfg(all(test,") && compact.ends_with("))"))
        .then_some(rest)
}

pub(crate) fn is_test_path(path: &str) -> bool {
    path.starts_with("tests/")
        || path.contains("/tests/")
        || path.ends_with("_test.rs")
        || path.ends_with("_tests.rs")
        || path.ends_with("/tests.rs")
        || path == "tests.rs"
}

pub(crate) fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
