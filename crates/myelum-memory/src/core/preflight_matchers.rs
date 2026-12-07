//! Deterministic path-glob and anti-pattern line matchers for `engram preflight-diff`.
//!
//! Pure Rust, zero external regex crates, zero SQL/FS/clock access (`AGENTS.md`).

use crate::core::preflight_diff::{
    AntipatternKind, AntipatternRule, BUILTIN_PAT_HARDCODED_LOCAL_PATH, BUILTIN_PAT_HTTP_BODY_LEAK,
    BUILTIN_PAT_MISSING_CLOSE_LOCK, BUILTIN_PAT_UTF8_BYTE_SLICE, RULE_HARDCODED_LOCAL_PATH,
    RULE_HTTP_BODY_LEAK, RULE_MISSING_CLOSE_LOCK, RULE_UTF8_BYTE_SLICE,
};

/// Deterministic path glob matcher supporting `**`, `*`, and `?` over `/`-separated paths.
#[must_use]
pub fn matches_path_glob(glob: &str, path: &str) -> bool {
    let norm_glob = glob.replace('\\', "/");
    let norm_path = path.replace('\\', "/");
    let g_segs: Vec<&str> = norm_glob
        .trim_start_matches("./")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let p_segs: Vec<&str> = norm_path
        .trim_start_matches("./")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    match_segments(&g_segs, &p_segs)
}

fn match_segments(glob: &[&str], path: &[&str]) -> bool {
    let p_len = path.len();
    let mut prev = vec![false; p_len + 1];
    prev[0] = true;
    for g in glob {
        let mut curr = vec![false; p_len + 1];
        if *g == "**" {
            curr[0] = prev[0];
            for j in 1..=p_len {
                curr[j] = prev[j] || curr[j - 1];
            }
        } else {
            for j in 1..=p_len {
                curr[j] = prev[j - 1] && match_wildcard(g, path[j - 1]);
            }
        }
        prev = curr;
    }
    prev[p_len]
}

fn match_wildcard(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    let (mut star_p, mut star_t) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub(crate) fn rule_matches_line(rule: &AntipatternRule, path: &str, line: &str) -> bool {
    if rule.code == RULE_HTTP_BODY_LEAK && rule.pattern == BUILTIN_PAT_HTTP_BODY_LEAK {
        return match_http_body_leak(line);
    }
    if rule.code == RULE_UTF8_BYTE_SLICE && rule.pattern == BUILTIN_PAT_UTF8_BYTE_SLICE {
        return match_utf8_byte_slice(line);
    }
    if rule.code == RULE_MISSING_CLOSE_LOCK && rule.pattern == BUILTIN_PAT_MISSING_CLOSE_LOCK {
        return match_missing_close_lock(path, line);
    }
    if rule.code == RULE_HARDCODED_LOCAL_PATH && rule.pattern == BUILTIN_PAT_HARDCODED_LOCAL_PATH {
        return match_hardcoded_local_path(line);
    }
    match rule.pattern_kind {
        AntipatternKind::Literal => line.contains(&rule.pattern),
        AntipatternKind::Regex => match_simple_pattern(&rule.pattern, line),
    }
}

/// Strips any unquoted `//` trailing line comment while preserving `"..."` string literals.
fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_string = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else if b == b'"' {
            in_string = true;
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return line.get(..i).unwrap_or(line);
        }
        i += 1;
    }
    line
}

fn match_http_body_leak(line: &str) -> bool {
    let trimmed = strip_line_comment(line).trim();
    if trimmed.is_empty() {
        return false;
    }
    let has_sink = [
        "Err(",
        "format!(",
        "bail!(",
        "anyhow!(",
        "DomainError::new(",
    ]
    .iter()
    .any(|s| trimmed.contains(s));
    if !has_sink {
        return false;
    }
    [
        "into_string(",
        "response.text()",
        "resp.text()",
        "res.text()",
        "response_body",
        "resp_body",
        "http_body",
        "body_text",
        "raw_body",
        "{body}",
        "{body:?}",
        ", body)",
        ", body,",
        "resp.body",
        "response.body",
        "resp.headers",
        "response.headers",
    ]
    .iter()
    .any(|needle| trimmed.contains(needle))
}

fn match_utf8_byte_slice(line: &str) -> bool {
    let trimmed = strip_line_comment(line).trim();
    if trimmed.is_empty() {
        return false;
    }
    let has_guard = [
        "is_char_boundary",
        "floor_char_boundary",
        "ceil_char_boundary",
        "char_indices",
        ".chars()",
        ".as_bytes()",
    ]
    .iter()
    .any(|g| trimmed.contains(g));
    if has_guard {
        return false;
    }
    if let Some(pos) = trimmed.find(".as_str()[")
        && trimmed.get(pos + 10..).is_some_and(|s| s.contains(".."))
    {
        return true;
    }
    has_unguarded_str_index_slice(trimmed)
}

fn is_non_string_ident(ident: &str) -> bool {
    const NON_STRING_IDENTS: &str = "\
        bytes buf buffer slice arr vec items rows args argv parts lines tokens nodes edges \
        paths files rules findings buckets entries events outcomes chunks data glob path p t \
        g_segs p_segs tickets memories stories epics claims leases handoffs commits symbols \
        callers records results matches targets blocks spans fields columns values keys headers \
        params flags options errors warnings metrics counts scores ids hashes slices vecs lists \
        sets maps children parents deps modules repos roots dirs sessions agents workers \
        threads tasks jobs runs calls requests responses frames packets tags labels codes \
        patterns globs words chars blob blobs";
    const NON_STRING_SUFFIXES: &str = "\
        _vec _slice _buf _bytes _arr _list _items _rows _ids _paths _files _lines _tokens \
        _chunks _entries _records _results _tickets _memories _stories _epics _claims \
        _symbols _callers _commits _blocks _spans _nodes _edges _rules _findings _events \
        _outcomes _segs";
    if ident.is_empty()
        || ident.as_bytes()[0].is_ascii_uppercase()
        || NON_STRING_IDENTS
            .split_ascii_whitespace()
            .any(|w| w == ident)
    {
        return true;
    }
    NON_STRING_SUFFIXES
        .split_ascii_whitespace()
        .any(|s| ident.ends_with(s))
}

fn has_unguarded_str_index_slice(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    for (idx, window) in bytes.windows(2).enumerate() {
        if window != b".." {
            continue;
        }
        let prefix = trimmed.get(..idx).unwrap_or("");
        let Some(open) = prefix.rfind('[') else {
            continue;
        };
        if prefix.get(open..).is_some_and(|s| s.contains(']')) {
            continue;
        }
        let after_open = trimmed.get(open + 1..).unwrap_or("");
        let Some(close_rel) = after_open.find(']') else {
            continue;
        };
        let inner = after_open.get(..close_rel).unwrap_or("").trim();
        if inner == ".." {
            continue;
        }
        let after_close = after_open.get(close_rel + 1..).unwrap_or("").trim_start();

        let before_open = prefix.get(..open).unwrap_or("").trim_end();
        let ident_start = before_open
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map_or(0, |i| i + 1);
        let ident = before_open.get(ident_start..).unwrap_or("");
        if is_non_string_ident(ident) {
            continue;
        }
        let before_ident = before_open.get(..ident_start).unwrap_or("").trim_end();
        let has_ref_or_field = before_ident.ends_with('&')
            || before_ident.ends_with('.')
            || before_ident
                .strip_suffix("mut")
                .is_some_and(|b| b.trim_end().ends_with('&'));
        let has_method_call = after_close.starts_with('.');
        if has_ref_or_field || has_method_call {
            return true;
        }
    }
    false
}

fn match_missing_close_lock(path: &str, line: &str) -> bool {
    if path == "sidecars.rs" || path.ends_with("/sidecars.rs") {
        return false;
    }
    let trimmed = strip_line_comment(line).trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains("SidecarConnection") || trimmed.contains("close.lock") {
        return false;
    }
    trimmed.contains("Connection::open") || trimmed.contains("SidecarKeeper::new")
}

fn has_non_empty_path_segment(after: &str) -> bool {
    after
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn match_windows_users_path(lower: &str) -> bool {
    for prefix in ["c:\\users\\", "c:\\\\users\\\\", "c:/users/"] {
        let mut rest = lower;
        while let Some(idx) = rest.find(prefix) {
            let before = rest.get(..idx).unwrap_or("");
            let preceded_by_alnum = before
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            let after = rest.get(idx + prefix.len()..).unwrap_or("");
            if !preceded_by_alnum && has_non_empty_path_segment(after) {
                return true;
            }
            rest = after;
        }
    }
    false
}

fn match_hardcoded_local_path(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if match_windows_users_path(&lower) {
        return true;
    }
    for prefix in ["/home/", "/Users/", "/mnt/"] {
        let mut rest = line;
        while let Some(idx) = rest.find(prefix) {
            let before = rest.get(..idx).unwrap_or("");
            let preceded_by_path_char = before
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
            let is_remote_url = before
                .rsplit(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '<' | '['))
                .next()
                .is_some_and(|tok| {
                    let lower_tok = tok.to_ascii_lowercase();
                    lower_tok.contains("://") && !lower_tok.starts_with("file://")
                });
            let after = rest.get(idx + prefix.len()..).unwrap_or("");
            if !preceded_by_path_char && !is_remote_url && has_non_empty_path_segment(after) {
                return true;
            }
            rest = after;
        }
    }
    false
}

/// Deterministic, ReDoS-free matcher for custom DB regex rules supporting `|`, `^`, `$`, `.*`, and `\.`.
fn match_simple_pattern(pattern: &str, line: &str) -> bool {
    pattern.split('|').any(|branch| {
        if branch.is_empty() {
            return false;
        }
        let anchored_start = branch.starts_with('^');
        let anchored_end = branch.ends_with('$');
        let stripped = branch.strip_prefix('^').unwrap_or(branch);
        let core = stripped.strip_suffix('$').unwrap_or(stripped);
        if core.is_empty() {
            return false;
        }
        match_star_parts(core, line, anchored_start, anchored_end)
    })
}

fn match_star_parts(core: &str, line: &str, anchored_start: bool, anchored_end: bool) -> bool {
    let parts: Vec<String> = core.split(".*").map(unescape_regex_literals).collect();
    let mut cursor = line;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 && anchored_start {
            let Some(rest) = cursor.strip_prefix(part.as_str()) else {
                return false;
            };
            cursor = rest;
        } else if idx + 1 == parts.len() && anchored_end {
            return cursor.ends_with(part.as_str());
        } else {
            let Some(pos) = cursor.find(part.as_str()) else {
                return false;
            };
            cursor = cursor.get(pos + part.len()..).unwrap_or("");
        }
    }
    if anchored_end && parts.len() == 1 {
        return cursor.is_empty();
    }
    true
}

fn unescape_regex_literals(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(next) = chars.next()
        {
            out.push(next);
            continue;
        }
        out.push(ch);
    }
    out
}
