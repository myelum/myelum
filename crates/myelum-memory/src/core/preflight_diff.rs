//! Pure deterministic anti-R18 unified-diff preflight engine (`engram preflight-diff`).
//!
//! Zero SQL, filesystem, harness names, or system clock access (`AGENTS.md`).
//! Evaluates seeded Terra R16/R18 anti-patterns plus optional DB-stored `review_antipatterns`
//! strictly against added diff lines (`+`, excluding `+++` headers and `preflight-allow:<CODE>`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::contract::fields::validate_text;
use crate::contract::{DomainError, ErrorCode};
pub use crate::core::preflight_matchers::matches_path_glob;
use crate::core::preflight_matchers::rule_matches_line;

/// Maximum UTF-8 bytes allowed for snippet previews in findings.
const MAX_SNIPPET_BYTES: usize = 160;
/// Canonical built-in rule codes seeded into `review_antipatterns`.
pub const RULE_HTTP_BODY_LEAK: &str = "HTTP_BODY_LEAK";
pub const RULE_UTF8_BYTE_SLICE: &str = "UTF8_BYTE_SLICE";
pub const RULE_MISSING_CLOSE_LOCK: &str = "MISSING_CLOSE_LOCK";
pub const RULE_HARDCODED_LOCAL_PATH: &str = "HARDCODED_LOCAL_PATH";

pub(crate) const BUILTIN_PAT_HTTP_BODY_LEAK: &str =
    "Err|format!+into_string|response.text()|resp_body|raw_body";
pub(crate) const BUILTIN_PAT_UTF8_BYTE_SLICE: &str = "&str[..|.as_str()[..";
pub(crate) const BUILTIN_PAT_MISSING_CLOSE_LOCK: &str = "Connection::open|SidecarKeeper::new";
pub(crate) const BUILTIN_PAT_HARDCODED_LOCAL_PATH: &str =
    "/mnt/<vol>/|/home/<user>/|/Users/<user>/|C:\\Users\\";

/// Severity of a preflight anti-pattern rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntipatternSeverity {
    Blocking,
    Warning,
}

impl AntipatternSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocking => "blocking",
            Self::Warning => "warning",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "blocking" => Ok(Self::Blocking),
            "warning" => Ok(Self::Warning),
            _ => Err(DomainError::new(
                ErrorCode::InvalidInput,
                "severity must be 'blocking' or 'warning'",
            )),
        }
    }
}

/// Pattern evaluation strategy stored in `review_antipatterns`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntipatternKind {
    Literal,
    Regex,
}

impl AntipatternKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Literal => "literal",
            Self::Regex => "regex",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "literal" => Ok(Self::Literal),
            "regex" => Ok(Self::Regex),
            _ => Err(DomainError::new(
                ErrorCode::InvalidInput,
                "pattern_kind must be 'literal' or 'regex'",
            )),
        }
    }
}

/// Anti-pattern rule (either built-in canonical R16/R18 or stored in `review_antipatterns`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntipatternRule {
    pub code: String,
    pub path_glob: String,
    pub tag: String,
    pub severity: AntipatternSeverity,
    pub pattern_kind: AntipatternKind,
    pub pattern: String,
    pub message: String,
    pub source_round: String,
}

/// One added line extracted from a unified diff with its exact target file line number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedDiffLine<'a> {
    pub path: String,
    pub line: usize,
    pub content: &'a str,
}

/// Deterministic finding reported by `engram preflight-diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightFinding {
    pub code: String,
    pub severity: AntipatternSeverity,
    pub path: String,
    pub line: usize,
    pub message: String,
    pub snippet: String,
    pub source_round: String,
}

/// Summary report emitted by `engram preflight-diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightReport {
    pub passed: bool,
    pub checked_files: usize,
    pub added_lines: usize,
    pub rules_evaluated: usize,
    pub blocking_count: usize,
    pub warning_count: usize,
    pub findings: Vec<PreflightFinding>,
}

/// Returns the 3 universal canonical blocking anti-patterns enabled by default.
///
/// Repo-specific rules such as `MISSING_CLOSE_LOCK` (`opt_in_sidecar_lock_rule`) are opt-in
/// so arbitrary external repos do not receive false-positive blocking findings.
#[must_use]
pub fn builtin_antipattern_rules() -> Vec<AntipatternRule> {
    vec![
        AntipatternRule {
            code: RULE_HARDCODED_LOCAL_PATH.to_owned(),
            path_glob: "**/*".to_owned(),
            tag: "hygiene".to_owned(),
            severity: AntipatternSeverity::Blocking,
            pattern_kind: AntipatternKind::Regex,
            pattern: BUILTIN_PAT_HARDCODED_LOCAL_PATH.to_owned(),
            message: "Hardcoded local user or mount path added in tracked file; use relative paths or env/tempdir.".to_owned(),
            source_round: "terra-r16".to_owned(),
        },
        AntipatternRule {
            code: RULE_HTTP_BODY_LEAK.to_owned(),
            path_glob: "**/*.rs".to_owned(),
            tag: "security".to_owned(),
            severity: AntipatternSeverity::Blocking,
            pattern_kind: AntipatternKind::Regex,
            pattern: BUILTIN_PAT_HTTP_BODY_LEAK.to_owned(),
            message: "Raw HTTP response body or headers echoed into Err/format! string; return a sanitized status message instead.".to_owned(),
            source_round: "terra-r16".to_owned(),
        },
        AntipatternRule {
            code: RULE_UTF8_BYTE_SLICE.to_owned(),
            path_glob: "**/*.rs".to_owned(),
            tag: "utf8-safety".to_owned(),
            severity: AntipatternSeverity::Blocking,
            pattern_kind: AntipatternKind::Regex,
            pattern: BUILTIN_PAT_UTF8_BYTE_SLICE.to_owned(),
            message: "Direct UTF-8 byte slice without char-boundary guard; use floor_char_boundary, is_char_boundary, or chars().".to_owned(),
            source_round: "terra-r18".to_owned(),
        },
    ]
}

/// Returns the opt-in `MISSING_CLOSE_LOCK` anti-pattern rule for repos enforcing `close.lock`
/// sidecar fencing on SQLite opens.
#[must_use]
pub fn opt_in_sidecar_lock_rule() -> AntipatternRule {
    AntipatternRule {
        code: RULE_MISSING_CLOSE_LOCK.to_owned(),
        path_glob: "src/store/**/*.rs".to_owned(),
        tag: "wal-sidecars".to_owned(),
        severity: AntipatternSeverity::Blocking,
        pattern_kind: AntipatternKind::Regex,
        pattern: BUILTIN_PAT_MISSING_CLOSE_LOCK.to_owned(),
        message: "Raw Connection::open or SidecarKeeper::new outside sidecars.rs; use SidecarConnection with close.lock fencing (INV-3e66e624).".to_owned(),
        source_round: "terra-r16".to_owned(),
    }
}

/// Validates and secret-screens a user-defined anti-pattern rule before persistence.
pub fn validate_antipattern_rule(rule: &AntipatternRule) -> Result<(), DomainError> {
    validate_text(&rule.code, "rule.code", 64, false, true)?;
    if !rule
        .code
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        || rule.code.eq_ignore_ascii_case("ALL")
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "rule.code must match ^[A-Za-z0-9_-]+$ and must not be 'ALL'",
        ));
    }
    validate_text(&rule.path_glob, "rule.pathGlob", 128, false, true)?;
    validate_text(&rule.tag, "rule.tag", 64, false, true)?;
    validate_text(&rule.pattern, "rule.pattern", 256, false, true)?;
    if rule.pattern_kind == AntipatternKind::Regex
        && rule.pattern.split('|').any(|branch| {
            let stripped = branch.strip_prefix('^').unwrap_or(branch);
            let core = stripped.strip_suffix('$').unwrap_or(stripped);
            branch.is_empty() || core.is_empty()
        })
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "regex rule.pattern must not contain empty '|' branches",
        ));
    }
    validate_text(&rule.message, "rule.message", 512, false, true)?;
    validate_text(&rule.source_round, "rule.sourceRound", 64, false, true)?;
    Ok(())
}

/// Merges canonical built-in rules with DB-stored rules (DB rules override matching codes).
#[must_use]
pub fn merge_rules(extra_rules: &[AntipatternRule]) -> Vec<AntipatternRule> {
    let mut by_code: BTreeMap<String, AntipatternRule> = BTreeMap::new();
    for rule in builtin_antipattern_rules() {
        by_code.insert(rule.code.clone(), rule);
    }
    for rule in extra_rules {
        by_code.insert(rule.code.clone(), rule.clone());
    }
    by_code.into_values().collect()
}

#[derive(Default)]
struct DiffParserState {
    current_path: Option<String>,
    current_line: Option<usize>,
    old_rem: usize,
    new_rem: usize,
}

impl DiffParserState {
    fn consume_hunk_line<'a>(&mut self, line: &'a str, out: &mut Vec<AddedDiffLine<'a>>) -> bool {
        if line.starts_with('\\') {
            return true;
        }
        if let Some(added) = line.strip_prefix('+') {
            if let (Some(path), Some(line_no)) = (self.current_path.as_ref(), self.current_line) {
                out.push(AddedDiffLine {
                    path: path.clone(),
                    line: line_no,
                    content: added,
                });
                self.current_line = Some(line_no.saturating_add(1));
            }
            self.new_rem = self.new_rem.saturating_sub(1);
            return true;
        }
        if line.starts_with('-') {
            self.old_rem = self.old_rem.saturating_sub(1);
            return true;
        }
        if line.starts_with(' ') || (line.is_empty() && self.old_rem > 0 && self.new_rem > 0) {
            self.old_rem = self.old_rem.saturating_sub(1);
            self.new_rem = self.new_rem.saturating_sub(1);
            self.current_line = self.current_line.map(|n| n.saturating_add(1));
            return true;
        }
        self.old_rem = 0;
        self.new_rem = 0;
        false
    }
}

/// Parses a unified git diff and extracts only added (`+`) lines with target line numbers.
#[must_use]
pub fn parse_unified_diff_added_lines(diff: &str) -> Vec<AddedDiffLine<'_>> {
    let mut out = Vec::new();
    let mut state = DiffParserState::default();

    for raw in diff.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if (state.old_rem > 0 || state.new_rem > 0) && state.consume_hunk_line(line, &mut out) {
            continue;
        }
        if line.starts_with("diff --git ") {
            state.current_path = None;
            state.current_line = None;
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            state.current_path = parse_target_path(rest);
            state.current_line = None;
        } else if line.starts_with("--- ") {
            continue;
        } else if line.starts_with("@@ ") {
            if let Some((oc, nc, nl)) = parse_hunk_header(line) {
                state.old_rem = oc;
                state.new_rem = nc;
                state.current_line = Some(nl);
            } else {
                state.current_line = None;
            }
        }
    }
    out
}

/// Evaluates merged anti-pattern rules against all added lines in a unified diff.
#[must_use]
pub fn evaluate_preflight_diff(diff: &str, extra_rules: &[AntipatternRule]) -> PreflightReport {
    let rules = merge_rules(extra_rules);
    let added = parse_unified_diff_added_lines(diff);
    let mut checked_files = BTreeSet::new();
    let mut findings = Vec::new();

    for entry in &added {
        checked_files.insert(entry.path.as_str());
        for rule in &rules {
            if !matches_path_glob(&rule.path_glob, &entry.path) {
                continue;
            }
            if is_suppressed(entry.content, &rule.code) {
                continue;
            }
            if rule_matches_line(rule, &entry.path, entry.content) {
                findings.push(PreflightFinding {
                    code: rule.code.clone(),
                    severity: rule.severity,
                    path: entry.path.clone(),
                    line: entry.line,
                    message: rule.message.clone(),
                    snippet: cap_snippet(entry.content),
                    source_round: rule.source_round.clone(),
                });
            }
        }
    }

    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| a.code.cmp(&b.code))
    });

    let blocking_count = findings
        .iter()
        .filter(|f| f.severity == AntipatternSeverity::Blocking)
        .count();
    let warning_count = findings.len().saturating_sub(blocking_count);

    PreflightReport {
        passed: blocking_count == 0,
        checked_files: checked_files.len(),
        added_lines: added.len(),
        rules_evaluated: rules.len(),
        blocking_count,
        warning_count,
        findings,
    }
}

fn parse_target_path(rest: &str) -> Option<String> {
    let trimmed = rest.split('\t').next().unwrap_or(rest).trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    if unquoted.is_empty() || unquoted == "/dev/null" {
        return None;
    }
    let normalized = unquoted.strip_prefix("b/").unwrap_or(unquoted);
    Some(normalized.replace('\\', "/"))
}

fn parse_hunk_range(token: &str, prefix: char) -> Option<(usize, usize)> {
    let body = token.strip_prefix(prefix)?;
    if let Some((start_s, count_s)) = body.split_once(',') {
        Some((
            start_s.parse::<usize>().ok()?,
            count_s.parse::<usize>().ok()?,
        ))
    } else {
        Some((body.parse::<usize>().ok()?, 1))
    }
}

fn parse_hunk_header(header: &str) -> Option<(usize, usize, usize)> {
    let rest = header.strip_prefix("@@ ")?;
    let end = rest.find(" @@")?;
    let spec = rest.get(..end)?;
    let mut parts = spec.split_whitespace();
    let (_, old_count) = parse_hunk_range(parts.next()?, '-')?;
    let (new_start, new_count) = parse_hunk_range(parts.next()?, '+')?;
    Some((old_count, new_count, new_start))
}

fn is_suppressed(line: &str, code: &str) -> bool {
    let marker = "preflight-allow:";
    let mut rest = line;
    while let Some(idx) = rest.find(marker) {
        let after = rest.get(idx + marker.len()..).unwrap_or("");
        let token: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if token == code || token.eq_ignore_ascii_case("ALL") {
            return true;
        }
        rest = after;
    }
    false
}

fn cap_snippet(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.len() <= MAX_SNIPPET_BYTES {
        return trimmed.to_owned();
    }
    let end = trimmed.floor_char_boundary(MAX_SNIPPET_BYTES);
    format!("{}…", trimmed.get(..end).unwrap_or(""))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests verify diff parsing, glob matching, and anti-pattern rules"
)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_recursive_and_exact_patterns() {
        assert!(matches_path_glob("**/*.rs", "lib.rs"));
        assert!(matches_path_glob("**/*.rs", "src/store/telemetry.rs"));
        assert!(!matches_path_glob("**/*.rs", "src/store/telemetry.py"));
        assert!(matches_path_glob("src/store/**/*.rs", "src/store/foo.rs"));
        assert!(matches_path_glob("src/store/**/*.rs", "src/store/a/b.rs"));
        assert!(!matches_path_glob("src/store/**/*.rs", "src/core/foo.rs"));
        assert!(matches_path_glob("**/*", "adapters/claude-code/hook.py"));
    }

    #[test]
    fn evaluates_all_four_canonical_rules_and_respects_allow_and_context() {
        let diff = concat!(
            "diff --git a/src/http.rs b/src/http.rs\n",
            "--- a/src/http.rs\n",
            "+++ b/src/http.rs\n",
            "@@ -1,3 +1,5 @@\n",
            " fn call() {\n",
            "-    let old = &s[..4];\n",
            "+    let _e = Err(format!(\"bad: {}\", response.text()?));\n",
            "+    let _s = &msg[..10];\n",
            "+    let _ok = &msg[..msg.floor_char_boundary(10)];\n",
            " }\n",
            "diff --git a/src/store/db.rs b/src/store/db.rs\n",
            "--- a/src/store/db.rs\n",
            "+++ b/src/store/db.rs\n",
            "@@ -1,1 +1,3 @@\n",
            "+    let _c = Connection::open(p)?;\n",
            "+    let _s = SidecarKeeper::new(p); // preflight-allow:MISSING_CLOSE_LOCK\n",
            "diff --git a/src/cfg.rs b/src/cfg.rs\n",
            "--- a/src/cfg.rs\n",
            "+++ b/src/cfg.rs\n",
            "@@ -1,1 +1,2 @@\n",
            "+    let _p = \"/m",
            "nt/ExternalVol/data\";\n",
        );
        let default_report = evaluate_preflight_diff(diff, &[]);
        assert!(!default_report.passed);
        assert_eq!(default_report.blocking_count, 3);
        assert_eq!(default_report.checked_files, 3);
        let default_codes: Vec<&str> = default_report
            .findings
            .iter()
            .map(|f| f.code.as_str())
            .collect();
        assert_eq!(
            default_codes,
            vec![
                RULE_HARDCODED_LOCAL_PATH,
                RULE_HTTP_BODY_LEAK,
                RULE_UTF8_BYTE_SLICE,
            ]
        );

        let opt_in_report = evaluate_preflight_diff(diff, &[opt_in_sidecar_lock_rule()]);
        assert!(!opt_in_report.passed);
        assert_eq!(opt_in_report.blocking_count, 4);
        assert_eq!(opt_in_report.checked_files, 3);
        let codes: Vec<&str> = opt_in_report
            .findings
            .iter()
            .map(|f| f.code.as_str())
            .collect();
        assert_eq!(
            codes,
            vec![
                RULE_HARDCODED_LOCAL_PATH,
                RULE_HTTP_BODY_LEAK,
                RULE_UTF8_BYTE_SLICE,
                RULE_MISSING_CLOSE_LOCK,
            ]
        );
    }

    #[test]
    fn custom_literal_and_regex_rules_work_without_false_positives() {
        let custom = vec![
            AntipatternRule {
                code: "NO_TODO_MARKER".to_owned(),
                path_glob: "**/*.rs".to_owned(),
                tag: "hygiene".to_owned(),
                severity: AntipatternSeverity::Warning,
                pattern_kind: AntipatternKind::Literal,
                pattern: "FIXME_NOW".to_owned(),
                message: "Remove FIXME_NOW".to_owned(),
                source_round: "custom-1".to_owned(),
            },
            AntipatternRule {
                code: "NO_UNSAFE_EXEC".to_owned(),
                path_glob: "**/*.py".to_owned(),
                tag: "security".to_owned(),
                severity: AntipatternSeverity::Blocking,
                pattern_kind: AntipatternKind::Regex,
                pattern: "shell=True|os\\.system".to_owned(),
                message: "Avoid shell=True".to_owned(),
                source_round: "custom-1".to_owned(),
            },
        ];
        let diff = "\
diff --git a/src/a.rs b/src/a.rs
+++ b/src/a.rs
@@ -1,0 +1,1 @@
+    // FIXME_NOW clean up
diff --git a/scripts/run.py b/scripts/run.py
+++ b/scripts/run.py
@@ -1,0 +1,1 @@
+os.system('rm -rf /tmp/foo')
";
        let report = evaluate_preflight_diff(diff, &custom);
        assert!(!report.passed);
        assert_eq!(report.blocking_count, 1);
        assert_eq!(report.warning_count, 1);
    }

    #[test]
    fn added_line_starting_with_double_plus_cannot_bypass_hunk_scanner() {
        let diff = concat!(
            "diff --git a/src/bypass.rs b/src/bypass.rs\n",
            "--- a/src/bypass.rs\n",
            "+++ b/src/bypass.rs\n",
            "@@ -1,1 +1,4 @@\n",
            " fn f() {\n",
            "+++ /dev/null\n",
            "+    let _s = &msg[..10];\n",
            "+    let _p = \"/ho",
            "me/alice\";\n",
        );
        let report = evaluate_preflight_diff(diff, &[]);
        assert!(!report.passed, "subsequent added lines must not be skipped");
        let codes: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains(&RULE_UTF8_BYTE_SLICE), "got {codes:?}");
        assert!(codes.contains(&RULE_HARDCODED_LOCAL_PATH), "got {codes:?}");
        assert_eq!(report.added_lines, 3);
    }

    #[test]
    fn matchers_handle_utf8_comments_non_strings_file_urls_and_rule_validation() {
        let diff = concat!(
            "diff --git a/src/slice.rs b/src/slice.rs\n",
            "--- a/src/slice.rs\n",
            "+++ b/src/slice.rs\n",
            "@@ -1,0 +1,7 @@\n",
            "+let _a = s[..10].to_owned();\n",
            "+let _b = &msg[..10]; // floor_char_boundary\n",
            "+let _c = &self.tickets[..n];\n",
            "+let _d = \"/ho",
            "me/alice\";\n",
            "+let _e = \"file:///ho",
            "me/alice/x\";\n",
            "+let _f = \"https://example.com/ho",
            "me/alice/x\";\n",
            "+let _g = r\"C:\\Us",
            "ers\\alice\\repo\";\n",
        );
        let report = evaluate_preflight_diff(diff, &[]);
        let findings: Vec<(&str, usize)> = report
            .findings
            .iter()
            .map(|f| (f.code.as_str(), f.line))
            .collect();
        assert!(
            findings.contains(&(RULE_UTF8_BYTE_SLICE, 1)),
            "s[..10].to_owned() must be caught: {findings:?}"
        );
        assert!(
            findings.contains(&(RULE_UTF8_BYTE_SLICE, 2)),
            "trailing comment guard must not bypass: {findings:?}"
        );
        assert!(
            !findings.iter().any(|(_, line)| *line == 3),
            "&self.tickets[..n] must not false-positive: {findings:?}"
        );
        assert!(
            findings.contains(&(RULE_HARDCODED_LOCAL_PATH, 4)),
            "unix user path without trailing slash must be caught: {findings:?}"
        );
        assert!(
            findings.contains(&(RULE_HARDCODED_LOCAL_PATH, 5)),
            "file URL local path must be caught: {findings:?}"
        );
        assert!(
            !findings.iter().any(|(_, line)| *line == 6),
            "https URL must not false-positive: {findings:?}"
        );
        assert!(
            findings.contains(&(RULE_HARDCODED_LOCAL_PATH, 7)),
            "Windows user path must be caught: {findings:?}"
        );

        let base_rule = AntipatternRule {
            code: "CUSTOM_OK".to_owned(),
            path_glob: "**/*.rs".to_owned(),
            tag: "test".to_owned(),
            severity: AntipatternSeverity::Blocking,
            pattern_kind: AntipatternKind::Regex,
            pattern: "foo|bar".to_owned(),
            message: "msg".to_owned(),
            source_round: "r1".to_owned(),
        };
        assert!(validate_antipattern_rule(&base_rule).is_ok());

        for bad_pat in ["foo|", "|foo", "a||b"] {
            let mut r = base_rule.clone();
            r.pattern = bad_pat.to_owned();
            assert!(
                validate_antipattern_rule(&r).is_err(),
                "empty branch {bad_pat:?} must be rejected"
            );
        }
        for bad_code in ["ALL", "all", "BAD CODE", "NO:COLON", "x/y"] {
            let mut r = base_rule.clone();
            r.code = bad_code.to_owned();
            assert!(
                validate_antipattern_rule(&r).is_err(),
                "invalid code {bad_code:?} must be rejected"
            );
        }
    }

    #[test]
    fn pathological_double_star_glob_completes_under_10ms() {
        let glob = "**/**/**/**/**/**/**/**/**/**/**/**/**/**/**/**/**/**/**/**/nope";
        let path = "a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z";
        let start = std::time::Instant::now();
        assert!(!matches_path_glob(glob, path));
        assert!(
            start.elapsed() < std::time::Duration::from_millis(10),
            "glob took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn no_newline_marker_does_not_decrement_hunk_counts() {
        let diff = "\
diff --git a/src/eof.rs b/src/eof.rs
--- a/src/eof.rs
+++ b/src/eof.rs
@@ -1,1 +1,2 @@
-let old = 1;
\\ No newline at end of file
+++ /dev/null
+let _s = &msg[..10];
\\ No newline at end of file
";
        let report = evaluate_preflight_diff(diff, &[]);
        assert_eq!(report.added_lines, 2);
        assert_eq!(report.blocking_count, 1);
        assert_eq!(report.findings[0].code, RULE_UTF8_BYTE_SLICE);
    }

    #[test]
    fn external_repo_connection_open_does_not_fire_missing_close_lock_by_default() {
        let diff = "\
diff --git a/src/store/db.rs b/src/store/db.rs
--- a/src/store/db.rs
+++ b/src/store/db.rs
@@ -1,0 +1,1 @@
+    let _c = Connection::open(p)?;
";
        let report = evaluate_preflight_diff(diff, &[]);
        assert!(
            report.passed && report.blocking_count == 0,
            "MISSING_CLOSE_LOCK must be opt-in rather than blocking arbitrary external repos: {report:?}"
        );
    }
}
