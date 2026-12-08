//! Actionable `expand_hints` for a truncated `myelum.context.v1` packet.
//!
//! Commands use root-relative paths only (no absolute or home paths) and run from the root. A
//! larger-budget rerun is only suggested when it fits under the budget ceiling; past it, the
//! byte- and line-bounded `read` pages are the recovery path.

use std::collections::{BTreeMap, BTreeSet};

use engram::contract::fields::validate_relative_path;
use engram::contract::{MAX_BUDGET_BYTES, MAX_BUDGET_TOKENS};
use engram_lens::{ReadPage, estimate_tokens};
use myelum_core::HintRoot;

use crate::context_diag::is_budget_error_code;
use crate::context_ledger::{Assembled, dynamic_framing_tokens};

const MAX_READ_HINTS: usize = 5;
const MAX_BUDGET: usize = 1_000_000;
/// Slack over the unbounded pack size for the packer's footer and caller reservations.
const PACK_SLACK_TOKENS: usize = 48;

/// What the caller asked for, plus what had to be left out.
pub(super) struct HintInput<'a> {
    /// Root-relative `path` or `path:symbol` specs, in request order.
    pub specs: &'a [String],
    pub companions: &'a BTreeSet<String>,
    /// Validated root-relative paths sent to `impact --blast` (order-preserving).
    pub impact_paths: &'a [String],
    /// Root qualification policy for recovery commands (local, explicit, or suppressed).
    pub hint_root: &'a HintRoot,
    /// True when valid impact results were truncated/capped/budget-clipped and can be recovered
    /// by running `myelum impact --blast`.
    pub blast_recoverable: bool,
    /// Structured error code from `boot` when `boot.ok == false`.
    pub boot_error_code: Option<&'a str>,
    /// Structured error code from `impact` when `impact.ok == false`.
    pub impact_error_code: Option<&'a str>,
    /// Error codes from `impact.data.failed` entries on partial batch failure.
    pub impact_failed_codes: &'a [String],
    pub since: Option<&'a str>,
    /// `--line-numbers` was on, so a rerun must repeat it.
    pub line_numbers: bool,
    /// Files whose packed content was degraded or omitted.
    pub clipped_files: &'a [String],
    /// Exact lens expand hints for folded/degraded targets (e.g. `--since` folded bodies).
    pub lens_target_hints: &'a [String],
    /// First complete `read` page of each packed file, by root-relative path.
    pub read_pages: &'a BTreeMap<String, ReadPage>,
    pub code_full_tokens: usize,
    pub skeleton_full_tokens: usize,
}

pub(super) fn expand_hints(packet: &Assembled, input: &HintInput<'_>) -> Vec<String> {
    if !packet.truncated() || input.hint_root.is_suppressed() {
        return Vec::new();
    }
    let hint_root = input.hint_root.as_explicit();
    let sections = &packet.sections;
    let need = suggested_budget(packet, input);
    let mut hints = Vec::new();
    // Past the ceiling no rerun can restore what was clipped, so the read pages below stand in.
    if sections.any_budget_clipped()
        && need > packet.requested
        && need <= MAX_BUDGET
        && let Some(cmd) = rerun_command(input, hint_root, need)
    {
        hints.push(cmd);
    }
    let budget = need.min(MAX_BUDGET);
    let mut seen = BTreeSet::new();
    hints.extend(
        input
            .clipped_files
            .iter()
            .filter(|path| seen.insert(path.as_str()))
            .filter_map(|path| {
                Some(
                    input
                        .read_pages
                        .get(path)?
                        .command_in("myelum lens", path, hint_root),
                )
            })
            .take(MAX_READ_HINTS),
    );
    if !sections.code.budget_clipped && sections.code.truncated {
        for hint in input.lens_target_hints.iter().take(MAX_READ_HINTS) {
            push_unique(&mut hints, hint.clone());
        }
    }
    let root_flag = root_flag_suffix(hint_root);
    if (sections.pinned.budget_clipped || sections.hot.budget_clipped)
        && input.boot_error_code.is_none_or(is_budget_error_code)
    {
        push_unique(
            &mut hints,
            format!("myelum boot{root_flag} --budget {budget}"),
        );
    }
    append_memory_error_hints(input, hint_root, &mut hints);
    if (sections.blast.budget_clipped || input.blast_recoverable)
        && input.impact_error_code.is_none_or(is_budget_error_code)
    {
        for path in input
            .impact_paths
            .iter()
            .map(String::as_str)
            .filter(|path| validate_relative_path(path, "paths").is_ok())
        {
            let sep = if path.starts_with('-') { "-- " } else { "" };
            push_unique(
                &mut hints,
                format!(
                    "myelum impact{root_flag} --blast --budget {MAX_BUDGET_TOKENS} --budget-bytes {MAX_BUDGET_BYTES} {sep}{}",
                    quote(path)
                ),
            );
        }
    }
    hints
}

fn append_memory_error_hints(
    input: &HintInput<'_>,
    hint_root: Option<&str>,
    hints: &mut Vec<String>,
) {
    let codes = input
        .boot_error_code
        .into_iter()
        .chain(input.impact_error_code)
        .chain(input.impact_failed_codes.iter().map(String::as_str));
    for code in codes {
        if let Some(cmd) = memory_error_recovery_hint(code, hint_root) {
            push_unique(hints, cmd);
        }
    }
}

fn memory_error_recovery_hint(code: &str, hint_root: Option<&str>) -> Option<String> {
    let root_flag = root_flag_suffix(hint_root);
    match code {
        "budget_too_small" | "pins_over_budget" | "invalid_input" | "secret_blocked" => None,
        "unregistered_root" => Some(format!("myelum memory init{root_flag}")),
        "migration_required" => {
            let backup_dir = join_root(hint_root, ".engram/backups");
            Some(format!(
                "myelum memory migrate{root_flag} --backup-dir {}",
                quote_path(&backup_dir)
            ))
        }
        _ => Some(format!("myelum doctor{root_flag}")),
    }
}

fn root_flag_suffix(hint_root: Option<&str>) -> String {
    match hint_root {
        Some(dir) => format!(" --root {}", quote_path(dir)),
        None => String::new(),
    }
}

fn join_root(root: Option<&str>, rel: &str) -> String {
    match root {
        Some(dir) => {
            let trimmed = dir.trim_end_matches(['/', '\\']);
            if trimmed.is_empty() {
                format!("/{rel}")
            } else {
                format!("{trimmed}/{rel}")
            }
        }
        None => rel.to_owned(),
    }
}

fn push_unique(hints: &mut Vec<String>, hint: String) {
    if !hints.contains(&hint) {
        hints.push(hint);
    }
}

/// Round up to the next 100 a budget large enough for whatever the budget clipped (it may
/// exceed `MAX_BUDGET`, in which case no rerun can restore it).
fn suggested_budget(packet: &Assembled, input: &HintInput<'_>) -> usize {
    let sections = &packet.sections;
    let requested = packet.requested;
    let mut need = requested.saturating_add(100);
    if sections.code.budget_clipped {
        // Packed code is guaranteed at least 70% of what the prelude and framing leave over.
        let code = input
            .code_full_tokens
            .saturating_add(PACK_SLACK_TOKENS)
            .saturating_mul(10)
            .div_ceil(7);
        let fixed = estimate_tokens(&packet.prelude)
            .saturating_add(dynamic_framing_tokens(requested))
            .saturating_add(1);
        need = need.max(code.saturating_add(fixed));
    }
    if sections.skeletons.budget_clipped {
        let skeletons = input.skeleton_full_tokens.saturating_add(PACK_SLACK_TOKENS);
        need = need.max(skeletons.saturating_mul(4));
    }
    if sections.pinned.budget_clipped
        || sections.hot.budget_clipped
        || sections.blast.budget_clipped
    {
        need = need.max(requested.saturating_mul(2));
    }
    need.div_ceil(100).saturating_mul(100)
}

fn rerun_command(input: &HintInput<'_>, hint_root: Option<&str>, budget: usize) -> Option<String> {
    let mut parts = vec!["myelum context".to_owned()];
    if let Some(root) = hint_root {
        parts.push(format!("--root {}", quote_path(root)));
    }
    parts.extend(
        input
            .specs
            .iter()
            .map(|s| format!("--path {}", quote_path(s))),
    );
    if let Some(rev) = input.since {
        if myelum_core::detect_secret(rev).is_some() {
            return None;
        }
        parts.push(format!("--since {}", quote(rev)));
    }
    parts.extend(
        input
            .companions
            .iter()
            .map(|p| format!("--skeleton {}", quote_path(p))),
    );
    parts.push(format!("--budget {budget}"));
    if input.line_numbers {
        parts.push("--line-numbers".to_owned());
    }
    Some(parts.join(" "))
}

/// Quotes a path/spec argument and prefixes a leading `-` with `./` so Clap never parses it
/// as an option flag.
fn quote_path(raw: &str) -> String {
    if raw.starts_with('-') {
        quote(&format!("./{raw}"))
    } else {
        quote(raw)
    }
}

/// POSIX single-quote anything outside a conservative safe set.
fn quote(raw: &str) -> String {
    let safe = !raw.is_empty()
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./:@%+=,-".contains(c));
    if safe {
        raw.to_owned()
    } else {
        format!("'{}'", raw.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_leaves_safe_specs_and_escapes_the_rest() {
        assert_eq!(
            quote("src/lib.rs:Engine::start"),
            "src/lib.rs:Engine::start"
        );
        assert_eq!(quote("my dir/a.rs"), "'my dir/a.rs'");
        assert_eq!(quote("a'b;rm.rs"), "'a'\\''b;rm.rs'");
        assert_eq!(quote(""), "''");
        assert_eq!(quote_path("-a"), "./-a");
        assert_eq!(quote_path("-a:foo"), "./-a:foo");
        assert_eq!(quote_path("-my file.rs"), "'./-my file.rs'");
        assert_eq!(quote_path("src/lib.rs"), "src/lib.rs");
    }

    #[test]
    fn blast_hint_filters_invalid_paths_emits_one_per_path_and_omits_when_empty() {
        use crate::context_ledger::{Section, Sections, assemble};
        use engram::contract::MAX_IMPACT_PATHS;

        let sections = Sections {
            blast: Section {
                text: "- src/a: 1 caller\n".to_owned(),
                cap: 10,
                truncated: true,
                budget_clipped: true,
            },
            ..Sections::default()
        };
        let packet = assemble(String::new(), sections, 128);
        let empty_set = BTreeSet::new();
        let empty_pages = BTreeMap::new();

        // Only invalid colon path -> blast hint omitted.
        let invalid_only = vec!["src/a:foo".to_owned()];
        let hints = expand_hints(
            &packet,
            &HintInput {
                specs: &invalid_only,
                companions: &empty_set,
                impact_paths: &invalid_only,
                hint_root: &HintRoot::Local,
                blast_recoverable: true,
                boot_error_code: None,
                impact_error_code: None,
                impact_failed_codes: &[],
                since: None,
                line_numbers: false,
                clipped_files: &[],
                lens_target_hints: &[],
                read_pages: &empty_pages,
                code_full_tokens: 0,
                skeleton_full_tokens: 0,
            },
        );
        assert!(
            hints.iter().all(|h| !h.starts_with("myelum impact ")),
            "expected no impact hint for invalid-only paths: {hints:?}"
        );

        // Mixed valid + invalid + >32 paths -> invalid excluded, one per-path hint each.
        let mut mixed = vec!["src/a:foo".to_owned()];
        for idx in 0..(MAX_IMPACT_PATHS + 4) {
            mixed.push(format!("src/f{idx:02}.rs"));
        }
        let hints = expand_hints(
            &packet,
            &HintInput {
                specs: &mixed,
                companions: &empty_set,
                impact_paths: &mixed,
                hint_root: &HintRoot::Local,
                blast_recoverable: true,
                boot_error_code: None,
                impact_error_code: None,
                impact_failed_codes: &[],
                since: None,
                line_numbers: false,
                clipped_files: &[],
                lens_target_hints: &[],
                read_pages: &empty_pages,
                code_full_tokens: 0,
                skeleton_full_tokens: 0,
            },
        );
        let impact_hints: Vec<&String> = hints
            .iter()
            .filter(|h| h.starts_with("myelum impact "))
            .collect();
        assert_eq!(impact_hints.len(), MAX_IMPACT_PATHS + 4, "{impact_hints:?}");
        let budget_bytes_str = MAX_BUDGET_BYTES.to_string();
        for (idx, h) in impact_hints.iter().enumerate() {
            assert!(!h.contains("src/a:foo"), "{h}");
            let paths: Vec<&str> = h
                .split_whitespace()
                .skip_while(|t| *t != budget_bytes_str)
                .skip(1)
                .collect();
            assert_eq!(paths, [format!("src/f{idx:02}.rs")], "{h}");
        }
    }

    #[test]
    fn non_budget_memory_errors_emit_targeted_recovery_hints_without_budget_reruns() {
        use crate::context_ledger::{Section, Sections, assemble};

        let sections = Sections {
            pinned: Section {
                truncated: true,
                ..Section::default()
            },
            hot: Section {
                text: "- note: memory boot unavailable (unregistered_root): missing".to_owned(),
                cap: 100,
                truncated: true,
                budget_clipped: false,
            },
            blast: Section {
                text: "- note: impact unavailable (unregistered_root): missing".to_owned(),
                cap: 100,
                truncated: true,
                budget_clipped: false,
            },
            ..Sections::default()
        };
        let packet = assemble(String::new(), sections, 500);
        let empty_set = BTreeSet::new();
        let empty_pages = BTreeMap::new();
        let specs = vec!["src/core.rs".to_owned()];
        let hints = expand_hints(
            &packet,
            &HintInput {
                specs: &specs,
                companions: &empty_set,
                impact_paths: &specs,
                hint_root: &HintRoot::Local,
                blast_recoverable: false,
                boot_error_code: Some("unregistered_root"),
                impact_error_code: Some("unregistered_root"),
                impact_failed_codes: &[],
                since: None,
                line_numbers: false,
                clipped_files: &[],
                lens_target_hints: &[],
                read_pages: &empty_pages,
                code_full_tokens: 0,
                skeleton_full_tokens: 0,
            },
        );
        assert_eq!(hints, ["myelum memory init"]);
        assert_eq!(
            memory_error_recovery_hint("migration_required", None).as_deref(),
            Some("myelum memory migrate --backup-dir .engram/backups")
        );
        assert_eq!(
            memory_error_recovery_hint("migration_required", Some("/tmp/my repo")).as_deref(),
            Some(
                "myelum memory migrate --root '/tmp/my repo' --backup-dir '/tmp/my repo/.engram/backups'"
            )
        );
        assert_eq!(
            memory_error_recovery_hint("unregistered_root", Some("/tmp/other")).as_deref(),
            Some("myelum memory init --root /tmp/other")
        );
        assert_eq!(memory_error_recovery_hint("secret_blocked", None), None);
    }

    #[test]
    fn rerun_command_repeats_line_numbers_root_and_since() {
        let empty_set = BTreeSet::new();
        let empty_pages = BTreeMap::new();
        let specs = vec!["src/core.rs".to_owned()];
        let input = |line_numbers| HintInput {
            specs: &specs,
            companions: &empty_set,
            impact_paths: &specs,
            hint_root: &HintRoot::Local,
            blast_recoverable: false,
            boot_error_code: None,
            impact_error_code: None,
            impact_failed_codes: &[],
            since: Some("HEAD~1"),
            line_numbers,
            clipped_files: &[],
            lens_target_hints: &[],
            read_pages: &empty_pages,
            code_full_tokens: 0,
            skeleton_full_tokens: 0,
        };
        assert_eq!(
            rerun_command(&input(true), Some("/tmp/my repo"), 900).as_deref(),
            Some(
                "myelum context --root '/tmp/my repo' --path src/core.rs --since 'HEAD~1' --budget 900 --line-numbers"
            )
        );
        assert_eq!(
            rerun_command(&input(false), None, 900).as_deref(),
            Some("myelum context --path src/core.rs --since 'HEAD~1' --budget 900")
        );
    }

    #[test]
    fn secret_since_revision_suppresses_rerun_hint() {
        let empty_set = BTreeSet::new();
        let empty_pages = BTreeMap::new();
        let specs = vec!["src/core.rs".to_owned()];
        assert_eq!(
            rerun_command(
                &HintInput {
                    specs: &specs,
                    companions: &empty_set,
                    impact_paths: &specs,
                    hint_root: &HintRoot::Local,
                    blast_recoverable: false,
                    boot_error_code: None,
                    impact_error_code: None,
                    impact_failed_codes: &[],
                    since: Some(":/ghp_0123456789abcdef0123456789abcdef0123"),
                    line_numbers: true,
                    clipped_files: &[],
                    lens_target_hints: &[],
                    read_pages: &empty_pages,
                    code_full_tokens: 0,
                    skeleton_full_tokens: 0,
                },
                None,
                1000
            ),
            None
        );
    }
}
