//! Shared packet builder behind `myelum context` and `preflight --pack`.
//!
//! Target files appear only under `## Packed Code`. The prelude's `## Code Skeletons` holds just
//! the opt-in `--skeleton` companions, and those are left out of the packed caller sections so no
//! skeleton is ever emitted twice (their call sites stay listed under `## Blast Radius`).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use engram::contract::fields::validate_relative_path;
use engram::contract::secrets::detect_secret;
use engram_lens::{CallSiteLines, TargetSpec, estimate_tokens};
use serde_json::{Value, json};

use crate::context::{ContextBuildParams, impact_paths_for};
use crate::context_diag::{
    impact_failed_paths, impact_unknown_paths, packet_error, packet_error_json, safe_diag_path,
};
use crate::context_format::{
    BlastCallers, confine_existing_file, extract_blast_callers, format_blast_summary,
    format_hot_memories, format_pinned_memories,
};
use crate::context_hints::{HintInput, expand_hints};
use crate::context_ledger::{
    Assembled, Section, Sections, assemble, check_budget, dynamic_framing_tokens, render_prelude,
};
use crate::context_pack::{PackReport, PackRequest};

/// Validated, root-confined request inputs.
struct Inputs {
    root: PathBuf,
    budget: usize,
    specs: Vec<TargetSpec>,
    target_files: BTreeSet<String>,
    companions: BTreeSet<String>,
}

struct Prelude {
    text: String,
    pinned: Section,
    pinned_ids: BTreeSet<String>,
    skeletons: Section,
    skeleton_report: PackReport,
}

struct Tail {
    code: Section,
    code_report: PackReport,
    hot: Section,
    blast: Section,
    blast_recoverable: bool,
    impact_omitted_paths: Vec<String>,
}

/// Assemble a byte-stable prelude + dynamic context packet strictly within `budget_tokens`.
pub fn build_context_from_memory(params: &ContextBuildParams<'_>) -> Result<Value, String> {
    let inputs = resolve_inputs(params)?;
    let blast = extract_blast_callers(params.impact, &inputs.root, &inputs.target_files);
    let prelude = build_prelude(&inputs, params.boot, params.explicit_root)?;
    let tail = build_tail(&inputs, params, &blast, &prelude)?;
    let sections = Sections {
        pinned: prelude.pinned,
        skeletons: prelude.skeletons,
        code: tail.code,
        hot: tail.hot,
        blast: tail.blast,
    };
    let blast_recoverable = tail.blast_recoverable;
    let impact_omitted_paths = tail.impact_omitted_paths;
    let packet = assemble(prelude.text, sections, inputs.budget);
    let mut report = tail.code_report;
    // The last-resort trim cuts below the packer, so it cannot be attributed to single files.
    if packet.final_trimmed && packet.sections.code.text != report.text {
        report.degraded_targets = inputs.target_files.iter().cloned().collect();
    }
    let hints = context_hints(
        &packet,
        &inputs,
        params,
        blast_recoverable,
        &report,
        &prelude.skeleton_report,
    );
    let mut payload = context_payload(params, &blast, &packet, &report, &impact_omitted_paths);
    payload["targets"] = json!(inputs.target_files);
    payload["expand_hints"] = json!(hints);
    Ok(payload)
}

/// Validate root confinement, budget bounds, and secret screening before any memory or reflex I/O.
pub(crate) fn validate_context_inputs(
    root: &Path,
    paths: &[String],
    skeletons: &[String],
    budget_tokens: usize,
    since: Option<&str>,
) -> Result<(), String> {
    resolve_inputs_raw(root, paths, skeletons, budget_tokens, since).map(|_| ())
}

fn resolve_inputs(params: &ContextBuildParams<'_>) -> Result<Inputs, String> {
    resolve_inputs_raw(
        params.root,
        params.paths,
        params.skeletons,
        params.budget_tokens,
        params.since,
    )
}

fn resolve_inputs_raw(
    raw_root: &Path,
    raw_paths: &[String],
    raw_skeletons: &[String],
    budget_tokens: usize,
    since: Option<&str>,
) -> Result<Inputs, String> {
    check_budget(budget_tokens)?;
    if since.is_some_and(|rev| detect_secret(rev).is_some()) {
        return Err("--since revision rejected by secret screening".to_owned());
    }
    let root = raw_root.canonicalize().map_err(|e| {
        format!(
            "failed to canonicalize root {}: {e}",
            safe_diag_path(&raw_root.to_string_lossy())
        )
    })?;
    let specs = parse_target_specs(raw_paths, &root)?;
    let target_files = resolve_confined_targets(&specs, &root)?;
    let companions = resolve_companions(raw_skeletons, &root, &target_files)?;
    Ok(Inputs {
        budget: budget_tokens,
        root,
        specs,
        target_files,
        companions,
    })
}

/// Pinned memories plus path-sorted companion skeletons; nothing volatile may reach this.
fn build_prelude(
    inputs: &Inputs,
    boot: &Value,
    explicit_root: Option<&Path>,
) -> Result<Prelude, String> {
    let (pinned, pinned_ids) = format_pinned_memories(boot, inputs.budget / 5);
    let mut skeletons = Section::default();
    let mut skeleton_report = PackReport::default();
    if !inputs.companions.is_empty() {
        let targets: Vec<TargetSpec> = inputs.companions.iter().map(|p| file_spec(p)).collect();
        let request = PackRequest {
            label: "code skeletons",
            root: &inputs.root,
            explicit_root,
            targets: &targets,
            symbols: &[],
            call_sites: &[],
            since: None,
            skeleton: true,
            line_numbers: false,
        };
        skeletons.cap = inputs.budget / 4;
        skeleton_report = request.pack(skeletons.cap)?;
        skeletons.text.clone_from(&skeleton_report.text);
        if skeleton_report.budget_clipped() {
            skeletons.mark_budget_clipped();
        }
    }
    Ok(Prelude {
        text: render_prelude(&pinned.text, &skeletons.text),
        pinned,
        pinned_ids,
        skeletons,
        skeleton_report,
    })
}

/// Hot memories and blast radius reserve 30% of what is left and packed code gets all the rest;
/// whatever code leaves unused flows back to a clipped blast radius, then clipped hot memories.
fn build_tail(
    inputs: &Inputs,
    params: &ContextBuildParams<'_>,
    blast: &BlastCallers,
    prelude: &Prelude,
) -> Result<Tail, String> {
    let pool = inputs
        .budget
        .saturating_sub(estimate_tokens(&prelude.text))
        .saturating_sub(dynamic_framing_tokens(inputs.budget))
        .saturating_sub(1);
    let tail_cap = pool.saturating_mul(30) / 100;
    let impact_omitted_paths: Vec<String> = inputs
        .target_files
        .iter()
        .filter(|path| validate_relative_path(path, "paths").is_err())
        .map(|path| safe_diag_path(path))
        .collect();
    let hot_within =
        |cap| format_hot_memories(params.boot, params.impact, &prelude.pinned_ids, cap);
    let mut hot = hot_within(tail_cap / 2);
    let (mut summary, mut blast_recoverable) = format_blast_summary(
        params.impact,
        &impact_omitted_paths,
        tail_cap.saturating_sub(hot.used()),
    );
    let code_budget = pool
        .saturating_sub(hot.used())
        .saturating_sub(summary.used());
    let call_sites: Vec<CallSiteLines> = blast
        .call_sites
        .iter()
        .filter(|site| !inputs.companions.contains(&slashed(&site.path)))
        .cloned()
        .collect();
    let request = PackRequest {
        label: "packed code",
        root: &inputs.root,
        explicit_root: params.explicit_root,
        targets: &inputs.specs,
        symbols: &blast.symbols,
        call_sites: &call_sites,
        since: params.since,
        skeleton: false,
        line_numbers: params.line_numbers,
    };
    let code_report = request.pack(code_budget)?;
    let mut spare = code_budget.saturating_sub(estimate_tokens(&code_report.text));
    if summary.budget_clipped && spare > 0 {
        let before = summary.used();
        let (expanded, recoverable) = format_blast_summary(
            params.impact,
            &impact_omitted_paths,
            before.saturating_add(spare),
        );
        summary = expanded;
        blast_recoverable = recoverable;
        spare = spare.saturating_sub(summary.used().saturating_sub(before));
    }
    if hot.budget_clipped && spare > 0 {
        hot = hot_within(hot.used().saturating_add(spare));
    }
    let mut code = Section {
        text: code_report.text.clone(),
        cap: pool
            .saturating_sub(hot.used())
            .saturating_sub(summary.used()),
        ..Section::default()
    };
    if code_report.budget_clipped() {
        code.mark_budget_clipped();
    } else if code_report.targets_incomplete && params.since.is_some() {
        // `--since` intentionally folds unchanged target items; surface truncation cleanly
        // without falsely attributing it to budget pressure.
        code.truncated = true;
    }
    Ok(Tail {
        code,
        code_report,
        hot,
        blast: summary,
        blast_recoverable,
        impact_omitted_paths,
    })
}

fn context_hints(
    packet: &Assembled,
    inputs: &Inputs,
    params: &ContextBuildParams<'_>,
    blast_recoverable: bool,
    code: &PackReport,
    skeletons: &PackReport,
) -> Vec<String> {
    let specs: Vec<String> = inputs
        .specs
        .iter()
        .filter_map(|spec| {
            let (file, symbol) = resolve_target_spec(spec, &inputs.root).ok()?;
            Some(match symbol {
                Some(sym) => format!("{file}:{sym}"),
                None => file,
            })
        })
        .collect();
    let impact_paths = impact_paths_for(&inputs.root, params.paths);
    let clipped_files: Vec<String> = [
        &code.degraded_targets,
        &skeletons.degraded_targets,
        &code.omitted_callers,
    ]
    .into_iter()
    .flatten()
    .cloned()
    .collect();
    let mut read_pages = skeletons.read_pages.clone();
    read_pages.extend(code.read_pages.clone());
    let cwd = std::env::current_dir().and_then(|d| d.canonicalize()).ok();
    let hint_root =
        myelum_core::resolve_hint_root(params.explicit_root, &inputs.root, cwd.as_deref());
    let boot_error_code = packet_error(Some(params.boot)).map(|(code, _)| code);
    let impact_error_code = packet_error(params.impact).map(|(code, _)| code);
    let impact_failed_codes: Vec<String> = impact_failed_paths(params.impact)
        .iter()
        .filter_map(|e| e.get("code").and_then(Value::as_str).map(str::to_owned))
        .collect();
    expand_hints(
        packet,
        &HintInput {
            specs: &specs,
            companions: &inputs.companions,
            impact_paths: &impact_paths,
            hint_root: &hint_root,
            blast_recoverable,
            boot_error_code,
            impact_error_code,
            impact_failed_codes: &impact_failed_codes,
            since: params.since,
            line_numbers: params.line_numbers,
            clipped_files: &clipped_files,
            lens_target_hints: &code.target_hints,
            read_pages: &read_pages,
            code_full_tokens: code.full_tokens,
            skeleton_full_tokens: skeletons.full_tokens,
        },
    )
}

fn context_payload(
    params: &ContextBuildParams<'_>,
    blast: &BlastCallers,
    packet: &Assembled,
    report: &PackReport,
    impact_omitted_paths: &[String],
) -> Value {
    let call_sites: Vec<Value> = blast
        .call_sites
        .iter()
        .map(|cs| json!({ "path": slashed(&cs.path), "lines": cs.lines }))
        .collect();
    let mut ledger = packet.ledger_json();
    ledger["sections"]["packed_code"]["folded_items"] = json!(report.folded_items);
    ledger["sections"]["packed_code"]["raw_tokens"] = json!(report.raw_tokens);
    let boot_error = packet_error_json(Some(params.boot));
    let impact_error = packet_error_json(params.impact);
    let unknown_paths = impact_unknown_paths(params.impact);
    let failed_paths = impact_failed_paths(params.impact);
    json!({
        "ok": true,
        "schema": "myelum.context.v1",
        "budget_tokens": packet.requested,
        "emitted_tokens": estimate_tokens(&packet.text),
        "prelude_tokens": estimate_tokens(&packet.prelude),
        "dynamic_tokens": estimate_tokens(&packet.dynamic),
        "truncated": packet.truncated(),
        "degraded_targets": report.degraded_targets,
        "omitted_callers": report.omitted_callers,
        "impact_omitted_paths": impact_omitted_paths,
        "impact_unknown_paths": unknown_paths,
        "impact_failed_paths": failed_paths,
        "budget_ledger": ledger,
        "callers": blast.callers,
        "call_sites": call_sites,
        "prelude": packet.prelude,
        "dynamic": packet.dynamic,
        "text": packet.text,
        "boot_ok": params.boot.get("ok").and_then(Value::as_bool) == Some(true),
        "boot_error": boot_error,
        "impact_ok": params.impact.and_then(|v| v.get("ok")).and_then(Value::as_bool) == Some(true),
        "impact_error": impact_error,
        "elapsed_ms": params.elapsed_ms,
    })
}

fn file_spec(path: &str) -> TargetSpec {
    TargetSpec {
        raw: OsString::from(path),
        path: PathBuf::from(path),
        symbol: None,
    }
}

fn slashed(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Parse once and apply lens' shared literal-filename precedence, so impact, packing and hints
/// all see the same `path[:symbol]` split.
fn parse_target_specs(raw_paths: &[String], canon_root: &Path) -> Result<Vec<TargetSpec>, String> {
    raw_paths
        .iter()
        .map(|raw| Ok(TargetSpec::from_str(raw)?.with_literal_precedence(canon_root)))
        .collect()
}

fn resolve_target_spec(
    spec: &TargetSpec,
    canon_root: &Path,
) -> Result<(String, Option<String>), String> {
    let raw_str = spec.raw.to_string_lossy();
    if detect_secret(&raw_str).is_some() {
        return Err("target path rejected by secret screening".to_owned());
    }
    let rel = confine_existing_file(&spec.path, canon_root)
        .ok_or_else(|| format!("target path '{raw_str}' does not exist inside root"))?;
    if detect_secret(&rel).is_some() {
        return Err("target path rejected by secret screening".to_owned());
    }
    Ok((rel, spec.symbol.clone()))
}

fn resolve_confined_targets(
    specs: &[TargetSpec],
    canon_root: &Path,
) -> Result<BTreeSet<String>, String> {
    let mut files = BTreeSet::new();
    for spec in specs {
        let (rel, _) = resolve_target_spec(spec, canon_root)?;
        files.insert(rel);
    }
    Ok(files)
}

/// Root-confined, path-sorted companions that are not already targets.
fn resolve_companions(
    raw_paths: &[String],
    canon_root: &Path,
    target_files: &BTreeSet<String>,
) -> Result<BTreeSet<String>, String> {
    let mut files = BTreeSet::new();
    for raw in raw_paths {
        if detect_secret(raw).is_some() {
            return Err("skeleton path rejected by secret screening".to_owned());
        }
        let rel = confine_existing_file(Path::new(raw), canon_root)
            .ok_or_else(|| format!("skeleton path '{raw}' does not exist inside root"))?;
        if detect_secret(&rel).is_some() {
            return Err("skeleton path rejected by secret screening".to_owned());
        }
        if !target_files.contains(&rel) {
            files.insert(rel);
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_context_surfaces_boot_error_unknown_and_failed_impact_in_payload_and_hints() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src")).expect("mkdir src");
        std::fs::write(root.join("src/a.rs"), "pub fn a() -> u32 { 1 }\n").expect("write a.rs");

        let boot_err = json!({
            "v": 1,
            "ok": false,
            "error": { "code": "corrupt", "message": "ledger checksum mismatch" }
        });
        let impact_partial = json!({
            "v": 1,
            "ok": true,
            "truncated": false,
            "data": {
                "items": [{ "path": "src/a.rs", "callers": [] }],
                "unknown": ["src/ghost.rs"],
                "failed": [{ "path": "src/bad:x", "code": "invalid_input", "message": "bad path" }]
            }
        });
        let paths = vec!["src/a.rs".to_owned()];
        let params = ContextBuildParams {
            root,
            explicit_root: None,
            paths: &paths,
            skeletons: &[],
            budget_tokens: 4000,
            since: None,
            line_numbers: false,
            boot: &boot_err,
            impact: Some(&impact_partial),
            elapsed_ms: 1,
        };
        let payload = build_context_from_memory(&params).expect("build context");
        assert_eq!(payload["ok"], true, "{payload}");
        assert_eq!(payload["truncated"], true, "{payload}");
        assert_eq!(payload["boot_ok"], false, "{payload}");
        assert_eq!(payload["boot_error"]["code"], "corrupt", "{payload}");
        assert_eq!(payload["impact_ok"], true, "{payload}");
        assert!(payload["impact_error"].is_null(), "{payload}");
        assert_eq!(
            payload["impact_unknown_paths"],
            json!(["src/ghost.rs"]),
            "{payload}"
        );
        assert_eq!(
            payload["impact_failed_paths"][0]["path"], "src/bad:x",
            "{payload}"
        );
        assert_eq!(
            payload["budget_ledger"]["sections"]["pinned_memories"]["truncated"], true,
            "{payload}"
        );
        assert_eq!(
            payload["budget_ledger"]["sections"]["hot_memories"]["truncated"], true,
            "{payload}"
        );
        assert_eq!(
            payload["budget_ledger"]["sections"]["blast_radius"]["truncated"], true,
            "{payload}"
        );
        let text = payload["text"].as_str().expect("text");
        assert!(text.contains("memory boot unavailable (corrupt)"), "{text}");
        assert!(
            text.contains("impact unknown path(s): src/ghost.rs"),
            "{text}"
        );
        assert!(
            text.contains("impact failed path(s): src/bad:x (invalid_input)"),
            "{text}"
        );
        assert_eq!(
            payload["expand_hints"],
            json!(["myelum doctor"]),
            "{payload}"
        );
    }
}
