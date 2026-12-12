//! Layered `myelum.toml` discovery, Git-root config anchoring, trust boundary
//! enforcement, user reflex consent loading, and environment/sentinel runtime overrides.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::config::{DEFAULT_USER_CONFIG_PATH, LoadedConfig, MyelumConfig, ProjectTrustReport};
use crate::config_discover::{
    discover_project_configs, expand_explicit_path, is_same_canonical_file, parse_file_with_keys,
    read_bounded_config_bytes, resolve_anchor_dir,
};
use crate::config_toml::{overlay_config, parse_config_toml_with_keys};
use crate::egress::{
    check_cwd_and_pwd_sentinel_with, check_no_egress_sentinel, is_truthy_flag,
    offline_env_reason_with_env,
};
use crate::egress_policy::load_reflex_consent_with_env;
use crate::redact::{expand_tilde_with_env, scrub_home_paths};
use crate::trust::{
    TrustState, collect_sensitive_fields, resolve_trust_store_path_with_env, verify_config_bytes,
};

/// Locate the project-local `myelum.toml` anchored at `anchor_root` (or `cwd`), walking up
/// to the enclosing Git root when inside a Git repository.
#[must_use]
pub fn find_project_config_for_anchor(cwd: &Path, anchor_root: Option<&Path>) -> Option<PathBuf> {
    let str_env = |name: &str| std::env::var(name).ok();
    let (anchor, _) = resolve_anchor_dir(cwd, anchor_root, &str_env).ok()?;
    discover_project_configs(&anchor).into_iter().next()
}

pub(crate) fn load_config_layered<F>(
    explicit_path: Option<&Path>,
    cwd: &Path,
    anchor_root: Option<&Path>,
    env_lookup: F,
    fail_on_untrusted: bool,
) -> Result<LoadedConfig, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let str_env = |name: &str| env_lookup(name).and_then(|v| v.to_str().map(str::to_owned));
    let mut cfg = MyelumConfig::default();
    let mut field_sources = BTreeMap::new();
    let mut user_config_path = None;
    let mut project_config_path = None;
    let mut project_trust = ProjectTrustReport::default();
    let mut offline_reasons = Vec::new();
    let (anchor_dir, raw_anchor) = resolve_anchor_dir(cwd, anchor_root, &str_env)?;

    let mut state = DiscoveredState {
        cfg: &mut cfg,
        field_sources: &mut field_sources,
        user_config_path: &mut user_config_path,
        project_config_path: &mut project_config_path,
        project_trust: &mut project_trust,
        offline_reasons: &mut offline_reasons,
    };
    let source_path = if let Some(path) = explicit_path {
        load_explicit_config(path, &anchor_dir, &str_env, &mut state)?
    } else {
        load_discovered_configs(
            &anchor_dir,
            &env_lookup,
            &str_env,
            fail_on_untrusted,
            &mut state,
        )?
    };

    let mut extra_sentinels: Vec<&Path> = Vec::new();
    if let Some(ref raw) = raw_anchor {
        extra_sentinels.push(raw.as_path());
    }
    if anchor_root.is_some() {
        extra_sentinels.push(anchor_dir.as_path());
    }
    let sentinel_blocked = apply_runtime_overrides(
        &mut cfg,
        cwd,
        &extra_sentinels,
        &env_lookup,
        &mut field_sources,
        &mut offline_reasons,
    )?;
    let saved_consent = load_reflex_consent_with_env(&env_lookup);
    cfg.validate()?;
    Ok(LoadedConfig {
        config: cfg,
        source_path,
        user_config_path,
        project_config_path,
        project_trust,
        field_sources,
        offline_reasons,
        sentinel_blocked,
        saved_consent,
    })
}

struct DiscoveredState<'a> {
    cfg: &'a mut MyelumConfig,
    field_sources: &'a mut BTreeMap<String, String>,
    user_config_path: &'a mut Option<PathBuf>,
    project_config_path: &'a mut Option<PathBuf>,
    project_trust: &'a mut ProjectTrustReport,
    offline_reasons: &'a mut Vec<String>,
}

fn load_explicit_config<F>(
    path: &Path,
    anchor_dir: &Path,
    str_env: &F,
    state: &mut DiscoveredState<'_>,
) -> Result<Option<PathBuf>, String>
where
    F: Fn(&str) -> Option<String>,
{
    let expanded = expand_explicit_path(path, str_env);
    if !expanded.is_file() {
        return Err(scrub_home_paths(&format!(
            "config file not found: {}",
            expanded.display()
        )));
    }
    let parsed = parse_file_with_keys(&expanded)?;
    let applied = overlay_config(state.cfg, &parsed.config, &parsed.present_keys, false);
    record_sources(state.field_sources, &applied, "explicit", &expanded);

    // Preserve monotonic user-level hard blocks (`offline = true`, `reflex.enabled = false`)
    // even when an explicit `--config` path is passed.
    let user_path = expand_tilde_with_env(DEFAULT_USER_CONFIG_PATH, str_env);
    if user_path.is_absolute()
        && std::fs::symlink_metadata(&user_path).is_ok()
        && !is_same_canonical_file(&user_path, Some(&expanded))
    {
        apply_one_explicit_lock(
            &user_path,
            "user",
            state.cfg,
            state.field_sources,
            state.offline_reasons,
        );
        *state.user_config_path = Some(user_path);
    }

    let candidates = discover_project_configs(anchor_dir);
    apply_explicit_monotonic_locks(
        &candidates,
        &expanded,
        state.cfg,
        state.field_sources,
        state.offline_reasons,
    );
    Ok(Some(expanded))
}

fn load_discovered_configs<F, S>(
    anchor_dir: &Path,
    env_lookup: &F,
    str_env: &S,
    fail_on_untrusted: bool,
    state: &mut DiscoveredState<'_>,
) -> Result<Option<PathBuf>, String>
where
    F: Fn(&str) -> Option<OsString>,
    S: Fn(&str) -> Option<String>,
{
    let user_path = expand_tilde_with_env(DEFAULT_USER_CONFIG_PATH, str_env);
    if user_path.is_absolute() && user_path.is_file() {
        let parsed = parse_file_with_keys(&user_path)?;
        let applied = overlay_config(state.cfg, &parsed.config, &parsed.present_keys, false);
        record_sources(state.field_sources, &applied, "user", &user_path);
        *state.user_config_path = Some(user_path);
    }

    let candidates = discover_project_configs(anchor_dir);
    let store_path = resolve_trust_store_path_with_env(env_lookup);
    if let Some(primary) = candidates.first()
        && !is_same_canonical_file(primary, state.user_config_path.as_deref())
    {
        apply_project_config(
            primary,
            &store_path,
            state.cfg,
            state.field_sources,
            state.project_trust,
            fail_on_untrusted,
        )?;
        *state.project_config_path = Some(primary.clone());
    }
    apply_ancestor_monotonic_locks(
        &candidates,
        state.user_config_path.as_deref(),
        state.cfg,
        state.field_sources,
        state.offline_reasons,
    )?;
    Ok(state
        .project_config_path
        .clone()
        .or_else(|| state.user_config_path.clone()))
}

fn record_tier_source(
    field_sources: &mut BTreeMap<String, String>,
    tier: &str,
    key: &str,
    path: &Path,
) {
    field_sources.insert(
        key.to_owned(),
        format!("{tier}:{}", scrub_home_paths(&path.display().to_string())),
    );
}

/// Apply monotonic project offline / `reflex.enabled = false` locks even when `--config`
/// overrides config selection, failing closed into offline mode on unreadable project configs.
fn apply_explicit_monotonic_locks(
    candidates: &[PathBuf],
    explicit_path: &Path,
    cfg: &mut MyelumConfig,
    field_sources: &mut BTreeMap<String, String>,
    offline_reasons: &mut Vec<String>,
) {
    for candidate in candidates {
        if is_same_canonical_file(candidate, Some(explicit_path)) {
            continue;
        }
        apply_one_explicit_lock(candidate, "project", cfg, field_sources, offline_reasons);
    }
}

fn apply_one_explicit_lock(
    candidate: &Path,
    tier: &str,
    cfg: &mut MyelumConfig,
    field_sources: &mut BTreeMap<String, String>,
    offline_reasons: &mut Vec<String>,
) {
    let Ok(parsed) = parse_file_with_keys(candidate) else {
        cfg.offline = true;
        cfg.reflex_enabled = false;
        record_tier_source(field_sources, tier, "offline", candidate);
        offline_reasons.push(scrub_home_paths(&format!(
            "offline mode (fail-closed): unreadable {tier} config {}",
            candidate.display()
        )));
        return;
    };
    if parsed.config.offline {
        if !cfg.offline {
            record_tier_source(field_sources, tier, "offline", candidate);
        }
        cfg.offline = true;
        offline_reasons.push(scrub_home_paths(&format!(
            "offline mode enabled via {tier} config {}",
            candidate.display()
        )));
    }
    if parsed.present_keys.contains("reflex.enabled")
        && !parsed.config.reflex_enabled
        && cfg.reflex_enabled
    {
        cfg.reflex_enabled = false;
        record_tier_source(field_sources, tier, "reflex.enabled", candidate);
    }
}

fn apply_ancestor_monotonic_locks(
    candidates: &[PathBuf],
    user_config_path: Option<&Path>,
    cfg: &mut MyelumConfig,
    field_sources: &mut BTreeMap<String, String>,
    offline_reasons: &mut Vec<String>,
) -> Result<(), String> {
    for ancestor_cfg in candidates.iter().skip(1) {
        if is_same_canonical_file(ancestor_cfg, user_config_path) {
            continue;
        }
        let parsed = parse_file_with_keys(ancestor_cfg)?;
        if parsed.config.offline {
            if !cfg.offline {
                record_tier_source(field_sources, "project", "offline", ancestor_cfg);
            }
            cfg.offline = true;
            offline_reasons.push(scrub_home_paths(&format!(
                "offline mode enabled via repo-root config {}",
                ancestor_cfg.display()
            )));
        }
        if parsed.present_keys.contains("reflex.enabled")
            && !parsed.config.reflex_enabled
            && cfg.reflex_enabled
        {
            cfg.reflex_enabled = false;
            record_tier_source(field_sources, "project", "reflex.enabled", ancestor_cfg);
        }
    }
    Ok(())
}

fn apply_project_config(
    path: &Path,
    store_path: &Path,
    cfg: &mut MyelumConfig,
    field_sources: &mut BTreeMap<String, String>,
    trust_report: &mut ProjectTrustReport,
    fail_on_untrusted: bool,
) -> Result<(), String> {
    let raw_bytes = read_bounded_config_bytes(path)?;
    let raw_text = String::from_utf8(raw_bytes.clone()).map_err(|_| {
        scrub_home_paths(&format!(
            "failed to read config {}: invalid UTF-8",
            path.display()
        ))
    })?;
    let parsed = parse_config_toml_with_keys(&raw_text)
        .map_err(|err| scrub_home_paths(&format!("failed to parse {}: {err}", path.display())))?;
    let sensitive = collect_sensitive_fields(&parsed.config, &parsed.present_keys);
    let check_res = verify_config_bytes(path, &raw_bytes, store_path);

    let (state, sha256, pinned_sha256, verify_err) = match check_res {
        Ok(c) => (c.state, Some(c.actual_sha256), c.pinned_sha256, None),
        Err(err) => (TrustState::Untrusted, None, None, Some(err)),
    };

    *trust_report = ProjectTrustReport {
        state,
        path: Some(path.to_path_buf()),
        sha256,
        pinned_sha256,
        sensitive_fields: sensitive.clone(),
        blocked: false,
        error: None,
    };

    if !sensitive.is_empty() && state != TrustState::Trusted {
        let msg = format_untrusted_error(path, &sensitive, state, verify_err.as_deref());
        trust_report.blocked = true;
        trust_report.error = Some(msg.clone());
        return if fail_on_untrusted { Err(msg) } else { Ok(()) };
    }

    let applied = overlay_config(cfg, &parsed.config, &parsed.present_keys, true);
    record_sources(field_sources, &applied, "project", path);
    Ok(())
}

fn format_untrusted_error(
    path: &Path,
    sensitive: &[String],
    state: TrustState,
    verify_err: Option<&str>,
) -> String {
    let scrubbed = scrub_home_paths(&path.display().to_string());
    let fields = sensitive.join(", ");
    if let Some(err) = verify_err {
        return format!(
            "untrusted project config {scrubbed} sets sensitive field(s) [{fields}] \
             and trust verification failed ({err}); inspect the file and run `myelum trust`, \
             or move endpoint/credential settings to ~/.config/myelum/config.toml"
        );
    }
    if state == TrustState::Modified {
        return format!(
            "project config {scrubbed} was modified since it was trusted and sets sensitive \
             field(s) [{fields}]; inspect the diff and re-run `myelum trust`, or move \
             endpoint/credential settings to ~/.config/myelum/config.toml"
        );
    }
    format!(
        "untrusted project config {scrubbed} sets sensitive field(s) [{fields}]; \
         inspect the file and run `myelum trust`, or move endpoint/credential settings \
         to ~/.config/myelum/config.toml"
    )
}

fn apply_runtime_overrides<F>(
    cfg: &mut MyelumConfig,
    cwd: &Path,
    extra_sentinels: &[&Path],
    env_lookup: &F,
    field_sources: &mut BTreeMap<String, String>,
    offline_reasons: &mut Vec<String>,
) -> Result<bool, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let mut sentinel_blocked = false;
    if cfg.offline && offline_reasons.is_empty() {
        offline_reasons.push("offline mode enabled via config".to_owned());
    }
    if let Some(reason) = offline_env_reason_with_env(env_lookup) {
        cfg.offline = true;
        field_sources.insert("offline".to_owned(), "env".to_owned());
        offline_reasons.push(reason);
    }
    if let Some(reason) = check_cwd_and_pwd_sentinel_with(cwd, env_lookup).offline_reason() {
        cfg.offline = true;
        sentinel_blocked = true;
        field_sources.insert("offline".to_owned(), "sentinel".to_owned());
        offline_reasons.push(scrub_home_paths(&reason));
    }
    for &candidate in extra_sentinels {
        if candidate != cwd
            && let Some(reason) = check_no_egress_sentinel(candidate).offline_reason()
        {
            cfg.offline = true;
            sentinel_blocked = true;
            field_sources.insert("offline".to_owned(), "sentinel".to_owned());
            let scrubbed = scrub_home_paths(&reason);
            if !offline_reasons.iter().any(|r| r == &scrubbed) {
                offline_reasons.push(scrubbed);
            }
        }
    }
    if let Some(raw_no_reflex) = env_lookup("MYELUM_NO_REFLEX") {
        let Some(s) = raw_no_reflex.to_str() else {
            return Err("MYELUM_NO_REFLEX is not valid UTF-8".to_owned());
        };
        if is_truthy_flag(s) {
            cfg.reflex_enabled = false;
            field_sources.insert(
                "reflex.enabled".to_owned(),
                "env:MYELUM_NO_REFLEX".to_owned(),
            );
        }
    }
    Ok(sentinel_blocked)
}

fn record_sources(
    sources: &mut BTreeMap<String, String>,
    keys: &BTreeSet<&'static str>,
    tier: &str,
    path: &Path,
) {
    let label = format!("{tier}:{}", scrub_home_paths(&path.display().to_string()));
    for &key in keys {
        sources.insert(key.to_owned(), label.clone());
    }
}
