//! Layered `myelum.toml` discovery, Git-root config anchoring, trust boundary
//! enforcement, and environment/sentinel runtime overrides.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::config::{
    DEFAULT_USER_CONFIG_PATH, LoadedConfig, MAX_CONFIG_BYTES, MyelumConfig,
    PROJECT_CONFIG_FILENAME, ProjectTrustReport,
};
use crate::config_toml::{ParsedConfig, overlay_config, parse_config_toml_with_keys};
use crate::egress::{
    check_cwd_and_pwd_sentinel_with, check_no_egress_sentinel, is_truthy_flag,
    offline_env_reason_with_env, resolve_git_pointer_roots,
};
use crate::egress_fs::normalize_lexical;
use crate::redact::{expand_tilde_with_env, scrub_home_paths};
use crate::trust::{
    TrustState, collect_sensitive_keys, resolve_trust_store_path_with_env, verify_config_bytes,
};

/// Locate the project-local `myelum.toml` anchored at `anchor_root` (or `cwd`), walking up
/// to the enclosing Git root when inside a Git repository.
#[must_use]
pub fn find_project_config_for_anchor(cwd: &Path, anchor_root: Option<&Path>) -> Option<PathBuf> {
    let str_env = |name: &str| std::env::var(name).ok();
    let anchor = resolve_anchor_dir(cwd, anchor_root, &str_env);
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
    let anchor_dir = resolve_anchor_dir(cwd, anchor_root, &str_env);

    let source_path = if let Some(path) = explicit_path {
        let expanded = expand_explicit_path(path, &str_env);
        if !expanded.is_file() {
            return Err(scrub_home_paths(&format!(
                "config file not found: {}",
                expanded.display()
            )));
        }
        let parsed = parse_file_with_keys(&expanded)?;
        overlay_config(&mut cfg, &parsed.config, &parsed.present_keys, false);
        record_sources(
            &mut field_sources,
            &parsed.present_keys,
            "explicit",
            &expanded,
        );
        Some(expanded)
    } else {
        let user_path = expand_tilde_with_env(DEFAULT_USER_CONFIG_PATH, str_env);
        if user_path.is_file() {
            let parsed = parse_file_with_keys(&user_path)?;
            overlay_config(&mut cfg, &parsed.config, &parsed.present_keys, false);
            record_sources(&mut field_sources, &parsed.present_keys, "user", &user_path);
            user_config_path = Some(user_path);
        }

        let candidates = discover_project_configs(&anchor_dir);
        let store_path = resolve_trust_store_path_with_env(&env_lookup);
        if let Some(primary) = candidates.first()
            && !is_same_canonical_file(primary, user_config_path.as_deref())
        {
            apply_project_config(
                primary,
                &store_path,
                &mut cfg,
                &mut field_sources,
                &mut project_trust,
                fail_on_untrusted,
            )?;
            project_config_path = Some(primary.clone());
        }
        apply_ancestor_offline_locks(
            &candidates,
            user_config_path.as_deref(),
            &mut cfg,
            &mut field_sources,
            &mut offline_reasons,
        );
        project_config_path
            .clone()
            .or_else(|| user_config_path.clone())
    };

    apply_runtime_overrides(
        &mut cfg,
        cwd,
        anchor_root.map(|_| anchor_dir.as_path()),
        &env_lookup,
        &mut field_sources,
        &mut offline_reasons,
    )?;
    cfg.validate()?;
    Ok(LoadedConfig {
        config: cfg,
        source_path,
        user_config_path,
        project_config_path,
        project_trust,
        field_sources,
        offline_reasons,
    })
}

fn apply_ancestor_offline_locks(
    candidates: &[PathBuf],
    user_config_path: Option<&Path>,
    cfg: &mut MyelumConfig,
    field_sources: &mut BTreeMap<String, String>,
    offline_reasons: &mut Vec<String>,
) {
    for ancestor_cfg in candidates.iter().skip(1) {
        if is_same_canonical_file(ancestor_cfg, user_config_path) {
            continue;
        }
        if let Ok(parsed) = parse_file_with_keys(ancestor_cfg)
            && parsed.config.offline
        {
            cfg.offline = true;
            field_sources.insert(
                "offline".to_owned(),
                format!(
                    "project:{}",
                    scrub_home_paths(&ancestor_cfg.display().to_string())
                ),
            );
            offline_reasons.push(scrub_home_paths(&format!(
                "offline mode enabled via repo-root config {}",
                ancestor_cfg.display()
            )));
        }
    }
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
    let sensitive = collect_sensitive_keys(&parsed.present_keys);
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

    overlay_config(cfg, &parsed.config, &parsed.present_keys, true);
    record_sources(field_sources, &parsed.present_keys, "project", path);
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
    anchor_root: Option<&Path>,
    env_lookup: &F,
    field_sources: &mut BTreeMap<String, String>,
    offline_reasons: &mut Vec<String>,
) -> Result<(), String>
where
    F: Fn(&str) -> Option<OsString>,
{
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
        field_sources.insert("offline".to_owned(), "sentinel".to_owned());
        offline_reasons.push(scrub_home_paths(&reason));
    }
    if let Some(root_dir) = anchor_root
        && root_dir != cwd
        && let Some(reason) = check_no_egress_sentinel(root_dir).offline_reason()
    {
        cfg.offline = true;
        field_sources.insert("offline".to_owned(), "sentinel".to_owned());
        let scrubbed = scrub_home_paths(&reason);
        if !offline_reasons.iter().any(|r| r == &scrubbed) {
            offline_reasons.push(scrubbed);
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
    Ok(())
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

fn resolve_anchor_dir<F>(cwd: &Path, anchor_root: Option<&Path>, env_lookup: &F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    let Some(raw) = anchor_root else {
        return cwd.to_path_buf();
    };
    let expanded = expand_explicit_path(raw, env_lookup);
    let abs = if expanded.is_absolute() {
        expanded
    } else {
        normalize_lexical(&cwd.join(expanded))
    };
    if abs.is_file()
        && let Some(parent) = abs.parent()
    {
        return parent.to_path_buf();
    }
    abs
}

fn discover_project_configs(anchor: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut enclosing_git: Option<(PathBuf, Vec<PathBuf>)> = None;
    for dir in anchor.ancestors() {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let git_marker = dir.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&git_marker) {
            let linked = if meta.file_type().is_file() {
                resolve_git_pointer_roots(dir, &git_marker).unwrap_or_default()
            } else {
                Vec::new()
            };
            enclosing_git = Some((dir.to_path_buf(), linked));
            break;
        }
    }

    let Some((git_root, linked_roots)) = enclosing_git else {
        let local = anchor.join(PROJECT_CONFIG_FILENAME);
        if local.is_file() {
            found.push(local);
        }
        return found;
    };

    for dir in anchor.ancestors() {
        let candidate = dir.join(PROJECT_CONFIG_FILENAME);
        if candidate.is_file() {
            found.push(candidate);
        }
        if dir == git_root {
            break;
        }
    }
    for parent_root in linked_roots {
        let candidate = parent_root.join(PROJECT_CONFIG_FILENAME);
        if candidate.is_file() && !found.iter().any(|p| p == &candidate) {
            found.push(candidate);
        }
    }
    found
}

fn is_same_canonical_file(a: &Path, b: Option<&Path>) -> bool {
    let Some(other) = b else {
        return false;
    };
    match (fs::canonicalize(a), fs::canonicalize(other)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == other,
    }
}

fn expand_explicit_path<F>(path: &Path, env_lookup: &F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    match path.to_str() {
        Some(s) if s == "~" || s.starts_with("~/") || s.starts_with("~\\") => {
            expand_tilde_with_env(s, env_lookup)
        }
        _ => path.to_path_buf(),
    }
}

fn parse_file_with_keys(path: &Path) -> Result<ParsedConfig, String> {
    let bytes = read_bounded_config_bytes(path)?;
    let raw = String::from_utf8(bytes).map_err(|_| {
        scrub_home_paths(&format!(
            "failed to read config {}: invalid UTF-8",
            path.display()
        ))
    })?;
    parse_config_toml_with_keys(&raw)
        .map_err(|err| scrub_home_paths(&format!("failed to parse {}: {err}", path.display())))
}

pub(crate) fn read_bounded_config_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|err| {
        scrub_home_paths(&format!("failed to read config {}: {err}", path.display()))
    })?;
    let mut buf = Vec::new();
    file.take((MAX_CONFIG_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|err| {
            scrub_home_paths(&format!("failed to read config {}: {err}", path.display()))
        })?;
    if buf.len() > MAX_CONFIG_BYTES {
        return Err(scrub_home_paths(&format!(
            "config {} exceeds max size of {MAX_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    Ok(buf)
}
