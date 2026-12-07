//! Unified `myelum.toml` configuration model, strict duplicate-key-rejecting parser,
//! and environment / sentinel override resolution.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::egress::{check_cwd_and_pwd_sentinel_with, is_truthy_flag, offline_env_reason_with_env};
use crate::redact::{expand_tilde_with_env, scrub_home_paths};

/// Default response token budget (`cl100k_base`).
pub const DEFAULT_BUDGET_TOKENS: usize = 2500;

/// Default unified `myelum preflight` deadline in milliseconds.
pub const DEFAULT_PREFLIGHT_TIMEOUT_MS: u64 = 1500;

/// Default user-level configuration file path.
pub const DEFAULT_USER_CONFIG_PATH: &str = "~/.config/myelum/config.toml";

/// Default project-local configuration file name.
pub const PROJECT_CONFIG_FILENAME: &str = "myelum.toml";

/// Maximum configuration file size read from disk (256 KiB).
const MAX_CONFIG_BYTES: usize = 256 * 1024;

/// Effective runtime configuration for `myelum`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyelumConfig {
    /// Disable all outbound HTTP requests (zero-egress mode).
    pub offline: bool,
    /// Enable System-1 reflex workflows (`route`, `rerank`, `extract`, `batch-preflight`).
    pub reflex_enabled: bool,
    /// Strict opt-in gate for multimodal `visual-check` (default: `false`).
    pub visual_enabled: bool,
    /// Default token budget for memory operations.
    pub default_budget_tokens: usize,
    /// Default deadline in milliseconds for unified `myelum preflight`.
    pub preflight_timeout_ms: u64,
}

impl Default for MyelumConfig {
    fn default() -> Self {
        Self {
            offline: false,
            reflex_enabled: true,
            visual_enabled: false,
            default_budget_tokens: DEFAULT_BUDGET_TOKENS,
            preflight_timeout_ms: DEFAULT_PREFLIGHT_TIMEOUT_MS,
        }
    }
}

/// Configuration loaded together with its provenance metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoadedConfig {
    pub config: MyelumConfig,
    pub source_path: Option<PathBuf>,
    pub offline_reasons: Vec<String>,
}

impl MyelumConfig {
    /// Validate invariants on parsed configuration values.
    pub fn validate(&self) -> Result<(), String> {
        if self.default_budget_tokens < 128 || self.default_budget_tokens > 100_000 {
            return Err(format!(
                "invalid config: default_budget_tokens must be in 128..=100000, got {}",
                self.default_budget_tokens
            ));
        }
        if self.preflight_timeout_ms == 0 || self.preflight_timeout_ms > 120_000 {
            return Err(format!(
                "invalid config: preflight_timeout_ms must be in 1..=120000, got {}",
                self.preflight_timeout_ms
            ));
        }
        Ok(())
    }

    /// Load configuration from `--config <path>`, `./myelum.toml`, or
    /// `~/.config/myelum/config.toml`, then apply environment and `.engram/no-egress` guards.
    pub fn load(explicit_path: Option<&Path>, cwd: &Path) -> Result<LoadedConfig, String> {
        Self::load_with_env(explicit_path, cwd, |name| std::env::var_os(name))
    }

    /// Injectable variant of `load` for deterministic unit testing.
    pub fn load_with_env<F>(
        explicit_path: Option<&Path>,
        cwd: &Path,
        env_lookup: F,
    ) -> Result<LoadedConfig, String>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let str_env = |name: &str| env_lookup(name).and_then(|v| v.to_str().map(str::to_owned));
        let (source_path, mut cfg) = match resolve_config_file(explicit_path, cwd, &str_env)? {
            Some(path) => {
                let raw = read_bounded_config(&path)?;
                let parsed = parse_config_toml(&raw).map_err(|err| {
                    scrub_home_paths(&format!("failed to parse {}: {err}", path.display()))
                })?;
                (Some(path), parsed)
            }
            None => (None, Self::default()),
        };

        let mut offline_reasons = Vec::new();
        if cfg.offline {
            offline_reasons.push("offline mode enabled via config".to_owned());
        }
        if let Some(reason) = offline_env_reason_with_env(&env_lookup) {
            cfg.offline = true;
            offline_reasons.push(reason);
        }
        if let Some(reason) = check_cwd_and_pwd_sentinel_with(cwd, &env_lookup).offline_reason() {
            cfg.offline = true;
            offline_reasons.push(scrub_home_paths(&reason));
        }
        if let Some(raw_no_reflex) = env_lookup("MYELUM_NO_REFLEX") {
            let Some(s) = raw_no_reflex.to_str() else {
                return Err("MYELUM_NO_REFLEX is not valid UTF-8".to_owned());
            };
            if is_truthy_flag(s) {
                cfg.reflex_enabled = false;
            }
        }

        cfg.validate()?;
        Ok(LoadedConfig {
            config: cfg,
            source_path,
            offline_reasons,
        })
    }
}

/// Render a clean starter `myelum.toml` template.
#[must_use]
pub fn render_default_config_toml() -> String {
    format!(
        "# myelum workspace configuration\n\
         offline = false\n\
         default_budget_tokens = {DEFAULT_BUDGET_TOKENS}\n\
         preflight_timeout_ms = {DEFAULT_PREFLIGHT_TIMEOUT_MS}\n\
         \n\
         [reflex]\n\
         enabled = true\n\
         \n\
         [visual]\n\
         enabled = false\n"
    )
}

fn resolve_config_file<F>(
    explicit_path: Option<&Path>,
    cwd: &Path,
    env_lookup: &F,
) -> Result<Option<PathBuf>, String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(path) = explicit_path {
        let expanded = match path.to_str() {
            Some(s) if s == "~" || s.starts_with("~/") || s.starts_with("~\\") => {
                expand_tilde_with_env(s, env_lookup)
            }
            _ => path.to_path_buf(),
        };
        if !expanded.is_file() {
            return Err(scrub_home_paths(&format!(
                "config file not found: {}",
                expanded.display()
            )));
        }
        return Ok(Some(expanded));
    }
    let local = cwd.join(PROJECT_CONFIG_FILENAME);
    if local.is_file() {
        return Ok(Some(local));
    }
    let user = expand_tilde_with_env(DEFAULT_USER_CONFIG_PATH, env_lookup);
    if user.is_file() {
        return Ok(Some(user));
    }
    Ok(None)
}

fn read_bounded_config(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|err| {
        scrub_home_paths(&format!("failed to stat config {}: {err}", path.display()))
    })?;
    if meta.len() > MAX_CONFIG_BYTES as u64 {
        return Err(scrub_home_paths(&format!(
            "config {} exceeds max size of {MAX_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    fs::read_to_string(path).map_err(|err| {
        scrub_home_paths(&format!("failed to read config {}: {err}", path.display()))
    })
}

/// Strictly parse `myelum.toml`, rejecting duplicate keys, duplicate sections,
/// unknown keys/sections, and invalid types.
pub fn parse_config_toml(input: &str) -> Result<MyelumConfig, String> {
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
    Ok(cfg)
}

fn parse_section_header(line: &str, line_no: usize) -> Result<Option<String>, String> {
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
        return Err(format!("line {line_no}: invalid section name {name:?}"));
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
        "visual.enabled" | "visual_enabled" => Ok("visual.enabled"),
        "default_budget_tokens" | "budget.default_tokens" => Ok("default_budget_tokens"),
        "preflight_timeout_ms" | "preflight.timeout_ms" => Ok("preflight_timeout_ms"),
        other => Err(format!("line {line_no}: unknown config key '{other}'")),
    }
}

fn apply_key_value(
    cfg: &mut MyelumConfig,
    canonical: &str,
    raw_val: &str,
    line_no: usize,
) -> Result<(), String> {
    match canonical {
        "offline" => cfg.offline = parse_toml_bool(raw_val, line_no)?,
        "reflex.enabled" => cfg.reflex_enabled = parse_toml_bool(raw_val, line_no)?,
        "visual.enabled" => cfg.visual_enabled = parse_toml_bool(raw_val, line_no)?,
        "default_budget_tokens" => {
            cfg.default_budget_tokens = parse_toml_usize(raw_val, line_no)?;
        }
        "preflight_timeout_ms" => {
            cfg.preflight_timeout_ms = parse_toml_u64(raw_val, line_no)?;
        }
        other => return Err(format!("line {line_no}: unknown config key '{other}'")),
    }
    Ok(())
}

fn parse_toml_bool(raw: &str, line_no: usize) -> Result<bool, String> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!(
            "line {line_no}: expected boolean 'true' or 'false', got {other:?}"
        )),
    }
}

fn parse_toml_u64(raw: &str, line_no: usize) -> Result<u64, String> {
    let cleaned = raw.replace('_', "");
    if cleaned.is_empty() || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "line {line_no}: expected unsigned integer, got {raw:?}"
        ));
    }
    cleaned
        .parse::<u64>()
        .map_err(|err| format!("line {line_no}: invalid integer {raw:?}: {err}"))
}

fn parse_toml_usize(raw: &str, line_no: usize) -> Result<usize, String> {
    let v = parse_toml_u64(raw, line_no)?;
    usize::try_from(v).map_err(|_| format!("line {line_no}: integer out of range: {raw:?}"))
}

fn strip_toml_comment(line: &str) -> &str {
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parses_table_and_dotted_myelum_toml() {
        let cfg = parse_config_toml(
            r#"
            # Workspace config
            offline = true
            default_budget_tokens = 4_000
            preflight_timeout_ms = 900

            [reflex]
            enabled = false

            [visual]
            enabled = true
            "#,
        )
        .expect("valid toml");
        assert!(cfg.offline);
        assert!(!cfg.reflex_enabled);
        assert!(cfg.visual_enabled);
        assert_eq!(cfg.default_budget_tokens, 4000);
        assert_eq!(cfg.preflight_timeout_ms, 900);

        let dotted = parse_config_toml(
            "reflex.enabled = false\nvisual.enabled = true\nbudget.default_tokens = 3000\n",
        )
        .expect("dotted valid");
        assert!(!dotted.reflex_enabled);
        assert!(dotted.visual_enabled);
        assert_eq!(dotted.default_budget_tokens, 3000);
    }

    #[test]
    fn rejects_duplicate_keys_sections_and_unknown_keys() {
        let dup_key = parse_config_toml("offline = true\noffline = false\n").unwrap_err();
        assert!(dup_key.contains("duplicate"), "{dup_key}");

        let dup_alias =
            parse_config_toml("reflex.enabled = true\n[reflex]\nenabled = false\n").unwrap_err();
        assert!(dup_alias.contains("duplicate"), "{dup_alias}");

        let dup_sec = parse_config_toml("[reflex]\nenabled = true\n[reflex]\n").unwrap_err();
        assert!(dup_sec.contains("duplicate section"), "{dup_sec}");

        let unknown = parse_config_toml("mystery_key = true\n").unwrap_err();
        assert!(unknown.contains("unknown config key"), "{unknown}");

        let bad_type = parse_config_toml("offline = \"yes\"\n").unwrap_err();
        assert!(bad_type.contains("expected boolean"), "{bad_type}");
    }

    #[test]
    fn loads_local_toml_and_applies_env_and_sentinel_overrides() {
        let tmp = TempDir::new().expect("tempdir");
        fs::create_dir_all(tmp.path().join(".git")).expect(".git");
        fs::write(
            tmp.path().join("myelum.toml"),
            "offline = false\nreflex.enabled = true\nvisual.enabled = true\n",
        )
        .expect("write config");

        let loaded = MyelumConfig::load_with_env(None, tmp.path(), |_| None).expect("load");
        assert!(!loaded.config.offline);
        assert!(loaded.config.reflex_enabled);
        assert!(loaded.config.visual_enabled);
        assert_eq!(loaded.source_path, Some(tmp.path().join("myelum.toml")));

        let env_offline = MyelumConfig::load_with_env(None, tmp.path(), |name| {
            (name == "MYELUM_OFFLINE").then(|| OsString::from("1"))
        })
        .expect("load offline env");
        assert!(env_offline.config.offline);

        fs::create_dir_all(tmp.path().join(".engram")).expect(".engram");
        fs::write(tmp.path().join(".engram/no-egress"), "").expect("sentinel");
        let sentinel = MyelumConfig::load_with_env(None, tmp.path(), |_| None).expect("sentinel");
        assert!(sentinel.config.offline);
        assert!(
            sentinel
                .offline_reasons
                .iter()
                .any(|r| r.contains("no-egress"))
        );
    }

    #[test]
    fn default_template_round_trips() {
        let parsed = parse_config_toml(&render_default_config_toml()).expect("round trip");
        assert_eq!(parsed, MyelumConfig::default());
    }

    #[cfg(unix)]
    #[test]
    fn load_detects_pwd_symlink_out_of_no_egress_repo() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let open = tmp.path().join("open");
        let protected = tmp.path().join("protected");
        fs::create_dir_all(open.join(".git")).expect("open .git");
        fs::create_dir_all(protected.join(".git")).expect("protected .git");
        fs::create_dir_all(protected.join(".engram")).expect("protected .engram");
        fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");

        let link_out = protected.join("link-out");
        symlink(&open, &link_out).expect("symlink out");

        let loaded = MyelumConfig::load_with_env(None, &open, |name| {
            (name == "PWD").then(|| link_out.as_os_str().to_os_string())
        })
        .expect("load with symlink-out PWD");
        assert!(loaded.config.offline);
        assert!(
            loaded
                .offline_reasons
                .iter()
                .any(|r| r.contains("no-egress")),
            "expected no-egress reason, got {:?}",
            loaded.offline_reasons
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_preserves_non_utf8_explicit_config_path() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let tmp = TempDir::new().expect("tempdir");
        fs::create_dir_all(tmp.path().join(".git")).expect(".git");
        let raw_name = OsStr::from_bytes(b"cfg-\xff.toml");
        let non_utf8_path = tmp.path().join(raw_name);
        fs::write(
            &non_utf8_path,
            "offline = true\ndefault_budget_tokens = 1800\n",
        )
        .expect("write non-utf8 config");

        let loaded =
            MyelumConfig::load_with_env(Some(&non_utf8_path), tmp.path(), |_| None).expect("load");
        assert!(loaded.config.offline);
        assert_eq!(loaded.config.default_budget_tokens, 1800);
        assert_eq!(loaded.source_path, Some(non_utf8_path));
    }
}
