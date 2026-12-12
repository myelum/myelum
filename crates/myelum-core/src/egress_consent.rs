//! User-level reflex consent persistence (`~/.config/myelum/reflex-consent.toml`).
//!
//! Stored separately from `~/.config/myelum/config.toml` and project `myelum.toml`
//! so `myelum` v2.0.x binaries never fail on unknown `[reflex]` keys.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config_toml::{parse_section_header, parse_toml_string, strip_toml_comment};
use crate::egress_policy::{ReflexMode, SavedReflexConsent};
use crate::redact::scrub_home_paths;

/// Default user-level consent file path (ignored by `myelum` v2.0.x).
pub const DEFAULT_CONSENT_PATH: &str = "~/.config/myelum/reflex-consent.toml";

/// Maximum bytes read from the reflex consent file (64 KiB).
const MAX_CONSENT_BYTES: usize = 64 * 1024;

static CONSENT_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn resolve_absolute_home_dir<F>(env_lookup: &F) -> Result<PathBuf, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    for var in ["HOME", "USERPROFILE"] {
        let Some(raw_os) = env_lookup(var) else {
            continue;
        };
        let Some(raw) = raw_os.to_str() else {
            return Err(format!(
                "unsafe user home directory: {var} is not valid UTF-8"
            ));
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let home = PathBuf::from(trimmed);
        if trimmed == "~"
            || trimmed.starts_with("~/")
            || trimmed.starts_with("~\\")
            || !home.is_absolute()
            || home.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(format!(
                "unsafe user home directory: {var} must be an absolute path without '~' or '..'"
            ));
        }
        return Ok(home);
    }
    Err(
        "cannot resolve absolute user config directory for reflex consent: HOME and USERPROFILE are unset"
            .to_owned(),
    )
}

fn validate_absolute_consent_path(path: &Path) -> Result<(), String> {
    if path
        .to_str()
        .is_some_and(|s| s == "~" || s.starts_with("~/") || s.starts_with("~\\"))
    {
        return Err(
            "refusing unexpanded '~' reflex consent path (user home directory unresolved)"
                .to_owned(),
        );
    }
    if !path.is_absolute() {
        return Err(
            "refusing relative reflex consent path (must resolve to an absolute user config directory)"
                .to_owned(),
        );
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(scrub_home_paths(&format!(
            "refusing reflex consent path with parent traversal: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Resolve `~/.config/myelum/reflex-consent.toml` using an injectable env lookup.
///
/// Fails closed if `HOME`/`USERPROFILE` is unset, relative, unexpanded (`~`), or contains `..`.
pub fn resolve_consent_path_with_env<F>(env_lookup: F) -> Result<PathBuf, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let home = resolve_absolute_home_dir(&env_lookup)?;
    let path = home
        .join(".config")
        .join("myelum")
        .join("reflex-consent.toml");
    validate_absolute_consent_path(&path)?;
    Ok(path)
}

/// Resolve `~/.config/myelum/reflex-consent.toml` from process environment.
pub fn resolve_consent_path() -> Result<PathBuf, String> {
    resolve_consent_path_with_env(|name| std::env::var_os(name))
}

/// Load `~/.config/myelum/reflex-consent.toml` using an injectable env lookup (fail closed).
pub fn load_reflex_consent_with_env<F>(env_lookup: F) -> SavedReflexConsent
where
    F: Fn(&str) -> Option<OsString>,
{
    match resolve_consent_path_with_env(env_lookup) {
        Ok(path) => load_reflex_consent_from_path(&path),
        Err(reason) => SavedReflexConsent {
            mode: ReflexMode::Off,
            present: false,
            trusted: false,
            path: PathBuf::from(DEFAULT_CONSENT_PATH),
            error: Some(scrub_home_paths(&reason)),
        },
    }
}

/// Load `~/.config/myelum/reflex-consent.toml` from process environment (fail closed).
#[must_use]
pub fn load_reflex_consent() -> SavedReflexConsent {
    load_reflex_consent_with_env(|name| std::env::var_os(name))
}

/// Load and strictly validate a reflex consent file from `path` (failing closed on relative paths,
/// symlinks, oversized files, non-UTF-8 bytes, duplicate keys, unknown keys, or invalid modes).
#[must_use]
pub fn load_reflex_consent_from_path(path: &Path) -> SavedReflexConsent {
    if let Err(reason) = validate_absolute_consent_path(path) {
        return SavedReflexConsent {
            mode: ReflexMode::Off,
            present: false,
            trusted: false,
            path: path.to_path_buf(),
            error: Some(scrub_home_paths(&reason)),
        };
    }
    let fail = |reason: String| SavedReflexConsent {
        mode: ReflexMode::Off,
        present: true,
        trusted: false,
        path: path.to_path_buf(),
        error: Some(scrub_home_paths(&reason)),
    };
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return SavedReflexConsent {
                mode: ReflexMode::Off,
                present: false,
                trusted: true,
                path: path.to_path_buf(),
                error: None,
            };
        }
        Err(err) => {
            return fail(format!(
                "failed to stat consent file {}: {err}",
                path.display()
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return fail(format!(
            "refusing to read non-regular or symlinked consent file {}",
            path.display()
        ));
    }
    let text = match read_bounded_consent_text(path) {
        Ok(t) => t,
        Err(reason) => return fail(reason),
    };
    match parse_reflex_consent_toml(&text) {
        Ok(mode) => SavedReflexConsent {
            mode,
            present: true,
            trusted: true,
            path: path.to_path_buf(),
            error: None,
        },
        Err(err) => fail(format!("invalid consent file {}: {err}", path.display())),
    }
}

fn read_bounded_consent_text(path: &Path) -> Result<String, String> {
    let file = fs::File::open(path)
        .map_err(|err| format!("failed to open consent file {}: {err}", path.display()))?;
    let mut buf = Vec::new();
    file.take((MAX_CONSENT_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read consent file {}: {err}", path.display()))?;
    if buf.len() > MAX_CONSENT_BYTES {
        return Err(format!(
            "consent file {} exceeds {MAX_CONSENT_BYTES} bytes",
            path.display()
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| format!("consent file {} is not valid UTF-8", path.display()))
}

/// Strictly parse `reflex-consent.toml`, accepting `mode = "off"|"local"|"remote"` at root or
/// inside `[reflex]`, rejecting duplicate keys, duplicate/unknown sections, and unknown keys.
pub fn parse_reflex_consent_toml(input: &str) -> Result<ReflexMode, String> {
    let mut section: Option<String> = None;
    let mut seen_sections = BTreeSet::new();
    let mut seen_mode = false;
    let mut mode = ReflexMode::Off;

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
            if header != "reflex" {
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
        let full_key = match section.as_deref() {
            Some(sec) => format!("{sec}.{key}"),
            None => key.to_owned(),
        };
        if !matches!(full_key.as_str(), "mode" | "reflex.mode") {
            return Err(format!("line {line_no}: unknown consent key '{full_key}'"));
        }
        if seen_mode {
            return Err(format!("line {line_no}: duplicate consent key 'mode'"));
        }
        let parsed_val = parse_toml_string("mode", val, line_no)?;
        mode = parsed_val
            .parse::<ReflexMode>()
            .map_err(|err| format!("line {line_no}: {err}"))?;
        seen_mode = true;
    }
    if !seen_mode {
        return Err(
            "missing required key 'mode' (expected \"off\", \"local\", or \"remote\")".to_owned(),
        );
    }
    Ok(mode)
}

/// Atomically persist explicit reflex consent into `path` (mode `0600` on Unix), refusing
/// relative paths and existing symlinks and never touching `config.toml` or project `myelum.toml`.
pub fn save_reflex_consent(path: &Path, mode: ReflexMode) -> Result<(), String> {
    validate_absolute_consent_path(path)?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(scrub_home_paths(&format!(
            "refusing to overwrite non-regular or symlinked consent file {}",
            path.display()
        )));
    }
    let parent = path.parent().ok_or_else(|| {
        scrub_home_paths(&format!(
            "invalid consent file path without parent: {}",
            path.display()
        ))
    })?;
    fs::create_dir_all(parent).map_err(|err| {
        scrub_home_paths(&format!(
            "failed to create consent dir {}: {err}",
            parent.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    let payload = format!(
        "# Explicit System-1 reflex egress consent for myelum v2.1+.\n\
         # Stored separately from config.toml to preserve compatibility with myelum v2.0.x.\n\
         # Valid values: \"off\", \"local\" (127.0.0.1 only), \"remote\".\n\
         mode = \"{}\"\n",
        mode.as_str()
    );
    let tmp_path = unique_consent_temp_path(parent);
    if let Err(err) = write_temp_consent_0600(&tmp_path, payload.as_bytes()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(scrub_home_paths(&format!(
            "failed to replace consent file {}: {err}",
            path.display()
        )));
    }
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Revoke saved reflex consent by removing `path` if it is a regular file (refuses relative paths and symlinks).
pub fn revoke_reflex_consent(path: &Path) -> Result<bool, String> {
    validate_absolute_consent_path(path)?;
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(scrub_home_paths(&format!(
                "failed to stat consent file {}: {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(scrub_home_paths(&format!(
            "refusing to remove non-regular or symlinked consent file {}",
            path.display()
        )));
    }
    fs::remove_file(path).map_err(|err| {
        scrub_home_paths(&format!(
            "failed to remove consent file {}: {err}",
            path.display()
        ))
    })?;
    Ok(true)
}

fn unique_consent_temp_path(parent: &Path) -> PathBuf {
    let pid = std::process::id();
    let seq = CONSENT_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    parent.join(format!(".reflex-consent.toml.tmp.{pid}.{nanos}.{seq}"))
}

fn write_temp_consent_0600(tmp_path: &Path, data: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(tmp_path).map_err(|err| {
        scrub_home_paths(&format!(
            "failed to create temp consent file {}: {err}",
            tmp_path.display()
        ))
    })?;
    file.write_all(data).map_err(|err| {
        scrub_home_paths(&format!(
            "failed to write temp consent file {}: {err}",
            tmp_path.display()
        ))
    })?;
    file.sync_all().map_err(|err| {
        scrub_home_paths(&format!(
            "failed to fsync temp consent file {}: {err}",
            tmp_path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| {
                scrub_home_paths(&format!(
                    "failed to chmod 0600 consent file {}: {err}",
                    tmp_path.display()
                ))
            })?;
    }
    Ok(())
}
