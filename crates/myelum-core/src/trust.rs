//! SHA-256 trust pinning for project-local `myelum.toml` files.
//!
//! Stores pinned canonical paths and SHA-256 digests in
//! `~/.local/share/myelum/trusted-configs.json` (mode `0600` on Unix, atomic
//! same-directory temp + fsync + rename + dir fsync).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::config::MyelumConfig;
use crate::config_discover::read_bounded_config_bytes;
use crate::config_toml::parse_config_toml_with_keys;
use crate::egress_fs::{normalize_lexical, resolve_fs_aware};
use crate::redact::{expand_tilde_with_env, scrub_home_paths};
use crate::sha256::sha256_hex;
use crate::trust_json::{parse_trust_store_json, serialize_trust_store_json};

/// Default trust store location pinning trusted project-local `myelum.toml` hashes.
pub const DEFAULT_TRUST_STORE_PATH: &str = "~/.local/share/myelum/trusted-configs.json";

/// Project-local `myelum.toml` keys that require explicit trust pinning (or user/explicit config).
///
/// Note: `visual.enabled` only requires trust pinning when set to `true` (`enabled = false` is safe).
pub const SENSITIVE_PROJECT_KEYS: [&str; 5] = [
    "reflex.provider",
    "reflex.base_url",
    "reflex.allow_custom_base_url",
    "reflex.api_key_env",
    "visual.enabled",
];

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

const MAX_TRUST_STORE_BYTES: usize = 1024 * 1024;

/// Trust verification outcome for a project-local `myelum.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    Trusted,
    Untrusted,
    Modified,
    NotPresent,
}

/// Detailed verification report for a project-local config file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustCheckResult {
    pub state: TrustState,
    pub canonical_path: PathBuf,
    pub actual_sha256: String,
    pub pinned_sha256: Option<String>,
}

/// Result of pinning a project-local `myelum.toml` via `myelum trust`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustPinResult {
    pub canonical_path: PathBuf,
    pub sha256: String,
    pub sensitive_fields: Vec<String>,
}

/// Resolve `~/.local/share/myelum/trusted-configs.json` using an injectable env lookup.
pub fn resolve_trust_store_path_with_env<F>(env_lookup: F) -> PathBuf
where
    F: Fn(&str) -> Option<OsString>,
{
    let str_env = |name: &str| env_lookup(name).and_then(|v| v.to_str().map(str::to_owned));
    expand_tilde_with_env(DEFAULT_TRUST_STORE_PATH, str_env)
}

/// Resolve `~/.local/share/myelum/trusted-configs.json` from process environment.
#[must_use]
pub fn resolve_trust_store_path() -> PathBuf {
    resolve_trust_store_path_with_env(|name| std::env::var_os(name))
}

/// Verify raw bytes of `config_path` against the pinned hash in `store_path`.
pub fn verify_config_bytes(
    config_path: &Path,
    raw_bytes: &[u8],
    store_path: &Path,
) -> Result<TrustCheckResult, String> {
    let canonical = fs::canonicalize(config_path).map_err(|err| {
        scrub_home_paths(&format!(
            "failed to canonicalize config {}: {err}",
            config_path.display()
        ))
    })?;
    let key = path_to_store_key(&canonical)?;
    let actual_sha256 = sha256_hex(raw_bytes);
    let entries = load_trust_store(store_path)?;
    let pinned = entries.get(&key).cloned();
    let state = match pinned.as_deref() {
        Some(expected) if constant_time_eq(expected.as_bytes(), actual_sha256.as_bytes()) => {
            TrustState::Trusted
        }
        Some(_) => TrustState::Modified,
        None => TrustState::Untrusted,
    };
    Ok(TrustCheckResult {
        state,
        canonical_path: canonical,
        actual_sha256,
        pinned_sha256: pinned,
    })
}

/// Validate and pin `config_path`'s SHA-256 hash into `store_path` atomically (mode `0600`).
pub fn pin_trusted_config(config_path: &Path, store_path: &Path) -> Result<TrustPinResult, String> {
    let canonical = fs::canonicalize(config_path).map_err(|err| {
        scrub_home_paths(&format!(
            "config file not found or unreadable {}: {err}",
            config_path.display()
        ))
    })?;
    let raw_bytes = read_bounded_config_bytes(&canonical)?;
    let raw_text = String::from_utf8(raw_bytes.clone()).map_err(|_| {
        scrub_home_paths(&format!(
            "config {} is not valid UTF-8",
            canonical.display()
        ))
    })?;
    let parsed = parse_config_toml_with_keys(&raw_text).map_err(|err| {
        scrub_home_paths(&format!(
            "refusing to trust invalid config {}: {err}",
            canonical.display()
        ))
    })?;
    let sensitive_fields = collect_sensitive_fields(&parsed.config, &parsed.present_keys);
    let key = path_to_store_key(&canonical)?;
    let digest = sha256_hex(&raw_bytes);

    let mut entries = load_trust_store(store_path)?;
    entries.insert(key, digest.clone());
    save_trust_store_atomic(store_path, &entries)?;

    Ok(TrustPinResult {
        canonical_path: canonical,
        sha256: digest,
        sensitive_fields,
    })
}

/// Revoke trust for `config_path` in `store_path` atomically. Returns `true` if an entry existed.
pub fn revoke_trusted_config(
    config_path: &Path,
    store_path: &Path,
) -> Result<(PathBuf, bool), String> {
    let (resolved, lexical_fallback) = match fs::canonicalize(config_path) {
        Ok(canon) => (canon, None),
        Err(_) => {
            let abs = if config_path.is_absolute() {
                config_path.to_path_buf()
            } else {
                std::env::current_dir()
                    .map_err(|err| format!("failed to read cwd: {err}"))?
                    .join(config_path)
            };
            let lexical = normalize_lexical(&abs);
            let mut hops = 0usize;
            let mut visited = Vec::new();
            match resolve_fs_aware(&abs, 40, &mut hops, &mut visited) {
                Ok(fs_resolved) if fs_resolved != lexical => (fs_resolved, Some(lexical)),
                _ => (lexical, None),
            }
        }
    };
    let key = path_to_store_key(&resolved)?;
    let mut entries = load_trust_store(store_path)?;
    let mut matched_path = resolved;
    let mut existed = entries.remove(&key).is_some();
    if !existed && let Some(fallback) = lexical_fallback {
        let fb_key = path_to_store_key(&fallback)?;
        if entries.remove(&fb_key).is_some() {
            existed = true;
            matched_path = fallback;
        }
    }
    if existed {
        save_trust_store_atomic(store_path, &entries)?;
    }
    Ok((matched_path, existed))
}

/// Inspect trust status and sensitive keys for `config_path` without modifying `store_path`.
pub fn inspect_trusted_config(
    config_path: &Path,
    store_path: &Path,
) -> Result<(TrustCheckResult, Vec<String>), String> {
    let raw_bytes = read_bounded_config_bytes(config_path)?;
    let raw_text = String::from_utf8(raw_bytes.clone()).map_err(|_| {
        scrub_home_paths(&format!(
            "config {} is not valid UTF-8",
            config_path.display()
        ))
    })?;
    let parsed = parse_config_toml_with_keys(&raw_text).map_err(|err| {
        scrub_home_paths(&format!("failed to parse {}: {err}", config_path.display()))
    })?;
    let check = verify_config_bytes(config_path, &raw_bytes, store_path)?;
    Ok((
        check,
        collect_sensitive_fields(&parsed.config, &parsed.present_keys),
    ))
}

/// Return any sensitive project-local keys present in `present_keys`, in deterministic order.
#[must_use]
pub fn collect_sensitive_keys(present_keys: &BTreeSet<&'static str>) -> Vec<String> {
    SENSITIVE_PROJECT_KEYS
        .iter()
        .filter(|k| present_keys.contains(**k))
        .map(|k| (*k).to_owned())
        .collect()
}

/// Return trust-gated project-local fields taking value semantics into account
/// (`visual.enabled` is sensitive only when `true`).
#[must_use]
pub fn collect_sensitive_fields(
    config: &MyelumConfig,
    present_keys: &BTreeSet<&'static str>,
) -> Vec<String> {
    SENSITIVE_PROJECT_KEYS
        .iter()
        .filter(|&&k| {
            if !present_keys.contains(k) {
                return false;
            }
            if k == "visual.enabled" {
                return config.visual_enabled;
            }
            true
        })
        .map(|k| (*k).to_owned())
        .collect()
}

fn path_to_store_key(path: &Path) -> Result<String, String> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        scrub_home_paths(&format!(
            "trust store requires valid UTF-8 config path: {}",
            path.display()
        ))
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn load_trust_store(store_path: &Path) -> Result<BTreeMap<String, String>, String> {
    let meta = match fs::symlink_metadata(store_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => {
            return Err(scrub_home_paths(&format!(
                "failed to stat trust store {}: {err}",
                store_path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(scrub_home_paths(&format!(
            "refusing to read non-regular trust store {}",
            store_path.display()
        )));
    }
    if meta.len() > MAX_TRUST_STORE_BYTES as u64 {
        return Err(scrub_home_paths(&format!(
            "trust store {} exceeds {MAX_TRUST_STORE_BYTES} bytes",
            store_path.display()
        )));
    }
    let file = fs::File::open(store_path).map_err(|err| {
        scrub_home_paths(&format!(
            "failed to open trust store {}: {err}",
            store_path.display()
        ))
    })?;
    let mut buf = Vec::new();
    file.take((MAX_TRUST_STORE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|err| {
            scrub_home_paths(&format!(
                "failed to read trust store {}: {err}",
                store_path.display()
            ))
        })?;
    if buf.len() > MAX_TRUST_STORE_BYTES {
        return Err(scrub_home_paths(&format!(
            "trust store {} exceeds {MAX_TRUST_STORE_BYTES} bytes",
            store_path.display()
        )));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        scrub_home_paths(&format!(
            "trust store {} is not valid UTF-8",
            store_path.display()
        ))
    })?;
    parse_trust_store_json(&text).map_err(|err| {
        scrub_home_paths(&format!(
            "corrupt trust store {}: {err}",
            store_path.display()
        ))
    })
}

fn save_trust_store_atomic(
    store_path: &Path,
    entries: &BTreeMap<String, String>,
) -> Result<(), String> {
    let parent = store_path.parent().ok_or_else(|| {
        scrub_home_paths(&format!(
            "invalid trust store path without parent: {}",
            store_path.display()
        ))
    })?;
    fs::create_dir_all(parent).map_err(|err| {
        scrub_home_paths(&format!(
            "failed to create trust store dir {}: {err}",
            parent.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    let payload = serialize_trust_store_json(entries);
    let tmp_path = unique_temp_path(parent);
    if let Err(err) = write_temp_file_0600(&tmp_path, payload.as_bytes()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, store_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(scrub_home_paths(&format!(
            "failed to atomically replace trust store {}: {err}",
            store_path.display()
        )));
    }
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn unique_temp_path(parent: &Path) -> PathBuf {
    let pid = std::process::id();
    let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    parent.join(format!(".trusted-configs.json.tmp.{pid}.{nanos}.{seq}"))
}

fn write_temp_file_0600(tmp_path: &Path, data: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(tmp_path).map_err(|err| {
        scrub_home_paths(&format!(
            "failed to create temp trust store {}: {err}",
            tmp_path.display()
        ))
    })?;
    file.write_all(data).map_err(|err| {
        scrub_home_paths(&format!(
            "failed to write temp trust store {}: {err}",
            tmp_path.display()
        ))
    })?;
    file.sync_all().map_err(|err| {
        scrub_home_paths(&format!(
            "failed to fsync temp trust store {}: {err}",
            tmp_path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| {
                scrub_home_paths(&format!(
                    "failed to chmod 0600 trust store {}: {err}",
                    tmp_path.display()
                ))
            })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn pins_verifies_detects_modification_and_revokes_atomically() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = tmp.path().join("myelum.toml");
        let store = tmp.path().join("share/myelum/trusted-configs.json");
        fs::write(
            &cfg,
            "[reflex]\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:11434/v1\"\n",
        )
        .expect("write cfg");

        let before = inspect_trusted_config(&cfg, &store).expect("inspect before");
        assert_eq!(before.0.state, TrustState::Untrusted);
        assert_eq!(
            before.1,
            vec!["reflex.provider".to_owned(), "reflex.base_url".to_owned()]
        );

        let pinned = pin_trusted_config(&cfg, &store).expect("pin");
        assert_eq!(
            pinned.sensitive_fields,
            vec!["reflex.provider".to_owned(), "reflex.base_url".to_owned()]
        );
        assert_eq!(pinned.sha256.len(), 64);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&store).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "trust store must be mode 0600");
        }

        let after = inspect_trusted_config(&cfg, &store).expect("inspect after");
        assert_eq!(after.0.state, TrustState::Trusted);
        assert_eq!(
            after.0.pinned_sha256.as_deref(),
            Some(pinned.sha256.as_str())
        );

        fs::write(
            &cfg,
            "[reflex]\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:11435/v1\"\n",
        )
        .expect("tamper cfg");
        let modified = inspect_trusted_config(&cfg, &store).expect("inspect modified");
        assert_eq!(modified.0.state, TrustState::Modified);

        let (_, existed) = revoke_trusted_config(&cfg, &store).expect("revoke");
        assert!(existed);
        let revoked = inspect_trusted_config(&cfg, &store).expect("inspect revoked");
        assert_eq!(revoked.0.state, TrustState::Untrusted);
    }

    #[test]
    fn rejects_corrupt_or_duplicate_trust_store_json() {
        for bad in [
            "{}",
            r#"{"version":2,"trusted":{}}"#,
            r#"{"version":1,"trusted":{"/a":"not-hex"}}"#,
            r#"{"version":1,"trusted":{"/a":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","/a":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}"#,
            r#"{"version":1,"trusted":{},"extra":1}"#,
            r#"{"version":1,"trusted":{}} trailing"#,
        ] {
            assert!(
                parse_trust_store_json(bad).is_err(),
                "must reject corrupt trust store JSON: {bad}"
            );
        }
    }
}
