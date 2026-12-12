//! Explicit egress consent policy and permit resolution.
//!
//! Governs whether System-1 reflex network calls (and ambient credential reads)
//! are permitted:
//! - Default off (`ReflexMode::Off` -> `EgressPermit::Denied`)
//! - Explicit local loopback (`ReflexMode::Local` -> `EgressPermit::Loopback`, literal `127.0.0.1` only)
//! - Explicit remote (`ReflexMode::Remote` -> `EgressPermit::Remote`)
//!
//! Hard blocks (offline build, `--offline`, `--no-reflex`, `MYELUM_OFFLINE=1`,
//! `DECIDE_OFFLINE=1`, `ENGRAM_RERANK_OFFLINE=1`, `.engram/no-egress`,
//! `.myelum/no-egress`, `offline = true`, `reflex.enabled = false`) always win.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::config_url::parse_http_url;
pub use crate::egress_consent::{
    DEFAULT_CONSENT_PATH, load_reflex_consent, load_reflex_consent_from_path,
    load_reflex_consent_with_env, parse_reflex_consent_toml, resolve_consent_path,
    resolve_consent_path_with_env, revoke_reflex_consent, save_reflex_consent,
};
use crate::redact::sanitize_url_for_display;

/// Environment variable indicating invocation from an automated hook (disables implicit command consent).
pub const MYELUM_HOOK_CONTEXT_ENV: &str = "MYELUM_HOOK_CONTEXT";

/// Return `true` when `MYELUM_HOOK_CONTEXT` is truthy (or non-UTF-8, failing closed).
#[must_use]
pub fn is_hook_context_env() -> bool {
    is_hook_context_env_with(|name| std::env::var_os(name))
}

/// Injectable variant of `is_hook_context_env` for deterministic testing.
#[must_use]
pub fn is_hook_context_env_with<F>(env_lookup: F) -> bool
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    let Some(raw_os) = env_lookup(MYELUM_HOOK_CONTEXT_ENV) else {
        return false;
    };
    let Some(raw) = raw_os.to_str() else {
        return true;
    };
    crate::egress::is_truthy_flag(raw)
}

/// Explicit authorization level for System-1 reflex network calls.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReflexMode {
    /// Default off: zero outbound dials and zero ambient credential loading.
    #[default]
    Off,
    /// Explicit local loopback opt-in: permits literal IPv4 `127.0.0.1` only.
    Local,
    /// Explicit remote opt-in: permits configured remote provider endpoints.
    Remote,
}

impl ReflexMode {
    /// Canonical lowercase wire/CLI representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Local => "local",
            Self::Remote => "remote",
        }
    }
}

impl fmt::Display for ReflexMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReflexMode {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "local" => Ok(Self::Local),
            "remote" => Ok(Self::Remote),
            other => Err(format!(
                "invalid reflex mode '{other}'; expected 'off', 'local', or 'remote'"
            )),
        }
    }
}

/// Final resolved egress authorization checked before key loading and HTTP dial.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressPermit {
    /// All network dials and ambient credential reads are denied.
    #[default]
    Denied,
    /// Only literal IPv4 loopback (`127.0.0.1`) endpoints are permitted.
    Loopback,
    /// Validated remote and loopback endpoints are permitted.
    Remote,
}

impl EgressPermit {
    /// Return `true` when this permit authorizes at least loopback traffic.
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        !matches!(self, Self::Denied)
    }

    /// Canonical snake_case label for diagnostics and JSON payloads.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::Loopback => "loopback",
            Self::Remote => "remote",
        }
    }

    /// Monotonically intersect two permits (can only tighten, never escalate).
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        match (self, other) {
            (Self::Remote, Self::Remote) => Self::Remote,
            (Self::Remote | Self::Loopback, Self::Loopback) | (Self::Loopback, Self::Remote) => {
                Self::Loopback
            }
            _ => Self::Denied,
        }
    }

    /// Validate that `url` is permitted by this resolved `EgressPermit`.
    ///
    /// - `Denied`: always fails closed.
    /// - `Loopback`: requires a structurally valid `http://` or `https://` URL whose
    ///   host is literal IPv4 `127.0.0.1` ONLY (rejects `localhost`, `[::1]`, remote hosts).
    /// - `Remote`: validates URL structure; provider host allowlists still apply downstream.
    pub fn allows_url(self, url: &str) -> Result<(), String> {
        match self {
            Self::Denied => Err("egress denied: explicit reflex consent is required \
                 (run `myelum consent set local|remote` or pass `--reflex=local|remote`)"
                .to_owned()),
            Self::Loopback => {
                let parsed = parse_http_url(url)?;
                if parsed.is_literal_ipv4_loopback() {
                    Ok(())
                } else {
                    let safe = sanitize_url_for_display(url);
                    Err(format!(
                        "egress denied under local consent: endpoint {safe:?} is not literal \
                         IPv4 127.0.0.1 (pass `--reflex=remote` or run `myelum consent set remote` \
                         for non-loopback endpoints)"
                    ))
                }
            }
            Self::Remote => {
                let _ = parse_http_url(url)?;
                Ok(())
            }
        }
    }
}

/// Provenance of the active reflex consent mode.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentSource {
    #[default]
    DefaultOff,
    SavedConsentFile,
    CliFlag,
    ExplicitCommand,
    ConsentFileError,
}

impl ConsentSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DefaultOff => "default_off",
            Self::SavedConsentFile => "saved_consent_file",
            Self::CliFlag => "cli_flag",
            Self::ExplicitCommand => "explicit_command",
            Self::ConsentFileError => "consent_file_error",
        }
    }
}

/// Inputs governing the resolved `EgressPermit` for one invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressPolicy {
    pub compiled: bool,
    pub enabled: bool,
    pub mode: ReflexMode,
    pub offline: bool,
    pub sentinel_blocked: bool,
    pub trusted_consent: bool,
}

impl EgressPolicy {
    /// Resolve the final `EgressPermit` with strict fail-closed precedence.
    #[must_use]
    pub const fn permit(&self) -> EgressPermit {
        if !self.compiled
            || !self.enabled
            || self.offline
            || self.sentinel_blocked
            || !self.trusted_consent
        {
            return EgressPermit::Denied;
        }

        match self.mode {
            ReflexMode::Off => EgressPermit::Denied,
            ReflexMode::Local => EgressPermit::Loopback,
            ReflexMode::Remote => EgressPermit::Remote,
        }
    }

    /// Return a deterministic human-readable explanation when `permit()` is `Denied`.
    #[must_use]
    pub const fn denial_reason(&self) -> Option<&'static str> {
        if !self.compiled {
            return Some("reflex feature is not compiled in this offline build");
        }
        if self.offline {
            return Some(
                "offline mode active (--offline, offline env flag, or config offline=true)",
            );
        }
        if self.sentinel_blocked {
            return Some("zero-egress sentinel (.engram/no-egress or .myelum/no-egress) is active");
        }
        if !self.enabled {
            return Some(
                "reflex is disabled (--no-reflex, MYELUM_NO_REFLEX, or reflex.enabled = false)",
            );
        }
        if !self.trusted_consent {
            return Some("saved reflex consent file is invalid, symlinked, or unreadable");
        }
        if matches!(self.mode, ReflexMode::Off) {
            return Some(
                "explicit reflex consent is off (default); run `myelum consent set local|remote` \
                 or pass `--reflex=local|remote`",
            );
        }
        None
    }
}

/// Loaded state of `~/.config/myelum/reflex-consent.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SavedReflexConsent {
    pub mode: ReflexMode,
    pub present: bool,
    pub trusted: bool,
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Default for SavedReflexConsent {
    fn default() -> Self {
        Self {
            mode: ReflexMode::Off,
            present: false,
            trusted: true,
            path: PathBuf::from(DEFAULT_CONSENT_PATH),
            error: None,
        }
    }
}

/// Full resolved egress authorization decision with provenance and optional denial reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedEgress {
    pub permit: EgressPermit,
    pub mode: ReflexMode,
    pub source: ConsentSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denial_reason: Option<String>,
}

/// Inputs for resolving an invocation's `ResolvedEgress` from saved consent, CLI flags,
/// explicit command intent, and hard offline/sentinel gates.
#[derive(Debug, Clone, Copy)]
pub struct EgressResolveInput<'a> {
    pub compiled: bool,
    pub enabled: bool,
    pub offline: bool,
    pub sentinel_blocked: bool,
    pub cli_mode: Option<ReflexMode>,
    pub explicit_command_consent: bool,
    pub saved: &'a SavedReflexConsent,
}

/// Resolve the effective `EgressPermit`, mode, source, and denial reason using the canonical
/// precedence ladder:
/// 1. Compiled offline build
/// 2. Offline env / config / CLI `--offline`
/// 3. Active `.engram/no-egress` or `.myelum/no-egress` sentinel (or indeterminate error)
/// 4. `--no-reflex`, `MYELUM_NO_REFLEX`, or `reflex.enabled = false`
/// 5. Explicit `--reflex=off|local|remote` flag
/// 6. Explicit per-invocation `decide` / `myelum reflex` command consent
/// 7. Trusted user saved consent file (`~/.config/myelum/reflex-consent.toml`)
/// 8. Default off
#[must_use]
pub fn resolve_egress_policy(input: &EgressResolveInput<'_>) -> ResolvedEgress {
    let (mode, trusted_consent, source) = if let Some(cli_mode) = input.cli_mode {
        (cli_mode, true, ConsentSource::CliFlag)
    } else if input.explicit_command_consent {
        (ReflexMode::Remote, true, ConsentSource::ExplicitCommand)
    } else if !input.saved.trusted {
        (ReflexMode::Off, false, ConsentSource::ConsentFileError)
    } else if input.saved.present {
        (input.saved.mode, true, ConsentSource::SavedConsentFile)
    } else {
        (ReflexMode::Off, true, ConsentSource::DefaultOff)
    };

    let policy = EgressPolicy {
        compiled: input.compiled,
        enabled: input.enabled,
        mode,
        offline: input.offline,
        sentinel_blocked: input.sentinel_blocked,
        trusted_consent,
    };
    let permit = policy.permit();
    let denial_reason = policy.denial_reason().map(|base| {
        if matches!(source, ConsentSource::ConsentFileError)
            && !permit.is_allowed()
            && let Some(ref err) = input.saved.error
        {
            format!("{base}: {err}")
        } else {
            base.to_owned()
        }
    });
    ResolvedEgress {
        permit,
        mode,
        source,
        denial_reason,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use tempfile::TempDir;

    #[test]
    fn egress_policy_enforces_strict_precedence_and_default_off() {
        let default_policy = EgressPolicy {
            compiled: true,
            enabled: true,
            mode: ReflexMode::default(),
            offline: false,
            sentinel_blocked: false,
            trusted_consent: true,
        };
        assert_eq!(default_policy.permit(), EgressPermit::Denied);
        assert!(default_policy.denial_reason().is_some());

        let local = EgressPolicy {
            mode: ReflexMode::Local,
            ..default_policy
        };
        assert_eq!(local.permit(), EgressPermit::Loopback);
        assert!(local.denial_reason().is_none());

        let remote = EgressPolicy {
            mode: ReflexMode::Remote,
            ..default_policy
        };
        assert_eq!(remote.permit(), EgressPermit::Remote);

        assert_eq!(
            EgressPolicy {
                compiled: false,
                ..remote
            }
            .permit(),
            EgressPermit::Denied
        );
        assert_eq!(
            EgressPolicy {
                enabled: false,
                ..remote
            }
            .permit(),
            EgressPermit::Denied
        );
        assert_eq!(
            EgressPolicy {
                offline: true,
                ..remote
            }
            .permit(),
            EgressPermit::Denied
        );
        assert_eq!(
            EgressPolicy {
                sentinel_blocked: true,
                ..remote
            }
            .permit(),
            EgressPermit::Denied
        );
        assert_eq!(
            EgressPolicy {
                trusted_consent: false,
                ..remote
            }
            .permit(),
            EgressPermit::Denied
        );
    }

    #[test]
    fn loopback_permit_allows_literal_ipv4_127_0_0_1_only() {
        assert!(
            EgressPermit::Loopback
                .allows_url("http://127.0.0.1:7341/v1")
                .is_ok()
        );
        assert!(
            EgressPermit::Loopback
                .allows_url("https://127.0.0.1:8443/v1")
                .is_ok()
        );

        for denied in [
            "http://localhost:7341/v1",
            "http://[::1]:7341/v1",
            "http://127.0.0.2:7341/v1",
            "http://0.0.0.0:7341/v1",
            "https://openrouter.ai/api/alpha/decisions",
            "https://api.openai.com/v1/chat/completions",
            "http://127.0.0.1.evil.example/v1",
            "http://user:pw@127.0.0.1:7341/v1",
        ] {
            assert!(
                EgressPermit::Loopback.allows_url(denied).is_err(),
                "Loopback permit MUST reject {denied}"
            );
        }

        assert!(
            EgressPermit::Denied
                .allows_url("http://127.0.0.1:7341/v1")
                .is_err()
        );
        assert!(
            EgressPermit::Remote
                .allows_url("https://openrouter.ai/api/alpha/decisions")
                .is_ok()
        );
    }

    #[test]
    fn consent_file_round_trips_atomically_and_fails_closed_on_corrupt_or_symlink() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join(".config/myelum/reflex-consent.toml");

        let missing = load_reflex_consent_from_path(&path);
        assert_eq!(missing.mode, ReflexMode::Off);
        assert!(!missing.present);
        assert!(missing.trusted);

        save_reflex_consent(&path, ReflexMode::Local).expect("save local");
        let loaded = load_reflex_consent_from_path(&path);
        assert_eq!(loaded.mode, ReflexMode::Local);
        assert!(loaded.present);
        assert!(loaded.trusted);
        assert!(loaded.error.is_none());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "consent file must be 0600");
        }

        fs::write(&path, "mode = \"remote\"\nunknown_key = true\n").expect("write corrupt");
        let corrupt = load_reflex_consent_from_path(&path);
        assert_eq!(corrupt.mode, ReflexMode::Off);
        assert!(corrupt.present);
        assert!(!corrupt.trusted);
        assert!(corrupt.error.is_some());

        assert!(revoke_reflex_consent(&path).expect("revoke"));
        assert!(!revoke_reflex_consent(&path).expect("revoke missing"));

        #[cfg(unix)]
        {
            let target = tmp.path().join("target.toml");
            fs::write(&target, "mode = \"remote\"\n").expect("write target");
            std::os::unix::fs::symlink(&target, &path).expect("symlink");
            let sym = load_reflex_consent_from_path(&path);
            assert!(!sym.trusted);
            assert_eq!(sym.mode, ReflexMode::Off);
            assert!(save_reflex_consent(&path, ReflexMode::Local).is_err());
            assert!(revoke_reflex_consent(&path).is_err());
        }
    }

    #[test]
    fn resolve_egress_policy_honors_explicit_command_and_hard_blocks() {
        let unsaved = SavedReflexConsent::default();

        let bg = resolve_egress_policy(&EgressResolveInput {
            compiled: true,
            enabled: true,
            offline: false,
            sentinel_blocked: false,
            cli_mode: None,
            explicit_command_consent: false,
            saved: &unsaved,
        });
        assert_eq!(bg.permit, EgressPermit::Denied);
        assert_eq!(bg.source, ConsentSource::DefaultOff);

        let decide_ok = resolve_egress_policy(&EgressResolveInput {
            compiled: true,
            enabled: true,
            offline: false,
            sentinel_blocked: false,
            cli_mode: None,
            explicit_command_consent: true,
            saved: &unsaved,
        });
        assert_eq!(decide_ok.permit, EgressPermit::Remote);
        assert_eq!(decide_ok.source, ConsentSource::ExplicitCommand);

        let decide_blocked = resolve_egress_policy(&EgressResolveInput {
            compiled: true,
            enabled: true,
            offline: false,
            sentinel_blocked: true,
            cli_mode: None,
            explicit_command_consent: true,
            saved: &unsaved,
        });
        assert_eq!(decide_blocked.permit, EgressPermit::Denied);

        let decide_local = resolve_egress_policy(&EgressResolveInput {
            compiled: true,
            enabled: true,
            offline: false,
            sentinel_blocked: false,
            cli_mode: Some(ReflexMode::Local),
            explicit_command_consent: true,
            saved: &unsaved,
        });
        assert_eq!(decide_local.permit, EgressPermit::Loopback);
        assert_eq!(decide_local.source, ConsentSource::CliFlag);
    }

    #[test]
    fn unresolved_or_relative_home_fails_closed_without_reading_relative_consent() {
        use std::ffi::OsString;

        // Unset HOME, USERPROFILE, and XDG_CONFIG_HOME must fail closed and never resolve relative.
        assert!(resolve_consent_path_with_env(|_| None).is_err());
        let unset_saved = load_reflex_consent_with_env(|_| None);
        assert_eq!(unset_saved.mode, ReflexMode::Off);
        assert!(!unset_saved.present);
        assert!(!unset_saved.trusted);
        assert!(unset_saved.error.is_some());

        let resolved = resolve_egress_policy(&EgressResolveInput {
            compiled: true,
            enabled: true,
            offline: false,
            sentinel_blocked: false,
            cli_mode: None,
            explicit_command_consent: false,
            saved: &unset_saved,
        });
        assert_eq!(resolved.permit, EgressPermit::Denied);
        assert_eq!(resolved.source, ConsentSource::ConsentFileError);
        assert!(resolved.denial_reason.is_some());

        // Relative, tilde, or parent-traversal HOME values must also fail closed.
        for bad_home in [".", "relative/home", "~", "~/nested", "/tmp/../escape"] {
            let env = |name: &str| (name == "HOME").then(|| OsString::from(bad_home));
            assert!(
                resolve_consent_path_with_env(env).is_err(),
                "bad HOME={bad_home:?} must fail closed"
            );
            let saved = load_reflex_consent_with_env(env);
            assert_eq!(saved.mode, ReflexMode::Off);
            assert!(!saved.trusted);
            assert!(saved.error.is_some());
        }

        // Direct relative or unexpanded-tilde paths are refused for load/save/revoke.
        for bad_path in [
            std::path::Path::new("~/.config/myelum/reflex-consent.toml"),
            std::path::Path::new(".config/myelum/reflex-consent.toml"),
            std::path::Path::new("reflex-consent.toml"),
            std::path::Path::new("/tmp/../reflex-consent.toml"),
        ] {
            let loaded = load_reflex_consent_from_path(bad_path);
            assert_eq!(loaded.mode, ReflexMode::Off);
            assert!(!loaded.trusted);
            assert!(!loaded.present);
            assert!(loaded.error.is_some());
            assert!(save_reflex_consent(bad_path, ReflexMode::Remote).is_err());
            assert!(revoke_reflex_consent(bad_path).is_err());
        }
    }
}
