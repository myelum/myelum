//! Top-level and subcommand argument scanning helpers for `myelum` and compat entrypoints.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use myelum_core::ReflexMode;

#[derive(Debug, Default)]
pub(crate) struct TopFlags {
    pub(crate) config: Option<PathBuf>,
    pub(crate) offline: bool,
    pub(crate) tokenizer: Option<myelum_core::tokens::Tokenizer>,
    pub(crate) no_reflex: bool,
    pub(crate) reflex_mode: Option<ReflexMode>,
    pub(crate) help: bool,
    pub(crate) version: bool,
}

/// True when compat invocation only asks for `--help` / `-h` / `--version` / `-V`.
pub(crate) fn is_help_or_version_only(subargs: &[OsString]) -> bool {
    subargs.len() == 1
        && matches!(
            subargs[0].to_str(),
            Some("-h" | "--help" | "-V" | "--version")
        )
}

/// Extract an explicit `--root <PATH>` (or `--repo` / `--boot-json` file when `allow_repo` is true)
/// before `--` so `myelum.toml` lookup anchors to the target repository.
pub(crate) fn extract_anchor_root(subargs: &[OsString], allow_repo: bool) -> Option<PathBuf> {
    let mut boot_json_fallback: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < subargs.len() {
        if let Some(p) = strip_flag_eq_path(&subargs[i], b"--root=") {
            return Some(p);
        }
        if allow_repo && let Some(p) = strip_flag_eq_path(&subargs[i], b"--repo=") {
            return Some(p);
        }
        if allow_repo && let Some(p) = strip_flag_eq_path(&subargs[i], b"--boot-json=") {
            if p.as_os_str() != "-" && boot_json_fallback.is_none() {
                boot_json_fallback = existing_anchor_for(&p);
            }
            i += 1;
            continue;
        }
        let Some(s) = subargs[i].to_str() else {
            i += 1;
            continue;
        };
        if s == "--" {
            break;
        }
        if s == "--root" || (allow_repo && s == "--repo") {
            return subargs.get(i + 1).map(PathBuf::from);
        }
        if allow_repo && s == "--boot-json" {
            if let Some(val) = subargs.get(i + 1)
                && val != "-"
                && boot_json_fallback.is_none()
            {
                boot_json_fallback = existing_anchor_for(std::path::Path::new(val));
            }
            i += 2;
            continue;
        }
        if flag_takes_separate_value(s) {
            i += 2;
            continue;
        }
        i += 1;
    }
    boot_json_fallback
}

fn existing_anchor_for(raw: &std::path::Path) -> Option<PathBuf> {
    let expanded = myelum_core::expand_tilde_path(raw);
    let abs = if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir().ok()?.join(expanded)
    };
    abs.ancestors().find(|p| p.exists()).map(PathBuf::from)
}

pub(crate) fn resolve_lens_subcommand(subargs: &[OsString]) -> Option<(usize, &str)> {
    let mut i = 0usize;
    while i < subargs.len() {
        let Some(s) = subargs[i].to_str() else {
            if subargs[i].as_encoded_bytes().starts_with(b"-") {
                i += 1;
                continue;
            }
            return None;
        };
        if s == "--" {
            return None;
        }
        if matches!(s, "--max-bytes" | "--max-lines" | "--timeout-ms") {
            i += 2;
            continue;
        }
        if s.starts_with("--max-bytes=")
            || s.starts_with("--max-lines=")
            || s.starts_with("--timeout-ms=")
            || s.starts_with('-')
        {
            i += 1;
            continue;
        }
        return Some((i, s));
    }
    None
}

#[cfg(any(feature = "reflex", test))]
pub(crate) fn has_offline_flag(subargs: &[OsString]) -> bool {
    scan_bool_flag(subargs, "--offline")
}

#[cfg(any(feature = "reflex", test))]
pub(crate) fn has_require_stored_consent_flag(subargs: &[OsString]) -> bool {
    scan_bool_flag(subargs, "--require-stored-consent") || scan_bool_flag(subargs, "--from-hook")
}

#[cfg(any(feature = "reflex", test))]
fn scan_bool_flag(subargs: &[OsString], target: &str) -> bool {
    let mut i = 0usize;
    while i < subargs.len() {
        let Some(s) = subargs[i].to_str() else {
            i += 1;
            continue;
        };
        if s == "--" {
            break;
        }
        if s == target {
            return true;
        }
        if flag_takes_separate_value(s) {
            i += 2;
            continue;
        }
        i += 1;
    }
    false
}

fn flag_takes_separate_value(flag: &str) -> bool {
    matches!(
        flag,
        "--config"
            | "--root"
            | "--repo"
            | "--provider"
            | "--model"
            | "--timeout-ms"
            | "--boot-json"
            | "--task"
            | "--max-tokens"
            | "--top-k"
            | "--min-score"
            | "--min-candidates"
            | "--check"
            | "--file"
            | "--brief"
            | "--path"
            | "--budget"
            | "--budget-bytes"
            | "--warn-threshold"
            | "--reflex"
    )
}

fn strip_flag_eq_path(arg: &OsStr, prefix: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        arg.as_bytes()
            .strip_prefix(prefix)
            .filter(|rest| !rest.is_empty())
            .map(|rest| PathBuf::from(OsStr::from_bytes(rest)))
    }
    #[cfg(not(unix))]
    {
        let prefix_str = std::str::from_utf8(prefix).ok()?;
        arg.to_str()
            .and_then(|s| s.strip_prefix(prefix_str))
            .filter(|rest| !rest.is_empty())
            .map(PathBuf::from)
    }
}

fn strip_config_eq_path(arg: &OsStr) -> Option<Result<PathBuf, String>> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if let Some(rest) = arg.as_bytes().strip_prefix(b"--config=") {
            return Some(if rest.is_empty() {
                Err("--config requires a non-empty path".to_owned())
            } else {
                Ok(PathBuf::from(OsStr::from_bytes(rest)))
            });
        }
        None
    }
    #[cfg(not(unix))]
    {
        arg.to_str()
            .and_then(|s| s.strip_prefix("--config="))
            .map(|rest| {
                if rest.is_empty() {
                    Err("--config requires a non-empty path".to_owned())
                } else {
                    Ok(PathBuf::from(rest))
                }
            })
    }
}

pub(crate) fn parse_top_flags(raw: &[OsString]) -> Result<(TopFlags, Vec<OsString>), String> {
    let mut flags = TopFlags::default();
    let mut i = 0usize;
    while i < raw.len() {
        if let Some(res) = strip_config_eq_path(&raw[i]) {
            flags.config = Some(res?);
            i += 1;
            continue;
        }
        let Some(token) = raw[i].to_str() else {
            return Ok((flags, raw[i..].to_vec()));
        };
        match token {
            "--" => return Ok((flags, raw[i + 1..].to_vec())),
            "-h" | "--help" => {
                flags.help = true;
                i += 1;
            }
            "-V" | "--version" => {
                flags.version = true;
                i += 1;
            }
            "--tokenizer" => {
                let value = raw
                    .get(i + 1)
                    .and_then(|v| v.to_str())
                    .ok_or("--tokenizer requires an encoding")?;
                flags.tokenizer = Some(value.parse()?);
                i += 2;
            }
            "--offline" => {
                flags.offline = true;
                i += 1;
            }
            "--no-reflex" => {
                flags.no_reflex = true;
                i += 1;
            }
            "--reflex" => {
                let Some(val) = raw.get(i + 1).and_then(|v| v.to_str()) else {
                    return Err("--reflex requires 'off', 'local', or 'remote'".to_owned());
                };
                flags.reflex_mode = Some(val.parse::<ReflexMode>()?);
                i += 2;
            }
            other if other.starts_with("--reflex=") => {
                let val = other.trim_start_matches("--reflex=");
                flags.reflex_mode = Some(val.parse::<ReflexMode>()?);
                i += 1;
            }
            "--config" => {
                let Some(val) = raw.get(i + 1) else {
                    return Err("--config requires a path argument".to_owned());
                };
                flags.config = Some(PathBuf::from(val));
                i += 2;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown top-level flag '{other}'; pass flags after the subcommand or run `myelum --help`"
                ));
            }
            _ => return Ok((flags, raw[i..].to_vec())),
        }
    }
    Ok((flags, Vec::new()))
}

pub(crate) const HELP_TEXT: &str = "\
myelum - Unified local project memory, AST context packer, and optional System-1 reflex CLI

USAGE:
  myelum [TOP-LEVEL FLAGS] <COMMAND> [ARGS...]

TOP-LEVEL FLAGS:
  --config <PATH>     Load configuration from explicit myelum.toml path
  --tokenizer <NAME>  Read budgets in o200k_base, cl100k_base or gemma4 (before command)
  --offline           Enforce zero-egress offline mode (no outbound HTTP)
  --no-reflex         Disable System-1 reflex commands (fail closed)
  --reflex=<MODE>     Per-invocation reflex consent: off, local (127.0.0.1), or remote
  -V, --version       Print version
  -h, --help          Print this help message

UNIFIED COMMANDS:
  init                Initialize project ledger and build the initial L2 code index
  ensure [PATH]       Register the enclosing eligible project locally (multicall myelum-ensure)
  tokens [PATH|-]     Count literal UTF-8 tokens offline (default o200k_base)
  focus PATH          Select a symbol, line range or literal with an exact token budget
  resume [--risk]     Recall the latest handoff, pins and live file status in one packet
  brief [SYMBOL…]     Select definitions, adjacent dependencies and usage within a token cap
  brief --engine      Join live memory, handoff, source, NOCI and Lens test hints
  gather PATH:QUERY…  Merge selections across files, optionally reuse verified source spans
  verify [--run]      Assess the tracked diff with NOCI and select affected local tests
  context             Byte-stable prelude + blast callers + AST-packed target context
  hook <event>        Native in-process Claude Code / Antigravity hook handler
  preflight           Concurrent in-process boot + impact --blast + reflex rerank [--pack]
  config <show|init>  Inspect effective config or write starter myelum.toml
  consent [set|revoke] Inspect or set explicit reflex consent (separate from config.toml)
  meter               Account for measured tokens, cached input and priced A/B comparisons
  guard               Offline safety antibodies and edit doom-loop governor
  noci                Offline pure-integer diff defect risk & exact BnB triage (--triage)
  map                 Offline Poincare D^2 x altitude 3D repository map (--html)
  trust               Pin, inspect (--status), or revoke (--revoke) project myelum.toml trust
  doctor              Verify features, config, consent, no-egress sentinels, and SQLite

MEMORY COMMANDS (myelum memory <...>):
  sync [--session ID]  Get only changed project decisions
  boot, remember, outline, impact, handoff, handoff-save,
  admin, mcp, memory <...>

LENS COMMANDS (myelum lens <...>):
  pack, ci-slice, read, lens <read|log|pack|ci-slice>

REFLEX COMMANDS (myelum decide <...>; optional 'reflex' feature):
  rerank, rerank-engram, decide <rerank-engram>
";

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn resolves_lens_subcommand_past_global_flags() {
        assert_eq!(
            resolve_lens_subcommand(&os(&["log", "--budget", "400"])),
            Some((0, "log"))
        );
        assert_eq!(
            resolve_lens_subcommand(&os(&[
                "--timeout-ms",
                "1000",
                "--max-bytes=4096",
                "ci-slice",
                "--format",
                "ir"
            ])),
            Some((3, "ci-slice"))
        );
        assert_eq!(resolve_lens_subcommand(&os(&["--", "ci-slice"])), None);
    }

    #[test]
    fn has_offline_and_anchor_root_ignore_flag_values_and_post_double_dash() {
        assert!(has_offline_flag(&os(&["--offline", "rerank-engram"])));
        assert!(has_offline_flag(&os(&[
            "rerank-engram",
            "--offline",
            "--task",
            "x"
        ])));
        assert!(!has_offline_flag(&os(&[
            "--config",
            "--offline",
            "rerank-engram",
            "--task",
            "x"
        ])));
        assert!(!has_offline_flag(&os(&[
            "rerank-engram",
            "--",
            "--offline"
        ])));
        assert!(has_require_stored_consent_flag(&os(&[
            "rerank-engram",
            "--require-stored-consent",
            "--task",
            "x"
        ])));
        assert!(has_require_stored_consent_flag(&os(&[
            "--from-hook",
            "rerank-engram"
        ])));
        assert!(!has_require_stored_consent_flag(&os(&[
            "rerank-engram",
            "--task",
            "--require-stored-consent",
            "--",
            "--from-hook"
        ])));

        assert_eq!(
            extract_anchor_root(&os(&["--root", "/other/repo", "boot"]), false),
            Some(PathBuf::from("/other/repo"))
        );
        assert_eq!(
            extract_anchor_root(&os(&["rerank-engram", "--repo=/other/repo"]), true),
            Some(PathBuf::from("/other/repo"))
        );
        assert_eq!(
            extract_anchor_root(&os(&["--brief", "--root", "--", "--root", "/bad"]), false),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_config_eq_flag_parses_in_top_flags() {
        use std::os::unix::ffi::OsStrExt;
        let non_utf8_cfg = OsStr::from_bytes(b"--config=/tmp/\xff.json").to_os_string();
        let (flags, rest) =
            parse_top_flags(&[non_utf8_cfg, OsString::from("doctor")]).expect("parse top flags");
        assert_eq!(
            flags.config,
            Some(PathBuf::from(OsStr::from_bytes(b"/tmp/\xff.json")))
        );
        assert_eq!(rest, os(&["doctor"]));
    }

    #[test]
    fn top_flags_parses_reflex_mode_eq_and_separate() {
        let (f1, r1) =
            parse_top_flags(&os(&["--reflex=local", "preflight"])).expect("reflex=local");
        assert_eq!(f1.reflex_mode, Some(ReflexMode::Local));
        assert_eq!(r1, os(&["preflight"]));

        let (f2, r2) =
            parse_top_flags(&os(&["--reflex", "remote", "hook", "preflight"])).expect("remote");
        assert_eq!(f2.reflex_mode, Some(ReflexMode::Remote));
        assert_eq!(r2, os(&["hook", "preflight"]));

        let (f3, _) = parse_top_flags(&os(&["--reflex=off", "doctor"])).expect("off");
        assert_eq!(f3.reflex_mode, Some(ReflexMode::Off));

        assert!(parse_top_flags(&os(&["--reflex=invalid", "doctor"])).is_err());
        assert!(parse_top_flags(&os(&["--reflex"])).is_err());
    }
}
