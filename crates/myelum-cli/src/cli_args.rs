//! Top-level and subcommand argument scanning helpers for `myelum` and compat entrypoints.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

#[derive(Debug, Default)]
pub(crate) struct TopFlags {
    pub(crate) config: Option<PathBuf>,
    pub(crate) offline: bool,
    pub(crate) no_reflex: bool,
    pub(crate) enable_visual: bool,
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

/// Extract an explicit `--root <PATH>` (or `--repo <PATH>` when `allow_repo` is true)
/// before `--` so `myelum.toml` lookup anchors to the target repository.
pub(crate) fn extract_anchor_root(subargs: &[OsString], allow_repo: bool) -> Option<PathBuf> {
    let mut i = 0usize;
    while i < subargs.len() {
        if let Some(p) = strip_flag_eq_path(&subargs[i], b"--root=") {
            return Some(p);
        }
        if allow_repo && let Some(p) = strip_flag_eq_path(&subargs[i], b"--repo=") {
            return Some(p);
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
        if flag_takes_separate_value(s) {
            i += 2;
            continue;
        }
        i += 1;
    }
    None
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

pub(crate) fn has_enable_visual_flag(subargs: &[OsString]) -> bool {
    scan_bool_flag(subargs, "--enable-visual")
}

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

/// Detect whether reflex `subargs` request `visual-check`, `check-ui`, or `ask --media <file>`.
pub(crate) fn requests_visual_command(subargs: &[OsString]) -> bool {
    let mut i = 0usize;
    while i < subargs.len() {
        let Some(s) = subargs[i].to_str() else {
            if subargs[i].as_encoded_bytes().starts_with(b"-") {
                i += 1;
                continue;
            }
            return false;
        };
        if s == "--" {
            return false;
        }
        if s == "--config" {
            i += 2;
            continue;
        }
        if s.starts_with("--config=") || s.starts_with('-') {
            i += 1;
            continue;
        }
        return match s {
            "visual-check" | "check-ui" => true,
            "ask" => ask_subargs_has_media(&subargs[i + 1..]),
            _ => false,
        };
    }
    false
}

fn ask_subargs_has_media(rest: &[OsString]) -> bool {
    let mut i = 0usize;
    while i < rest.len() {
        if rest[i].as_encoded_bytes().starts_with(b"--media=") {
            return true;
        }
        let Some(s) = rest[i].to_str() else {
            i += 1;
            continue;
        };
        if s == "--" {
            break;
        }
        if s == "--media" {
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
            | "--base"
            | "--input"
            | "--media"
            | "--noul"
            | "--choice"
            | "--score"
            | "--questions-json"
            | "--provider"
            | "--model"
            | "--fallback-model"
            | "--timeout-ms"
            | "--boot-json"
            | "--task"
            | "--max-tokens"
            | "--top-k"
            | "--min-score"
            | "--min-hot"
            | "--image"
            | "--check"
            | "--threshold"
            | "--schema"
            | "--file"
            | "--brief"
            | "--role"
            | "--context"
            | "--path"
            | "--tier"
            | "--manifest"
            | "--playbooks-dir"
            | "--roles"
            | "--max-playbooks"
            | "--budget"
            | "--budget-bytes"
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
            "--offline" => {
                flags.offline = true;
                i += 1;
            }
            "--no-reflex" => {
                flags.no_reflex = true;
                i += 1;
            }
            "--enable-visual" => {
                flags.enable_visual = true;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn resolves_lens_subcommand_past_global_flags() {
        assert_eq!(
            resolve_lens_subcommand(&os(&["http", "--loopback", "http://127.0.0.1:1/"])),
            Some((0, "http"))
        );
        assert_eq!(
            resolve_lens_subcommand(&os(&[
                "--timeout-ms",
                "1000",
                "--max-bytes=4096",
                "http-probe",
                "--loopback"
            ])),
            Some((3, "http-probe"))
        );
        assert_eq!(resolve_lens_subcommand(&os(&["--", "http-probe"])), None);
    }

    #[test]
    fn detects_visual_command_including_ask_media_past_value_flags() {
        assert!(requests_visual_command(&os(&[
            "--config",
            "/nonexistent.json",
            "visual-check",
            "--image",
            "/tmp/x.png"
        ])));
        assert!(requests_visual_command(&os(&[
            "--compact",
            "--config=/nonexistent.json",
            "check-ui",
            "--image",
            "/tmp/x.png"
        ])));
        assert!(requests_visual_command(&os(&[
            "ask",
            "--media",
            "/tmp/x.png",
            "--noul",
            "ok=Ok?"
        ])));
        assert!(requests_visual_command(&os(&[
            "ask",
            "--input",
            "hi",
            "--media=/tmp/x.png",
            "--noul",
            "ok=Ok?"
        ])));
        assert!(!requests_visual_command(&os(&[
            "ask", "--input", "--media", "--noul", "ok=Ok?"
        ])));
        assert!(!requests_visual_command(&os(&[
            "--config",
            "visual-check",
            "route",
            "--brief",
            "hi"
        ])));
        assert!(!requests_visual_command(&os(&["--", "visual-check"])));
    }

    #[test]
    fn has_offline_and_anchor_root_ignore_flag_values_and_post_double_dash() {
        assert!(has_offline_flag(&os(&["--offline", "route"])));
        assert!(has_offline_flag(&os(&[
            "route",
            "--offline",
            "--brief",
            "x"
        ])));
        assert!(!has_offline_flag(&os(&[
            "--config",
            "--offline",
            "route",
            "--brief",
            "x"
        ])));
        assert!(!has_offline_flag(&os(&["route", "--", "--offline"])));

        assert_eq!(
            extract_anchor_root(&os(&["--root", "/other/repo", "boot"]), false),
            Some(PathBuf::from("/other/repo"))
        );
        assert_eq!(
            extract_anchor_root(&os(&["review-risk", "--repo=/other/repo"]), true),
            Some(PathBuf::from("/other/repo"))
        );
        assert_eq!(
            extract_anchor_root(&os(&["--brief", "--root", "--", "--root", "/bad"]), false),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_config_eq_flag_does_not_bypass_visual_or_top_flags() {
        use std::os::unix::ffi::OsStrExt;
        let non_utf8_cfg = OsStr::from_bytes(b"--config=/tmp/\xff.json").to_os_string();
        assert!(requests_visual_command(&[
            non_utf8_cfg.clone(),
            OsString::from("visual-check"),
            OsString::from("--image"),
            OsString::from("/tmp/x.png"),
        ]));
        let non_utf8_media = OsStr::from_bytes(b"--media=/tmp/\xff.png").to_os_string();
        assert!(requests_visual_command(&[
            OsString::from("ask"),
            non_utf8_media,
        ]));
        let (flags, rest) =
            parse_top_flags(&[non_utf8_cfg, OsString::from("doctor")]).expect("parse top flags");
        assert_eq!(
            flags.config,
            Some(PathBuf::from(OsStr::from_bytes(b"/tmp/\xff.json")))
        );
        assert_eq!(rest, os(&["doctor"]));
    }
}
