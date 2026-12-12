//! Bounded Git `commondir/config` (`core.worktree`) parsing and file reading
//! helpers used by `egress_git`.

use std::fs;
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};

/// Maximum bytes read from a Git `commondir/config` file when inspecting `core.worktree`.
const MAX_GIT_CONFIG_BYTES: usize = 256 * 1024;

pub(crate) fn read_git_config_core_worktree(
    config_path: &Path,
) -> Result<Option<String>, (PathBuf, String)> {
    match fs::symlink_metadata(config_path) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err((config_path.to_path_buf(), err.to_string())),
    }
    let meta = fs::metadata(config_path).map_err(|err| {
        (
            config_path.to_path_buf(),
            format!("unreadable git config file: {err}"),
        )
    })?;
    if !meta.is_file() {
        return Err((
            config_path.to_path_buf(),
            "invalid git config entry: expected regular file".to_owned(),
        ));
    }
    let bytes = read_bounded_bytes(config_path, MAX_GIT_CONFIG_BYTES, "git config")?;
    parse_git_config_core_worktree(&bytes, config_path)
}

fn parse_git_config_core_worktree(
    bytes: &[u8],
    config_path: &Path,
) -> Result<Option<String>, (PathBuf, String)> {
    let mut in_core = false;
    let mut worktree: Option<String> = None;

    for raw_line in bytes.split(|&b| b == b'\n') {
        let line_bytes = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Ok(line) = std::str::from_utf8(line_bytes) else {
            if in_core && looks_like_worktree_key(line_bytes) {
                return Err((
                    config_path.to_path_buf(),
                    "non-UTF-8 core.worktree entry in git config".to_owned(),
                ));
            }
            continue;
        };
        let mut trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(after_open) = trimmed.strip_prefix('[') {
            let Some((header, rest)) = after_open.split_once(']') else {
                in_core = false;
                continue;
            };
            in_core = header.eq_ignore_ascii_case("core");
            trimmed = rest.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
        }
        if !in_core {
            continue;
        }
        if let Some((raw_key, raw_val)) = trimmed.split_once('=') {
            if raw_key.trim().eq_ignore_ascii_case("worktree") {
                worktree = Some(parse_git_config_value(raw_val, config_path)?);
            }
        } else if trimmed
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("worktree")
        {
            return Err((
                config_path.to_path_buf(),
                "malformed git config core.worktree (missing '=')".to_owned(),
            ));
        }
    }
    Ok(worktree)
}

fn looks_like_worktree_key(line: &[u8]) -> bool {
    let trimmed = line
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |idx| &line[idx..]);
    trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"worktree"))
}

fn parse_git_config_value(raw: &str, config_path: &Path) -> Result<String, (PathBuf, String)> {
    let mut out = String::new();
    let mut trimmed_len = 0usize;
    let mut started = false;
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in raw.chars() {
        if escaped {
            out.push(resolve_git_escape(ch, config_path)?);
            started = true;
            trimmed_len = out.len();
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '"' => {
                    in_quotes = false;
                    started = true;
                    trimmed_len = out.len();
                }
                '\\' => escaped = true,
                _ => {
                    out.push(ch);
                    started = true;
                    trimmed_len = out.len();
                }
            }
            continue;
        }
        match ch {
            '#' | ';' => break,
            '"' => {
                in_quotes = true;
                started = true;
            }
            '\\' => escaped = true,
            c if c.is_whitespace() && started => out.push(c),
            c if c.is_whitespace() => {}
            _ => {
                out.push(ch);
                started = true;
                trimmed_len = out.len();
            }
        }
    }
    if in_quotes || escaped {
        return Err((
            config_path.to_path_buf(),
            "malformed quoted value in git config core.worktree".to_owned(),
        ));
    }
    out.truncate(trimmed_len);
    Ok(out)
}

fn resolve_git_escape(ch: char, config_path: &Path) -> Result<char, (PathBuf, String)> {
    match ch {
        '"' => Ok('"'),
        '\\' => Ok('\\'),
        'n' => Ok('\n'),
        't' => Ok('\t'),
        'b' => Ok('\x08'),
        _ => Err((
            config_path.to_path_buf(),
            "unsupported escape in git config core.worktree".to_owned(),
        )),
    }
}

pub(crate) fn read_bounded_bytes(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, (PathBuf, String)> {
    let file = fs::File::open(path).map_err(|err| (path.to_path_buf(), err.to_string()))?;
    let mut buf = Vec::new();
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|err| (path.to_path_buf(), err.to_string()))?;
    if buf.len() > max_bytes {
        return Err((
            path.to_path_buf(),
            format!("{label} file exceeds {max_bytes} bytes"),
        ));
    }
    Ok(buf)
}

pub(crate) fn read_bounded_utf8_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<String, (PathBuf, String)> {
    let buf = read_bounded_bytes(path, max_bytes, label)?;
    String::from_utf8(buf).map_err(|err| (path.to_path_buf(), err.to_string()))
}
