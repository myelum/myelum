//! Safe home-directory path redaction and tilde expansion.

use std::fs;
use std::path::{Path, PathBuf};

fn resolve_home_dir<F>(env_lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    for var in ["HOME", "USERPROFILE"] {
        if let Some(val) = env_lookup(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Expand a leading `~`, `~/`, or `~\` using an injectable environment lookup
/// (`HOME` first, falling back to Windows `USERPROFILE`).
pub fn expand_tilde_with_env<F>(raw: &str, env_lookup: F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    if raw == "~"
        && let Some(home) = resolve_home_dir(&env_lookup)
    {
        return PathBuf::from(home);
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        && let Some(home) = resolve_home_dir(&env_lookup)
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

/// Expand a leading `~`, `~/`, or `~\` using `HOME` (falling back to Windows `USERPROFILE`).
pub fn expand_tilde(raw: &str) -> PathBuf {
    expand_tilde_with_env(raw, |name| std::env::var(name).ok())
}

/// Losslessly expand a leading `~`, `~/`, or `~\` on a `&Path`, preserving non-UTF-8
/// `OsStr` paths untouched without `.to_string_lossy()` mangling.
pub fn expand_tilde_path(path: &Path) -> PathBuf {
    if let Some(s) = path.to_str()
        && (s == "~" || s.starts_with("~/") || s.starts_with("~\\"))
    {
        return expand_tilde(s);
    }
    path.to_path_buf()
}

/// Replace occurrences of the current user's `$HOME` / `USERPROFILE` directory prefix
/// (and its canonicalized path, if distinct) with `~` so local user paths never leak
/// in error messages or JSON diagnostics.
pub fn scrub_home_paths(text: &str) -> String {
    let mut prefixes = collect_home_prefixes(|name| std::env::var(name).ok());
    let mut canonical = Vec::new();
    for prefix in &prefixes {
        if let Ok(resolved) = fs::canonicalize(prefix)
            && let Some(s) = resolved.to_str()
        {
            let trimmed = s.trim_end_matches(['/', '\\']);
            if trimmed.len() > 1
                && !prefixes.iter().any(|p| p == trimmed)
                && !canonical.iter().any(|p| p == trimmed)
            {
                canonical.push(trimmed.to_owned());
            }
        }
    }
    prefixes.extend(canonical);
    scrub_prefixes(text, &mut prefixes)
}

/// Injectable variant of `scrub_home_paths` for deterministic unit testing.
pub fn scrub_home_paths_with_env<F>(text: &str, env_lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let mut prefixes = collect_home_prefixes(env_lookup);
    scrub_prefixes(text, &mut prefixes)
}

fn collect_home_prefixes<F>(env_lookup: F) -> Vec<String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut prefixes = Vec::new();
    for var in ["HOME", "USERPROFILE"] {
        if let Some(raw) = env_lookup(var) {
            let trimmed = raw.trim().trim_end_matches(['/', '\\']);
            if trimmed.len() > 1 && !prefixes.iter().any(|p| p == trimmed) {
                prefixes.push(trimmed.to_owned());
            }
        }
    }
    prefixes
}

fn scrub_prefixes(text: &str, prefixes: &mut [String]) -> String {
    if prefixes.is_empty() {
        return text.to_owned();
    }
    prefixes.sort_by_key(|a| std::cmp::Reverse(a.len()));
    let mut cleaned = text.to_owned();
    for prefix in prefixes.iter() {
        cleaned = replace_path_prefix(&cleaned, prefix);
    }
    cleaned
}

fn replace_path_prefix(text: &str, prefix: &str) -> String {
    if prefix.is_empty() || !text.contains(prefix) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + prefix.len()..];
        let at_boundary = after.chars().next().is_none_or(|c| {
            matches!(
                c,
                '/' | '\\'
                    | ':'
                    | ' '
                    | '\t'
                    | '\n'
                    | '\r'
                    | '"'
                    | '\''
                    | ','
                    | ';'
                    | ')'
                    | ']'
                    | '}'
            )
        });
        if at_boundary {
            out.push('~');
        } else {
            out.push_str(prefix);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_home_and_userprofile_without_mangling_siblings() {
        let env = |name: &str| match name {
            "HOME" => Some("/var/tmp/sandbox-user/".to_owned()),
            "USERPROFILE" => Some(r"D:\profiles\sandbox-user\".to_owned()),
            _ => None,
        };
        assert_eq!(
            scrub_home_paths_with_env("file not found: /var/tmp/sandbox-user/shots/ui.png", env),
            "file not found: ~/shots/ui.png"
        );
        assert_eq!(
            scrub_home_paths_with_env(
                r"failed to read D:\profiles\sandbox-user\secrets.env: denied",
                env
            ),
            r"failed to read ~\secrets.env: denied"
        );
        assert_eq!(
            scrub_home_paths_with_env("other user: /var/tmp/sandbox-user2/shots/ui.png", env),
            "other user: /var/tmp/sandbox-user2/shots/ui.png"
        );
        assert_eq!(
            scrub_home_paths_with_env("root path /tmp/x", |_| Some("/".to_owned())),
            "root path /tmp/x"
        );
    }

    #[test]
    fn expands_tilde_cross_platform() {
        let env = |name: &str| match name {
            "HOME" => Some("/var/tmp/sandbox-user".to_owned()),
            _ => None,
        };
        assert_eq!(
            expand_tilde_with_env("~", env),
            PathBuf::from("/var/tmp/sandbox-user")
        );
        assert_eq!(
            expand_tilde_with_env("~/.config/myelum/config.toml", env),
            PathBuf::from("/var/tmp/sandbox-user/.config/myelum/config.toml")
        );
        assert_eq!(
            expand_tilde_with_env("/etc/myelum.toml", env),
            PathBuf::from("/etc/myelum.toml")
        );
    }
}
