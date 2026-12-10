//! RT8: test-command resolution from manifests (never executed).
//!
//! Changed paths and manifests are verified against the confined root handle (no symlink
//! components); every interpolated token and directory passes a strict allowlist that also
//! rejects leading `-` option injection.

use serde_json::Value;

use crate::contract::{
    DomainError, EffectiveBudget, EnvelopeOk, ErrorCode, ErrorDetails, ImpactArgs, ImpactData,
    ImpactItem, WIRE_VERSION, encode_envelope_with_lf, fits, retry_hint,
};
use crate::source::paths::{
    FileSkipReason, language_for_path, read_confined_file, stat_confined_regular_file,
};
use crate::source::{SourceEngine, SourceLanguage};

/// Manifest file names in resolution priority order when several coexist in one directory.
const MANIFESTS: [(&str, Ecosystem); 3] = [
    ("Cargo.toml", Ecosystem::Cargo),
    ("package.json", Ecosystem::Js),
    ("pyproject.toml", Ecosystem::Python),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ecosystem {
    Cargo,
    Js,
    Python,
}

impl Ecosystem {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Js => "js",
            Self::Python => "python",
        }
    }
}

/// One manifest found by walking upward from a changed path inside the root.
struct FoundManifest {
    rel: String,
    dir: String,
    text: String,
    ecosystem: Ecosystem,
}

impl SourceEngine {
    /// Resolves fixed-template test commands for changed paths (`impact`); never executes them.
    /// Paths without a resolvable manifest/package inside the root are reported in `unknown`.
    pub fn impact(
        &self,
        args: &ImpactArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let mut items = Vec::new();
        let mut unknown = Vec::new();
        for path in &args.paths {
            match self.resolve_impact_item(path) {
                Some(item) => items.push(item),
                None => unknown.push(path.clone()),
            }
        }
        let env = EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            data: ImpactData {
                items,
                unknown,
                root_candidates: None,
            },
            truncated: false,
        };
        let (encoded, meas) = encode_envelope_with_lf(&env)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "impact encode failed"))?;
        if !fits(meas, budget) {
            let needed = retry_hint(meas);
            return Err(DomainError::new(
                ErrorCode::BudgetTooSmall,
                "impact payload exceeds budget",
            )
            .with_details(ErrorDetails {
                needed_tokens: Some(needed.tokens),
                needed_bytes: Some(needed.bytes),
                ..ErrorDetails::default()
            }));
        }
        Ok(encoded)
    }

    /// Finds the nearest manifest upward from the path's directory and builds its item.
    /// Paths whose existing components are not real confined directories go to `unknown`.
    pub(crate) fn resolve_impact_item(&self, path: &str) -> Option<ImpactItem> {
        if !self.path_chain_confined(path) {
            return None;
        }
        let mut dir = parent_dir(path);
        loop {
            if let Some(manifest) = self.find_manifest_at(dir) {
                return match manifest.ecosystem {
                    Ecosystem::Cargo => self.cargo_item(path, &manifest),
                    Ecosystem::Js => Some(self.js_item(path, &manifest)),
                    Ecosystem::Python => Some(self.python_item(path, &manifest)),
                };
            }
            if dir.is_empty() {
                return None;
            }
            dir = parent_dir(dir);
        }
    }

    /// Verifies the changed path against the root handle: every existing component must be a
    /// real directory/file (no symlinks, no escape). Missing components are fine (deleted files).
    pub(crate) fn path_chain_confined(&self, path: &str) -> bool {
        matches!(
            stat_confined_regular_file(&self.root, path),
            Ok(_) | Err(FileSkipReason::Missing)
        )
    }

    /// Returns the first manifest found in one directory, in `MANIFESTS` priority order.
    fn find_manifest_at(&self, dir: &str) -> Option<FoundManifest> {
        for (file, ecosystem) in MANIFESTS {
            let rel = join_rel(dir, file);
            let Some(text) = self.read_confined_text(&rel) else {
                continue;
            };
            return Some(FoundManifest {
                rel,
                dir: dir.to_owned(),
                text,
                ecosystem,
            });
        }
        None
    }

    /// Cargo template: `cargo nextest run|cargo test -p <name> [--test <t>]`.
    /// A manifest without a `[package]` name (virtual workspace) cannot resolve a package.
    fn cargo_item(&self, path: &str, manifest: &FoundManifest) -> Option<ImpactItem> {
        let name = toml_string_value(&manifest.text, &["[package]"], "name")?;
        let ws_dir = self.cargo_workspace_dir(&manifest.dir);
        let nextest = self.confined_exists(&join_rel(&ws_dir, ".config/nextest.toml"));
        let runner = if nextest {
            "cargo nextest run"
        } else {
            "cargo test"
        };
        let rel = strip_dir_prefix(path, &manifest.dir);
        let test_target = integration_test_target(rel);
        // The workspace dir is an ancestor of the manifest dir, so the dir check covers it.
        let unsafe_name = !safe_manifest_dir(&manifest.dir)
            || !is_safe_token(&name)
            || test_target
                .as_deref()
                .is_some_and(|t| !is_safe_file_token(t));
        let commands = if unsafe_name {
            Vec::new()
        } else {
            let mut cmd = format!("{runner} -p {name}");
            if let Some(t) = test_target {
                cmd.push_str(" --test ");
                cmd.push_str(&t);
            }
            vec![cmd]
        };
        Some(impact_item(path, manifest, commands, unsafe_name))
    }

    /// Nearest ancestor-or-self `Cargo.toml` carrying `[workspace]` owns the runner config
    /// (defaults to the manifest dir when no workspace is found).
    fn cargo_workspace_dir(&self, manifest_dir: &str) -> String {
        let mut dir = manifest_dir;
        loop {
            if let Some(text) = self.read_confined_text(&join_rel(dir, "Cargo.toml"))
                && text.lines().any(|l| l.trim().starts_with("[workspace]"))
            {
                return dir.to_owned();
            }
            if dir.is_empty() {
                return manifest_dir.to_owned();
            }
            dir = parent_dir(dir);
        }
    }

    /// JS template priority: bun.lock → `bun test`, vitest dep → `bunx vitest run`,
    /// jest dep → `npx jest`, else plain `npm test` (no interpolated token).
    /// Only a test file is passed to the runner; any other path runs the package.
    fn js_item(&self, path: &str, manifest: &FoundManifest) -> ImpactItem {
        let rel = strip_dir_prefix(path, &manifest.dir);
        let parsed: Option<Value> = serde_json::from_str(&manifest.text).ok();
        let has_dep = |name: &str| {
            parsed.as_ref().is_some_and(|pkg| {
                ["dependencies", "devDependencies"]
                    .iter()
                    .any(|section| pkg.get(section).and_then(|deps| deps.get(name)).is_some())
            })
        };
        let templated_unsafe = !safe_manifest_dir(&manifest.dir) || !is_safe_rel_path(rel);
        let target = is_js_test_file(rel).then_some(rel);
        let commands = if templated_unsafe {
            Vec::new()
        } else if self.lockfile_exists(&manifest.dir, "bun.lock") {
            // `./` forces a path operand; bare operands are substring filters in bun.
            vec![test_command("bun test", "./", target)]
        } else if has_dep("vitest") {
            // Vitest filters by literal substring: may also run files whose path contains <rel>.
            vec![test_command("bunx vitest run", "", target)]
        } else if has_dep("jest") {
            // Jest treats bare operands as regex patterns; --runTestsByPath matches literally.
            vec![test_command("npx jest", "--runTestsByPath ", target)]
        } else {
            vec!["npm test".to_owned()]
        };
        impact_item(path, manifest, commands, templated_unsafe)
    }

    /// Python template: `uv run pytest` with uv.lock, else `python -m pytest`; plus `<rel>`
    /// only for a test file (pytest collects nothing from a plain source module).
    fn python_item(&self, path: &str, manifest: &FoundManifest) -> ImpactItem {
        let rel = strip_dir_prefix(path, &manifest.dir);
        let name = toml_string_value(&manifest.text, &["[project]", "[tool.poetry]"], "name");
        let unsafe_name = !safe_manifest_dir(&manifest.dir)
            || !is_safe_rel_path(rel)
            || name.as_deref().is_some_and(|n| !is_safe_token(n));
        let runner = if self.lockfile_exists(&manifest.dir, "uv.lock") {
            "uv run pytest"
        } else {
            "python -m pytest"
        };
        let commands = if unsafe_name {
            Vec::new()
        } else {
            let target = is_python_test_file(rel).then_some(rel);
            vec![test_command(runner, "", target)]
        };
        impact_item(path, manifest, commands, unsafe_name)
    }

    /// Reads a root-confined UTF-8 text file; `None` on any skip reason (missing, denied, …).
    fn read_confined_text(&self, rel: &str) -> Option<String> {
        let policy = Some(self.git.common_dir.as_deref());
        let read = read_confined_file(&self.root, rel, true, policy).ok()?;
        String::from_utf8(read.bytes).ok()
    }

    /// Whether a root-confined regular file exists at the exact relative spelling.
    pub(crate) fn confined_exists(&self, rel: &str) -> bool {
        stat_confined_regular_file(&self.root, rel).is_ok()
    }

    /// Literal-filename-first probe for Unix files whose name contains `:` (no symlink following).
    pub(crate) fn literal_colon_file_exists(&self, rel: &str) -> bool {
        if !rel.contains(':') || rel.contains('\0') || rel.contains('\\') || rel.starts_with('/') {
            return false;
        }
        let parts: Vec<&str> = rel.split('/').collect();
        if parts.is_empty()
            || parts
                .iter()
                .any(|s| s.is_empty() || *s == "." || *s == "..")
        {
            return false;
        }
        let mut cur = self.root.path().to_path_buf();
        for (idx, seg) in parts.iter().enumerate() {
            cur.push(seg);
            let Ok(meta) = std::fs::symlink_metadata(&cur) else {
                return false;
            };
            let is_leaf = idx + 1 == parts.len();
            if is_leaf {
                return meta.is_file();
            }
            if !meta.is_dir() {
                return false;
            }
        }
        false
    }

    /// Lockfiles live at the manifest directory or at the root (monorepo workspaces).
    fn lockfile_exists(&self, dir: &str, name: &str) -> bool {
        self.confined_exists(&join_rel(dir, name))
            || (!dir.is_empty() && self.confined_exists(name))
    }
}

/// Builds the wire item with manifest and ecosystem always present.
fn impact_item(
    path: &str,
    manifest: &FoundManifest,
    commands: Vec<String>,
    unsafe_name: bool,
) -> ImpactItem {
    ImpactItem::basic(
        path.to_owned(),
        Some(manifest.rel.clone()),
        Some(manifest.ecosystem.as_str().to_owned()),
        commands,
        unsafe_name,
    )
}

/// Directory prefix of a clean relative path (`""` means the root).
fn parent_dir(rel: &str) -> &str {
    match rel.rfind('/') {
        Some(idx) => &rel[..idx],
        None => "",
    }
}

/// Joins a directory prefix (`""` = root) and a file name into a clean relative path.
fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

/// Path relative to the manifest directory (the directory a printed command would run in).
fn strip_dir_prefix<'a>(path: &'a str, dir: &str) -> &'a str {
    if dir.is_empty() {
        path
    } else {
        path.strip_prefix(&format!("{dir}/")).unwrap_or(path)
    }
}

/// `tests/<t>.rs` directly under the package directory yields integration test target `<t>`.
fn integration_test_target(rel: &str) -> Option<String> {
    let stem = rel.strip_prefix("tests/")?.strip_suffix(".rs")?;
    if stem.is_empty() || stem.contains('/') {
        return None;
    }
    Some(stem.to_owned())
}

/// The package-level runner, narrowed to `prefix` + `target` when there is a test file.
fn test_command(runner: &str, prefix: &str, target: Option<&str>) -> String {
    match target {
        Some(rel) => format!("{runner} {prefix}{rel}"),
        None => runner.to_owned(),
    }
}

/// `test_*.py` or `*_test.py`, judged by the file name.
fn is_python_test_file(rel: &str) -> bool {
    file_name(rel)
        .strip_suffix(".py")
        .is_some_and(|stem| stem.starts_with("test_") || stem.ends_with("_test"))
}

/// A JS/TS file with a `.test.`/`.spec.`/`_test.`/`_spec.` name, or under `__tests__`.
fn is_js_test_file(rel: &str) -> bool {
    let name = file_name(rel);
    let is_js = matches!(
        language_for_path(rel),
        Some(
            SourceLanguage::TypeScript
                | SourceLanguage::Tsx
                | SourceLanguage::JavaScript
                | SourceLanguage::Jsx
        )
    );
    is_js
        && ([".test.", ".spec.", "_test.", "_spec."]
            .iter()
            .any(|marker| name.contains(marker))
            || rel.split('/').any(|segment| segment == "__tests__"))
}

/// Last component of a clean relative path.
fn file_name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

/// Strict allowlist `^[A-Za-z0-9_./@-]+$` for interpolated tokens; a leading `-` is rejected
/// so a token can never become a runner option.
fn is_safe_token(token: &str) -> bool {
    !token.is_empty()
        && !token.starts_with('-')
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '@' | '-'))
}

/// Every component of a non-empty relative path must be a safe file token (no `-`/`@` leads).
fn is_safe_rel_path(rel: &str) -> bool {
    !rel.is_empty() && rel.split('/').all(is_safe_file_token)
}

/// File operands additionally reject a leading `@`: pytest reads `@file` as a response file
/// that can inject arbitrary options. Scoped package names are not file operands and keep `@`.
fn is_safe_file_token(token: &str) -> bool {
    is_safe_token(token) && !token.starts_with('@')
}

/// Manifest directories must be safe relative paths; the empty root directory is always safe.
fn safe_manifest_dir(dir: &str) -> bool {
    dir.is_empty() || is_safe_rel_path(dir)
}

/// Line-scans a TOML text for `key = "value"` inside one of the given section headers.
fn toml_string_value(text: &str, sections: &[&str], key: &str) -> Option<String> {
    let mut in_section = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_section = sections.iter().any(|s| line.starts_with(s));
            continue;
        }
        if !in_section {
            continue;
        }
        let Some(rest) = line.strip_prefix(key).map(str::trim_start) else {
            continue;
        };
        let Some(rest) = rest.strip_prefix('=').map(str::trim_start) else {
            continue;
        };
        let mut chars = rest.chars();
        let Some(quote @ ('"' | '\'')) = chars.next() else {
            continue;
        };
        return Some(chars.take_while(|c| *c != quote).collect());
    }
    None
}
