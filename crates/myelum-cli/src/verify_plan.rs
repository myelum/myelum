//! Bounded, deterministic suggestions. No repository shell snippets.
use crate::guard_risk_facts::is_risk_test_path;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_READ: usize = 8 * 1024 * 1024;
type Names = BTreeSet<String>;

pub(super) fn safe(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 360
        && path.is_ascii()
        && !path.split('/').any(|p| {
            p.is_empty()
                || p.starts_with(['.', '-'])
                || matches!(
                    p,
                    "build" | "target" | "node_modules" | "vendor" | "dist" | "out"
                )
        })
        && path
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(&c))
        && myelum_core::detect_secret(path).is_none()
}
fn ext(p: &str) -> &str {
    Path::new(p)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
}
fn stem(p: &str) -> &str {
    Path::new(p)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
}
fn parent(p: &str) -> &str {
    p.rsplit_once('/').map_or(".", |a| a.0)
}
fn join(root: &str, name: &str) -> String {
    if root == "." {
        name.into()
    } else {
        format!("{root}/{name}")
    }
}
fn manifest(path: &str, files: &Names, marker: &str) -> Option<String> {
    Path::new(path)
        .ancestors()
        .skip(1)
        .filter_map(|dir| dir.join(marker).to_str().map(str::to_owned))
        .find(|name| files.contains(name))
}
fn family(p: &str) -> &str {
    match ext(p) {
        "kt" | "java" => "jvm",
        "js" | "cjs" | "mjs" | "ts" | "tsx" | "jsx" => "js",
        other => other,
    }
}

// Bound the declaration stream before deduplication. Repeated names still
// occupy a slot, just as they did when the caller received the entire index.
pub(crate) fn declaration_keys(path: &str, index: &[crate::compute::Decl]) -> Names {
    let jvm = family(path) == "jvm";
    index
        .iter()
        .filter(|s| {
            !s.is_call
                && s.name.len() >= 4
                && (!jvm || s.enclosing_symbol.is_none())
                && !matches!(s.kind.as_str(), "local" | "variable" | "parameter")
        })
        .take(128)
        .map(|s| s.name.clone())
        .collect()
}

fn names(path: &str, body: &str) -> Names {
    let mut keys = crate::compute::test_names(path, body);
    let base = stem(path);
    if base.len() >= 2 && !matches!(base, "lib" | "main" | "mod" | "index" | "__init__") {
        keys.insert(base.into());
    }
    keys
}

fn affinity(test: &str, text: &str, src: &str, keys: &Names) -> bool {
    if family(test) != family(src) {
        return false;
    }
    let id = stem(test).to_ascii_lowercase();
    let own = stem(src).to_ascii_lowercase();
    if own.len() > 1
        && [
            own.clone(),
            format!("test_{own}"),
            format!("{own}_test"),
            format!("{own}test"),
            format!("{own}tests"),
            format!("{own}.test"),
            format!("{own}.spec"),
        ]
        .contains(&id)
    {
        return true;
    }
    text.split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|w| keys.contains(w))
}

fn gradle(path: &str, text: &str, files: &Names) -> Option<Vec<String>> {
    let (module, _) = path.split_once("src/test/")?;
    if !text.contains("@Test")
        && !text.contains("@org.junit.")
        && !text.contains("@ParameterizedTest")
        && !text.contains("@kotlin.test.Test")
    {
        return None;
    }
    let package = text
        .lines()
        .map(str::trim)
        .find_map(|s| s.strip_prefix("package "))?
        .trim_end_matches(';');
    if !package
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"._".contains(&c))
    {
        return None;
    }
    if package.is_empty() || package.len() > 180 || myelum_core::detect_secret(package).is_some() {
        return None;
    }
    let android = files.contains("AndroidManifest.xml")
        || files.contains(&format!("{module}src/main/AndroidManifest.xml"));
    let task = if android { "testDebugUnitTest" } else { "test" };
    Some(vec![
        "./gradlew".into(),
        "--offline".into(),
        format!(":{}{task}", module.replace('/', ":")),
        "--rerun".into(),
        "--no-daemon".into(),
        "--console=plain".into(),
        "--tests".into(),
        format!("{package}.{}", stem(path)),
    ])
}

// Cargo discovers tests/name.rs and tests/name/main.rs. A
// tests/helper/mod.rs alone is not a runnable test target.
fn cargo_target<'a>(tests: &str, path: &'a str, files: &Names) -> Option<&'a str> {
    let target = if let Some((dir, _)) = path.split_once('/') {
        if !files.contains(&format!("{tests}{dir}/main.rs"))
            && !files.contains(&format!("{tests}{dir}.rs"))
        {
            return None;
        }
        dir
    } else {
        path.strip_suffix(".rs")?
    };
    (!matches!(target, "common" | "mod" | "")).then_some(target)
}

fn command(path: &str, text: &str, files: &Names) -> Option<Vec<String>> {
    let argv = match ext(path) {
        "py" if text.contains("import pytest") || text.contains("from pytest") => {
            vec!["python3", "-B", "-m", "pytest", "-q", path]
        }
        "py" if text.contains("unittest") => vec![
            "python3",
            "-B",
            "-m",
            "unittest",
            "discover",
            "-s",
            parent(path),
            "-p",
            path.rsplit('/').next()?,
        ],
        "rs" => {
            let cargo = manifest(path, files, "Cargo.toml")?;
            let dir = parent(&cargo);
            let tests = join(dir, "tests/");
            let mut args = vec!["cargo", "test", "--offline", "--manifest-path", &cargo];
            if let Some(t) = path.strip_prefix(&tests) {
                let target = cargo_target(&tests, t, files)?;
                args.extend(["--test", target]);
            } else if files.contains(&join(dir, "src/lib.rs")) {
                args.push("--lib");
            } else {
                return None;
            }
            return Some(args.into_iter().map(str::to_owned).collect());
        }
        "go" => {
            return Some(vec![
                "go".into(),
                "test".into(),
                format!("./{}", parent(path)),
            ]);
        }
        "js" | "mjs" | "cjs" if text.contains("node:test") => vec!["node", "--test", path],
        "kt" | "java" if files.contains("gradlew") => {
            return gradle(path, text, files);
        }
        _ => return None,
    };
    Some(argv.into_iter().map(str::to_owned).collect())
}

#[derive(Default, serde::Serialize)]
pub(crate) struct Plan {
    pub commands: Vec<Vec<String>>,
    pub matches: usize,
    pub uncovered: usize,
    pub skipped: usize,
    pub limited: bool,
}

fn read(path: &str, bytes: &mut usize) -> Option<String> {
    let s = crate::focus::read_text(path).ok()?;
    *bytes += s.len();
    if *bytes > MAX_READ || myelum_core::detect_secret(&s).is_some() {
        None
    } else {
        Some(s)
    }
}

pub(super) fn plan(changes: &Names, files: &Names) -> Plan {
    plan_with(changes, files, |_, _| {})
}

// Hand Lens the exact test bytes that matched. Never reopen paths for hints.
pub(super) fn plan_with(
    changes: &Names,
    files: &Names,
    mut on_match: impl FnMut(&str, &str),
) -> Plan {
    let mut out = Plan::default();
    let mut anchors = BTreeMap::new();
    let mut commands = BTreeSet::new();
    let mut covered = Names::new();
    let mut bytes = 0;
    // Only same-family tests consume names. Keep the source reads and byte
    // accounting even when there is no consumer for a declaration index.
    let families: BTreeSet<_> = changes.iter().take(64).map(|p| family(p)).collect();
    let tests: Vec<_> = files
        .iter()
        .filter(|p| families.contains(family(p)) && safe(p) && is_risk_test_path(p))
        .collect();
    let test_families: BTreeSet<_> = tests.iter().map(|p| family(p)).collect();
    for src in changes.iter().take(64) {
        if !files.contains(src) || !safe(src) {
            continue;
        }
        let Some(body) = read(src, &mut bytes) else {
            out.skipped += 1;
            continue;
        };
        if is_risk_test_path(src) {
            if let Some(cmd) = command(src, &body, files) {
                on_match(src, &body);
                commands.insert(cmd);
                covered.insert(src.clone());
            }
        } else {
            if ((ext(src) == "rs" && body.contains("#[test]")) || ext(src) == "go")
                && let Some(cmd) = command(src, &body, files)
            {
                on_match(src, &body);
                commands.insert(cmd);
                covered.insert(src.clone());
            }
            if test_families.contains(family(src)) {
                anchors.insert(src, names(src, &body));
            }
        }
    }
    let mut candidates = tests
        .into_iter()
        .filter(|f| anchors.keys().any(|k| family(k) == family(f)));
    for test in candidates.by_ref().take(512) {
        if bytes > MAX_READ {
            break;
        }
        let Some(body) = read(test, &mut bytes) else {
            out.skipped += 1;
            continue;
        };
        let Some(args) = command(test, &body, files) else {
            continue;
        };
        let mut matched = false;
        for (src, keys) in &anchors {
            if affinity(test, &body, src, keys) {
                covered.insert((*src).clone());
                matched = true;
            }
        }
        if matched {
            on_match(test, &body);
            out.matches += 1;
            commands.insert(args);
        }
    }
    out.uncovered = changes.len().saturating_sub(covered.len());
    out.limited = changes.len() > 64
        || candidates.next().is_some()
        || bytes > MAX_READ
        || commands.len() > 24;
    add_commands(&mut out, commands);
    out
}

fn add_commands(out: &mut Plan, commands: BTreeSet<Vec<String>>) {
    for cmd in commands.into_iter().take(24) {
        // A single Gradle invocation may carry several test filters for the same task.
        if cmd.first().is_some_and(|s| s == "./gradlew")
            && let Some(last) = out.commands.last_mut()
            && cmd.get(..6) == last.get(..6)
        {
            last.extend(cmd.into_iter().skip(6));
        } else {
            out.commands.push(cmd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute::Decl;

    #[test]
    fn filter_before_limit_and_deduplicate_after_limit() {
        let decl = Decl {
            name: "shared".into(),
            kind: "function".into(),
            is_call: false,
            enclosing_symbol: None,
            first_line: 1,
            last_line: 1,
        };
        let mut entries = vec![decl; 132];
        entries[0].is_call = true;
        entries[1].kind = "local".into();
        entries[2].name = "abc".into();
        entries[3].enclosing_symbol = Some("parent".into());
        entries[130].name = "inside".into();
        entries[131].name = "outside".into();
        let mut expected = Names::from(["shared".into(), "inside".into()]);
        assert_eq!(declaration_keys("lib.rs", &entries), expected);
        expected.insert("outside".into());
        for path in ["App.kt", "App.java"] {
            assert_eq!(declaration_keys(path, &entries), expected);
        }
    }
}
