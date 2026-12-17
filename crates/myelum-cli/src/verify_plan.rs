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
        .filter_map(|dir| {
            dir.join(marker)
                .to_str()
                .map(|name| name.replace('\\', "/"))
        })
        .find(|name| safe(name) && files.contains(name))
}
fn is_test_target(path: &str) -> bool {
    is_risk_test_path(path) && !(ext(path) == "py" && matches!(stem(path), "conftest" | "__init__"))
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
    if base.len() >= 2
        && !matches!(
            base,
            "lib" | "main" | "mod" | "index" | "__init__" | "conftest"
        )
    {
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

fn gradle(path: &str, text: &str, files: &Names, wrapper: &str) -> Option<Vec<String>> {
    if !safe(wrapper) {
        return None;
    }
    let project_dir = parent(wrapper);
    let rel_path = if project_dir == "." {
        path
    } else {
        path.strip_prefix(&format!("{project_dir}/"))?
    };
    let (module, _) = rel_path.split_once("src/test/")?;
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
    let android = files.contains(&join(project_dir, "AndroidManifest.xml"))
        || files.contains(&join(
            project_dir,
            &format!("{module}src/main/AndroidManifest.xml"),
        ));
    let task = if android { "testDebugUnitTest" } else { "test" };
    let mut argv = gradle_prefix(wrapper);
    argv.extend([
        "--offline".into(),
        format!(":{}{task}", module.replace('/', ":")),
        "--rerun".into(),
        "--no-daemon".into(),
        "--console=plain".into(),
        "--tests".into(),
        format!("{package}.{}", stem(path)),
    ]);
    Some(argv)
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
        "py" if matches!(stem(path), "conftest" | "__init__") => return None,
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
            } else if path == join(dir, "src/main.rs") {
                args.push("--bins");
            } else if files.contains(&join(dir, "src/lib.rs")) {
                args.push("--lib");
            } else if files.contains(&join(dir, "src/main.rs")) {
                args.push("--bins");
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
        "kt" | "java" => {
            let wrapper = manifest(path, files, "gradlew")?;
            return gradle(path, text, files, &wrapper);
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
        .filter(|p| families.contains(family(p)) && safe(p) && is_test_target(p))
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
        if is_test_target(src) {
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
    add_project_checks(changes, files, &covered, &mut commands);
    out.uncovered = changes.len().saturating_sub(covered.len());
    out.limited = changes.len() > 64
        || candidates.next().is_some()
        || bytes > MAX_READ
        || commands.len() > 24;
    add_commands(&mut out, commands);
    out
}

// A broad suggestion must never earn coverage for a file with no matching test.
fn add_project_checks(
    changes: &Names,
    files: &Names,
    covered: &Names,
    commands: &mut BTreeSet<Vec<String>>,
) {
    // Inspect paths only beyond the source-read cap, so a later subproject
    // can still get a manifest-level suggestion on a large diff.
    for src in changes.iter().take(512) {
        if covered.contains(src) || !safe(src) || !files.contains(src) || is_risk_test_path(src) {
            continue;
        }
        match ext(src) {
            "rs" => commands.extend(command(src, "", files)),
            "kt" | "java" | "kts" => {
                let Some(wrapper) = manifest(src, files, "gradlew") else {
                    continue;
                };
                let mut cmd = gradle_prefix(&wrapper);
                cmd.extend([
                    "--offline".into(),
                    "test".into(),
                    "--rerun".into(),
                    "--no-daemon".into(),
                    "--console=plain".into(),
                ]);
                commands.insert(cmd);
            }
            _ => {}
        }
    }
}

fn gradle_prefix(wrapper: &str) -> Vec<String> {
    let mut argv = vec![format!("./{wrapper}")];
    if parent(wrapper) != "." {
        argv.extend(["-p".into(), parent(wrapper).into()]);
    }
    argv
}

pub(super) fn is_gradlew(runner: &str) -> bool {
    runner == "./gradlew" || (runner.starts_with("./") && runner.ends_with("/gradlew"))
}

fn add_commands(out: &mut Plan, commands: BTreeSet<Vec<String>>) {
    for cmd in commands.into_iter().take(24) {
        // A single Gradle invocation may carry several test filters for the same task.
        if cmd.first().is_some_and(|s| is_gradlew(s))
            && let Some(split) = cmd.iter().position(|s| s == "--tests")
            && let Some(last) = out.commands.last_mut()
            && cmd.get(..split) == last.get(..split)
            && last.get(split).is_some_and(|s| s == "--tests")
        {
            last.extend(cmd.into_iter().skip(split));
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

    #[test]
    fn excludes_conftest_and_init_from_pytest_targets() {
        let files = Names::from([
            "tests/conftest.py".into(),
            "tests/__init__.py".into(),
            "tests/test_sample.py".into(),
        ]);
        let body = "import pytest\ndef test_ok():\n    assert True\n";
        assert!(!is_test_target("tests/conftest.py"));
        assert!(!is_test_target("tests/__init__.py"));
        assert!(is_test_target("tests/test_sample.py"));
        assert_eq!(command("tests/conftest.py", body, &files), None);
        assert_eq!(command("tests/__init__.py", body, &files), None);
        assert_eq!(
            command("tests/test_sample.py", body, &files),
            Some(vec![
                "python3".into(),
                "-B".into(),
                "-m".into(),
                "pytest".into(),
                "-q".into(),
                "tests/test_sample.py".into(),
            ])
        );
    }

    #[test]
    fn discovers_nested_cargo_and_gradle_manifests_without_root_cargo() {
        let files = Names::from([
            "services/core/Cargo.toml".into(),
            "services/core/src/lib.rs".into(),
            "services/core/src/worker.rs".into(),
            "services/cli/Cargo.toml".into(),
            "services/cli/src/main.rs".into(),
            "mobile/gradlew".into(),
            "mobile/app/src/main/AndroidManifest.xml".into(),
            "mobile/app/src/test/java/AlphaTest.java".into(),
            "mobile/app/src/test/java/BetaTest.java".into(),
        ]);
        assert_eq!(
            command("services/core/src/worker.rs", "", &files),
            Some(vec![
                "cargo".into(),
                "test".into(),
                "--offline".into(),
                "--manifest-path".into(),
                "services/core/Cargo.toml".into(),
                "--lib".into(),
            ])
        );
        assert_eq!(
            command("services/cli/src/main.rs", "", &files),
            Some(vec![
                "cargo".into(),
                "test".into(),
                "--offline".into(),
                "--manifest-path".into(),
                "services/cli/Cargo.toml".into(),
                "--bins".into(),
            ])
        );
        let alpha = command(
            "mobile/app/src/test/java/AlphaTest.java",
            "package demo;\nclass AlphaTest { @Test void a() {} }\n",
            &files,
        );
        let beta = command(
            "mobile/app/src/test/java/BetaTest.java",
            "package demo;\nclass BetaTest { @Test void b() {} }\n",
            &files,
        );
        assert_eq!(
            alpha,
            Some(vec![
                "./mobile/gradlew".into(),
                "-p".into(),
                "mobile".into(),
                "--offline".into(),
                ":app:testDebugUnitTest".into(),
                "--rerun".into(),
                "--no-daemon".into(),
                "--console=plain".into(),
                "--tests".into(),
                "demo.AlphaTest".into(),
            ])
        );
        let mut out = Plan::default();
        let mut cmds = BTreeSet::new();
        if let Some(c) = alpha {
            cmds.insert(c);
        }
        if let Some(c) = beta {
            cmds.insert(c);
        }
        add_commands(&mut out, cmds);
        assert_eq!(out.commands.len(), 1);
        assert_eq!(
            out.commands[0]
                .iter()
                .filter(|arg| arg.as_str() == "--tests")
                .count(),
            2
        );
    }
}
