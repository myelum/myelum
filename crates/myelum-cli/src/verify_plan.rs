//! Bounded, deterministic suggestions. No repository shell snippets.
mod runners;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use self::runners::{
    collect_graph_test_hits, command, gradle_project_cmd, has_in_crate_unit_test_module,
};
pub(super) use self::runners::{is_gradlew, is_vitest};
use crate::guard_risk_facts::is_risk_test_path;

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
pub(super) fn ext(p: &str) -> &str {
    Path::new(p)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
}
pub(super) fn stem(p: &str) -> &str {
    Path::new(p)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
}
pub(super) fn parent(p: &str) -> &str {
    p.rsplit_once('/').map_or(".", |a| a.0)
}
pub(super) fn join(root: &str, name: &str) -> String {
    if root == "." {
        name.into()
    } else {
        format!("{root}/{name}")
    }
}
pub(super) fn manifest(path: &str, files: &Names, marker: &str) -> Option<String> {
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
pub(super) fn is_test_target(path: &str) -> bool {
    is_risk_test_path(path) && !(ext(path) == "py" && matches!(stem(path), "conftest" | "__init__"))
}
pub(super) fn family(p: &str) -> &str {
    match ext(p) {
        "kt" | "java" => "jvm",
        "js" | "cjs" | "mjs" | "ts" | "tsx" | "jsx" => "js",
        other => other,
    }
}

/// Returns `true` for high-collision bare identifiers excluded from lexical/blast fallbacks.
#[must_use]
pub(crate) fn is_generic_symbol_name(name: &str) -> bool {
    matches!(
        name,
        "Result"
            | "Error"
            | "Option"
            | "Args"
            | "Plan"
            | "Config"
            | "State"
            | "Value"
            | "Context"
            | "Output"
            | "Input"
            | "Default"
            | "read"
            | "write"
            | "open"
            | "load"
            | "save"
            | "init"
            | "test"
            | "main"
            | "from"
            | "into"
            | "next"
            | "iter"
    )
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
                && (!is_generic_symbol_name(&s.name)
                    || s.name.contains("::")
                    || s.name.contains('.'))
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

struct PlanCtx<'a> {
    files: &'a Names,
    out: Plan,
    commands: BTreeSet<Vec<String>>,
    covered: Names,
    bytes: usize,
}

impl<'a> PlanCtx<'a> {
    fn new(files: &'a Names) -> Self {
        Self {
            files,
            out: Plan::default(),
            commands: BTreeSet::new(),
            covered: Names::new(),
            bytes: 0,
        }
    }

    fn apply_graph_hits(
        &mut self,
        anchors: &BTreeMap<&String, Names>,
        on_match: &mut impl FnMut(&str, &str),
    ) -> (Names, Names) {
        let mut graph_covered = Names::new();
        let mut visited_tests = Names::new();
        for (test, srcs) in collect_graph_test_hits(anchors, self.files) {
            if self.bytes > MAX_READ {
                break;
            }
            visited_tests.insert(test.clone());
            let Some(body) = read(&test, &mut self.bytes) else {
                self.out.skipped += 1;
                continue;
            };
            let Some(args) = command(&test, &body, self.files) else {
                continue;
            };
            for src in srcs {
                self.covered.insert(src.clone());
                graph_covered.insert(src.clone());
            }
            for (src, _) in anchors.iter().filter(|(src, keys)| {
                !graph_covered.contains(**src) && affinity(&test, &body, src, keys)
            }) {
                self.covered.insert((*src).clone());
            }
            on_match(&test, &body);
            self.out.matches += 1;
            self.commands.insert(args);
        }
        (graph_covered, visited_tests)
    }

    fn scan_src(
        &mut self,
        src: &'a String,
        body: &str,
        test_families: &BTreeSet<&str>,
        anchors: &mut BTreeMap<&'a String, Names>,
        on_match: &mut impl FnMut(&str, &str),
    ) {
        if is_test_target(src) {
            if let Some(cmd) = command(src, body, self.files) {
                on_match(src, body);
                self.commands.insert(cmd);
                self.covered.insert(src.clone());
            }
            return;
        }
        let in_crate_lib = ext(src) == "rs"
            && manifest(src, self.files, "Cargo.toml")
                .is_some_and(|c| has_in_crate_unit_test_module(&c, self.files));
        if ((ext(src) == "rs" && (body.contains("#[test]") || in_crate_lib)) || ext(src) == "go")
            && let Some(cmd) = command(src, body, self.files)
            && (ext(src) != "rs"
                || body.contains("#[test]")
                || cmd.last().is_some_and(|a| a == "--lib"))
        {
            on_match(src, body);
            self.commands.insert(cmd);
            self.covered.insert(src.clone());
        }
        if test_families.contains(family(src)) {
            anchors.insert(src, names(src, body));
        }
    }
}

// Hand Lens the exact test bytes that matched. Never reopen paths for hints.
pub(super) fn plan_with(
    changes: &Names,
    files: &Names,
    mut on_match: impl FnMut(&str, &str),
) -> Plan {
    let mut ctx = PlanCtx::new(files);
    let mut anchors = BTreeMap::new();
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
        let Some(body) = read(src, &mut ctx.bytes) else {
            ctx.out.skipped += 1;
            continue;
        };
        ctx.scan_src(src, &body, &test_families, &mut anchors, &mut on_match);
    }
    let (graph_covered, visited_tests) = ctx.apply_graph_hits(&anchors, &mut on_match);
    let fallback_anchors: BTreeMap<_, _> = anchors
        .iter()
        .filter(|(src, _)| !graph_covered.contains(**src))
        .map(|(k, v)| (*k, v))
        .collect();
    let mut candidates = tests.into_iter().filter(|f| {
        !visited_tests.contains(*f) && fallback_anchors.keys().any(|k| family(k) == family(f))
    });
    for test in candidates.by_ref().take(512) {
        if ctx.bytes > MAX_READ {
            break;
        }
        let Some(body) = read(test, &mut ctx.bytes) else {
            ctx.out.skipped += 1;
            continue;
        };
        let Some(args) = command(test, &body, files) else {
            continue;
        };
        let mut matched = false;
        for (src, keys) in &fallback_anchors {
            if affinity(test, &body, src, keys) {
                ctx.covered.insert((*src).clone());
                matched = true;
            }
        }
        if matched {
            on_match(test, &body);
            ctx.out.matches += 1;
            ctx.commands.insert(args);
        }
    }
    add_project_checks(changes, files, &ctx.covered, &mut ctx.commands);
    ctx.out.uncovered = changes.len().saturating_sub(ctx.covered.len());
    ctx.out.limited = changes.len() > 64
        || candidates.next().is_some()
        || ctx.bytes > MAX_READ
        || ctx.commands.len() > 24;
    let commands = std::mem::take(&mut ctx.commands);
    add_commands(&mut ctx.out, commands);
    ctx.out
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
                commands.insert(gradle_project_cmd(&wrapper));
            }
            _ => {}
        }
    }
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
        assert_eq!(runners::command("tests/conftest.py", body, &files), None);
        assert_eq!(runners::command("tests/__init__.py", body, &files), None);
        assert_eq!(
            runners::command("tests/test_sample.py", body, &files),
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
            runners::command("services/core/src/worker.rs", "", &files),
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
            runners::command("services/cli/src/main.rs", "", &files),
            Some(vec![
                "cargo".into(),
                "test".into(),
                "--offline".into(),
                "--manifest-path".into(),
                "services/cli/Cargo.toml".into(),
                "--bins".into(),
            ])
        );
        let alpha = runners::command(
            "mobile/app/src/test/java/AlphaTest.java",
            "package demo;\nclass AlphaTest { @Test void a() {} }\n",
            &files,
        );
        let beta = runners::command(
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
