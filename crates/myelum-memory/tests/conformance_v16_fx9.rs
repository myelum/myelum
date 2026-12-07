//! Conformance tests for FX9: story packets omit drafts, and Markdown views print stored memory
//! and handoff text without active images or raw HTML.

#![allow(
    clippy::unwrap_used,
    reason = "integration tests may panic on assertion failure"
)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use engram::core::task_brief::{render_dirty_brief_markdown, render_task_brief_markdown};
use serde_json::{Value, json};
use tempfile::TempDir;

fn engram(root: &Path, data: &Path, args: &[&str], stdin: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_engram"))
        .env("ENGRAM_DATA_DIR", data)
        .arg("--root")
        .arg(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that fails at argument parsing exits without reading stdin.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// A registered Git root with two source files, story `S-1` and the given memory changes.
struct Project(TempDir);

impl Project {
    fn seeded(changes: impl FnOnce(&Self) -> Vec<Value>) -> Self {
        let project = Self(TempDir::new().unwrap());
        let root = project.0.path().join("repo");
        for rel in ["src/hidden/a.rs", "src/shown/b.rs"] {
            let full = root.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, format!("// {rel}\n")).unwrap();
        }
        let git = Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .current_dir(&root)
            .status()
            .unwrap();
        assert!(git.success());
        project.run(&["init"], "");
        let head = project.json(&["status"])["data"]["head"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut all = vec![
            json!({"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Packets"}),
            json!({"type": "ticket.put", "id": "S-1", "kind": "story", "epic": "E1",
                   "title": "Read the packet", "status": "todo", "priority": 1}),
        ];
        all.extend(changes(&project));
        project.run(
            &["commit", "--expect-head", &head, "--message", "seed"],
            &Value::Array(all).to_string(),
        );
        project
    }

    fn run(&self, args: &[&str], stdin: &str) -> String {
        let root = self.0.path().join("repo");
        engram(&root, &self.0.path().join("data"), args, stdin)
    }

    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(self.run(args, "").trim()).unwrap()
    }

    fn evidence(&self, rel: &str) -> Value {
        let out = Command::new("git")
            .args(["hash-object", rel])
            .current_dir(self.0.path().join("repo"))
            .output()
            .unwrap();
        assert!(out.status.success());
        let blob = String::from_utf8(out.stdout).unwrap();
        json!({"path": rel, "blob": format!("sha1:{}", blob.trim())})
    }
}

fn ids(rows: &Value) -> Vec<&str> {
    rows.as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect()
}

fn scoped_rule(id: &str, scope: &str) -> Value {
    json!({"type": "memory.put", "id": id, "kind": "invariant", "text": format!("rule {scope}"),
           "pinned": true, "scopePaths": [scope]})
}

#[test]
fn v16_fx9_story_packets_omit_drafts_and_their_paths() {
    let project = Project::seeded(|p| {
        vec![
            scoped_rule("RULE-HIDDEN", "src/hidden/"),
            scoped_rule("RULE-SHOWN", "src/shown/"),
            json!({"type": "memory.put", "id": "DRAFT", "kind": "finding", "text": "unreviewed",
                   "story": "S-1", "draft": true, "evidence": p.evidence("src/hidden/a.rs")}),
            json!({"type": "memory.put", "id": "KEPT", "kind": "finding", "text": "reviewed",
                   "story": "S-1", "evidence": p.evidence("src/shown/b.rs")}),
        ]
    });

    let resume = project.json(&["resume", "--story", "S-1"]);
    assert_eq!(ids(&resume["data"]["memories"]), ["KEPT"], "{resume}");
    assert_eq!(ids(&resume["data"]["constraints"]), ["RULE-SHOWN"]);

    let brief = project.json(&["brief", "--story", "S-1"]);
    assert_eq!(ids(&brief["data"]["memories"]), ["KEPT"], "{brief}");
    assert_eq!(ids(&brief["data"]["applicableRules"]), ["RULE-SHOWN"]);
    assert_eq!(brief["data"]["excludedScopedRules"], 1);
}

#[test]
fn v16_fx9_story_brief_markdown_is_inert() {
    let project = Project::seeded(|_| {
        vec![
            json!({"type": "memory.put", "id": "RULE", "kind": "invariant", "pinned": true,
                    "text": "see ![r](https://e.example/r.png) and keep `Vec<u8>`"}),
        ]
    });
    project.run(
        &[
            "handoff-save",
            "--story",
            "S-1",
            "--summary",
            "left <img src=https://e.example/h.png>",
        ],
        "",
    );

    let md = project.run(&["brief", "--story", "S-1", "--format", "md"], "");

    assert!(
        md.contains("see \\![r](https://e.example/r.png) and keep `Vec<u8>`\n"),
        "{md}"
    );
    assert!(
        md.contains("left \\<img src=https://e.example/h.png>\n"),
        "{md}"
    );
}

/// The Markdown of one dirty-tree page whose only memory holds `text`, without the fixed prefix.
fn shown(text: &str) -> String {
    let page = json!({"data": {"files": [{"path": "a.rs", "memories": [
        {"id": "M", "kind": "finding", "reason": "anchor", "text": text}]}]}});
    let md = render_dirty_brief_markdown(&page);
    let prefix = "# Brief: working tree\n\n## Files\n### a.rs\n- [M] finding, anchor: ";
    md.strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix('\n'))
        .unwrap()
        .to_owned()
}

#[test]
fn v16_fx9_task_and_dirty_markdown_are_inert() {
    let hostile = "![i](https://e.example/i.png) <img src=x onerror=y>";
    let inert = "\\![i](https://e.example/i.png) \\<img src=x onerror=y>";
    let memory = json!({"id": "M", "kind": "finding", "reason": "search",
                        "title": hostile, "text": hostile});
    let quirks = json!([{"id": "Q-1", "text": hostile}]);

    let task = render_task_brief_markdown(&json!({"data": {
        "task": "t", "memories": [memory], "quirks": quirks}}));
    assert_eq!(
        task,
        format!(
            "# Brief: t\n\n## Memories\n- [M] finding, search: {inert}: {inert}\n\
             \n## Machine Quirks\n- [Q-1] {inert}\n"
        )
    );

    let dirty = render_dirty_brief_markdown(&json!({"data": {"latestHandoff": {
        "at": "now", "summary": hostile, "nextSteps": [hostile], "verification": hostile}}}));
    assert_eq!(
        dirty,
        format!(
            "# Brief: working tree\n\n## Latest Handoff\n- now: {inert}\n- Next: {inert}\n\
             - Verification: {inert}\n"
        )
    );
}

#[test]
fn v16_fx9_markdown_keeps_inert_text_byte_identical() {
    for text in [
        "use `Vec<String>` and `![x](y)` here",
        "``a ` <img> `` stays code",
        "a < b, x <= y, <- and <<, Result<(), E>, a != [0]",
        "see <https://e.example/a> or <admin@example.com>",
        "already \\![escaped](x) and \\<img>",
        "[link](https://e.example) | table-free | pipe",
        "#[derive(Debug)] and *emphasis* & entities &lt;img>",
    ] {
        assert_eq!(shown(text), text);
    }
}

#[test]
fn v16_fx9_markdown_neutralises_what_only_looks_like_code_or_escaped() {
    for (text, expected) in [
        // An even backslash run leaves the construct active.
        ("\\\\![x](u) \\\\<img>", "\\\\\\![x](u) \\\\\\<img>"),
        // Closing tags, comments and processing instructions start raw HTML too.
        ("</p> <!-- c --> <?php ?>", "\\</p> \\<!-- c --> \\<?php ?>"),
        // A code span that opens on an earlier line shifts the later pairs.
        ("a ` b\n` <img> ` c", "a ` b\n  ` \\<img> ` c"),
        // An escaped backtick opens no code span.
        ("\\` <img> `", "\\` \\<img> `"),
        // A link title can hold the backtick that seems to open a span.
        ("[a](u \"`\") <img> `", "[a](u \"`\") \\<img> `"),
        // A table cell ends before the span closes.
        (
            "h | i\n--|--\n` | <img> `",
            "h | i\n  --|--\n  ` | \\<img> `",
        ),
        // A control character hides the construct until the terminal filter removes it.
        ("!\u{7}[x](u) <\u{1b}img>", "\\![x](u) \\<img>"),
        // A carriage return splits an image for the matcher but not for the terminal.
        ("!\r[x](u) \\\r<img>", "\\![x](u) \\<img>"),
        // A backtick inside an autolink must not open a span.
        ("<http://a/`> ` <img> ` `", "\\<http://a/`> ` \\<img> ` `"),
        // A later unmatched backtick makes some parsers misread the span before it.
        ("[`<c>`:`", "[`\\<c>`:`"),
        // A colon does not make a tag an autolink when spaces follow.
        ("<a:b onclick=c>", "\\<a:b onclick=c>"),
    ] {
        assert_eq!(shown(text), expected, "{text:?}");
    }
}

#[test]
fn v16_fx11_commit_summaries_are_inert() {
    let md = render_task_brief_markdown(&json!({"data": {"task": "t", "commits": [
        {"id": "abc1234", "time": "now", "summary": "![x](https://e.example/i.png) <img>"}]}}));

    assert_eq!(
        md,
        "# Brief: t\n\n## Recent Commits\n- abc1234 now: \\![x](https://e.example/i.png) \\<img>\n"
    );
}

#[test]
fn v16_fx11_paths_and_branch_names_are_inert() {
    let (path, inert) = ("![i](u)<b>.rs", "\\![i](u)\\<b>.rs");
    let location = json!({"name": "n", "path": path, "line": 1});

    let task = render_task_brief_markdown(&json!({"data": {
        "task": "t",
        "symbols": [{"name": "s", "kind": "fn", "path": path, "firstLine": 1, "lastLine": 2,
                     "signature": "fn s()", "graph": {"callers": [location]}}],
        "test": location}}));
    assert_eq!(
        task,
        format!(
            "# Brief: t\n\n## Symbols\n### s (fn) {inert}:1-2\n`fn s()`\n\
             - Callers: n ({inert}:1)\n\n## Test\n- n ({inert}:1)\n"
        )
    );

    let dirty = render_dirty_brief_markdown(&json!({"data": {
        "branch": "wip<script>", "modified": [path], "deleted": [path], "untracked": [path],
        "files": [{"path": path}]}}));
    assert_eq!(
        dirty,
        format!(
            "# Brief: working tree\n\nBranch: wip\\<script>\n\n## Modified\n- {inert}\n\
             \n## Deleted\n- {inert}\n\n## Untracked\n- {inert}\n\n## Files\n### {inert}\n"
        )
    );
}

#[test]
fn v16_fx11_story_packets_omit_expired_and_superseded_memories() {
    // `expiresAt` must be in the future at commit time, so the reads move past it with `--as-of`.
    const BEFORE_EXPIRY: &str = "2097-01-01T00:00:00Z";
    const AFTER_EXPIRY: &str = "2099-01-01T00:00:00Z";
    let project = Project::seeded(|p| {
        let finding = |id: &str, file: &str| {
            json!({"type": "memory.put", "id": id, "kind": "finding", "text": format!("note {id}"),
                   "story": "S-1", "evidence": p.evidence(file)})
        };
        let mut expired = finding("EXPIRED", "src/hidden/a.rs");
        expired["expiresAt"] = json!("2098-01-01T00:00:00Z");
        let mut kept = finding("KEPT", "src/shown/b.rs");
        kept["supersedes"] = json!(["OLD"]);
        vec![
            scoped_rule("RULE-HIDDEN", "src/hidden/"),
            scoped_rule("RULE-SHOWN", "src/shown/"),
            expired,
            finding("OLD", "src/hidden/a.rs"),
            kept,
        ]
    });
    let read =
        |command: &str, as_of: &str| project.json(&[command, "--story", "S-1", "--as-of", as_of]);

    let live = read("resume", BEFORE_EXPIRY);
    assert_eq!(
        ids(&live["data"]["memories"]),
        ["EXPIRED", "KEPT"],
        "{live}"
    );

    let resume = read("resume", AFTER_EXPIRY);
    assert_eq!(ids(&resume["data"]["memories"]), ["KEPT"], "{resume}");
    assert_eq!(ids(&resume["data"]["constraints"]), ["RULE-SHOWN"]);

    let brief = read("brief", AFTER_EXPIRY);
    assert_eq!(ids(&brief["data"]["memories"]), ["KEPT"], "{brief}");
    assert_eq!(ids(&brief["data"]["applicableRules"]), ["RULE-SHOWN"]);
}

#[test]
fn v16_fx12_symbol_signatures_are_inert() {
    let shown = |signature: &str| {
        render_task_brief_markdown(&json!({"data": {"task": "t", "symbols": [
            {"name": "f", "kind": "fn", "path": "a.ts", "firstLine": 1, "lastLine": 1,
             "signature": signature}]}}))
    };
    let head = "# Brief: t\n\n## Symbols\n### f (fn) a.ts:1-1\n";
    // The signature's own backticks close the code span early.
    assert_eq!(
        shown("function f(a = `<img src=x>`)"),
        format!("{head}`function f(a = `\\<img src=x>`)`\n")
    );
    // Generics inside a closed code span stay byte-identical.
    for signature in [
        "pub fn f<T: Into<Vec<u8>>>(x: T) -> Option<T>",
        "type A<T> = Map<`...`, T>;",
    ] {
        assert_eq!(shown(signature), format!("{head}`{signature}`\n"));
    }
}

#[test]
fn v16_fx12_task_text_and_dirty_symbol_names_are_inert() {
    let task = render_task_brief_markdown(&json!({"data": {"task": "<img src=x>"}}));
    assert_eq!(task, "# Brief: \\<img src=x>\n");

    let dirty = render_dirty_brief_markdown(&json!({"data": {"files": [
        {"path": "a.js", "symbols": ["\"<img src=x>\""]}]}}));
    assert_eq!(
        dirty,
        "# Brief: working tree\n\n## Files\n### a.js\n- Symbols: \"\\<img src=x>\"\n"
    );
}
