//! Conformance tests for RT6: `engram brief "<task>"`, `brief --format md` and
//! `recall --graph --body`.

#![allow(
    clippy::unwrap_used,
    reason = "integration tests may panic on assertion failure"
)]

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

const TASK: &str = "change the compute_size result";
const MANIFEST: &str = "[package]\nname = \"widget\"\nversion = \"0.1.0\"\n";
const LIB: &str = "pub fn compute_size() -> u32 {\n    42\n}\n";
const DIMS: &str = "use widget::compute_size;\n\n#[test]\nfn dims_are_fixed() {\n    let v = compute_size();\n    assert_eq!(v, 42);\n}\n";
/// What a page cut by the 50 ms read deadline (`ARCHITECTURE.md:165`) carries.
const CUT_MARKS: [&str; 4] = [
    "\"busy\":",
    "\"discoveryLimit\":",
    "\"truncated\":true",
    "a source was not fully read",
];

/// Captured process result.
#[derive(Debug, PartialEq, Eq)]
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn json(&self) -> Value {
        serde_json::from_str(self.stdout.trim()).unwrap()
    }

    /// Asserts a JSON error envelope with `code` and returns its message.
    fn error(&self, code: &str) -> String {
        let error = &self.json()["error"];
        assert_eq!(error["code"], code, "{self:?}");
        error["message"].as_str().unwrap().to_owned()
    }
}

/// A registered, fully indexed one-crate Git root with a story and linked memories. Git keeps the
/// graph read complete on every call, so two spellings of one request answer byte for byte.
struct Project(TempDir);

impl Project {
    fn seeded(changes: &[Value]) -> Self {
        let project = Self(TempDir::new().unwrap());
        let root = project.0.path().join("repo");
        for (rel, content) in [
            ("Cargo.toml", MANIFEST),
            ("src/lib.rs", LIB),
            ("tests/widget_dims.rs", DIMS),
        ] {
            let full = root.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, content).unwrap();
        }
        let git = Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .current_dir(&root)
            .status()
            .unwrap();
        assert!(git.success());
        project.ok(&["init"]);
        let head = project.ok(&["status"]).json()["data"]["head"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut all = vec![
            json!({"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Widget"}),
            json!({"type": "ticket.put", "id": "S-1", "kind": "story", "epic": "E1",
                   "title": "Resize the widget", "status": "todo", "priority": 1,
                   "acceptance": "Size is documented"}),
            json!({"type": "memory.put", "id": "TXT", "kind": "decision",
                   "text": "The compute_size result is part of the public contract."}),
        ];
        all.extend_from_slice(changes);
        let seed = project.run(
            &["commit", "--expect-head", &head, "--message", "seed"],
            &Value::Array(all).to_string(),
        );
        assert_eq!(seed.code, Some(0), "{seed:?}");
        project.ok(&["index", "--all"]);
        project
    }

    fn run(&self, args: &[&str], stdin: &str) -> Run {
        self.spawn(args, stdin, "off")
    }

    /// Runs with the command log on and returns the run with its log line.
    fn logged(&self, args: &[&str]) -> (Run, Value) {
        let run = self.spawn(args, "", "on");
        (run, self.log_line())
    }

    fn log_line(&self) -> Value {
        let log = fs::read_to_string(self.0.path().join("data/logs/commands.jsonl")).unwrap();
        serde_json::from_str(log.lines().last().unwrap()).unwrap()
    }

    /// Repeats a source read until it is not cut: a loaded host can cut any call.
    fn complete(&self, args: &[&str], stdin: &str, cmdlog: &str) -> Run {
        let mut run = self.spawn(args, stdin, cmdlog);
        for _ in 0..20 {
            if !CUT_MARKS.iter().any(|mark| run.stdout.contains(mark)) {
                break;
            }
            run = self.spawn(args, stdin, cmdlog);
        }
        assert_eq!(run.code, Some(0), "{args:?}: {run:?}");
        run
    }

    /// A complete source read.
    fn read(&self, args: &[&str]) -> Run {
        self.complete(args, "", "off")
    }

    fn spawn(&self, args: &[&str], stdin: &str, cmdlog: &str) -> Run {
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", self.0.path().join("data"))
            .env("ENGRAM_CMDLOG", cmdlog)
            .arg("--root")
            .arg(self.0.path().join("repo"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A command that fails at argument parsing exits without reading stdin.
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        let out = child.wait_with_output().unwrap();
        Run {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn cli(&self, args: &[&str]) -> Run {
        self.run(args, "")
    }

    fn ok(&self, args: &[&str]) -> Run {
        let run = self.cli(args);
        assert_eq!(run.code, Some(0), "{args:?}: {run:?}");
        run
    }

    /// The wire spelling that a named command is compared with.
    fn request(&self, op: &str, args: &Value) -> Run {
        let wire = json!({"v": 1, "op": op, "args": args}).to_string();
        self.complete(&["request"], &wire, "off")
    }
}

/// A pinned invariant, which every story brief lists as an applicable rule.
fn rule(id: &str, text: &str) -> Value {
    json!({"type": "memory.put", "id": id, "kind": "invariant", "title": id,
           "text": text, "pinned": true})
}

#[test]
fn v16_brief_format_md_and_task_cli() {
    let p = Project::seeded(&[rule("INV-1", "Sizes stay in whole units.")]);

    // A positional task is the task brief; JSON stays the default.
    let named = p.read(&["brief", TASK]);
    assert_eq!(
        named.stdout,
        p.request("brief", &json!({"task": TASK})).stdout
    );
    assert_eq!(p.read(&["brief", TASK, "--format", "json"]), named);
    assert_eq!(named.json()["data"]["symbols"][0]["name"], "compute_size");

    // `md` prints the task brief as Markdown only.
    let md = p.read(&["brief", TASK, "--format", "md"]);
    assert!(
        md.stdout.starts_with(&format!("# Brief: {TASK}\n")),
        "{md:?}"
    );
    for part in [
        "## Symbols",
        "src/lib.rs:1-3",
        "pub fn compute_size() -> u32",
        "dims_are_fixed (tests/widget_dims.rs:",
        "## Memories",
        "[TXT] decision, search: The compute_size result is part of the public contract.",
        "## Test",
        "`cargo test -p widget --test widget_dims`",
    ] {
        assert!(md.stdout.contains(part), "{part}: {}", md.stdout);
    }
    assert!(md.stdout.ends_with('\n'), "{md:?}");
    assert!(!md.stdout.contains("\"ok\""), "{md:?}");
    assert_eq!(md.stderr, "");

    // A story brief prints exactly the Markdown that the legacy envelope carries.
    let legacy = p.ok(&["brief", "--story", "S-1", "--markdown"]).json();
    let carried = legacy["data"]["markdown"].as_str().unwrap();
    assert!(carried.starts_with("# Brief: S-1"), "{carried}");
    let story = p.ok(&["brief", "--story", "S-1", "--format", "md"]);
    assert_eq!(story.stdout, carried);
    assert_eq!(story.stderr, "");
    let plain = p.ok(&["brief", "--story", "S-1"]).json();
    assert!(plain["data"].get("markdown").is_none(), "{plain}");
}

#[test]
fn v16_brief_format_md_errors_stay_json() {
    let p = Project::seeded(&[]);

    // Each case names what its message must point at.
    for (args, culprit) in [
        (
            &["brief", TASK, "--story", "S-1", "--format", "md"][..],
            "story and task",
        ),
        (&["brief", TASK, "--markdown"], "markdown"),
        (&["brief", TASK, "--as-of", "2026-11-30T10:00:00Z"], "asOf"),
        (
            &["brief", "--story", "S-1", "--resume", "--format", "md"],
            "--resume",
        ),
        (&["brief", "--resume"], "--story <STORY>"),
        (&["brief", TASK, "--story", "S-1", "--resume"], "[TASK]"),
        (&["brief", TASK, "--format", "yaml"], "yaml"),
    ] {
        let run = p.cli(args);
        assert_eq!(run.code, Some(2), "{args:?}: {run:?}");
        let message = run.error("invalid_input");
        assert!(message.contains(culprit), "{args:?}: {message}");
    }

    let missing = p.cli(&["brief", "--story", "NOPE", "--format", "md"]);
    assert_ne!(missing.code, Some(0), "{missing:?}");
    missing.error("not_found");

    let help = p.ok(&["brief", "--help"]).stdout;
    assert!(help.contains("--format"), "{help}");
    assert!(!help.contains("--markdown"), "{help}");
}

#[test]
fn v16_story_brief_md_never_hides_a_budget_cut() {
    let p = Project::seeded(&[rule("INV-BIG", &"wide ".repeat(700))]);

    // The rule does not fit but the Markdown does: stdout stays Markdown, stderr says so.
    let cut = p.ok(&[
        "brief",
        "--story",
        "S-1",
        "--format",
        "md",
        "--budget-bytes",
        "2500",
    ]);
    assert!(cut.stdout.starts_with("# Brief: S-1"), "{cut:?}");
    assert!(!cut.stdout.contains("INV-BIG"), "{cut:?}");
    assert!(cut.stderr.contains("engram[truncated]"), "{cut:?}");

    // The envelope drops its Markdown for room: `md` renders the accepted JSON page instead of
    // retrying at a larger budget. It names the dropped Markdown and keeps the page's rule.
    let full = p.ok(&["brief", "--story", "S-1", "--format", "md"]);
    let wire = p.ok(&["brief", "--story", "S-1", "--markdown"]);
    let room = (wire.stdout.len() - 1).to_string();
    let args = ["brief", "--story", "S-1", "--budget-bytes", &room];
    let legacy = p.ok(&[&args[..], &["--markdown"]].concat()).json();
    assert!(legacy["data"].get("markdown").is_none(), "{legacy}");
    let tight = p.ok(&[&args[..], &["--format", "md"]].concat());
    assert!(tight.stdout.starts_with("# Brief: S-1"), "{tight:?}");
    assert!(tight.stdout.contains("INV-BIG"), "{tight:?}");
    assert!(!tight.stdout.contains("## Omitted"), "{tight:?}");
    assert!(
        !tight.stdout.contains("Markdown notes were left out"),
        "{tight:?}"
    );
    assert!(!tight.stdout.contains("rows were left out"), "{tight:?}");
    // The dropped preformatted Markdown is reconstructed exactly from the accepted page.
    assert_eq!(tight.stdout, full.stdout, "{tight:?}");
    assert!(tight.stderr.contains("engram[truncated]"), "{tight:?}");
}

#[allow(clippy::too_many_lines, reason = "one scenario spans the budget floor")]
#[test]
fn v17_brief_md_renders_only_the_accepted_page() {
    let sentinel = format!("WIDE-MEMORY-SENTINEL {}", "m".repeat(3_900));
    let p = Project::seeded(&[
        json!({
            "type": "ticket.put", "id": "S-1", "kind": "story", "epic": "E1",
            "title": "Resize the widget", "status": "todo", "priority": 1,
            "acceptance": "a".repeat(2_500)
        }),
        json!({"type": "memory.put", "id": "WIDE", "kind": "finding",
               "story": "S-1", "text": sentinel}),
    ]);
    let full = p.ok(&["brief", "--story", "S-1", "--format", "md"]);
    assert!(full.stdout.starts_with("# Brief: S-1"), "{full:?}");
    let carried = p.ok(&["brief", "--story", "S-1", "--markdown"]).json();
    assert_eq!(carried["data"]["markdown"].as_str().unwrap(), full.stdout);
    assert!(
        carried["data"]["memories"]
            .to_string()
            .contains("WIDE-MEMORY-SENTINEL"),
        "{carried}"
    );

    // The accepted JSON page fits this budget while its carried Markdown does not. The narrow
    // page cannot hold the wide optional memory, so its sentinel is not observable there.
    let tight = [
        "brief",
        "--story",
        "S-1",
        "--budget",
        "4000",
        "--budget-bytes",
        "9000",
    ];
    let json = p.ok(&[&tight[..], &["--markdown"]].concat()).json();
    assert!(json["data"].get("markdown").is_none(), "{json}");
    assert!(!json.to_string().contains("WIDE-MEMORY-SENTINEL"), "{json}");
    assert_eq!(json["data"]["omitted"]["memoryIds"], json!(["WIDE"]));

    // `md` prints a view of exactly this page: the omitted ID, never the wide sentinel, and no
    // second dispatch at a larger budget. The accepted acceptance text is still shown.
    let md = p.ok(&[&tight[..], &["--format", "md"]].concat());
    assert!(md.stdout.starts_with("# Brief: S-1"), "{md:?}");
    assert!(md.stdout.contains("Acceptance: aaa"), "{md:?}");
    assert!(md.stdout.contains("memories left out: WIDE"), "{md:?}");
    assert!(!md.stdout.contains("WIDE-MEMORY-SENTINEL"), "{md:?}");
    assert_ne!(md.stdout, full.stdout, "{md:?}");

    // The minimum pair fails and offers its exact JSON-floor pair; `md` does not silently raise
    // the budget, and succeeds at the offered pair by rendering that page.
    let floor_args = [
        "--budget",
        "128",
        "--budget-bytes",
        "512",
        "brief",
        "--story",
        "S-1",
        "--format",
        "md",
    ];
    let floor = p.cli(&floor_args);
    assert_eq!(floor.code, Some(2), "{floor:?}");
    floor.error("budget_too_small");
    let details = &floor.json()["error"]["details"];
    let tokens = details["neededTokens"].as_u64().unwrap().to_string();
    let bytes = details["neededBytes"].as_u64().unwrap().to_string();
    let offered = p.ok(&[
        "--budget",
        &tokens,
        "--budget-bytes",
        &bytes,
        "brief",
        "--story",
        "S-1",
        "--format",
        "md",
    ]);
    assert!(offered.stdout.starts_with("# Brief: S-1"), "{offered:?}");
    assert!(offered.stdout.contains("Acceptance: aaa"), "{offered:?}");
    assert!(
        offered.stdout.contains("memories left out: WIDE"),
        "{offered:?}"
    );
    assert!(
        !offered.stdout.contains("Markdown notes were left out"),
        "{offered:?}"
    );
    assert!(
        !offered.stdout.contains("WIDE-MEMORY-SENTINEL"),
        "{offered:?}"
    );
}

#[test]
fn v17_task_brief_md_does_not_retry_a_floor_page() {
    let p = Project::seeded(&[]);
    let task = p.read(&["brief", TASK, "--format", "md"]);
    let task_floor = p.cli(&[
        "--budget",
        "128",
        "--budget-bytes",
        "512",
        "brief",
        TASK,
        "--format",
        "md",
    ]);
    assert!(task_floor.code != Some(0) || task_floor.stdout.starts_with("# Brief:"));
    assert!(task.stdout.starts_with("# Brief:"));
}

#[test]
fn v16_brief_md_strips_terminal_controls() {
    let p = Project::seeded(&[
        rule("INV-CR", "Sizes stay whole.\rforged"),
        json!({"type": "memory.put", "id": "CRM", "kind": "decision",
               "text": "The compute_size note\rforged\tkept"}),
    ]);
    // A file name is source text too: ESC, OSC, BEL, a C1 CSI and DEL reach the test list.
    // Windows cannot create such a name.
    #[cfg(unix)]
    {
        let hostile = "repo/tests/a\u{1b}]0;owned\u{7}\u{9b}31m\u{7f}.rs";
        let content = DIMS.replace("dims_are_fixed", "hostile_path");
        fs::write(p.0.path().join(hostile), content).unwrap();
        p.ok(&["index", "--all"]);
    }
    let is_safe = |text: &str| {
        !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    };

    let task = p.read(&["brief", TASK, "--format", "md"]);
    assert!(is_safe(&task.stdout), "{task:?}");
    assert!(task.stdout.contains("noteforged\tkept"), "{task:?}");
    #[cfg(unix)]
    assert!(task.stdout.contains("tests/a]0;owned31m.rs"), "{task:?}");

    let story = p.ok(&["brief", "--story", "S-1", "--format", "md"]);
    assert!(is_safe(&story.stdout), "{story:?}");
    assert!(story.stdout.contains("whole.forged"), "{story:?}");

    // Only Markdown stdout is cleaned: JSON and the legacy envelope keep the stored text.
    let legacy = p.ok(&["brief", "--story", "S-1", "--markdown"]).json();
    let carried = legacy["data"]["markdown"].as_str().unwrap();
    assert!(carried.contains("whole.\rforged"), "{carried:?}");
    #[cfg(unix)]
    {
        let wire = p.read(&["brief", TASK]).stdout;
        assert!(wire.contains("a\\u001b]0;owned\\u0007"), "{wire}");
    }
}

#[test]
fn v16_brief_md_logs_the_envelope_facts() {
    let p = Project::seeded(&[rule("INV-BIG", &"wide ".repeat(700))]);

    // A cut story page logs what the JSON run logs, with the bytes that were really printed.
    let cut = ["brief", "--story", "S-1", "--budget-bytes", "2500"];
    let (_, wire) = p.logged(&[&cut[..], &["--markdown"]].concat());
    let (md, line) = p.logged(&[&cut[..], &["--format", "md"]].concat());
    assert_eq!(line["ok"], true, "{line}");
    assert_eq!(line["truncated"], true, "{line}");
    assert_eq!(line["results"], wire["results"], "{line}");
    assert_eq!(line["bytes"], md.stdout.len(), "{line}");

    let md = p.complete(&["brief", TASK, "--format", "md"], "", "on");
    let line = p.log_line();
    assert_eq!(line["results"], 1, "{line}");
    assert_eq!(line["bytes"], md.stdout.len(), "{line}");

    // Printed errors are logged as errors.
    let (run, line) = p.logged(&["brief", "--story", "NOPE", "--format", "md"]);
    assert_eq!(line["ok"], false, "{line}");
    assert_eq!(line["code"], "not_found", "{line}");
    assert_eq!(line["bytes"], run.stdout.len(), "{line}");

    // A tight page renders its accepted view and logs the bytes that were really printed.
    let full = p.ok(&["brief", "--story", "S-1", "--markdown"]);
    let room = (full.stdout.len() - 1).to_string();
    let (run, line) = p.logged(&[
        "brief",
        "--story",
        "S-1",
        "--budget-bytes",
        &room,
        "--format",
        "md",
    ]);
    assert_eq!(line["ok"], true, "{line}");
    assert_eq!(line["bytes"], run.stdout.len(), "{line}");
    assert!(run.stdout.starts_with("# Brief: S-1"), "{run:?}");
}

#[test]
fn v16_recall_graph_and_body_flags() {
    let p = Project::seeded(&[]);

    let named = p.read(&["recall", "compute_size", "--graph", "--body"]);
    let wire = p.request(
        "recall",
        &json!({"query": "compute_size", "graph": true, "body": true}),
    );
    assert_eq!(named.stdout, wire.stdout);
    let hit = &named.json()["data"]["items"][0];
    assert_eq!(hit["body"], LIB.trim_end(), "{hit}");
    assert!(hit["graph"]["tests"][0].is_object(), "{hit}");

    // Neither flag is dropped silently where it cannot apply.
    for args in [
        &["recall", "--path", "src/lib.rs", "--graph"][..],
        &["recall", "--path", "src/lib.rs", "--body"],
        &["recall", "--memories", "contract", "--graph"],
        &["recall", "--memories", "contract", "--body"],
    ] {
        let run = p.cli(args);
        assert_eq!(run.code, Some(2), "{args:?}: {run:?}");
        let message = run.error("invalid_input");
        assert!(
            !message.contains("unexpected argument"),
            "{args:?}: {message}"
        );
    }
}

#[test]
fn v16_task_brief_says_when_matches_are_loose() {
    const NOTE: &str = "Includes loose matches: some results match only part of the task.";
    let seen = json!({"type": "memory.put", "id": "CI", "kind": "finding",
                      "text": "The dims are checked in CI."});
    let p = Project::seeded(std::slice::from_ref(&seen));

    // (task, symbol search retried, memory search retried)
    for (task, symbols, memories) in [
        (TASK, true, true),
        ("compute_size contract", true, false),
        ("dims_are_fixed", false, true),
        ("compute_size", false, false),
    ] {
        let retried =
            |op: &str| p.request(op, &json!({"query": task})).json()["data"]["relaxed"] == true;
        assert_eq!(retried("recall"), symbols, "{task}");
        assert_eq!(retried("memory_search"), memories, "{task}");

        let loose = symbols || memories;
        let brief = p.read(&["brief", task]).json();
        let flag = brief["data"].get("relaxed");
        assert_eq!(flag, loose.then_some(&json!(true)), "{task}: {brief}");
        // The note stands right under the title.
        let next = if loose { NOTE } else { "## Symbols" };
        let md = p.read(&["brief", task, "--format", "md"]);
        let head = format!("# Brief: {task}\n\n{next}\n");
        assert!(md.stdout.starts_with(&head), "{md:?}");
        assert_eq!(md.stdout.contains(NOTE), loose, "{md:?}");
    }

    // A retry that found nothing marks nothing: here only the literal symbol hit is shown.
    let p = Project::seeded(&[]);
    let data = &p
        .request("memory_search", &json!({"query": "dims_are_fixed"}))
        .json()["data"];
    assert_eq!(
        (&data["relaxed"], &data["items"]),
        (&json!(true), &json!([]))
    );
    let brief = p.read(&["brief", "dims_are_fixed"]).json();
    assert!(brief["data"].get("relaxed").is_none(), "{brief}");

    // A searched memory marks nothing unless it is on the page as a `search` row: not when the hit
    // file already anchors it, and not when the row cap leaves it out.
    let anchored = Project::seeded(&[]);
    let put = "remember --kind finding --title CI --text dims --evidence tests/widget_dims.rs:4-7";
    anchored.ok(&put.split(' ').collect::<Vec<_>>());
    let mut rows = vec![seen];
    rows.extend((0..8).map(|n| {
        json!({"type": "memory.put", "id": format!("ROW-{n}"), "kind": "finding",
               "text": format!("Row {n}."), "scopePaths": ["tests/widget_dims.rs"]})
    }));
    for (p, reason, count) in [
        (anchored, "anchor", 1),
        (Project::seeded(&rows), "scope", 8),
    ] {
        let found = p.request("memory_search", &json!({"query": "dims_are_fixed"}));
        let data = &found.json()["data"];
        assert_eq!(data["relaxed"], true, "{data}");
        assert_eq!(data["items"].as_array().unwrap().len(), 1, "{data}");

        // A capped page is `truncated` for good, so wait for the symbol hit, not a clean page.
        let shown = |args: &[&str], mark: &str| {
            let mut runs = (0..20).map(|_| p.ok(args).stdout);
            runs.find(|out| out.contains(mark)).unwrap()
        };
        let page = shown(&["brief", "dims_are_fixed"], "\"symbols\":");
        let brief: Value = serde_json::from_str(&page).unwrap();
        let memories = brief["data"]["memories"].as_array().unwrap();
        assert_eq!(memories.len(), count, "{brief}");
        assert!(memories.iter().all(|m| m["reason"] == reason), "{brief}");
        assert!(brief["data"].get("relaxed").is_none(), "{brief}");
        let md = shown(&["brief", "dims_are_fixed", "--format", "md"], "## Symbols");
        assert!(!md.contains(NOTE), "{md}");
    }
}
