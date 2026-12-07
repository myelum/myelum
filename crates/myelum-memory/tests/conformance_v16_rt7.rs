//! Conformance tests for RT7: `brief` with no story and no task summarises the dirty worktree: the
//! changed files with their memories and outline names, plus the latest handoff.
//! Fail-closed cases live in `conformance_v16_rt7_confine.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests may panic on assertion failure and run multi-step commit flows"
)]

mod rt7_common;

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;

use engram::contract::{ErrorCode, decode_and_validate_request, format_utc_timestamp};
use engram::source::git::{BlobHashAlg, hash_working_blob};
use rt7_common::{LIB, Project, T0, git, list, put, seeded_repo, write};
use serde_json::{Value, json};

const HINT: &str = "engram brief \"<task>\" or engram brief --story <ID>";
const LIB_EDITED: &str = "pub fn compute_size() -> u32 {\n    43\n}\n\npub struct Dims;\n";
const GONE: &str = "pub fn old_path() {}\n";
const CALM: &str = "pub fn calm() {}\n";

fn anchored_at(path: &str, content: &str) -> Value {
    json!({"path": path, "blob": hash_working_blob(BlobHashAlg::Sha1, content.as_bytes())})
}

/// `(id, reason)` of one file's memories.
fn memories(file: &Value) -> Vec<(&str, &str)> {
    list(&file["memories"])
        .iter()
        .map(|m| (m["id"].as_str().unwrap(), m["reason"].as_str().unwrap()))
        .collect()
}

/// Runs the real binary on `root` with its data under `tmp`; returns stdout and the exit code.
fn engram_cli(tmp: &Path, root: &Path, args: &[&str], stdin: &str) -> (String, Option<i32>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_engram"))
        .env("ENGRAM_DATA_DIR", tmp.join("data"))
        .env("ENGRAM_CMDLOG", "off")
        .arg("--root")
        .arg(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that fails at argument parsing exits without reading stdin.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    let out = child.wait_with_output().unwrap();
    (String::from_utf8(out.stdout).unwrap(), out.status.code())
}

#[test]
fn v16_zero_arg_brief_reads_dirty_files() {
    let mut proj = Project::init(&[
        ("src/calm.rs", CALM),
        ("src/gone.rs", GONE),
        ("src/lib.rs", LIB),
    ]);
    proj.commit(json!([
        put(
            "ANCH",
            "finding",
            "Widget size is cached upstream.",
            json!({"evidence": anchored_at("src/lib.rs", LIB)})
        ),
        put(
            "SCOPE",
            "decision",
            "The old path stays until 2.0.",
            json!({"scopePaths": ["src/gone.rs"]})
        ),
        put(
            "CALM",
            "finding",
            "Nothing here changed.",
            json!({"evidence": anchored_at("src/calm.rs", CALM)})
        ),
    ]));
    proj.handoff("Half way through the resize.");
    proj.write("src/lib.rs", LIB_EDITED);
    fs::remove_file(proj.root.join("src/gone.rs")).unwrap();
    proj.write("notes.txt", "untracked\n");

    let env = proj.brief();
    let data = &env["data"];

    assert_eq!(env["truncated"], false, "{env}");
    assert_eq!(data["clean"], false);
    assert!(data.get("hint").is_none(), "{env}");
    assert_eq!(data["branch"], "work");
    assert_eq!(data["modified"], json!(["src/lib.rs"]));
    assert_eq!(data["deleted"], json!(["src/gone.rs"]));
    assert_eq!(data["untracked"], json!(["notes.txt"]));
    let files = list(&data["files"]);
    assert_eq!(files.len(), 3, "{env}");
    assert_eq!(files[0]["path"], "src/lib.rs");
    assert_eq!(memories(&files[0]), [("ANCH", "anchor")], "{env}");
    assert_eq!(
        files[0]["symbols"],
        json!(["compute_size", "Dims"]),
        "{env}"
    );
    assert_eq!(files[1]["path"], "src/gone.rs");
    assert_eq!(memories(&files[1]), [("SCOPE", "scope")], "{env}");
    assert!(files[1].get("symbols").is_none(), "{env}");
    assert_eq!(files[2], json!({"path": "notes.txt"}));
    let handoff = &data["latestHandoff"];
    assert_eq!(handoff["summary"], "Half way through the resize.", "{env}");
    assert_eq!(handoff["nextSteps"], json!(["Finish the resize."]));
}

#[test]
fn v16_zero_arg_brief_on_a_clean_tree_only_hints() {
    let mut proj = Project::init(&[("src/lib.rs", LIB)]);
    proj.handoff("Done for today.");

    let env = proj.brief();

    assert_eq!(
        env,
        json!({"v": 1, "ok": true, "data": {"clean": true, "hint": HINT}, "truncated": false})
    );
}

#[test]
fn v16_zero_arg_brief_hides_rows_that_match_hides() {
    let mut proj = Project::init(&[("src/lib.rs", LIB)]);
    let on_lib = || anchored_at("src/lib.rs", LIB);
    proj.commit(json!([
        put(
            "AGED",
            "finding",
            "This note expires.",
            json!({"evidence": on_lib(), "expiresAt": format_utc_timestamp(T0 + 60)})
        ),
        put(
            "DEAD",
            "dead_end",
            "Doubling the size failed.",
            json!({"evidence": on_lib()})
        ),
        put(
            "DRAFT",
            "finding",
            "Draft note.",
            json!({"draft": true, "evidence": on_lib()})
        ),
        put(
            "LIVE",
            "finding",
            "Size is public.",
            json!({"evidence": on_lib()})
        ),
    ]));
    // The code the dead end was learnt on changes, so it no longer warns.
    proj.write("src/lib.rs", LIB_EDITED);
    proj.now.store(T0 + 3_600, Ordering::SeqCst);

    let env = proj.brief();

    assert_eq!(
        memories(&env["data"]["files"][0]),
        [("LIVE", "anchor")],
        "{env}"
    );
}

#[test]
fn v16_zero_arg_brief_caps_memories_per_file() {
    for (count, shown, cut) in [(2, 2, false), (3, 3, false), (4, 3, true)] {
        let mut proj = Project::init(&[("src/lib.rs", LIB)]);
        let changes: Vec<Value> = (0..count)
            .map(|n| {
                put(
                    &format!("M-{n}"),
                    "finding",
                    &format!("Note {n}."),
                    json!({"scopePaths": ["src/lib.rs"]}),
                )
            })
            .collect();
        proj.commit(Value::Array(changes));
        proj.write("src/lib.rs", LIB_EDITED);

        let env = proj.brief();

        let rows = memories(&env["data"]["files"][0]).len();
        assert_eq!((rows, &env["truncated"]), (shown, &json!(cut)), "{env}");
    }
}

#[test]
fn v16_zero_arg_brief_names_five_symbols_per_file() {
    for (count, shown) in [(4, 4), (5, 5), (6, 5)] {
        let mut proj = Project::init(&[("src/lib.rs", LIB)]);
        let source: String = (0..count)
            .map(|n| format!("pub fn f{n}() {{}}\n"))
            .collect();
        proj.write("src/lib.rs", &source);

        let env = proj.brief();

        let names = list(&env["data"]["files"][0]["symbols"]);
        assert_eq!(names.len(), shown, "{env}");
        assert_eq!(names[0], "f0");
        // The five names are a summary by design, not a cut.
        assert_eq!(env["truncated"], false, "{env}");
    }
}

#[test]
fn v16_zero_arg_brief_caps_files_at_eight() {
    for (count, shown, cut) in [(7, 7, false), (8, 8, false), (9, 8, true)] {
        let mut proj = Project::init(&[]);
        for n in 0..count {
            proj.write(&format!("note-{n}.txt"), "new\n");
        }

        let env = proj.brief();

        assert_eq!(list(&env["data"]["files"]).len(), shown, "{env}");
        assert_eq!(list(&env["data"]["untracked"]).len(), count, "{env}");
        assert_eq!(env["truncated"], cut, "{env}");
    }
}

#[test]
fn v16_zero_arg_brief_lists_at_most_twenty_paths_per_state() {
    let names: Vec<String> = (0..21).map(|n| format!("f{n:02}.txt")).collect();
    let files: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "old\n")).collect();
    for state in ["modified", "deleted"] {
        for (count, listed) in [(19, 19), (20, 20), (21, 20)] {
            let mut proj = Project::init(&files);
            let change = |name: &String| match state {
                "modified" => proj.write(name, "new text\n"),
                _ => fs::remove_file(proj.root.join(name)).unwrap(),
            };
            names[..count].iter().for_each(change);

            let env = proj.brief();

            assert_eq!(list(&env["data"][state]).len(), listed, "{env}");
            assert_eq!(env["truncated"], true, "more than eight files: {env}");
        }
    }
}

#[test]
fn v16_zero_arg_brief_fits_the_budget_by_dropping_outline_names_first() {
    let mut proj = Project::init(&[("src/lib.rs", LIB)]);
    proj.handoff("Half way.");
    proj.write("src/lib.rs", LIB_EDITED);
    // Enough untracked files to lift the page well above the 512-byte budget floor.
    (0..6).for_each(|n| proj.write(&format!("untracked-note-{n}.txt"), "new\n"));
    let full = proj.brief();
    assert_eq!(full["truncated"], false, "{full}");
    let bytes = serde_json::to_vec(&full).unwrap().len();

    let (env, code) = proj.dispatch(&json!({"v": 1, "op": "brief", "args": {},
        "budget": {"bytes": bytes - 8}}));

    assert_eq!(code, 0, "{env}");
    assert_eq!(env["truncated"], true, "{env}");
    assert!(env["data"]["files"][0].get("symbols").is_none(), "{env}");
    assert!(
        env["data"]["latestHandoff"]["nextSteps"].is_array(),
        "{env}"
    );
}

#[test]
fn v16_zero_arg_brief_reads_without_writing() {
    let proj = Project::init(&[("src/lib.rs", LIB)]);
    proj.write("src/lib.rs", LIB_EDITED);
    let head = proj.app.head_hash().unwrap();
    let mut read_only = proj.read_only();

    let raw = serde_json::to_vec(&json!({"v": 1, "op": "brief", "args": {}})).unwrap();
    let res = read_only.dispatch(decode_and_validate_request(&raw).unwrap());

    assert!(res.ok, "{}", res.json_with_lf);
    let env: Value = serde_json::from_str(&res.json_with_lf).unwrap();
    assert_eq!(
        env["data"]["files"][0]["symbols"],
        json!(["compute_size", "Dims"])
    );
    assert_eq!(proj.app.head_hash().unwrap(), head);
}

#[test]
fn v16_zero_arg_brief_takes_no_story_only_or_task_only_flags() {
    let code_of = |args: Value| {
        let raw = serde_json::to_vec(&json!({"v": 1, "op": "brief", "args": args})).unwrap();
        decode_and_validate_request(&raw).err().map(|e| e.code)
    };

    for good in [json!({}), json!({"body": false, "markdown": false})] {
        assert_eq!(code_of(good.clone()), None, "{good}");
    }
    for bad in [
        json!({"body": true}),
        json!({"markdown": true}),
        json!({"snapshot": "0".repeat(64)}),
        json!({"asOf": "2026-11-30T00:00:00Z"}),
    ] {
        assert_eq!(code_of(bad.clone()), Some(ErrorCode::InvalidInput), "{bad}");
    }
}

#[test]
fn v16_zero_arg_brief_runs_from_the_cli() {
    let (tmp, root) = seeded_repo(&[("src/lib.rs", LIB)]);
    let cli = |args: &[&str]| {
        let (out, code) = engram_cli(tmp.path(), &root, args, "");
        (serde_json::from_str::<Value>(&out).unwrap(), code)
    };
    assert_eq!(cli(&["init"]).1, Some(0));

    let (env, code) = cli(&["brief"]);
    assert_eq!(code, Some(0), "{env}");
    assert_eq!(env["data"]["clean"], true, "{env}");

    let (env, code) = cli(&["brief", "--resume"]);
    assert_eq!(code, Some(2), "--resume needs a story: {env}");
    assert_eq!(env["error"]["code"], "invalid_input", "{env}");
}

#[test]
fn v16_zero_arg_brief_renders_markdown_without_control_characters() {
    let (tmp, root) = seeded_repo(&[("src/gone.rs", GONE), ("src/lib.rs", LIB)]);
    let cli = |args: &[&str], stdin: &str| {
        let (out, code) = engram_cli(tmp.path(), &root, args, stdin);
        assert_eq!(code, Some(0), "{args:?}: {out}");
        out
    };
    let request = |op: &str, args: Value| {
        let wire = json!({"v": 1, "op": op, "args": args});
        cli(&["request"], &wire.to_string())
    };
    let markdown = || cli(&["brief", "--format", "md"], "");
    cli(&["init"], "");
    let clean = markdown();
    assert!(
        clean.starts_with("# Brief: working tree\n\nClean tree."),
        "{clean}"
    );

    // Git allows a C1 control in a branch name; stored text may carry a carriage return.
    git(&root, tmp.path(), &["checkout", "-q", "-b", "fix\u{9b}31m"]);
    let status: Value = serde_json::from_str(&cli(&["status"], "")).unwrap();
    request(
        "commit",
        json!({"expectHead": status["data"]["head"], "message": "note",
               "requestId": "167a0000-0000-4000-8000-000000000001",
               "changes": [put("NOTE", "finding", "Size is\rpublic.",
                               json!({"scopePaths": ["src/lib.rs"]}))]}),
    );
    request(
        "handoff_save",
        json!({"requestId": "167a0000-0000-4000-8000-000000000002",
               "summary": "Half\r way.\n## not a section",
               "nextSteps": ["Finish the resize."]}),
    );
    write(&root, "src/lib.rs", LIB_EDITED);
    fs::remove_file(root.join("src/gone.rs")).unwrap();
    write(&root, "notes.txt", "new\n");

    let md = markdown();

    let hidden = |c: char| c.is_control() && !matches!(c, '\n' | '\t');
    assert!(!md.contains(hidden), "{md:?}");
    for part in [
        "# Brief: working tree\n\nBranch: fix31m\n",
        "\n## Modified\n- src/lib.rs\n",
        "\n## Deleted\n- src/gone.rs\n",
        "\n## Untracked\n- notes.txt\n",
        "### src/lib.rs\n- Symbols: compute_size, Dims\n- [NOTE] finding, scope: Size ispublic.\n",
        "\n## Latest Handoff\n- ",
        ": Half way.\n  ## not a section\n- Next: Finish the resize.\n",
    ] {
        assert!(md.contains(part), "{part:?}: {md}");
    }
    assert!(!md.contains("## Truncated"), "{md}");
    (0..9).for_each(|n| write(&root, &format!("extra-{n}.txt"), "new\n"));
    let cut = markdown();
    assert!(cut.contains("\n## Truncated\n"), "{cut}");
}
