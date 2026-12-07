//! Conformance tests for RT10b: task briefs, zero-arg briefs and `match` carry machine quirks, only
//! where `machineQuirks` is on. `boot` never changes.

#![allow(
    clippy::unwrap_used,
    reason = "integration tests may panic on assertion failure and run multi-step commit flows"
)]

mod rt7_common;

use std::fs;
use std::process::{Command, Stdio};
use std::sync::Arc;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::decode_and_validate_request;
use rt7_common::{LIB, Project, T0, list, put};
use serde_json::{Value, json};

const TASK: &str = "change the compute_size result";
const MANIFEST: &str = "[package]\nname = \"widget\"\nversion = \"0.1.0\"\n";
const REQUEST: &str = "1610b000-0000-4000-8000-000000000001";

struct FixedClock;
impl Clock for FixedClock {
    fn now_utc_secs(&self) -> i64 {
        T0
    }
}

/// Oldest first, as the owner added them.
const QUIRKS: [(&str, &[&str]); 7] = [
    ("oldest untagged", &[]),
    ("extension rs", &["rs"]),
    ("ecosystem cargo", &["cargo"]),
    ("extension py", &["py"]),
    ("untagged two", &[]),
    ("untagged three", &[]),
    ("newest untagged", &[]),
];
/// Tag matches for a Rust file of a crate first, then the rest, each newest first.
const FOR_RUST: [&str; 5] = [
    "ecosystem cargo",
    "extension rs",
    "newest untagged",
    "untagged three",
    "untagged two",
];

fn widget() -> Project {
    let mut proj = Project::init(&[("Cargo.toml", MANIFEST), ("src/lib.rs", LIB)]);
    proj.run("index", json!({"all": true}));
    proj
}

/// Runs one operator write, as `engram admin` does after its terminal confirmation.
fn owner(proj: &Project, op: &str, args: Value) {
    let mut app = AppDispatcher::open(
        proj.paths.clone(),
        Capabilities::operator(),
        Arc::new(FixedClock),
    )
    .unwrap();
    let raw = serde_json::to_vec(&json!({"v": 1, "op": op, "args": args})).unwrap();
    let res = app.dispatch(decode_and_validate_request(&raw).unwrap());
    assert!(res.ok, "{op}: {}", res.json_with_lf);
}

fn add_quirks(proj: &Project) {
    for (text, tags) in QUIRKS {
        let args = json!({"requestId": REQUEST, "text": text, "tags": tags});
        owner(proj, "quirk_add", args);
    }
}

fn enable(proj: &Project, value: &str) {
    let args = json!({"requestId": enable_request(value), "key": "machineQuirks", "value": value});
    owner(proj, "settings_set", args);
}

fn enable_request(value: &str) -> &'static str {
    if value == "on" {
        "1610b000-0000-4000-8000-000000000002"
    } else {
        "1610b000-0000-4000-8000-000000000003"
    }
}

fn texts(env: &Value) -> Vec<&str> {
    list(&env["data"]["quirks"])
        .iter()
        .map(|q| q["text"].as_str().unwrap())
        .collect()
}

/// The three answers that deliver quirks: task brief, zero-arg brief and `match`.
fn answers(proj: &mut Project) -> [Value; 3] {
    [
        proj.run("brief", json!({"task": TASK})),
        proj.brief(),
        proj.run("match", json!({"path": "src/lib.rs"})),
    ]
}

fn assert_silent(envs: &[Value]) {
    for env in envs {
        assert!(env["data"].get("quirks").is_none(), "{env}");
        assert!(env["data"].get("quirksError").is_none(), "{env}");
    }
}

#[test]
fn v16_quirks_only_where_enabled() {
    let mut proj = widget();
    add_quirks(&proj);
    proj.write("src/lib.rs", &format!("{LIB}// dirty\n"));

    assert_silent(&answers(&mut proj));
    let boot_off = proj.run("boot", json!({}));

    enable(&proj, "on");
    for env in answers(&mut proj) {
        assert_eq!(texts(&env), FOR_RUST, "{env}");
        assert!(env["data"].get("quirksError").is_none(), "{env}");
    }
    let boot_on = proj.run("boot", json!({}));
    assert_eq!(boot_on["data"], boot_off["data"], "boot never changes");

    enable(&proj, "off");
    assert_silent(&answers(&mut proj));
}

#[test]
fn v16_quirk_order_follows_the_paths_of_the_answer() {
    let mut proj = widget();
    add_quirks(&proj);
    enable(&proj, "on");

    // The nearest manifest makes this a cargo file with a `py` extension.
    let python = proj.run("match", json!({"path": "tools/gen.py"}));
    assert_eq!(
        texts(&python)[..3],
        ["extension py", "ecosystem cargo", "newest untagged"],
        "{python}"
    );

    // A clean tree names no path: newest first.
    let clean = proj.brief();
    assert_eq!(clean["data"]["clean"], true, "{clean}");
    assert_eq!(
        texts(&clean),
        [
            "newest untagged",
            "untagged three",
            "untagged two",
            "extension py",
            "ecosystem cargo"
        ],
        "{clean}"
    );

    // Reads need no write capability.
    let mut read_only = proj.read_only();
    let raw = br#"{"v":1,"op":"match","args":{"path":"src/lib.rs"}}"#;
    let res = read_only.dispatch(decode_and_validate_request(raw).unwrap());
    let env: Value = serde_json::from_str(&res.json_with_lf).unwrap();
    assert_eq!(texts(&env), FOR_RUST, "{env}");
}

#[test]
fn v16_missing_quirks_file_delivers_none() {
    let mut proj = widget();
    enable(&proj, "on");

    assert_silent(&answers(&mut proj));
}

#[test]
fn v16_unreadable_quirks_file_never_fails_the_call() {
    let mut proj = widget();
    proj.commit(json!([put(
        "SCOPE",
        "decision",
        "The compute_size result is stable.",
        json!({"scopePaths": ["src/lib.rs"]})
    )]));
    enable(&proj, "on");
    let file = proj.paths.data_dir.join("machine-quirks.json");
    let unreadable = |proj: &mut Project| {
        for env in answers(proj) {
            assert_eq!(env["data"]["quirksError"], "unreadable", "{env}");
            assert!(env["data"].get("quirks").is_none(), "{env}");
        }
    };

    fs::write(&file, b"{\"version\":1,\"items\":[").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    unreadable(&mut proj);
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    unreadable(&mut proj);

    // A corrupt quirks file is no ledger fault: the handle stays usable.
    let found = proj.run("match", json!({"path": "src/lib.rs"}));
    assert_eq!(found["data"]["items"][0]["id"], "SCOPE", "{found}");

    enable(&proj, "off");
    assert_silent(&answers(&mut proj));
}

/// Replaces the quirks file by hand, past the screening of `quirk_add`.
fn hand_edit(proj: &Project, items: &Value) {
    let file = proj.paths.data_dir.join("machine-quirks.json");
    let stored = json!({"version": 1, "items": items});
    fs::write(&file, stored.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn v16_a_quirk_with_a_secret_date_is_dropped() {
    let mut proj = widget();
    enable(&proj, "on");
    let token = format!("ghp_{}", "0a".repeat(8));
    hand_edit(
        &proj,
        &json!([
            {"id": "Q-0123abcd", "text": "kept", "addedAt": "2026-12-01T00:00:00Z"},
            {"id": "Q-4567abcd", "text": "dropped", "addedAt": token}
        ]),
    );

    for env in answers(&mut proj) {
        assert_eq!(texts(&env), ["kept"], "{env}");
        assert!(!env.to_string().contains(&token), "{env}");
    }
}

#[test]
fn v16_quirks_are_screened_again_on_delivery() {
    let mut proj = widget();
    enable(&proj, "on");
    let token = format!("ghp_{}", "0a".repeat(18));
    let tag = "npm_abcdefghijklmnop";
    hand_edit(
        &proj,
        &json!([{
            "id": "Q-0123abcd", "text": format!("export it: {token}"),
            "tags": ["rs", tag], "addedAt": "2026-12-01T00:00:00Z"
        }]),
    );

    for env in answers(&mut proj) {
        assert_eq!(texts(&env), ["[withheld by secret screening]"], "{env}");
        assert_eq!(env["data"]["quirks"][0]["tags"], json!(["rs"]), "{env}");
        let raw = env.to_string();
        assert!(!raw.contains(&token) && !raw.contains(tag), "{env}");
    }
}

#[test]
fn v16_quirks_go_before_any_memory_when_the_budget_is_short() {
    let mut proj = widget();
    proj.commit(json!([put(
        "SCOPE",
        "decision",
        "The compute_size result is stable.",
        json!({"scopePaths": ["src/lib.rs"]})
    )]));
    add_quirks(&proj);
    enable(&proj, "on");
    proj.write("src/lib.rs", &format!("{LIB}// dirty\n"));

    for (op, args) in [
        ("match", json!({"path": "src/lib.rs"})),
        ("brief", json!({"task": TASK})),
        ("brief", json!({})),
    ] {
        let full = proj.run(op, args.clone());
        assert_eq!(texts(&full), FOR_RUST, "{full}");
        assert_eq!(full["truncated"], false, "{full}");
        // One byte short of the full page, minus what the zero-arg brief drops before quirks.
        let mut bytes = serde_json::to_string(&full).unwrap().len();
        let env = loop {
            let request = json!({"v": 1, "op": op, "args": args,
                                 "budget": {"tokens": 32_768, "bytes": bytes}});
            let (env, code) = proj.dispatch(&request);
            assert_eq!(code, 0, "{env}");
            if texts(&env).len() < FOR_RUST.len() {
                break env;
            }
            bytes = serde_json::to_string(&env).unwrap().len();
        };
        assert_eq!(texts(&env), FOR_RUST[..texts(&env).len()], "{env}");
        assert_eq!(env["truncated"], true, "{env}");
        let kept = if env["data"]["items"].is_array() {
            &env["data"]["items"]
        } else if env["data"]["files"].is_array() {
            &env["data"]["files"][0]["memories"]
        } else {
            &env["data"]["memories"]
        };
        assert_eq!(kept[0]["id"], "SCOPE", "{env}");
    }
}

#[test]
fn v16_quirks_show_in_cli_markdown() {
    let proj = widget();
    add_quirks(&proj);
    enable(&proj, "on");
    let run = |proj: &Project, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", proj.tmp.path().join("data"))
            .env("ENGRAM_CMDLOG", "off")
            .arg("--root")
            .arg(&proj.root)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}");
        String::from_utf8(out.stdout).unwrap()
    };

    let clean = run(&proj, &["brief", "--format", "md"]);
    assert!(clean.contains("## Machine Quirks\n- [Q-"), "{clean}");
    proj.write("src/lib.rs", &format!("{LIB}// dirty\n"));
    for args in [
        &["brief", "--format", "md"][..],
        &["brief", TASK, "--format", "md"],
    ] {
        let markdown = run(&proj, args);
        assert!(markdown.contains("## Machine Quirks\n- [Q-"), "{markdown}");
        assert!(markdown.contains("] ecosystem cargo\n"), "{markdown}");
    }

    fs::write(proj.paths.data_dir.join("machine-quirks.json"), b"nope").unwrap();
    let markdown = run(&proj, &["brief", "--format", "md"]);
    assert!(
        markdown.contains("Machine quirks unavailable: unreadable"),
        "{markdown}"
    );
}
