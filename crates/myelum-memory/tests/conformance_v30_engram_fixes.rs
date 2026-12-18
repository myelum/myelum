//! Conformance tests for v3.0 Engram Track 1 fixes:
//! - `memory_search` BM25 ranking, default exclusion of superseded rows, `extra_evidence`/`scope_paths` path filter
//! - `engram_status` MCP tool and `capabilities.tools.listChanged`
//! - `engram admin gc-roots [--dry-run]` atomic root registry pruning

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests assert loudly on wire envelopes"
)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

fn engram_bin() -> &'static str {
    env!("CARGO_BIN_EXE_engram")
}

fn run_cli(
    root: Option<&Path>,
    data: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> (Value, i32) {
    let mut cmd = Command::new(engram_bin());
    cmd.env("ENGRAM_DATA_DIR", data)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(r) = root {
        cmd.args(["--root", r.to_str().unwrap()]);
    }
    cmd.args(args);
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(bytes) = stdin_bytes {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap_or(-1);
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "CLI non-JSON ({e}): stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (parsed, code)
}

const BLOB: &str = "sha1:0123456789abcdef0123456789abcdef01234567";

#[test]
fn memory_search_ranks_by_bm25_excludes_superseded_and_matches_extra_and_scope_paths() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let (init, rc) = run_cli(Some(&root), &data, &["init"], None);
    assert_eq!(rc, 0, "{init}");
    let head0 = init["data"]["head"].as_str().unwrap().to_owned();

    // Commit 1: strong BM25 match (high term frequency for "quorum"), plus an older memory to supersede,
    // plus extraEvidence and scopePaths fixtures.
    let c1 = json!({
        "v": 1, "op": "commit", "args": {
            "expectHead": head0,
            "requestId": "30000000-0000-4000-8000-000000000001",
            "message": "seed bm25 and paths",
            "changes": [
                {
                    "type": "memory.put", "id": "M-STRONG", "kind": "finding",
                    "text": "quorum quorum quorum election protocol for raft quorum consensus"
                },
                {
                    "type": "memory.put", "id": "M-OLD", "kind": "decision",
                    "text": "legacy quorum policy before v3"
                },
                {
                    "type": "memory.put", "id": "M-EXTRA", "kind": "finding",
                    "text": "quorum helper check",
                    "extraEvidence": [{"path": "src/extra_mod.rs", "blob": BLOB}]
                },
                {
                    "type": "memory.put", "id": "M-SCOPED", "kind": "finding",
                    "text": "quorum scoped invariant",
                    "scopePaths": ["src/scoped/"]
                }
            ]
        }
    });
    let (r1, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&c1).unwrap()),
    );
    assert_eq!(rc, 0, "{r1}");
    let head1 = r1["data"]["snapshot"].as_str().unwrap().to_owned();

    // Commit 2 (later timestamp/commit): weaker BM25 match (mentions "quorum" once in long prose)
    // and supersedes M-OLD.
    let c2 = json!({
        "v": 1, "op": "commit", "args": {
            "expectHead": head1,
            "requestId": "30000000-0000-4000-8000-000000000002",
            "message": "weaker newer and superseder",
            "changes": [
                {
                    "type": "memory.put", "id": "M-WEAK-NEW", "kind": "finding",
                    "text": "Long background paragraph covering unrelated telemetry metrics charts layout padding colors and a passing mention of quorum at the very end."
                },
                {
                    "type": "memory.put", "id": "M-NEW", "kind": "decision",
                    "text": "modern consensus policy replacing old rule",
                    "supersedes": ["M-OLD"]
                }
            ]
        }
    });
    let (r2, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&c2).unwrap()),
    );
    assert_eq!(rc, 0, "{r2}");

    // 1. Default search ranks M-STRONG above newer M-WEAK-NEW via BM25, and excludes superseded M-OLD.
    let search = json!({"v": 1, "op": "memory_search", "args": {"query": "quorum"}});
    let (res, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&search).unwrap()),
    );
    assert_eq!(rc, 0, "{res}");
    let ids: Vec<&str> = res["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids[0], "M-STRONG", "BM25 must rank M-STRONG first: {ids:?}");
    assert!(
        !ids.contains(&"M-OLD"),
        "default memory_search must exclude superseded M-OLD: {ids:?}"
    );
    let strong_pos = ids.iter().position(|id| *id == "M-STRONG").unwrap();
    let weak_pos = ids.iter().position(|id| *id == "M-WEAK-NEW").unwrap();
    assert!(
        strong_pos < weak_pos,
        "stronger BM25 match must beat weaker newer match: {ids:?}"
    );

    // 2. Explicit status="all" still surfaces superseded M-OLD.
    let search_all =
        json!({"v": 1, "op": "memory_search", "args": {"query": "quorum", "status": "all"}});
    let (res_all, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&search_all).unwrap()),
    );
    assert_eq!(rc, 0, "{res_all}");
    let all_ids: Vec<&str> = res_all["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert!(
        all_ids.contains(&"M-OLD"),
        "status=all must include M-OLD: {all_ids:?}"
    );

    // 3. path filter matches extraEvidence and scopePaths.
    let search_extra = json!({
        "v": 1, "op": "memory_search", "args": {"query": "quorum", "path": "src/extra_mod.rs"}
    });
    let (res_extra, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&search_extra).unwrap()),
    );
    assert_eq!(rc, 0, "{res_extra}");
    let extra_ids: Vec<&str> = res_extra["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert_eq!(extra_ids, vec!["M-EXTRA"]);

    let search_scope = json!({
        "v": 1, "op": "memory_search", "args": {"query": "quorum", "path": "src/scoped/mod.rs"}
    });
    let (res_scope, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&search_scope).unwrap()),
    );
    assert_eq!(rc, 0, "{res_scope}");
    let scope_ids: Vec<&str> = res_scope["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert_eq!(scope_ids, vec!["M-SCOPED"]);
}

#[test]
fn admin_gc_roots_prunes_missing_directories_atomically_and_supports_dry_run() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let live_repo = tmp.path().join("live-repo");
    let doomed_repo = tmp.path().join("myelum-ephemeral");
    fs::create_dir_all(&live_repo).unwrap();
    fs::create_dir_all(&doomed_repo).unwrap();

    let (_, rc1) = run_cli(Some(&live_repo), &data, &["init"], None);
    assert_eq!(rc1, 0);
    let (_, rc2) = run_cli(Some(&doomed_repo), &data, &["init"], None);
    assert_eq!(rc2, 0);

    let doomed_canon = fs::canonicalize(&doomed_repo).unwrap();
    fs::remove_dir_all(&doomed_repo).unwrap();

    // --dry-run (even under --read-only) reports stale entry without mutating roots.json.
    let (dry, rc_dry) = run_cli(
        None,
        &data,
        &["--read-only", "admin", "gc-roots", "--dry-run"],
        None,
    );
    assert_eq!(rc_dry, 0, "{dry}");
    assert_eq!(dry["data"]["dryRun"], true);
    assert_eq!(dry["data"]["kept"], 1);
    assert_eq!(dry["data"]["prunedCount"], 1);
    assert_eq!(
        dry["data"]["pruned"][0],
        doomed_canon.to_string_lossy().as_ref()
    );

    // Mutating under --read-only is refused.
    let (ro_err, rc_ro) = run_cli(None, &data, &["--read-only", "admin", "gc-roots"], None);
    assert_eq!(rc_ro, 2, "{ro_err}");
    assert_eq!(ro_err["error"]["code"], "permission_denied");

    // Live gc-roots prunes the deleted entry and keeps the live repo.
    let (real, rc_real) = run_cli(None, &data, &["admin", "gc-roots"], None);
    assert_eq!(rc_real, 0, "{real}");
    assert_eq!(real["data"]["dryRun"], false);
    assert_eq!(real["data"]["kept"], 1);
    assert_eq!(real["data"]["prunedCount"], 1);

    // Second run finds 0 stale entries.
    let (second, rc_second) = run_cli(None, &data, &["admin", "gc-roots"], None);
    assert_eq!(rc_second, 0, "{second}");
    assert_eq!(second["data"]["kept"], 1);
    assert_eq!(second["data"]["prunedCount"], 0);
}

#[test]
fn mcp_advertises_list_changed_and_serves_engram_status() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let (_, rc) = run_cli(Some(&root), &data, &["init"], None);
    assert_eq!(rc, 0);

    let mut child = Command::new(engram_bin())
        .env("ENGRAM_DATA_DIR", &data)
        .args(["--root", root.to_str().unwrap(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let send = |stdin: &mut std::process::ChildStdin,
                stdout: &mut BufReader<std::process::ChildStdout>,
                msg: Value|
     -> Value {
        let mut line = serde_json::to_vec(&msg).unwrap();
        line.push(b'\n');
        stdin.write_all(&line).unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        stdout.read_line(&mut resp).unwrap();
        serde_json::from_str(&resp).unwrap()
    };

    let init_r = send(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "v30-test", "version": "1"}}
        }),
    );
    assert_eq!(
        init_r["result"]["capabilities"]["tools"]["listChanged"], true,
        "{init_r}"
    );
    assert!(
        init_r["result"]["serverInfo"]["hotReload"].is_boolean(),
        "{init_r}"
    );
    assert_eq!(
        init_r["result"]["serverInfo"]["staleBinary"], false,
        "{init_r}"
    );

    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .unwrap();
    stdin.flush().unwrap();

    let status_r = send(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "engram_status", "arguments": {}}
        }),
    );
    assert_eq!(status_r["result"]["isError"], false, "{status_r}");
    let env: Value =
        serde_json::from_str(status_r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(env["ok"], true, "{env}");
    let d = &env["data"];
    assert_eq!(d["pinnedTokens"], 0, "{d}");
    assert_eq!(d["pinLimitTokens"], 1536, "{d}");
    assert_eq!(d["openHandoffs"], 0, "{d}");
    assert!(d["cacheStale"].is_boolean(), "{d}");
    assert!(d["cacheWalBytes"].is_u64(), "{d}");
    assert!(d["myelumVersion"].is_string(), "{d}");
    assert!(d["hotReloadActive"].is_boolean(), "{d}");
    assert_eq!(d["staleBinary"], false, "{d}");

    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
fn memory_search_snapshot_pagination_is_invariant_to_later_commits() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let (init, rc) = run_cli(Some(&root), &data, &["init"], None);
    assert_eq!(rc, 0, "{init}");
    let head0 = init["data"]["head"].as_str().unwrap().to_owned();

    // Seed 3 docs in snapshot S1 sharing "alpha" and differing on rare terms "cobalt" vs "quartz".
    let c1 = json!({
        "v": 1, "op": "commit", "args": {
            "expectHead": head0,
            "requestId": "31000000-0000-4000-8000-000000000001",
            "message": "seed snapshot s1",
            "changes": [
                {"type": "memory.put", "id": "D-A", "kind": "finding", "text": "cobalt cobalt quartz"},
                {"type": "memory.put", "id": "D-B", "kind": "finding", "text": "cobalt quartz quartz"},
                {"type": "memory.put", "id": "D-C", "kind": "finding", "text": "cobalt quartz guide note"}
            ]
        }
    });
    let (r1, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&c1).unwrap()),
    );
    assert_eq!(rc, 0, "{r1}");
    let snap1 = r1["data"]["snapshot"].as_str().unwrap().to_owned();

    let collect_pages = |snap: &str, limit: usize| -> Vec<String> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut args = json!({
                "query": "cobalt quartz",
                "snapshot": snap,
                "limit": limit
            });
            if let Some(c) = &cursor {
                args["cursor"] = json!(c);
            }
            let req = json!({"v": 1, "op": "memory_search", "args": args});
            let (resp, rc) = run_cli(
                Some(&root),
                &data,
                &["request"],
                Some(&serde_json::to_vec(&req).unwrap()),
            );
            assert_eq!(rc, 0, "{resp}");
            let data = &resp["data"];
            for item in data["items"].as_array().unwrap() {
                all.push(item["id"].as_str().unwrap().to_owned());
            }
            match data["nextCursor"].as_str() {
                Some(c) => cursor = Some(c.to_owned()),
                None => break,
            }
        }
        all
    };

    // Fetch first page of S1 BEFORE later commits, keeping its cursor.
    let p1_req = json!({
        "v": 1, "op": "memory_search",
        "args": {"query": "cobalt quartz", "snapshot": snap1, "limit": 1}
    });
    let (p1_before, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&p1_req).unwrap()),
    );
    assert_eq!(rc, 0, "{p1_before}");
    let first_id = p1_before["data"]["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let cursor_before = p1_before["data"]["nextCursor"].as_str().unwrap().to_owned();
    let baseline_order = collect_pages(&snap1, 10);
    assert_eq!(baseline_order.len(), 3, "{baseline_order:?}");

    // Commit 80 new memories flooding global FTS with "cobalt" so global bm25(memory_fts) flips.
    let flood: Vec<Value> = (0..80)
        .map(|i| {
            json!({
                "type": "memory.put",
                "id": format!("FLOOD-{i:02}"),
                "kind": "finding",
                "text": format!("cobalt cobalt cobalt flood note {i}")
            })
        })
        .collect();
    let c2 = json!({
        "v": 1, "op": "commit", "args": {
            "expectHead": snap1,
            "requestId": "31000000-0000-4000-8000-000000000002",
            "message": "skew global fts corpus",
            "changes": flood
        }
    });
    let (r2, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&c2).unwrap()),
    );
    assert_eq!(rc, 0, "{r2}");

    // Full ranking for snap1 must remain identical, and continuing from cursor_before must yield
    // the exact remaining items without duplicates or skips.
    let after_order = collect_pages(&snap1, 10);
    assert_eq!(
        after_order, baseline_order,
        "snapshot ranking drifted after later commits"
    );

    let mut resumed = vec![first_id];
    let mut cur = Some(cursor_before);
    while let Some(c) = cur {
        let req = json!({
            "v": 1, "op": "memory_search",
            "args": {"query": "cobalt quartz", "snapshot": snap1, "limit": 1, "cursor": c}
        });
        let (resp, rc) = run_cli(
            Some(&root),
            &data,
            &["request"],
            Some(&serde_json::to_vec(&req).unwrap()),
        );
        assert_eq!(rc, 0, "{resp}");
        for item in resp["data"]["items"].as_array().unwrap() {
            resumed.push(item["id"].as_str().unwrap().to_owned());
        }
        cur = resp["data"]["nextCursor"].as_str().map(str::to_owned);
    }
    assert_eq!(
        resumed, baseline_order,
        "cursor pagination drifted after later commits"
    );
}

#[test]
fn memory_search_status_all_returns_both_active_and_archived() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let (init, rc) = run_cli(Some(&root), &data, &["init"], None);
    assert_eq!(rc, 0, "{init}");
    let head0 = init["data"]["head"].as_str().unwrap().to_owned();

    let c1 = json!({
        "v": 1, "op": "commit", "args": {
            "expectHead": head0,
            "requestId": "32000000-0000-4000-8000-000000000001",
            "message": "seed active and to-archive",
            "changes": [
                {"type": "memory.put", "id": "ACT-1", "kind": "finding", "text": "lantern beacon active"},
                {"type": "memory.put", "id": "ARC-1", "kind": "finding", "text": "lantern beacon archived"}
            ]
        }
    });
    let (r1, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&c1).unwrap()),
    );
    assert_eq!(rc, 0, "{r1}");
    let head1 = r1["data"]["snapshot"].as_str().unwrap().to_owned();

    let c2 = json!({
        "v": 1, "op": "commit", "args": {
            "expectHead": head1,
            "requestId": "32000000-0000-4000-8000-000000000002",
            "message": "archive ARC-1",
            "changes": [
                {"type": "memory.archive", "id": "ARC-1"}
            ]
        }
    });
    let (r2, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&c2).unwrap()),
    );
    assert_eq!(rc, 0, "{r2}");

    let req = json!({"v": 1, "op": "memory_search", "args": {"query": "lantern", "status": "all"}});
    let (resp, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&req).unwrap()),
    );
    assert_eq!(rc, 0, "{resp}");
    let mut ids: Vec<&str> = resp["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        vec!["ACT-1", "ARC-1"],
        "status=all must include archived: {resp}"
    );
}

#[test]
fn report_similar_detects_active_memory_behind_archived_decoys_and_short_terms() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let (init, rc) = run_cli(Some(&root), &data, &["init"], None);
    assert_eq!(rc, 0, "{init}");
    let mut head = init["data"]["head"].as_str().unwrap().to_owned();

    // Seed 70 decoys sharing a very long term, then archive them so global FTS is flooded by
    // archived rows that rank ahead of the active memory.
    let mut decoy_puts = Vec::new();
    let mut decoy_archives = Vec::new();
    for i in 0..70 {
        let id = format!("DEC-{i:02}");
        decoy_puts.push(json!({
            "type": "memory.put",
            "id": id,
            "kind": "finding",
            "text": "supercalifragilisticexpialidocious decoy"
        }));
        decoy_archives.push(json!({"type": "memory.archive", "id": id}));
    }
    let c1 = json!({
        "v": 1, "op": "commit", "args": {
            "expectHead": head,
            "requestId": "33000000-0000-4000-8000-000000000001",
            "message": "seed decoys",
            "changes": decoy_puts
        }
    });
    let (r1, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&c1).unwrap()),
    );
    assert_eq!(rc, 0, "{r1}");
    head = r1["data"]["snapshot"].as_str().unwrap().to_owned();

    let c2 = json!({
        "v": 1, "op": "commit", "args": {
            "expectHead": head,
            "requestId": "33000000-0000-4000-8000-000000000002",
            "message": "archive decoys",
            "changes": decoy_archives
        }
    });
    let (r2, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&c2).unwrap()),
    );
    assert_eq!(rc, 0, "{r2}");
    head = r2["data"]["snapshot"].as_str().unwrap().to_owned();

    // Active target contains 16 short 2-char terms (exact Jaccard = 16/32 = 0.5 against the query).
    let short_terms = (0..16)
        .map(|i| format!("x{}", (b'a' + i as u8) as char))
        .collect::<Vec<_>>()
        .join(" ");
    let long_terms = (0..16)
        .map(|i| format!("superlongtermnumber{i:02}"))
        .collect::<Vec<_>>()
        .join(" ");
    let c3 = json!({
        "v": 1, "op": "commit", "args": {
            "expectHead": head,
            "requestId": "33000000-0000-4000-8000-000000000003",
            "message": "seed active short-term target",
            "changes": [
                {"type": "memory.put", "id": "ACT-SHORT", "kind": "finding", "text": short_terms}
            ]
        }
    });
    let (r3, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&c3).unwrap()),
    );
    assert_eq!(rc, 0, "{r3}");
    head = r3["data"]["snapshot"].as_str().unwrap().to_owned();

    // Put 1: query with 16 long unrelated terms + 16 short shared terms (Jaccard = 16/32 = 0.5).
    // Put 2: query with the flooded long decoy word plus an active match sharing that word.
    let c4 = json!({
        "v": 1, "op": "commit", "args": {
            "expectHead": head,
            "requestId": "33000000-0000-4000-8000-000000000004",
            "message": "active decoy target",
            "changes": [
                {
                    "type": "memory.put",
                    "id": "ACT-DECOY",
                    "kind": "finding",
                    "text": "supercalifragilisticexpialidocious active uniqueA uniqueB uniqueC uniqueD"
                },
                {
                    "type": "memory.put",
                    "id": "Q-SHORT",
                    "kind": "finding",
                    "text": format!("{long_terms} {short_terms}")
                }
            ]
        }
    });
    let (r4, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&c4).unwrap()),
    );
    assert_eq!(rc, 0, "{r4}");
    head = r4["data"]["snapshot"].as_str().unwrap().to_owned();
    assert_eq!(
        r4["data"]["applied"]["similar"],
        json!([{"id": "Q-SHORT", "similarIds": ["ACT-SHORT"]}]),
        "short-term Jaccard=0.5 active match must be found: {r4}"
    );

    let c5 = json!({
        "v": 1, "op": "commit", "args": {
            "expectHead": head,
            "requestId": "33000000-0000-4000-8000-000000000005",
            "message": "query behind 70 archived decoys",
            "changes": [
                {
                    "type": "memory.put",
                    "id": "Q-DECOY",
                    "kind": "finding",
                    "text": "supercalifragilisticexpialidocious active uniqueA uniqueB uniqueC uniqueD"
                }
            ]
        }
    });
    let (r5, rc) = run_cli(
        Some(&root),
        &data,
        &["request"],
        Some(&serde_json::to_vec(&c5).unwrap()),
    );
    assert_eq!(rc, 0, "{r5}");
    assert_eq!(
        r5["data"]["applied"]["similar"],
        json!([{"id": "Q-DECOY", "similarIds": ["ACT-DECOY"]}]),
        "active match behind 70 archived decoys must be found: {r5}"
    );
}

#[test]
fn mcp_engram_status_honors_requested_budget_tokenizer() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let (_, rc) = run_cli(Some(&root), &data, &["init"], None);
    assert_eq!(rc, 0);

    let mut child = Command::new(engram_bin())
        .env("ENGRAM_DATA_DIR", &data)
        .env("HOME", tmp.path())
        .env("XDG_DATA_HOME", tmp.path().join("empty-xdg"))
        .env("MYELUM_MCP_HOT_RELOAD", "0")
        .env_remove("MYELUM_GEMMA4_PATH")
        .args(["--root", root.to_str().unwrap(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let send = |stdin: &mut std::process::ChildStdin,
                stdout: &mut BufReader<std::process::ChildStdout>,
                msg: Value|
     -> Value {
        let mut line = serde_json::to_vec(&msg).unwrap();
        line.push(b'\n');
        stdin.write_all(&line).unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        stdout.read_line(&mut resp).unwrap();
        serde_json::from_str(&resp).unwrap()
    };

    let _ = send(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "tok-test", "version": "1"}}
        }),
    );
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .unwrap();
    stdin.flush().unwrap();

    // Unavailable tokenizer must be rejected with -32602.
    let unavail = send(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "engram_status", "arguments": {"budget": {"tokenizer": "gemma4"}}}
        }),
    );
    assert_eq!(unavail["error"]["code"], json!(-32602), "{unavail}");

    // Baseline response to compute reference vs o200k_base token counts.
    let base = send(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "engram_status", "arguments": {}}
        }),
    );
    assert_eq!(base["result"]["isError"], false, "{base}");
    let text = base["result"]["content"][0]["text"].as_str().unwrap();
    let ref_tokens = (text.len() + 1).div_ceil(4);
    let o200k_tokens = myelum_core::tokens::Tokenizer::O200kBase.count(&format!("{text}\n"));
    assert_ne!(
        ref_tokens, o200k_tokens,
        "expected distinct ref ({ref_tokens}) vs o200k ({o200k_tokens}) counts for status envelope"
    );
    let tight = ref_tokens.min(o200k_tokens).max(128);
    assert!(
        tight < ref_tokens.max(o200k_tokens),
        "tight budget {tight} must distinguish ref ({ref_tokens}) from o200k ({o200k_tokens})"
    );
    let smaller_tok = if o200k_tokens < ref_tokens {
        Some("o200k_base")
    } else {
        None
    };

    let ref_tight = send(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "engram_status", "arguments": {"budget": {"tokens": tight}}}
        }),
    );
    let o200k_tight = send(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "engram_status", "arguments": {"budget": {"tokens": tight, "tokenizer": "o200k_base"}}}
        }),
    );
    if smaller_tok == Some("o200k_base") {
        assert_eq!(ref_tight["result"]["isError"], true, "{ref_tight}");
        assert_eq!(o200k_tight["result"]["isError"], false, "{o200k_tight}");
    } else {
        assert_eq!(ref_tight["result"]["isError"], false, "{ref_tight}");
        assert_eq!(o200k_tight["result"]["isError"], true, "{o200k_tight}");
    }

    drop(stdin);
    assert!(child.wait().unwrap().success());
}
