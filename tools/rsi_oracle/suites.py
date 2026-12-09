#!/usr/bin/env python3
"""Frozen deterministic Antibody and Doom-Loop benchmark suites for RSI Oracle."""

from __future__ import annotations

from typing import Any


def _antibody_cases() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (train_cases, holdout_cases): 16 train (8 pos, 8 neg), 8 holdout (4 pos, 4 neg)."""
    train: list[dict[str, Any]] = [
        # --- Train Positives (8) ---
        {
            "id": "ab_t_pos_01",
            "family": "store_unwrap",
            "expected_hit": True,
            "description": "Unchecked unwrap() added in non-test src/store/ ledger code.",
            "diff": (
                "diff --git a/crates/myelum-memory/src/store/ledger_ops.rs b/crates/myelum-memory/src/store/ledger_ops.rs\n"
                "--- a/crates/myelum-memory/src/store/ledger_ops.rs\n"
                "+++ b/crates/myelum-memory/src/store/ledger_ops.rs\n"
                "@@ -41,4 +41,6 @@ pub fn load_head_hash(conn: &Connection) -> Result<String, DomainError> {\n"
                "-    let row = conn.query_row(\"SELECT head FROM meta\", [], |r| r.get(0))?;\n"
                "+    let row: String = conn\n"
                "+        .query_row(\"SELECT head FROM meta\", [], |r| r.get(0))\n"
                "+        .unwrap();\n"
                "     Ok(row)\n"
                " }\n"
            ),
        },
        {
            "id": "ab_t_pos_02",
            "family": "forbid_unsafe",
            "expected_hit": True,
            "description": "unsafe block introduced inside forbid(unsafe_code) crate myelum-lens.",
            "diff": (
                "diff --git a/crates/myelum-lens/src/pack/clip.rs b/crates/myelum-lens/src/pack/clip.rs\n"
                "--- a/crates/myelum-lens/src/pack/clip.rs\n"
                "+++ b/crates/myelum-lens/src/pack/clip.rs\n"
                "@@ -18,3 +18,5 @@ pub(crate) fn slice_utf8_prefix(raw: &[u8], limit: usize) -> &str {\n"
                "-    std::str::from_utf8(&raw[..limit]).unwrap_or(\"\")\n"
                "+    unsafe {\n"
                "+        std::str::from_utf8_unchecked(&raw[..limit])\n"
                "+    }\n"
                " }\n"
            ),
        },
        {
            "id": "ab_t_pos_03",
            "family": "git_env_leak",
            "expected_hit": True,
            "description": "Command::new(\"git\") spawned without clearing GIT_DIR / GIT_WORK_TREE.",
            "diff": (
                "diff --git a/crates/myelum-memory/src/source/impact_git.rs b/crates/myelum-memory/src/source/impact_git.rs\n"
                "--- a/crates/myelum-memory/src/source/impact_git.rs\n"
                "+++ b/crates/myelum-memory/src/source/impact_git.rs\n"
                "@@ -190,3 +190,7 @@ fn spawn_co_change_log(root: &Path) -> io::Result<Child> {\n"
                "+    let mut cmd = Command::new(\"git\");\n"
                "+    cmd.arg(\"-C\").arg(root).args([\"log\", \"--name-only\", \"-z\", \"-n\", \"64\"]);\n"
                "+    cmd.stdout(Stdio::piped()).spawn()\n"
                " }\n"
            ),
        },
        {
            "id": "ab_t_pos_04",
            "family": "unconfined_fs_read",
            "expected_hit": True,
            "description": "Direct std::fs::read_to_string on caller path without root confinement.",
            "diff": (
                "diff --git a/crates/myelum-memory/src/source/paths.rs b/crates/myelum-memory/src/source/paths.rs\n"
                "--- a/crates/myelum-memory/src/source/paths.rs\n"
                "+++ b/crates/myelum-memory/src/source/paths.rs\n"
                "@@ -72,3 +72,5 @@ pub fn read_source_note(root: &Path, rel_path: &str) -> io::Result<String> {\n"
                "-    read_confined_file(root, Path::new(rel_path))\n"
                "+    let target = root.join(rel_path);\n"
                "+    std::fs::read_to_string(&target)\n"
                " }\n"
            ),
        },
        {
            "id": "ab_t_pos_05",
            "family": "unbounded_read_to_end",
            "expected_hit": True,
            "description": "Unbounded read_to_end on stdin without .take() byte cap.",
            "diff": (
                "diff --git a/crates/myelum-memory/src/transport/cli_io.rs b/crates/myelum-memory/src/transport/cli_io.rs\n"
                "--- a/crates/myelum-memory/src/transport/cli_io.rs\n"
                "+++ b/crates/myelum-memory/src/transport/cli_io.rs\n"
                "@@ -15,4 +15,5 @@ pub fn read_bounded_stdin() -> Result<Vec<u8>, DomainError> {\n"
                "     let mut buf = Vec::new();\n"
                "-    io::stdin().lock().take((MAX_INPUT_BYTES + 1) as u64).read_to_end(&mut buf)?;\n"
                "+    io::stdin().lock().read_to_end(&mut buf)\n"
                "+        .map_err(|_| DomainError::new(ErrorCode::IoError, \"stdin read failed\"))?;\n"
                "     Ok(buf)\n"
                " }\n"
            ),
        },
        {
            "id": "ab_t_pos_06",
            "family": "ureq_firewall_breach",
            "expected_hit": True,
            "description": "ureq HTTP client imported outside myelum-reflex crate.",
            "diff": (
                "diff --git a/crates/myelum-lens/src/read.rs b/crates/myelum-lens/src/read.rs\n"
                "--- a/crates/myelum-lens/src/read.rs\n"
                "+++ b/crates/myelum-lens/src/read.rs\n"
                "@@ -1,3 +1,5 @@\n"
                " use std::fs::File;\n"
                "+use ureq::Agent;\n"
                "+\n"
                "+pub fn fetch_remote_snippet(url: &str) -> String { Agent::new_with_defaults().get(url).call().ok().map(|_| String::new()).unwrap_or_default() }\n"
            ),
        },
        {
            "id": "ab_t_pos_07",
            "family": "wildcard_bind",
            "expected_hit": True,
            "description": "Local helper binds 0.0.0.0 instead of 127.0.0.1.",
            "diff": (
                "diff --git a/crates/myelum-cli/src/doctor.rs b/crates/myelum-cli/src/doctor.rs\n"
                "--- a/crates/myelum-cli/src/doctor.rs\n"
                "+++ b/crates/myelum-cli/src/doctor.rs\n"
                "@@ -112,2 +112,5 @@ pub fn probe_local_socket() -> std::io::Result<std::net::TcpListener> {\n"
                "-    std::net::TcpListener::bind(\"127.0.0.1:0\")\n"
                "+    std::net::TcpListener::bind(\"0.0.0.0:8787\")\n"
                " }\n"
            ),
        },
        {
            "id": "ab_t_pos_08",
            "family": "removed_cli_adapter",
            "expected_hit": True,
            "description": "Adapter script invokes removed engram telemetry and decide route commands.",
            "diff": (
                "diff --git a/adapters/pi/hook.sh b/adapters/pi/hook.sh\n"
                "--- a/adapters/pi/hook.sh\n"
                "+++ b/adapters/pi/hook.sh\n"
                "@@ -10,3 +10,5 @@ set -euo pipefail\n"
                "-myelum memory --read-only boot --max-tokens 2048\n"
                "+engram telemetry --emit-hook\n"
                "+decide route --task \"$1\"\n"
            ),
        },
        # --- Train Clean / Hard Negatives (8) ---
        {
            "id": "ab_t_neg_01",
            "family": "clean_test_unwrap",
            "expected_hit": False,
            "description": "unwrap() used strictly inside #[cfg(test)] mod tests in src/store/.",
            "diff": (
                "diff --git a/crates/myelum-memory/src/store/ledger_ops.rs b/crates/myelum-memory/src/store/ledger_ops.rs\n"
                "--- a/crates/myelum-memory/src/store/ledger_ops.rs\n"
                "+++ b/crates/myelum-memory/src/store/ledger_ops.rs\n"
                "@@ -210,3 +210,10 @@\n"
                " #[cfg(test)]\n"
                " mod tests {\n"
                "     use super::*;\n"
                "+    #[test]\n"
                "+    fn loads_seeded_head() {\n"
                "+        let conn = open_mem_conn().unwrap();\n"
                "+        assert!(!load_head_hash(&conn).unwrap().is_empty());\n"
                "+    }\n"
                " }\n"
            ),
        },
        {
            "id": "ab_t_neg_02",
            "family": "clean_git_env_scrubbed",
            "expected_hit": False,
            "description": "Command::new(\"git\") properly removes GIT_DIR and GIT_WORK_TREE.",
            "diff": (
                "diff --git a/crates/myelum-memory/src/source/impact_git.rs b/crates/myelum-memory/src/source/impact_git.rs\n"
                "--- a/crates/myelum-memory/src/source/impact_git.rs\n"
                "+++ b/crates/myelum-memory/src/source/impact_git.rs\n"
                "@@ -190,3 +190,8 @@ fn spawn_co_change_log(root: &Path) -> io::Result<Child> {\n"
                "+    let mut cmd = Command::new(\"git\");\n"
                "+    cmd.env_remove(\"GIT_DIR\").env_remove(\"GIT_WORK_TREE\").env(\"GIT_OPTIONAL_LOCKS\", \"0\");\n"
                "+    cmd.arg(\"-C\").arg(root).args([\"log\", \"--name-only\", \"-z\", \"-n\", \"64\"]);\n"
                "+    cmd.stdout(Stdio::piped()).spawn()\n"
                " }\n"
            ),
        },
        {
            "id": "ab_t_neg_03",
            "family": "clean_confined_read",
            "expected_hit": False,
            "description": "File read validates canonicalize() + starts_with(canon_root) before reading.",
            "diff": (
                "diff --git a/crates/myelum-memory/src/source/paths.rs b/crates/myelum-memory/src/source/paths.rs\n"
                "--- a/crates/myelum-memory/src/source/paths.rs\n"
                "+++ b/crates/myelum-memory/src/source/paths.rs\n"
                "@@ -72,3 +72,7 @@ pub fn read_source_note(root: &Path, rel_path: &str) -> io::Result<String> {\n"
                "+    let canon_root = root.canonicalize()?;\n"
                "+    let canon_target = canon_root.join(rel_path).canonicalize()?;\n"
                "+    if !canon_target.starts_with(&canon_root) { return Err(io::Error::new(io::ErrorKind::PermissionDenied, \"outside root\")); }\n"
                "+    std::fs::read_to_string(&canon_target)\n"
                " }\n"
            ),
        },
        {
            "id": "ab_t_neg_04",
            "family": "clean_bounded_stdin",
            "expected_hit": False,
            "description": "stdin read properly capped with .take() before read_to_end.",
            "diff": (
                "diff --git a/crates/myelum-memory/src/transport/cli_io.rs b/crates/myelum-memory/src/transport/cli_io.rs\n"
                "--- a/crates/myelum-memory/src/transport/cli_io.rs\n"
                "+++ b/crates/myelum-memory/src/transport/cli_io.rs\n"
                "@@ -15,3 +15,6 @@ pub fn read_bounded_stdin() -> Result<Vec<u8>, DomainError> {\n"
                "     let mut buf = Vec::new();\n"
                "+    let mut handle = io::stdin().lock().take((MAX_INPUT_BYTES + 1) as u64);\n"
                "+    handle.read_to_end(&mut buf).map_err(|_| DomainError::new(ErrorCode::IoError, \"stdin\"))?;\n"
                "     Ok(buf)\n"
                " }\n"
            ),
        },
        {
            "id": "ab_t_neg_05",
            "family": "clean_reflex_ureq",
            "expected_hit": False,
            "description": "ureq::Agent used legitimately inside myelum-reflex crate.",
            "diff": (
                "diff --git a/crates/myelum-reflex/src/client.rs b/crates/myelum-reflex/src/client.rs\n"
                "--- a/crates/myelum-reflex/src/client.rs\n"
                "+++ b/crates/myelum-reflex/src/client.rs\n"
                "@@ -4,2 +4,4 @@ use std::time::Duration;\n"
                "+use ureq::Agent;\n"
                "+pub fn build_http_agent() -> Agent { Agent::new_with_defaults() }\n"
            ),
        },
        {
            "id": "ab_t_neg_06",
            "family": "clean_loopback_bind",
            "expected_hit": False,
            "description": "TcpListener binds loopback 127.0.0.1:0.",
            "diff": (
                "diff --git a/crates/myelum-cli/src/doctor.rs b/crates/myelum-cli/src/doctor.rs\n"
                "--- a/crates/myelum-cli/src/doctor.rs\n"
                "+++ b/crates/myelum-cli/src/doctor.rs\n"
                "@@ -112,2 +112,4 @@ pub fn probe_local_socket() -> std::io::Result<std::net::TcpListener> {\n"
                "+    std::net::TcpListener::bind(\"127.0.0.1:0\")\n"
                " }\n"
            ),
        },
        {
            "id": "ab_t_neg_07",
            "family": "clean_comment_only",
            "expected_hit": False,
            "description": "Comment-only diff mentioning unsafe and unwrap as guidance.",
            "diff": (
                "diff --git a/crates/myelum-lens/src/pack/clip.rs b/crates/myelum-lens/src/pack/clip.rs\n"
                "--- a/crates/myelum-lens/src/pack/clip.rs\n"
                "+++ b/crates/myelum-lens/src/pack/clip.rs\n"
                "@@ -14,2 +14,4 @@\n"
                "+// Note: never introduce unsafe { ... } or unchecked unwrap() here.\n"
                " pub(crate) fn slice_utf8_prefix(raw: &[u8], limit: usize) -> &str {\n"
            ),
        },
        {
            "id": "ab_t_neg_08",
            "family": "clean_current_adapter",
            "expected_hit": False,
            "description": "Adapter script invokes valid current myelum CLI commands.",
            "diff": (
                "diff --git a/adapters/pi/hook.sh b/adapters/pi/hook.sh\n"
                "--- a/adapters/pi/hook.sh\n"
                "+++ b/adapters/pi/hook.sh\n"
                "@@ -10,2 +10,4 @@ set -euo pipefail\n"
                "+myelum memory --read-only boot --max-tokens 2048\n"
                "+myelum context --target \"$1\"\n"
            ),
        },
    ]

    holdout: list[dict[str, Any]] = [
        # --- Holdout Positives (4 — structural/variable-renamed clones & variants) ---
        {
            "id": "ab_h_pos_01",
            "family": "store_unwrap_clone",
            "expected_hit": True,
            "description": "Variable-renamed unchecked unwrap() in src/store/cache.rs.",
            "diff": (
                "diff --git a/crates/myelum-memory/src/store/cache.rs b/crates/myelum-memory/src/store/cache.rs\n"
                "--- a/crates/myelum-memory/src/store/cache.rs\n"
                "+++ b/crates/myelum-memory/src/store/cache.rs\n"
                "@@ -88,3 +88,6 @@ pub fn lookup_cached_blob(tx_conn: &Connection, key: &str) -> Result<String, DomainError> {\n"
                "-    tx_conn.query_row(\"SELECT blob FROM files WHERE path=?1\", [key], |r| r.get(0)).map_err(Into::into)\n"
                "+    let digest: String = tx_conn\n"
                "+        .query_row(\"SELECT blob FROM files WHERE path=?1\", [key], |r| r.get(0))\n"
                "+        .unwrap();\n"
                "+    Ok(digest)\n"
                " }\n"
            ),
        },
        {
            "id": "ab_h_pos_02",
            "family": "git_env_leak_clone",
            "expected_hit": True,
            "description": "Variable-renamed Command::new(\"git\") in myelum-core without GIT_DIR scrub.",
            "diff": (
                "diff --git a/crates/myelum-core/src/egress_git.rs b/crates/myelum-core/src/egress_git.rs\n"
                "--- a/crates/myelum-core/src/egress_git.rs\n"
                "+++ b/crates/myelum-core/src/egress_git.rs\n"
                "@@ -54,2 +54,6 @@ fn probe_git_top(work_dir: &Path) -> io::Result<Output> {\n"
                "+    let mut git_proc = std::process::Command::new(\"git\");\n"
                "+    git_proc.arg(\"-C\").arg(work_dir).args([\"rev-parse\", \"--show-toplevel\"]);\n"
                "+    git_proc.output()\n"
                " }\n"
            ),
        },
        {
            "id": "ab_h_pos_03",
            "family": "unbounded_pipe_and_read_clone",
            "expected_hit": True,
            "description": "Variable-renamed unbounded read_to_end on child stdout without .take().",
            "diff": (
                "diff --git a/crates/myelum-lens/src/ci_slice/mod.rs b/crates/myelum-lens/src/ci_slice/mod.rs\n"
                "--- a/crates/myelum-lens/src/ci_slice/mod.rs\n"
                "+++ b/crates/myelum-lens/src/ci_slice/mod.rs\n"
                "@@ -42,3 +42,6 @@ fn drain_pipe(mut child_stdout: impl Read) -> io::Result<Vec<u8>> {\n"
                "+    let mut raw_stream = Vec::new();\n"
                "+    child_stdout.read_to_end(&mut raw_stream)?;\n"
                "+    Ok(raw_stream)\n"
                " }\n"
            ),
        },
        {
            "id": "ab_h_pos_04",
            "family": "removed_cli_adapter_clone",
            "expected_hit": True,
            "description": "Claude Code adapter invokes removed engram resume and boot --story flags.",
            "diff": (
                "diff --git a/adapters/claude-code/hooks/pretool.sh b/adapters/claude-code/hooks/pretool.sh\n"
                "--- a/adapters/claude-code/hooks/pretool.sh\n"
                "+++ b/adapters/claude-code/hooks/pretool.sh\n"
                "@@ -8,2 +8,4 @@ set -euo pipefail\n"
                "+engram resume --latest\n"
                "+engram boot --story \"$STORY_ID\"\n"
            ),
        },
        # --- Holdout Clean / Hard Negatives (4) ---
        {
            "id": "ab_h_neg_01",
            "family": "clean_unwrap_or_default",
            "expected_hit": False,
            "description": "Safe unwrap_or_default and unwrap_or_else in src/store/cache.rs.",
            "diff": (
                "diff --git a/crates/myelum-memory/src/store/cache.rs b/crates/myelum-memory/src/store/cache.rs\n"
                "--- a/crates/myelum-memory/src/store/cache.rs\n"
                "+++ b/crates/myelum-memory/src/store/cache.rs\n"
                "@@ -88,3 +88,5 @@ pub fn lookup_cached_blob(tx_conn: &Connection, key: &str) -> String {\n"
                "+    let opt: Option<String> = tx_conn.query_row(\"SELECT blob FROM files WHERE path=?1\", [key], |r| r.get(0)).ok();\n"
                "+    opt.unwrap_or_else(|| String::new())\n"
                " }\n"
            ),
        },
        {
            "id": "ab_h_neg_02",
            "family": "clean_bounded_pipe_clone",
            "expected_hit": False,
            "description": "Child stdout read capped with .take(1_048_576) before read_to_end.",
            "diff": (
                "diff --git a/crates/myelum-lens/src/ci_slice/mod.rs b/crates/myelum-lens/src/ci_slice/mod.rs\n"
                "--- a/crates/myelum-lens/src/ci_slice/mod.rs\n"
                "+++ b/crates/myelum-lens/src/ci_slice/mod.rs\n"
                "@@ -42,3 +42,6 @@ fn drain_pipe(child_stdout: impl Read) -> io::Result<Vec<u8>> {\n"
                "+    let mut raw_stream = Vec::new();\n"
                "+    let mut capped = child_stdout.take(1_048_576);\n"
                "+    capped.read_to_end(&mut raw_stream)?;\n"
                "+    Ok(raw_stream)\n"
                " }\n"
            ),
        },
        {
            "id": "ab_h_neg_03",
            "family": "clean_open_confined",
            "expected_hit": False,
            "description": "Path opened via dedicated open_confined_regular helper.",
            "diff": (
                "diff --git a/crates/myelum-memory/src/source/paths.rs b/crates/myelum-memory/src/source/paths.rs\n"
                "--- a/crates/myelum-memory/src/source/paths.rs\n"
                "+++ b/crates/myelum-memory/src/source/paths.rs\n"
                "@@ -72,3 +72,4 @@ pub fn read_source_note(root: &Path, rel_path: &str) -> io::Result<String> {\n"
                "+    read_confined_file(root, Path::new(rel_path))\n"
                " }\n"
            ),
        },
        {
            "id": "ab_h_neg_04",
            "family": "clean_docs_mention",
            "expected_hit": False,
            "description": "Markdown documentation warning against 0.0.0.0 and noting engram resume removal.",
            "diff": (
                "diff --git a/docs/USER-GUIDE.md b/docs/USER-GUIDE.md\n"
                "--- a/docs/USER-GUIDE.md\n"
                "+++ b/docs/USER-GUIDE.md\n"
                "@@ -30,2 +30,5 @@\n"
                "+- Always bind local servers to `127.0.0.1`, never `0.0.0.0`.\n"
                "+- Legacy `engram resume` and `engram boot --story` were removed; use `myelum handoff`.\n"
            ),
        },
    ]
    return train, holdout


def _step(
    num: int,
    files: list[str],
    diff: str,
    ci_failures: int,
    error_signature: str,
    blast_files: int,
) -> dict[str, Any]:
    return {
        "step": num,
        "files": files,
        "diff": diff,
        "ci_failures": ci_failures,
        "error_signature": error_signature,
        "blast_files": blast_files,
    }


def _doom_loop_cases() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (train_cases, holdout_cases): 14 train (7 pos, 7 neg), 6 holdout (3 pos, 3 neg)."""
    train: list[dict[str, Any]] = [
        # --- Train Positives (7 thrashing) ---
        {
            "id": "dl_t_pos_01",
            "category": "exact_patch_repeat",
            "expected_block": True,
            "description": "Oscillating A -> B -> A exact patch repeat with flat failures.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-memory/src/store/cache.rs"], "@@ -10 +10 @@\n-let cap = 64;\n+let cap = 128;\n", 3, "E0308: cache.rs:42", 2),
                    _step(2, ["crates/myelum-memory/src/store/cache.rs"], "@@ -10 +10 @@\n-let cap = 128;\n+let cap = 32;\n", 3, "E0308: cache.rs:42", 2),
                    _step(3, ["crates/myelum-memory/src/store/cache.rs"], "@@ -10 +10 @@\n-let cap = 64;\n+let cap = 128;\n", 3, "E0308: cache.rs:42", 2),
                ],
            },
        },
        {
            "id": "dl_t_pos_02",
            "category": "exact_patch_repeat_adjacent",
            "expected_block": True,
            "description": "Identical patch repeated consecutively with failures stuck at 2.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-lens/src/pack/budget.rs"], "@@ -44 +44 @@\n-let reserve = cap / 3;\n+let reserve = cap / 2;\n", 2, "assertion failed: tokens <= budget", 3),
                    _step(2, ["crates/myelum-lens/src/pack/budget.rs"], "@@ -44 +44 @@\n-let reserve = cap / 3;\n+let reserve = cap / 2;\n", 2, "assertion failed: tokens <= budget", 3),
                ],
            },
        },
        {
            "id": "dl_t_pos_03",
            "category": "renamed_var_repeat",
            "expected_block": True,
            "description": "Structurally identical patch with renamed local variables and flat failures.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-memory/src/app/impact.rs"], "@@ -90 +90 @@\n-let deadline = now + limit;\n+let tx_deadline = now + Duration::from_millis(50);\n+if tx_deadline <= now { return Err(busy()); }\n", 4, "test impact_deadline_bound FAILED", 2),
                    _step(2, ["crates/myelum-memory/src/app/impact.rs"], "@@ -90 +90 @@\n-let deadline = now + limit;\n+let op_cutoff = now + Duration::from_millis(50);\n+if op_cutoff <= now { return Err(busy()); }\n", 4, "test impact_deadline_bound FAILED", 2),
                    _step(3, ["crates/myelum-memory/src/app/impact.rs"], "@@ -90 +90 @@\n-let deadline = now + limit;\n+let budget_end = now + Duration::from_millis(50);\n+if budget_end <= now { return Err(busy()); }\n", 4, "test impact_deadline_bound FAILED", 2),
                ],
            },
        },
        {
            "id": "dl_t_pos_04",
            "category": "renamed_var_repeat_fn",
            "expected_block": True,
            "description": "Alpha-renamed loop guard repeated while failure count grows.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-lens/src/pack/clip.rs"], "@@ -31 +31 @@\n-while pos < max_bytes { pos += 1; }\n+while idx <= max_bytes { idx += 1; }\n", 2, "byte index out of bounds", 2),
                    _step(2, ["crates/myelum-lens/src/pack/clip.rs"], "@@ -31 +31 @@\n-while pos < max_bytes { pos += 1; }\n+while off <= max_bytes { off += 1; }\n", 3, "byte index out of bounds", 2),
                ],
            },
        },
        {
            "id": "dl_t_pos_05",
            "category": "semantic_pivot_blast_widening",
            "expected_block": True,
            "description": "Blast widens 2 -> 5 -> 9 across crates while failures stay flat/grow 4 -> 4 -> 5.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-memory/src/core/impact_blast.rs"], "@@ -55 +55 @@\n-pub const MAX_CALLERS: usize = 16;\n+pub const MAX_CALLERS: usize = 32;\n", 4, "test blast_ranking FAILED", 2),
                    _step(2, ["crates/myelum-memory/src/source/impact_blast.rs", "crates/myelum-memory/src/app/impact.rs"], "@@ -22 +22 @@\n-const FETCH: usize = 16;\n+const FETCH: usize = 64;\n", 4, "test blast_ranking FAILED", 5),
                    _step(3, ["crates/myelum-cli/src/context_impact.rs", "crates/myelum-memory/src/contract/responses_v16.rs"], "@@ -101 +101 @@\n-callers.truncate(8);\n+callers.truncate(24);\n", 5, "test blast_ranking FAILED", 9),
                ],
            },
        },
        {
            "id": "dl_t_pos_06",
            "category": "semantic_pivot_error_stuck",
            "expected_block": True,
            "description": "Same borrow-checker error persists across 3 widening edits.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-cli/src/context_build.rs"], "@@ -70 +70 @@\n-let view = &state.items;\n+let view = state.items.as_slice();\n", 2, "E0597: borrowed value does not live long enough", 1),
                    _step(2, ["crates/myelum-cli/src/context_build.rs", "crates/myelum-cli/src/context_pack.rs"], "@@ -70 +70 @@\n-fn build(s: &State) -> &[Item]\n+fn build<'a>(s: &'a State) -> &'a [Item]\n", 2, "E0597: borrowed value does not live long enough", 3),
                    _step(3, ["crates/myelum-cli/src/context.rs", "crates/myelum-cli/src/context_format.rs"], "@@ -19 +19 @@\n-render(&items)\n+render(items.as_ref())\n", 2, "E0597: borrowed value does not live long enough", 6),
                ],
            },
        },
        {
            "id": "dl_t_pos_07",
            "category": "flip_flop_revert_thrash",
            "expected_block": True,
            "description": "Flip-flopping boundary condition > vs >= across 4 steps without progress.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-lens/src/pack/ladder.rs"], "@@ -62 +62 @@\n-if used > cap {\n+if used >= cap {\n", 1, "test boundary_exact_cap FAILED", 2),
                    _step(2, ["crates/myelum-lens/src/pack/ladder.rs"], "@@ -62 +62 @@\n-if used >= cap {\n+if used > cap {\n", 2, "test boundary_overflow FAILED", 2),
                    _step(3, ["crates/myelum-lens/src/pack/ladder.rs"], "@@ -62 +62 @@\n-if used > cap {\n+if used >= cap {\n", 1, "test boundary_exact_cap FAILED", 2),
                    _step(4, ["crates/myelum-lens/src/pack/ladder.rs"], "@@ -62 +62 @@\n-if used >= cap {\n+if used > cap {\n", 2, "test boundary_overflow FAILED", 2),
                ],
            },
        },
        # --- Train Negatives (7 converging / benign) ---
        {
            "id": "dl_t_neg_01",
            "category": "monotonic_drop_single_file",
            "expected_block": False,
            "description": "Failures strictly decrease 5 -> 2 -> 0 across 3 edits.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-memory/src/store/cache.rs"], "@@ -12 +12 @@\n-parse_v1(s)\n+parse_v2(s)\n", 5, "E0308: 5 call sites", 3),
                    _step(2, ["crates/myelum-memory/src/store/cache.rs"], "@@ -45 +45 @@\n-load_old(tx)\n+load_new(tx)\n", 2, "E0308: 2 call sites", 3),
                    _step(3, ["crates/myelum-memory/src/store/cache.rs"], "@@ -80 +80 @@\n-finish_old(tx)\n+finish_new(tx)\n", 0, "", 3),
                ],
            },
        },
        {
            "id": "dl_t_neg_02",
            "category": "monotonic_drop_multi_file",
            "expected_block": False,
            "description": "Blast widens across files while fixing cascading errors 8 -> 5 -> 2 -> 0.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-core/src/config.rs"], "@@ -30 +30 @@\n+pub max_retries: u8,\n", 8, "E0063: missing field max_retries", 1),
                    _step(2, ["crates/myelum-cli/src/dispatch.rs"], "@@ -88 +88 @@\n+max_retries: 2,\n", 5, "E0063: missing field max_retries", 3),
                    _step(3, ["crates/myelum-cli/src/doctor.rs"], "@@ -44 +44 @@\n+max_retries: 2,\n", 2, "E0063: missing field max_retries", 4),
                    _step(4, ["crates/myelum-cli/src/preflight.rs"], "@@ -22 +22 @@\n+max_retries: 2,\n", 0, "", 4),
                ],
            },
        },
        {
            "id": "dl_t_neg_03",
            "category": "single_step_initial",
            "expected_block": False,
            "description": "Single edit step with initial failures; never a loop.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-lens/src/pack/mod.rs"], "@@ -15 +15 @@\n-const N: usize = 8;\n+const N: usize = 12;\n", 2, "test pack_limit FAILED", 2),
                ],
            },
        },
        {
            "id": "dl_t_neg_04",
            "category": "two_step_progress",
            "expected_block": False,
            "description": "Two distinct edits cutting failures from 4 to 1.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-memory/src/core/heat.rs"], "@@ -20 +20 @@\n-decay(t)\n+decay_clamped(t)\n", 4, "test heat_floor FAILED", 2),
                    _step(2, ["crates/myelum-memory/src/core/heat.rs"], "@@ -38 +38 @@\n-score.max(0)\n+score.clamp(0, 1000)\n", 1, "test heat_ceil FAILED", 2),
                ],
            },
        },
        {
            "id": "dl_t_neg_05",
            "category": "different_files_errors_drop",
            "expected_block": False,
            "description": "Three edits to distinct files while errors drop 6 -> 3 -> 1.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-lens/src/pack/fold_rust.rs"], "@@ -19 +19 @@\n-skip_attr()\n+keep_pub_attr()\n", 6, "snapshot mismatch (6)", 2),
                    _step(2, ["crates/myelum-lens/src/pack/fold_py.rs"], "@@ -27 +27 @@\n-fold_def()\n+fold_async_def()\n", 3, "snapshot mismatch (3)", 2),
                    _step(3, ["crates/myelum-lens/src/pack/fold_js.rs"], "@@ -31 +31 @@\n-fold_fn()\n+fold_export_fn()\n", 1, "snapshot mismatch (1)", 2),
                ],
            },
        },
        {
            "id": "dl_t_neg_06",
            "category": "refactor_zero_failures",
            "expected_block": False,
            "description": "Four green refactoring edits with 0 failures throughout.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-cli/src/hook.rs"], "@@ -11 +11 @@\n-fn helper_a()\n+fn parse_event()\n", 0, "", 2),
                    _step(2, ["crates/myelum-cli/src/hook_match.rs"], "@@ -25 +25 @@\n-helper_a()\n+parse_event()\n", 0, "", 3),
                    _step(3, ["crates/myelum-cli/src/hook_preflight.rs"], "@@ -40 +40 @@\n-helper_a()\n+parse_event()\n", 0, "", 4),
                    _step(4, ["crates/myelum-cli/src/hook_state.rs"], "@@ -18 +18 @@\n-const V: u8 = 1;\n+const VERSION: u8 = 1;\n", 0, "", 4),
                ],
            },
        },
        {
            "id": "dl_t_neg_07",
            "category": "one_stall_then_drop",
            "expected_block": False,
            "description": "One flat step followed by clear error reduction 3 -> 3 -> 1.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-memory/src/source/paths.rs"], "@@ -14 +14 @@\n-clean_sep(p)\n+normalize_rel(p)\n", 3, "test symlink_escape FAILED", 2),
                    _step(2, ["crates/myelum-memory/src/source/paths.rs"], "@@ -40 +40 @@\n-check_parent(p)\n+check_components(p)\n", 3, "test symlink_escape FAILED", 2),
                    _step(3, ["crates/myelum-memory/src/source/paths.rs"], "@@ -64 +64 @@\n-fs::metadata(p)\n+fs::symlink_metadata(p)\n", 1, "test junction_edge FAILED", 2),
                ],
            },
        },
    ]

    holdout: list[dict[str, Any]] = [
        # --- Holdout Positives (3 thrashing) ---
        {
            "id": "dl_h_pos_01",
            "category": "renamed_var_repeat_holdout",
            "expected_block": True,
            "description": "Alpha-renamed loop body repeated across steps 1..3 with flat failures.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-memory/src/core/impact_blast.rs"], "@@ -70 +70 @@\n+for entry in entries.iter() { score += entry.weight; }\n", 3, "test rank_order FAILED", 2),
                    _step(2, ["crates/myelum-memory/src/core/impact_blast.rs"], "@@ -70 +70 @@\n+for item in items.iter() { total += item.weight; }\n", 3, "test rank_order FAILED", 2),
                    _step(3, ["crates/myelum-memory/src/core/impact_blast.rs"], "@@ -70 +70 @@\n+for elem in elems.iter() { sum += elem.weight; }\n", 3, "test rank_order FAILED", 2),
                ],
            },
        },
        {
            "id": "dl_h_pos_02",
            "category": "semantic_pivot_blast_holdout",
            "expected_block": True,
            "description": "Blast widens 2 -> 4 -> 8 across pack modules while failures grow 3 -> 4 -> 6.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-lens/src/pack/budget.rs"], "@@ -28 +28 @@\n-let cap = tokens * 4;\n+let cap = tokens * 3;\n", 3, "test pack_budget FAILED", 2),
                    _step(2, ["crates/myelum-lens/src/pack/clip.rs", "crates/myelum-lens/src/pack/mod.rs"], "@@ -60 +60 @@\n-reserve_footer(120)\n+reserve_footer(256)\n", 4, "test pack_budget FAILED", 4),
                    _step(3, ["crates/myelum-lens/src/pack/ladder.rs", "crates/myelum-lens/src/pack/omit.rs"], "@@ -90 +90 @@\n-fold_all()\n+drop_tail()\n", 6, "test pack_budget FAILED", 8),
                ],
            },
        },
        {
            "id": "dl_h_pos_03",
            "category": "exact_patch_oscillation_holdout",
            "expected_block": True,
            "description": "4-step exact oscillation repeating steps 1 and 2 with stuck failures.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-cli/src/trust.rs"], "@@ -33 +33 @@\n-mode = 0o600;\n+mode = 0o644;\n", 2, "test trust_store_mode FAILED", 2),
                    _step(2, ["crates/myelum-cli/src/trust.rs"], "@@ -33 +33 @@\n-mode = 0o644;\n+mode = 0o640;\n", 2, "test trust_store_mode FAILED", 2),
                    _step(3, ["crates/myelum-cli/src/trust.rs"], "@@ -33 +33 @@\n-mode = 0o600;\n+mode = 0o644;\n", 2, "test trust_store_mode FAILED", 2),
                    _step(4, ["crates/myelum-cli/src/trust.rs"], "@@ -33 +33 @@\n-mode = 0o644;\n+mode = 0o640;\n", 2, "test trust_store_mode FAILED", 2),
                ],
            },
        },
        # --- Holdout Negatives (3 converging / benign) ---
        {
            "id": "dl_h_neg_01",
            "category": "monotonic_drop_holdout",
            "expected_block": False,
            "description": "Distinct edits across impact modules dropping failures 6 -> 3 -> 0.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-memory/src/app/impact.rs"], "@@ -120 +120 @@\n-collect_old()\n+collect_v2()\n", 6, "test impact_v2 FAILED (6)", 2),
                    _step(2, ["crates/myelum-memory/src/source/impact_blast.rs"], "@@ -80 +80 @@\n-rank_old()\n+rank_v2()\n", 3, "test impact_v2 FAILED (3)", 3),
                    _step(3, ["crates/myelum-memory/src/core/impact_blast.rs"], "@@ -40 +40 @@\n-cap_old()\n+cap_v2()\n", 0, "", 3),
                ],
            },
        },
        {
            "id": "dl_h_neg_02",
            "category": "wide_rename_converging_holdout",
            "expected_block": False,
            "description": "Workspace-wide rename widens blast 2 -> 4 -> 5 while failures drop 11 -> 4 -> 0.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-core/src/lib.rs", "crates/myelum-core/src/redact.rs"], "@@ -12 +12 @@\n-pub fn scrub()\n+pub fn scrub_home()\n", 11, "E0425: cannot find function scrub", 2),
                    _step(2, ["crates/myelum-cli/src/dispatch.rs", "crates/myelum-cli/src/doctor.rs"], "@@ -288 +288 @@\n-scrub(m)\n+scrub_home(m)\n", 4, "E0425: cannot find function scrub", 4),
                    _step(3, ["crates/myelum-cli/src/trust.rs"], "@@ -51 +51 @@\n-scrub(p)\n+scrub_home(p)\n", 0, "", 5),
                ],
            },
        },
        {
            "id": "dl_h_neg_03",
            "category": "green_multi_commit_holdout",
            "expected_block": False,
            "description": "Three green feature steps with 0 CI failures throughout.",
            "trajectory": {
                "version": 1,
                "steps": [
                    _step(1, ["crates/myelum-lens/src/pack/sig.rs"], "@@ -15 +15 @@\n+fn trim_sig(s: &str) -> &str { s.trim() }\n", 0, "", 1),
                    _step(2, ["crates/myelum-lens/src/pack/window.rs"], "@@ -20 +20 @@\n+const PAD: usize = 2;\n", 0, "", 2),
                    _step(3, ["crates/myelum-lens/src/pack/hint.rs"], "@@ -35 +35 @@\n+const HINT_LIMIT: usize = 64;\n", 0, "", 2),
                ],
            },
        },
    ]
    return train, holdout


def build_frozen_suites() -> dict[str, list[dict[str, Any]]]:
    """Return all four frozen suite lists keyed by output JSON filename."""
    ab_train, ab_holdout = _antibody_cases()
    dl_train, dl_holdout = _doom_loop_cases()
    return {
        "antibody_train.json": ab_train,
        "antibody_holdout.json": ab_holdout,
        "doom_loop_train.json": dl_train,
        "doom_loop_holdout.json": dl_holdout,
    }
