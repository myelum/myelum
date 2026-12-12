#!/usr/bin/env python3
"""Antigravity hook wiring `myelum guard` (antibodies + loop-check). Stdlib only."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover (non-POSIX fallback)
    fcntl = None  # type: ignore[assignment]

sys.dont_write_bytecode = True
_HOOK_DIR = str(pathlib.Path(__file__).resolve().parent)
if _HOOK_DIR not in sys.path:
    sys.path.insert(0, _HOOK_DIR)

import guard_diff

MAX_STDIN_BYTES = 16 * 1024 * 1024
MAX_STEP_DIFF_BYTES = 8 * 1024
MAX_STATE_BYTES = 512 * 1024
MAX_STEPS = 24
MAX_ERR_SIG = 200
ANTIBODIES_TIMEOUT_S = 2.5
LOOP_CHECK_TIMEOUT_S = 2.0
LOCK_TIMEOUT_S = 0.8

SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
CTRL_RE = re.compile(r"[\x00-\x1f]")
CARGO_NAME_RE = re.compile(r'^name\s*=\s*["\'](engram|myelum)["\']$')

EDIT_TOOLS = frozenset({
    "edit_file", "write_file", "write_to_file", "replace_file_content", "multi_replace_file_content",
})
UNIVERSAL_SECURITY_RULES = frozenset({
    "hardcoded_secret", "curl_pipe_shell", "no_egress_bypass", "gha_unpinned_action",
    "removed_cli_adapter", "frozen_migration_edit", "tls_verify_disabled", "sql_format_injection",
    "symlink_follow_escape", "wildcard_bind", "sqlite_attach_database", "sqlite_unsafe_pragma",
    "shell_command_injection",
})
LOOP_SIGNAL_KEYS = ("exact_repeat", "alpha_repeat", "flip_flop", "cbf_barrier_tripped", "error_stuck")


def _plain(val: Any) -> str:
    return val if isinstance(val, str) and val and not CTRL_RE.search(val) else ""


def _resolve_exec(raw: str) -> str | None:
    if hit := shutil.which(raw):
        return hit
    cand = pathlib.Path(raw).expanduser()
    return str(cand) if cand.is_file() and os.access(cand, os.X_OK) else None


def _multicall_myelum(path: str | None) -> str | None:
    if not path:
        return None
    real = os.path.realpath(path)
    return real if os.path.basename(real) == "myelum" and os.path.isfile(real) and os.access(real, os.X_OK) else None


def find_myelum_bin() -> str | None:
    """Locate `myelum` in precedence order without shadowing by standalone `engram`."""
    if val := os.environ.get("MYELUM_BIN", "").strip():
        return _resolve_exec(val)
    if found := shutil.which("myelum"):
        return found
    home = pathlib.Path.home()
    for cand in (home / ".local" / "bin" / "myelum", home / ".cargo" / "bin" / "myelum"):
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    if val := os.environ.get("ENGRAM_BIN", "").strip():
        return _multicall_myelum(_resolve_exec(val))
    return _multicall_myelum(shutil.which("engram"))


def _diag(msg: str) -> None:
    with contextlib.suppress(OSError):
        sys.stderr.write(f"myelum guard: {msg}\n")
        sys.stderr.flush()


def _on_error_policy() -> str:
    raw = os.environ.get("MYELUM_GUARD_ON_ERROR", "").strip().lower()
    return raw if raw in ("open", "warn", "closed") else "open"


def _fail_closed_verdict(reason: str) -> dict[str, Any]:
    return {"decision": "deny", "reason": f"myelum guard fail-closed (strict): {reason}"}


def _run_myelum_json_status(
    binary: str, args: list[str], stdin_text: str, timeout_s: float
) -> tuple[dict[str, Any] | None, str, str]:
    try:
        proc = subprocess.run(
            [binary, *args], input=stdin_text.encode("utf-8"), capture_output=True, timeout=timeout_s, check=False
        )
    except subprocess.TimeoutExpired:
        return None, f"timed out after {timeout_s:.1f}s", ""
    except (OSError, subprocess.SubprocessError):
        return None, "failed to execute myelum binary", ""
    stderr_text = proc.stderr.decode("utf-8", errors="replace").strip() if proc.stderr else ""
    if proc.returncode != 0:
        return None, f"myelum exited {proc.returncode}", stderr_text
    if not proc.stdout:
        return None, "empty guard output", stderr_text
    try:
        parsed = json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, "malformed JSON from myelum", stderr_text
    if not isinstance(parsed, dict) or parsed.get("ok") is not True:
        return None, "guard returned error envelope", stderr_text
    return parsed, "", stderr_text


def _run_myelum_json(binary: str, args: list[str], stdin_text: str, timeout_s: float) -> dict[str, Any] | None:
    parsed, _, _ = _run_myelum_json_status(binary, args, stdin_text, timeout_s)
    return parsed


def _run_antibodies(binary: str, diff: str, strict: bool) -> tuple[dict[str, Any] | None, str]:
    base_args = ["guard", "antibodies", "--stdin", "--json"]
    if strict:
        parsed, err, stderr_text = _run_myelum_json_status(
            binary, ["guard", "antibodies", "--stdin", "--strict", "--json"], diff, ANTIBODIES_TIMEOUT_S
        )
        if parsed is None and "unknown flag '--strict'" in stderr_text:
            parsed, err, _ = _run_myelum_json_status(binary, base_args, diff, ANTIBODIES_TIMEOUT_S)
        return parsed, err
    parsed, err, _ = _run_myelum_json_status(binary, base_args, diff, ANTIBODIES_TIMEOUT_S)
    return parsed, err


def _normalized_workspaces(payload: dict[str, Any]) -> tuple[list[pathlib.Path], str]:
    cwd, raw_ws = _plain(payload.get("cwd")), payload.get("workspacePaths")
    cands = ([_plain(p) for p in raw_ws[:16]] if isinstance(raw_ws, list) else []) + ([cwd] if cwd else [])
    roots = list(dict.fromkeys(
        pathlib.Path(r) for item in cands if item and os.path.isabs(item) and os.path.isdir(r := os.path.realpath(item))
    ))
    return roots, (os.path.realpath(cwd) if cwd and os.path.isabs(cwd) else (str(roots[0]) if roots else ""))


def _resolve_tool_target(
    tool_name: str, args: dict[str, Any], workspaces: list[pathlib.Path], base_cwd: str
) -> tuple[str, str, pathlib.Path | None]:
    keys: tuple[str, ...] = ("Path", "TargetFile", "AbsolutePath")
    if tool_name != "edit_file" or ("Replacement" not in args and "Edits" not in args):
        keys = (*keys, "Target")
    raw_path = next((c for k in keys if (c := _plain(args.get(k)))), "")
    abs_path = raw_path if os.path.isabs(raw_path) else (os.path.join(base_cwd, raw_path) if raw_path and base_cwd else "")
    if not abs_path:
        return "", "", None
    joined = os.path.join(os.path.realpath(os.path.dirname(abs_path)), os.path.basename(abs_path))
    real_target = os.path.realpath(joined) if os.path.islink(joined) else joined
    tp = pathlib.Path(real_target)
    best = max((ws for ws in workspaces if tp.is_relative_to(ws)), key=lambda w: len(w.parts), default=None)
    return (tp.relative_to(best).as_posix(), real_target, best) if best else (os.path.basename(real_target), real_target, None)


def _has_strict_sentinel_dir(ws: pathlib.Path) -> bool:
    return (ws / ".myelum" / "guard-strict").exists() or (ws / ".engram" / "guard-strict").exists()


def _has_strict_sentinel(ws: pathlib.Path) -> bool:
    if _has_strict_sentinel_dir(ws):
        return True
    for ancestor in ws.parents:
        if (ancestor / ".git").exists():
            return _has_strict_sentinel_dir(ancestor)
    return False


def _check_strict_dir(ws: pathlib.Path) -> bool:
    if _has_strict_sentinel_dir(ws) or (ws / "crates" / "myelum-cli" / "Cargo.toml").is_file():
        return True
    raw = guard_diff.read_regular_bounded(ws / "Cargo.toml", 65536)
    if not raw:
        return False
    in_pkg = True
    for raw_line in raw.decode("utf-8", errors="ignore").splitlines():
        if (line := raw_line.split("#", 1)[0].strip()).startswith("["):
            in_pkg = line == "[package]"
        elif in_pkg and CARGO_NAME_RE.match(line):
            return True
    return False


def _is_strict_workspace(ws: pathlib.Path) -> bool:
    if _check_strict_dir(ws):
        return True
    for ancestor in ws.parents:
        if (ancestor / ".git").exists():
            return _check_strict_dir(ancestor)
    return False


def _resolve_guard_dir(*, create: bool) -> str | None:
    base = _plain(os.environ.get("PLUGIN_DATA", ""))
    if not base or not os.path.isabs(base):
        return None
    uid, guard_dir = os.geteuid(), os.path.join(base, "guard-loop")
    for path, parents, tighten in ((base, True, False), (guard_dir, False, True)):
        try:
            if not os.path.lexists(path):
                if not create:
                    return None
                if parents:
                    os.makedirs(path, mode=0o700, exist_ok=True)
                else:
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(path, 0o700)
            dfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                st = os.fstat(dfd)
                if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
                    return None
                if tighten:
                    os.fchmod(dfd, 0o700)
            finally:
                os.close(dfd)
        except OSError:
            return None
    return guard_dir


@contextlib.contextmanager
def _session_lock(guard_dir: str, session: str) -> Iterator[bool]:
    if fcntl is None:
        yield True
        return
    uid = os.geteuid()
    lock_path = os.path.join(guard_dir, f".{session}.lock")
    fd = -1
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid:
            os.close(fd)
            yield False
            return
        os.fchmod(fd, 0o600)
        deadline = time.monotonic() + LOCK_TIMEOUT_S
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES) or time.monotonic() >= deadline:
                    os.close(fd)
                    yield False
                    return
                time.sleep(0.005)
    except OSError:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        yield False
        return
    try:
        yield True
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


def _load_loop_state(state_path: str) -> dict[str, Any] | None:
    uid, empty = os.geteuid(), {"version": 1, "total_steps": 0, "last_alerted_step": 0, "steps": []}
    try:
        fd = os.open(state_path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return empty
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_size > MAX_STATE_BYTES:
                return None
            os.fchmod(fh.fileno(), 0o600)
            raw = fh.read(MAX_STATE_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_STATE_BYTES:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return empty
    if not isinstance(data, dict) or not isinstance(data.get("steps"), list):
        return empty
    return {
        "version": 1,
        "total_steps": int(data.get("total_steps", len(data["steps"]))),
        "last_alerted_step": int(data.get("last_alerted_step", 0)),
        "steps": data["steps"][-MAX_STEPS:],
    }


def _save_loop_state(guard_dir: str, session: str, state: dict[str, Any]) -> bool:
    uid, state_path, tmp_path = os.geteuid(), os.path.join(guard_dir, f"{session}.json"), ""
    encoded = json.dumps(state, separators=(",", ":")).encode("utf-8")
    try:
        if os.path.lexists(state_path):
            st = os.lstat(state_path)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != uid:
                return False
        fd, tmp_path = tempfile.mkstemp(prefix=f".{session}.", suffix=".tmp", dir=guard_dir)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        if os.path.lexists(state_path) and not stat.S_ISREG(os.lstat(state_path).st_mode):
            os.unlink(tmp_path)
            return False
        os.replace(tmp_path, state_path)
        tmp_path = ""
        dir_fd = os.open(guard_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return True
    except OSError:
        with contextlib.suppress(OSError):
            if tmp_path:
                os.unlink(tmp_path)
        return False


def _classify_antibody_hits(
    data: dict[str, Any], strict: bool
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    raw_hits = data.get("hits")
    hits = [h for h in raw_hits if isinstance(h, dict)] if isinstance(raw_hits, list) else []
    data_blocked = data.get("blocked") is True
    blocking: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    for h in hits:
        sev = h.get("severity")
        is_univ = h.get("rule") in UNIVERSAL_SECURITY_RULES
        if is_univ or sev in ("blocker", "error") or (strict and sev == "warning") or (sev is None and data_blocked):
            blocking.append(h)
        elif sev == "warning":
            warnings.append(h)
    if not blocking and data_blocked and hits:
        blocking = hits
    return blocking, warnings


def _format_hits(hits: list[dict[str, Any]]) -> str:
    parts = [
        f"{h.get('rule', 'unknown')} at {h.get('path', '?')}:{h.get('line', 1)}"
        + (f" ({h['detail']})" if h.get("detail") else "")
        for h in hits[:3]
        if isinstance(h, dict)
    ]
    if not parts:
        return ""
    suffix = f" (+{len(hits) - 3} more)" if len(hits) > 3 else ""
    return f"{'; '.join(parts)}{suffix}"


def _verdict_from_hits(hits: list[dict[str, Any]], strict: bool) -> dict[str, Any]:
    mode = os.environ.get("MYELUM_GUARD_MODE", "auto").strip().lower()
    if (mode := mode if mode in ("auto", "deny", "ask", "warn") else "auto") == "warn":
        if summary := _format_hits(hits):
            _diag(f"warn mode bypassed antibodies: {summary}")
        return {}
    is_deny = strict or any(
        isinstance(h, dict)
        and (h.get("rule") in UNIVERSAL_SECURITY_RULES or h.get("severity") == "blocker")
        for h in hits
    )
    decision = ("deny" if is_deny else "ask") if mode == "auto" else mode
    summary = _format_hits(hits)
    if not summary:
        return {}
    return {"decision": decision, "reason": f"myelum guard antibodies: {summary}"}


def _payload_has_strict_sentinel(payload: dict[str, Any] | None) -> bool:
    if not isinstance(payload, dict):
        return False
    workspaces, _ = _normalized_workspaces(payload)
    return any(_has_strict_sentinel(ws) for ws in workspaces)


def _build_pre_tool_diff(tool_name: str, args: dict[str, Any], rel: str, real_t: str) -> str:
    if real_t and not rel.endswith(".rs") and tool_name not in ("write_file", "write_to_file"):
        chunks = guard_diff._extract_chunks(tool_name, args)
        raw = guard_diff.read_regular_bounded(real_t, guard_diff.MAX_FILE_SCAN_BYTES)
        if chunks and raw:
            file_text = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n")
            match_all = tool_name == "edit_file"
            hunks: list[str] = []
            for old_t, new_t, start_hint in chunks:
                spans = guard_diff._find_line_spans(file_text, old_t, new_t, start_hint, match_all=match_all)
                if spans:
                    for s_idx, _, old_l, new_l in spans:
                        start = s_idx + 1
                        hunks.append("\n".join([
                            f"@@ -{start},{len(old_l)} +{start},{len(new_l)} @@",
                            *(f"-{x}" for x in old_l),
                            *(f"+{x}" for x in new_l),
                        ]))
                else:
                    old_l, new_l = guard_diff._split_lines(old_t), guard_diff._split_lines(new_t)
                    if old_l or new_l:
                        start = start_hint or 1
                        hunks.append("\n".join([
                            f"@@ -{start},{len(old_l)} +{start},{len(new_l)} @@",
                            *(f"-{x}" for x in old_l),
                            *(f"+{x}" for x in new_l),
                        ]))
            if hunks:
                return guard_diff.truncate_utf8_lines(
                    f"--- a/{rel}\n+++ b/{rel}\n" + "\n".join(hunks) + "\n",
                    guard_diff.MAX_DIFF_BYTES,
                )
    return guard_diff.build_edit_diff(tool_name, args, rel, real_t, guard_diff.MAX_DIFF_BYTES, rust_context=True)


def handle_pre_tool(payload: dict[str, Any]) -> dict[str, Any]:
    tc = payload.get("toolCall")
    if not isinstance(tc, dict) or not isinstance(tc.get("name"), str) or not isinstance(tc.get("args"), dict):
        return {}
    tool_name, args = tc["name"], tc["args"]
    workspaces, base_cwd = _normalized_workspaces(payload)
    diffs: list[tuple[str, bool, bool]] = []
    if tool_name in EDIT_TOOLS:
        rel, real_t, ws_root = _resolve_tool_target(tool_name, args, workspaces, base_cwd)
        if rel and (diff := _build_pre_tool_diff(tool_name, args, rel, real_t)):
            strict = _is_strict_workspace(ws_root) if ws_root else any(_is_strict_workspace(w) for w in workspaces)
            strict_sentinel = (
                _has_strict_sentinel(ws_root) if ws_root else any(_has_strict_sentinel(w) for w in workspaces)
            )
            diffs.append((diff, strict, strict_sentinel))
    elif tool_name == "run_command" and isinstance(args.get("CommandLine"), str):
        for gdir, commit_all in guard_diff.extract_git_commits(args["CommandLine"], base_cwd):
            diff, repo_root = guard_diff.run_git_diff(gdir, commit_all=commit_all)
            if diff:
                root_path = pathlib.Path(repo_root)
                diffs.append((diff, _is_strict_workspace(root_path), _has_strict_sentinel(root_path)))
    if not diffs:
        return {}
    on_error = _on_error_policy()
    binary = find_myelum_bin()
    if not binary:
        _diag("myelum binary not found")
        if on_error == "closed" or any(sentinel for _, _, sentinel in diffs):
            return _fail_closed_verdict("myelum binary not found")
        return {}
    for diff, strict, strict_sentinel in diffs:
        fail_closed = strict_sentinel or on_error == "closed"
        reply, err = _run_antibodies(binary, diff, strict)
        if reply is None:
            _diag(err)
            if fail_closed:
                return _fail_closed_verdict(err)
            continue
        data = reply.get("data")
        if not isinstance(data, dict):
            _diag("malformed guard response payload")
            if fail_closed:
                return _fail_closed_verdict("malformed guard response payload")
            continue
        blocking, warnings = _classify_antibody_hits(data, strict)
        if blocking:
            return _verdict_from_hits(blocking, strict)
        if warnings:
            if summary := _format_hits(warnings):
                _diag(f"advisory warning(s): {summary}")
    return {}


def handle_post_tool(payload: dict[str, Any]) -> dict[str, Any]:
    session, tc = _plain(payload.get("conversationId")), payload.get("toolCall")
    if not SESSION_RE.match(session) or not isinstance(tc, dict) or not isinstance(tc.get("name"), str) or not isinstance(tc.get("args"), dict):
        return {}
    tool_name, args = tc["name"], tc["args"]
    err = payload.get("error") if isinstance(payload.get("error"), str) else ""
    if tool_name in EDIT_TOOLS and not err:
        workspaces, base_cwd = _normalized_workspaces(payload)
        rel, real_t, _ = _resolve_tool_target(tool_name, args, workspaces, base_cwd)
        diff = guard_diff.build_edit_diff(tool_name, args, rel, real_t, MAX_STEP_DIFF_BYTES, post=True) if rel else ""
        guard_dir = _resolve_guard_dir(create=True) if diff else None
        if guard_dir:
            with _session_lock(guard_dir, session) as locked:
                if locked and (state := _load_loop_state(os.path.join(guard_dir, f"{session}.json"))) is not None:
                    steps = [*state["steps"][-(MAX_STEPS - 1) :], {"files": [rel], "diff": diff, "ci_failures": None, "error_signature": "", "blast_files": 1}]
                    steps[-1]["blast_files"] = len({f for s in steps for f in s.get("files", []) if isinstance(f, str)})
                    state["steps"], state["total_steps"] = steps, int(state.get("total_steps", 0)) + 1
                    _save_loop_state(guard_dir, session, state)
    elif tool_name == "run_command" and isinstance(args.get("CommandLine"), str) and guard_diff.is_check_command(args["CommandLine"]):
        if guard_dir := _resolve_guard_dir(create=False):
            with _session_lock(guard_dir, session) as locked:
                if locked and (state := _load_loop_state(os.path.join(guard_dir, f"{session}.json"))) and state["steps"]:
                    latest = state["steps"][-1]
                    latest["ci_failures"], latest["error_signature"] = (1, " ".join(err.split())[:MAX_ERR_SIG]) if err.strip() else (0, "")
                    _save_loop_state(guard_dir, session, state)
    return {}


def handle_pre_invocation(payload: dict[str, Any]) -> dict[str, Any]:
    session = _plain(payload.get("conversationId"))
    guard_dir = _resolve_guard_dir(create=False) if SESSION_RE.match(session) else None
    state_path = os.path.join(guard_dir, f"{session}.json") if guard_dir else ""
    if not guard_dir or not os.path.lexists(state_path):
        return {}
    with _session_lock(guard_dir, session) as locked:
        state = _load_loop_state(state_path) if locked else None
    if state is None:
        return {}
    steps, total = state["steps"], int(state.get("total_steps", len(state["steps"])))
    if len(steps) < 2 or int(state.get("last_alerted_step", 0)) == total or not (binary := find_myelum_bin()):
        return {}
    req = json.dumps({"version": 1, "steps": steps}, separators=(",", ":"))
    reply = _run_myelum_json(binary, ["guard", "loop-check", "--stdin", "--json"], req, LOOP_CHECK_TIMEOUT_S)
    data = reply.get("data") if reply else None
    if not isinstance(data, dict) or data.get("blocked") is not True:
        return {}
    with _session_lock(guard_dir, session) as locked:
        fresh = _load_loop_state(state_path) if locked else None
        if fresh is None:
            return {}
        fresh["last_alerted_step"] = max(int(fresh.get("last_alerted_step", 0)), total)
        if not _save_loop_state(guard_dir, session, fresh):
            return {}
    signals = data.get("signals") if isinstance(data.get("signals"), dict) else {}
    sig_str = ", ".join(k for k in LOOP_SIGNAL_KEYS if signals.get(k) is True) or "loop"
    msg = (
        f"myelum guard loop-check warning: {data.get('reason') or 'edit loop detected'} ({sig_str}). "
        "Pause, inspect the root cause, and change approach instead of repeating or reverting edits."
    )
    return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    out: dict[str, Any] = {}
    is_pre_tool = bool(args and args[0] == "pre-tool")
    on_error = _on_error_policy()
    payload: dict[str, Any] | None = None
    try:
        handlers = {"pre-tool": handle_pre_tool, "post-tool": handle_post_tool, "pre-invocation": handle_pre_invocation}
        if not any(os.environ.get(v, "").strip().lower() == "off" for v in ("MYELUM_GUARD", "ENGRAM_GUARD")) and args and args[0] in handlers:
            raw = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
            if not raw:
                if is_pre_tool and on_error == "closed":
                    _diag("empty hook JSON input")
                    out = _fail_closed_verdict("empty hook JSON input")
            elif len(raw) > MAX_STDIN_BYTES:
                _diag("hook stdin exceeds byte limit")
                if is_pre_tool and on_error == "closed":
                    out = _fail_closed_verdict("hook stdin exceeds byte limit")
            else:
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parsed = None
                if not isinstance(parsed, dict):
                    _diag("malformed hook JSON input")
                    if is_pre_tool and on_error == "closed":
                        out = _fail_closed_verdict("malformed hook JSON input")
                else:
                    payload = parsed
                    out = handlers[args[0]](payload)
    except Exception:  # noqa: BLE001 (bounded lifecycle hook boundary)
        _diag("unexpected hook error")
        if is_pre_tool and (on_error == "closed" or _payload_has_strict_sentinel(payload)):
            out = _fail_closed_verdict("unexpected hook error")
        else:
            out = {}
    if out or not is_pre_tool:
        sys.stdout.write(json.dumps(out, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
