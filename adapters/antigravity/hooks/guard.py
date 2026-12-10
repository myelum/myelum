#!/usr/bin/env python3
"""Antigravity hook wiring `myelum guard` (antibodies + loop-check). Stdlib only, fail-open."""

from __future__ import annotations

import contextlib
import json
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any

MAX_STDIN_BYTES, MAX_DIFF_BYTES, MAX_STEP_DIFF_BYTES = 16 * 1024 * 1024, 1_500_000, 8 * 1024
MAX_STATE_BYTES, MAX_FILE_SCAN_BYTES, MAX_STEPS, MAX_ERR_SIG = 512 * 1024, 512 * 1024, 24, 200
ANTIBODIES_TIMEOUT_S, GIT_DIFF_TIMEOUT_S, LOOP_CHECK_TIMEOUT_S = 2.5, 2.0, 2.0

SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
CTRL_RE = re.compile(r"[\x00-\x1f]")
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
CARGO_NAME_RE = re.compile(r'^name\s*=\s*["\'](engram|myelum)["\']$')
CHECK_FALLBACK_RE = re.compile(
    r"(?:^|[\s;|&(/])(?:cargo|pytest|unittest|vitest|jest|ruff|mypy|tsc|make|nextest|clippy"
    r"|npm\s+test|pnpm\s+test|bun\s+test|go\s+test|test-[A-Za-z0-9_.-]*)(?=$|[\s;|&)/])",
    re.IGNORECASE,
)

EDIT_TOOLS = frozenset({"edit_file", "write_file", "write_to_file", "replace_file_content", "multi_replace_file_content"})
UNIVERSAL_SECURITY_RULES = frozenset({
    "hardcoded_secret", "curl_pipe_shell", "no_egress_bypass", "gha_unpinned_action",
    "removed_cli_adapter", "frozen_migration_edit", "tls_verify_disabled", "sql_format_injection",
    "symlink_follow_escape", "wildcard_bind", "sqlite_attach_database", "sqlite_unsafe_pragma",
})
GIT_VALUE_FLAGS = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"})
SHELL_SEPS, CHECK_RUNNERS, CHECK_WRAPPERS = frozenset({"&&", "||", ";", "|", "&", "\n", "(", ")"}), frozenset({"npm", "pnpm", "bun", "go"}), frozenset({"uv", "uvx", "npx"})
CHECK_BINS = frozenset({"cargo", "pytest", "unittest", "vitest", "jest", "ruff", "mypy", "tsc", "make", "nextest", "clippy"})
SCRUB_GIT_ENV = frozenset({"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"})
LOOP_SIGNAL_KEYS = ("exact_repeat", "alpha_repeat", "flip_flop", "cbf_barrier_tripped", "error_stuck")


def _plain(val: Any) -> str:
    return val if isinstance(val, str) and val and not CTRL_RE.search(val) else ""


def _truncate_utf8_lines(text: str, limit: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text
    cut = raw[:limit]
    return (cut[: nl + 1] if (nl := cut.rfind(b"\n")) > 0 else cut).decode("utf-8", errors="ignore")


def find_myelum_bin() -> str | None:
    def _res(v: str) -> str | None:
        return shutil.which(v) or (str(c) if (c := pathlib.Path(v).expanduser()).is_file() and os.access(c, os.X_OK) else None)

    def _unwrap_engram(p: str | None) -> str | None:
        if p and os.path.basename(p) == "engram" and os.path.islink(p) and os.path.basename(real := os.path.realpath(p)) == "myelum":
            return real
        return p

    if val := os.environ.get("MYELUM_BIN", "").strip():
        return _res(val)
    if found := shutil.which("myelum"):
        return found
    if val := os.environ.get("ENGRAM_BIN", "").strip():
        return _unwrap_engram(_res(val))
    home = pathlib.Path.home()
    for cand in (home / ".local" / "bin" / "myelum", home / ".cargo" / "bin" / "myelum"):
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return _unwrap_engram(shutil.which("engram"))


def _run_myelum_json(binary: str, args: list[str], stdin_text: str, timeout_s: float) -> dict[str, Any] | None:
    try:
        proc = subprocess.run([binary, *args], input=stdin_text.encode("utf-8"), capture_output=True, timeout=timeout_s, check=False)
        parsed = json.loads(proc.stdout.decode("utf-8")) if proc.returncode == 0 and proc.stdout else None
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return parsed if isinstance(parsed, dict) and parsed.get("ok") is True else None


def _run_git_cached_diff(target_dir: str) -> str:
    if not target_dir or not os.path.isdir(target_dir):
        return ""
    env = {k: v for k, v in os.environ.items() if k not in SCRUB_GIT_ENV}
    try:
        proc = subprocess.run(["git", "-C", target_dir, "diff", "--cached", "--unified=3"], stdin=subprocess.DEVNULL, capture_output=True, timeout=GIT_DIFF_TIMEOUT_S, env=env, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return _truncate_utf8_lines(proc.stdout.decode("utf-8", errors="replace"), MAX_DIFF_BYTES) if proc.returncode == 0 and proc.stdout else ""


def _normalized_workspaces(payload: dict[str, Any]) -> tuple[list[pathlib.Path], str]:
    cwd, raw_ws = _plain(payload.get("cwd")), payload.get("workspacePaths")
    cands = ([_plain(p) for p in raw_ws[:16]] if isinstance(raw_ws, list) else []) + ([cwd] if cwd else [])
    roots = list(dict.fromkeys(pathlib.Path(r) for item in cands if item and os.path.isabs(item) and os.path.isdir(r := os.path.realpath(item))))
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


def _is_strict_workspace(ws: pathlib.Path) -> bool:
    if (ws / ".engram" / "guard-strict").exists() or (ws / "crates" / "myelum-cli" / "Cargo.toml").is_file():
        return True
    try:
        cargo = ws / "Cargo.toml"
        text = cargo.read_bytes()[:65536].decode("utf-8", errors="ignore") if cargo.is_file() else ""
    except OSError:
        return False
    in_pkg = True
    for raw in text.splitlines():
        if (line := raw.split("#", 1)[0].strip()).startswith("["):
            in_pkg = line == "[package]"
        elif in_pkg and CARGO_NAME_RE.match(line):
            return True
    return False


def _find_line_in_file(real_target: str, needles: tuple[str, ...]) -> int:
    try:
        st = os.lstat(real_target) if real_target and any(needles) else None
        content = pathlib.Path(real_target).read_bytes()[:MAX_FILE_SCAN_BYTES].decode("utf-8", errors="ignore") if st and stat.S_ISREG(st.st_mode) and st.st_size <= MAX_FILE_SCAN_BYTES else ""
    except OSError:
        return 1
    return next((content[:pos].count("\n") + 1 for n in needles if n and (pos := content.find(n)) >= 0), 1)


def _build_edit_diff(
    tool_name: str, args: dict[str, Any], rel: str, real_target: str, limit: int, *, post: bool = False
) -> str:
    def _s(d: dict[str, Any], k: str) -> str:
        return v if isinstance((v := d.get(k)), str) else ""

    def _ln(v: Any) -> int:
        return v if isinstance(v, int) and not isinstance(v, bool) and v >= 1 else 1

    chunks: list[tuple[str, str, int]] = []
    if tool_name == "edit_file":
        items = args["Edits"] if isinstance(args.get("Edits"), list) and args["Edits"] else [args]
        chunks = [
            (_s(it, "Target"), _s(it, "Replacement"),
             _find_line_in_file(real_target, (_s(it, "Replacement"), _s(it, "Target")) if post else (_s(it, "Target"), _s(it, "Replacement"))))
            for it in items if isinstance(it, dict)
        ]
    elif tool_name in ("write_file", "write_to_file"):
        body = _s(args, "Content") if "Content" in args else _s(args, "CodeContent")
        chunks = [("", body, 1)] if body else []
    elif tool_name == "replace_file_content":
        chunks = [(_s(args, "TargetContent"), _s(args, "ReplacementContent"), _ln(args.get("StartLine")))]
    elif tool_name == "multi_replace_file_content" and isinstance(args.get("ReplacementChunks"), list):
        chunks = [(_s(c, "TargetContent"), _s(c, "ReplacementContent"), _ln(c.get("StartLine"))) for c in args["ReplacementChunks"] if isinstance(c, dict)]
    hunks = []
    for old_t, new_t, start in chunks:
        old_l = old_t.replace("\r\n", "\n").removesuffix("\n").split("\n") if old_t else []
        new_l = new_t.replace("\r\n", "\n").removesuffix("\n").split("\n") if new_t else []
        if old_l or new_l:
            hunks.append("\n".join([f"@@ -{start},{len(old_l)} +{start},{len(new_l)} @@", *(f"-{x}" for x in old_l), *(f"+{x}" for x in new_l)]))
    return _truncate_utf8_lines(f"--- a/{rel}\n+++ b/{rel}\n" + "\n".join(hunks) + "\n", limit) if hunks else ""


def _parse_shell_cmds(cmd: str) -> list[list[str]] | None:
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|()")
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        return None
    segs, cur = [], []
    for tok in [*tokens, ";"]:
        if tok not in SHELL_SEPS:
            cur.append(tok)
            continue
        i = 0
        while i < len(cur) and (ENV_ASSIGN_RE.match(cur[i]) or cur[i] in ("command", "time", "nohup") or os.path.basename(cur[i]) == "env"):
            is_env = os.path.basename(cur[i]) == "env"
            i += 1
            while is_env and i < len(cur) and (cur[i].startswith("-") or ENV_ASSIGN_RE.match(cur[i])):
                i += 1
        if cur[i:]:
            segs.append(cur[i:])
        cur = []
    return segs


def _extract_git_commit_dirs(cmd: str, base_cwd: str) -> list[str]:
    segs = _parse_shell_cmds(cmd)
    cur_dir, found = base_cwd, []
    for seg in segs or ():
        head = os.path.basename(seg[0])
        if head == "cd" and (nxt := next((a for a in seg[1:] if not a.startswith("-") and a != "-"), "")):
            cur_dir = nxt if os.path.isabs(nxt) else os.path.join(cur_dir, nxt)
        elif head == "git":
            target, i = cur_dir, 1
            while i < len(seg):
                tok = seg[i]
                if tok.startswith("-C") and (len(tok) > 2 or i + 1 < len(seg)):
                    nxt, i = (seg[i + 1], i + 2) if tok == "-C" else (tok[2:], i + 1)
                    target = nxt if os.path.isabs(nxt) else os.path.join(target, nxt)
                elif tok in GIT_VALUE_FLAGS:
                    i += 2
                elif tok.startswith("-"):
                    i += 1
                else:
                    if tok == "commit" and target and "-h" not in seg[i:] and "--help" not in seg[i:] and (real := os.path.realpath(target)) not in found:
                        found.append(real)
                    break
    return found


def _is_check_command(cmd: str) -> bool:
    segs = _parse_shell_cmds(cmd)
    if segs is None:
        return bool(CHECK_FALLBACK_RE.search(cmd))
    for seg in segs:
        head, rest = os.path.basename(seg[0]).lower(), seg[1:]
        if (
            head in CHECK_BINS or head.startswith("test-") or (head in CHECK_RUNNERS and "test" in rest)
            or (head.startswith("python") and any(a in ("unittest", "pytest") for a in rest))
            or (head in CHECK_WRAPPERS and any(os.path.basename(a).lower() in CHECK_BINS for a in rest))
            or (head in ("sh", "bash", "zsh") and any(os.path.basename(a).lower().startswith("test-") for a in rest))
        ):
            return True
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
                os.makedirs(path, mode=0o700, exist_ok=True) if parents else os.mkdir(path, 0o700)
            if not stat.S_ISDIR((st := os.lstat(path)).st_mode) or st.st_uid != uid:
                return None
            if tighten:
                os.chmod(path, 0o700)
        except OSError:
            return None
    return guard_dir


def _load_loop_state(state_path: str) -> dict[str, Any] | None:
    uid, empty = os.geteuid(), {"version": 1, "total_steps": 0, "last_alerted_step": 0, "steps": []}
    if not os.path.lexists(state_path):
        return empty
    try:
        if not stat.S_ISREG((st := os.lstat(state_path)).st_mode) or st.st_uid != uid or st.st_size > MAX_STATE_BYTES:
            return None
        os.chmod(state_path, 0o600)
        with os.fdopen(os.open(state_path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as fh:
            fst = os.fstat(fh.fileno())
            raw = fh.read(MAX_STATE_BYTES + 1) if stat.S_ISREG(fst.st_mode) and fst.st_uid == uid else None
    except OSError:
        return None
    if raw is None or len(raw) > MAX_STATE_BYTES:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return empty
    if not isinstance(data, dict) or not isinstance(data.get("steps"), list):
        return empty
    return {"version": 1, "total_steps": int(data.get("total_steps", len(data["steps"]))), "last_alerted_step": int(data.get("last_alerted_step", 0)), "steps": data["steps"][-MAX_STEPS:]}


def _save_loop_state(guard_dir: str, session: str, state: dict[str, Any]) -> bool:
    uid, state_path, tmp_path = os.geteuid(), os.path.join(guard_dir, f"{session}.json"), ""
    encoded = json.dumps(state, separators=(",", ":")).encode("utf-8")
    try:
        if os.path.lexists(state_path) and (not stat.S_ISREG((st := os.lstat(state_path)).st_mode) or st.st_uid != uid):
            return False
        fd, tmp_path = tempfile.mkstemp(prefix=f".{session}.", suffix=".tmp", dir=guard_dir)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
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


def _verdict_from_hits(hits: list[dict[str, Any]], strict: bool) -> dict[str, Any]:
    mode = os.environ.get("MYELUM_GUARD_MODE", "auto").strip().lower()
    if (mode := mode if mode in ("auto", "deny", "ask", "warn") else "auto") == "warn":
        return {}
    is_univ = any(isinstance(h, dict) and h.get("rule") in UNIVERSAL_SECURITY_RULES for h in hits)
    decision = ("deny" if (is_univ or strict) else "ask") if mode == "auto" else mode
    parts = [f"{h.get('rule', 'unknown')} at {h.get('path', '?')}:{h.get('line', 1)}" + (f" ({h['detail']})" if h.get("detail") else "") for h in hits[:3] if isinstance(h, dict)]
    return {"decision": decision, "reason": f"myelum guard antibodies: {'; '.join(parts)}" + (f" (+{len(hits) - 3} more)" if len(hits) > 3 else "")} if parts else {}


def handle_pre_tool(payload: dict[str, Any]) -> dict[str, Any]:
    tc = payload.get("toolCall")
    if not isinstance(tc, dict) or not isinstance(tc.get("name"), str) or not isinstance(tc.get("args"), dict):
        return {}
    tool_name, args = tc["name"], tc["args"]
    workspaces, base_cwd = _normalized_workspaces(payload)
    diffs: list[tuple[str, bool]] = []
    if tool_name in EDIT_TOOLS:
        rel, real_t, ws_root = _resolve_tool_target(tool_name, args, workspaces, base_cwd)
        if rel and (diff := _build_edit_diff(tool_name, args, rel, real_t, MAX_DIFF_BYTES)):
            diffs.append((diff, _is_strict_workspace(ws_root) if ws_root else any(_is_strict_workspace(w) for w in workspaces)))
    elif tool_name == "run_command" and isinstance(args.get("CommandLine"), str):
        diffs = [(d, _is_strict_workspace(pathlib.Path(g))) for g in _extract_git_commit_dirs(args["CommandLine"], base_cwd) if (d := _run_git_cached_diff(g))]
    binary = find_myelum_bin() if diffs else None
    for diff, strict in diffs if binary else ():
        reply = _run_myelum_json(binary, ["guard", "antibodies", "--stdin", "--json"], diff, ANTIBODIES_TIMEOUT_S)
        data = reply.get("data") if reply else None
        if isinstance(data, dict) and data.get("blocked") is True and isinstance(data.get("hits"), list) and data["hits"]:
            return _verdict_from_hits(data["hits"], strict)
    return {}


def handle_post_tool(payload: dict[str, Any]) -> dict[str, Any]:
    session, tc = _plain(payload.get("conversationId")), payload.get("toolCall")
    if not SESSION_RE.match(session) or not isinstance(tc, dict) or not isinstance(tc.get("name"), str) or not isinstance(tc.get("args"), dict):
        return {}
    tool_name, args, err = tc["name"], tc["args"], (payload.get("error") if isinstance(payload.get("error"), str) else "")
    if tool_name in EDIT_TOOLS and not err:
        workspaces, base_cwd = _normalized_workspaces(payload)
        rel, real_t, _ = _resolve_tool_target(tool_name, args, workspaces, base_cwd)
        diff = _build_edit_diff(tool_name, args, rel, real_t, MAX_STEP_DIFF_BYTES, post=True) if rel else ""
        guard_dir = _resolve_guard_dir(create=True) if diff else None
        state = _load_loop_state(os.path.join(guard_dir, f"{session}.json")) if guard_dir else None
        if guard_dir and state is not None:
            steps = [*state["steps"][-(MAX_STEPS - 1) :], {"files": [rel], "diff": diff, "ci_failures": None, "error_signature": "", "blast_files": 1}]
            steps[-1]["blast_files"] = len({f for s in steps for f in s.get("files", []) if isinstance(f, str)})
            state["steps"], state["total_steps"] = steps, int(state.get("total_steps", 0)) + 1
            _save_loop_state(guard_dir, session, state)
    elif tool_name == "run_command" and isinstance(args.get("CommandLine"), str) and _is_check_command(args["CommandLine"]):
        guard_dir = _resolve_guard_dir(create=False)
        state = _load_loop_state(os.path.join(guard_dir, f"{session}.json")) if guard_dir else None
        if guard_dir and state and state["steps"]:
            latest = state["steps"][-1]
            latest["ci_failures"], latest["error_signature"] = (1, " ".join(err.split())[:MAX_ERR_SIG]) if err.strip() else (0, "")
            _save_loop_state(guard_dir, session, state)
    return {}


def handle_pre_invocation(payload: dict[str, Any]) -> dict[str, Any]:
    session = _plain(payload.get("conversationId"))
    guard_dir = _resolve_guard_dir(create=False) if SESSION_RE.match(session) else None
    state_path = os.path.join(guard_dir, f"{session}.json") if guard_dir else ""
    if not guard_dir or not os.path.lexists(state_path) or (state := _load_loop_state(state_path)) is None:
        return {}
    steps, total = state["steps"], int(state.get("total_steps", len(state["steps"])))
    if len(steps) < 2 or int(state.get("last_alerted_step", 0)) == total or not (binary := find_myelum_bin()):
        return {}
    reply = _run_myelum_json(binary, ["guard", "loop-check", "--stdin", "--json"], json.dumps({"version": 1, "steps": steps}, separators=(",", ":")), LOOP_CHECK_TIMEOUT_S)
    data = reply.get("data") if reply else None
    if not isinstance(data, dict) or data.get("blocked") is not True:
        return {}
    state["last_alerted_step"] = total
    if not _save_loop_state(guard_dir, session, state):
        return {}
    signals = data.get("signals") if isinstance(data.get("signals"), dict) else {}
    sig_str = ", ".join(k for k in LOOP_SIGNAL_KEYS if signals.get(k) is True) or "loop"
    msg = f"myelum guard loop-check warning: {data.get('reason') or 'edit loop detected'} ({sig_str}). Pause, inspect the root cause, and change approach instead of repeating or reverting edits."
    return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}


def main(argv: list[str] | None = None) -> int:
    out: dict[str, Any] = {}
    try:
        args = sys.argv[1:] if argv is None else argv
        handlers = {"pre-tool": handle_pre_tool, "post-tool": handle_post_tool, "pre-invocation": handle_pre_invocation}
        if not any(os.environ.get(v, "").strip().lower() == "off" for v in ("MYELUM_GUARD", "ENGRAM_GUARD")) and args and args[0] in handlers:
            raw = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
            if raw and len(raw) <= MAX_STDIN_BYTES and isinstance((payload := json.loads(raw.decode("utf-8"))), dict):
                out = handlers[args[0]](payload)
    except Exception:  # noqa: BLE001 (fail open for Antigravity lifecycle hook)
        out = {}
    sys.stdout.write(json.dumps(out, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
