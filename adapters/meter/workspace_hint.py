from __future__ import annotations

import os
import subprocess
from pathlib import Path

NO_GIT_WORKTREE_HINT = "No Git worktree here. Avoid git diff; check edits with local tests or targeted reads."
GIT_TIMEOUT_SECONDS = 1.0

_SUSPICIOUS_STDERR_TOKENS = (
    b"dubious ownership",
    b"unsafe repository",
    b"safe.directory",
    b"permission denied",
    b"operation not permitted",
    b"cannot change to",
    b"no such file",
    b"not a directory",
    b"bad config",
    b"error:",
    b"warning:",
    b"usage:",
    b"unable to",
    b"failed to",
    b"corrupt",
    b"invalid option",
    b"unknown option",
    b"index file",
)


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["LANGUAGE"] = "C"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_SSH_COMMAND"] = "false"
    env["GIT_ALLOW_PROTOCOL"] = ""
    return env


def _is_confirmed_missing_git_worktree(cwd_path: Path) -> bool:
    if not cwd_path.is_absolute():
        return False
    try:
        proc = subprocess.run(
            ["git", "-C", os.fspath(cwd_path), "rev-parse", "--is-inside-work-tree"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
            env=_git_env(),
        )
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return False

    if proc.returncode != 128:
        return False

    stdout = proc.stdout if isinstance(proc.stdout, bytes) else b""
    stderr = proc.stderr if isinstance(proc.stderr, bytes) else b""
    if stdout.strip():
        return False
    if b"not a git repository" not in stderr:
        return False

    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    if not lines or len(lines) > 2:
        return False
    if b"not a git repository" not in lines[0]:
        return False
    if len(lines) == 2 and not lines[1].lower().startswith(
        b"stopping at filesystem boundary"
    ):
        return False

    stderr_lower = stderr.lower()
    if stderr_lower.count(b"fatal:") > 1:
        return False
    for token in _SUSPICIOUS_STDERR_TOKENS:
        if token in stderr_lower:
            return False
    return True


def add_workspace_hint(guidance: str, cwd: str | os.PathLike) -> str:
    if not isinstance(guidance, str) or not guidance.strip():
        return guidance
    if NO_GIT_WORKTREE_HINT in guidance:
        return guidance
    if cwd is None or isinstance(cwd, bool):
        return guidance
    try:
        raw_cwd = os.fspath(cwd)
    except TypeError:
        return guidance
    if not isinstance(raw_cwd, str) or not raw_cwd or "\x00" in raw_cwd:
        return guidance
    cwd_path = Path(raw_cwd)
    if not cwd_path.is_absolute():
        return guidance
    if not _is_confirmed_missing_git_worktree(cwd_path):
        return guidance
    if guidance.endswith("\n"):
        return f"{guidance}{NO_GIT_WORKTREE_HINT}\n"
    return f"{guidance}\n{NO_GIT_WORKTREE_HINT}"
