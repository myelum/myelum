#!/usr/bin/env python3
"""Shared zero-egress, binary discovery, UTF-8 bounding, and WAL telemetry helpers
for the portable ELR v2.0/v2.1 Claude Code adapters (`engram-elr-v2.py`, `engram-elr-preflight.py`).
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import shutil
import subprocess
from typing import Any

MAX_BRIEF_BYTES = 16 * 1024
MAX_BACKEND_BYTES = 64
MAX_MODEL_BYTES = 128


def is_executable_file(path: pathlib.Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def find_bin(name: str, env_var: str | None = None) -> str | None:
    """Locate a binary via optional env override, PATH, ~/.local/bin, or ~/.cargo/bin."""
    if env_var:
        override = os.environ.get(env_var, "").strip()
        if override:
            resolved = shutil.which(override)
            if resolved:
                return resolved
            candidate = pathlib.Path(override).expanduser()
            return str(candidate) if is_executable_file(candidate) else None

    found = shutil.which(name)
    if found:
        return found

    home = pathlib.Path.home()
    for directory in (home / ".local" / "bin", home / ".cargo" / "bin"):
        candidate = directory / name
        if is_executable_file(candidate):
            return str(candidate)
    return None


def find_engram_bin() -> str | None:
    return find_bin("engram", env_var="ENGRAM_BIN")


def find_lens_bin() -> str | None:
    return find_bin("engram-lens", env_var="ENGRAM_LENS_BIN")


def find_decide_bin() -> str | None:
    return find_bin("decide", env_var="DECIDE_BIN")


def resolve_work_dir(cwd: str | None) -> pathlib.Path | None:
    """Resolve and validate the target working directory; return None if invalid or inaccessible."""
    try:
        raw = cwd if cwd is not None else os.getcwd()
        if not raw or not raw.strip():
            return None
        resolved = pathlib.Path(raw).expanduser().resolve(strict=True)
        if not resolved.is_dir():
            return None
        if not os.access(resolved, os.R_OK | os.X_OK):
            return None
        return resolved
    except OSError:
        return None


def path_exists_fail_closed(path: pathlib.Path) -> bool:
    """Return True if path exists OR cannot be inspected safely (e.g. PermissionError)."""
    try:
        os.lstat(path)
        return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True


def has_no_egress_sentinel(cwd: str) -> bool:
    """Return True if cwd or any ancestor up to the enclosing git root has `.engram/no-egress`.

    Fails closed (returns True) when cwd or any sentinel path cannot be inspected.
    """
    resolved = resolve_work_dir(cwd)
    if resolved is None:
        return True
    for directory in (resolved, *resolved.parents):
        if path_exists_fail_closed(directory / ".engram" / "no-egress"):
            return True
        try:
            os.lstat(directory / ".git")
            break
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return True
    return False


def is_offline_required(cwd: str, explicit_offline: bool = False) -> bool:
    """Return True if any zero-egress control (`--offline`, `DECIDE_OFFLINE=1`, `.engram/no-egress`) is active."""
    return (
        explicit_offline
        or os.environ.get("DECIDE_OFFLINE") == "1"
        or has_no_egress_sentinel(cwd)
    )


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, len(text.encode("utf-8")) // 4)


def truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    """Truncate text to at most `max_bytes` UTF-8 bytes without splitting a multi-byte codepoint."""
    if max_bytes <= 0 or not text:
        return ""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def record_wal_telemetry(
    engram_bin: str | None,
    root: str,
    *,
    kind: str,
    backend: str,
    model: str | None,
    raw_tokens: int,
    emitted_tokens: int,
    latency_ms: int,
) -> bool:
    """Best-effort non-blocking WAL telemetry emitter; never blocks or fails the caller."""
    if os.environ.get("ENGRAM_TELEMETRY_DISABLE") == "1" or not engram_bin:
        return False
    if not is_executable_file(pathlib.Path(engram_bin)):
        return False
    safe_backend = truncate_utf8_bytes((backend or "unknown").strip() or "unknown", MAX_BACKEND_BYTES)
    cmd = [
        engram_bin,
        f"--root={root}",
        "telemetry",
        "record",
        "--kind",
        kind,
        f"--backend={safe_backend}",
        "--raw-tokens",
        str(max(0, raw_tokens)),
        "--emitted-tokens",
        str(max(0, emitted_tokens)),
        "--latency-ms",
        str(max(0, latency_ms)),
    ]
    if model and model.strip():
        safe_model = truncate_utf8_bytes(model.strip(), MAX_MODEL_BYTES)
        if safe_model:
            cmd.append(f"--model={safe_model}")
    try:
        subprocess.Popen(
            cmd,
            cwd=root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return True
    except OSError:
        return False


def load_sibling_module(script_file: str, filename: str, module_name: str) -> Any:
    """Load a sibling Python module located beside `script_file` without mutating `sys.path`."""
    path = pathlib.Path(script_file).resolve().parent / filename
    if not path.is_file():
        raise FileNotFoundError(f"missing sibling module: {filename}")
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load sibling module: {filename}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
