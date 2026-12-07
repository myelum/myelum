#!/usr/bin/env python3
"""Concurrent ELR v2.1 spawn-time preflight helper (`engram-elr-preflight.py`).

Imported by `engram-elr-v2.py` to serve `batch-preflight`:
- Thread 1: `engram --root=<cwd> --read-only boot --max-tokens 4096` piped into
  `decide batch-preflight` (honoring `--offline`, `DECIDE_OFFLINE=1`, `.engram/no-egress`).
- Thread 2: `engram --root=<cwd> --read-only impact --blast <paths...>` when `--path` is set.
- Enforces the D918 spawn-only guard, passes all option values via `--flag=value` syntax,
  bounds brief size in UTF-8 bytes, records non-blocking `batch_preflight` WAL telemetry,
  and fails gracefully without leaking subprocess stdout/stderr secrets.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
import pathlib
import subprocess
import time
from typing import Any


def _load_common() -> Any:
    path = pathlib.Path(__file__).resolve().parent / "engram_elr_common.py"
    if not path.is_file():
        raise FileNotFoundError("missing sibling module: engram_elr_common.py")
    spec = importlib.util.spec_from_file_location("engram_elr_common", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load sibling module: engram_elr_common.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_COMMON = _load_common()

MAX_BRIEF_BYTES: int = _COMMON.MAX_BRIEF_BYTES
find_bin = _COMMON.find_bin
resolve_work_dir = _COMMON.resolve_work_dir
has_no_egress_sentinel = _COMMON.has_no_egress_sentinel
is_offline_required = _COMMON.is_offline_required
_estimate_tokens = _COMMON.estimate_tokens
truncate_utf8_bytes = _COMMON.truncate_utf8_bytes

PREFLIGHT_SCHEMA = "elr_v21.preflight.v1"
BOOT_MAX_TOKENS = 4096
BOOT_TIMEOUT_SECS = 2.5
IMPACT_TIMEOUT_SECS = 2.5
DECIDE_PREFLIGHT_TIMEOUT_SECS = 4.0


def _run_boot_and_decide(
    *,
    engram: str | None,
    decide: str | None,
    work_dir: str,
    brief: str,
    role: str | None,
    tier: str | None,
    paths: list[str],
    context: str | None,
    effective_offline: bool,
) -> tuple[dict[str, Any] | None, list[str], int, int]:
    warnings: list[str] = []
    boot_stdout = "{}"
    bounded_brief = truncate_utf8_bytes(brief, MAX_BRIEF_BYTES)
    raw_tokens = _estimate_tokens(bounded_brief)

    if engram:
        boot_cmd = [
            engram,
            f"--root={work_dir}",
            "--read-only",
            "boot",
            "--max-tokens",
            str(BOOT_MAX_TOKENS),
        ]
        try:
            boot_proc = subprocess.run(
                boot_cmd,
                cwd=work_dir,
                capture_output=True,
                text=True,
                timeout=BOOT_TIMEOUT_SECS,
                check=False,
            )
            if boot_proc.returncode == 0 and boot_proc.stdout.strip():
                boot_stdout = boot_proc.stdout
                raw_tokens += _estimate_tokens(boot_stdout)
            elif boot_proc.returncode != 0:
                warnings.append(f"engram boot exited {boot_proc.returncode}")
            else:
                warnings.append("engram boot returned empty output")
        except subprocess.TimeoutExpired:
            warnings.append("engram boot timed out")
        except (OSError, subprocess.SubprocessError) as exc:
            warnings.append(f"engram boot error ({type(exc).__name__})")
    else:
        warnings.append("engram binary not found; skipping boot packet")

    if not decide:
        warnings.append("decide binary not found; skipping batch-preflight")
        return None, warnings, raw_tokens, 0

    decide_cmd = [decide, "batch-preflight", f"--brief={bounded_brief}", "--compact"]
    if role:
        decide_cmd.append(f"--role={role}")
    if tier:
        decide_cmd.append(f"--tier={tier}")
    if context:
        decide_cmd.append(f"--context={context}")
    for target in paths:
        decide_cmd.append(f"--path={target}")
    if effective_offline:
        decide_cmd.append("--offline")

    try:
        dec_proc = subprocess.run(
            decide_cmd,
            cwd=work_dir,
            input=boot_stdout,
            capture_output=True,
            text=True,
            timeout=DECIDE_PREFLIGHT_TIMEOUT_SECS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        warnings.append("decide batch-preflight timed out")
        return None, warnings, raw_tokens, 0
    except (OSError, subprocess.SubprocessError) as exc:
        warnings.append(f"decide batch-preflight error ({type(exc).__name__})")
        return None, warnings, raw_tokens, 0

    if dec_proc.returncode != 0 or not dec_proc.stdout.strip():
        msg = (
            f"decide batch-preflight exited {dec_proc.returncode}"
            if dec_proc.returncode != 0
            else "decide batch-preflight returned empty output"
        )
        warnings.append(msg)
        return None, warnings, raw_tokens, 0

    try:
        parsed = json.loads(dec_proc.stdout)
    except json.JSONDecodeError:
        warnings.append("decide batch-preflight emitted invalid JSON")
        return None, warnings, raw_tokens, 0

    if not isinstance(parsed, dict) or parsed.get("ok") is not True:
        warnings.append("decide batch-preflight returned malformed envelope")
        return None, warnings, raw_tokens, 0

    return parsed, warnings, raw_tokens, _estimate_tokens(dec_proc.stdout)


def _run_impact_blast(
    *, engram: str | None, work_dir: str, paths: list[str]
) -> tuple[dict[str, Any] | None, list[str]]:
    if not paths:
        return None, []
    if not engram:
        return None, ["engram binary not found; skipping impact --blast"]

    cmd = [engram, f"--root={work_dir}", "--read-only", "impact", "--blast"]
    if any(p.startswith("-") for p in paths):
        cmd.append("--")
    cmd.extend(paths)

    try:
        proc = subprocess.run(
            cmd,
            cwd=work_dir,
            capture_output=True,
            text=True,
            timeout=IMPACT_TIMEOUT_SECS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, ["engram impact --blast timed out"]
    except (OSError, subprocess.SubprocessError) as exc:
        return None, [f"engram impact --blast error ({type(exc).__name__})"]

    if proc.returncode != 0 or not proc.stdout.strip():
        msg = (
            f"engram impact --blast exited {proc.returncode}"
            if proc.returncode != 0
            else "engram impact --blast returned empty output"
        )
        return None, [msg]

    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None, ["engram impact --blast emitted invalid JSON"]

    if not isinstance(parsed, dict) or parsed.get("ok") is not True or not isinstance(parsed.get("data"), dict):
        return None, ["engram impact --blast returned malformed envelope"]

    return parsed["data"], []


def run_batch_preflight(
    brief: str,
    *,
    role: str | None = None,
    tier: str | None = None,
    paths: list[str] | None = None,
    context: str | None = None,
    phase: str = "spawn",
    cwd: str | None = None,
    offline: bool = False,
    engram_bin: str | None = None,
    decide_bin: str | None = None,
) -> dict[str, Any]:
    """Run concurrent boot+batch-preflight and impact --blast strictly at spawn time (D918)."""
    explicit_phase = (phase or "").strip().lower()
    env_phase_raw = os.environ.get("ENGRAM_ROUTE_PHASE")
    env_phase = env_phase_raw.strip().lower() if env_phase_raw is not None else None
    if explicit_phase != "spawn" or (env_phase is not None and env_phase != "spawn"):
        return {
            "ok": False,
            "error": "batch-preflight is strictly spawn-time only (D918); mid-session tools[] mutation is forbidden",
            "spawn_only": True,
            "mutates_tools": False,
        }

    resolved_cwd = resolve_work_dir(cwd)
    if resolved_cwd is None:
        return {
            "ok": False,
            "error": "invalid or inaccessible working directory",
            "spawn_only": True,
            "mutates_tools": False,
            "offline": True,
        }
    work_dir = str(resolved_cwd)
    effective_offline = is_offline_required(work_dir, offline)
    engram = engram_bin if engram_bin is not None else find_bin("engram", env_var="ENGRAM_BIN")
    decide = decide_bin if decide_bin is not None else find_bin("decide", env_var="DECIDE_BIN")
    clean_paths = [p.strip() for p in (paths or []) if p and p.strip()]

    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_preflight = pool.submit(
            _run_boot_and_decide,
            engram=engram or None,
            decide=decide or None,
            work_dir=work_dir,
            brief=brief,
            role=role,
            tier=tier,
            paths=clean_paths,
            context=context,
            effective_offline=effective_offline,
        )
        fut_impact = pool.submit(
            _run_impact_blast,
            engram=engram or None,
            work_dir=work_dir,
            paths=clean_paths,
        )
        preflight_obj, preflight_warnings, raw_tokens, emitted_tokens = fut_preflight.result()
        impact_obj, impact_warnings = fut_impact.result()

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if preflight_obj is not None:
        backend = str(preflight_obj.get("backend") or ("offline_rust" if effective_offline else "openrouter"))
        model = preflight_obj.get("model") if isinstance(preflight_obj.get("model"), str) else None
        _COMMON.record_wal_telemetry(
            engram or None,
            work_dir,
            kind="batch_preflight",
            backend=backend,
            model=model,
            raw_tokens=raw_tokens,
            emitted_tokens=emitted_tokens,
            latency_ms=elapsed_ms,
        )

    return {
        "ok": True,
        "schema": PREFLIGHT_SCHEMA,
        "spawn_only": True,
        "mutates_tools": False,
        "latency_ms": elapsed_ms,
        "offline": effective_offline,
        "preflight": preflight_obj,
        "impact": impact_obj,
        "warnings": preflight_warnings + impact_warnings,
    }
