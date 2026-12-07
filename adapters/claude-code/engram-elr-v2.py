#!/usr/bin/env python3
"""Portable ELR v2.0/v2.1 adapter helpers: CI log triage, spawn-time routing, and batch preflight.

- `ci-triage`: pipes raw CI/compiler/test logs through `engram-lens ci-slice --format ir`
  into `decide extract --schema <failure.v1|pr.v1> --from-ci-slice --compact`.
- `spawn-route`: calls `decide route` strictly once at subagent/atom spawn (D918).
- `batch-preflight`: delegates to sibling `engram-elr-preflight.py` for concurrent
  `engram boot | decide batch-preflight` + `engram impact --blast` at spawn time.
- Shared zero-egress, binary discovery, and WAL telemetry live in `engram_elr_common.py`.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import time
from typing import Any

VALID_EXTRACT_SCHEMAS = ("failure.v1", "pr.v1")
DEFAULT_MAX_LINES = 250
LENS_TIMEOUT_SECS = 10.0
DECIDE_EXTRACT_TIMEOUT_SECS = 5.0
DECIDE_ROUTE_TIMEOUT_SECS = 3.0
MAX_PLAYBOOKS = 2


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


try:
    _COMMON = _load_common()
except (OSError, RuntimeError, ImportError) as _exc:
    if __name__ == "__main__":
        err = {"ok": False, "error": f"engram_elr_common.py unavailable ({type(_exc).__name__})"}
        print(json.dumps(err, separators=(",", ":")))
        raise SystemExit(2)
    raise

find_bin = _COMMON.find_bin
find_engram_bin = _COMMON.find_engram_bin
find_lens_bin = _COMMON.find_lens_bin
find_decide_bin = _COMMON.find_decide_bin
resolve_work_dir = _COMMON.resolve_work_dir
has_no_egress_sentinel = _COMMON.has_no_egress_sentinel
is_offline_required = _COMMON.is_offline_required
_estimate_tokens = _COMMON.estimate_tokens
record_wal_telemetry = _COMMON.record_wal_telemetry


def _tail_lines(text: str, max_lines: int) -> str:
    lines = text.splitlines()
    return text if len(lines) <= max_lines else "\n".join(lines[-max_lines:])


def _safe_json_or_raw(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"raw": text}


def _run_subprocess(
    cmd: list[str], *, cwd: str, input_text: str, timeout: float, label: str
) -> tuple[str | None, str | None]:
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, input=input_text, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return None, f"{label} timed out"
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"{label} error ({type(exc).__name__})"
    if proc.returncode != 0:
        return None, f"{label} exited {proc.returncode}"
    if not proc.stdout.strip():
        return None, f"{label} returned empty output"
    return proc.stdout, None


def _ci_fallback(
    sliced_text: str | None, extract_input: str, schema: str, effective_offline: bool, warnings: list[str]
) -> dict[str, Any]:
    return {
        "ok": True,
        "fallback": "ci_slice_only" if sliced_text else "tail_only",
        "offline": effective_offline,
        "schema": "ir.v1" if sliced_text else schema,
        "data": _safe_json_or_raw(extract_input),
        "warnings": warnings,
    }


def _route_fallback(effective_offline: bool, fallback_tier: str, warning: str) -> dict[str, Any]:
    return {
        "ok": True,
        "schema": "route.v1",
        "spawn_only": True,
        "mutates_tools": False,
        "offline": effective_offline,
        "fallback": True,
        "selected_playbooks": [],
        "recommended_tier": fallback_tier,
        "risk_flags": [],
        "warning": warning,
    }


def _extract_telemetry_meta(
    parsed: dict[str, Any], effective_offline: bool, elapsed_ms: int
) -> tuple[str, str | None, int]:
    backend = str(parsed.get("backend") or ("offline_rust" if effective_offline else "openrouter"))
    model = parsed.get("model") if isinstance(parsed.get("model"), str) else None
    reported_ms = parsed.get("latency_ms")
    latency_ms = reported_ms if type(reported_ms) is int and reported_ms >= 0 else elapsed_ms
    return backend, model, latency_ms


def triage_ci_log(
    raw_log: str,
    *,
    schema: str = "failure.v1",
    cwd: str | None = None,
    max_lines: int = DEFAULT_MAX_LINES,
    offline: bool = False,
    lens_bin: str | None = None,
    decide_bin: str | None = None,
    engram_bin: str | None = None,
) -> dict[str, Any]:
    """Run `engram-lens ci-slice --format ir | decide extract --from-ci-slice` with graceful fallback."""
    if schema not in VALID_EXTRACT_SCHEMAS:
        return {"ok": False, "error": f"unsupported extract schema: {schema}"}

    resolved_cwd = resolve_work_dir(cwd)
    if resolved_cwd is None:
        return {"ok": False, "error": "invalid or inaccessible working directory", "offline": True}
    work_dir = str(resolved_cwd)
    effective_offline = is_offline_required(work_dir, offline)
    lens = lens_bin if lens_bin is not None else find_lens_bin()
    decide = decide_bin if decide_bin is not None else find_decide_bin()
    engram = engram_bin if engram_bin is not None else find_engram_bin()

    raw_tokens = _estimate_tokens(raw_log)
    t0 = time.monotonic()
    bounded_max_lines = max(1, min(DEFAULT_MAX_LINES, max_lines))
    sliced_text: str | None = None
    warnings: list[str] = []

    if lens:
        lens_cmd = [lens, "ci-slice", "--format", "ir", "--max-lines", str(bounded_max_lines)]
        stdout, err = _run_subprocess(
            lens_cmd, cwd=work_dir, input_text=raw_log, timeout=LENS_TIMEOUT_SECS, label="engram-lens ci-slice"
        )
        if stdout is not None:
            sliced_text = stdout
        elif err:
            warnings.append(f"{err}; using bounded tail fallback")
    else:
        warnings.append("engram-lens binary not found; using bounded tail fallback")

    if not decide:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if sliced_text:
            try:
                ir_obj = json.loads(sliced_text)
            except json.JSONDecodeError:
                ir_obj = {"raw_slice": sliced_text}
            record_wal_telemetry(
                engram, work_dir, kind="ci_slice", backend="engram_lens", model=None,
                raw_tokens=raw_tokens, emitted_tokens=_estimate_tokens(sliced_text), latency_ms=elapsed_ms,
            )
            return {
                "ok": True, "fallback": "ci_slice_only", "offline": effective_offline, "schema": "ir.v1",
                "data": ir_obj,
                "warnings": warnings + ["decide binary not found; returning deterministic ci-slice IR"],
            }
        return {
            "ok": True, "fallback": "tail_only", "offline": effective_offline, "schema": schema,
            "data": {"tail": _tail_lines(raw_log, bounded_max_lines)},
            "warnings": warnings + ["decide binary not found; returning bounded tail"],
        }

    extract_input = sliced_text if sliced_text is not None else _tail_lines(raw_log, bounded_max_lines)
    decide_cmd = [decide, "extract", "--schema", schema, "--compact"]
    if sliced_text is not None:
        decide_cmd.append("--from-ci-slice")
    if effective_offline:
        decide_cmd.append("--offline")

    stdout, err = _run_subprocess(
        decide_cmd, cwd=work_dir, input_text=extract_input, timeout=DECIDE_EXTRACT_TIMEOUT_SECS, label="decide extract"
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if stdout is None:
        warnings.append(err or "decide extract failed")
        return _ci_fallback(sliced_text, extract_input, schema, effective_offline, warnings)

    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        warnings.append("decide extract emitted invalid JSON")
        return _ci_fallback(sliced_text, extract_input, schema, effective_offline, warnings)

    if not isinstance(parsed, dict) or parsed.get("ok") is not True or not isinstance(parsed.get("data"), dict):
        warnings.append("decide extract returned malformed envelope")
        return _ci_fallback(sliced_text, extract_input, schema, effective_offline, warnings)

    backend, model, latency_ms = _extract_telemetry_meta(parsed, effective_offline, elapsed_ms)
    record_wal_telemetry(
        engram, work_dir, kind="extract", backend=backend, model=model,
        raw_tokens=raw_tokens, emitted_tokens=_estimate_tokens(stdout), latency_ms=latency_ms,
    )
    if warnings:
        parsed["warnings"] = warnings
    return parsed


def route_spawn(
    brief: str,
    *,
    role: str | None = None,
    paths: list[str] | None = None,
    tier: str | None = None,
    context: str | None = None,
    cwd: str | None = None,
    offline: bool = False,
    phase: str = "spawn",
    decide_bin: str | None = None,
    engram_bin: str | None = None,
) -> dict[str, Any]:
    """Run spawn-time-only `decide route` (never mutates mid-session `tools[]` per D918)."""
    explicit_phase = (phase or "").strip().lower()
    env_phase_raw = os.environ.get("ENGRAM_ROUTE_PHASE")
    env_phase = env_phase_raw.strip().lower() if env_phase_raw is not None else None
    if explicit_phase != "spawn" or (env_phase is not None and env_phase != "spawn"):
        return {
            "ok": False,
            "error": "decide route is strictly spawn-time only (D918); mid-session tools[] mutation is forbidden",
            "spawn_only": True,
            "mutates_tools": False,
        }

    resolved_cwd = resolve_work_dir(cwd)
    if resolved_cwd is None:
        return {
            "ok": False, "error": "invalid or inaccessible working directory",
            "spawn_only": True, "mutates_tools": False, "offline": True,
        }
    work_dir = str(resolved_cwd)
    effective_offline = is_offline_required(work_dir, offline)
    decide = decide_bin if decide_bin is not None else find_decide_bin()
    engram = engram_bin if engram_bin is not None else find_engram_bin()
    fallback_tier = tier or "medium"

    if not decide:
        return _route_fallback(effective_offline, fallback_tier, "decide binary not found; using default spawn route")

    cmd = [decide, "route", "--brief", "-", "--compact"]
    if role:
        cmd.append(f"--role={role}")
    if tier:
        cmd.append(f"--tier={tier}")
    if context:
        cmd.append(f"--context={context}")
    for target_path in paths or []:
        if target_path:
            cmd.append(f"--path={target_path}")
    if effective_offline:
        cmd.append("--offline")

    raw_tokens = _estimate_tokens(brief)
    t0 = time.monotonic()
    stdout, err = _run_subprocess(
        cmd, cwd=work_dir, input_text=brief, timeout=DECIDE_ROUTE_TIMEOUT_SECS, label="decide route"
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if stdout is None:
        return _route_fallback(effective_offline, fallback_tier, err or "decide route failed")

    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        return _route_fallback(effective_offline, fallback_tier, "decide route emitted invalid JSON")

    if not _is_valid_route_payload(parsed):
        return _route_fallback(effective_offline, fallback_tier, "decide route returned invalid route.v1 envelope")

    parsed["spawn_only"] = True
    parsed["mutates_tools"] = False
    backend, model, latency_ms = _extract_telemetry_meta(parsed, effective_offline, elapsed_ms)
    record_wal_telemetry(
        engram, work_dir, kind="route", backend=backend, model=model,
        raw_tokens=raw_tokens, emitted_tokens=_estimate_tokens(stdout), latency_ms=latency_ms,
    )
    return parsed


def _is_valid_route_payload(payload: Any) -> bool:
    if not isinstance(payload, dict) or payload.get("ok") is not True or payload.get("schema") != "route.v1":
        return False
    selected = payload.get("selected_playbooks")
    if not isinstance(selected, list) or len(selected) > MAX_PLAYBOOKS or not all(isinstance(p, str) for p in selected):
        return False
    return isinstance(payload.get("recommended_tier"), str)


def _load_preflight_module() -> Any:
    return _COMMON.load_sibling_module(__file__, "engram-elr-preflight.py", "engram_elr_preflight")


def batch_preflight(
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
    """Delegate concurrent spawn-time preflight to `engram-elr-preflight.py`."""
    try:
        mod = _load_preflight_module()
    except (OSError, RuntimeError, ImportError) as exc:
        return {
            "ok": False,
            "error": f"engram-elr-preflight.py unavailable ({type(exc).__name__})",
            "spawn_only": True,
            "mutates_tools": False,
        }
    return mod.run_batch_preflight(
        brief, role=role, tier=tier, paths=paths, context=context, phase=phase,
        cwd=cwd, offline=offline, engram_bin=engram_bin, decide_bin=decide_bin,
    )


def _add_spawn_args(parser: argparse.ArgumentParser, phase_help: str) -> None:
    parser.add_argument("--brief", default=None, help="Atom brief text (defaults to stdin when omitted)")
    parser.add_argument("--role", default=None)
    parser.add_argument("--path", dest="paths", action="append", default=[])
    parser.add_argument("--tier", default=None)
    parser.add_argument("--context", default=None)
    parser.add_argument("--phase", default="spawn", help=phase_help)
    parser.add_argument("--cwd", default=None)
    parser.add_argument("--offline", action="store_true")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="engram-elr-v2.py",
        description="Portable ELR v2.0/v2.1 CI-triage, spawn-time routing, and batch preflight helper",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ci = sub.add_parser("ci-triage", help="Run engram-lens ci-slice | decide extract on stdin or file")
    p_ci.add_argument("--schema", choices=VALID_EXTRACT_SCHEMAS, default="failure.v1")
    p_ci.add_argument("--file", dest="input_file", default=None, help="Optional log file (defaults to stdin)")
    p_ci.add_argument("--max-lines", type=int, default=DEFAULT_MAX_LINES)
    p_ci.add_argument("--cwd", default=None)
    p_ci.add_argument("--offline", action="store_true")

    _add_spawn_args(
        sub.add_parser("spawn-route", help="Run spawn-time-only decide route (D918)"),
        "Must be 'spawn' (mid-session routing is refused)",
    )
    _add_spawn_args(
        sub.add_parser("batch-preflight", help="Run concurrent boot+decide batch-preflight and impact --blast"),
        "Must be 'spawn' (mid-session calls are refused)",
    )

    args = parser.parse_args(argv)
    if args.command == "ci-triage":
        if args.input_file:
            try:
                raw_log = pathlib.Path(args.input_file).read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                print(json.dumps({"ok": False, "error": f"failed reading input file ({type(exc).__name__})"}))
                return 2
        else:
            raw_log = sys.stdin.read()
        result = triage_ci_log(
            raw_log, schema=args.schema, cwd=args.cwd, max_lines=args.max_lines, offline=args.offline
        )
    elif args.command == "batch-preflight":
        brief = args.brief if args.brief is not None else sys.stdin.read()
        result = batch_preflight(
            brief, role=args.role, tier=args.tier, paths=args.paths, context=args.context,
            phase=args.phase, cwd=args.cwd, offline=args.offline,
        )
    else:
        brief = args.brief if args.brief is not None else sys.stdin.read()
        result = route_spawn(
            brief, role=args.role, paths=args.paths, tier=args.tier, context=args.context,
            cwd=args.cwd, offline=args.offline, phase=args.phase,
        )

    print(json.dumps(result, separators=(",", ":")))
    return 0 if result.get("ok") is True else 2


if __name__ == "__main__":
    raise SystemExit(main())
