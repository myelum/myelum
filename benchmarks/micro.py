#!/usr/bin/env python3
"""Offline CLI latency micro-benchmark for myelum.

Runs strictly offline (DECIDE_OFFLINE=1) against the enclosing myelum Git repository
(or any registered --root) with zero external API calls or external repositories.

Usage:
  python3 benchmarks/micro.py
  python3 benchmarks/micro.py --bin target/release/myelum --iters 20 --warmup 2
  python3 benchmarks/micro.py --iters 5 --json-out /tmp/micro.json
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import statistics
import subprocess
import sys
import time
from typing import Any


def detect_repo_root() -> pathlib.Path:
    proc = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        check=True,
    )
    return pathlib.Path(proc.stdout.strip())


def run_offline(
    cmd: list[str],
    *,
    cwd: pathlib.Path,
    stdin_text: str | None = None,
) -> tuple[int, str, str, float]:
    env = os.environ.copy()
    env["DECIDE_OFFLINE"] = "1"
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        input=stdin_text,
        capture_output=True,
        text=True,
        env=env,
    )
    ms = (time.perf_counter() - t0) * 1000.0
    return proc.returncode, proc.stdout, proc.stderr, ms


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(p * len(sorted_vals)))
    return sorted_vals[idx]


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline CLI latency micro-benchmark for myelum")
    parser.add_argument("--bin", dest="binary", default="", help="Path to myelum binary (default: PATH)")
    parser.add_argument("--root", default="", help="Registered Git root to benchmark against (default: repo root)")
    parser.add_argument(
        "--target",
        default="crates/myelum-cli/src/context.rs",
        help="Repo-relative target file for context/preflight benchmarks",
    )
    parser.add_argument("--iters", type=int, default=20, help="Measured iterations per command (default: 20)")
    parser.add_argument("--warmup", type=int, default=2, help="Warmup iterations per command (default: 2)")
    parser.add_argument("--json-out", default="", help="Optional path to write JSON results")
    args = parser.parse_args()

    binary = args.binary or shutil.which("myelum")
    if not binary:
        print("error: myelum binary not found; pass --bin target/release/myelum", file=sys.stderr)
        return 2

    root = pathlib.Path(args.root).resolve() if args.root else detect_repo_root()
    if not (root / args.target).is_file():
        print(f"error: target file not found under {root}: {args.target}", file=sys.stderr)
        return 2

    rc, ver_out, ver_err, _ = run_offline([binary, "--version"], cwd=root)
    if rc != 0:
        print(f"error: failed to run {binary} --version: {ver_err.strip()}", file=sys.stderr)
        return rc
    version = ver_out.strip()

    # Ensure root is initialized when running on a fresh checkout (idempotent, outside repo tree).
    rc, _, init_err, _ = run_offline([binary, "memory", "init", "--root", str(root)], cwd=root)
    if rc != 0:
        print(f"error: myelum memory init failed: {init_err.strip()}", file=sys.stderr)
        return rc

    hook_payload = json.dumps({"cwd": str(root), "tool_input": {"file_path": args.target}})
    specs: list[tuple[str, list[str], str | None]] = [
        ("ro_boot_4096", [binary, "memory", "--root", str(root), "--read-only", "boot", "--max-tokens", "4096"], None),
        ("ro_boot_32768", [binary, "memory", "--root", str(root), "--read-only", "boot", "--max-tokens", "32768"], None),
        ("ro_status", [binary, "memory", "--root", str(root), "--read-only", "status"], None),
        ("hook_preflight", [binary, "--offline", "hook", "preflight"], hook_payload),
        ("hook_match", [binary, "--offline", "hook", "match"], hook_payload),
        (
            "context_budget_1200",
            [binary, "--offline", "context", "--root", str(root), "--path", args.target, "--budget", "1200", "--json"],
            None,
        ),
        (
            "context_budget_4000",
            [binary, "--offline", "context", "--root", str(root), "--path", args.target, "--budget", "4000", "--json"],
            None,
        ),
        (
            "preflight_offline_pack",
            [
                binary,
                "--offline",
                "preflight",
                "--root",
                str(root),
                "--path",
                args.target,
                "--brief",
                "Audit context packing",
                "--pack",
                "--compact",
            ],
            None,
        ),
        (
            "brief_repo_symbols",
            [
                binary,
                "--offline",
                "brief",
                "report_similar",
                "triage_features_q10",
            ],
            None,
        ),
        (
            "gather_batch_reuse",
            [
                binary,
                "--offline",
                "gather",
                "--no-cache",
                f"{args.target}:1-40",
                "crates/myelum-cli/src/brief.rs:1-40",
            ],
            None,
        ),
        (
            "verify_triage",
            [
                binary,
                "--offline",
                "verify",
                "--file",
                args.target,
                "--json",
            ],
            None,
        ),
    ]

    results: dict[str, Any] = {}
    print(f"Binary: {version} (iters={args.iters}, warmup={args.warmup}, offline=1)")
    for name, cmd, stdin_text in specs:
        for _ in range(max(0, args.warmup)):
            rc, _, err, _ = run_offline(cmd, cwd=root, stdin_text=stdin_text)
            if rc != 0:
                print(f"error: warmup failed for {name}: {err.strip()}", file=sys.stderr)
                return rc
        samples: list[float] = []
        last_stdout = ""
        for _ in range(max(1, args.iters)):
            rc, out, err, ms = run_offline(cmd, cwd=root, stdin_text=stdin_text)
            if rc != 0:
                print(f"error: run failed for {name}: {err.strip()}", file=sys.stderr)
                return rc
            samples.append(ms)
            last_stdout = out
        samples.sort()
        entry: dict[str, Any] = {
            "iters": len(samples),
            "median_ms": round(statistics.median(samples), 2),
            "p95_ms": round(percentile(samples, 0.95), 2),
            "min_ms": round(samples[0], 2),
        }
        if name.startswith("context_budget_"):
            ctx_obj = json.loads(last_stdout)
            entry["budget_ledger"] = ctx_obj.get("budget_ledger")
            entry["truncated"] = ctx_obj.get("truncated")
            entry["degraded_targets"] = ctx_obj.get("degraded_targets")
            entry["has_code_skeletons_in_prelude"] = "## Code Skeletons" in ctx_obj.get("prelude", "")
        results[name] = entry
        print(f"  {name:24s} median={entry['median_ms']:6.2f} ms  p95={entry['p95_ms']:6.2f} ms  min={entry['min_ms']:6.2f} ms")

    if args.json_out:
        out_path = pathlib.Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps({"version": version, "benchmarks": results}, indent=2) + "\n",
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
