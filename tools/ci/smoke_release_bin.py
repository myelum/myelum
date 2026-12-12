#!/usr/bin/env python3
"""Cross-platform smoke check for packaged `myelum` (standard) and `myelum-offline` binaries.

Runs every invocation inside an isolated temporary directory with clean user
config environment variables so host files never interfere with release checks.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile

EXPECTED_BIN_STEM = {
    "standard": "myelum",
    "offline": "myelum-offline",
}


def _isolated_env(temp_home: pathlib.Path) -> dict[str, str]:
    env = dict(os.environ)
    for key in list(env):
        if key.startswith(("MYELUM_", "DECIDE_", "ENGRAM_", "OPENROUTER_", "GEMINI_")):
            env.pop(key, None)
    cfg_dir = temp_home / "config"
    data_dir = temp_home / "data"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    env["HOME"] = str(temp_home)
    env["USERPROFILE"] = str(temp_home)
    env["XDG_CONFIG_HOME"] = str(cfg_dir)
    env["XDG_DATA_HOME"] = str(data_dir)
    env["APPDATA"] = str(cfg_dir)
    env["LOCALAPPDATA"] = str(data_dir)
    return env


def run_smoke_check(
    binary_path: pathlib.Path,
    *,
    flavor: str,
    expected_version: str,
) -> tuple[list[str], list[str]]:
    """Run deterministic smoke assertions on a staged CLI binary."""
    errors: list[str] = []
    summary: list[str] = []

    if flavor not in EXPECTED_BIN_STEM:
        return [f"unsupported flavor: {flavor!r} (expected 'standard' or 'offline')"], summary

    resolved = binary_path.resolve()
    if not resolved.is_file():
        return [f"binary does not exist: {resolved}"], summary

    expected_stem = EXPECTED_BIN_STEM[flavor]
    actual_name = resolved.name
    actual_stem = actual_name[:-4] if actual_name.lower().endswith(".exe") else actual_name
    if actual_stem != expected_stem:
        errors.append(
            f"staged binary name '{actual_name}' has stem '{actual_stem}', expected '{expected_stem}'"
        )

    with tempfile.TemporaryDirectory(prefix="myelum-smoke-") as tmp:
        tmp_root = pathlib.Path(tmp)
        workdir = tmp_root / "work"
        workdir.mkdir()
        env = _isolated_env(tmp_root / "home")

        # 1. --version check
        ver_proc = subprocess.run(
            [str(resolved), "--version"],
            cwd=workdir,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        expected_ver_line = f"myelum {expected_version}"
        actual_ver_line = ver_proc.stdout.strip()
        if ver_proc.returncode != 0 or actual_ver_line != expected_ver_line:
            errors.append(
                f"--version failed: rc={ver_proc.returncode} stdout={actual_ver_line!r} "
                f"stderr={ver_proc.stderr.strip()!r} (expected {expected_ver_line!r})"
            )
        else:
            summary.append(f"--version: OK ({actual_ver_line})")

        # 2. --help check
        help_proc = subprocess.run(
            [str(resolved), "--help"],
            cwd=workdir,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if help_proc.returncode != 0 or "USAGE:" not in help_proc.stdout:
            errors.append(
                f"--help failed: rc={help_proc.returncode} stderr={help_proc.stderr.strip()!r}"
            )
        else:
            summary.append("--help: OK")

        # 3. doctor --json feature flag check
        doc_proc = subprocess.run(
            [str(resolved), "doctor", "--json"],
            cwd=workdir,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if doc_proc.returncode != 0:
            errors.append(
                f"doctor --json failed: rc={doc_proc.returncode} stderr={doc_proc.stderr.strip()!r}"
            )
        else:
            try:
                doc_json = json.loads(doc_proc.stdout)
            except json.JSONDecodeError as exc:
                errors.append(f"doctor --json emitted invalid JSON: {exc}")
            else:
                expected_reflex = flavor == "standard"
                actual_reflex = (doc_json.get("features") or {}).get("reflex")
                if doc_json.get("ok") is not True:
                    errors.append(f"doctor --json reported ok={doc_json.get('ok')!r}")
                if doc_json.get("version") != expected_version:
                    errors.append(
                        f"doctor --json version={doc_json.get('version')!r}, expected {expected_version!r}"
                    )
                if actual_reflex is not expected_reflex:
                    errors.append(
                        f"doctor --json features.reflex={actual_reflex!r}, expected {expected_reflex!r}"
                    )
                else:
                    summary.append(f"doctor --json: OK (features.reflex={actual_reflex})")

        # 4. Offline refusal check (`decide --help` must fail closed with exit 2)
        if flavor == "offline":
            decide_proc = subprocess.run(
                [str(resolved), "decide", "--help"],
                cwd=workdir,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if decide_proc.returncode != 2:
                errors.append(
                    f"offline `decide --help` expected exit code 2, got {decide_proc.returncode} "
                    f"(stdout={decide_proc.stdout.strip()!r} stderr={decide_proc.stderr.strip()!r})"
                )
            else:
                try:
                    err_json = json.loads(decide_proc.stderr.strip())
                except json.JSONDecodeError as exc:
                    errors.append(
                        f"offline `decide --help` stderr was not JSON: {exc} ({decide_proc.stderr.strip()!r})"
                    )
                else:
                    err_msg = str(err_json.get("error", ""))
                    if err_json.get("ok") is not False or "reflex feature is disabled" not in err_msg:
                        errors.append(
                            f"offline `decide --help` unexpected JSON error payload: {err_json!r}"
                        )
                    else:
                        summary.append("offline decide refusal: OK (exit 2, reflex disabled)")

    return errors, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Smoke-check a staged myelum or myelum-offline release binary."
    )
    parser.add_argument(
        "--bin",
        required=True,
        type=pathlib.Path,
        dest="binary",
        help="Path to the staged executable (myelum or myelum-offline).",
    )
    parser.add_argument(
        "--flavor",
        required=True,
        choices=("standard", "offline"),
        help="Build flavor being verified.",
    )
    parser.add_argument(
        "--version",
        required=True,
        help="Expected Cargo package version (without leading 'v').",
    )
    args = parser.parse_args(argv)

    errors, summary = run_smoke_check(
        args.binary,
        flavor=args.flavor,
        expected_version=args.version,
    )
    for line in summary:
        print(f"[smoke:{args.flavor}] {line}")
    if errors:
        for err in errors:
            print(f"[smoke:{args.flavor}] ERROR: {err}", file=sys.stderr)
        return 1
    print(f"[smoke:{args.flavor}] PASS: staged binary {args.binary.name} verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
