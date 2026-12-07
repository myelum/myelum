"""Unit tests for the ELR v2.1 concurrent preflight adapter (`engram-elr-preflight.py`)."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ADAPTER_DIR = pathlib.Path(__file__).resolve().parent
V2_PATH = ADAPTER_DIR / "engram-elr-v2.py"
PREFLIGHT_PATH = ADAPTER_DIR / "engram-elr-preflight.py"


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_exec(path: pathlib.Path, body: str) -> str:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


class EngramElrPreflightTest(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_module("engram_elr_preflight", PREFLIGHT_PATH)

    def test_concurrent_execution_under_450ms_and_merges_preflight_plus_impact(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = pathlib.Path(tmpdir)
            telemetry_log = tmp / "telemetry.log"
            # Mock engram: sleeps 120ms for both `boot` and `impact --blast`, logs `telemetry record`.
            mock_engram = _write_exec(
                tmp / "mock-engram",
                f"""#!{sys.executable}
import json, pathlib, sys, time
args = sys.argv[1:]
if "telemetry" in args and "record" in args:
    pathlib.Path({str(telemetry_log)!r}).write_text(json.dumps(args), encoding="utf-8")
    print(json.dumps({{"v": 1, "ok": True, "data": {{"id": "1", "eventId": 1}}}}))
    sys.exit(0)
if "boot" in args:
    time.sleep(0.12)
    print(json.dumps({{"v": 1, "ok": True, "data": {{"hot": [{{"id": "INV-1", "text": "keep sidecars"}}]}}}}))
    sys.exit(0)
if "impact" in args and "--blast" in args:
    time.sleep(0.12)
    print(json.dumps({{"v": 1, "ok": True, "data": {{"gates": ["cargo nextest run"], "paths": ["src/store/telemetry.rs"]}}}}))
    sys.exit(0)
sys.exit(2)
""",
            )
            # Mock decide: sleeps 60ms after receiving boot JSON on stdin.
            mock_decide = _write_exec(
                tmp / "mock-decide",
                f"""#!{sys.executable}
import json, sys, time
raw = sys.stdin.read()
args = sys.argv[1:]
time.sleep(0.06)
boot = json.loads(raw) if raw.strip() else {{}}
print(json.dumps({{
    "ok": True,
    "schema": "batch_preflight.v1",
    "backend": "openrouter",
    "model": "openai/gpt-6-luna",
    "latency_ms": 60,
    "offline": "--offline" in args,
    "boot_hot_count": len(boot.get("data", {{}}).get("hot", [])),
    "selected_playbooks": ["rust-quality"],
    "recommended_tier": "medium",
}}))
""",
            )

            t0 = time.monotonic()
            spawned: list[subprocess.Popen[bytes]] = []
            real_popen = subprocess.Popen

            def tracking_popen(*args, **kwargs):
                proc = real_popen(*args, **kwargs)
                spawned.append(proc)
                return proc

            try:
                with (
                    mock.patch.dict(os.environ, {}, clear=True),
                    mock.patch.object(subprocess, "Popen", side_effect=tracking_popen),
                ):
                    res = self.mod.run_batch_preflight(
                        "Implement WAL v2 migration",
                        role="api-builder",
                        tier="medium",
                        paths=["src/store/telemetry.rs"],
                        context="engram-v21",
                        cwd=tmpdir,
                        engram_bin=mock_engram,
                        decide_bin=mock_decide,
                    )
                elapsed_ms = int((time.monotonic() - t0) * 1000)

                self.assertTrue(res["ok"], res)
                self.assertEqual(res["schema"], "elr_v21.preflight.v1")
                self.assertTrue(res["spawn_only"])
                self.assertFalse(res["mutates_tools"])
                self.assertFalse(res["offline"])
                self.assertLess(elapsed_ms, 450, f"concurrent preflight took {elapsed_ms}ms")
                self.assertEqual(res["preflight"]["boot_hot_count"], 1)
                self.assertEqual(res["preflight"]["selected_playbooks"], ["rust-quality"])
                self.assertEqual(res["impact"]["gates"], ["cargo nextest run"])
                self.assertEqual(res["warnings"], [])

                for proc in spawned:
                    proc.wait(timeout=2.0)
                self.assertTrue(telemetry_log.exists(), "batch_preflight WAL telemetry must be recorded")
                tel_args = json.loads(telemetry_log.read_text(encoding="utf-8"))
                self.assertIn("batch_preflight", tel_args)
            finally:
                for proc in spawned:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=2.0)

    def test_offline_and_no_egress_propagation_and_d918_phase_guard(self) -> None:
        with mock.patch.object(self.mod.subprocess, "run") as run_mock:
            bad_phase = self.mod.run_batch_preflight(
                "Edit store", phase="mid-session", engram_bin="/bin/true", decide_bin="/bin/true"
            )
        self.assertFalse(bad_phase["ok"])
        self.assertTrue(bad_phase["spawn_only"])
        self.assertFalse(bad_phase["mutates_tools"])
        run_mock.assert_not_called()

        with tempfile.TemporaryDirectory() as tmpdir:
            repo = pathlib.Path(tmpdir) / "private-repo"
            sub = repo / "src"
            sub.mkdir(parents=True)
            (repo / ".git").mkdir()
            (repo / ".engram").mkdir()
            (repo / ".engram" / "no-egress").write_text("", encoding="utf-8")

            captured_cmd: list[str] = []

            def fake_run(cmd, **kwargs):
                if "decide" in cmd[0]:
                    captured_cmd.extend(cmd)
                    return mock.Mock(
                        returncode=0,
                        stdout=json.dumps({"ok": True, "schema": "batch_preflight.v1", "offline": True}),
                        stderr="",
                    )
                if "boot" in cmd:
                    return mock.Mock(
                        returncode=0,
                        stdout=json.dumps({"v": 1, "ok": True, "data": {"hot": []}}),
                        stderr="",
                    )
                return mock.Mock(
                    returncode=0,
                    stdout=json.dumps({"v": 1, "ok": True, "data": {"gates": []}}),
                    stderr="",
                )

            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(self.mod.subprocess, "run", side_effect=fake_run),
            ):
                res = self.mod.run_batch_preflight(
                    "Check egress",
                    paths=["src/lib.rs"],
                    cwd=str(sub),
                    engram_bin="/usr/bin/engram",
                    decide_bin="/usr/bin/decide",
                )
            self.assertTrue(res["ok"])
            self.assertTrue(res["offline"])
            self.assertIn("--offline", captured_cmd)

    def test_missing_binary_and_timeout_graceful_fallback_and_no_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with mock.patch.dict(os.environ, {}, clear=True):
                both_missing = self.mod.run_batch_preflight(
                    "Quick patch",
                    paths=["src/lib.rs"],
                    cwd=tmpdir,
                    engram_bin="",
                    decide_bin="",
                )
            self.assertTrue(both_missing["ok"])
            self.assertEqual(both_missing["schema"], "elr_v21.preflight.v1")
            self.assertIsNone(both_missing["preflight"])
            self.assertIsNone(both_missing["impact"])
            self.assertTrue(len(both_missing["warnings"]) >= 2)

            secret = "sk-" + "or-v1-secret-token-never-leak-me-123456"

            def failing_run(cmd, **kwargs):
                if "impact" in cmd:
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=2.0)
                return mock.Mock(returncode=2, stdout=secret, stderr=f"Bearer {secret}")

            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(self.mod.subprocess, "run", side_effect=failing_run),
            ):
                err_res = self.mod.run_batch_preflight(
                    "Patch",
                    paths=["src/lib.rs"],
                    cwd=tmpdir,
                    engram_bin="/usr/bin/engram",
                    decide_bin="/usr/bin/decide",
                )
            self.assertTrue(err_res["ok"])
            serialized = json.dumps(err_res)
            self.assertNotIn(secret, serialized)
            self.assertTrue(any("timed out" in w for w in err_res["warnings"]))

    def test_v2_cli_exposes_batch_preflight_subcommand(self) -> None:
        v2_mod = _load_module("engram_elr_v2_cli", V2_PATH)
        with tempfile.TemporaryDirectory() as tmpdir:
            with (
                mock.patch.dict(os.environ, {"ENGRAM_BIN": "", "DECIDE_BIN": ""}, clear=True),
                mock.patch("sys.stdout") as _stdout,
            ):
                # Invoke main via subprocess to verify real CLI argument parsing.
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(V2_PATH),
                        "batch-preflight",
                        "--brief",
                        "Test CLI wiring",
                        "--role",
                        "api-builder",
                        "--tier",
                        "medium",
                        "--path",
                        "src/lib.rs",
                        "--cwd",
                        tmpdir,
                        "--offline",
                    ],
                    env={"PATH": "", "ENGRAM_BIN": "/nonexistent/engram", "DECIDE_BIN": "/nonexistent/decide"},
                    capture_output=True,
                    text=True,
                    check=False,
                )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["schema"], "elr_v21.preflight.v1")
            self.assertTrue(payload["offline"])
            self.assertIsNotNone(v2_mod)

    def test_flag_injection_utf8_byte_caps_and_missing_sibling_fail_closed(self) -> None:
        v2_mod = _load_module("engram_elr_v2_missing_sibling", V2_PATH)
        with mock.patch.object(
            v2_mod, "_load_preflight_module", side_effect=FileNotFoundError("missing sibling")
        ):
            missing_res = v2_mod.batch_preflight("brief")
        self.assertFalse(missing_res["ok"])
        self.assertTrue(missing_res["spawn_only"])
        self.assertFalse(missing_res["mutates_tools"])

        with tempfile.TemporaryDirectory() as tmpdir:
            captured_decide_cmd: list[str] = []
            captured_tel_cmd: list[str] = []
            fake_engram = pathlib.Path(tmpdir) / "engram"
            fake_engram.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_engram.chmod(fake_engram.stat().st_mode | stat.S_IXUSR)

            def fake_run(cmd, **kwargs):
                if "decide" in cmd[0]:
                    captured_decide_cmd.extend(cmd)
                    return mock.Mock(
                        returncode=0,
                        stdout=json.dumps({
                            "ok": True,
                            "schema": "batch_preflight.v1",
                            "backend": "-" + "€" * 40,
                            "model": "-" + "€" * 80,
                        }),
                        stderr="",
                    )
                return mock.Mock(
                    returncode=0,
                    stdout=json.dumps({"v": 1, "ok": True, "data": {"hot": []}}),
                    stderr="",
                )

            def fake_popen(cmd, **kwargs):
                captured_tel_cmd.extend(cmd)
                return mock.Mock()

            huge_brief = "- bullet item\n" + ("€" * 10000)
            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(self.mod.subprocess, "run", side_effect=fake_run),
                mock.patch.object(self.mod.subprocess, "Popen", side_effect=fake_popen),
            ):
                res = self.mod.run_batch_preflight(
                    huge_brief,
                    role="-role",
                    tier="-tier",
                    paths=["-dash.rs"],
                    context="-ctx",
                    cwd=tmpdir,
                    engram_bin=str(fake_engram),
                    decide_bin="/usr/bin/decide",
                )
            self.assertTrue(res["ok"])
            brief_args = [a for a in captured_decide_cmd if a.startswith("--brief=")]
            self.assertEqual(len(brief_args), 1, f"expected --brief=..., got {captured_decide_cmd}")
            brief_val = brief_args[0][len("--brief="):]
            self.assertTrue(brief_val.startswith("- bullet item"))
            self.assertLessEqual(len(brief_val.encode("utf-8")), 16384)
            self.assertIn("--role=-role", captured_decide_cmd)
            self.assertIn("--tier=-tier", captured_decide_cmd)
            self.assertIn("--context=-ctx", captured_decide_cmd)
            self.assertIn("--path=-dash.rs", captured_decide_cmd)

            backend_args = [a for a in captured_tel_cmd if a.startswith("--backend=")]
            model_args = [a for a in captured_tel_cmd if a.startswith("--model=")]
            self.assertEqual(len(backend_args), 1, f"expected --backend=..., got {captured_tel_cmd}")
            self.assertEqual(len(model_args), 1, f"expected --model=..., got {captured_tel_cmd}")
            self.assertLessEqual(len(backend_args[0][len("--backend="):].encode("utf-8")), 64)
            self.assertLessEqual(len(model_args[0][len("--model="):].encode("utf-8")), 128)


if __name__ == "__main__":
    unittest.main()
