"""Unit tests for the portable ELR v2.0 adapter helpers (`engram-elr-v2.py`)."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

HELPER_PATH = pathlib.Path(__file__).resolve().parent / "engram-elr-v2.py"


def _load_helper():
    spec = importlib.util.spec_from_file_location("engram_elr_v2", HELPER_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class EngramElrV2HelperTest(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_helper()

    def test_ci_triage_pipes_lens_ir_into_decide_extract_and_emits_telemetry(self) -> None:
        ir_json = json.dumps({"schema": "ir.v1", "lines": ["error[E0308]: mismatched types"]})
        extract_json = json.dumps(
            {
                "ok": True,
                "schema": "failure.v1",
                "backend": "openrouter",
                "model": "openai/gpt-6-luna",
                "latency_ms": 210,
                "offline": False,
                "stage0_resolved": False,
                "data": {
                    "error_code": "E0308",
                    "primary_file": "src/main.rs",
                    "line_number": 42,
                    "failing_test": None,
                },
            }
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_engram = pathlib.Path(tmpdir) / "engram"
            fake_engram.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_engram.chmod(fake_engram.stat().st_mode | stat.S_IXUSR)

            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(
                    self.mod.subprocess,
                    "run",
                    side_effect=[
                        mock.Mock(returncode=0, stdout=ir_json, stderr=""),
                        mock.Mock(returncode=0, stdout=extract_json, stderr=""),
                    ],
                ) as run_mock,
                mock.patch.object(self.mod.subprocess, "Popen") as popen_mock,
            ):
                out = self.mod.triage_ci_log(
                    "noise\n" * 500 + "error[E0308]: mismatched types\n",
                    schema="failure.v1",
                    cwd=tmpdir,
                    lens_bin="/usr/bin/engram-lens",
                    decide_bin="/usr/bin/decide",
                    engram_bin=str(fake_engram),
                )

        self.assertTrue(out["ok"])
        self.assertEqual(out["data"]["error_code"], "E0308")
        self.assertEqual(run_mock.call_count, 2)
        lens_cmd = run_mock.call_args_list[0].args[0]
        decide_cmd = run_mock.call_args_list[1].args[0]
        self.assertEqual(lens_cmd[:4], ["/usr/bin/engram-lens", "ci-slice", "--format", "ir"])
        self.assertIn("--from-ci-slice", decide_cmd)
        self.assertNotIn("--offline", decide_cmd)

        popen_mock.assert_called_once()
        tel_cmd = popen_mock.call_args.args[0]
        self.assertIn("telemetry", tel_cmd)
        self.assertIn("record", tel_cmd)
        self.assertIn("extract", tel_cmd)
        self.assertIn("--model=openai/gpt-6-luna", tel_cmd)

    def test_ci_triage_honors_no_egress_sentinel_and_decide_offline(self) -> None:
        ir_json = json.dumps({"schema": "ir.v1", "lines": ["ok"]})
        extract_json = json.dumps(
            {
                "ok": True,
                "schema": "failure.v1",
                "backend": "offline_rust",
                "model": None,
                "latency_ms": 2,
                "offline": True,
                "data": {"error_code": None, "primary_file": None, "line_number": None, "failing_test": None},
            }
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = pathlib.Path(tmpdir) / "corp"
            sub = repo / "sub"
            sub.mkdir(parents=True)
            (repo / ".git").mkdir()
            (repo / ".engram").mkdir()
            (repo / ".engram" / "no-egress").write_text("", encoding="utf-8")

            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(
                    self.mod.subprocess,
                    "run",
                    side_effect=[
                        mock.Mock(returncode=0, stdout=ir_json, stderr=""),
                        mock.Mock(returncode=0, stdout=extract_json, stderr=""),
                    ],
                ) as run_mock,
            ):
                out = self.mod.triage_ci_log(
                    "running 1 test\ntest result: ok.",
                    cwd=str(sub),
                    lens_bin="/usr/bin/engram-lens",
                    decide_bin="/usr/bin/decide",
                    engram_bin="",
                )
            self.assertTrue(out["ok"])
            decide_cmd = run_mock.call_args_list[1].args[0]
            self.assertIn("--offline", decide_cmd)

    def test_ci_triage_graceful_fallback_when_binaries_missing(self) -> None:
        ir_json = json.dumps({"schema": "ir.v1", "lines": ["error[E0308]"]})
        with tempfile.TemporaryDirectory() as tmpdir:
            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(
                    self.mod.subprocess,
                    "run",
                    return_value=mock.Mock(returncode=0, stdout=ir_json, stderr=""),
                ),
            ):
                out_lens_only = self.mod.triage_ci_log(
                    "error[E0308]",
                    cwd=tmpdir,
                    lens_bin="/usr/bin/engram-lens",
                    decide_bin="",
                    engram_bin="",
                )
            self.assertEqual(out_lens_only["fallback"], "ci_slice_only")
            self.assertEqual(out_lens_only["schema"], "ir.v1")

            out_neither = self.mod.triage_ci_log(
                "line1\nline2",
                cwd=tmpdir,
                lens_bin="",
                decide_bin="",
                engram_bin="",
            )
            self.assertEqual(out_neither["fallback"], "tail_only")
            self.assertEqual(out_neither["data"]["tail"], "line1\nline2")

    def test_spawn_route_refuses_mid_session_calls_per_d918(self) -> None:
        with mock.patch.object(self.mod.subprocess, "run") as run_mock:
            res = self.mod.route_spawn("Refactor store", phase="mid-session", decide_bin="/usr/bin/decide")
        self.assertFalse(res["ok"])
        self.assertTrue(res["spawn_only"])
        self.assertFalse(res["mutates_tools"])
        run_mock.assert_not_called()

        with (
            mock.patch.dict(os.environ, {"ENGRAM_ROUTE_PHASE": "mid-session"}, clear=True),
            mock.patch.object(self.mod.subprocess, "run") as run_mock,
        ):
            res_env = self.mod.route_spawn("Refactor store", decide_bin="/usr/bin/decide")
        self.assertFalse(res_env["ok"])
        run_mock.assert_not_called()

    def test_spawn_route_succeeds_and_fails_safe_on_missing_or_timeout(self) -> None:
        route_json = json.dumps(
            {
                "ok": True,
                "schema": "route.v1",
                "backend": "openrouter",
                "model": "liquid/d1.3-ultra",
                "latency_ms": 145,
                "selected_playbooks": ["threat-model"],
                "recommended_tier": "high",
                "risk_flags": ["windows"],
            }
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            with (
                mock.patch.dict(os.environ, {"DECIDE_OFFLINE": "1"}, clear=True),
                mock.patch.object(
                    self.mod.subprocess,
                    "run",
                    return_value=mock.Mock(returncode=0, stdout=route_json, stderr=""),
                ) as run_mock,
            ):
                out = self.mod.route_spawn(
                    "Fix NTFS replace",
                    role="api-builder",
                    paths=["crates/navo-fs/src/durable_replace_windows.rs"],
                    tier="medium",
                    cwd=tmpdir,
                    decide_bin="/usr/bin/decide",
                    engram_bin="",
                )
            self.assertTrue(out["ok"])
            self.assertTrue(out["spawn_only"])
            self.assertFalse(out["mutates_tools"])
            self.assertEqual(out["selected_playbooks"], ["threat-model"])
            cmd = run_mock.call_args.args[0]
            self.assertIn("--offline", cmd)
            self.assertIn("--role=api-builder", cmd)
            self.assertIn("--path=crates/navo-fs/src/durable_replace_windows.rs", cmd)

            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(
                    self.mod.subprocess,
                    "run",
                    side_effect=subprocess.TimeoutExpired(cmd=["decide"], timeout=3.0),
                ),
            ):
                out_timeout = self.mod.route_spawn(
                    "Quick fix", tier="low", cwd=tmpdir, decide_bin="/usr/bin/decide", engram_bin=""
                )
            self.assertTrue(out_timeout["ok"])
            self.assertTrue(out_timeout["fallback"])
            self.assertEqual(out_timeout["recommended_tier"], "low")
            self.assertEqual(out_timeout["selected_playbooks"], [])

    def test_spawn_route_rejects_conflicting_phase_and_env_override(self) -> None:
        with (
            mock.patch.dict(os.environ, {"ENGRAM_ROUTE_PHASE": "spawn"}, clear=True),
            mock.patch.object(self.mod.subprocess, "run") as run_mock,
        ):
            res = self.mod.route_spawn("Refactor", phase="mid-session", decide_bin="/usr/bin/decide")
        self.assertFalse(res["ok"])
        self.assertTrue(res["spawn_only"])
        self.assertFalse(res["mutates_tools"])
        run_mock.assert_not_called()

        with (
            mock.patch.dict(os.environ, {"ENGRAM_ROUTE_PHASE": ""}, clear=True),
            mock.patch.object(self.mod.subprocess, "run") as run_mock,
        ):
            res_empty = self.mod.route_spawn("Refactor", phase="spawn", decide_bin="/usr/bin/decide")
        self.assertFalse(res_empty["ok"])
        run_mock.assert_not_called()

    def test_invalid_or_inaccessible_cwd_fails_closed_and_subprocesses_inherit_resolved_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = str(pathlib.Path(tmpdir) / "does-not-exist")
            self.assertTrue(self.mod.has_no_egress_sentinel(missing))
            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(self.mod.subprocess, "run") as run_mock,
            ):
                ci_res = self.mod.triage_ci_log(
                    "err", cwd=missing, lens_bin="/usr/bin/engram-lens", decide_bin="/usr/bin/decide", engram_bin=""
                )
                rt_res = self.mod.route_spawn("brief", cwd=missing, decide_bin="/usr/bin/decide", engram_bin="")
            self.assertFalse(ci_res["ok"])
            self.assertTrue(ci_res["offline"])
            self.assertFalse(rt_res["ok"])
            self.assertTrue(rt_res["offline"])
            run_mock.assert_not_called()

            # Inaccessible .engram dir must fail closed (offline=True) on POSIX.
            if os.name == "posix" and os.geteuid() != 0:
                locked_repo = pathlib.Path(tmpdir) / "locked"
                engram_dir = locked_repo / ".engram"
                engram_dir.mkdir(parents=True)
                (locked_repo / ".git").mkdir()
                engram_dir.chmod(0o000)
                try:
                    self.assertTrue(self.mod.has_no_egress_sentinel(str(locked_repo)))
                finally:
                    engram_dir.chmod(0o700)

            # Valid symlinked cwd resolves and is passed as cwd= to BOTH subprocesses.
            real_dir = pathlib.Path(tmpdir) / "real_repo"
            real_dir.mkdir()
            link_dir = pathlib.Path(tmpdir) / "link_repo"
            link_dir.symlink_to(real_dir)
            resolved_str = str(real_dir.resolve())
            ir_json = json.dumps({"schema": "ir.v1", "lines": ["ok"]})
            extract_json = json.dumps({"ok": True, "schema": "failure.v1", "data": {}})
            route_json = json.dumps(
                {
                    "ok": True,
                    "schema": "route.v1",
                    "selected_playbooks": [],
                    "recommended_tier": "low",
                }
            )
            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(
                    self.mod.subprocess,
                    "run",
                    side_effect=[
                        mock.Mock(returncode=0, stdout=ir_json, stderr=""),
                        mock.Mock(returncode=0, stdout=extract_json, stderr=""),
                        mock.Mock(returncode=0, stdout=route_json, stderr=""),
                    ],
                ) as run_mock,
            ):
                self.assertTrue(
                    self.mod.triage_ci_log(
                        "ok", cwd=str(link_dir), lens_bin="/usr/bin/engram-lens", decide_bin="/usr/bin/decide", engram_bin=""
                    )["ok"]
                )
                self.assertTrue(
                    self.mod.route_spawn("brief", cwd=str(link_dir), decide_bin="/usr/bin/decide", engram_bin="")["ok"]
                )
            for call in run_mock.call_args_list:
                self.assertEqual(call.kwargs.get("cwd"), resolved_str)

    def test_subprocess_stderr_and_stdout_secrets_are_never_leaked_in_warnings(self) -> None:
        secret_lens = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
        secret_decide = "sk-or-v1-secret-token-should-never-appear-in-json"
        with tempfile.TemporaryDirectory() as tmpdir:
            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(
                    self.mod.subprocess,
                    "run",
                    side_effect=[
                        mock.Mock(returncode=2, stdout="", stderr=f"auth failed: {secret_lens}"),
                        mock.Mock(returncode=1, stdout=secret_decide, stderr=f"Bearer {secret_decide}"),
                    ],
                ),
            ):
                ci_out = self.mod.triage_ci_log(
                    "plain log line",
                    cwd=tmpdir,
                    lens_bin="/usr/bin/engram-lens",
                    decide_bin="/usr/bin/decide",
                    engram_bin="",
                )
            ci_serialized = json.dumps(ci_out)
            self.assertNotIn(secret_lens, ci_serialized)
            self.assertNotIn(secret_decide, ci_serialized)
            self.assertIn("engram-lens ci-slice exited 2", ci_serialized)
            self.assertIn("decide extract exited 1", ci_serialized)

            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(
                    self.mod.subprocess,
                    "run",
                    return_value=mock.Mock(returncode=3, stdout=secret_decide, stderr=f"token={secret_lens}"),
                ),
            ):
                rt_out = self.mod.route_spawn(
                    "brief", cwd=tmpdir, decide_bin="/usr/bin/decide", engram_bin=""
                )
            rt_serialized = json.dumps(rt_out)
            self.assertNotIn(secret_lens, rt_serialized)
            self.assertNotIn(secret_decide, rt_serialized)
            self.assertEqual(rt_out["warning"], "decide route exited 3")


if __name__ == "__main__":
    unittest.main()
