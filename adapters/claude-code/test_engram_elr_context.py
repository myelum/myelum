"""Unit tests for the standalone portable Claude Code SessionStart ELR hook."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

HOOK_PATH = pathlib.Path(__file__).resolve().parent / "engram-elr-context.py"


def _load_hook():
    spec = importlib.util.spec_from_file_location("engram_elr_context", HOOK_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_boot(num_hot: int = 12, *, version: int = 1, summary: str = "Work on ledger") -> str:
    hot = [{"id": f"DEC-{i}", "text": f"item {i}"} for i in range(num_hot)]
    return json.dumps(
        {
            "v": version,
            "ok": True,
            "data": {
                "hot": hot,
                "latestHandoff": {"summary": summary},
                "budget": {"usedTokens": 3200},
            },
        }
    )


class EngramElrContextTest(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_hook()

    def test_find_bin_prefers_env_then_path_then_standard_user_bins(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home = pathlib.Path(tmpdir)
            local_bin = home / ".local" / "bin"
            cargo_bin = home / ".cargo" / "bin"
            local_bin.mkdir(parents=True)
            cargo_bin.mkdir(parents=True)

            engram_cargo = cargo_bin / "engram"
            engram_cargo.write_text("#!/bin/sh\n", encoding="utf-8")
            engram_cargo.chmod(engram_cargo.stat().st_mode | stat.S_IXUSR)

            decide_local = local_bin / "decide"
            decide_local.write_text("#!/bin/sh\n", encoding="utf-8")
            decide_local.chmod(decide_local.stat().st_mode | stat.S_IXUSR)

            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(self.mod.shutil, "which", return_value=None),
                mock.patch.object(self.mod.pathlib.Path, "home", return_value=home),
            ):
                self.assertEqual(self.mod.find_engram_bin(), str(engram_cargo))
                self.assertEqual(self.mod.find_decide_bin(), str(decide_local))

            with (
                mock.patch.dict(os.environ, {"ENGRAM_BIN": str(decide_local)}, clear=True),
                mock.patch.object(self.mod.shutil, "which", return_value=None),
            ):
                self.assertEqual(self.mod.find_engram_bin(), str(decide_local))

    def test_export_claude_session_env_valid_and_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            env_file = pathlib.Path(tmpdir) / "claude.env"
            with mock.patch.dict(os.environ, {"CLAUDE_ENV_FILE": str(env_file)}):
                self.mod.export_claude_session_env({"session_id": "sess_123-abc"})
                self.mod.export_claude_session_env({"session_id": "bad;rm -rf /"})
            text = env_file.read_text(encoding="utf-8")
            self.assertIn("export ENGRAM_SESSION=sess_123-abc", text)
            self.assertIn("export ENGRAM_HARNESS=claude-code", text)
            self.assertNotIn("bad;rm", text)

    def test_reranks_and_injects_verification_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            raw_boot = _make_boot(12)
            raw_obj = json.loads(raw_boot)
            pruned_packet = {
                "v": 1,
                "ok": True,
                "data": {
                    "hot": raw_obj["data"]["hot"][:4],
                    "latestHandoff": {"summary": "Work on ledger"},
                },
            }
            rr_stdout = json.dumps(
                {
                    "ok": True,
                    "packet": pruned_packet,
                    "stats": {
                        "latency_ms": 420,
                        "kept": 4,
                        "total_hot": 12,
                        "fallback_used": False,
                    },
                }
            )
            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(self.mod, "_run_engram_boot", return_value=(0, raw_boot)),
                mock.patch.object(self.mod, "git_dirty_context", return_value=(["src/main.rs"], 25)),
                mock.patch.object(
                    self.mod.subprocess,
                    "run",
                    return_value=mock.Mock(returncode=0, stdout=rr_stdout, stderr=""),
                ) as run_mock,
            ):
                out = self.mod.build_claude_hook_output(
                    {"cwd": tmpdir},
                    engram_bin="/usr/bin/engram",
                    decide_bin="/usr/bin/decide",
                )

            hook_out = out["hookSpecificOutput"]
            self.assertEqual(hook_out["hookEventName"], "SessionStart")
            ctx = hook_out["additionalContext"]
            self.assertIn("reranked via `decide rerank-engram`: 4/12 hot in 420ms", ctx)
            self.assertIn("Verification rule: memories are leads, not live truth", ctx)
            self.assertIn("engram-lens", ctx)
            cmd = run_mock.call_args.args[0]
            self.assertEqual(cmd[cmd.index("--top-k") + 1], str(self.mod.TINY_DIFF_TOP_K))

    def test_respects_context_opt_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with mock.patch.dict(os.environ, {"ENGRAM_CONTEXT": "off"}):
                self.assertEqual(self.mod.build_claude_hook_output({"cwd": tmpdir}), {})
            with mock.patch.dict(os.environ, {"ENGRAM_AUTOPILOT_DISABLE": "1"}):
                self.assertEqual(self.mod.build_claude_hook_output({"cwd": tmpdir}), {})

    def test_respects_disable_offline_and_no_egress_sentinel(self) -> None:
        raw_boot = _make_boot(12)
        for env_override in ({"ENGRAM_RERANK_DISABLE": "1"}, {"DECIDE_OFFLINE": "1"}):
            with tempfile.TemporaryDirectory() as tmpdir:
                stderr = io.StringIO()
                with (
                    mock.patch.dict(os.environ, env_override, clear=True),
                    mock.patch.object(self.mod, "_run_engram_boot", return_value=(0, raw_boot)),
                    mock.patch.object(self.mod, "git_dirty_context", return_value=(["src/lib.rs"], 10)),
                    mock.patch.object(self.mod.subprocess, "run") as run_mock,
                    contextlib.redirect_stderr(stderr),
                ):
                    out = self.mod.build_claude_hook_output(
                        {"cwd": tmpdir},
                        engram_bin="/usr/bin/engram",
                        decide_bin="/usr/bin/decide",
                    )
                run_mock.assert_not_called()
                self.assertEqual(stderr.getvalue(), "")
                ctx = out["hookSpecificOutput"]["additionalContext"]
                self.assertNotIn("WARNING:", ctx)
                self.assertNotIn("reranked via `decide rerank-engram`", ctx)
                self.assertIn(raw_boot, ctx)

        with tempfile.TemporaryDirectory() as tmpdir:
            repo = pathlib.Path(tmpdir) / "corp-repo"
            nested = repo / "crates" / "api"
            nested.mkdir(parents=True)
            (repo / ".git").mkdir()
            (repo / ".engram").mkdir()
            (repo / ".engram" / "no-egress").write_text("", encoding="utf-8")

            stderr = io.StringIO()
            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(self.mod, "_run_engram_boot", return_value=(0, raw_boot)),
                mock.patch.object(self.mod, "git_dirty_context", return_value=(["src/lib.rs"], 10)),
                mock.patch.object(self.mod.subprocess, "run") as run_mock,
                contextlib.redirect_stderr(stderr),
            ):
                out = self.mod.build_claude_hook_output(
                    {"cwd": str(nested)},
                    engram_bin="/usr/bin/engram",
                    decide_bin="/usr/bin/decide",
                )
            run_mock.assert_not_called()
            self.assertEqual(stderr.getvalue(), "")
            ctx = out["hookSpecificOutput"]["additionalContext"]
            self.assertNotIn("WARNING:", ctx)
            self.assertIn(raw_boot, ctx)

    def test_invalid_min_hot_env_falls_back_safely_without_value_error(self) -> None:
        raw_boot = _make_boot(10)
        raw_obj = json.loads(raw_boot)
        pruned_packet = {"v": 1, "ok": True, "data": {"hot": raw_obj["data"]["hot"][:2]}}
        rr_stdout = json.dumps(
            {
                "ok": True,
                "packet": pruned_packet,
                "stats": {"latency_ms": 95, "kept": 2, "total_hot": 10, "fallback_used": False},
            }
        )
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            mock.patch.dict(
                os.environ,
                {
                    "ENGRAM_RERANK_MIN_HOT": "not-an-int",
                    "ENGRAM_RERANK_TOP_K": "bogus",
                    "ENGRAM_BOOT_MAX_TOKENS": "oops",
                },
                clear=True,
            ),
            mock.patch.object(self.mod, "_run_engram_boot", return_value=(0, raw_boot)),
            mock.patch.object(self.mod, "git_dirty_context", return_value=([], 0)),
            mock.patch.object(
                self.mod.subprocess,
                "run",
                return_value=mock.Mock(returncode=0, stdout=rr_stdout, stderr=""),
            ),
        ):
            out = self.mod.build_claude_hook_output(
                {"cwd": tmpdir},
                engram_bin="/usr/bin/engram",
                decide_bin="/usr/bin/decide",
            )
        ctx = out["hookSpecificOutput"]["additionalContext"]
        self.assertIn("reranked via `decide rerank-engram`: 2/10 hot in 95ms", ctx)

    def test_warns_and_falls_back_on_decide_nonzero_exit(self) -> None:
        raw_boot = _make_boot(12, version=99)
        stderr = io.StringIO()
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(self.mod, "_run_engram_boot", return_value=(0, raw_boot)),
            mock.patch.object(self.mod, "git_dirty_context", return_value=(["src/lib.rs"], 10)),
            mock.patch.object(
                self.mod.subprocess,
                "run",
                return_value=mock.Mock(
                    returncode=1,
                    stdout="",
                    stderr='{"ok":false,"error":"unsupported engram envelope version: expected v == 1, got 99"}',
                ),
            ),
            contextlib.redirect_stderr(stderr),
        ):
            out = self.mod.build_claude_hook_output(
                {"cwd": tmpdir},
                engram_bin="/usr/bin/engram",
                decide_bin="/usr/bin/decide",
            )

        self.assertIn("WARNING: decide rerank-engram exited 1", stderr.getvalue())
        self.assertIn("expected v == 1, got 99", stderr.getvalue())
        ctx = out["hookSpecificOutput"]["additionalContext"]
        self.assertIn("WARNING: decide rerank-engram exited 1", ctx)
        self.assertIn("fell back to unpruned engram boot", ctx)
        self.assertIn(raw_boot, ctx)

    def test_warns_and_falls_back_on_decide_timeout(self) -> None:
        raw_boot = _make_boot(12)
        stderr = io.StringIO()
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(self.mod, "_run_engram_boot", return_value=(0, raw_boot)),
            mock.patch.object(self.mod, "git_dirty_context", return_value=([], 0)),
            mock.patch.object(
                self.mod.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(cmd=["decide"], timeout=4.5),
            ),
            contextlib.redirect_stderr(stderr),
        ):
            out = self.mod.build_claude_hook_output(
                {"cwd": tmpdir},
                engram_bin="/usr/bin/engram",
                decide_bin="/usr/bin/decide",
            )

        self.assertIn("WARNING: decide rerank-engram failed", stderr.getvalue())
        ctx = out["hookSpecificOutput"]["additionalContext"]
        self.assertIn("WARNING: decide rerank-engram failed", ctx)
        self.assertIn(raw_boot, ctx)

    def test_warns_on_fallback_used_and_stats_error(self) -> None:
        raw_boot = _make_boot(12)
        rr_stdout = json.dumps(
            {
                "ok": True,
                "packet": json.loads(raw_boot),
                "stats": {
                    "latency_ms": 110,
                    "kept": 12,
                    "total_hot": 12,
                    "fallback_used": True,
                    "error": "upstream HTTP 503",
                },
            }
        )
        stderr = io.StringIO()
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(self.mod, "_run_engram_boot", return_value=(0, raw_boot)),
            mock.patch.object(self.mod, "git_dirty_context", return_value=([], 0)),
            mock.patch.object(
                self.mod.subprocess,
                "run",
                return_value=mock.Mock(returncode=0, stdout=rr_stdout, stderr=""),
            ),
            contextlib.redirect_stderr(stderr),
        ):
            out = self.mod.build_claude_hook_output(
                {"cwd": tmpdir},
                engram_bin="/usr/bin/engram",
                decide_bin="/usr/bin/decide",
            )

        self.assertIn("WARNING: decide rerank-engram used fallback", stderr.getvalue())
        self.assertIn("upstream HTTP 503", stderr.getvalue())
        ctx = out["hookSpecificOutput"]["additionalContext"]
        self.assertNotIn("reranked via `decide rerank-engram`", ctx)
        self.assertIn("WARNING: decide rerank-engram used fallback", ctx)
        self.assertIn(raw_boot, ctx)

    def test_handles_malformed_json_and_bad_envelopes_fail_closed(self) -> None:
        raw_boot = _make_boot(12)
        bad_outputs = [
            "",
            "{bad-json",
            "[]",
            json.dumps({"ok": False, "packet": {"v": 1, "ok": True, "data": {"hot": []}}, "stats": {}}),
            json.dumps({"ok": "true", "packet": {"v": 1, "ok": True, "data": {"hot": []}}, "stats": {}}),
            json.dumps({"ok": True, "packet": {"v": 99, "ok": True, "data": {"hot": []}}, "stats": {}}),
            json.dumps({"ok": True, "packet": {"v": True, "ok": True, "data": {"hot": []}}, "stats": {}}),
            json.dumps({"ok": True, "packet": {"v": 1, "ok": "false", "data": {"hot": []}}, "stats": {}}),
            json.dumps({"ok": True, "packet": {"v": 1, "ok": True, "data": {"hot": "nope"}}, "stats": {}}),
            json.dumps({"ok": True, "packet": {"v": 1, "ok": True, "data": {"hot": []}}, "stats": []}),
            json.dumps(
                {
                    "ok": True,
                    "packet": {"v": 1, "ok": True, "data": {"hot": []}},
                    "stats": {"latency_ms": "not-a-number", "kept": 0, "total_hot": 12},
                }
            ),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            for payload_stdout in bad_outputs:
                stderr = io.StringIO()
                with (
                    mock.patch.dict(os.environ, {}, clear=True),
                    mock.patch.object(self.mod, "_run_engram_boot", return_value=(0, raw_boot)),
                    mock.patch.object(self.mod, "git_dirty_context", return_value=([], 0)),
                    mock.patch.object(
                        self.mod.subprocess,
                        "run",
                        return_value=mock.Mock(returncode=0, stdout=payload_stdout, stderr=""),
                    ),
                    contextlib.redirect_stderr(stderr),
                ):
                    out = self.mod.build_claude_hook_output(
                        {"cwd": tmpdir},
                        engram_bin="/usr/bin/engram",
                        decide_bin="/usr/bin/decide",
                    )
                self.assertIn("WARNING: decide rerank-engram", stderr.getvalue(), f"missing warning for {payload_stdout!r}")
                ctx = out["hookSpecificOutput"]["additionalContext"]
                self.assertNotIn("reranked via `decide rerank-engram`", ctx)
                self.assertIn(raw_boot, ctx)

    def test_rejects_float_version_bool_version_and_non_dict_hot_elements(self) -> None:
        """Cross-Wave P2-1: match engram-reflex envelope.rs strict v == int(1) & object-only data.hot."""
        raw_boot = _make_boot(12)
        p2_bad_outputs = [
            json.dumps({"ok": True, "packet": {"v": 1.0, "ok": True, "data": {"hot": []}}, "stats": {}}),
            json.dumps({"ok": True, "packet": {"v": True, "ok": True, "data": {"hot": []}}, "stats": {}}),
            json.dumps({"ok": True, "packet": {"v": 1, "ok": True, "data": {"hot": ["not-a-dict"]}}, "stats": {}}),
            json.dumps({"ok": True, "packet": {"v": 1, "ok": True, "data": {"hot": [123]}}, "stats": {}}),
            json.dumps({"ok": True, "packet": {"v": 1, "ok": True, "data": {"hot": [None]}}, "stats": {}}),
            json.dumps(
                {
                    "ok": True,
                    "packet": {"v": 1, "ok": True, "data": {"hot": [{"id": "DEC-1"}, "bad-item"]}},
                    "stats": {},
                }
            ),
        ]
        self.assertFalse(self.mod._is_valid_engram_v1_packet({"v": 1.0, "ok": True, "data": {"hot": []}}))
        self.assertFalse(self.mod._is_valid_engram_v1_packet({"v": True, "ok": True, "data": {"hot": []}}))
        self.assertFalse(self.mod._is_valid_engram_v1_packet({"v": 1, "ok": True, "data": {"hot": ["x"]}}))
        self.assertTrue(self.mod._is_valid_engram_v1_packet({"v": 1, "ok": True, "data": {"hot": [{"id": "D1"}]}}))

        with tempfile.TemporaryDirectory() as tmpdir:
            for payload_stdout in p2_bad_outputs:
                stderr = io.StringIO()
                with (
                    mock.patch.dict(os.environ, {}, clear=True),
                    mock.patch.object(self.mod, "_run_engram_boot", return_value=(0, raw_boot)),
                    mock.patch.object(self.mod, "git_dirty_context", return_value=([], 0)),
                    mock.patch.object(
                        self.mod.subprocess,
                        "run",
                        return_value=mock.Mock(returncode=0, stdout=payload_stdout, stderr=""),
                    ),
                    contextlib.redirect_stderr(stderr),
                ):
                    out = self.mod.build_claude_hook_output(
                        {"cwd": tmpdir},
                        engram_bin="/usr/bin/engram",
                        decide_bin="/usr/bin/decide",
                    )
                self.assertIn("WARNING: decide rerank-engram returned an invalid packet envelope", stderr.getvalue())
                ctx = out["hookSpecificOutput"]["additionalContext"]
                self.assertNotIn("reranked via `decide rerank-engram`", ctx)
                self.assertIn(raw_boot, ctx)

    def test_emits_non_blocking_wal_telemetry_and_fails_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_engram = pathlib.Path(tmpdir) / "engram"
            fake_engram.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_engram.chmod(fake_engram.stat().st_mode | stat.S_IXUSR)

            raw_boot = _make_boot(12)
            raw_obj = json.loads(raw_boot)
            pruned_packet = {"v": 1, "ok": True, "data": {"hot": raw_obj["data"]["hot"][:3]}}
            rr_stdout = json.dumps(
                {
                    "ok": True,
                    "packet": pruned_packet,
                    "stats": {
                        "latency_ms": 180,
                        "kept": 3,
                        "total_hot": 12,
                        "provider": "openrouter",
                        "model": "perplexity/pplx-decider-v1.3:free",
                        "fallback_used": False,
                    },
                }
            )
            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(self.mod, "_run_engram_boot", return_value=(0, raw_boot)),
                mock.patch.object(self.mod, "git_dirty_context", return_value=([], 0)),
                mock.patch.object(
                    self.mod.subprocess,
                    "run",
                    return_value=mock.Mock(returncode=0, stdout=rr_stdout, stderr=""),
                ),
                mock.patch.object(self.mod.subprocess, "Popen") as popen_mock,
            ):
                out = self.mod.build_claude_hook_output(
                    {"cwd": tmpdir},
                    engram_bin=str(fake_engram),
                    decide_bin="/usr/bin/decide",
                )
            self.assertIn("reranked via `decide rerank-engram`", out["hookSpecificOutput"]["additionalContext"])
            popen_mock.assert_called_once()
            tel_cmd = popen_mock.call_args.args[0]
            self.assertEqual(tel_cmd[0], str(fake_engram))
            self.assertIn("telemetry", tel_cmd)
            self.assertIn("record", tel_cmd)
            self.assertIn("rerank", tel_cmd)
            self.assertIn("perplexity/pplx-decider-v1.3:free", tel_cmd)

            # ENGRAM_TELEMETRY_DISABLE=1 skips telemetry cleanly.
            with (
                mock.patch.dict(os.environ, {"ENGRAM_TELEMETRY_DISABLE": "1"}, clear=True),
                mock.patch.object(self.mod.subprocess, "Popen") as popen_disabled,
            ):
                self.mod._emit_telemetry_async(
                    str(fake_engram), tmpdir, kind="rerank", backend="openrouter",
                    model=None, raw_tokens=100, emitted_tokens=20, latency_ms=10,
                )
            popen_disabled.assert_not_called()

            # Popen OSError fails open without raising.
            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(self.mod.subprocess, "Popen", side_effect=OSError("spawn failed")),
            ):
                self.mod._emit_telemetry_async(
                    str(fake_engram), tmpdir, kind="rerank", backend="openrouter",
                    model=None, raw_tokens=100, emitted_tokens=20, latency_ms=10,
                )

    def test_main_fails_safe_on_malformed_stdin_and_missing_binaries(self) -> None:
        for bad_stdin in ("{not valid json", "[]", ""):
            stdout = io.StringIO()
            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(self.mod, "find_engram_bin", return_value=None),
                mock.patch.object(self.mod.sys, "stdin", io.StringIO(bad_stdin)),
                contextlib.redirect_stdout(stdout),
            ):
                rc = self.mod.main()
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(stdout.getvalue()), {})


if __name__ == "__main__":
    unittest.main()
