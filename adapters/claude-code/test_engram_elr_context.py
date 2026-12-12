"""Unit tests for the standalone portable Claude Code SessionStart ELR hook."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from typing import Any
from unittest import mock

HOOK_PATH = pathlib.Path(__file__).resolve().parent / "engram-elr-context.py"
CLAUDE_CODE_LIMIT = 10_000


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

    def test_boot_omits_removed_story_flag_and_rerank_skips_dead_telemetry(self) -> None:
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
            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> mock.Mock:
                calls.append(cmd)
                if "boot" in cmd:
                    return mock.Mock(returncode=0, stdout=raw_boot, stderr="")
                return mock.Mock(returncode=0, stdout=rr_stdout, stderr="")

            with (
                mock.patch.dict(os.environ, {"ENGRAM_STORY": "S1"}, clear=True),
                mock.patch.object(self.mod, "git_dirty_context", return_value=([], 0)),
                mock.patch.object(self.mod.subprocess, "run", side_effect=fake_run),
                mock.patch.object(self.mod.subprocess, "Popen") as popen_mock,
            ):
                out = self.mod.build_claude_hook_output(
                    {"cwd": tmpdir},
                    engram_bin=str(fake_engram),
                    decide_bin="/usr/bin/decide",
                )

            self.assertIn("reranked via `decide rerank-engram`", out["hookSpecificOutput"]["additionalContext"])
            boot_cmds = [c for c in calls if "boot" in c]
            self.assertEqual(len(boot_cmds), 1)
            self.assertNotIn("--story", boot_cmds[0])
            popen_mock.assert_not_called()
            self.assertFalse(hasattr(self.mod, "_emit_telemetry_async"))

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


def _utf16_units(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def _limit_row(prefix: str, index: int, kind: str, *, size: int = 300, pinned: bool = False) -> dict[str, Any]:
    row: dict[str, Any] = {"id": f"{prefix}-{index:08x}", "kind": kind, "text": "x" * size, "heat": 900}
    if pinned:
        row["pinned"] = True
    return row


def _limit_boot(
    hot: list[dict[str, Any]],
    handoff: dict[str, Any] | None = None,
    *,
    focus: dict[str, Any] | None = None,
    ready: list[dict[str, Any]] | None = None,
    indent: int | None = None,
) -> str:
    data: dict[str, Any] = {
        "snapshot": "0" * 64,
        "asOf": "2026-01-01T00:00:00Z",
        "hot": hot,
        "ready": ready or [],
    }
    if focus is not None:
        data["focus"] = focus
    if handoff:
        data["latestHandoff"] = handoff
    envelope = {"v": 1, "ok": True, "data": data, "truncated": False}
    if indent is not None:
        return json.dumps(envelope, indent=indent, ensure_ascii=False)
    return json.dumps(envelope, separators=(",", ":"), ensure_ascii=False)


def _large_ledger() -> tuple[str, list[str]]:
    """60 memories where the ones that matter most sit at the end of the list."""
    pins = [_limit_row("PIN", i, "decision", pinned=True) for i in range(3)]
    decisions = [_limit_row("DEC", i, "decision") for i in range(52)]
    invariants = [_limit_row("INV", i, "invariant") for i in range(5)]
    handoff = {
        "id": "20",
        "at": "2026-01-01T00:00:00Z",
        "summary": "s" * 6_000,
        "nextSteps": ["n" * 900, "m" * 900, "o" * 900],
    }
    must_keep = [row["id"] for row in pins + invariants]
    return _limit_boot(pins + decisions + invariants, handoff), must_keep


class ContextLimitTest(unittest.TestCase):
    """The SessionStart block must reach the model whole within Claude Code's 10k UTF-16 cap."""

    def setUp(self) -> None:
        self.mod = _load_hook()

    def _run(self, raw_boot: str) -> str:
        """Run the real entrypoint offline and return the delivered `additionalContext`."""
        stdout = io.StringIO()
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            mock.patch.dict(os.environ, {"DECIDE_OFFLINE": "1"}, clear=True),
            mock.patch.object(self.mod, "find_engram_bin", return_value="/usr/bin/engram"),
            mock.patch.object(self.mod, "find_decide_bin", return_value=None),
            mock.patch.object(self.mod, "git_dirty_context", return_value=([], 0)),
            mock.patch.object(self.mod, "_run_engram_boot", return_value=(0, raw_boot)),
            mock.patch.object(self.mod.sys, "stdin", io.StringIO(json.dumps({"cwd": tmpdir}))),
            contextlib.redirect_stdout(stdout),
        ):
            self.assertEqual(self.mod.main(), 0)
        out = json.loads(stdout.getvalue())
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "SessionStart")
        return out["hookSpecificOutput"]["additionalContext"]

    def _packet(self, context: str) -> dict[str, Any]:
        return json.loads(context.split("\n")[-1])

    def test_large_ledger_fits_and_keeps_pins_and_invariants(self) -> None:
        raw_boot, must_keep = _large_ledger()
        self.assertGreater(_utf16_units(raw_boot), 15_000)

        context = self._run(raw_boot)

        self.assertLessEqual(_utf16_units(context), CLAUDE_CODE_LIMIT)
        self.assertIn(self.mod.VERIFICATION_RULE, context)
        packet = self._packet(context)
        self.assertIs(packet["truncated"], True)
        kept = [row["id"] for row in packet["data"]["hot"]]
        self.assertEqual(kept[: len(must_keep)], must_keep)
        self.assertLess(len(kept), 60)
        self.assertIn(f"{len(kept)} of 60 hot memories", context)
        self.assertIn("--read-only boot", context)
        self.assertNotIn("Omitted pinned or invariant", context)
        handoff = packet["data"]["latestHandoff"]
        self.assertEqual(handoff["id"], "20")
        self.assertLess(len(handoff["summary"]), 6_000)

    def test_small_ledger_is_delivered_unchanged(self) -> None:
        raw_boot = _limit_boot([_limit_row("DEC", i, "decision") for i in range(4)])

        context = self._run(raw_boot)

        self.assertTrue(context.endswith("\n" + raw_boot))
        self.assertNotIn("Packet trimmed", context)

    def test_pins_larger_than_the_limit_are_named_when_left_out(self) -> None:
        pins = [_limit_row("PIN", i, "invariant", size=2_000, pinned=True) for i in range(40)]

        context = self._run(_limit_boot(pins))

        self.assertLessEqual(_utf16_units(context), CLAUDE_CODE_LIMIT)
        self.assertIn(self.mod.VERIFICATION_RULE, context)
        kept = {row["id"] for row in self._packet(context)["data"]["hot"]}
        self.assertTrue(kept)
        omitted = [row["id"] for row in pins if row["id"] not in kept]
        self.assertIn(f"Omitted pinned or invariant: {omitted[0]}", context)
        self.assertIn(" more)", context)

    def test_limit_counts_utf16_units_not_code_points(self) -> None:
        rows = [{**_limit_row("DEC", i, "decision"), "text": "\U0001d54f\u0219" * 200} for i in range(40)]

        context = self._run(_limit_boot(rows))

        self.assertLessEqual(_utf16_units(context), CLAUDE_CODE_LIMIT)
        self.assertTrue(self._packet(context)["data"]["hot"])

    def test_fit_boot_packet_compacts_pretty_json_without_trimming(self) -> None:
        pretty = _limit_boot([_limit_row("DEC", i, "decision", size=40) for i in range(4)], indent=2)
        compact = json.dumps(json.loads(pretty), separators=(",", ":"), ensure_ascii=False)
        room = _utf16_units(compact) + 10
        self.assertGreater(_utf16_units(pretty), room)

        note, packet_text = self.mod.fit_boot_packet(pretty, room, "/tmp/repo")

        self.assertEqual(note, "")
        self.assertEqual(packet_text, compact)

    def test_fit_boot_packet_clips_handoff_and_preserves_focus_and_ready(self) -> None:
        summary = "a" * 2_000 + "\nFull handoff: .engram/handoffs/h-20.md"
        step_owner = "run destructive migration " + ("z" * 500) + " [safe] [owner]"
        step_safe = "run read-only check " + ("y" * 500) + " [safe]"
        raw_boot = _limit_boot(
            [_limit_row("PIN", 0, "decision", size=120, pinned=True)]
            + [_limit_row("DEC", i, "decision", size=600) for i in range(25)],
            handoff={"id": "20", "at": "2026-01-01T00:00:00Z", "summary": summary, "nextSteps": [step_owner, step_safe]},
            focus={"story": "S-1"},
            ready=[{"id": "S-2", "title": "Ready story"}],
        )

        note, packet_text = self.mod.fit_boot_packet(raw_boot, 4_500, "/tmp/repo")

        self.assertIn("Packet trimmed to fit the hook limit", note)
        self.assertLessEqual(_utf16_units(note) + 1 + _utf16_units(packet_text), 4_500)
        packet = json.loads(packet_text)
        self.assertEqual(packet["data"]["focus"], {"story": "S-1"})
        self.assertEqual(packet["data"]["ready"], [{"id": "S-2", "title": "Ready story"}])
        handoff = packet["data"]["latestHandoff"]
        self.assertTrue(handoff["summary"].endswith("\nFull handoff: .engram/handoffs/h-20.md"))
        self.assertIn("[...cut]", handoff["summary"])
        self.assertTrue(handoff["nextSteps"][0].endswith("[...cut] [owner]"))
        self.assertTrue(handoff["nextSteps"][1].endswith("[...cut] [safe]"))

    def test_fit_boot_packet_falls_back_to_minimal_handoff_and_empty_packet_when_tiny(self) -> None:
        raw_boot = _limit_boot(
            [_limit_row("DEC", i, "decision", size=500) for i in range(10)],
            handoff={"id": "99", "at": "2026-01-01T00:00:00Z", "summary": "s" * 1_400},
        )
        note, packet_text = self.mod.fit_boot_packet(raw_boot, 700, "/tmp/repo")
        self.assertIn("Packet trimmed to fit the hook limit", note)
        packet = json.loads(packet_text)
        self.assertEqual(packet["data"]["latestHandoff"], {"id": "99", "at": "2026-01-01T00:00:00Z"})

        tiny_note, tiny_packet = self.mod.fit_boot_packet(raw_boot, 100, "/tmp/repo")
        self.assertIn("Packet trimmed to fit the hook limit", tiny_note)
        self.assertEqual(tiny_packet, "")
        self.assertLessEqual(_utf16_units(tiny_note), 100)

    def test_emoji_omitted_pin_ids_stay_within_max_context_units(self) -> None:
        emoji_id = "\U0001f525" * 32
        pins = [
            {"id": f"{emoji_id}-{i}", "kind": "invariant", "text": "x" * 1_500, "heat": 900, "pinned": True}
            for i in range(14)
        ]
        filler = [_limit_row("DEC", i, "decision", size=40) for i in range(40)]

        context = self._run(_limit_boot(pins + filler))

        self.assertLessEqual(_utf16_units(context), self.mod.MAX_CONTEXT_UNITS)
        self.assertIn("Omitted pinned or invariant:", context)
        self.assertTrue(self._packet(context)["data"]["hot"])

    def test_tiny_room_and_long_cwd_stay_within_bounds(self) -> None:
        raw_boot, _ = _large_ledger()
        for room in (-10, 0, 1, 20, 100):
            note, pkt = self.mod.fit_boot_packet(raw_boot, room, "/tmp/repo")
            total = _utf16_units(note) + (1 if note and pkt else 0) + _utf16_units(pkt)
            self.assertLessEqual(total, max(0, room), f"overshot room={room}: {total}")

        long_cwd = "/" + "/".join(["d" * 200] * 15)  # 3,015 chars
        with (
            mock.patch.dict(os.environ, {"DECIDE_OFFLINE": "1"}, clear=True),
            mock.patch.object(self.mod.pathlib.Path, "is_dir", return_value=True),
            mock.patch.object(self.mod, "git_dirty_context", return_value=([], 0)),
            mock.patch.object(self.mod, "_run_engram_boot", return_value=(0, raw_boot)),
        ):
            out = self.mod.build_claude_hook_output(
                {"cwd": long_cwd}, engram_bin="/usr/bin/engram", decide_bin=None,
            )
        context = out["hookSpecificOutput"]["additionalContext"]
        self.assertLessEqual(_utf16_units(context), self.mod.MAX_CONTEXT_UNITS)

    def test_fit_boot_packet_handles_non_list_hot_and_ready_and_non_dict_data(self) -> None:
        for bad_hot, bad_ready in ((123, 456), ("not-a-list", {"k": "v"}), (True, None)):
            raw = json.dumps(
                {
                    "v": 1,
                    "ok": True,
                    "data": {
                        "hot": bad_hot,
                        "ready": bad_ready,
                        "latestHandoff": {"id": "1", "at": "2026-01-01T00:00:00Z", "summary": "s" * 12_000},
                    },
                    "truncated": False,
                },
                separators=(",", ":"),
            )
            note, pkt = self.mod.fit_boot_packet(raw, 4_000, "/tmp/repo")
            total = _utf16_units(note) + (1 if note and pkt else 0) + _utf16_units(pkt)
            self.assertLessEqual(total, 4_000)
            parsed = json.loads(pkt)
            self.assertEqual(parsed["data"]["hot"], [])
            self.assertEqual(parsed["data"]["ready"], [])

        non_dict_data = json.dumps({"v": 1, "ok": True, "data": ["x" * 5_000]}, separators=(",", ":"))
        note, pkt = self.mod.fit_boot_packet(non_dict_data, 500, "/tmp/repo")
        self.assertEqual(pkt, "")
        self.assertLessEqual(_utf16_units(note), 500)


def _find_test_myelum() -> str | None:
    if env_bin := os.environ.get("MYELUM_BIN", "").strip():
        cand = pathlib.Path(env_bin).expanduser().resolve()
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    repo_root = HOOK_PATH.parent.parent.parent
    for target_dir in (
        os.environ.get("CARGO_TARGET_DIR", "").strip(),
        str(repo_root / "target"),
    ):
        if target_dir:
            for profile in ("debug", "release"):
                cand = pathlib.Path(target_dir) / profile / "myelum"
                if cand.is_file() and os.access(cand, os.X_OK):
                    return str(cand)
    return shutil.which("myelum")


def _build_myelum_only_path(bin_dir: pathlib.Path, myelum_binary: str) -> str:
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "myelum").symlink_to(myelum_binary)
    for tool in (
        "bash", "sh", "jq", "timeout", "git", "head", "cat", "dirname", "basename",
        "mkdir", "chmod", "mktemp", "mv", "rm", "grep", "tail", "sed", "awk",
        "tr", "date", "stat", "flock", "sleep", "wc", "uuidgen", "env",
    ):
        if resolved := shutil.which(tool):
            dst = bin_dir / tool
            if not dst.exists():
                dst.symlink_to(resolved)
    return str(bin_dir)


class MyelumOnlyPathAdapterTest(unittest.TestCase):
    """M20: Claude Code & Grok Build adapters work on an isolated PATH containing ONLY `myelum`."""

    def setUp(self) -> None:
        self.mod = _load_hook()

    def test_prefers_myelum_on_path_uses_subcommands_and_respects_myelum_sentinel(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            fake_myelum = bin_dir / "myelum"
            fake_myelum.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_myelum.chmod(0o755)
            empty_home = root / "home"
            empty_home.mkdir()

            with (
                mock.patch.dict(os.environ, {"PATH": str(bin_dir)}, clear=True),
                mock.patch.object(self.mod.pathlib.Path, "home", return_value=empty_home),
            ):
                self.assertEqual(self.mod.find_engram_bin(), str(fake_myelum))
                self.assertEqual(self.mod.find_decide_bin(), str(fake_myelum))

            raw_boot = _make_boot(12)
            raw_obj = json.loads(raw_boot)
            rr_stdout = json.dumps(
                {
                    "ok": True,
                    "packet": {"v": 1, "ok": True, "data": {"hot": raw_obj["data"]["hot"][:3]}},
                    "stats": {"latency_ms": 15, "kept": 3, "total_hot": 12, "fallback_used": False},
                }
            )
            calls: list[tuple[list[str], dict[str, object]]] = []

            def fake_run(cmd: list[str], **kwargs: object) -> mock.Mock:
                calls.append((cmd, kwargs))
                if "boot" in cmd:
                    return mock.Mock(returncode=0, stdout=raw_boot, stderr="")
                return mock.Mock(returncode=0, stdout=rr_stdout, stderr="")

            with (
                mock.patch.dict(os.environ, {"PATH": str(bin_dir)}, clear=True),
                mock.patch.object(self.mod.pathlib.Path, "home", return_value=empty_home),
                mock.patch.object(self.mod, "git_dirty_context", return_value=([], 0)),
                mock.patch.object(self.mod.subprocess, "run", side_effect=fake_run),
            ):
                out = self.mod.build_claude_hook_output({"cwd": tmpdir})

            self.assertIn("hookSpecificOutput", out)
            self.assertEqual(calls[0][0][:2], [str(fake_myelum), "memory"])
            self.assertEqual(
                calls[1][0][:4],
                [str(fake_myelum), "decide", "rerank-engram", "--require-stored-consent"],
            )
            self.assertEqual(calls[1][1].get("cwd"), tmpdir)
            self.assertEqual(calls[1][1].get("env", {}).get("MYELUM_HOOK_CONTEXT"), "1")

            # .myelum/no-egress sentinel suppresses rerank cleanly just like .engram/no-egress
            sentinel_repo = root / "sentinel-repo"
            (sentinel_repo / ".git").mkdir(parents=True)
            (sentinel_repo / ".myelum").mkdir(parents=True)
            (sentinel_repo / ".myelum" / "no-egress").write_text("", encoding="utf-8")
            self.assertTrue(self.mod.has_no_egress_sentinel(str(sentinel_repo)))

    def test_claude_and_grok_adapters_end_to_end_with_isolated_myelum_only_path(self) -> None:
        real_myelum = _find_test_myelum()
        if not real_myelum:
            self.fail("real myelum binary not found (set MYELUM_BIN)")

        adapters_dir = HOOK_PATH.parent.parent
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = pathlib.Path(tmpdir).resolve()
            iso_bin = tmp / "iso-bin"
            iso_path = _build_myelum_only_path(iso_bin, real_myelum)
            self.assertIsNotNone(shutil.which("myelum", path=iso_path))
            self.assertIsNone(shutil.which("engram", path=iso_path))
            self.assertIsNone(shutil.which("engram-lens", path=iso_path))
            self.assertIsNone(shutil.which("decide", path=iso_path))

            home = tmp / "home"
            data_dir = tmp / "data"
            state_dir = tmp / "state"
            repo = tmp / "repo"
            for d in (home, data_dir, state_dir, repo / "src"):
                d.mkdir(parents=True, exist_ok=True)
            data_dir.chmod(0o700)
            state_dir.chmod(0o700)

            iso_env = {
                "PATH": iso_path,
                "HOME": str(home),
                "ENGRAM_DATA_DIR": str(data_dir),
                "XDG_STATE_HOME": str(state_dir),
                "DECIDE_OFFLINE": "1",
            }
            (repo / "src" / "app.rs").write_text("pub fn greet() -> i32 { 7 }\n", encoding="utf-8")
            for git_args in (
                ["git", "-c", "init.defaultBranch=main", "init", "-q", str(repo)],
                ["git", "-C", str(repo), "config", "user.name", "admin"],
                ["git", "-C", str(repo), "config", "user.email", "admin@example.invalid"],
                ["git", "-C", str(repo), "add", "."],
                ["git", "-C", str(repo), "commit", "-q", "-m", "init"],
            ):
                subprocess.run(git_args, env=iso_env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # Initialize, remember global + file-scoped invariants, and save a handoff using ONLY `myelum` on PATH
            for cmd in (
                ["myelum", "init", "--root", str(repo)],
                [
                    "myelum", "remember", "--root", str(repo),
                    "--kind", "invariant", "--pin", "--id", "INV-m20boot",
                    "--title", "Myelum only path boot",
                    "--text", "Boot works with myelum only on PATH",
                ],
                [
                    "myelum", "remember", "--root", str(repo),
                    "--kind", "invariant", "--pin", "--id", "INV-m20path",
                    "--title", "Myelum only path match",
                    "--text", "Match works with myelum only on PATH",
                    "--scope", "src/app.rs",
                ],
                [
                    "myelum", "handoff-save", "--root", str(repo),
                    "--summary", "M20 isolated PATH handoff check",
                    "--next-step", "Verify all hooks without legacy symlinks",
                ],
            ):
                res = subprocess.run(cmd, env=iso_env, capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, msg=f"cmd={cmd} stderr={res.stderr} stdout={res.stdout}")

            # 1) Claude Code ELR Python hook
            elr_proc = subprocess.run(
                [sys.executable, str(HOOK_PATH)],
                input=json.dumps({"cwd": str(repo), "session_id": "m20-elr"}),
                env=iso_env, capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(elr_proc.returncode, 0, msg=elr_proc.stderr)
            elr_out = json.loads(elr_proc.stdout)
            self.assertIn("INV-m20boot", elr_out["hookSpecificOutput"]["additionalContext"])

            # 2) Claude Code shell context + handoff-start hooks
            ctx_proc = subprocess.run(
                [str(adapters_dir / "claude-code" / "engram-context.sh")],
                input=json.dumps({"cwd": str(repo), "session_id": "m20-ctx"}),
                env=iso_env, capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(ctx_proc.returncode, 0, msg=ctx_proc.stderr)
            self.assertIn("INV-m20boot", json.loads(ctx_proc.stdout)["hookSpecificOutput"]["additionalContext"])

            hs_proc = subprocess.run(
                [str(adapters_dir / "claude-code" / "engram-handoff-start.sh")],
                input=json.dumps({"cwd": str(repo), "session_id": "m20-hs"}),
                env=iso_env, capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(hs_proc.returncode, 0, msg=hs_proc.stderr)
            self.assertIn("M20 isolated PATH handoff check", json.loads(hs_proc.stdout)["hookSpecificOutput"]["additionalContext"])

            # 3) Claude Code PostToolUse match hook
            match_proc = subprocess.run(
                [str(adapters_dir / "claude-code" / "engram-match.sh")],
                input=json.dumps({
                    "cwd": str(repo),
                    "session_id": "m20-match",
                    "tool_input": {"file_path": str(repo / "src" / "app.rs")},
                }),
                env=iso_env, capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(match_proc.returncode, 0, msg=match_proc.stderr)
            self.assertIn("INV-m20path", json.loads(match_proc.stdout)["hookSpecificOutput"]["additionalContext"])

            # 4) Grok Build Agents Window sessionStart + postToolUse match
            grok_ss = subprocess.run(
                [str(adapters_dir / "grok-build" / "engram-session-start.sh")],
                input=json.dumps({"cwd": str(repo), "session_id": "m20-grok", "hook_event_name": "sessionStart"}),
                env=iso_env, capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(grok_ss.returncode, 0, msg=grok_ss.stderr)
            self.assertIn("INV-m20boot", json.loads(grok_ss.stdout)["additional_context"])

            grok_match = subprocess.run(
                [str(adapters_dir / "grok-build" / "engram-match.sh")],
                input=json.dumps({
                    "cwd": str(repo),
                    "session_id": "m20-grok-m",
                    "hook_event_name": "postToolUse",
                    "tool_name": "Read",
                    "tool_input": {"file_path": str(repo / "src" / "app.rs")},
                }),
                env=iso_env, capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(grok_match.returncode, 0, msg=grok_match.stderr)
            self.assertIn("INV-m20path", json.loads(grok_match.stdout)["additional_context"])

            # 5) Claude Code SessionEnd auto-checkpoint hook on dirty worktree
            (repo / "src" / "app.rs").write_text("pub fn greet() -> i32 { 8 }\n", encoding="utf-8")
            se_proc = subprocess.run(
                [str(adapters_dir / "claude-code" / "engram-hook.sh")],
                input=json.dumps({"hook_event_name": "SessionEnd", "cwd": str(repo), "session_id": "m20-end"}),
                env=iso_env, capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(se_proc.returncode, 0, msg=se_proc.stderr)
            self.assertEqual(json.loads(se_proc.stdout), {})
            ho = subprocess.run(
                ["myelum", "handoff", "--root", str(repo), "--include-resolved"],
                env=iso_env, capture_output=True, text=True, check=True,
            )
            self.assertIn("m20-end", ho.stdout)

    def test_hook_rerank_enforces_stored_consent_absent_local_and_revoked(self) -> None:
        import http.server
        import threading

        real_myelum = _find_test_myelum()
        if not real_myelum:
            self.fail("real myelum binary not found (set MYELUM_BIN)")

        hits = 0

        class MockChatHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                nonlocal hits
                hits += 1
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                inner = json.dumps({"answers": [{"id": f"m_{i}", "score": 2.5 if i < 2 else 0.2} for i in range(10)]})
                body = json.dumps(
                    {
                        "id": "chatcmpl-hook-test",
                        "object": "chat.completion",
                        "model": "local-mock",
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": inner},
                                "finish_reason": "stop",
                            }
                        ],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _fmt: str, *_args: object) -> None:
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), MockChatHandler)
        port = server.server_address[1]
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = pathlib.Path(tmpdir).resolve()
                iso_bin = tmp / "iso-bin"
                iso_path = _build_myelum_only_path(iso_bin, real_myelum)
                home = tmp / "home"
                data_dir = tmp / "data"
                repo = tmp / "repo"
                outside = tmp / "outside"
                for d in (home / ".config" / "myelum", home / ".config" / "secrets", data_dir, repo / "src", outside):
                    d.mkdir(parents=True, exist_ok=True)
                data_dir.chmod(0o700)

                (home / ".config" / "secrets" / "ai-keys.env").write_text(
                    "OPENAI_API_KEY=sk-ambient-disk-hook\n", encoding="utf-8",
                )
                user_cfg = home / ".config" / "myelum" / "config.toml"
                user_cfg.write_text(
                    f'offline = false\n[reflex]\nenabled = true\nprovider = "openai-compatible"\n'
                    f'base_url = "http://127.0.0.1:{port}/v1"\ndecision_model = "local-mock"\n'
                    f'api_key_env = "OPENAI_API_KEY"\ntimeout_ms = 2000\n',
                    encoding="utf-8",
                )
                (repo / "src" / "lib.rs").write_text("pub fn v() -> i32 { 1 }\n", encoding="utf-8")
                base_env = {
                    "PATH": iso_path,
                    "HOME": str(home),
                    "ENGRAM_DATA_DIR": str(data_dir),
                    "OPENAI_API_KEY": "sk-ambient-env-hook",
                }
                for git_args in (
                    ["git", "-c", "init.defaultBranch=main", "init", "-q", str(repo)],
                    ["git", "-C", str(repo), "config", "user.name", "admin"],
                    ["git", "-C", str(repo), "config", "user.email", "admin@example.invalid"],
                    ["git", "-C", str(repo), "add", "."],
                    ["git", "-C", str(repo), "commit", "-q", "-m", "init"],
                ):
                    subprocess.run(git_args, env=base_env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

                subprocess.run(["myelum", "init", "--root", str(repo)], env=base_env, check=True, capture_output=True)
                for idx in range(10):
                    subprocess.run(
                        [
                            "myelum", "remember", "--root", str(repo),
                            "--kind", "decision", "--title", f"Hook note {idx}",
                            "--text", f"Decision body number {idx} for consent test",
                        ],
                        env=base_env, check=True, capture_output=True,
                    )

                hook_payload = json.dumps({"cwd": str(repo), "session_id": "hook-consent", "prompt": "Fix decision 0"})

                def run_hook() -> dict[str, object]:
                    proc = subprocess.run(
                        [sys.executable, str(HOOK_PATH)],
                        input=hook_payload,
                        cwd=str(outside),
                        env=base_env,
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                    return json.loads(proc.stdout)

                # 1. Absent consent: MUST make 0 dials even with ambient env + disk secrets!
                out_absent = run_hook()
                ctx_absent = out_absent["hookSpecificOutput"]["additionalContext"]
                self.assertEqual(hits, 0)
                self.assertNotIn("reranked via `decide rerank-engram`", ctx_absent)
                self.assertNotIn("WARNING:", ctx_absent)

                # 2. Saved local consent allows literal 127.0.0.1 -> 1 dial, reranked!
                subprocess.run(["myelum", "consent", "set", "local"], env=base_env, check=True, capture_output=True)
                out_local = run_hook()
                ctx_local = out_local["hookSpecificOutput"]["additionalContext"]
                self.assertEqual(hits, 1)
                self.assertIn("reranked via `decide rerank-engram`", ctx_local)

                # 3. Saved local consent MUST NOT be overridden for non-127.0.0.1 (`localhost`) endpoints.
                user_cfg.write_text(
                    f'offline = false\n[reflex]\nenabled = true\nprovider = "openai-compatible"\n'
                    f'base_url = "http://localhost:{port}/v1"\ndecision_model = "local-mock"\n'
                    f'api_key_env = "OPENAI_API_KEY"\ntimeout_ms = 2000\n',
                    encoding="utf-8",
                )
                out_lh = run_hook()
                self.assertEqual(hits, 1)
                self.assertNotIn("reranked via `decide rerank-engram`", out_lh["hookSpecificOutput"]["additionalContext"])

                # 4. Revoked consent with 127.0.0.1 back -> 0 new dials!
                user_cfg.write_text(
                    f'offline = false\n[reflex]\nenabled = true\nprovider = "openai-compatible"\n'
                    f'base_url = "http://127.0.0.1:{port}/v1"\ndecision_model = "local-mock"\n'
                    f'api_key_env = "OPENAI_API_KEY"\ntimeout_ms = 2000\n',
                    encoding="utf-8",
                )
                subprocess.run(["myelum", "consent", "revoke"], env=base_env, check=True, capture_output=True)
                out_revoked = run_hook()
                self.assertEqual(hits, 1)
                self.assertNotIn("reranked via `decide rerank-engram`", out_revoked["hookSpecificOutput"]["additionalContext"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
