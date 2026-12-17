import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import learned_brief as lb


class LearnedBriefTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name).resolve()
        self.home, self.work = self.root / "home", self.root / "anc" / "repo"
        self.home.mkdir()
        self.work.mkdir(parents=True)
        self.bin = self.root / "myelum"
        self.bin.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        self.bin.chmod(0o700)
        self.hist = self.root / "history.json"
        self.write_hist("[]")
        old_cwd = os.getcwd()
        os.chdir(self.work)
        self.addCleanup(os.chdir, old_cwd)
        env = {k: v for k, v in os.environ.items() if k != "MYELUM_BRIEF_DISABLE"}
        env["HOME"] = str(self.home)
        p_env = mock.patch.dict(os.environ, env, clear=True)
        p_env.start()
        self.addCleanup(p_env.stop)
        p_run = mock.patch.object(
            lb.subprocess, "run", side_effect=AssertionError("no launch")
        )
        self.mrun = p_run.start()
        self.addCleanup(p_run.stop)

    def opt_in(self, name="brief-roots"):
        p = self.home / ".config" / "myelum" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"{self.work}\n", encoding="utf-8")

    def write_hist(self, text, mode=0o600):
        self.hist.write_text(text, encoding="utf-8")
        self.hist.chmod(mode)

    def call(self, extra=(), stdin=b"task", cache="0/0", phase="first"):
        out, err = io.BytesIO(), io.StringIO()
        argv = [
            "--myelum",
            str(self.bin),
            "--history",
            str(self.hist),
            "--phase",
            phase,
            "--session",
            "s1",
            "--cache-window",
            cache,
            *extra,
        ]
        rc = lb.run(argv, stdin=io.BytesIO(stdin), stdout=out, stderr=err)
        return rc, out.getvalue(), json.loads(err.getvalue())

    def test_disabled_opt_in_and_no_egress(self):
        with mock.patch.dict(os.environ, {"MYELUM_BRIEF_DISABLE": "1"}):
            rc, _, rec = self.call()
        self.assertEqual(
            (rc, rec["action"], rec["reason"]), (0, "skip", "disabled_env")
        )
        rc, _, rec = self.call()
        self.assertEqual(
            (rc, rec["action"], rec["reason"]), (0, "skip", "not_opted_in")
        )
        self.opt_in()
        rc, _, rec = self.call(extra=("--engine",))
        self.assertEqual(
            (rc, rec["action"], rec["reason"]), (0, "skip", "engine_not_opted_in")
        )
        ng = self.work.parent / ".engram" / "no-egress"
        ng.parent.mkdir()
        ng.write_text("", encoding="utf-8")
        rc, _, rec = self.call()
        self.assertEqual((rc, rec["action"], rec["reason"]), (0, "skip", "no_egress"))
        self.mrun.assert_not_called()

    def test_cache_window_validation(self):
        for bad in ("5/4", "1" + "0" * 19 + "/" + "9" * 19, "0/" + "1" + "0" * 19):
            rc, _, rec = self.call(cache=bad)
            self.assertEqual(
                (rc, rec["action"], rec["reason"]), (1, "error", "invalid_args")
            )
        rc, _, rec = self.call(cache="9" * 19 + "/" + "9" * 19)
        self.assertEqual((rc, rec["reason"]), (0, "not_opted_in"))

    def test_history_and_task_guards(self):
        self.opt_in()
        self.write_hist("[]", mode=0o644)
        self.assertEqual(self.call()[2]["reason"], "history_not_private")
        self.write_hist('[{"a":1,"a":2}]')
        self.assertEqual(self.call()[2]["reason"], "history_invalid")
        self.write_hist('[{"n":' + "9" * 5000 + "}]")
        self.assertEqual(self.call()[2]["reason"], "history_invalid")
        self.write_hist("[]")
        pol = mock.Mock(
            decide=mock.Mock(return_value={"action": "adaptive", "eligible": 0})
        )
        with mock.patch.object(lb, "_load_policy", return_value=pol):
            rc, _, rec = self.call(stdin=b"x" * (lb.MAX_TASK + 1))
        self.assertEqual((rc, rec["reason"]), (1, "task_oversize"))
        self.mrun.assert_not_called()

    def test_policy_skip_two_pairs(self):
        self.opt_in()
        pairs = [
            {
                "phase": "first",
                "id": "a" * 64,
                "adaptive": {"cost": 100, "cached": 50, "input": 100, "ok": True},
                "skip": {"cost": 50, "cached": 50, "input": 100, "ok": True},
            },
            {
                "phase": "first",
                "id": "b" * 64,
                "adaptive": {"cost": 100, "cached": 50, "input": 100, "ok": True},
                "skip": {"cost": 50, "cached": 50, "input": 100, "ok": True},
            },
        ]
        self.write_hist(json.dumps(pairs))
        rc, out, rec = self.call()
        self.assertEqual(
            (rc, out, rec["action"], rec["reason"], rec["eligible"], rec["rows"]),
            (0, b"", "skip", "policy_skip", 2, 2),
        )
        self.mrun.assert_not_called()

    def test_adaptive_subprocess_and_timeout(self):
        self.opt_in("brief-roots")
        self.opt_in("engine-roots")
        pol = mock.Mock(
            decide=mock.Mock(return_value={"action": "adaptive", "eligible": 1})
        )
        self.mrun.side_effect = None
        self.mrun.return_value = subprocess.CompletedProcess(
            [], 0, stdout=b"BUNDLE", stderr=b""
        )
        with mock.patch.object(lb, "_load_policy", return_value=pol):
            rc, out, rec = self.call(
                extra=("--engine", "--boot-supplied", "--budget", "900"),
                cache="3/10",
                stdin=b"hello",
            )
            self.assertEqual(
                (
                    rc,
                    out,
                    rec["action"],
                    rec["reason"],
                    rec["task_bytes"],
                    rec["out_bytes"],
                ),
                (0, b"BUNDLE", "adaptive", "ok", 5, 6),
            )
            args, kw = self.mrun.call_args
            self.assertEqual(
                args[0],
                [
                    str(self.bin),
                    "--offline",
                    "brief",
                    "--bundle",
                    "--task-stdin",
                    "--policy",
                    "auto",
                    "--stats",
                    "--session",
                    "s1",
                    "--cache-window",
                    "3/10",
                    "--budget",
                    "900",
                    "--engine",
                    "--boot-supplied",
                ],
            )
            self.assertEqual(
                (kw["input"], kw["timeout"], kw["env"]["DECIDE_OFFLINE"]),
                (b"hello", 5, "1"),
            )
            self.mrun.side_effect = subprocess.TimeoutExpired(cmd="x", timeout=5)
            rc, out, rec = self.call()
            self.assertEqual(
                (rc, out, rec["action"], rec["reason"]),
                (1, b"", "error", "exec_timeout"),
            )


if __name__ == "__main__":
    unittest.main()
