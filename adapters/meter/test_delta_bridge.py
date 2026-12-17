import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import evidence_delta as ed
import learned_brief as lb


class DeltaBridgeTests(unittest.TestCase):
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

    def call(self, extra=(), stdin=b"task", cache="0/0", phase="followup"):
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
        raw_err = err.getvalue()
        return rc, out.getvalue(), json.loads(raw_err), raw_err

    def delta_extra(self, more=()):
        return (
            "--session-policy",
            "--features",
            '{"files":1,"targets":2,"verified":1}',
            "--delta-stdin",
            *more,
        )

    def test_requires_session_policy_and_features(self):
        rc, out, rec, _ = self.call(extra=("--delta-stdin",), stdin=b"{}")
        self.assertEqual(
            (rc, out, rec["action"], rec["reason"]), (1, b"", "error", "invalid_args")
        )
        rc, out, rec, _ = self.call(
            extra=(
                "--features",
                '{"files":1,"targets":1,"verified":0}',
                "--delta-stdin",
            ),
            stdin=b"{}",
        )
        self.assertEqual(
            (rc, out, rec["action"], rec["reason"]), (1, b"", "error", "invalid_args")
        )
        rc, out, rec, _ = self.call(
            extra=("--session-policy", "--delta-stdin"),
            stdin=b"{}",
        )
        self.assertEqual(
            (rc, out, rec["action"], rec["reason"]), (1, b"", "error", "invalid_args")
        )
        self.mrun.assert_not_called()

    def test_skip_gating_keeps_stdout_empty(self):
        payload = json.dumps({"task": "check", "verified": []}).encode("utf-8")
        with mock.patch.dict(os.environ, {"MYELUM_BRIEF_DISABLE": "1"}):
            rc, out, rec, _ = self.call(extra=self.delta_extra(), stdin=payload)
        self.assertEqual(
            (rc, out, rec["action"], rec["reason"]), (0, b"", "skip", "disabled_env")
        )

        rc, out, rec, _ = self.call(extra=self.delta_extra(), stdin=payload)
        self.assertEqual(
            (rc, out, rec["action"], rec["reason"]), (0, b"", "skip", "not_opted_in")
        )

        self.opt_in()
        rc, out, rec, _ = self.call(
            extra=self.delta_extra(("--engine",)), stdin=payload
        )
        self.assertEqual(
            (rc, out, rec["action"], rec["reason"]),
            (0, b"", "skip", "engine_not_opted_in"),
        )

        pol = mock.Mock(
            decide_session=mock.Mock(return_value={"action": "skip", "eligible": 4})
        )
        with mock.patch.object(lb, "_load_policy", return_value=pol):
            rc, out, rec, _ = self.call(extra=self.delta_extra(), stdin=payload)
        self.assertEqual(
            (rc, out, rec["action"], rec["reason"], rec["eligible"]),
            (0, b"", "skip", "policy_skip", 4),
        )

        ng = self.work.parent / ".engram" / "no-egress"
        ng.parent.mkdir()
        ng.write_text("", encoding="utf-8")
        rc, out, rec, _ = self.call(extra=self.delta_extra(), stdin=payload)
        self.assertEqual(
            (rc, out, rec["action"], rec["reason"]), (0, b"", "skip", "no_egress")
        )
        self.mrun.assert_not_called()

    def test_strict_delta_stdin_validation(self):
        self.opt_in()
        pol = mock.Mock(
            decide_session=mock.Mock(return_value={"action": "adaptive", "eligible": 2})
        )
        bad_cases = [
            (b"\xff\xfe", "delta_invalid"),
            (b"", "delta_invalid"),
            (b"{not json", "delta_invalid"),
            (b'{"task":"a","task":"b","verified":[]}', "delta_invalid"),
            (b'{"task":"a"}', "delta_invalid"),
            (b'{"task":"a","verified":[],"extra":1}', "delta_invalid"),
            (b"[]", "delta_invalid"),
            (b'{"task":123,"verified":[]}', "delta_invalid"),
            (b'{"task":"\\ud800","verified":[]}', "delta_invalid"),
            (b'{"task":"ok","verified":{}}', "delta_invalid"),
            (b'{"task":"ok","verified":[["a.py",1]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["a.py",1,"x","y"]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["/abs.py",1,"x"]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["../up.py",1,"x"]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["a/../b.py",1,"x"]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["a\\\\b.py",1,"x"]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["",1,"x"]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["   ",1,"x"]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["a\\nb.py",1,"x"]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["a\\u0000b.py",1,"x"]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["a.py",true,"x"]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["a.py",1.0,"x"]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["a.py",0,"x"]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["a.py",-1,"x"]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["a.py",1,99]]}', "delta_invalid"),
            (b'{"task":"ok","verified":[["a.py",1,"\\ud800"]]}', "delta_invalid"),
            (
                b'{"task":"' + b"a" * (lb.MAX_TASK + 1) + b'","verified":[]}',
                "task_oversize",
            ),
            (
                b'{"task":"ok","verified":[["a.py",1,"'
                + b"x" * lb.MAX_DELTA_STDIN
                + b'"]]}',
                "delta_oversize",
            ),
        ]
        with mock.patch.object(lb, "_load_policy", return_value=pol):
            for raw, expected in bad_cases:
                rc, out, rec, _ = self.call(extra=self.delta_extra(), stdin=raw)
                self.assertEqual(
                    (rc, out, rec["action"], rec["reason"]),
                    (1, b"", "error", expected),
                    msg=f"failed case {raw[:60]!r}",
                )
        self.mrun.assert_not_called()

    def test_adaptive_real_delta_and_workspace_hint_missing_repo(self):
        self.opt_in()
        pol = mock.Mock(
            decide_session=mock.Mock(return_value={"action": "adaptive", "eligible": 3})
        )
        line1 = "def parse(buf, strict=False, max_len=4096):"
        line2 = "    buf = buf.strip() if isinstance(buf, str) else str()"
        line3 = "    return buf"
        verified_body = f"{line1}\n{line2}"
        packet_text = f"@ src/parser.py\n10:12\n{line1}\n{line2}\n{line3}\n"
        std_hint = "Use targeted reads for remaining edits."
        proc_stderr = json.dumps({"stats": {"guidance": std_hint}}).encode("utf-8")
        git_calls = []

        def fake_run(*args, **kwargs):
            cmd = args[0] if args else kwargs.get("args", ())
            exe = os.path.basename(str(cmd[0])) if cmd else ""
            if exe == "git" and "rev-parse" in [str(x) for x in cmd]:
                git_calls.append(list(cmd))
                is_text = bool(
                    kwargs.get("text")
                    or kwargs.get("universal_newlines")
                    or kwargs.get("encoding")
                )
                return subprocess.CompletedProcess(
                    args=cmd,
                    returncode=128,
                    stdout="" if is_text else b"",
                    stderr=(
                        "fatal: not a git repository\n"
                        if is_text
                        else b"fatal: not a git repository\n"
                    ),
                )
            if cmd and (str(cmd[0]) == str(self.bin) or exe == "myelum"):
                return subprocess.CompletedProcess(
                    args=cmd,
                    returncode=0,
                    stdout=packet_text.encode("utf-8"),
                    stderr=proc_stderr,
                )
            raise AssertionError(f"unexpected subprocess command: {cmd!r}")

        self.mrun.side_effect = fake_run
        stdin_payload = json.dumps(
            {
                "task": "Fix boundary check in parser",
                "verified": [["src/parser.py", 10, verified_body]],
            }
        ).encode("utf-8")

        with mock.patch.object(lb, "_load_policy", return_value=pol):
            rc, out, rec, _ = self.call(extra=self.delta_extra(), stdin=stdin_payload)

        expected_packet, expected_guidance, expected_audit = ed.compact_brief(
            packet_text, std_hint, [("src/parser.py", 10, verified_body)]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(rec["action"], "adaptive")
        self.assertEqual(len(git_calls), 1)
        data = json.loads(out.decode("utf-8"))
        self.assertEqual(set(data.keys()), {"packet", "guidance", "audit"})
        self.assertEqual(data["packet"], expected_packet)
        self.assertEqual(data["audit"], expected_audit)
        self.assertEqual(data["audit"]["applied"], 1)
        self.assertIn("@ src/parser.py", data["packet"])
        self.assertIn(line3, data["packet"])
        self.assertNotIn(line1, data["packet"])
        self.assertNotIn(line2, data["packet"])
        self.assertLess(len(data["packet"]), len(packet_text))
        expected_with_hint = lb._load_workspace_hint().add_workspace_hint(
            expected_guidance, str(self.work)
        )
        self.assertEqual(data["guidance"], expected_with_hint)
        self.assertNotEqual(data["guidance"], expected_guidance)
        self.assertIn(expected_guidance.strip(), data["guidance"])

    def test_adaptive_success_real_evidence_delta_and_no_fs_open(self):
        self.opt_in()
        pol = mock.Mock(
            decide_session=mock.Mock(return_value={"action": "adaptive", "eligible": 3})
        )
        task_text = "SECRET_TASK_TEXT fix parser"
        verified_body = "def parse(x):\n    return x  # SECRET_VERIFIED_BODY\n"
        packet_text = (
            "FILE never_opened/parser.py:1-2\n"
            + verified_body
            + "NOTE SECRET_PACKET_BODY\n"
        )
        std_hint = "SECRET_STD_HINT keep focused"
        proc_stderr = json.dumps({"stats": {"guidance": std_hint}}).encode("utf-8")
        self.mrun.side_effect = None
        self.mrun.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=packet_text.encode("utf-8"),
            stderr=proc_stderr,
        )
        stdin_payload = json.dumps(
            {
                "task": task_text,
                "verified": [["never_opened/parser.py", 1, verified_body]],
            }
        ).encode("utf-8")

        seen_paths = []
        real_open = os.open
        real_stat = os.stat
        real_lstat = os.lstat

        def spy_open(path, *args, **kwargs):
            seen_paths.append(os.fspath(path))
            return real_open(path, *args, **kwargs)

        def spy_stat(path, *args, **kwargs):
            if isinstance(path, (str, bytes, os.PathLike)):
                seen_paths.append(os.fspath(path))
            return real_stat(path, *args, **kwargs)

        def spy_lstat(path, *args, **kwargs):
            seen_paths.append(os.fspath(path))
            return real_lstat(path, *args, **kwargs)

        with (
            mock.patch.object(lb, "_load_policy", return_value=pol),
            mock.patch.object(os, "open", side_effect=spy_open),
            mock.patch.object(os, "stat", side_effect=spy_stat),
            mock.patch.object(os, "lstat", side_effect=spy_lstat),
        ):
            rc, out, rec, raw_err = self.call(
                extra=self.delta_extra(), stdin=stdin_payload
            )

        self.assertEqual(rc, 0)
        self.assertEqual(rec["action"], "adaptive")
        self.assertEqual(rec["reason"], "ok")
        self.assertEqual(rec["eligible"], 3)
        self.assertEqual(rec["task_bytes"], len(task_text.encode("utf-8")))
        self.assertEqual(rec["out_bytes"], len(out))
        self.assertEqual(rec["rc"], 0)
        for secret in (
            "SECRET_TASK_TEXT",
            "SECRET_VERIFIED_BODY",
            "SECRET_PACKET_BODY",
            "SECRET_STD_HINT",
            "never_opened/parser.py",
        ):
            self.assertNotIn(secret, raw_err)
        self.assertFalse(any("never_opened" in str(p) for p in seen_paths))

        self.mrun.assert_called_once()
        cmd = self.mrun.call_args.args[0]
        self.assertIn("--offline", cmd)
        self.assertIn("--policy", cmd)
        self.assertEqual(cmd[cmd.index("--policy") + 1], "auto")
        self.assertEqual(self.mrun.call_args.kwargs["input"], task_text.encode("utf-8"))
        self.assertEqual(self.mrun.call_args.kwargs["env"]["DECIDE_OFFLINE"], "1")

        out_obj = json.loads(out.decode("utf-8"))
        self.assertEqual(set(out_obj.keys()), {"packet", "guidance", "audit"})
        exp_packet, exp_guidance, exp_audit = ed.compact_brief(
            packet_text, std_hint, [("never_opened/parser.py", 1, verified_body)]
        )
        self.assertEqual(
            out_obj,
            {"packet": exp_packet, "guidance": exp_guidance, "audit": exp_audit},
        )
        self.assertIsInstance(out_obj["packet"], str)
        self.assertIsInstance(out_obj["guidance"], str)
        self.assertIsInstance(out_obj["audit"], dict)
        for val in out_obj["audit"].values():
            self.assertTrue(isinstance(val, (int, float)) and not isinstance(val, bool))

    def test_standard_hint_extraction_modes(self):
        self.opt_in()
        pol = mock.Mock(
            decide_session=mock.Mock(return_value={"action": "adaptive", "eligible": 1})
        )
        packet_text = "FILE a.py:1-1\nx = 1\n"
        stdin_payload = json.dumps(
            {"task": "t", "verified": [["a.py", 1, "x = 1\n"]]}
        ).encode("utf-8")
        cases = [
            (
                json.dumps({"stats": {"guidance": "nested-hint"}}).encode("utf-8"),
                "nested-hint",
            ),
            (json.dumps({"guidance": "flat-hint"}).encode("utf-8"), "flat-hint"),
            (
                b"warn line\n"
                + json.dumps({"stats": {"guidance": "line-hint"}}).encode("utf-8"),
                "line-hint",
            ),
            (json.dumps({"stats": {"guidance": 42}}).encode("utf-8"), ""),
            (json.dumps({"guidance": None}).encode("utf-8"), ""),
            (b"plain non-json stderr\n", ""),
            (b"\xff\xfe", ""),
        ]
        self.mrun.side_effect = None
        for stderr_bytes, expected_hint in cases:
            self.mrun.return_value = subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=packet_text.encode("utf-8"),
                stderr=stderr_bytes,
            )
            spy_mod = mock.Mock(compact_brief=mock.Mock(wraps=ed.compact_brief))
            with (
                mock.patch.object(lb, "_load_policy", return_value=pol),
                mock.patch.object(lb, "_load_delta", return_value=spy_mod),
            ):
                rc, out, rec, _ = self.call(
                    extra=self.delta_extra(), stdin=stdin_payload
                )
            self.assertEqual((rc, rec["action"], rec["reason"]), (0, "adaptive", "ok"))
            spy_mod.compact_brief.assert_called_once_with(
                packet_text, expected_hint, [("a.py", 1, "x = 1\n")]
            )
            parsed = json.loads(out.decode("utf-8"))
            self.assertEqual(set(parsed.keys()), {"packet", "guidance", "audit"})

    def test_errors_keep_stdout_empty(self):
        self.opt_in()
        pol = mock.Mock(
            decide_session=mock.Mock(return_value={"action": "adaptive", "eligible": 1})
        )
        stdin_payload = json.dumps({"task": "t", "verified": []}).encode("utf-8")
        self.mrun.side_effect = None

        self.mrun.return_value = subprocess.CompletedProcess(
            args=[], returncode=7, stdout=b"ignored", stderr=b"boom"
        )
        with mock.patch.object(lb, "_load_policy", return_value=pol):
            rc, out, rec, raw_err = self.call(
                extra=self.delta_extra(), stdin=stdin_payload
            )
        self.assertEqual(
            (rc, out, rec["action"], rec["reason"], rec["rc"]),
            (1, b"", "error", "exec_failed", 7),
        )
        self.assertNotIn("boom", raw_err)

        self.mrun.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=b"\xff\xfe", stderr=b""
        )
        with mock.patch.object(lb, "_load_policy", return_value=pol):
            rc, out, rec, _ = self.call(extra=self.delta_extra(), stdin=stdin_payload)
        self.assertEqual(
            (rc, out, rec["action"], rec["reason"]), (1, b"", "error", "delta_error")
        )

        self.mrun.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=b"ok", stderr=b""
        )
        bad_returns = [
            ("p", "g", {"bad": "str"}),
            ("p", "g", {"bad": True}),
            ("p", "g", {"bad": float("nan")}),
            ("p", 123, {}),
            ("p", "g"),
        ]
        for ret in bad_returns:
            bad_mod = mock.Mock(compact_brief=mock.Mock(return_value=ret))
            with (
                mock.patch.object(lb, "_load_policy", return_value=pol),
                mock.patch.object(lb, "_load_delta", return_value=bad_mod),
            ):
                rc, out, rec, _ = self.call(
                    extra=self.delta_extra(), stdin=stdin_payload
                )
            self.assertEqual(
                (rc, out, rec["action"], rec["reason"]),
                (1, b"", "error", "delta_error"),
            )

        err_mod = mock.Mock(
            compact_brief=mock.Mock(side_effect=RuntimeError("secret fail"))
        )
        with (
            mock.patch.object(lb, "_load_policy", return_value=pol),
            mock.patch.object(lb, "_load_delta", return_value=err_mod),
        ):
            rc, out, rec, raw_err = self.call(
                extra=self.delta_extra(), stdin=stdin_payload
            )
        self.assertEqual(
            (rc, out, rec["action"], rec["reason"]), (1, b"", "error", "delta_error")
        )
        self.assertNotIn("secret fail", raw_err)

    def test_non_delta_mode_unchanged(self):
        self.opt_in()
        pol = mock.Mock(
            decide_session=mock.Mock(return_value={"action": "adaptive", "eligible": 2})
        )
        self.mrun.side_effect = None
        self.mrun.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=b"RAW BRIEF PACKET", stderr=b"{}"
        )
        with (
            mock.patch.object(lb, "_load_policy", return_value=pol),
            mock.patch.object(
                lb, "_load_delta", side_effect=AssertionError("no delta")
            ),
        ):
            rc, out, rec, _ = self.call(
                extra=(
                    "--session-policy",
                    "--features",
                    '{"files":1,"targets":1,"verified":0}',
                ),
                stdin=b"plain task",
            )
        self.assertEqual(rc, 0)
        self.assertEqual(out, b"RAW BRIEF PACKET")
        self.assertEqual(
            (rec["action"], rec["reason"], rec["out_bytes"]), ("adaptive", "ok", 16)
        )
        self.assertEqual(self.mrun.call_args.kwargs["input"], b"plain task")


if __name__ == "__main__":
    unittest.main()
