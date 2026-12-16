import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import auto_brief


class Adapter(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.roots = self.root / ".config/myelum/brief-roots"
        self.roots.parent.mkdir(parents=True)
        self.roots.write_text("@registered\n")
        self.event = {
            "cwd": str(self.root),
            "prompt": "alpha_beta gamma_delta",
            "session_id": "scope-private",
            "hook_event_name": "UserPromptSubmit",
        }

    @patch("auto_brief.subprocess.run")
    def test_registered(self, run):
        run.side_effect = [
            subprocess.CompletedProcess([], 0, b'{"ok":true,"data":{}}'),
            subprocess.CompletedProcess([], 0, b"@ file\n2:2\nx\n"),
        ]
        result = auto_brief.select(self.event, self.root)
        self.assertIn("@ file", result["hookSpecificOutput"]["additionalContext"])
        self.assertNotIn("scope-private", str(run.call_args.args))
        self.assertIn("auto", run.call_args.args[0])
        self.assertNotIn("--engine", run.call_args.args[0])
        self.assertNotIn("--follow-up", run.call_args.args[0])
        self.assertIn("--batch", result["hookSpecificOutput"]["additionalContext"])
        self.assertEqual(run.call_args.kwargs["input"], self.event["prompt"].encode())
        self.assertEqual(run.call_args.kwargs["env"]["DECIDE_OFFLINE"], "1")

    @patch("auto_brief.subprocess.run")
    def test_scope_and_disable(self, run):
        with patch.dict(os.environ, {"MYELUM_BRIEF_DISABLE": "1"}):
            self.assertFalse(auto_brief.select(self.event, self.root))
        self.assertFalse(auto_brief.select({}, self.root))
        self.roots.write_text("/unmatched")
        self.assertFalse(auto_brief.select(self.event, self.root))
        self.roots.write_text("@registered")
        (self.root / ".engram").mkdir()
        (self.root / ".engram/no-egress").touch()
        self.assertFalse(auto_brief.select(self.event, self.root))
        run.assert_not_called()

    @patch("auto_brief.subprocess.run")
    def test_absence_produces_no_context(self, run):
        registered = subprocess.CompletedProcess([], 0, b'{"ok":true,"data":{}}')
        run.side_effect = [
            subprocess.CompletedProcess([], 0, b'{"ok":false}'),
            registered,
            subprocess.CompletedProcess([], 0, b""),
        ]
        for _ in range(2):
            self.assertEqual(auto_brief.select(self.event, self.root), {})
        self.assertEqual(run.call_count, 3)

    @patch("auto_brief.subprocess.run")
    def test_engine_needs_exact_root_and_shares_scope(self, run):
        settings = self.roots.with_name("engine-roots")
        for value, enabled in (("@registered", False), (str(self.root), True)):
            settings.write_text(value + "\n")
            run.side_effect = [
                subprocess.CompletedProcess([], 0, b'{"ok":true,"data":{}}'),
                subprocess.CompletedProcess([], 0, b"@ [memory]\nCheckpoint\n"),
            ]
            ctx = auto_brief.select(self.event, self.root)["hookSpecificOutput"]["additionalContext"]
            args = run.call_args.args[0]
            self.assertEqual("--engine" in args, enabled)
            self.assertEqual("NOCI is advisory" in ctx, enabled)
            self.assertIn(args[args.index("--session") + 1], ctx)
            self.assertNotIn(self.event["prompt"], str(args))
