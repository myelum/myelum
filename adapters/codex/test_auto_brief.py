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
