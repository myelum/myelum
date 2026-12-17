import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


def make_rows():
    return [
        {
            "host": "h",
            "project": "p",
            "fold": "train",
            "turn": turn,
            "arm": arm,
            "action": "adaptive" if arm == "A" else "skip",
            "packet": 5 if arm == "A" else 0,
            "quality": True,
            "calls": 1,
            "input": 100,
            "cached": 50,
            "output": 5,
            "features": {"files": 2, "targets": 3, "verified": 1},
        }
        for turn in (1, 2)
        for arm in ("A", "B")
    ]


class TestContextImport(unittest.TestCase):
    def _run_cli(self, rows):
        target = Path(__file__).resolve().with_name("feedback.py")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            link = tmp_dir / "feedback.py"
            link.symlink_to(target)
            (tmp_dir / "cost_policy.py").write_text(
                'raise RuntimeError("dummy cost_policy")\n', encoding="utf-8"
            )
            rates = tmp_dir / "rates.json"
            rates.write_text('{"h":[3,0.2,15]}', encoding="utf-8")
            return subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(link),
                    "train",
                    "--contextual",
                    "--no-warmup",
                    "--rates",
                    str(rates),
                ],
                input=json.dumps(rows),
                text=True,
                capture_output=True,
                check=False,
            )

    def test_train_contextual_ignores_dummy_cost_policy(self):
        proc = self._run_cli(make_rows())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        output = json.loads(proc.stdout)
        self.assertIsInstance(output, list)
        self.assertEqual(len(output), 2)

    def test_rejects_cache_write_fields(self):
        for patch in (
            {"cache_write_tokens": 1},
            {"usage": {"cache_write_input_tokens": 1}},
        ):
            with self.subTest(patch=patch):
                rows = make_rows()
                rows[0].update(patch)
                proc = self._run_cli(rows)
                self.assertNotEqual(proc.returncode, 0)
                self.assertNotIn("dummy cost_policy", proc.stderr)


if __name__ == "__main__":
    unittest.main()
