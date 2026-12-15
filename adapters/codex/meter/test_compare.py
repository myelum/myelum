import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from compare import record
from test_codex_usage import event, sample

SCRIPT = Path(__file__).with_name("compare.py")
TURN = event("turn_context", model="demo")
PRIVATE = "private-marker"
A = (
    TURN
    + event("response_item", text=PRIVATE)
    + sample(100, 25, 10, reasoning_output_tokens=4)
)
B = TURN + sample(120, 25, 8, reasoning_output_tokens=1)


class Compare(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.a = root / (PRIVATE + ".jsonl")
        self.b = root / "b.jsonl"
        self.a.write_bytes(A)
        self.b.write_bytes(B)
        self.prices = root / "prices.json"
        rates = {
            "input": 2,
            "cached": 1,
            "output": 10,
            "source": PRIVATE,
            "as_of": "synthetic",
        }
        self.prices.write_text(json.dumps({"models": {"demo": rates}}))

    def invoke(self, prices=None):
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                SCRIPT,
                self.a,
                self.b,
                "--prices",
                prices or self.prices,
            ],
            capture_output=True,
            check=False,
            text=True,
            timeout=10,
        )
        self.assertNotIn(PRIVATE, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result

    @patch("usage.read_meter")
    def test_defers_pricing(self, meter):
        request = record(self.a)
        meter.assert_not_called()
        self.assertEqual(request["max_request_input_tokens"], 100)
        self.assertNotIn("cost_usd", request)

    @unittest.skipUnless(shutil.which("myelum"), "requires myelum on PATH")
    def test_signed_comparison(self):
        self.a.write_bytes(A + sample(100, 25, 10, reasoning_output_tokens=4))
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["a"]["total_tokens"], 110)
        self.assertEqual(report["a"]["uncached_input_tokens"], 75)
        self.assertEqual(report["delta_tokens"], -18)
        self.assertEqual(report["delta_output_tokens"], 2)
        self.assertEqual(report["delta_reasoning_output_tokens"], 3)
        self.assertEqual(report["delta_usd"], -0.00002)

    @unittest.skipUnless(shutil.which("myelum"), "requires myelum on PATH")
    def test_missing_reasoning_and_rates(self):
        self.b.write_bytes(TURN + sample(20, 2, 1))
        self.prices.write_text('{"models":{}}')
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertIsNone(report["b"]["reasoning_output_tokens"])
        self.assertIsNone(report["delta_reasoning_output_tokens"])
        self.assertIsNone(report["delta_usd"])
        self.assertEqual(report["delta_tokens"], 89)

    def test_rejects_unusable_rollouts(self):
        other = event("turn_context", model="other") + sample(150, 30, 20)
        for data in (
            b"",
            TURN + sample(0, 0, 0),
            sample(10, 0, 3),
            event("turn_context", model=PRIVATE + "/bad") + sample(10, 0, 1),
            A + sample(1, 2, 3),
            A + other,
            other,
        ):
            with self.subTest(length=len(data)):
                self.a.write_bytes(data)
                result = self.invoke()
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("Offline comparison failed", result.stderr)

    def test_redacts_paths(self):
        result = self.invoke(self.a.with_suffix(".missing"))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.a.unlink()
        self.assertEqual(self.invoke().returncode, 2)
