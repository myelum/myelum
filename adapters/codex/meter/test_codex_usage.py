import io
import json
import unittest

from codex_usage import LIMIT, summarize


def event(name, **fields):
    return json.dumps({"type": name, "payload": fields}).encode() + b"\n"


def sample(total, cached, output):
    values = {
        "input_tokens": total,
        "cached_input_tokens": cached,
        "output_tokens": output,
    }
    return event(
        "event_msg",
        type="token_count",
        info={"total_token_usage": values, "last_token_usage": values},
    )


class CodexMeter(unittest.TestCase):
    def test_duplicates_and_model_changes(self):
        data = (
            event("turn_context", model="first")
            + sample(100, 20, 3)
            + sample(100, 20, 3)
            + event("response_item", text="omitted")
            + event("turn_context", model="second")
            + sample(120, 25, 6)
        )
        results = summarize(io.BytesIO(data), "myelum")
        self.assertEqual(results["uncached_input_tokens"], 95)
        self.assertEqual(results["cached_input_tokens"], 25)
        self.assertEqual(results["output_tokens"], 6)
        self.assertEqual(results["models"][1]["input_tokens"], 20)
        self.assertIsNone(results["cost_usd"])
        self.assertNotIn("omitted", json.dumps(results))

    def test_oversize_turn_and_reset(self):
        data = (
            event("turn_context", model="first")
            + sample(100, 20, 3)
            + event("turn_context", model="second", context="a" * LIMIT)
            + sample(30, 5, 1)
        )
        results = summarize(io.BytesIO(data), "myelum")
        self.assertEqual(results["resets"], 1)
        self.assertEqual(results["models"][1]["model"], "unknown")
        self.assertEqual(results["input_tokens"], 130)

    def test_invalid_measurement(self):
        report = summarize(io.BytesIO(sample(2, 8, 1)), "myelum")
        self.assertTrue(report["partial"])
        self.assertIsNone(report["cost_usd"])
