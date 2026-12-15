import io
import json
import unittest
from unittest.mock import patch

from codex_usage import LIMIT, summarize


def event(name, **fields):
    return json.dumps({"type": name, "payload": fields}).encode() + b"\n"


def sample(total, cached, output, **extra):
    values = {
        "input_tokens": total,
        "cached_input_tokens": cached,
        "output_tokens": output,
        **extra,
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
        self.assertIsNone(results["reasoning_output_tokens"])
        self.assertIsNone(results["non_reasoning_output_tokens"])
        self.assertEqual(results["models"][1]["input_tokens"], 20)
        self.assertIsNone(results["cost_usd"])
        self.assertNotIn("omitted", json.dumps(results))

    def test_reasoning_is_counted_once_across_models_and_resets(self):
        data = (
            event("turn_context", model="first")
            + sample(100, 20, 3, reasoning_output_tokens=2)
            + sample(100, 20, 3)
            + event("turn_context", model="second")
            + sample(100, 20, 3, reasoning_output_tokens=2)
            + sample(120, 25, 6, reasoning_output_tokens=3)
            + sample(30, 5, 2, reasoning_output_tokens=1)
        )
        report = summarize(io.BytesIO(data), "missing-meter")
        self.assertEqual(report["resets"], 1)
        self.assertEqual(report["output_tokens"], 8)
        self.assertEqual(report["reasoning_output_tokens"], 4)
        self.assertEqual(report["non_reasoning_output_tokens"], 4)
        self.assertEqual(report["models"][0]["non_reasoning_output_tokens"], 1)
        self.assertEqual(report["models"][1]["reasoning_output_tokens"], 2)

    def test_gap_cannot_be_charged_to_a_new_model(self):
        data = (
            sample(100, 20, 3)
            + event("turn_context", model="second")
            + sample(120, 25, 6, reasoning_output_tokens=3)
            + event("turn_context", model="third")
            + sample(130, 25, 7, reasoning_output_tokens=3)
        )
        report = summarize(io.BytesIO(data), "missing-meter")
        self.assertIsNone(report["reasoning_output_tokens"])
        self.assertIsNone(report["models"][1]["reasoning_output_tokens"])
        self.assertEqual(report["models"][2]["reasoning_output_tokens"], 0)

    def test_invalid_reasoning_never_resets_usage(self):
        for n in (True, -1, 0.5, 1, 6, 8):
            data = sample(100, 20, 3, reasoning_output_tokens=2) + sample(
                120, 25, 6, reasoning_output_tokens=n
            )
            report = summarize(io.BytesIO(data), "missing-meter")
            self.assertEqual(report["resets"], 0)
            self.assertEqual(report["output_tokens"], 6)
            self.assertIsNone(report["reasoning_output_tokens"])

    @patch("usage.read_meter", return_value=(0.5, None))
    def test_subset_does_not_change_price_request(self, meter):
        data = event("turn_context", model="first") + sample(
            100, 20, 3, reasoning_output_tokens=2
        )
        report = summarize(io.BytesIO(data), "myelum")
        self.assertEqual(report["cost_usd"], 0.5)
        request = meter.call_args.args[2]
        self.assertEqual(request["output_tokens"], 3)
        self.assertNotIn("reasoning_output_tokens", request)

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
