import io
import json
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

from codex_usage import scan
from collect_codex import collect, run_id

THREAD = "11111111-2222-4333-8444-555555555555"
OTHER = "00000000-0000-4000-8000-000000000000"
STAMP = "2026-12-16T00:00:00.000Z"


def event(kind, **fields):
    return (
        json.dumps({"timestamp": STAMP, "type": kind, "payload": fields}).encode()
        + b"\n"
    )


def record(thread=THREAD, n=10):
    counters = {
        "input_tokens": n,
        "cached_input_tokens": 2,
        "cache_write_input_tokens": 1,
        "output_tokens": 7,
        "reasoning_output_tokens": 3,
    }
    return event(
        "token_usage_record",
        thread_id=thread,
        model="sample",
        thread_token_usage=counters,
        usage=counters,
    )


class Store:
    def __init__(self):
        self.rows = {"other": {"run": "other", "harness": "pi"}}
        self.writes = 0

    def store_path(self, home):
        return home

    def locked(self, path):
        return nullcontext()

    def load(self, path):
        return SimpleNamespace(rows=self.rows)

    def save(self, snapshot, rows):
        self.writes += 1
        self.rows = rows


class Collector(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.path = self.home / ".codex/sessions" / f"rollout-date-{THREAD}.jsonl"
        self.path.parent.mkdir(parents=True)
        self.meta = event("session_meta", id=THREAD, cwd="private-data")
        self.store = Store()

    def test_selects_own_cumulative_source_once(self):
        legacy = event(
            "event_msg",
            type="token_count",
            info={
                "total_token_usage": {
                    "input_tokens": 300,
                    "cached_input_tokens": 1,
                    "output_tokens": 8,
                }
            },
        )
        self.path.write_bytes(
            self.meta + record(OTHER, 500) + legacy + record() + record()
        )
        self.assertEqual(collect(self.home, self.store, True)["added"], 1)
        self.assertEqual(self.store.writes, 0)
        collect(self.home, self.store, False)
        row = self.store.rows[run_id(THREAD)]
        self.assertEqual(
            row["tokens"], {"input": 7, "cacheRead": 2, "cacheWrite": 1, "output": 7}
        )
        self.assertEqual(row["reasoningOutputTokens"], 3)
        self.assertEqual(row["modelCalls"], 1)
        self.assertNotIn(THREAD, json.dumps(row))
        self.assertNotIn("private-data", json.dumps(row))
        self.assertIsNone(row["engramPacketTokens"])
        self.assertEqual(self.store.rows["other"]["harness"], "pi")
        self.assertEqual(collect(self.home, self.store, False)["unchanged"], 1)
        self.assertEqual(self.store.writes, 1)

    def test_archive_dedup_and_counter_only_update(self):
        self.path.write_bytes(self.meta + record())
        archive = self.home / ".codex/archived_sessions" / self.path.name
        archive.parent.mkdir()
        archive.write_bytes(self.path.read_bytes())
        self.assertEqual(collect(self.home, self.store, False)["codex"], 1)
        counters = (
            self.home
            / ".local/state/myelum/codex-activity-v1"
            / run_id(THREAD).split(":")[1]
        )
        counters.parent.mkdir(parents=True)
        counters.write_text('{"resume":2,"ignored":8,"bad":true}')
        self.assertEqual(collect(self.home, self.store, False)["updated"], 1)
        self.assertEqual(
            self.store.rows[run_id(THREAD)]["engramCommands"], {"resume": 2}
        )
        self.path.write_bytes(self.meta + record() + record(n=20))
        collect(self.home, self.store, False)
        self.assertEqual(self.store.rows[run_id(THREAD)]["tokens"]["input"], 17)
        self.path.write_bytes(self.meta)
        self.assertEqual(collect(self.home, self.store, False)["kept"], 1)

    def test_without_own_usage_never_inherits_a_parent(self):
        u, _ = scan(io.BytesIO(self.meta + record(OTHER)))
        self.assertTrue(u.partial)
        self.path.write_bytes(self.meta)
        self.assertEqual(collect(self.home, self.store, False)["skipped"], 1)
        self.assertEqual(self.store.writes, 0)

    def test_unknown_model_can_count_but_cannot_be_priced(self):
        raw = record().replace(b'"sample"', b'"invalid model"')
        u, _ = scan(io.BytesIO(self.meta + raw))
        self.assertIn("unknown", u.models)
        self.assertFalse(u.partial)
