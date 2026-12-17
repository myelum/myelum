import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().with_name("session_feedback.py")
FEAT = {"files": 2, "targets": 2, "verified": 2}
RATES = {"h": [3, 0.2, 15]}
SPECS = {
    "adaptive": [(100, 50, 20, 9), (120, 60, 10, 5), (110, 55, 10, 4)],
    "skip": [(90, 45, 15, 0), (110, 55, 10, 5), (100, 50, 10, 4)],
}


def make_session(fold="train-1", project="p", turns=3, reverse=False):
    rows = []
    for arm in ("A", "B"):
        skip_first = (arm == "A") if reverse else (arm == "B")
        seq = SPECS["skip" if skip_first else "adaptive"]
        for t in range(1, turns + 1):
            inp, cached, out, pkt = seq[min(t - 1, len(seq) - 1)]
            is_skip = skip_first and t == 1
            rows.append(
                {
                    "host": "h",
                    "project": project,
                    "fold": fold,
                    "turns": turns,
                    "arm": arm,
                    "turn": t,
                    "action": "skip" if is_skip else "adaptive",
                    "calls": 1,
                    "input": inp,
                    "cached": cached,
                    "output": out,
                    "packet": 0 if is_skip else pkt,
                    "quality": True,
                    "features": dict(FEAT),
                }
            )
    return rows


class SessionFeedbackCLITest(unittest.TestCase):
    def run_cli(self, mode, fold, payload, rates=None):
        with tempfile.TemporaryDirectory() as td:
            rates_path = Path(td) / "rates.json"
            rates_path.write_text(
                json.dumps(RATES if rates is None else rates), encoding="utf-8"
            )
            return subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(CLI),
                    mode,
                    "--rates",
                    str(rates_path),
                    "--fold",
                    fold,
                ],
                input=json.dumps(payload),
                text=True,
                capture_output=True,
                check=False,
            )

    def test_valid_train_history_and_picodollar_pricing(self):
        res = self.run_cli("train", "train-1", make_session())
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(len(data), 1)
        row = data[0]
        self.assertEqual(set(row), {"id", "features", "adaptive", "skip"})
        self.assertRegex(row["id"], r"^[0-9a-f]{64}$")
        self.assertEqual(row["features"], FEAT)
        self.assertEqual((len(row["adaptive"]), len(row["skip"])), (3, 3))
        for seq in (row["adaptive"], row["skip"]):
            for turn in seq:
                self.assertEqual(set(turn), {"cost", "input", "cached", "ok", "packet"})
                self.assertIs(type(turn["cost"]), int)
                self.assertIs(type(turn["ok"]), bool)
        self.assertEqual(
            row["adaptive"][0],
            {"cost": 460_000_000, "input": 100, "cached": 50, "ok": True, "packet": 9},
        )
        self.assertEqual(row["adaptive"][1]["cost"], 342_000_000)
        self.assertEqual(
            row["skip"][0],
            {"cost": 369_000_000, "input": 90, "cached": 45, "ok": True, "packet": 0},
        )
        self.assertEqual(row["skip"][2]["cost"], 310_000_000)

    def test_invalid_inputs_rejected(self):
        base = make_session()
        cases = {
            "duplicate": base + [dict(base[0])],
            "missing_turn": [
                r for r in base if not (r["arm"] == "A" and r["turn"] == 2)
            ],
            "trailing_truncation_both": [r for r in base if r["turn"] != 3],
            "trailing_truncation_one": [
                r for r in base if not (r["arm"] == "B" and r["turn"] == 3)
            ],
            "mismatched_features": [
                {**r, "features": {**FEAT, "files": 3}}
                if (r["arm"] == "B" and r["turn"] == 1)
                else r
                for r in base
            ],
            "followup_skip_B": [
                {**r, "action": "skip", "packet": 0}
                if (r["arm"] == "B" and r["turn"] == 2)
                else r
                for r in base
            ],
            "followup_skip_A": [
                {**r, "action": "skip", "packet": 0}
                if (r["arm"] == "A" and r["turn"] == 2)
                else r
                for r in base
            ],
            "cache_write_row": [
                {**base[0], "cache_write": 10, "cache_writes": 10, "cache_creation": 10}
            ]
            + base[1:],
            "bool_input": [{**base[0], "input": True, "cached": 0}] + base[1:],
            "bool_cached": [{**base[0], "cached": False}] + base[1:],
            "nonint_output": [{**base[0], "output": 20.5}] + base[1:],
            "nonbool_quality": [{**base[0], "quality": 1}] + base[1:],
            "legacy_no_turns": [
                {k: v for k, v in r.items() if k != "turns"} for r in base
            ],
            "single_turn_legacy": make_session(turns=1),
            "mixed_folds": make_session(fold="train-1", project="p1")
            + make_session(fold="eval-1", project="p2"),
        }
        for name, payload in cases.items():
            with self.subTest(name=name):
                self.assertNotEqual(
                    self.run_cli("train", "train-1", payload).returncode, 0, name
                )
        self.assertNotEqual(
            self.run_cli(
                "train", "train-1", base, rates={"h": [3, 0.2, 15, 3.75]}
            ).returncode,
            0,
        )

    def test_optional_warmups_excluded(self):
        rows = make_session()
        warmups = [
            {
                **r,
                "turn": 0,
                "action": "warmup",
                "input": 80,
                "cached": 0,
                "output": 10,
                "packet": 0,
            }
            for r in rows
            if r["turn"] == 1
        ]
        res = self.run_cli("train", "train-1", warmups + rows)
        self.assertEqual(res.returncode, 0, res.stderr)
        row = json.loads(res.stdout)[0]
        self.assertEqual((len(row["adaptive"]), len(row["skip"])), (3, 3))
        self.assertEqual(row["adaptive"][0]["cost"], 460_000_000)

    def test_quality_failure_recorded(self):
        rows = [
            {**r, "quality": False} if (r["arm"] == "B" and r["turn"] == 2) else r
            for r in make_session()
        ]
        res = self.run_cli("train", "train-1", rows)
        self.assertEqual(res.returncode, 0, res.stderr)
        row = json.loads(res.stdout)[0]
        self.assertIs(row["skip"][1]["ok"], False)
        self.assertTrue(all(t["ok"] is True for t in row["adaptive"]))

    def test_eval_reversed_roles_valid_json(self):
        res = self.run_cli("eval", "eval-1", make_session(fold="eval-1", reverse=True))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIsInstance(json.loads(res.stdout), dict)

    def test_eval_matched_rejects_bad_quality_and_over_gap(self):
        bad_q = [
            {**r, "quality": False} if (r["arm"] == "B" and r["turn"] == 2) else r
            for r in make_session(fold="eval-1", project="bad-q")
        ]
        over_gap = [
            {**r, "cached": 0} if r["arm"] == "A" else r
            for r in make_session(fold="eval-1", project="over-gap")
        ]
        res = self.run_cli("eval", "eval-1", bad_q + over_gap)
        self.assertEqual(res.returncode, 0, res.stderr)
        out = json.loads(res.stdout)
        by_proj = {p["project"]: p for p in out["pairs"]}
        self.assertIs(by_proj["bad-q"]["cache_matched"], True)
        self.assertIs(by_proj["bad-q"]["matched"], False)
        self.assertIs(by_proj["over-gap"]["cache_matched"], False)
        self.assertIs(by_proj["over-gap"]["matched"], False)
        self.assertEqual(out["totals"]["all"]["pairs"], 2)
        self.assertEqual(out["totals"]["matched"]["pairs"], 0)
        self.assertIs(out["totals"]["matched"]["pooled_cache_matched"], False)


if __name__ == "__main__":
    unittest.main()
