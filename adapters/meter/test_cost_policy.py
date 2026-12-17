import io
import json
import math
import os
import subprocess
import tempfile
import unittest

import cost_policy as cp


def rid(n: int) -> str:
    return f"{n:064x}"


def arm(cost: int, cached: int = 50, inp: int = 100, ok: bool = True) -> dict:
    return {"cost": cost, "cached": cached, "input": inp, "ok": ok}


def row(
    n: int, a_cost: int, s_cost: int, phase: str = "first", a_arm=None, s_arm=None
) -> dict:
    return {
        "id": rid(n),
        "phase": phase,
        "adaptive": arm(a_cost) if a_arm is None else a_arm,
        "skip": arm(s_cost) if s_arm is None else s_arm,
    }


class TestCostPolicy(unittest.TestCase):
    def test_canonical_valid_ratios_and_stats(self):
        r = cp.decide([row(1, 100, 80), row(2, 100, 200)], "first")
        self.assertEqual(
            (r["action"], r["reason"], r["eligible"]),
            ("adaptive", "no_clear_advantage", 2),
        )
        self.assertAlmostEqual(r["max_saving"], 0.2)
        self.assertAlmostEqual(r["min_saving"], -0.5)
        self.assertAlmostEqual(r["mean"], -0.15)
        self.assertAlmostEqual(
            r["stddev"], math.sqrt((0.2 + 0.15) ** 2 + (-0.5 + 0.15) ** 2)
        )
        self.assertEqual((r["votes"], r["vote_share"]), (1, 0.5))

    def test_quality_veto_and_adaptive_failure(self):
        veto = [
            row(1, 100, 50),
            row(2, 100, 50),
            row(3, 100, 50, s_arm=arm(50, ok=False)),
        ]
        r = cp.decide(veto, "first")
        self.assertEqual(
            (r["action"], r["reason"], r["skip_failures"], r["eligible"]),
            ("adaptive", "skip_quality_failure", 1, 2),
        )
        ok = [
            row(1, 100, 80),
            row(2, 100, 80),
            row(3, 100, 80, a_arm=arm(100, ok=False)),
        ]
        r2 = cp.decide(ok, "first")
        self.assertEqual(
            (r2["action"], r2["adaptive_failures"], r2["eligible"]), ("skip", 1, 2)
        )

    def test_select_brief_skip_does_not_call_generator(self):
        calls = 0

        def gen():
            nonlocal calls
            calls += 1
            return "brief"

        d_skip, out_skip = cp.select_brief(
            [row(1, 100, 80), row(2, 100, 80)], "first", gen
        )
        self.assertEqual((d_skip["action"], out_skip, calls), ("skip", None, 0))
        d_fb, out_fb = cp.select_brief([], "first", gen)
        self.assertEqual(
            (d_fb["action"], d_fb["reason"], out_fb, calls),
            ("adaptive", "insufficient_pairs", "brief", 1),
        )

    def test_no_data_and_invalid_args_fallback(self):
        r0 = cp.decide([], "first")
        self.assertEqual(
            (r0["action"], r0["reason"], r0["eligible"], r0["rows_seen"]),
            ("adaptive", "insufficient_pairs", 0, 0),
        )
        self.assertEqual(
            cp.decide([row(1, 100, 80)], "first")["reason"], "insufficient_pairs"
        )
        self.assertEqual(cp.decide([], "unknown")["reason"], "invalid_phase")
        self.assertEqual(cp.decide({}, "first")["reason"], "invalid_rows")

    def test_exact_boundaries_cache_5pp_and_cost_5pct(self):
        r_ok = cp.decide(
            [
                row(1, 1000, 950, a_arm=arm(1000, 1, 3), s_arm=arm(950, 23, 60)),
                row(2, 1000, 950),
            ],
            "first",
        )
        self.assertEqual(
            (r_ok["action"], r_ok["reason"], r_ok["incomparable"]),
            ("skip", "skip_verified_cheaper", 0),
        )
        r_gap = cp.decide(
            [
                row(1, 1000, 950, a_arm=arm(1000, 1, 3), s_arm=arm(950, 2301, 6000)),
                row(2, 1000, 950),
            ],
            "first",
        )
        self.assertEqual(
            (
                r_gap["action"],
                r_gap["reason"],
                r_gap["incomparable"],
                r_gap["eligible"],
            ),
            ("adaptive", "insufficient_pairs", 1, 1),
        )
        r_cost = cp.decide([row(1, 1000, 951), row(2, 1000, 951)], "first")
        self.assertEqual(
            (r_cost["action"], r_cost["reason"]), ("adaptive", "mean_below_threshold")
        )

    def test_phase_isolation(self):
        rows = [
            row(1, 100, 80, "first"),
            row(2, 100, 80, "first"),
            row(3, 100, 50, "followup", s_arm=arm(50, ok=False)),
        ]
        r1, r2 = cp.decide(rows, "first"), cp.decide(rows, "followup")
        self.assertEqual(
            (r1["action"], r1["other_phase"], r1["skip_failures"]), ("skip", 1, 0)
        )
        self.assertEqual(
            (r2["action"], r2["reason"], r2["other_phase"], r2["skip_failures"]),
            ("adaptive", "skip_quality_failure", 2, 1),
        )

    def test_malformed_duplicates_and_conflicts(self):
        bad = [
            "x",
            {**row(1, 100, 80), "id": "A" * 64},
            {**row(1, 100, 80), "id": "0" * 63},
            row(2, True, 80),
            row(3, 0, 80),
            row(4, 100, 80, a_arm=arm(100, 101, 100)),
            {**row(5, 100, 80), "x": 1},
        ]
        rows = bad + [
            row(10, 100, 80),
            row(10, 100, 80),
            row(11, 100, 80),
            row(12, 100, 80),
            row(12, 100, 70),
            row(12, 100, 60, s_arm=arm(60, ok=False)),
        ]
        r = cp.decide(rows, "first")
        self.assertEqual(
            (
                r["action"],
                r["reason"],
                r["eligible"],
                r["rejected"],
                r["duplicates"],
                r["conflicts"],
                r["skip_failures"],
            ),
            ("adaptive", "invalid_history", 0, 7, 1, 1, 0),
        )
        r_rej = cp.decide(["x", row(10, 100, 80), row(11, 100, 80)], "first")
        self.assertEqual(
            (r_rej["action"], r_rej["reason"], r_rej["eligible"], r_rej["rejected"]),
            ("adaptive", "invalid_history", 0, 1),
        )
        r_cfl = cp.decide(
            [row(10, 100, 80), row(11, 100, 80), row(12, 100, 80), row(12, 100, 70)],
            "first",
        )
        self.assertEqual(
            (r_cfl["action"], r_cfl["reason"], r_cfl["eligible"], r_cfl["conflicts"]),
            ("adaptive", "invalid_history", 0, 1),
        )

    def test_overlarge_cost_rejected(self):
        big = getattr(cp, "MAX_COST", getattr(cp, "MAX_INT", 10**24)) + 1
        r = cp.decide([row(1, big, 80), row(2, 100, 80)], "first")
        self.assertEqual(
            (r["action"], r["reason"], r["eligible"], r["rejected"]),
            ("adaptive", "invalid_history", 0, 1),
        )

    def test_identical_duplicate_alone_allows_skip(self):
        r = cp.decide([row(10, 100, 80), row(10, 100, 80), row(11, 100, 80)], "first")
        self.assertEqual(
            (
                r["action"],
                r["reason"],
                r["eligible"],
                r["rejected"],
                r["duplicates"],
                r["conflicts"],
            ),
            ("skip", "skip_verified_cheaper", 2, 0, 1, 0),
        )

    def test_votes_threshold(self):
        r_pass = cp.decide(
            [row(1, 100, 80), row(2, 100, 80), row(3, 100, 100)], "first"
        )
        self.assertEqual(
            (r_pass["action"], r_pass["votes"], r_pass["eligible"]), ("skip", 2, 3)
        )
        r_fail = cp.decide([row(1, 100, 50), row(2, 100, 100)], "first")
        self.assertEqual(
            (r_fail["action"], r_fail["reason"], r_fail["votes"]),
            ("adaptive", "votes_below_threshold", 1),
        )

    def test_cli_valid_invalid_and_duplicate_keys(self):
        out = io.StringIO()
        rc = cp.main(
            io.BytesIO(
                json.dumps(
                    {"rows": [row(1, 100, 80), row(2, 100, 80)], "phase": "first"}
                ).encode()
            ),
            out,
        )
        self.assertEqual((rc, json.loads(out.getvalue())["action"]), (0, "skip"))
        nested_dup = (
            b'{"phase":"first","rows":[{"id":"'
            + rid(1).encode()
            + b'","phase":"first","adaptive":{"cost":10,"cost":10,"cached":0,"input":10,"ok":true},"skip":{"cost":9,"cached":0,"input":10,"ok":true}}]}'
        )
        for raw in (
            b"",
            b"{",
            b'{"phase":"first","phase":"first","rows":[]}',
            nested_dup,
            b'{"phase":"first","rows":NaN}',
            b'{"phase":"first","rows":[],"x":1}',
            b'{"phase":"bad","rows":[]}',
            b" " * (cp.MAX_STDIN_BYTES + 1),
        ):
            buf = io.StringIO()
            self.assertEqual(cp.main(io.BytesIO(raw), buf), 1)
            res = json.loads(buf.getvalue())
            self.assertEqual(
                (res["action"], res["reason"]), ("adaptive", "invalid_input")
            )


class TestFeedbackCLI(unittest.TestCase):
    def _pair(self, proj, fold, b_cached=50, reas=5):
        def row_fn(arm, t, act, c, o, r):
            rec = {
                "host": "h1",
                "project": proj,
                "arm": arm,
                "fold": fold,
                "turn": t,
                "action": act,
                "calls": 1,
                "input": 100,
                "cached": c,
                "output": o,
                "packet": 1 if act == "adaptive" else 0,
                "quality": True,
            }
            if r is not None:
                rec["reasoning"] = r
            return rec

        return [row_fn(a, 0, "warmup", 50, 10, 0) for a in ("A", "B")] + [
            row_fn(
                a,
                t,
                "skip" if a == "B" else "adaptive",
                b_cached if a == "B" else 50,
                20 if a == "B" else 50,
                reas,
            )
            for a in ("A", "B")
            for t in (1, 2)
        ]

    def _run(self, mode, rows, rp):
        fb = os.path.join(os.path.dirname(os.path.abspath(__file__)), "feedback.py")
        payload = rows if isinstance(rows, str) else json.dumps(rows)
        return subprocess.run(
            ["python3", fb, mode, "--rates", rp],
            input=payload,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_train_and_eval_cli(self):
        with tempfile.TemporaryDirectory() as td:
            rp = os.path.join(td, "rates.json")
            with open(rp, "w", encoding="utf-8") as f:
                json.dump({"h1": [2, 1, 4]}, f)
            tr = self._pair("p1", "train") + self._pair("p2", "train", reas=None)
            ok = self._run("train", tr, rp)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            out = json.loads(ok.stdout)
            self.assertEqual(
                (
                    len(out),
                    cp.decide(out, "first")["action"],
                    cp.decide(out, "followup")["action"],
                ),
                (4, "skip", "skip"),
            )
            dup = self._run("train", tr + [tr[0]], rp)
            self.assertEqual((dup.returncode, "duplicate row" in dup.stderr), (1, True))
            ev_rows = self._pair("p1", "eval", b_cached=50, reas=5) + self._pair(
                "p2", "eval", b_cached=0, reas=None
            )
            res = self._run("eval", ev_rows, rp)
            self.assertEqual(res.returncode, 0, res.stderr)
            ev = json.loads(res.stdout)
            self.assertEqual(
                (
                    ev["fold"],
                    ev["all"]["pair_count"],
                    ev["all"]["matched_count"],
                    ev["matched"]["pair_count"],
                ),
                ("eval", 2, 1, 1),
            )
            self.assertEqual(
                (
                    [p["matched"] for p in ev["pairs"]],
                    ev["per_host"]["h1"]["matched"]["pair_count"],
                ),
                ([True, False], 1),
            )
            self.assertEqual(
                (
                    ev["all"]["A"]["reasoning"],
                    ev["all"]["change_b_vs_a"]["delta"]["reasoning"],
                ),
                (None, None),
            )
            self.assertEqual(
                (ev["matched"]["A"]["reasoning"], ev["matched"]["B"]["reasoning"]),
                (10, 10),
            )
            ev_dup = self._run("eval", ev_rows + [ev_rows[0]], rp)
            self.assertEqual(
                (ev_dup.returncode, "duplicate row" in ev_dup.stderr), (1, True)
            )

    def test_feedback_rejects_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as td:
            rp = os.path.join(td, "rates.json")
            with open(rp, "w", encoding="utf-8") as f:
                json.dump({"h1": [2, 1, 4]}, f)
            tr = self._pair("p1", "train") + self._pair("p2", "train", reas=None)
            bad_skip = [
                {**r, "packet": 1}
                if (r["project"] == "p1" and r["arm"] == "B" and r["turn"] == 1)
                else r
                for r in tr
            ]
            self.assertEqual(self._run("train", bad_skip, rp).returncode, 1)
            dup_key = json.dumps(tr).replace('"calls": 1', '"calls": 1, "calls": 1', 1)
            self.assertEqual(self._run("train", dup_key, rp).returncode, 1)
            self.assertEqual(self._run("train", tr[:-1], rp).returncode, 1)

    def test_train_noop_and_failure_filtering(self):
        with tempfile.TemporaryDirectory() as td:
            rp = os.path.join(td, "rates.json")
            with open(rp, "w", encoding="utf-8") as f:
                json.dump({"h1": [2, 1, 4]}, f)

            def train_summary(rows):
                res = self._run("train", rows, rp)
                self.assertEqual(res.returncode, 0, res.stderr)
                return [
                    (r["phase"], r["adaptive"]["ok"], r["skip"]["ok"])
                    for r in json.loads(res.stdout)
                ]

            noop_first = [
                {**r, "packet": 0} if (r["arm"] == "A" and r["turn"] == 1) else r
                for r in self._pair("p1", "train")
            ]
            self.assertEqual(train_summary(noop_first), [("followup", True, True)])

            noop_followup = [
                {**r, "packet": 0} if (r["arm"] == "A" and r["turn"] == 2) else r
                for r in self._pair("p2", "train")
            ]
            self.assertEqual(train_summary(noop_followup), [("first", True, True)])

            skip_fail_first = [
                {**r, "packet": 0}
                if (r["arm"] == "A" and r["turn"] == 1)
                else (
                    {**r, "quality": False}
                    if (r["arm"] == "B" and r["turn"] == 1)
                    else r
                )
                for r in self._pair("p3", "train")
            ]
            self.assertEqual(train_summary(skip_fail_first), [("first", True, False)])

            skip_fail_followup = [
                {**r, "packet": 0}
                if (r["arm"] == "A" and r["turn"] == 2)
                else (
                    {**r, "quality": False}
                    if (r["arm"] == "B" and r["turn"] == 2)
                    else r
                )
                for r in self._pair("p4", "train")
            ]
            self.assertEqual(
                train_summary(skip_fail_followup),
                [("first", True, True), ("followup", True, False)],
            )

            adaptive_fail_first = [
                {**r, "quality": False} if (r["arm"] == "A" and r["turn"] == 1) else r
                for r in self._pair("p5", "train")
            ]
            self.assertEqual(
                train_summary(adaptive_fail_first), [("first", False, True)]
            )


if __name__ == "__main__":
    unittest.main()
