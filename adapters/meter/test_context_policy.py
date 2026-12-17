import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

import cost_policy as cp


def feat(fi, ta, ve) -> dict:
    return {"files": fi, "targets": ta, "verified": ve}


F_LN, F_LN2, F_LP, F_LF, F_BN = (
    feat(1, 1, 0),
    feat(1, 2, 0),
    feat(1, 2, 1),
    feat(1, 1, 1),
    feat(2, 3, 0),
)


def arm(cost: int, cached: int = 50, inp: int = 100, ok: bool = True) -> dict:
    return {"cost": cost, "cached": cached, "input": inp, "ok": ok}


def row(
    n: int, a: int, s: int, phase: str = "first", a_arm=None, s_arm=None, features=None
) -> dict:
    rec = {
        "id": f"{n:064x}",
        "phase": phase,
        "adaptive": arm(a) if a_arm is None else a_arm,
        "skip": arm(s) if s_arm is None else s_arm,
    }
    if features is not None:
        rec["features"] = features
    return rec


class TestContextPolicy(unittest.TestCase):
    def test_validate_and_bucket(self):
        valid = [
            (F_LN, ("local", "none")),
            (F_LN2, ("local", "none")),
            (F_LP, ("local", "partial")),
            (feat(1, 2, 2), ("local", "full")),
            (feat(2, 2, 0), ("paired", "none")),
            (feat(1, 3, 0), ("broad", "none")),
            (F_BN, ("broad", "none")),
            (feat(10000, 10000, 5000), ("broad", "partial")),
            (feat(10000, 10000, 10000), ("broad", "full")),
        ]
        for x, expected in valid:
            self.assertTrue(cp.validate_features(x))
            self.assertEqual(cp.bucket(x), expected)
        invalid = [
            None,
            [],
            {},
            {"files": 1, "targets": 1},
            {**F_LN, "x": 1},
            feat(True, 1, 0),
            feat(1, True, 0),
            feat(1, 1, False),
            feat(1.0, 1, 0),
            feat(0, 1, 0),
            feat(1, 10001, 0),
            feat(1, 1, -1),
            feat(2, 1, 0),
            feat(1, 1, 2),
        ]
        for x in invalid:
            self.assertFalse(cp.validate_features(x))
            with self.assertRaises(ValueError):
                cp.bucket(x)

    def test_branch_isolation_and_determinism(self):
        rows = [
            row(1, 100, 50, features=F_LN),
            row(2, 100, 50, features=F_LN2),
            row(3, 100, 200, features=F_BN),
            row(4, 100, 200, features=F_BN),
            row(5, 100, 200, features=F_LF),
            row(6, 100, 200, features=F_LF),
        ]
        r_ln = cp.decide_context(rows, "first", F_LN)
        self.assertEqual(
            (r_ln["action"], r_ln["complexity"], r_ln["coverage"], r_ln["eligible"]),
            ("skip", "local", "none", 2),
        )
        self.assertEqual(r_ln, cp.decide_context(list(reversed(rows)), "first", F_LN2))
        for phase, f, exp in [
            ("first", F_BN, ("adaptive", "broad", "none", 2)),
            ("first", F_LF, ("adaptive", "local", "full", 2)),
            ("first", F_LP, ("adaptive", "local", "partial", 0)),
            ("followup", F_LN, ("adaptive", "local", "none", 0)),
        ]:
            r = cp.decide_context(rows, phase, f)
            self.assertEqual(
                (r["action"], r["complexity"], r["coverage"], r["eligible"]), exp
            )

    def test_cache_threshold_and_quality_veto(self):
        low_cache = [
            row(i, 100, 50, s_arm=arm(50, 0, 100), features=F_LN) for i in (1, 2)
        ]
        self.assertEqual(
            cp.decide_context(low_cache, "first", F_LN)["action"], "adaptive"
        )
        good = [row(1, 100, 50, features=F_LN), row(2, 100, 50, features=F_LN)]
        veto_same = row(3, 100, 50, s_arm=arm(50, ok=False), features=F_LN)
        veto_other = row(4, 100, 50, s_arm=arm(50, ok=False), features=F_BN)
        self.assertEqual(
            cp.decide_context(good + [veto_same], "first", F_LN)["action"], "adaptive"
        )
        self.assertEqual(
            cp.decide_context(good + [veto_other], "first", F_LN)["action"], "skip"
        )

    def test_dedup_clashes_and_insufficient_evidence(self):
        r1, r2 = row(1, 100, 50, features=F_LN), row(2, 100, 50, features=F_LN)
        self.assertEqual(
            (
                cp.decide_context([], "first", F_LN)["action"],
                cp.decide_context([], "first", F_LN)["eligible"],
            ),
            ("adaptive", 0),
        )
        for sample in ([r1], [r1, r1]):
            d = cp.decide_context(sample, "first", F_LN)
            self.assertEqual((d["action"], d["eligible"]), ("adaptive", 1))
        for alt in (F_BN, F_LN2):
            dc = cp.decide_context(
                [r1, row(1, 100, 50, features=alt), r2], "first", F_LN
            )
            self.assertEqual(dc["action"], "adaptive")
            self.assertLess(dc["eligible"], 2)

    def test_malformed_and_legacy_exclusion(self):
        leg = [row(1, 100, 50), row(2, 100, 50)]
        ctx = [row(3, 100, 50, features=F_LN), row(4, 100, 50, features=F_LN)]
        self.assertEqual(cp.decide(leg, "first")["action"], "skip")
        dl = cp.decide_context(leg, "first", F_LN)
        self.assertEqual((dl["action"], dl["eligible"]), ("adaptive", 0))
        dm = cp.decide_context(leg + ctx, "first", F_LN)
        self.assertEqual((dm["action"], dm["eligible"]), ("skip", 2))
        bad_rows = [
            row(5, 100, 50, features=feat(True, 1, 0)),
            row(5, 100, 50, features={**F_LN, "k": 1}),
            row(5, 100, 50, features=feat(2, 1, 0)),
            {**row(5, 100, 50), "features": None},
            {**row(5, 100, 50, features=F_LN), "extra": 1},
            row(5, 100, 50, a_arm=arm(True), features=F_LN),
        ]
        for br in bad_rows:
            self.assertEqual(
                cp.decide_context(ctx + [br], "first", F_LN)["action"], "adaptive"
            )
        for phase, bf in [
            ("first", feat(True, 1, 0)),
            ("first", feat(1, 1, 2)),
            ("first", None),
            ("bad", F_LN),
        ]:
            self.assertEqual(cp.decide_context(ctx, phase, bf)["action"], "adaptive")

    def test_select_context_and_legacy_select_brief(self):
        ctx = [row(1, 100, 50, features=F_LN), row(2, 100, 50, features=F_LN)]
        calls = []
        d1, p1 = cp.select_context(ctx, "first", F_LN, lambda: calls.append(1) or "pkt")
        self.assertEqual(
            (d1["action"], d1["complexity"], d1["coverage"], p1, calls),
            ("skip", "local", "none", None, []),
        )
        d2, p2 = cp.select_context(ctx, "first", F_BN, lambda: calls.append(1) or "pkt")
        self.assertEqual(
            (d2["action"], d2["complexity"], d2["coverage"], p2, calls),
            ("adaptive", "broad", "none", "pkt", [1]),
        )
        calls.clear()
        dl, pl = cp.select_brief(
            [row(1, 100, 50), row(2, 100, 50)],
            "first",
            lambda: calls.append(1) or "pkt",
        )
        self.assertEqual((dl["action"], pl, calls), ("skip", None, []))

    def test_contextual_and_legacy_cli(self):
        ctx = [row(1, 100, 50, features=F_LN), row(2, 100, 50, features=F_LN)]
        leg = [row(1, 100, 50), row(2, 100, 50)]

        def call(obj):
            buf = io.StringIO()
            rc = cp.main(io.BytesIO(json.dumps(obj).encode()), buf)
            return rc, json.loads(buf.getvalue())

        rc, res = call({"phase": "first", "rows": ctx, "features": F_LN})
        self.assertEqual(
            (rc, res["action"], res["complexity"], res["coverage"]),
            (0, "skip", "local", "none"),
        )
        rc_l, res_l = call({"phase": "first", "rows": leg})
        self.assertEqual(
            (rc_l, res_l["action"], "complexity" in res_l, "coverage" in res_l),
            (0, "skip", False, False),
        )
        for bad, expected in [
            (
                {"phase": "first", "rows": ctx, "features": feat(True, 1, 0)},
                (0, "adaptive", "invalid_features"),
            ),
            (
                {"phase": "first", "rows": ctx, "features": None},
                (0, "adaptive", "invalid_features"),
            ),
            (
                {"phase": "first", "rows": ctx, "features": F_LN, "x": 1},
                (1, "adaptive", "invalid_input"),
            ),
            (
                {
                    "phase": "first",
                    "rows": ctx + [row(5, 100, 50, features=feat(2, 1, 0))],
                    "features": F_LN,
                },
                (0, "adaptive", "invalid_history"),
            ),
        ]:
            rc_b, res_b = call(bad)
            self.assertEqual((rc_b, res_b["action"], res_b["reason"]), expected)


class TestContextualFeedbackCLI(unittest.TestCase):
    def _pair(self, proj, fold, reas=5, feats=None):
        def rec(a, t, act, c, o, r, f):
            d = {
                "host": "h1",
                "project": proj,
                "arm": a,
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
                d["reasoning"] = r
            if f is not None:
                d["features"] = f
            return d

        return [rec(a, 0, "warmup", 50, 10, 0, None) for a in ("A", "B")] + [
            rec(
                a,
                t,
                "skip" if a == "B" else "adaptive",
                50,
                20 if a == "B" else 50,
                reas,
                None if feats is None else feats[t - 1],
            )
            for t in (1, 2)
            for a in ("A", "B")
        ]

    def _run(self, mode, rows, rp, contextual=False):
        fb = os.path.join(os.path.dirname(os.path.abspath(__file__)), "feedback.py")
        cmd = [sys.executable, fb, mode, "--rates", rp] + (
            ["--contextual"] if contextual else []
        )
        return subprocess.run(
            cmd, input=json.dumps(rows), text=True, capture_output=True, check=False
        )

    def test_contextual_train_eval_and_legacy(self):
        with tempfile.TemporaryDirectory() as td:
            rp = os.path.join(td, "rates.json")
            with open(rp, "w", encoding="utf-8") as f:
                json.dump({"h1": [2, 1, 4]}, f)
            tr = self._pair("p1", "train", feats=(F_LN, F_BN)) + self._pair(
                "p2", "train", reas=None, feats=(F_LN, F_BN)
            )
            ev = self._pair("p1", "eval", feats=(F_LN, F_BN)) + self._pair(
                "p2", "eval", feats=(F_LN, F_BN)
            )
            ok = self._run("train", tr, rp, True)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            out = json.loads(ok.stdout)
            self.assertEqual(
                (
                    len(out),
                    cp.decide_context(out, "first", F_LN)["action"],
                    cp.decide_context(out, "first", F_BN)["action"],
                    cp.decide_context(out, "followup", F_BN)["action"],
                ),
                (4, "skip", "adaptive", "skip"),
            )
            self.assertTrue(all(cp.validate_features(r.get("features")) for r in out))
            ev_ok = self._run("eval", ev, rp, True)
            self.assertEqual(ev_ok.returncode, 0, ev_ok.stderr)
            self.assertIsInstance(json.loads(ev_ok.stdout), dict)
            self.assertNotEqual(self._run("eval", tr + ev, rp, True).returncode, 0)
            self.assertEqual(
                self._run(
                    "train", [{**tr[0], "features": F_LN}] + tr[1:], rp, True
                ).returncode,
                0,
            )
            self.assertEqual(
                self._run(
                    "eval", [{**ev[0], "features": F_LN}] + ev[1:], rp, True
                ).returncode,
                0,
            )
            for mutate in [
                lambda xs: xs[:3] + [{**xs[3], "features": F_BN}] + xs[4:],
                lambda xs: (
                    xs[:2]
                    + [
                        {**xs[2], "features": feat(1, 1, -1)},
                        {**xs[3], "features": feat(1, 1, -1)},
                    ]
                    + xs[4:]
                ),
                lambda xs: (
                    xs[:2]
                    + [{k: v for k, v in xs[2].items() if k != "features"}]
                    + xs[3:]
                ),
                lambda xs: (
                    xs[:2]
                    + [
                        {**xs[2], "features": feat(True, 1, 0)},
                        {**xs[3], "features": feat(True, 1, 0)},
                    ]
                    + xs[4:]
                ),
            ]:
                self.assertNotEqual(
                    self._run("train", mutate(tr), rp, True).returncode, 0
                )
                self.assertNotEqual(
                    self._run("eval", mutate(ev), rp, True).returncode, 0
                )
            tr_l = self._pair("p1", "train") + self._pair("p2", "train", reas=None)
            ev_l = self._pair("p1", "eval") + self._pair("p2", "eval")
            ok_l = self._run("train", tr_l, rp)
            self.assertEqual(ok_l.returncode, 0, ok_l.stderr)
            out_l = json.loads(ok_l.stdout)
            self.assertEqual(
                (
                    len(out_l),
                    all("features" not in r for r in out_l),
                    cp.decide(out_l, "first")["action"],
                ),
                (4, True, "skip"),
            )
            ev_l_ok = self._run("eval", ev_l, rp)
            self.assertEqual(ev_l_ok.returncode, 0, ev_l_ok.stderr)
            self.assertIsInstance(json.loads(ev_l_ok.stdout), dict)
            self.assertNotEqual(self._run("eval", tr_l + ev_l, rp).returncode, 0)


if __name__ == "__main__":
    unittest.main()
