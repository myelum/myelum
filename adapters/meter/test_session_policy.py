import unittest

import session_policy as sp

F = {"files": 2, "targets": 2, "verified": 2}
ALT_COV = {"files": 2, "targets": 2, "verified": 0}
MAX64 = (1 << 63) - 1


def turn(cost, inp=100, cached=0, ok=True, packet=100):
    return {"cost": cost, "input": inp, "cached": cached, "ok": ok, "packet": packet}


def row(idx, adaptive, skip, features=None):
    return {
        "id": f"{idx:064x}",
        "features": dict(features or F),
        "adaptive": adaptive,
        "skip": skip,
    }


def good(n=4, start=1):
    return [
        row(i, [turn(150), turn(50)], [turn(80, packet=0), turn(60)])
        for i in range(start, start + n)
    ]


class TestSessionPolicy(unittest.TestCase):
    def test_first_phase_policy_edges(self):
        veto = good(4) + [
            row(
                5,
                [turn(150, packet=0), turn(50)],
                [turn(80, packet=0, ok=False), turn(60)],
            )
        ]
        self.assertNotEqual(sp.decide_session(veto, "first", F)["action"], "skip")

        rev = [
            row(
                i,
                [turn(100), turn(20), turn(20)],
                [turn(50, packet=0), turn(50), turn(50)],
            )
            for i in range(1, 5)
        ]
        d = sp.decide_session(rev, "first", F)
        self.assertNotEqual(d["action"], "skip")
        revs = d.get("reversals", d.get("reversal_count"))
        self.assertEqual(
            (revs, d["early_delta"], d["late_delta"], d["net_delta"]),
            (4, 200, 240, -40),
        )

        loss = good(3) + [
            row(4, [turn(20000), turn(10000)], [turn(23000, packet=0), turn(10000)])
        ]
        d = sp.decide_session(loss, "first", F)
        self.assertNotEqual(d["action"], "skip")
        self.assertLess(d["net_delta"], 0)

        pkt = [
            row(i, [turn(150), turn(50)], [turn(80, packet=0), turn(60, packet=200)])
            for i in range(1, 5)
        ]
        d = sp.decide_session(pkt, "first", F)
        self.assertEqual((d["action"], d["eligible"], d["votes"]), ("skip", 4, 4))
        self.assertEqual(
            (d["early_delta"], d["late_delta"], d["net_delta"], d["late_packet_delta"]),
            (280, 40, 240, 400),
        )

    def test_positive_skip_and_deltas(self):
        d = sp.decide_session(good(4), "first", F)
        self.assertEqual((d["action"], d["eligible"], d["votes"]), ("skip", 4, 4))
        self.assertEqual(
            (d["early_delta"], d["late_delta"], d["net_delta"]), (280, 40, 240)
        )

    def test_followup_and_select_session(self):
        calls = []

        def gen():
            calls.append(1)
            return "pkt"

        self.assertEqual(
            sp.decide_session(good(4), "followup", F)["action"], "adaptive"
        )
        d1, p1 = sp.select_session(good(4), "first", F, gen)
        self.assertEqual((d1["action"], p1, len(calls)), ("skip", None, 0))
        d2, p2 = sp.select_session(good(4), "followup", F, gen)
        self.assertEqual((d2["action"], p2, len(calls)), ("adaptive", "pkt", 1))

    def test_cache_threshold_whole_arms(self):
        ok_rows = [
            row(
                i,
                [turn(150, 100, 0), turn(50, 100, 10)],
                [turn(80, 100, 20, packet=0), turn(60, 100, 0)],
            )
            for i in range(4)
        ]
        d_ok = sp.decide_session(ok_rows, "first", F)
        self.assertEqual((d_ok["action"], d_ok["eligible"]), ("skip", 4))
        over = [
            row(
                i,
                [turn(150, 1000, 0), turn(50, 1000, 0)],
                [turn(80, 1000, 101, packet=0), turn(60, 1000, 0)],
            )
            for i in range(4)
        ]
        d_over = sp.decide_session(over, "first", F)
        self.assertEqual((d_over["action"], d_over["eligible"]), ("adaptive", 0))

    def test_quality_veto_and_adaptive_exclusion(self):
        veto = good(4) + [
            row(9, [turn(150), turn(50)], [turn(80, packet=0), turn(60, ok=False)])
        ]
        self.assertEqual(sp.decide_session(veto, "first", F)["action"], "adaptive")
        excl = good(4) + [
            row(9, [turn(150), turn(50, ok=False)], [turn(80, packet=0), turn(60)])
        ]
        d = sp.decide_session(excl, "first", F)
        self.assertEqual((d["action"], d["eligible"]), ("skip", 4))

    def test_dedup_min_sample_and_conflict(self):
        d3 = sp.decide_session(good(3) + good(1), "first", F)
        self.assertEqual((d3["action"], d3["eligible"]), ("adaptive", 3))
        d4 = sp.decide_session(good(4) + good(1), "first", F)
        self.assertEqual(
            (d4["action"], d4["eligible"], d4["early_delta"]), ("skip", 4, 280)
        )
        conflict = good(4) + [
            row(1, [turn(151), turn(50)], [turn(80, packet=0), turn(60)])
        ]
        self.assertEqual(sp.decide_session(conflict, "first", F)["action"], "adaptive")

    def test_three_turn_reversal(self):
        rev = [
            row(
                i,
                [turn(200), turn(100), turn(100)],
                [turn(100, packet=0), turn(180), turn(180)],
            )
            for i in range(4)
        ]
        d = sp.decide_session(rev, "first", F)
        self.assertEqual((d["action"], d["eligible"], d["votes"]), ("adaptive", 4, 0))
        self.assertEqual(
            (d["early_delta"], d["late_delta"], d["net_delta"]), (400, 640, -240)
        )

    def test_noop_and_coverage_exclusion(self):
        noop = row(8, [turn(150, packet=0), turn(50)], [turn(80, packet=0), turn(60)])
        other = row(9, [turn(150), turn(50)], [turn(80, packet=0), turn(60)], ALT_COV)
        d3 = sp.decide_session(good(3) + [noop, other], "first", F)
        self.assertEqual((d3["action"], d3["eligible"]), ("adaptive", 3))
        d4 = sp.decide_session(good(4) + [noop, other], "first", F)
        self.assertEqual((d4["action"], d4["eligible"]), ("skip", 4))

    def test_malformed_and_aggregate_overflow(self):
        base = good(4)
        cases = [
            base
            + [row(9, [turn(True), turn(50)], [turn(80, packet=0), turn(60)], ALT_COV)],
            base + [row(9, [turn(150), turn(50)], [turn(80, packet=1), turn(60)])],
            base + [row(9, [turn(150)], [turn(80, packet=0)])],
            base
            + [row(9, [turn(150, 100, 101), turn(50)], [turn(80, packet=0), turn(60)])],
            base
            + [
                {
                    **row(9, [turn(150), turn(50)], [turn(80, packet=0), turn(60)]),
                    "extra": 1,
                }
            ],
            base
            + [
                {
                    **row(9, [turn(150), turn(50)], [turn(80, packet=0), turn(60)]),
                    "id": "A" * 64,
                }
            ],
            base
            + [row(9, [turn(MAX64 + 1), turn(50)], [turn(80, packet=0), turn(60)])],
            [
                row(
                    i,
                    [turn(MAX64, MAX64), turn(10, 10)],
                    [turn(1 << 62, MAX64, packet=0), turn(10, 10)],
                )
                for i in range(4)
            ],
        ]
        for rows in cases:
            self.assertEqual(sp.decide_session(rows, "first", F)["action"], "adaptive")


if __name__ == "__main__":
    unittest.main()
