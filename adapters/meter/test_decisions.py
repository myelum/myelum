import copy
import json
import os
import tempfile
import unittest
from pathlib import Path

import decision_memory
import decision_store

NOW, TTL, REQ, CHOICE = (
    1700000000,
    3600,
    "CONTRACT_REQ_V1_BOUNDED",
    "Adopt stdlib json \u2713",
)
EVID = {"spec": "SRC_RAW_ALPHA_1", "schema": "SRC_RAW_BETA_2"}
CHECKS = {"lint": True, "unit": True}


def _kw(**ov):
    return {
        "scope": "proj",
        "key": "k1",
        "choice": CHOICE,
        "requirements": REQ,
        "evidence": dict(EVID),
        "checks": dict(CHECKS),
        "now": NOW,
        "ttl": TTL,
        **ov,
    }


def _rkw(**ov):
    return {k: v for k, v in _kw(**ov).items() if k not in ("choice", "ttl")}


def _tamper(v):
    if isinstance(v, bool):
        return not v
    if isinstance(v, int):
        return v + 1
    if isinstance(v, str):
        return ("a" if not v or v[0] != "a" else "b") + v[1:]
    return (
        {**v, "_": "1"}
        if isinstance(v, dict)
        else (v + ["x"] if isinstance(v, list) else "x")
    )


def _review(tc, res):
    tc.assertIsInstance(res, dict)
    tc.assertEqual((res.get("status"), res.get("choice")), ("review", ""))
    tc.assertTrue(isinstance(res.get("reason"), str) and bool(res["reason"]))


class DecisionMemoryTests(unittest.TestCase):
    def test_reuse_max_ttl_and_no_raw_leak(self):
        rec = decision_memory.remember(**_kw(ttl=2592000))
        self.assertIsInstance(rec, dict)
        raw = json.dumps(rec)
        for s in (REQ, "SRC_RAW_ALPHA_1", "SRC_RAW_BETA_2"):
            self.assertNotIn(s, raw)
        for ts in (NOW, NOW + 2592000 - 1):
            res = decision_memory.recall(rec, **_rkw(now=ts))
            self.assertEqual((res.get("status"), res.get("choice")), ("reuse", CHOICE))
            self.assertTrue(isinstance(res.get("reason"), str) and res["reason"])
        self.assertEqual(
            decision_memory.recall(
                decision_memory.remember(**_kw(choice="u" * 180)), **_rkw()
            ).get("choice"),
            "u" * 180,
        )

    def test_order_determinism_and_boundaries(self):
        e1, e2, c1, c2 = (
            {"a": "1", "b": "2"},
            {"b": "2", "a": "1"},
            {"x": True, "y": True},
            {"y": True, "x": True},
        )
        r1, r2 = (
            decision_memory.remember(**_kw(evidence=e1, checks=c1)),
            decision_memory.remember(**_kw(evidence=e2, checks=c2)),
        )
        self.assertEqual(json.dumps(r1), json.dumps(r2))
        res = decision_memory.recall(r1, **_rkw(evidence=e2, checks=c2))
        self.assertEqual((res.get("status"), res.get("choice")), ("reuse", CHOICE))
        rb = decision_memory.remember(**_kw(evidence={"a": "b:c", "d": "e"}))
        _review(
            self, decision_memory.recall(rb, **_rkw(evidence={"a": "b", "c:d": "e"}))
        )

    def test_invalidation_scope_contract_deps_checks_ttl(self):
        rec = decision_memory.remember(**_kw())
        for ov in (
            {"scope": "other"},
            {"key": "k2"},
            {"requirements": "CHANGED_REQ"},
            {"evidence": {"spec": "DIFF", "schema": "SRC_RAW_BETA_2"}},
            {"evidence": {"spec": "SRC_RAW_ALPHA_1"}},
            {"evidence": {**EVID, "n": "NEW"}},
            {"evidence": {}},
            {"checks": {"lint": False, "unit": True}},
            {"checks": {"lint": True}},
            {"checks": {**CHECKS, "sec": True}},
            {"checks": {}},
            {"now": NOW + TTL + 1},
            {"now": NOW - 1},
        ):
            with self.subTest(ov=ov):
                _review(self, decision_memory.recall(rec, **_rkw(**ov)))

    def test_corrupt_and_malformed_records(self):
        rec = decision_memory.remember(**_kw())
        self.assertTrue(rec)
        for k in list(rec):
            bad = copy.deepcopy(rec)
            bad[k] = _tamper(bad[k])
            _review(self, decision_memory.recall(bad, **_rkw()))
        dropped = copy.deepcopy(rec)
        dropped.pop(next(iter(dropped)))
        for bad in (
            {**copy.deepcopy(rec), "__x__": "1"},
            dropped,
            None,
            {},
            [],
            "corrupt",
            42,
        ):
            _review(self, decision_memory.recall(bad, **_rkw()))

    def test_strict_types_remember_and_recall(self):
        for ov in (
            {"scope": ""},
            {"scope": "caf\u00e9"},
            {"scope": "a\nb"},
            {"key": ""},
            {"key": 1},
            {"choice": ""},
            {"choice": "a\nb"},
            {"choice": "x" * 181},
            {"choice": 1},
            {"requirements": ""},
            {"requirements": 1},
            {"evidence": {}},
            {"evidence": {"a": ""}},
            {"evidence": {"": "x"}},
            {"evidence": {"a": 1}},
            {"evidence": {1: "x"}},
            {"checks": {}},
            {"checks": {"u": False}},
            {"checks": {"u": 1}},
            {"checks": {"": True}},
            {"checks": {1: True}},
            {"now": 0},
            {"now": -1},
            {"now": True},
            {"now": 1.0},
            {"ttl": 0},
            {"ttl": -5},
            {"ttl": 2592001},
            {"ttl": True},
            {"ttl": 60.0},
        ):
            with self.subTest(ov=ov), self.assertRaises(ValueError):
                decision_memory.remember(**_kw(**ov))
        rec = decision_memory.remember(**_kw())
        for ov in (
            {"now": True},
            {"now": 0},
            {"checks": {"lint": 1}},
            {"evidence": {"spec": 1}},
            {"requirements": 1},
        ):
            _review(self, decision_memory.recall(rec, **_rkw(**ov)))


class DecisionStoreTests(unittest.TestCase):
    def _dir(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        d = Path(td.name).resolve()
        os.chmod(d, 0o700)
        self.addCleanup(os.chmod, d, 0o700)
        return d

    def _denied(self, d):
        try:
            res = decision_store.lookup(d, **_rkw())
        except (ValueError, TypeError, OSError):
            return
        _review(self, res)

    def test_private_save_lookup_and_corruption(self):
        d = self._dir()
        self.assertIsNone(decision_store.save(d, **_kw()))
        entries = list(d.rglob("*"))
        files = [p for p in entries if p.is_file()]
        self.assertTrue(files)
        for p in entries:
            self.assertFalse(p.is_symlink())
            self.assertEqual(p.lstat().st_mode & 0o077, 0)
        for p in files:
            self.assertNotIn(b"SRC_RAW_ALPHA_1", p.read_bytes())
        res = decision_store.lookup(d, **_rkw())
        self.assertEqual((res.get("status"), res.get("choice")), ("reuse", CHOICE))
        for ov in (
            {"key": "missing"},
            {"requirements": "DIFF"},
            {"now": NOW + TTL + 1},
        ):
            _review(self, decision_store.lookup(d, **_rkw(**ov)))
        for p in files:
            p.write_bytes(b"{corrupt")
        _review(self, decision_store.lookup(d, **_rkw()))

    def test_unsafe_permissions_and_directory_guards(self):
        d = self._dir()
        decision_store.save(d, **_kw())
        for mode in (0o755, 0o770):
            os.chmod(d, mode)
            with self.assertRaises((ValueError, OSError)):
                decision_store.save(d, **_kw(key="k2"))
            self._denied(d)
        os.chmod(d, 0o700)
        parent = self._dir()
        sym = parent / "link"
        sym.symlink_to(d, target_is_directory=True)
        for bad in (sym, parent / "missing", Path("rel_dir"), str(d)):
            with self.assertRaises((ValueError, TypeError, OSError)):
                decision_store.save(bad, **_kw(key="k3"))
            self._denied(bad)


class TestTimestampBounds(unittest.TestCase):
    def test_bounds_and_evidence_change(self):
        from decision_memory import recall, remember

        mx, req, ev, ch = 2**63 - 1, "req", {"doc": "alpha"}, {"ok": True}
        rec = remember("s", "k", "c", req, ev, ch, 100, 10)
        assert recall(rec, "s", "k", req, ev, ch, 109)["status"] == "reuse"
        assert recall(rec, "s", "k", req, ev, ch, 110)["reason"] == "expired"
        assert (
            recall(rec, "s", "k", req, {"doc": "bravo"}, ch, 105)["reason"]
            == "evidence_changed"
        )
        assert remember("s", "k", "c", req, ev, ch, mx - 10, 10)["expires_at"] == mx
        for bad_now, ttl in ((10**5000, 10), (mx, 1), (mx - 9, 10)):
            with self.assertRaises(ValueError):
                remember("s", "k", "c", req, ev, ch, bad_now, ttl)
        for k, v in (
            ("created_at", 10**5000),
            ("expires_at", 10**5000),
            ("expires_at", mx + 1),
            ("version", 10**5000),
        ):
            assert (
                recall({**rec, k: v}, "s", "k", req, ev, ch, 105)["reason"]
                == "malformed_record"
            )
        assert recall(rec, "s", "k", req, ev, ch, 10**5000)["reason"] == "invalid_time"


if __name__ == "__main__":
    unittest.main()
