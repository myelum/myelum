import json
import subprocess
import unittest

import learned_brief as lb
import test_learned_brief as tlb

SAME_FEATURES = {"files": 2, "targets": 2, "verified": 2}
DIFF_COVERAGE = {"files": 2, "targets": 2, "verified": 0}


def _row(ch, features=SAME_FEATURES):
    row = {
        "id": ch * 64,
        "phase": "first",
        "adaptive": {"cost": 100, "input": 100, "cached": 50, "ok": True},
        "skip": {"cost": 50, "input": 100, "cached": 50, "ok": True},
    }
    if features is not None:
        row["features"] = dict(features)
    return row


class ContextBridgeTests(unittest.TestCase):
    setUp = tlb.LearnedBriefTests.setUp
    opt_in = tlb.LearnedBriefTests.opt_in
    write_hist = tlb.LearnedBriefTests.write_hist
    call = tlb.LearnedBriefTests.call

    def _seed(self):
        self.opt_in()
        self.write_hist(json.dumps([_row("a"), _row("b")]))

    def test_suppress_on_same_features(self):
        self._seed()
        rc, out, rec = self.call(extra=("--features", json.dumps(SAME_FEATURES)))
        self.assertEqual(rc, 0)
        self.assertEqual(out, b"")
        self.assertEqual(rec["action"], "skip")
        self.assertEqual(rec["reason"], "policy_skip")
        self.mrun.assert_not_called()

    def test_fallback_on_different_coverage(self):
        self._seed()
        self.mrun.side_effect = None
        self.mrun.return_value = subprocess.CompletedProcess(
            [str(self.bin)], 0, stdout=b"brief-out\n", stderr=b""
        )
        rc, out, rec = self.call(extra=("--features", json.dumps(DIFF_COVERAGE)))
        self.assertEqual(rc, 0)
        self.assertEqual(out, b"brief-out\n")
        self.assertEqual(rec["action"], "adaptive")
        self.assertEqual(rec["reason"], "ok")
        self.mrun.assert_called_once()
        call_args, call_kwargs = self.mrun.call_args
        cmd = call_args[0] if call_args else call_kwargs["args"]
        self.assertEqual(cmd[0], str(self.bin))

    def test_missing_features_flag(self):
        self._seed()
        self.mrun.side_effect = None
        self.mrun.return_value = subprocess.CompletedProcess(
            [str(self.bin)], 0, stdout=b"brief-out\n", stderr=b""
        )
        rc, out, rec = self.call()
        self.assertEqual(rc, 0)
        self.assertEqual(out, b"brief-out\n")
        self.assertEqual(rec["action"], "adaptive")
        self.assertEqual(rec["reason"], "ok")
        self.mrun.assert_called_once()

    def test_missing_and_malformed_features(self):
        self._seed()
        bad_cases = (
            "",
            "{bad",
            "[2, 2, 2]",
            '{"files": 2, "targets": 2}',
            '{"targets": 2, "verified": 2}',
            '{"files": 2, "verified": 2}',
            '{"files": 2, "targets": 2, "verified": 2, "extra": 1}',
            '{"files": 2.0, "targets": 2, "verified": 2}',
            '{"files": "2", "targets": 2, "verified": 2}',
            '{"files": 3, "targets": 2, "verified": 2}',
            '{"files": 2, "targets": 2, "verified": 3}',
            '{"files": 0, "targets": 2, "verified": 0}',
            '{"files": 2, "targets": 2, "verified": -1}',
            '{"files": 1, "targets": 10001, "verified": 1}',
        )
        for bad in bad_cases:
            with self.subTest(bad=bad):
                rc, out, rec = self.call(extra=("--features", bad))
                self.assertEqual(
                    (rc, rec["action"], rec["reason"]),
                    (1, "error", "invalid_args"),
                )
                self.assertEqual(out, b"")
        self.mrun.assert_not_called()

    def test_duplicate_key_features(self):
        self._seed()
        dup = '{"files": 2, "files": 2, "targets": 2, "verified": 2}'
        rc, out, rec = self.call(extra=("--features", dup))
        self.assertEqual(
            (rc, rec["action"], rec["reason"]),
            (1, "error", "invalid_args"),
        )
        self.assertEqual(out, b"")
        self.mrun.assert_not_called()

    def test_oversized_features(self):
        self._seed()
        base = '{"files":2,"targets":2,"verified":2}'
        pad = " " * max(1, lb.MAX_FEATURES - len(base))
        oversized = base[:-1] + pad + "}"
        self.assertGreaterEqual(len(oversized.encode("utf-8")), lb.MAX_FEATURES)
        rc, out, rec = self.call(extra=("--features", oversized))
        self.assertEqual(
            (rc, rec["action"], rec["reason"]),
            (1, "error", "invalid_args"),
        )
        self.assertEqual(out, b"")
        self.mrun.assert_not_called()

    def test_bool_features(self):
        self._seed()
        bool_cases = (
            '{"files": true, "targets": 2, "verified": 2}',
            '{"files": 2, "targets": true, "verified": 2}',
            '{"files": 2, "targets": 2, "verified": false}',
        )
        for bad in bool_cases:
            with self.subTest(bad=bad):
                rc, out, rec = self.call(extra=("--features", bad))
                self.assertEqual(
                    (rc, rec["action"], rec["reason"]),
                    (1, "error", "invalid_args"),
                )
                self.assertEqual(out, b"")
        self.mrun.assert_not_called()


if __name__ == "__main__":
    unittest.main()
