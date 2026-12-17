import json
import subprocess
import unittest

import test_learned_brief as tlb

SAME_FEATURES = {"files": 2, "targets": 2, "verified": 2}


def _session_row(ch, features=SAME_FEATURES):
    return {
        "id": ch * 64,
        "features": dict(features),
        "adaptive": [
            {"cost": 100, "input": 100, "cached": 50, "ok": True, "packet": 50},
            {"cost": 100, "input": 100, "cached": 50, "ok": True, "packet": 50},
        ],
        "skip": [
            {"cost": 50, "input": 100, "cached": 50, "ok": True, "packet": 0},
            {"cost": 100, "input": 100, "cached": 50, "ok": True, "packet": 50},
        ],
    }


class SessionBridgeTests(unittest.TestCase):
    setUp = tlb.LearnedBriefTests.setUp
    opt_in = tlb.LearnedBriefTests.opt_in
    write_hist = tlb.LearnedBriefTests.write_hist
    call = tlb.LearnedBriefTests.call

    def _seed(self):
        self.opt_in()
        rows = [_session_row(ch) for ch in ("a", "b", "c", "d")]
        self.write_hist(json.dumps(rows))

    def test_suppress_with_four_favorable_sessions(self):
        self._seed()
        rc, out, rec = self.call(
            extra=("--session-policy", "--features", json.dumps(SAME_FEATURES))
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out, b"")
        self.assertEqual(rec["action"], "skip")
        self.assertEqual(rec["reason"], "policy_skip")
        self.assertEqual(rec["eligible"], 4)
        self.assertEqual(rec["rows"], 4)
        self.mrun.assert_not_called()

    def test_followup_always_delegates(self):
        self._seed()
        self.mrun.side_effect = None
        self.mrun.return_value = subprocess.CompletedProcess(
            [str(self.bin)], 0, stdout=b"brief-out\n", stderr=b""
        )
        extra = ("--session-policy", "--features", json.dumps(SAME_FEATURES))
        rc, out, rec = self.call(phase="followup", extra=extra)
        self.assertEqual(rc, 0)
        self.assertEqual(out, b"brief-out\n")
        self.assertEqual(rec["action"], "adaptive")
        self.assertEqual(rec["reason"], "ok")
        self.mrun.assert_called_once()
        call_args, call_kwargs = self.mrun.call_args
        cmd = call_args[0] if call_args else call_kwargs["args"]
        self.assertEqual(cmd[0], str(self.bin))

    def test_missing_features_rejected(self):
        self._seed()
        rc, out, rec = self.call(extra=("--session-policy",))
        self.assertEqual(rc, 1)
        self.assertEqual(out, b"")
        self.assertEqual(rec["action"], "error")
        self.assertEqual(rec["reason"], "invalid_args")
        self.mrun.assert_not_called()


if __name__ == "__main__":
    unittest.main()
