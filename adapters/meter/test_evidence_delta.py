import unittest

import evidence_delta as ed


def aud(r, k, a=1):
    return {"removed_lines": r, "kept_lines": k, "applied": a}


FB = aud(0, 0, 0)


class EvidenceDeltaTests(unittest.TestCase):
    def test_adversarial_5000_digit(self):
        big = "9" * 5000
        for pkt in (f"@ a.py\n{big}:1\nx\n", f"@ a.py\n1:{big}\nx\n"):
            self.assertEqual(
                ed.compact_brief(pkt, "old", [("a.py", 1, "x")]), (pkt, "old", FB)
            )
        pkt = "@ a.py\n1:1\nx\n"
        self.assertEqual(
            ed.compact_brief(pkt, "old", [("a.py", 1, "\n" * (ed._MAX_LINES + 1))]),
            (pkt, "old", FB),
        )
        self.assertEqual(
            ed.compact_brief(pkt, "old", [("a.py", 1, "x" * (ed._MAX_CHARS + 1))]),
            (pkt, "old", FB),
        )

    def test_exact_full(self):
        self.assertEqual(
            ed.compact_brief("@ a.py\n1:2\nx\ny\n", "old", [("a.py", 1, "x\ny")]),
            ("", ed._GUIDANCE, aud(2, 0)),
        )

    def test_partial_split_long_removed(self):
        mid = "m" * 40
        pkt = f"@ a.py\n1:3\na\n{mid}\nc\n"
        self.assertEqual(
            ed.compact_brief(pkt, "old", [("a.py", 2, mid)]),
            ("@ a.py\n1:1\na\n3:3\nc\n", ed._GUIDANCE, aud(1, 2)),
        )

    def test_fake_headers_in_source(self):
        pkt = "@ a.py\n1:3\n@ fake.py\n9:9\nkeep\n"
        self.assertEqual(
            ed.compact_brief(pkt, "old", [("a.py", 1, "@ fake.py")]),
            ("@ a.py\n2:3\n9:9\nkeep\n", ed._GUIDANCE, aud(1, 2)),
        )

    def test_stale_conflict(self):
        pkt = "@ a.py\n1:1\nnew\n"
        self.assertEqual(
            ed.compact_brief(pkt, "old", [("a.py", 1, "old")]), (pkt, "old", FB)
        )

    def test_blank_line(self):
        self.assertEqual(
            ed.compact_brief("@ a.py\n1:3\na\n\nb\n", "old", [("a.py", 1, "a\n")]),
            ("@ a.py\n3:3\nb\n", ed._GUIDANCE, aud(2, 1)),
        )
        self.assertEqual(
            ed.compact_brief(
                "@ a.py\n1:1\nx\n\n@ b.py\n1:1\ny\n", "old", [("a.py", 1, "x")]
            ),
            ("@ b.py\n1:1\ny\n", ed._GUIDANCE, aud(1, 1)),
        )

    def test_path_mismatch(self):
        pkt = "@ a.py\n1:1\nx\n"
        self.assertEqual(
            ed.compact_brief(pkt, "old", [("b.py", 1, "x")]),
            (pkt, ed._GUIDANCE, aud(0, 1)),
        )

    def test_empty_packet_verified_guidance(self):
        self.assertEqual(
            ed.compact_brief("", "old", [("a.py", 1, "x")]),
            ("", ed._GUIDANCE, aud(0, 0)),
        )

    def test_fallback_on_growth(self):
        pkt = "@ a.py\n1:3\na\nb\nc\n"
        self.assertEqual(
            ed.compact_brief(pkt, "old", [("a.py", 2, "b")]), (pkt, "old", FB)
        )

    def test_followup_once(self):
        calls = []

        def gen():
            calls.append(1)
            return "@ a.py\n1:2\nx\ny\n", "old"

        dec, pkt, guid, a = ed.select_delta([], "followup", {}, gen, [("a.py", 1, "x")])
        self.assertEqual(len(calls), 1)
        self.assertNotEqual(dec["action"], "skip")
        self.assertEqual((pkt, guid, a), ("@ a.py\n2:2\ny\n", ed._GUIDANCE, aud(1, 1)))


if __name__ == "__main__":
    unittest.main()
