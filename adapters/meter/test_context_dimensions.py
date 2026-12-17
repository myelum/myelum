import unittest

from cost_policy import bucket, select_context

PAIRED = {"files": 2, "targets": 2, "verified": 2}
BROAD = {"files": 2, "targets": 3, "verified": 3}


def _row(ch: str, features: dict[str, int]) -> dict:
    return {
        "id": ch * 64,
        "phase": "first",
        "adaptive": {"cost": 100, "input": 100, "cached": 50, "ok": True},
        "skip": {"cost": 50, "input": 100, "cached": 50, "ok": True},
        "features": dict(features),
    }


class TestContextDimensions(unittest.TestCase):
    def test_bucket_labels(self) -> None:
        self.assertEqual(
            bucket({"files": 1, "targets": 2, "verified": 2}), ("local", "full")
        )
        self.assertEqual(bucket(PAIRED), ("paired", "full"))
        self.assertEqual(
            bucket({"files": 2, "targets": 2, "verified": 1}), ("paired", "partial")
        )
        self.assertEqual(
            bucket({"files": 2, "targets": 2, "verified": 0}), ("paired", "none")
        )
        self.assertEqual(bucket(BROAD), ("broad", "full"))

    def test_paired_broad_isolation(self) -> None:
        for src_f, src_c, dst_f, dst_c in [
            (PAIRED, "paired", BROAD, "broad"),
            (BROAD, "broad", PAIRED, "paired"),
        ]:
            rows = [_row("a", src_f), _row("b", src_f)]
            calls = []

            def gen(_calls=calls):
                _calls.append(1)
                return "ran"

            d_skip, v_skip = select_context(rows, "first", src_f, gen)
            self.assertEqual(
                (
                    d_skip["complexity"],
                    d_skip["coverage"],
                    d_skip["action"],
                    d_skip["bucket_rows"],
                ),
                (src_c, "full", "skip", 2),
            )
            self.assertIsNone(v_skip)
            self.assertEqual(calls, [])
            d_run, v_run = select_context(rows, "first", dst_f, gen)
            self.assertEqual(
                (d_run["complexity"], d_run["coverage"], d_run["bucket_rows"]),
                (dst_c, "full", 0),
            )
            self.assertNotEqual(d_run["action"], "skip")
            self.assertEqual((v_run, len(calls)), ("ran", 1))


if __name__ == "__main__":
    unittest.main()
