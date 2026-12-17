import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
MODULE_PATH = MODULE_DIR / "context_signals.py"
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

import context_signals

MAX_BYTES = 4 * 1024 * 1024
MAX_ITEMS = 10000
SENTINELS = (
    "deadbeef",
    "cafebabe",
    "feedface",
    "baadf00d",
    "decafbad",
    "beefcafe",
    "secretid",
)


def hex_id(prefix: str, number: int) -> str:
    tail_len = 64 - len(prefix)
    return f"{prefix}{number:0{tail_len}x}"


def make_row(file_id: str, target_id: str, sha256: str) -> dict:
    return {"file": file_id, "target": target_id, "sha256": sha256}


def run_cli(payload: bytes | str) -> subprocess.CompletedProcess:
    data = payload.encode("utf-8") if isinstance(payload, str) else payload
    return subprocess.run(
        [sys.executable, "-I", str(MODULE_PATH)],
        input=data,
        capture_output=True,
        check=False,
        timeout=20,
    )


class LeakCheckMixin:
    def assertNoOpaqueLeak(self, text: str, *extra_tokens: str) -> None:
        lowered = text.lower()
        for token in (*SENTINELS, *extra_tokens):
            if token:
                self.assertNotIn(token.lower(), lowered)

    def assertInvalidDerive(self, targets, delivered, *extra_tokens: str) -> None:
        with self.assertRaises(ValueError) as ctx:
            context_signals.derive(targets, delivered)
        self.assertNoOpaqueLeak(str(ctx.exception), *extra_tokens)

    def assertCliFailure(
        self, payload: bytes | str, *extra_tokens: str
    ) -> subprocess.CompletedProcess:
        proc = run_cli(payload)
        self.assertNotEqual(proc.returncode, 0)
        stdout = proc.stdout.decode("utf-8", errors="replace")
        stderr = proc.stderr.decode("utf-8", errors="replace")
        self.assertEqual(stdout, "")
        self.assertTrue(stderr.strip())
        self.assertNoOpaqueLeak(stdout + "\n" + stderr, *extra_tokens)
        return proc


class TestDeriveValid(LeakCheckMixin, unittest.TestCase):
    def test_exact_match_and_return_contract(self) -> None:
        all_hex = "0123456789abcdef" * 4
        f1 = hex_id("deadbeef", 1)
        t1 = hex_id("cafebabe", 1)
        targets = [make_row(f1, t1, all_hex)]
        delivered = [make_row(f1, t1, all_hex)]
        targets_snap = copy.deepcopy(targets)
        delivered_snap = copy.deepcopy(delivered)

        result = context_signals.derive(targets, delivered)

        self.assertIsInstance(result, dict)
        self.assertEqual(set(result.keys()), {"files", "targets", "verified"})
        for key, value in result.items():
            self.assertIs(type(value), int, f"{key} must be exact int")
        self.assertEqual(result, {"files": 1, "targets": 1, "verified": 1})
        self.assertEqual(targets, targets_snap)
        self.assertEqual(delivered, delivered_snap)
        self.assertNoOpaqueLeak(json.dumps(result), f1, t1, all_hex)

    def test_empty_delivered_returns_zero_verified(self) -> None:
        f1 = hex_id("deadbeef", 1)
        f2 = hex_id("deadbeef", 2)
        t1 = hex_id("cafebabe", 1)
        t2 = hex_id("cafebabe", 2)
        h1 = hex_id("feedface", 1)
        h2 = hex_id("feedface", 2)
        targets = [make_row(f1, t1, h1), make_row(f2, t2, h2)]

        result = context_signals.derive(targets, [])

        self.assertEqual(result, {"files": 2, "targets": 2, "verified": 0})

    def test_stale_vs_current_digest_is_uncovered_not_error(self) -> None:
        f1 = hex_id("deadbeef", 10)
        t1 = hex_id("cafebabe", 10)
        t2 = hex_id("cafebabe", 11)
        h1_current = hex_id("feedface", 100)
        h1_stale = hex_id("feedface", 101)
        h2_current = hex_id("feedface", 200)

        stale_only = context_signals.derive(
            [make_row(f1, t1, h1_current)],
            [make_row(f1, t1, h1_stale)],
        )
        self.assertEqual(stale_only, {"files": 1, "targets": 1, "verified": 0})

        mixed = context_signals.derive(
            [make_row(f1, t1, h1_current), make_row(f1, t2, h2_current)],
            [make_row(f1, t1, h1_stale), make_row(f1, t2, h2_current)],
        )
        self.assertEqual(mixed, {"files": 1, "targets": 2, "verified": 1})

    def test_partial_overlap_and_unrelated_deliveries_ignored(self) -> None:
        f1 = hex_id("deadbeef", 1)
        f2 = hex_id("deadbeef", 2)
        f3 = hex_id("deadbeef", 3)
        f_unrelated = hex_id("deadbeef", 99)

        t1 = hex_id("cafebabe", 1)
        t2 = hex_id("cafebabe", 2)
        t3 = hex_id("cafebabe", 3)
        t4 = hex_id("cafebabe", 4)
        t5 = hex_id("cafebabe", 5)
        t_extra_same_file = hex_id("cafebabe", 98)
        t_extra_other_file = hex_id("cafebabe", 99)

        h1 = hex_id("feedface", 1)
        h2_cur = hex_id("feedface", 2)
        h2_stale = hex_id("feedface", 22)
        h3 = hex_id("feedface", 3)
        h4 = hex_id("feedface", 4)
        h5 = hex_id("feedface", 5)
        h_extra = hex_id("feedface", 99)

        targets = [
            make_row(f1, t1, h1),
            make_row(f1, t2, h2_cur),
            make_row(f1, t3, h3),
            make_row(f2, t4, h4),
            make_row(f3, t5, h5),
        ]
        delivered = [
            make_row(f1, t1, h1),
            make_row(f1, t2, h2_stale),
            make_row(f2, t4, h4),
            make_row(f1, t_extra_same_file, h_extra),
            make_row(f_unrelated, t_extra_other_file, h_extra),
        ]

        result = context_signals.derive(targets, delivered)

        self.assertEqual(result, {"files": 3, "targets": 5, "verified": 2})

    def test_same_target_id_in_different_files_counts_distinct_pairs(
        self,
    ) -> None:
        f1 = hex_id("deadbeef", 1)
        f2 = hex_id("deadbeef", 2)
        shared_t = hex_id("cafebabe", 7)
        h1 = hex_id("feedface", 1)
        h2 = hex_id("feedface", 2)

        targets = [make_row(f1, shared_t, h1), make_row(f2, shared_t, h2)]
        delivered = [make_row(f1, shared_t, h1), make_row(f2, shared_t, h1)]

        result = context_signals.derive(targets, delivered)

        self.assertEqual(result, {"files": 2, "targets": 2, "verified": 1})

    def test_dedup_identical_rows_in_targets_and_delivered(self) -> None:
        f1 = hex_id("deadbeef", 1)
        f2 = hex_id("deadbeef", 2)
        f_other = hex_id("deadbeef", 3)
        t1 = hex_id("cafebabe", 1)
        t2 = hex_id("cafebabe", 2)
        t_other = hex_id("cafebabe", 3)
        h1 = hex_id("feedface", 1)
        h2_cur = hex_id("feedface", 2)
        h2_stale = hex_id("feedface", 20)
        h_other = hex_id("feedface", 3)

        targets = [
            make_row(f1, t1, h1),
            make_row(f1, t1, h1),
            make_row(f2, t2, h2_cur),
            make_row(f2, t2, h2_cur),
        ]
        delivered = [
            make_row(f1, t1, h1),
            make_row(f1, t1, h1),
            make_row(f1, t1, h1),
            make_row(f2, t2, h2_stale),
            make_row(f2, t2, h2_stale),
            make_row(f_other, t_other, h_other),
            make_row(f_other, t_other, h_other),
        ]

        result = context_signals.derive(targets, delivered)

        self.assertEqual(result, {"files": 2, "targets": 2, "verified": 1})


class TestDeriveValidation(LeakCheckMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.f1 = hex_id("deadbeef", 1)
        self.t1 = hex_id("cafebabe", 1)
        self.h1 = hex_id("feedface", 1)
        self.h2 = hex_id("feedface", 2)
        self.valid_row = make_row(self.f1, self.t1, self.h1)

    def test_empty_or_non_list_targets_raises_value_error(self) -> None:
        for bad_targets in ([], None, {}, "not-a-list", 42, True, self.valid_row):
            self.assertInvalidDerive(bad_targets, [])

    def test_non_list_delivered_raises_value_error(self) -> None:
        for bad_delivered in (None, {}, "not-a-list", 42, True, self.valid_row):
            self.assertInvalidDerive([self.valid_row], bad_delivered)

    def test_non_dict_row_raises_value_error(self) -> None:
        for bad_row in (None, [], "deadbeef" * 8, 123, True):
            self.assertInvalidDerive([bad_row], [])
            self.assertInvalidDerive([self.valid_row], [bad_row])

    def test_missing_or_extra_keys_raise_value_error(self) -> None:
        for missing_key in ("file", "target", "sha256"):
            bad = dict(self.valid_row)
            del bad[missing_key]
            self.assertInvalidDerive([bad], [], self.f1, self.t1, self.h1)
            self.assertInvalidDerive([self.valid_row], [bad], self.f1, self.t1, self.h1)

        extra = dict(self.valid_row)
        extra["extra"] = hex_id("baadf00d", 1)
        self.assertInvalidDerive([extra], [], self.f1, self.t1, self.h1, extra["extra"])
        self.assertInvalidDerive(
            [self.valid_row], [extra], self.f1, self.t1, self.h1, extra["extra"]
        )

    def test_invalid_hex_values_raise_value_error_without_leak(self) -> None:
        bad_values = [
            "BAADF00D" + "a" * 56,
            "baadf00d" + "0" * 55 + "F",
            "decafbad" + "0" * 55,
            "decafbad" + "0" * 57,
            "secretid" + "0" * 56,
            "0x" + "0" * 62,
            " " + "0" * 63,
            "0" * 63 + "\n",
            "",
            123456,
            None,
            True,
            b"0" * 64,
            float("nan"),
        ]
        f_other = hex_id("beefcafe", 9)
        t_other = hex_id("beefcafe", 10)
        h_other = hex_id("beefcafe", 11)

        for field in ("file", "target", "sha256"):
            for bad_val in bad_values:
                bad_target = dict(self.valid_row)
                bad_target[field] = bad_val
                extra = (
                    str(bad_val)
                    if isinstance(bad_val, str) and len(bad_val) > 4
                    else ""
                )
                self.assertInvalidDerive([bad_target], [], extra)

                bad_delivered = make_row(f_other, t_other, h_other)
                bad_delivered[field] = bad_val
                self.assertInvalidDerive([self.valid_row], [bad_delivered], extra)

    def test_conflicting_duplicate_within_targets_raises_value_error_without_leak(
        self,
    ) -> None:
        targets = [
            make_row(self.f1, self.t1, self.h1),
            make_row(self.f1, self.t1, self.h2),
        ]
        self.assertInvalidDerive(targets, [], self.f1, self.t1, self.h1, self.h2)

    def test_conflicting_duplicate_within_delivered_stale_and_fresh_raises_value_error(
        self,
    ) -> None:
        delivered = [
            make_row(self.f1, self.t1, self.h1),
            make_row(self.f1, self.t1, self.h2),
        ]
        self.assertInvalidDerive(
            [self.valid_row], delivered, self.f1, self.t1, self.h1, self.h2
        )

    def test_conflicting_duplicate_unrelated_delivered_raises_value_error_without_leak(
        self,
    ) -> None:
        f_other = hex_id("baadf00d", 7)
        t_other = hex_id("decafbad", 7)
        h_a = hex_id("beefcafe", 1)
        h_b = hex_id("beefcafe", 2)
        delivered = [
            make_row(f_other, t_other, h_a),
            make_row(f_other, t_other, h_b),
        ]
        self.assertInvalidDerive(
            [self.valid_row], delivered, f_other, t_other, h_a, h_b
        )


class TestCLISubprocess(LeakCheckMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.f1 = hex_id("deadbeef", 1)
        self.f2 = hex_id("deadbeef", 2)
        self.t1 = hex_id("cafebabe", 1)
        self.t2 = hex_id("cafebabe", 2)
        self.t3 = hex_id("cafebabe", 3)
        self.h1 = hex_id("feedface", 1)
        self.h2_cur = hex_id("feedface", 2)
        self.h2_stale = hex_id("feedface", 22)
        self.h3 = hex_id("feedface", 3)

    def test_cli_valid_stale_current_partial_overlap_dedup(self) -> None:
        f_extra = hex_id("baadf00d", 9)
        t_extra = hex_id("decafbad", 9)
        h_extra = hex_id("beefcafe", 9)
        payload = json.dumps(
            {
                "targets": [
                    make_row(self.f1, self.t1, self.h1),
                    make_row(self.f1, self.t1, self.h1),
                    make_row(self.f1, self.t2, self.h2_cur),
                    make_row(self.f2, self.t3, self.h3),
                ],
                "delivered": [
                    make_row(self.f1, self.t1, self.h1),
                    make_row(self.f1, self.t1, self.h1),
                    make_row(self.f1, self.t2, self.h2_stale),
                    make_row(f_extra, t_extra, h_extra),
                ],
            }
        )

        proc = run_cli(payload)

        self.assertEqual(
            proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace")
        )
        stdout = proc.stdout.decode("utf-8")
        stderr = proc.stderr.decode("utf-8")
        self.assertEqual(stderr, "")
        self.assertNoOpaqueLeak(stdout + stderr)
        data = json.loads(stdout)
        self.assertEqual(data, {"files": 2, "targets": 3, "verified": 1})

    def test_cli_empty_delivered_valid(self) -> None:
        payload = json.dumps(
            {
                "targets": [make_row(self.f1, self.t1, self.h1)],
                "delivered": [],
            }
        )

        proc = run_cli(payload)

        self.assertEqual(
            proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace")
        )
        self.assertEqual(proc.stderr, b"")
        stdout = proc.stdout.decode("utf-8")
        self.assertNoOpaqueLeak(stdout)
        self.assertEqual(json.loads(stdout), {"files": 1, "targets": 1, "verified": 0})

    def test_cli_rejects_duplicate_json_keys(self) -> None:
        row_json = json.dumps(make_row(self.f1, self.t1, self.h1))
        cases = [
            f'{{"targets":[{row_json}],"targets":[{row_json}],"delivered":[]}}',
            f'{{"targets":[{row_json}],"delivered":[],"delivered":[]}}',
            (
                '{"targets":[{"file":"'
                + self.f1
                + '","file":"'
                + self.f2
                + '","target":"'
                + self.t1
                + '","sha256":"'
                + self.h1
                + '"}],"delivered":[]}'
            ),
            (
                f'{{"targets":[{row_json}],"delivered":[{{"file":"'
                + self.f1
                + '","target":"'
                + self.t1
                + '","sha256":"'
                + self.h1
                + '","sha256":"'
                + self.h1
                + '"}}]}}'
            ),
        ]
        for raw in cases:
            self.assertCliFailure(raw)

    def test_cli_rejects_nonfinite_json_constants(self) -> None:
        row_json = json.dumps(make_row(self.f1, self.t1, self.h1))
        for constant in ("NaN", "Infinity", "-Infinity"):
            cases = [
                constant,
                f'{{"targets":{constant},"delivered":[]}}',
                f'{{"targets":[{row_json}],"delivered":{constant}}}',
                (
                    f'{{"targets":[{{"file":"{self.f1}","target":"{self.t1}",'
                    f'"sha256":{constant}}}],"delivered":[]}}'
                ),
                f'{{"targets":[{row_json}],"delivered":[],"x":{constant}}}',
            ]
            for raw in cases:
                self.assertCliFailure(raw)

    def test_cli_rejects_over_4mib_stdin(self) -> None:
        base = json.dumps(
            {"targets": [make_row(self.f1, self.t1, self.h1)], "delivered": []},
            separators=(",", ":"),
        ).encode("utf-8")
        pad_len = MAX_BYTES - len(base) + 1
        payload = (b" " * pad_len) + base
        self.assertEqual(len(payload), MAX_BYTES + 1)

        self.assertCliFailure(payload)

    def test_cli_rejects_over_10000_items_in_targets(self) -> None:
        targets = [
            make_row(self.f1, hex_id("cafebabe", i), self.h1)
            for i in range(MAX_ITEMS + 1)
        ]
        payload = json.dumps(
            {"targets": targets, "delivered": []}, separators=(",", ":")
        ).encode("utf-8")
        self.assertLess(len(payload), MAX_BYTES)

        self.assertCliFailure(payload)

    def test_cli_rejects_over_10000_items_in_delivered(self) -> None:
        delivered = [
            make_row(self.f1, hex_id("baadf00d", i), self.h1)
            for i in range(MAX_ITEMS + 1)
        ]
        payload = json.dumps(
            {
                "targets": [make_row(self.f1, self.t1, self.h1)],
                "delivered": delivered,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        self.assertLess(len(payload), MAX_BYTES)

        self.assertCliFailure(payload)

    def test_cli_rejects_invalid_inputs_and_never_leaks_opaque_ids(self) -> None:
        valid_row = make_row(self.f1, self.t1, self.h1)
        bad_hex_row = make_row(self.f1, "BAADF00D" + "a" * 56, self.h1)
        conflict_targets = [
            make_row(self.f1, self.t1, self.h1),
            make_row(self.f1, self.t1, self.h2_cur),
        ]
        conflict_delivered = [
            make_row(self.f1, self.t1, self.h2_stale),
            make_row(self.f1, self.t1, self.h2_cur),
        ]

        cases: list[bytes | str] = [
            b"",
            b"\xff\xfe\xfd",
            "{invalid json",
            "[]",
            "123",
            "null",
            json.dumps({"delivered": []}),
            json.dumps({"targets": [], "delivered": []}),
            json.dumps({"targets": None, "delivered": []}),
            json.dumps({"targets": [valid_row], "delivered": None}),
            json.dumps({"targets": [valid_row], "delivered": "bad"}),
            json.dumps({"targets": [valid_row], "delivered": [], "extra": 1}),
            json.dumps({"targets": [bad_hex_row], "delivered": []}),
            json.dumps({"targets": conflict_targets, "delivered": []}),
            json.dumps({"targets": [valid_row], "delivered": conflict_delivered}),
        ]
        for payload in cases:
            self.assertCliFailure(payload)


if __name__ == "__main__":
    unittest.main()
