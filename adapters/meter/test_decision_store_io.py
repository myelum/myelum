from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import decision_store as ds

_STUB = SimpleNamespace(
    remember=lambda scope, key, choice, req, ev, chk, now, ttl: {
        "scope": scope,
        "key": key,
        "choice": choice,
        "now": now,
        "ttl": ttl,
    },
    recall=lambda rec, scope, key, req, ev, chk, now: {
        "status": "reuse",
        "reason": "ok",
        "choice": rec["choice"],
    },
)


class DecisionStoreIOTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = Path(self._td.name).resolve()
        os.chmod(self.dir, 0o700)

    def tearDown(self):
        self._td.cleanup()

    def _write_entry(self, scope: str, key: str, data: bytes) -> Path:
        path = self.dir / ds._entry_name(scope, key)
        path.write_bytes(data)
        os.chmod(path, 0o600)
        return path

    def test_deeply_nested_corrupt_json(self):
        self._write_entry("s", "k", b"[" * 10000 + b"]" * 10000)
        res = ds.lookup(self.dir, "s", "k", {}, {}, {}, 100)
        self.assertEqual(
            res, {"status": "review", "reason": "corrupt_file", "choice": ""}
        )

    def test_duplicate_keys_corrupt(self):
        self._write_entry("s", "k", b'{"a":1,"a":2}')
        res = ds.lookup(self.dir, "s", "k", {}, {}, {}, 100)
        self.assertEqual(
            res, {"status": "review", "reason": "corrupt_file", "choice": ""}
        )

    def test_unsafe_directory_lookup(self):
        want = {"status": "review", "reason": "unsafe_directory", "choice": ""}
        self.assertEqual(ds.lookup(Path("relative"), "s", "k", {}, {}, {}, 100), want)
        self.assertEqual(
            ds.lookup(self.dir / ".." / self.dir.name, "s", "k", {}, {}, {}, 100), want
        )
        self.assertEqual(
            ds.lookup(self.dir / "missing", "s", "k", {}, {}, {}, 100), want
        )
        bad = self.dir / "badmode"
        bad.mkdir(mode=0o755)
        os.chmod(bad, 0o755)
        self.assertEqual(ds.lookup(bad, "s", "k", {}, {}, {}, 100), want)
        link = self.dir / "linkdir"
        link.symlink_to(self.dir)
        self.assertEqual(ds.lookup(link, "s", "k", {}, {}, {}, 100), want)

    def test_tempfile_collision_preserves_existing(self):
        existing = self.dir / ".tmp.deadbeef"
        existing.write_bytes(b"keep-me")
        os.chmod(existing, 0o600)
        with (
            patch.object(ds, "_MEMORY", _STUB),
            patch.object(ds.secrets, "token_hex", return_value="deadbeef"),
            self.assertRaises(FileExistsError),
        ):
            ds.save(self.dir, "s", "k", "c1", {}, {}, {}, 100, 60)
        self.assertTrue(existing.exists())
        self.assertEqual(existing.read_bytes(), b"keep-me")
        self.assertFalse((self.dir / ds._entry_name("s", "k")).exists())

    def test_consecutive_saves_overwrite(self):
        with patch.object(ds, "_MEMORY", _STUB):
            ds.save(self.dir, "s", "k", "first", {}, {}, {}, 100, 60)
            ds.save(self.dir, "s", "k", "second", {}, {}, {}, 101, 60)
            res = ds.lookup(self.dir, "s", "k", {}, {}, {}, 102)
        self.assertEqual(res, {"status": "reuse", "reason": "ok", "choice": "second"})
        self.assertEqual(
            [x.name for x in self.dir.iterdir()], [ds._entry_name("s", "k")]
        )


if __name__ == "__main__":
    unittest.main()
