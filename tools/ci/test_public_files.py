"""Check public metadata without logging filenames, paths or credential values."""

import json
import subprocess
import unittest
from pathlib import Path, PureWindowsPath

ROOT = Path(__file__).resolve().parents[2]
ORACLE = ROOT / "tools" / "rsi_oracle"


def portable(value):
    """Reject absolute paths, drive-relative paths and parent directory escapes."""
    if not isinstance(value, str) or not value or "\x00" in value:
        return False
    path = PureWindowsPath(value)
    return bool(path.parts) and not path.anchor and ".." not in path.parts


class PublicFiles(unittest.TestCase):
    def test_public_benchmark_paths(self):
        for split in ("train", "holdout"):
            corpus = json.loads((ORACLE / f"corpus_{split}.json").read_bytes())
            for index, case in enumerate(corpus["cases"]):
                name = case["snapshot_dir"]
                self.assertTrue(portable(name) and "/" not in name and "\\" not in name,
                                f"Use only the snapshot directory name in {split} case {index}")
        baseline = json.loads((ORACLE / "baseline.json").read_bytes())
        self.assertTrue(portable(baseline["binary"]), "Use a relative benchmark binary path")

    def test_portable(self):
        for bad in ("/tmp/snap", "D:/src", "D:snap", r"\\host\share", "../snap", r"a\..\b", "", "."):
            self.assertFalse(portable(bad))
        self.assertTrue(portable("target/release/myelum"))

    def test_no_tracked_local_files(self):
        # Read only repository rules, independent of global and local Git excludes.
        ignored = subprocess.check_output(
            ["git", "ls-files", "-ci", "-z", "--exclude-per-directory=.gitignore"], cwd=ROOT,
        )
        self.assertFalse(bool(ignored), "Run git ls-files -ci --exclude-per-directory=.gitignore locally")
