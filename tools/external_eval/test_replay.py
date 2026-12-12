#!/usr/bin/env python3
"""Unit tests for the external unseen-commit replay harness (stdlib unittest)."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest

import replay


def run_git(cwd: str, args: list[str]) -> None:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GIT_")
    }
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["HOME"] = cwd
    env["XDG_CONFIG_HOME"] = cwd
    res = subprocess.run(
        ["git", "-c", "user.name=admin", "-c", "user.email=admin@example.invalid", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {args} failed: {res.stderr}")


class ReplayHarnessTests(unittest.TestCase):
    def test_failed_cases_stay_in_denominator(self) -> None:
        rows = [
            {
                "repository": "repo_a",
                "gold": ["src/b.py"],
                "git": ["src/b.py"],
                "ranked": ["src/b.py"],
                "failed": False,
                "truncated": False,
                "cache": {
                    "status": "fresh",
                    "target": "fresh",
                    "caller_coverage": "complete",
                },
                "recall_git_5": 1.0,
                "recall_git_10": 1.0,
                "mrr_git": 1.0,
                "recall_myelum_5": 1.0,
                "recall_myelum_10": 1.0,
                "mrr_myelum": 1.0,
                "elapsed_us": 10_000,
            },
            {
                "repository": "repo_a",
                "gold": ["src/c.py"],
                "git": ["src/c.py"],
                "ranked": [],
                "failed": True,
                "truncated": False,
                "cache": {"status": None, "target": None, "caller_coverage": None},
                "recall_git_5": 1.0,
                "recall_git_10": 1.0,
                "mrr_git": 1.0,
                "recall_myelum_5": 0.0,
                "recall_myelum_10": 0.0,
                "mrr_myelum": 0.0,
                "elapsed_us": 20_000,
            },
        ]
        summary = replay.summarize_results(rows, bootstrap_iters=200, seed=7)
        self.assertEqual(summary["total_cases"], 2)
        self.assertEqual(summary["failed_cases"], 1)
        self.assertEqual(summary["myelum"]["macro_recall_10"], 0.5)
        self.assertEqual(summary["git_baseline"]["macro_recall_10"], 1.0)
        self.assertEqual(summary["paired_bootstrap_within_repo_95ci"]["point_pp"], -50.0)

    def test_git_cochange_baseline_weights_and_live_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "src"), exist_ok=True)
            for name in ("seed.py", "live_partner.py", "deleted_partner.py"):
                with open(os.path.join(tmp, "src", name), "w", encoding="utf-8") as fh:
                    fh.write("x = 1\n")
            run_git(tmp, ["init", "-q"])
            run_git(tmp, ["add", "."])
            run_git(tmp, ["commit", "-q", "-m", "init"])

            for step in range(2):
                for name in ("seed.py", "live_partner.py"):
                    with open(os.path.join(tmp, "src", name), "w", encoding="utf-8") as fh:
                        fh.write(f"x = {step + 2}\n")
                run_git(tmp, ["add", "src/seed.py", "src/live_partner.py"])
                run_git(tmp, ["commit", "-q", "-m", f"live {step}"])

            for name in ("seed.py", "deleted_partner.py"):
                with open(os.path.join(tmp, "src", name), "w", encoding="utf-8") as fh:
                    fh.write("x = 99\n")
            run_git(tmp, ["add", "src/seed.py", "src/deleted_partner.py"])
            run_git(tmp, ["commit", "-q", "-m", "del partner"])
            run_git(tmp, ["rm", "-q", "src/deleted_partner.py"])
            run_git(tmp, ["commit", "-q", "-m", "remove deleted_partner"])

            env = replay.scrubbed_env(tmp)
            ranked = replay.git_cochange_baseline(tmp, "src/seed.py", env)
            self.assertEqual(ranked, ["src/live_partner.py"])

    def test_recall_and_mrr_math(self) -> None:
        gold = ["src/a.py", "tests/test_a.py"]
        ranked = ["src/x.py", "tests/test_a.py", "src/a.py"]
        self.assertEqual(replay.recall_at_k(gold, ranked, 10), 1.0)
        self.assertEqual(replay.recall_at_k(gold, ranked, 10, replay.is_eval_test_path), 1.0)
        self.assertEqual(
            replay.recall_at_k(gold, ranked, 10, lambda p: not replay.is_eval_test_path(p)),
            1.0,
        )
        self.assertEqual(replay.reciprocal_rank(gold, ranked, 10), 0.5)


if __name__ == "__main__":
    unittest.main()
