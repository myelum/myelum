#!/usr/bin/env python3
"""Unit tests for the external unseen-commit replay harness (stdlib unittest)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

EVAL_DIR = pathlib.Path(__file__).resolve().parent
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

import replay  # noqa: E402


def run_git(cwd: str, args: list[str]) -> str:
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
    return res.stdout.strip()


def _make_sample_repo(repo_dir: str) -> tuple[str, str]:
    """Create a 3-commit git repo and return (parent_sha, tip_sha) for the final commit."""
    os.makedirs(os.path.join(repo_dir, "src"), exist_ok=True)
    for name in ("seed.py", "partner.py"):
        with open(os.path.join(repo_dir, "src", name), "w", encoding="utf-8") as fh:
            fh.write("x = 1\n")
    run_git(repo_dir, ["init", "-q"])
    run_git(repo_dir, ["add", "."])
    run_git(repo_dir, ["commit", "-q", "-m", "init"])

    for step in (2, 3):
        for name in ("seed.py", "partner.py"):
            with open(os.path.join(repo_dir, "src", name), "w", encoding="utf-8") as fh:
                fh.write(f"x = {step}\n")
        run_git(repo_dir, ["add", "src/seed.py", "src/partner.py"])
        run_git(repo_dir, ["commit", "-q", "-m", f"step {step}"])

    tip = run_git(repo_dir, ["rev-parse", "HEAD"])
    parent = run_git(repo_dir, ["rev-parse", "HEAD^"])
    return parent, tip


def _write_fake_myelum(
    script_path: str,
    *,
    index_rc: int = 0,
    index_ok_json: bool = True,
    ranked_paths: list[str] | None = None,
) -> None:
    ranked_json = json.dumps([{"path": p} for p in (ranked_paths or [])])
    idx_out = json.dumps({"ok": index_ok_json, "data": {"skipped": {}}})
    imp_out = json.dumps(
        {
            "ok": True,
            "truncated": False,
            "data": {
                "items": [
                    {
                        "cacheStatus": "fresh",
                        "targetFreshness": "fresh",
                        "callerCoverage": "complete",
                        "coChanged": [],
                        "rankedBlast": json.loads(ranked_json),
                    }
                ]
            },
        }
    )
    body = f"""#!/usr/bin/env python3
import sys
args = sys.argv[1:]
if "init" in args:
    print('{{"ok": true}}')
    sys.exit(0)
if "index" in args:
    print({idx_out!r})
    sys.exit({index_rc})
if "impact" in args:
    print({imp_out!r})
    sys.exit(0)
sys.exit(2)
"""
    with open(script_path, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.chmod(script_path, os.stat(script_path).st_mode | stat.S_IXUSR)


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

    def test_git_oracle_errors_raise_instead_of_returning_empty(self) -> None:
        # 1. `git log` failure MUST raise RuntimeError, never silently return [].
        with mock.patch.object(
            replay,
            "run_cmd",
            return_value=subprocess.CompletedProcess(["git"], 128, stdout="", stderr="fatal: bad git"),
        ):
            with self.assertRaisesRegex(RuntimeError, "git log oracle failed"):
                replay.git_cochange_baseline("/tmp", "src/seed.py", {})

        # 2. `git diff-tree` failure MUST raise RuntimeError, never silently skip commit.
        responses = [
            subprocess.CompletedProcess(["git"], 0, stdout="deadbeef\n", stderr=""),
            subprocess.CompletedProcess(["git"], 128, stdout="", stderr="fatal: corrupt object"),
        ]
        with mock.patch.object(replay, "run_cmd", side_effect=responses):
            with self.assertRaisesRegex(RuntimeError, "git diff-tree oracle failed"):
                replay.git_cochange_baseline("/tmp", "src/seed.py", {})

    def test_load_manifest_rejects_malformed_and_duplicate_records(self) -> None:
        bad_payloads = [
            "",
            "{not valid json}\n",
            "[]\n",
            json.dumps({"commit": "abc", "seed": "a.py", "gold": ["b.py"]}) + "\n",
            json.dumps({"repository": "r", "seed": "a.py", "gold": ["b.py"]}) + "\n",
            json.dumps({"repository": "r", "commit": "abc", "gold": ["b.py"]}) + "\n",
            json.dumps({"repository": "r", "commit": "abc", "seed": "a.py", "gold": []}) + "\n",
            json.dumps({"repository": "r", "commit": "abc", "seed": "a.py", "gold": ["a.py"]}) + "\n",
            json.dumps({"repository": "r", "commit": "abc", "parent": "bad sha", "seed": "a.py", "gold": ["b.py"]}) + "\n",
            (
                json.dumps({"repository": "r", "commit": "abc", "seed": "a.py", "gold": ["b.py"]})
                + "\n"
                + json.dumps({"repository": "r", "commit": "abc", "seed": "a.py", "gold": ["c.py"]})
                + "\n"
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for idx, text in enumerate(bad_payloads):
                manifest = os.path.join(tmp, f"bad_{idx}.jsonl")
                with open(manifest, "w", encoding="utf-8") as fh:
                    fh.write(text)
                with self.subTest(case=idx):
                    with self.assertRaises(ValueError):
                        replay.load_manifest(manifest, None)

    def test_evaluate_case_validates_parent_and_scores_failed_index_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "repo")
            parent, tip = _make_sample_repo(repo)
            env = replay.scrubbed_env(os.path.join(tmp, "data"))
            good_bin = os.path.join(tmp, "good_myelum")
            _write_fake_myelum(good_bin, index_rc=0, ranked_paths=["src/partner.py"])

            # 1. Wrong supplied parent (e.g., tip itself = data leak!) MUST raise ValueError.
            bad_case = {
                "repository": "repo",
                "commit": tip,
                "parent": tip,
                "seed": "src/seed.py",
                "gold": ["src/partner.py"],
            }
            with self.assertRaisesRegex(ValueError, "parent mismatch"):
                replay.evaluate_case(good_bin, repo, bad_case, True, env)

            # 2. Failed indexing MUST force failed=True, ranked=[], recall=0.0 even if impact would succeed.
            bad_idx_bin = os.path.join(tmp, "bad_idx_myelum")
            _write_fake_myelum(bad_idx_bin, index_rc=1, ranked_paths=["src/partner.py"])
            valid_case = {
                "repository": "repo",
                "commit": tip,
                "parent": parent,
                "seed": "src/seed.py",
                "gold": ["src/partner.py"],
            }
            row = replay.evaluate_case(bad_idx_bin, repo, valid_case, True, env)
            self.assertFalse(row["index"]["ok"])
            self.assertTrue(row["failed"])
            self.assertEqual(row["fail_reason"], "index_exit_1")
            self.assertEqual(row["ranked"], [])
            self.assertEqual(row["recall_myelum_5"], 0.0)
            self.assertEqual(row["recall_myelum_10"], 0.0)
            self.assertEqual(row["mrr_myelum"], 0.0)
            self.assertEqual(row["recall_git_10"], 1.0)

            # 3. index returning ok=false JSON also forces failed=True and recall=0.0.
            bad_idx_json_bin = os.path.join(tmp, "bad_idx_json_myelum")
            _write_fake_myelum(bad_idx_json_bin, index_rc=0, index_ok_json=False, ranked_paths=["src/partner.py"])
            row2 = replay.evaluate_case(bad_idx_json_bin, repo, valid_case, False, env)
            self.assertFalse(row2["index"]["ok"])
            self.assertTrue(row2["failed"])
            self.assertEqual(row2["fail_reason"], "index_not_ok")
            self.assertEqual(row2["recall_myelum_10"], 0.0)

    def test_missing_repo_cases_and_short_denominators_fail_loudly(self) -> None:
        with self.assertRaisesRegex(ValueError, "empty evaluation results"):
            replay.summarize_results([])

        with tempfile.TemporaryDirectory() as tmp:
            repos_dir = os.path.join(tmp, "repos")
            repo_a = os.path.join(repos_dir, "repo_a")
            parent, tip = _make_sample_repo(repo_a)
            fake_bin = os.path.join(tmp, "myelum")
            _write_fake_myelum(fake_bin, ranked_paths=["src/partner.py"])

            # Manifest missing repo_b -> fails loudly.
            manifest = os.path.join(tmp, "manifest.jsonl")
            with open(manifest, "w", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "repository": "repo_a",
                            "commit": tip,
                            "parent": parent,
                            "seed": "src/seed.py",
                            "gold": ["src/partner.py"],
                        }
                    )
                    + "\n"
                )
            with self.assertRaisesRegex(ValueError, "0 cases for requested repository 'repo_b'"):
                replay.main(
                    [
                        "--myelum-bin", fake_bin,
                        "--repos-dir", repos_dir,
                        "--repos", "repo_a,repo_b",
                        "--cases-per-repo", "1",
                        "--manifest", manifest,
                    ]
                )

            # Manifest shorter than --cases-per-repo -> fails loudly.
            with self.assertRaisesRegex(ValueError, "only 1 cases for 'repo_a', expected at least 2"):
                replay.main(
                    [
                        "--myelum-bin", fake_bin,
                        "--repos-dir", repos_dir,
                        "--repos", "repo_a",
                        "--cases-per-repo", "2",
                        "--manifest", manifest,
                    ]
                )

            # Auto-selection yielding fewer commits than --cases-per-repo -> fails loudly.
            with self.assertRaisesRegex(ValueError, "selected only .* expected 10"):
                replay.main(
                    [
                        "--myelum-bin", fake_bin,
                        "--repos-dir", repos_dir,
                        "--repos", "repo_a",
                        "--cases-per-repo", "10",
                    ]
                )

    def test_promotion_gate_enforces_thresholds_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repos_dir = os.path.join(tmp, "repos")
            repo_a = os.path.join(repos_dir, "repo_a")
            parent, tip = _make_sample_repo(repo_a)
            manifest = os.path.join(tmp, "manifest.jsonl")
            with open(manifest, "w", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "repository": "repo_a",
                            "commit": tip,
                            "parent": parent,
                            "seed": "src/seed.py",
                            "gold": ["src/partner.py"],
                        }
                    )
                    + "\n"
                )

            # 1. --enforce-holdout-gate WITHOUT --exclude-manifest MUST fail loudly.
            good_bin = os.path.join(tmp, "good_myelum")
            _write_fake_myelum(good_bin, ranked_paths=["src/partner.py"])
            with self.assertRaisesRegex(ValueError, "requires at least one --exclude-manifest"):
                replay.main(
                    [
                        "--myelum-bin", good_bin,
                        "--repos-dir", repos_dir,
                        "--repos", "repo_a",
                        "--cases-per-repo", "1",
                        "--manifest", manifest,
                        "--bootstrap-iters", "100",
                        "--enforce-holdout-gate",
                    ]
                )

            # 2. Disjoint --exclude-manifest (parent commit, NOT tip) -> exit 0 + disjoint verified!
            disjoint_exclude = os.path.join(tmp, "exclude_disjoint.jsonl")
            with open(disjoint_exclude, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"repository": "repo_a", "commit": parent}) + "\n")
            summary_ok = os.path.join(tmp, "summary_ok.json")
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc_ok = replay.main(
                    [
                        "--myelum-bin", good_bin,
                        "--repos-dir", repos_dir,
                        "--repos", "repo_a",
                        "--cases-per-repo", "1",
                        "--manifest", manifest,
                        "--exclude-manifest", disjoint_exclude,
                        "--bootstrap-iters", "100",
                        "--out-summary", summary_ok,
                        "--enforce-holdout-gate",
                    ]
                )
            self.assertEqual(rc_ok, 0, msg=stderr_buf.getvalue())
            parsed_ok = json.loads(pathlib.Path(summary_ok).read_text(encoding="utf-8"))
            self.assertTrue(parsed_ok["promotion_gate"]["enforced"])
            self.assertTrue(parsed_ok["promotion_gate"]["passed"])
            self.assertTrue(parsed_ok["disjoint_from"]["verified"])
            self.assertEqual(parsed_ok["disjoint_from"]["overlap_commits"], 0)
            self.assertEqual(parsed_ok["disjoint_from"]["excluded_commits_total"], 1)

            # 3. Regressing binary (Myelum misses -> delta -100.0pp < -1.0pp) -> exit 2!
            bad_bin = os.path.join(tmp, "bad_myelum")
            _write_fake_myelum(bad_bin, ranked_paths=["src/wrong.py"])
            summary_fail = os.path.join(tmp, "summary_fail.json")
            stdout_buf2, stderr_buf2 = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf2), contextlib.redirect_stderr(stderr_buf2):
                rc_fail = replay.main(
                    [
                        "--myelum-bin", bad_bin,
                        "--repos-dir", repos_dir,
                        "--repos", "repo_a",
                        "--cases-per-repo", "1",
                        "--manifest", manifest,
                        "--bootstrap-iters", "100",
                        "--out-summary", summary_fail,
                        "--gate-ci-lo-pp", "-1.0",
                        "--gate-min-delta-pp", "0.0",
                    ]
                )
            self.assertEqual(rc_fail, 2)
            self.assertIn("PROMOTION GATE FAILED", stderr_buf2.getvalue())
            parsed_fail = json.loads(pathlib.Path(summary_fail).read_text(encoding="utf-8"))
            self.assertTrue(parsed_fail["promotion_gate"]["enforced"])
            self.assertFalse(parsed_fail["promotion_gate"]["passed"])
            self.assertEqual(len(parsed_fail["promotion_gate"]["failures"]), 2)

    def test_canonical_commit_dedup_and_holdout_disjointness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repos_dir = os.path.join(tmp, "repos")
            repo_a = os.path.join(repos_dir, "repo_a")
            parent, tip = _make_sample_repo(repo_a)
            env = replay.scrubbed_env(os.path.join(tmp, "data"))
            good_bin = os.path.join(tmp, "good_myelum")
            _write_fake_myelum(good_bin, ranked_paths=["src/partner.py"])

            # 1. Same commit represented by full SHA + short 8-char SHA MUST raise duplicate error!
            dup_cases = [
                {
                    "repository": "repo_a",
                    "commit": tip,
                    "parent": parent,
                    "seed": "src/seed.py",
                    "gold": ["src/partner.py"],
                },
                {
                    "repository": "repo_a",
                    "commit": tip[:8],
                    "parent": parent[:8],
                    "seed": "src/seed.py",
                    "gold": ["src/partner.py"],
                },
            ]
            with self.assertRaisesRegex(ValueError, "duplicate canonical commit"):
                replay.canonicalize_and_validate_cases("repo_a", repo_a, dup_cases, env)

            # 2. Overlapping --exclude-manifest (even via HEAD alias!) MUST fail loudly!
            manifest = os.path.join(tmp, "manifest.jsonl")
            with open(manifest, "w", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "repository": "repo_a",
                            "commit": tip[:10],
                            "parent": parent,
                            "seed": "src/seed.py",
                            "gold": ["src/partner.py"],
                        }
                    )
                    + "\n"
                )
            overlap_exclude = os.path.join(tmp, "exclude_overlap.jsonl")
            with open(overlap_exclude, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"repository": "repo_a", "commit": "HEAD"}) + "\n")
            with self.assertRaisesRegex(ValueError, "holdout overlap"):
                replay.main(
                    [
                        "--myelum-bin", good_bin,
                        "--repos-dir", repos_dir,
                        "--repos", "repo_a",
                        "--cases-per-repo", "1",
                        "--manifest", manifest,
                        "--exclude-manifest", overlap_exclude,
                        "--enforce-holdout-gate",
                    ]
                )

            # 3. Auto-selection skips excluded canonical commits (tip excluded -> picks parent).
            selected = replay.select_repo_cases(
                "repo_a",
                repo_a,
                tip,
                1,
                env,
                exclude_commits={tip},
            )
            self.assertEqual(len(selected), 1)
            self.assertEqual(selected[0]["commit"], parent)

            # 4. Path-aliased repo names (`./repo_a`) and ineffective exclude sets MUST fail loudly!
            aliased_exclude = os.path.join(tmp, "exclude_aliased.jsonl")
            with open(aliased_exclude, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"repository": "./repo_a", "commit": tip}) + "\n")
            with self.assertRaisesRegex(ValueError, "invalid repository identifier"):
                replay.main(
                    [
                        "--myelum-bin", good_bin,
                        "--repos-dir", repos_dir,
                        "--repos", "repo_a",
                        "--cases-per-repo", "1",
                        "--manifest", manifest,
                        "--exclude-manifest", aliased_exclude,
                        "--enforce-holdout-gate",
                    ]
                )

            with self.assertRaisesRegex(ValueError, "invalid repository identifier"):
                replay.main(
                    [
                        "--myelum-bin", good_bin,
                        "--repos-dir", repos_dir,
                        "--repos", "./repo_a",
                        "--cases-per-repo", "1",
                        "--manifest", manifest,
                    ]
                )

            unrelated_exclude = os.path.join(tmp, "exclude_unrelated.jsonl")
            with open(unrelated_exclude, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"repository": "other_repo", "commit": "0" * 40}) + "\n")
            with self.assertRaisesRegex(ValueError, "0 commits for evaluated repository 'repo_a'"):
                replay.main(
                    [
                        "--myelum-bin", good_bin,
                        "--repos-dir", repos_dir,
                        "--repos", "repo_a",
                        "--cases-per-repo", "1",
                        "--manifest", manifest,
                        "--exclude-manifest", unrelated_exclude,
                        "--enforce-holdout-gate",
                    ]
                )

            # 5. Symlink-aliased repo name in --exclude-manifest MUST still catch overlap even when
            #    another disjoint exclusion keeps repo_a's exclusion set non-empty!
            repo_alias = os.path.join(repos_dir, "repo_alias")
            os.symlink(repo_a, repo_alias)
            symlink_exclude = os.path.join(tmp, "exclude_symlink_alias.jsonl")
            with open(symlink_exclude, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"repository": "repo_a", "commit": parent}) + "\n")
                fh.write(json.dumps({"repository": "repo_alias", "commit": tip[:8]}) + "\n")
            with self.assertRaisesRegex(ValueError, "holdout overlap"):
                replay.main(
                    [
                        "--myelum-bin", good_bin,
                        "--repos-dir", repos_dir,
                        "--repos", "repo_a",
                        "--cases-per-repo", "1",
                        "--manifest", manifest,
                        "--exclude-manifest", symlink_exclude,
                        "--enforce-holdout-gate",
                    ]
                )

            # 6. Renamed/unmapped repo entry sharing an actual commit SHA MUST also catch overlap!
            renamed_exclude = os.path.join(tmp, "exclude_renamed.jsonl")
            with open(renamed_exclude, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"repository": "repo_a", "commit": parent}) + "\n")
                fh.write(json.dumps({"repository": "renamed_external", "commit": tip}) + "\n")
            with self.assertRaisesRegex(ValueError, "holdout overlap"):
                replay.main(
                    [
                        "--myelum-bin", good_bin,
                        "--repos-dir", repos_dir,
                        "--repos", "repo_a",
                        "--cases-per-repo", "1",
                        "--manifest", manifest,
                        "--exclude-manifest", renamed_exclude,
                        "--enforce-holdout-gate",
                    ]
                )


if __name__ == "__main__":
    unittest.main()
