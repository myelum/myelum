from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import workspace_hint
from workspace_hint import NO_GIT_WORKTREE_HINT, add_workspace_hint


def _cp(
    returncode: int, stdout: bytes = b"", stderr: bytes = b""
) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(
        args=["git"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


class WorkspaceHintTests(unittest.TestCase):
    def test_empty_or_whitespace_guidance_unchanged(self) -> None:
        with mock.patch("workspace_hint.subprocess.run") as run_mock:
            self.assertEqual(add_workspace_hint("", Path("/tmp")), "")
            self.assertEqual(add_workspace_hint("   \n\t ", Path("/tmp")), "   \n\t ")
            run_mock.assert_not_called()

    def test_relative_or_invalid_cwd_unchanged(self) -> None:
        guidance = "Keep edits focused."
        with mock.patch("workspace_hint.subprocess.run") as run_mock:
            for bad_cwd in (".", "relative/path", "", None, True, "/tmp/bad\x00dir"):
                self.assertEqual(add_workspace_hint(guidance, bad_cwd), guidance)
            run_mock.assert_not_called()

    def test_confirmed_missing_git_worktree_appends_hint_with_safe_subprocess(
        self,
    ) -> None:
        guidance = "Check unit tests after edits."
        cwd = Path("/tmp/non_git_workspace_probe")
        stderr = (
            b"fatal: not a git repository (or any of the parent directories): .git\n"
        )
        with mock.patch(
            "workspace_hint.subprocess.run", return_value=_cp(128, b"", stderr)
        ) as run_mock:
            result = add_workspace_hint(guidance, cwd)

        self.assertEqual(result, f"{guidance}\n{NO_GIT_WORKTREE_HINT}")
        self.assertNotIn(str(cwd), result)
        self.assertNotIn("fatal:", result)
        self.assertNotIn("not a git repository", result)

        run_mock.assert_called_once()
        cmd = run_mock.call_args.args[0]
        kwargs = run_mock.call_args.kwargs
        self.assertEqual(
            cmd, ["git", "-C", os.fspath(cwd), "rev-parse", "--is-inside-work-tree"]
        )
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertLessEqual(kwargs["timeout"], 1.0)
        self.assertFalse(kwargs["check"])
        self.assertEqual(kwargs["env"]["LC_ALL"], "C")
        self.assertEqual(kwargs["env"]["LANG"], "C")
        self.assertEqual(kwargs["env"]["LANGUAGE"], "C")
        self.assertEqual(kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(kwargs["env"]["GIT_ALLOW_PROTOCOL"], "")

    def test_confirmed_missing_git_worktree_mount_boundary_two_lines(self) -> None:
        guidance = "Check unit tests."
        cwd = Path("/tmp/non_git_mount_probe")
        stderr = (
            b"fatal: not a git repository (or any parent up to mount point /tmp)\n"
            b"Stopping at filesystem boundary (GIT_DISCOVERY_ACROSS_FILESYSTEM not set).\n"
        )
        with mock.patch(
            "workspace_hint.subprocess.run", return_value=_cp(128, b"", stderr)
        ):
            result = add_workspace_hint(guidance, cwd)
        self.assertEqual(result, f"{guidance}\n{NO_GIT_WORKTREE_HINT}")
        self.assertNotIn("/tmp", result)
        self.assertNotIn("Stopping at filesystem boundary", result)

    def test_preserves_trailing_newline_and_is_idempotent(self) -> None:
        guidance = "Check unit tests.\n"
        cwd = Path("/tmp/non_git_idempotent")
        stderr = (
            b"fatal: not a git repository (or any of the parent directories): .git\n"
        )
        with mock.patch(
            "workspace_hint.subprocess.run", return_value=_cp(128, b"", stderr)
        ) as run_mock:
            once = add_workspace_hint(guidance, cwd)
            twice = add_workspace_hint(once, cwd)
        self.assertEqual(once, f"{guidance}{NO_GIT_WORKTREE_HINT}\n")
        self.assertEqual(twice, once)
        run_mock.assert_called_once()

    def test_inside_git_worktree_unchanged(self) -> None:
        guidance = "Check unit tests."
        with mock.patch(
            "workspace_hint.subprocess.run", return_value=_cp(0, b"true\n", b"")
        ):
            self.assertEqual(
                add_workspace_hint(guidance, Path("/tmp/in_git")), guidance
            )

    def test_timeout_and_oserror_unchanged(self) -> None:
        guidance = "Check unit tests."
        with mock.patch(
            "workspace_hint.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["git"], timeout=1.0),
        ):
            self.assertEqual(add_workspace_hint(guidance, Path("/tmp/slow")), guidance)
        with mock.patch(
            "workspace_hint.subprocess.run", side_effect=FileNotFoundError("git")
        ):
            self.assertEqual(add_workspace_hint(guidance, Path("/tmp/nogit")), guidance)

    def test_suspicious_errors_or_unexpected_output_unchanged(self) -> None:
        guidance = "Check unit tests."
        cwd = Path("/tmp/suspicious_probe")
        cases = [
            _cp(
                128,
                b"",
                b"fatal: detected dubious ownership in repository at '/tmp/x'\n",
            ),
            _cp(
                128,
                b"",
                b"fatal: cannot change to '/tmp/x': No such file or directory\n",
            ),
            _cp(128, b"", b"fatal: not a git repository; permission denied\n"),
            _cp(128, b"", b"warning: bad config\nfatal: not a git repository\n"),
            _cp(
                128, b"", b"fatal: not a git repository\nfatal: unable to read config\n"
            ),
            _cp(
                128, b"", b"fatal: not a git repository\nerror: something went wrong\n"
            ),
            _cp(128, b"true\n", b"fatal: not a git repository\n"),
            _cp(1, b"", b"fatal: not a git repository\n"),
            _cp(127, b"", b"fatal: not a git repository\n"),
        ]
        for proc in cases:
            with mock.patch("workspace_hint.subprocess.run", return_value=proc):
                self.assertEqual(add_workspace_hint(guidance, cwd), guidance)

    @unittest.skipIf(shutil.which("git") is None, "git not installed")
    def test_real_git_and_non_git_directories(self) -> None:
        guidance = "Verify edits locally."
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "repo"
            repo_dir.mkdir()
            init = subprocess.run(
                ["git", "-C", os.fspath(repo_dir), "init", "-q"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
            )
            self.assertEqual(init.returncode, 0)
            self.assertEqual(add_workspace_hint(guidance, repo_dir), guidance)

        with tempfile.TemporaryDirectory() as td:
            plain_dir = Path(td)
            probe = subprocess.run(
                [
                    "git",
                    "-C",
                    os.fspath(plain_dir),
                    "rev-parse",
                    "--is-inside-work-tree",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                env=workspace_hint._git_env(),
            )
            if probe.returncode == 128 and b"not a git repository" in probe.stderr:
                result = add_workspace_hint(guidance, plain_dir)
                self.assertEqual(result, f"{guidance}\n{NO_GIT_WORKTREE_HINT}")
                self.assertNotIn(os.fspath(plain_dir), result)
                self.assertNotIn("not a git repository", result)


if __name__ == "__main__":
    unittest.main()
