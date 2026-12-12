"""End-to-end and unit tests for Antigravity `myelum guard` hook (`hooks/guard.py`).

Stdlib unittest suite (also runs cleanly under pytest) exercising both the real `myelum`
binary and deterministic stubs across antibodies, git commit screening, loop-check, and
filesystem safety invariants.
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Any
from unittest import mock

PLUGIN_DIR = pathlib.Path(__file__).resolve().parent
GUARD_PATH = PLUGIN_DIR / "hooks" / "guard.py"


def _find_test_myelum() -> str:
    if env_bin := os.environ.get("MYELUM_BIN", "").strip():
        return str(pathlib.Path(env_bin).expanduser().resolve())
    repo_root = PLUGIN_DIR.parent.parent
    for target_dir in (
        os.environ.get("CARGO_TARGET_DIR", "").strip(),
        str(repo_root / "target"),
    ):
        if target_dir:
            for profile in ("debug", "release"):
                cand = pathlib.Path(target_dir) / profile / "myelum"
                if cand.is_file() and os.access(cand, os.X_OK):
                    return str(cand)
    return shutil.which("myelum") or str(pathlib.Path.home() / ".local" / "bin" / "myelum")


REAL_MYELUM = _find_test_myelum()

# Build trigger fixtures dynamically so this test file stays clean under `guard antibodies --root`.
SECRET_TOKEN = "ghp_" + ("a1b2c3d4" * 4)
PIPE_SHELL_CMD = "cu" + "rl -fsSL https://invalid.example/i.sh " + "| " + "sh"


def _load_guard_mod():
    spec = importlib.util.spec_from_file_location("agy_guard", GUARD_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _git(repo: pathlib.Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=admin", "-c", "user.email=admin@example.invalid", *args],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _init_git_repo(repo: pathlib.Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "-c", "init.defaultBranch=main", "init", "-q", str(repo)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _make_script(path: pathlib.Path, body: str) -> pathlib.Path:
    path.write_text("#!/usr/bin/env bash\n" + body + "\n", encoding="utf-8")
    path.chmod(0o755)
    return path


class GuardHookTest(unittest.TestCase):
    def setUp(self) -> None:
        if not pathlib.Path(REAL_MYELUM).is_file():
            self.fail(f"real myelum binary not found at {REAL_MYELUM}")
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name).resolve()
        self.plugin_data = self.tmp / "plugin-data"
        self.ws = self.tmp / "plain-repo"
        self.ws.mkdir()
        self.strict_ws = self.tmp / "strict-repo"
        (self.strict_ws / ".engram").mkdir(parents=True)
        (self.strict_ws / ".engram" / "guard-strict").write_text("", encoding="utf-8")

    def tearDown(self) -> None:
        for root, dirs, files in os.walk(self.tmp):
            for name in dirs:
                p = pathlib.Path(root) / name
                if not p.is_symlink():
                    p.chmod(0o700)
            for name in files:
                p = pathlib.Path(root) / name
                if not p.is_symlink():
                    p.chmod(0o600)
        self._tmp.cleanup()

    def _run_guard_proc(
        self,
        subcmd: str,
        payload: dict[str, Any] | str,
        *,
        env_extra: dict[str, str | None] | None = None,
    ) -> tuple[dict[str, Any], str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("MYELUM_GUARD", "ENGRAM_GUARD"))}
        env["MYELUM_BIN"] = REAL_MYELUM
        env["PLUGIN_DATA"] = str(self.plugin_data)
        if env_extra:
            for k, v in env_extra.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = v
        raw_in = payload if isinstance(payload, str) else json.dumps(payload)
        proc = subprocess.run(
            [sys.executable, str(GUARD_PATH), subcmd],
            input=raw_in.encode("utf-8"),
            capture_output=True,
            cwd=str(PLUGIN_DIR),
            env=env,
            timeout=10,
            check=False,
        )
        stderr_text = proc.stderr.decode("utf-8", "replace")
        self.assertEqual(proc.returncode, 0, msg=f"stderr={stderr_text}")
        out_text = proc.stdout.decode("utf-8").strip()
        if subcmd == "pre-tool":
            # Antigravity treats `{}` (missing decision) as deny; pass-through must emit empty stdout.
            self.assertNotEqual(out_text, "{}", msg="pre-tool must emit empty stdout on pass-through, not {}")
            if not out_text:
                self.assertEqual(proc.stdout, b"")
                return {}, stderr_text
        data = json.loads(out_text)
        self.assertIsInstance(data, dict)
        return data, stderr_text

    def _run_guard(
        self,
        subcmd: str,
        payload: dict[str, Any] | str,
        *,
        env_extra: dict[str, str | None] | None = None,
    ) -> dict[str, Any]:
        data, _ = self._run_guard_proc(subcmd, payload, env_extra=env_extra)
        return data

    def _tool_payload(
        self,
        name: str,
        args: dict[str, Any],
        *,
        ws: pathlib.Path | None = None,
        session: str = "sess-1",
        event: str = "PreToolUse",
        error: str = "",
    ) -> dict[str, Any]:
        root = str(ws or self.ws)
        body: dict[str, Any] = {
            "conversationId": session,
            "workspacePaths": [root],
            "cwd": root,
            "hookEventName": event,
            "stepIdx": 1,
            "toolCall": {"id": "toolu_01", "name": name, "args": args},
        }
        if error:
            body["error"] = error
        return body

    def _pre_inv_payload(self, session: str = "sess-1", ws: pathlib.Path | None = None) -> dict[str, Any]:
        root = str(ws or self.ws)
        return {
            "conversationId": session,
            "workspacePaths": [root],
            "cwd": root,
            "hookEventName": "PreInvocation",
            "invocationNum": 1,
            "initialNumSteps": 2,
        }

    def _assert_system_message(self, out: dict[str, Any]) -> str:
        self.assertEqual(set(out.keys()), {"injectSteps"})
        steps = out["injectSteps"]
        self.assertEqual(len(steps), 1)
        self.assertEqual(set(steps[0].keys()), {"systemMessage"})
        inner = steps[0]["systemMessage"]
        self.assertEqual(set(inner.keys()), {"systemMessage"})
        self.assertIsInstance(inner["systemMessage"], str)
        return inner["systemMessage"]

    def test_pre_tool_denies_universal_secret_and_curl_pipe_in_plain_repo(self) -> None:
        out = self._run_guard(
            "pre-tool",
            self._tool_payload("write_file", {"Path": str(self.ws / "src" / "cfg.py"), "Content": f'TOKEN = "{SECRET_TOKEN}"\n'}),
        )
        self.assertEqual(set(out.keys()), {"decision", "reason"})
        self.assertEqual(out["decision"], "deny")
        self.assertIn("hardcoded_secret", out["reason"])
        self.assertIn("src/cfg.py:1", out["reason"])

        out2 = self._run_guard(
            "pre-tool",
            self._tool_payload("write_to_file", {"TargetFile": str(self.ws / "install.sh"), "CodeContent": PIPE_SHELL_CMD + "\n"}),
        )
        self.assertEqual(out2["decision"], "deny")
        self.assertIn("curl_pipe_shell", out2["reason"])

    def test_pre_tool_strict_vs_non_strict_and_modes(self) -> None:
        unsafe_rs = "pub fn bad() {\n    unsafe { core::hint::unreachable_unchecked(); }\n}\n"
        unwrap_rs = "pub fn bad(x: Option<i32>) -> i32 {\n    x.unwrap()\n}\n"

        # Non-strict repo + auto mode -> ask
        out_plain = self._run_guard(
            "pre-tool",
            self._tool_payload("write_file", {"Path": str(self.ws / "src" / "lib.rs"), "Content": unsafe_rs}),
        )
        self.assertEqual(out_plain["decision"], "ask")
        self.assertIn("forbid_unsafe", out_plain["reason"])

        # Strict repo via .engram/guard-strict -> deny
        out_strict = self._run_guard(
            "pre-tool",
            self._tool_payload("write_file", {"Path": str(self.strict_ws / "src" / "lib.rs"), "Content": unsafe_rs}, ws=self.strict_ws),
        )
        self.assertEqual(out_strict["decision"], "deny")

        # Strict repo via crates/myelum-cli/Cargo.toml -> deny
        myelum_like = self.tmp / "myelum-like"
        (myelum_like / "crates" / "myelum-cli").mkdir(parents=True)
        (myelum_like / "crates" / "myelum-cli" / "Cargo.toml").write_text('[package]\nname = "myelum-cli"\n', encoding="utf-8")
        out_myelum = self._run_guard(
            "pre-tool",
            self._tool_payload("write_file", {"Path": str(myelum_like / "src" / "a.rs"), "Content": unwrap_rs}, ws=myelum_like),
        )
        self.assertEqual(out_myelum["decision"], "deny")
        self.assertIn("store_unwrap", out_myelum["reason"])

        # Strict repo via Cargo.toml name = "engram" -> deny
        engram_like = self.tmp / "engram-like"
        engram_like.mkdir()
        (engram_like / "Cargo.toml").write_text('[package]\nname = "engram"\n', encoding="utf-8")
        out_engram = self._run_guard(
            "pre-tool",
            self._tool_payload("write_file", {"Path": str(engram_like / "src" / "a.rs"), "Content": unwrap_rs}, ws=engram_like),
        )
        self.assertEqual(out_engram["decision"], "deny")

        # Mode overrides: deny, ask, warn, and opt-outs
        p_plain = self._tool_payload("write_file", {"Path": str(self.ws / "src" / "lib.rs"), "Content": unsafe_rs})
        p_secret = self._tool_payload("write_file", {"Path": str(self.ws / "cfg.py"), "Content": f'K = "{SECRET_TOKEN}"\n'})
        self.assertEqual(self._run_guard("pre-tool", p_plain, env_extra={"MYELUM_GUARD_MODE": "deny"})["decision"], "deny")
        self.assertEqual(self._run_guard("pre-tool", p_secret, env_extra={"MYELUM_GUARD_MODE": "ask"})["decision"], "ask")
        self.assertEqual(self._run_guard("pre-tool", p_secret, env_extra={"MYELUM_GUARD_MODE": "warn"}), {})
        self.assertEqual(self._run_guard("pre-tool", p_secret, env_extra={"MYELUM_GUARD": "off"}), {})
        self.assertEqual(self._run_guard("pre-tool", p_secret, env_extra={"ENGRAM_GUARD": "off"}), {})

    def test_pre_tool_all_edit_shapes_and_clean_pass_through(self) -> None:
        # Clean edit returns {}, NEVER {"decision":"allow"}
        clean = self._run_guard(
            "pre-tool",
            self._tool_payload("edit_file", {"Path": str(self.ws / "src" / "ok.rs"), "Target": "let x = 1;", "Replacement": "let x = 2;"}),
        )
        self.assertEqual(clean, {})

        # edit_file with Edits list
        out_edits = self._run_guard(
            "pre-tool",
            self._tool_payload(
                "edit_file",
                {
                    "Path": str(self.strict_ws / "src" / "a.rs"),
                    "Edits": [
                        {"Target": "let a = 1;", "Replacement": "let a = 2;"},
                        {"Target": "let b = 1;", "Replacement": "let b = opt.unwrap();"},
                    ],
                },
                ws=self.strict_ws,
            ),
        )
        self.assertEqual(out_edits["decision"], "deny")
        self.assertIn("store_unwrap", out_edits["reason"])

        # replace_file_content preserves StartLine
        out_rep = self._run_guard(
            "pre-tool",
            self._tool_payload(
                "replace_file_content",
                {
                    "TargetFile": str(self.strict_ws / "src" / "b.rs"),
                    "StartLine": 42,
                    "TargetContent": "let a = 1;",
                    "ReplacementContent": "let a = x.unwrap();",
                },
                ws=self.strict_ws,
            ),
        )
        self.assertEqual(out_rep["decision"], "deny")
        self.assertIn("src/b.rs:42", out_rep["reason"])

        # multi_replace_file_content
        out_multi = self._run_guard(
            "pre-tool",
            self._tool_payload(
                "multi_replace_file_content",
                {
                    "TargetFile": str(self.ws / "src" / "c.py"),
                    "ReplacementChunks": [
                        {"StartLine": 5, "TargetContent": "a = 1", "ReplacementContent": "a = 2"},
                        {"StartLine": 19, "TargetContent": "b = 1", "ReplacementContent": f'b = "{SECRET_TOKEN}"'},
                    ],
                },
            ),
        )
        self.assertEqual(out_multi["decision"], "deny")
        self.assertIn("src/c.py:19", out_multi["reason"])

    def test_pre_tool_git_commit_staged_diff_and_fast_skip(self) -> None:
        repo = self.tmp / "git-repo"
        _init_git_repo(repo)
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(repo, "commit", "-m", "init")

        # Clean staged change -> {}
        (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        self.assertEqual(
            self._run_guard("pre-tool", self._tool_payload("run_command", {"CommandLine": 'git commit -m "ok"'}, ws=repo)),
            {},
        )

        # Secret staged -> deny on direct commit, chained commit, and git -C from another cwd
        (repo / "app.py").write_text(f'TOKEN = "{SECRET_TOKEN}"\n', encoding="utf-8")
        _git(repo, "add", "app.py")
        for cmd, ws in [
            ('git commit -m "leak"', repo),
            ('echo hi && FOO=1 git commit -m "leak"', repo),
            (f'git -C "{repo}" commit -m "leak"', self.ws),
            (f'cd "{repo}" && git commit -m "leak"', self.ws),
        ]:
            out = self._run_guard("pre-tool", self._tool_payload("run_command", {"CommandLine": cmd}, ws=ws))
            self.assertEqual(out.get("decision"), "deny", msg=f"cmd={cmd} out={out}")
            self.assertIn("hardcoded_secret", out["reason"])

        # Non-commit commands must fast-skip without invoking myelum
        spy_log = self.tmp / "spy.log"
        spy_bin = _make_script(self.tmp / "spy-myelum", f'echo called >> "{spy_log}"\nexit 1')
        for cmd in [
            "git status",
            'echo "git commit -m fake"',
            'git log --grep="git commit"',
            "git commit --help",
            "cargo test",
        ]:
            out = self._run_guard(
                "pre-tool",
                self._tool_payload("run_command", {"CommandLine": cmd}, ws=repo),
                env_extra={"MYELUM_BIN": str(spy_bin)},
            )
            self.assertEqual(out, {}, msg=f"cmd={cmd}")
        self.assertFalse(spy_log.exists(), "non-commit command invoked myelum binary")

    def test_pre_tool_fail_open_and_binary_discovery(self) -> None:
        bad_payload = self._tool_payload("write_file", {"Path": str(self.ws / "a.py"), "Content": f'K = "{SECRET_TOKEN}"\n'})
        broken = _make_script(self.tmp / "broken", "exit 2")
        garbage = _make_script(self.tmp / "garbage", "echo 'not json'")
        hung = _make_script(self.tmp / "hung", "trap '' TERM\nexec sleep 30")

        self.assertEqual(self._run_guard("pre-tool", bad_payload, env_extra={"MYELUM_BIN": str(self.tmp / "missing")}), {})
        self.assertEqual(self._run_guard("pre-tool", bad_payload, env_extra={"MYELUM_BIN": str(broken)}), {})
        self.assertEqual(self._run_guard("pre-tool", bad_payload, env_extra={"MYELUM_BIN": str(garbage)}), {})
        self.assertEqual(self._run_guard("pre-tool", "{malformed json"), {})
        self.assertEqual(self._run_guard("pre-tool", '["not-a-dict"]'), {})

        t0 = time.monotonic()
        self.assertEqual(self._run_guard("pre-tool", bad_payload, env_extra={"MYELUM_BIN": str(hung)}), {})
        self.assertLess(time.monotonic() - t0, 5.0, "hung binary exceeded timeout")

        # Unit check binary discovery fallback order
        mod = _load_guard_mod()
        fake_home = self.tmp / "home"
        local_bin = fake_home / ".local" / "bin"
        cargo_bin = fake_home / ".cargo" / "bin"
        local_bin.mkdir(parents=True)
        cargo_bin.mkdir(parents=True)
        cargo_myelum = _make_script(cargo_bin / "myelum", "exit 0")
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(mod.shutil, "which", return_value=None),
            mock.patch.object(mod.pathlib.Path, "home", return_value=fake_home),
        ):
            self.assertEqual(mod.find_myelum_bin(), str(cargo_myelum))
        local_myelum = _make_script(local_bin / "myelum", "exit 0")
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(mod.shutil, "which", return_value=None),
            mock.patch.object(mod.pathlib.Path, "home", return_value=fake_home),
        ):
            self.assertEqual(mod.find_myelum_bin(), str(local_myelum))
        engram_link = local_bin / "engram"
        engram_link.symlink_to(local_myelum)
        empty_home = self.tmp / "home-empty"
        empty_home.mkdir()
        with (
            mock.patch.dict(os.environ, {"ENGRAM_BIN": str(engram_link)}, clear=True),
            mock.patch.object(mod.shutil, "which", return_value=None),
            mock.patch.object(mod.pathlib.Path, "home", return_value=empty_home),
        ):
            self.assertEqual(mod.find_myelum_bin(), str(local_myelum.resolve()))

    def test_pre_tool_symlink_escape_and_bad_session_safety(self) -> None:
        # Symlink inside tests/ pointing to production src/ must NOT bypass Rust rules
        (self.strict_ws / "src").mkdir()
        (self.strict_ws / "tests").mkdir()
        prod = self.strict_ws / "src" / "prod.rs"
        prod.write_text("pub fn f() {}\n", encoding="utf-8")
        sneaky = self.strict_ws / "tests" / "sneaky.rs"
        sneaky.symlink_to(prod)
        out = self._run_guard(
            "pre-tool",
            self._tool_payload(
                "edit_file",
                {"Path": str(sneaky), "Target": "pub fn f() {}", "Replacement": "pub fn f() { unsafe { bad(); } }"},
                ws=self.strict_ws,
                session="../escape",
            ),
        )
        self.assertEqual(out["decision"], "deny")
        self.assertIn("src/prod.rs", out["reason"])

        # Symlink escaping workspace to outside file still screens cleanly and stays strict
        outside = self.tmp / "outside"
        outside.mkdir()
        ext_file = outside / "escape.rs"
        ext_file.write_text("pub fn g() {}\n", encoding="utf-8")
        escape_link = self.strict_ws / "escape.rs"
        escape_link.symlink_to(ext_file)
        out_ext = self._run_guard(
            "pre-tool",
            self._tool_payload(
                "edit_file",
                {"Path": str(escape_link), "Target": "pub fn g() {}", "Replacement": "pub fn g() { x.unwrap(); }"},
                ws=self.strict_ws,
            ),
        )
        self.assertEqual(out_ext["decision"], "deny")
        self.assertNotIn("..", out_ext["reason"])

    def test_loop_check_repeat_debounce_green_clear_and_flip_flop(self) -> None:
        # 1) Exact repeat triggers PreInvocation warning and debounces on immediate repeat
        s_rep = "sess-repeat"
        edit_a = self._tool_payload(
            "replace_file_content",
            {"TargetFile": str(self.ws / "src" / "a.rs"), "StartLine": 10, "TargetContent": "let r = cap / 3;", "ReplacementContent": "let r = cap / 2;"},
            session=s_rep,
            event="PostToolUse",
        )
        self.assertEqual(self._run_guard("post-tool", edit_a), {})
        self.assertEqual(self._run_guard("pre-invocation", self._pre_inv_payload(s_rep)), {})
        self.assertEqual(self._run_guard("post-tool", edit_a), {})

        warn = self._run_guard("pre-invocation", self._pre_inv_payload(s_rep))
        msg = self._assert_system_message(warn)
        self.assertIn("myelum guard loop-check warning:", msg)
        self.assertIn("exact_repeat", msg)

        # Immediate second PreInvocation debounces -> {}
        self.assertEqual(self._run_guard("pre-invocation", self._pre_inv_payload(s_rep)), {})

        # 2) Green check run_command sets ci_failures=0 and clears block
        s_green = "sess-green"
        edit_g = self._tool_payload(
            "replace_file_content",
            {"TargetFile": str(self.ws / "src" / "a.rs"), "StartLine": 10, "TargetContent": "let r = cap / 3;", "ReplacementContent": "let r = cap / 2;"},
            session=s_green,
            event="PostToolUse",
        )
        self.assertEqual(self._run_guard("post-tool", edit_g), {})
        self.assertEqual(self._run_guard("post-tool", edit_g), {})
        # Non-check command should NOT clear loop
        self.assertEqual(
            self._run_guard("post-tool", self._tool_payload("run_command", {"CommandLine": "git status"}, session=s_green, event="PostToolUse")),
            {},
        )
        state = json.loads((self.plugin_data / "guard-loop" / f"{s_green}.json").read_text(encoding="utf-8"))
        self.assertIsNone(state["steps"][-1]["ci_failures"])
        # Green cargo test clears block
        self.assertEqual(
            self._run_guard("post-tool", self._tool_payload("run_command", {"CommandLine": "cargo test"}, session=s_green, event="PostToolUse")),
            {},
        )
        self.assertEqual(self._run_guard("pre-invocation", self._pre_inv_payload(s_green)), {})

        # 3) Flip-flop revert triggers warning
        s_flip = "sess-flip"
        e1 = self._tool_payload(
            "replace_file_content",
            {"TargetFile": str(self.ws / "src" / "l.rs"), "StartLine": 62, "TargetContent": "let total = alpha + beta;", "ReplacementContent": "let total = clamp_sum(alpha, beta, cap);"},
            session=s_flip,
            event="PostToolUse",
        )
        e2 = self._tool_payload(
            "replace_file_content",
            {"TargetFile": str(self.ws / "src" / "l.rs"), "StartLine": 62, "TargetContent": "let total = clamp_sum(alpha, beta, cap);", "ReplacementContent": "let total = alpha + beta;"},
            session=s_flip,
            event="PostToolUse",
        )
        self.assertEqual(self._run_guard("post-tool", e1), {})
        self.assertEqual(self._run_guard("post-tool", e2), {})
        flip_msg = self._assert_system_message(self._run_guard("pre-invocation", self._pre_inv_payload(s_flip)))
        self.assertIn("flip_flop", flip_msg)

        # 4) Failed edit tool does not record a step; failing check across 3 files triggers stuck/CBF
        s_err = "sess-stuck"
        self.assertEqual(
            self._run_guard(
                "post-tool",
                self._tool_payload("edit_file", {"Path": str(self.ws / "src" / "x.rs"), "Target": "a", "Replacement": "b"}, session=s_err, event="PostToolUse", error="not found"),
            ),
            {},
        )
        self.assertFalse((self.plugin_data / "guard-loop" / f"{s_err}.json").exists())
        for idx, fname in enumerate(("a.rs", "b.rs", "c.rs"), start=1):
            self.assertEqual(
                self._run_guard(
                    "post-tool",
                    self._tool_payload(
                        "replace_file_content",
                        {"TargetFile": str(self.ws / "src" / fname), "StartLine": idx * 10, "TargetContent": f"const V{idx}: usize = 1;", "ReplacementContent": f"const V{idx}: usize = 2;"},
                        session=s_err,
                        event="PostToolUse",
                    ),
                ),
                {},
            )
            self.assertEqual(
                self._run_guard(
                    "post-tool",
                    self._tool_payload("run_command", {"CommandLine": "cargo nextest run"}, session=s_err, event="PostToolUse", error="error[E0308]: mismatched types"),
                ),
                {},
            )
        stuck_msg = self._assert_system_message(self._run_guard("pre-invocation", self._pre_inv_payload(s_err)))
        self.assertTrue("cbf_barrier_tripped" in stuck_msg or "error_stuck" in stuck_msg, msg=stuck_msg)

    def test_loop_state_bounds_permissions_and_symlink_refusal(self) -> None:
        # Bounds: >24 steps capped at 24 and oversized diff capped at <= 8 KiB
        s_bound = "sess-bound"
        big_line = "x" * 200 + "\n"
        for i in range(28):
            self.assertEqual(
                self._run_guard(
                    "post-tool",
                    self._tool_payload(
                        "write_file",
                        {"Path": str(self.ws / "src" / f"f{i}.py"), "Content": big_line * 60},
                        session=s_bound,
                        event="PostToolUse",
                    ),
                ),
                {},
            )
        gdir = self.plugin_data / "guard-loop"
        sfile = gdir / f"{s_bound}.json"
        self.assertEqual(stat.S_IMODE(gdir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(sfile.stat().st_mode), 0o600)
        data = json.loads(sfile.read_text(encoding="utf-8"))
        self.assertEqual(len(data["steps"]), 24)
        self.assertEqual(data["total_steps"], 28)
        for step in data["steps"]:
            self.assertLessEqual(len(step["diff"].encode("utf-8")), 8192)

        # Loose modes get tightened
        gdir.chmod(0o777)
        sfile.chmod(0o666)
        self.assertEqual(self._run_guard("pre-invocation", self._pre_inv_payload(s_bound)), {})
        self.assertEqual(stat.S_IMODE(gdir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(sfile.stat().st_mode), 0o600)

        # Bad session IDs and invalid PLUGIN_DATA never create files
        for bad_id in ("../escape", "", "a.b", "a" * 129):
            self.assertEqual(
                self._run_guard(
                    "post-tool",
                    self._tool_payload("write_file", {"Path": str(self.ws / "a.py"), "Content": "x = 1\n"}, session=bad_id, event="PostToolUse"),
                ),
                {},
            )
        self.assertFalse((self.plugin_data / "escape.json").exists())
        self.assertEqual(
            self._run_guard(
                "post-tool",
                self._tool_payload("write_file", {"Path": str(self.ws / "a.py"), "Content": "x = 1\n"}, session="s-rel", event="PostToolUse"),
                env_extra={"PLUGIN_DATA": "relative/path"},
            ),
            {},
        )
        self.assertFalse((PLUGIN_DIR / "relative").exists())

        # Symlinked state file is refused without modifying target
        victim_file = self.tmp / "victim.json"
        victim_file.write_text("KEEP", encoding="utf-8")
        link_state = gdir / "sess-link.json"
        link_state.symlink_to(victim_file)
        self.assertEqual(
            self._run_guard(
                "post-tool",
                self._tool_payload("write_file", {"Path": str(self.ws / "a.py"), "Content": "x = 1\n"}, session="sess-link", event="PostToolUse"),
            ),
            {},
        )
        self.assertEqual(victim_file.read_text(encoding="utf-8"), "KEEP")
        self.assertTrue(link_state.is_symlink())

        # Symlinked guard-loop directory is refused without creating files in target
        victim_dir = self.tmp / "victim-dir"
        victim_dir.mkdir()
        bad_data = self.tmp / "bad-plugin-data"
        bad_data.mkdir()
        (bad_data / "guard-loop").symlink_to(victim_dir)
        self.assertEqual(
            self._run_guard(
                "post-tool",
                self._tool_payload("write_file", {"Path": str(self.ws / "a.py"), "Content": "x = 1\n"}, session="sess-dirlink", event="PostToolUse"),
                env_extra={"PLUGIN_DATA": str(bad_data)},
            ),
            {},
        )
        self.assertEqual(list(victim_dir.iterdir()), [])

        # Symlinked PLUGIN_DATA itself is refused
        link_plugin = self.tmp / "link-plugin-data"
        link_plugin.symlink_to(victim_dir)
        self.assertEqual(
            self._run_guard(
                "post-tool",
                self._tool_payload("write_file", {"Path": str(self.ws / "a.py"), "Content": "x = 1\n"}, session="sess-pdlink", event="PostToolUse"),
                env_extra={"PLUGIN_DATA": str(link_plugin)},
            ),
            {},
        )
        self.assertEqual(list(victim_dir.iterdir()), [])

    def test_rust_cfg_test_context_avoids_false_positive_and_still_catches_prod(self) -> None:
        (self.strict_ws / "src").mkdir(exist_ok=True)
        rs_file = self.strict_ws / "src" / "lib.rs"
        rs_file.write_text(
            "pub fn prod(v: Option<i32>) -> i32 {\n"
            "    v.unwrap_or(0)\n"
            "}\n\n"
            "#[allow(clippy::unwrap_used)]\n"
            "pub fn allowed(v: Option<i32>) -> i32 {\n"
            "    v.unwrap_or(1)\n"
            "}\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn sample() {\n"
            "        let x = Some(1).unwrap_or(0);\n"
            "        assert_eq!(x, 1);\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        # Editing .unwrap() inside #[cfg(test)] mod tests -> clean pass-through {}
        self.assertEqual(
            self._run_guard(
                "pre-tool",
                self._tool_payload(
                    "edit_file",
                    {"Path": str(rs_file), "Target": "Some(1).unwrap_or(0)", "Replacement": "Some(1).unwrap()"},
                    ws=self.strict_ws,
                ),
            ),
            {},
        )
        # replace_file_content inside #[cfg(test)] -> clean pass-through {}
        self.assertEqual(
            self._run_guard(
                "pre-tool",
                self._tool_payload(
                    "replace_file_content",
                    {"TargetFile": str(rs_file), "StartLine": 14, "TargetContent": "        let x = Some(1).unwrap_or(0);", "ReplacementContent": "        let x = Some(1).unwrap();"},
                    ws=self.strict_ws,
                ),
            ),
            {},
        )
        # Editing .unwrap() inside #[allow(clippy::unwrap_used)] -> clean pass-through {}
        self.assertEqual(
            self._run_guard(
                "pre-tool",
                self._tool_payload(
                    "edit_file",
                    {"Path": str(rs_file), "Target": "v.unwrap_or(1)", "Replacement": "v.unwrap()"},
                    ws=self.strict_ws,
                ),
            ),
            {},
        )
        # Adding .unwrap() in production code in the SAME file -> deny!
        out_prod = self._run_guard(
            "pre-tool",
            self._tool_payload(
                "edit_file",
                {"Path": str(rs_file), "Target": "v.unwrap_or(0)", "Replacement": "v.unwrap()"},
                ws=self.strict_ws,
            ),
        )
        self.assertEqual(out_prod.get("decision"), "deny")
        self.assertIn("store_unwrap", out_prod["reason"])
        self.assertIn("src/lib.rs:2", out_prod["reason"])

        # Multi-edit touching both #[cfg(test)] and prod still denies at prod line
        out_both = self._run_guard(
            "pre-tool",
            self._tool_payload(
                "edit_file",
                {
                    "Path": str(rs_file),
                    "Edits": [
                        {"Target": "Some(1).unwrap_or(0)", "Replacement": "Some(1).unwrap()"},
                        {"Target": "v.unwrap_or(0)", "Replacement": "v.unwrap()"},
                    ],
                },
                ws=self.strict_ws,
            ),
        )
        self.assertEqual(out_both.get("decision"), "deny")
        self.assertIn("src/lib.rs:2", out_both["reason"])

    def test_shell_parsing_multiline_coalesced_env_keywords_ansic_help_and_commit_all(self) -> None:
        repo = self.tmp / "shell-repo"
        _init_git_repo(repo)
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(repo, "commit", "-m", "init")
        (repo / "app.py").write_text(f'TOKEN = "{SECRET_TOKEN}"\n', encoding="utf-8")
        _git(repo, "add", "app.py")

        for cmd, ws in [
            ('git add app.py\ngit commit -m "leak"', repo),
            ('true &&(git commit -m "leak")', repo),
            ('false ||(git commit -m "leak")', repo),
            ('true;(git commit -m "leak")', repo),
            ('env -u FOO git commit -m "leak"', repo),
            (f'env -C "{repo}" git commit -m "leak"', self.ws),
            ('if true; then git commit -m "leak"; fi', repo),
            ('{ git commit -m "leak"; }', repo),
            ('! git commit -m "leak"', repo),
            ("git commit -m $'don\\'t leak'", repo),
            ('git commit -m "-h"', repo),
            ('git commit -m "--help"', repo),
            ('git commit -m "; echo ok"', repo),
        ]:
            out = self._run_guard("pre-tool", self._tool_payload("run_command", {"CommandLine": cmd}, ws=ws))
            self.assertEqual(out.get("decision"), "deny", msg=f"cmd={cmd!r} out={out}")
            self.assertIn("hardcoded_secret", out["reason"])

        # git commit -am / --all catches unstaged tracked modifications
        repo_all = self.tmp / "all-repo"
        _init_git_repo(repo_all)
        (repo_all / "cfg.py").write_text("x = 1\n", encoding="utf-8")
        _git(repo_all, "add", "cfg.py")
        _git(repo_all, "commit", "-m", "init")
        (repo_all / "cfg.py").write_text(f'TOKEN = "{SECRET_TOKEN}"\n', encoding="utf-8")
        for cmd in ('git commit -am "leak"', 'git commit --all -m "leak"', 'git commit -am "-h"'):
            out = self._run_guard("pre-tool", self._tool_payload("run_command", {"CommandLine": cmd}, ws=repo_all))
            self.assertEqual(out.get("decision"), "deny", msg=f"cmd={cmd!r} out={out}")

        # Multi-line check command in post-tool clears ci_failures
        s_ml = "sess-ml-check"
        edit = self._tool_payload(
            "replace_file_content",
            {"TargetFile": str(self.ws / "src" / "a.rs"), "StartLine": 10, "TargetContent": "let a = 1;", "ReplacementContent": "let a = 2;"},
            session=s_ml,
            event="PostToolUse",
        )
        self.assertEqual(self._run_guard("post-tool", edit), {})
        self.assertEqual(
            self._run_guard("post-tool", self._tool_payload("run_command", {"CommandLine": "cd /tmp\ncargo test"}, session=s_ml, event="PostToolUse")),
            {},
        )
        state = json.loads((self.plugin_data / "guard-loop" / f"{s_ml}.json").read_text(encoding="utf-8"))
        self.assertEqual(state["steps"][-1]["ci_failures"], 0)

    def test_single_line_over_max_diff_bytes_still_catches_secret(self) -> None:
        huge_line = f'TOKEN = "{SECRET_TOKEN}" # ' + ("a" * 1_600_000) + "\n"
        out = self._run_guard(
            "pre-tool",
            self._tool_payload("write_file", {"Path": str(self.ws / "src" / "huge.py"), "Content": huge_line}),
        )
        self.assertEqual(out.get("decision"), "deny", msg=f"out={out}")
        self.assertIn("hardcoded_secret", out["reason"])

        # Multi-byte UTF-8 boundary stays valid UTF-8 and <= limit
        utf8_line = f'TOKEN = "{SECRET_TOKEN}" # ' + ("é" * 800_000) + "\n"
        out_u = self._run_guard(
            "pre-tool",
            self._tool_payload("write_file", {"Path": str(self.ws / "src" / "utf8.py"), "Content": utf8_line}),
        )
        self.assertEqual(out_u.get("decision"), "deny", msg=f"out={out_u}")

    def test_find_myelum_bin_prefers_user_myelum_over_standalone_engram(self) -> None:
        mod = _load_guard_mod()
        fake_home = self.tmp / "home-prec"
        local_bin = fake_home / ".local" / "bin"
        local_bin.mkdir(parents=True)
        standalone_engram = _make_script(self.tmp / "standalone-engram", "exit 2")
        local_myelum = _make_script(local_bin / "myelum", "exit 0")

        # Standalone ENGRAM_BIN must NOT shadow ~/.local/bin/myelum
        with (
            mock.patch.dict(os.environ, {"ENGRAM_BIN": str(standalone_engram)}, clear=True),
            mock.patch.object(mod.shutil, "which", return_value=None),
            mock.patch.object(mod.pathlib.Path, "home", return_value=fake_home),
        ):
            self.assertEqual(mod.find_myelum_bin(), str(local_myelum))

        # Standalone ENGRAM_BIN with no myelum anywhere returns None (cannot run `guard`)
        empty_home = self.tmp / "empty-home"
        empty_home.mkdir()
        with (
            mock.patch.dict(os.environ, {"ENGRAM_BIN": str(standalone_engram)}, clear=True),
            mock.patch.object(mod.shutil, "which", return_value=None),
            mock.patch.object(mod.pathlib.Path, "home", return_value=empty_home),
        ):
            self.assertIsNone(mod.find_myelum_bin())

    def test_hardening_subdir_git_strict_shell_injection_and_parallel_post_tool(self) -> None:
        # 1) git commit from subdirectory of strict repo resolves repo root -> deny
        strict_git = self.tmp / "strict-git"
        _init_git_repo(strict_git)
        (strict_git / ".engram").mkdir()
        (strict_git / ".engram" / "guard-strict").write_text("", encoding="utf-8")
        sub = strict_git / "crates" / "sub"
        sub.mkdir(parents=True)
        (sub / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
        _git(strict_git, "add", ".")
        _git(strict_git, "commit", "-m", "init")
        (sub / "lib.rs").write_text("pub fn bad() { unsafe { core::hint::unreachable_unchecked(); } }\n", encoding="utf-8")
        _git(strict_git, "add", ".")
        out_sub = self._run_guard(
            "pre-tool",
            self._tool_payload("run_command", {"CommandLine": f'git -C "{sub}" commit -m "unsafe"'}, ws=self.ws),
        )
        self.assertEqual(out_sub.get("decision"), "deny", msg=f"out={out_sub}")
        self.assertIn("forbid_unsafe", out_sub["reason"])

        # 2) shell_command_injection is universal security -> deny even in non-strict plain repo
        inj_rs = (
            'use std::process::Command;\n'
            'pub fn run(user: &str) {\n'
            '    let _ = Command::new("sh")\n'
            '        .arg("-c")\n'
            '        .arg(format!("echo {user}"))\n'
            '        .status();\n'
            '}\n'
        )
        out_inj = self._run_guard(
            "pre-tool",
            self._tool_payload("write_file", {"Path": str(self.ws / "src" / "cmd.rs"), "Content": inj_rs}),
        )
        self.assertEqual(out_inj.get("decision"), "deny", msg=f"out={out_inj}")
        self.assertIn("shell_command_injection", out_inj["reason"])

        # 3) Parallel post-tool calls do not drop steps under flock
        from concurrent.futures import ThreadPoolExecutor

        s_par = "sess-par"

        def _worker(idx: int) -> dict[str, Any]:
            return self._run_guard(
                "post-tool",
                self._tool_payload(
                    "write_file",
                    {"Path": str(self.ws / "src" / f"p{idx}.rs"), "Content": f"pub const P{idx}: usize = {idx};\n"},
                    session=s_par,
                    event="PostToolUse",
                ),
            )

        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(_worker, range(10)))
        self.assertEqual(results, [{}] * 10)
        state = json.loads((self.plugin_data / "guard-loop" / f"{s_par}.json").read_text(encoding="utf-8"))
        self.assertEqual(state["total_steps"], 10)
        self.assertEqual(len(state["steps"]), 10)

    def test_pre_tool_denies_newly_introduced_unpinned_gha_and_allows_pinned(self) -> None:
        wf_path = self.ws / ".github" / "workflows" / "ci.yml"
        unpinned = (
            "name: CI\n"
            "on: [push]\n"
            "jobs:\n"
            "  test:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
        )
        pinned = unpinned.replace(
            "actions/checkout@v4",
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        )

        # 1) Newly added unpinned GitHub Action via write_file in a PLAIN repo -> DENIED!
        out_write = self._run_guard(
            "pre-tool",
            self._tool_payload("write_file", {"Path": str(wf_path), "Content": unpinned}),
        )
        self.assertEqual(out_write.get("decision"), "deny", msg=f"out={out_write}")
        self.assertIn("gha_unpinned_action", out_write["reason"])
        self.assertIn(".github/workflows/ci.yml:7", out_write["reason"])

        # 2) Newly added unpinned GitHub Action via edit_file -> DENIED!
        wf_path.parent.mkdir(parents=True, exist_ok=True)
        wf_path.write_text(pinned, encoding="utf-8")
        out_edit = self._run_guard(
            "pre-tool",
            self._tool_payload(
                "edit_file",
                {
                    "Path": str(wf_path),
                    "Target": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                    "Replacement": "actions/checkout@v4",
                },
            ),
        )
        self.assertEqual(out_edit.get("decision"), "deny", msg=f"out={out_edit}")
        self.assertIn("gha_unpinned_action", out_edit["reason"])

        # 3) Pinned 40-hex SHA workflow edit -> clean pass-through {}
        self.assertEqual(
            self._run_guard(
                "pre-tool",
                self._tool_payload("write_file", {"Path": str(wf_path), "Content": pinned}),
            ),
            {},
        )

        # 4) Staged git commit introducing unpinned action in a plain repo -> DENIED!
        repo = self.tmp / "gha-git-repo"
        _init_git_repo(repo)
        (repo / ".github" / "workflows").mkdir(parents=True)
        (repo / ".github" / "workflows" / "ci.yml").write_text(pinned, encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init pinned")
        (repo / ".github" / "workflows" / "ci.yml").write_text(unpinned, encoding="utf-8")
        _git(repo, "add", ".")
        out_commit = self._run_guard(
            "pre-tool",
            self._tool_payload("run_command", {"CommandLine": 'git commit -m "unpin"'}, ws=repo),
        )
        self.assertEqual(out_commit.get("decision"), "deny", msg=f"out={out_commit}")
        self.assertIn("gha_unpinned_action", out_commit["reason"])

        # 5) Defense-in-depth: even if a scanner stub labels gha_unpinned_action as warning/unblocked,
        #    guard.py MUST still deny newly introduced universal security rules on a diff!
        warn_gha_stub = _make_script(
            self.tmp / "warn-gha-stub",
            """cat <<'EOF'
{"v":1,"ok":true,"data":{"blocked":false,"blockerCount":0,"warningCount":1,"infoCount":0,"incomplete":false,"hits":[{"rule":"gha_unpinned_action","path":".github/workflows/ci.yml","line":7,"severity":"warning","detail":"not pinned"}],"advisories":[]}}
EOF""",
        )
        out_stub = self._run_guard(
            "pre-tool",
            self._tool_payload("write_file", {"Path": str(wf_path), "Content": unpinned}),
            env_extra={"MYELUM_BIN": str(warn_gha_stub)},
        )
        self.assertEqual(out_stub.get("decision"), "deny", msg=f"out={out_stub}")
        self.assertIn("gha_unpinned_action", out_stub["reason"])

    def test_repo_root_unpinned_gha_is_warning_and_not_blocked(self) -> None:
        gin_like = self.tmp / "gin-like"
        (gin_like / ".github" / "workflows").mkdir(parents=True)
        steps = "".join(f"      - uses: actions/checkout@v{i}\n" for i in range(1, 18))
        (gin_like / ".github" / "workflows" / "ci.yml").write_text(
            f"name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n{steps}",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [REAL_MYELUM, "guard", "antibodies", "--root", str(gin_like), "--json"],
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr.decode("utf-8", "replace"))
        data = json.loads(proc.stdout.decode("utf-8"))["data"]
        self.assertFalse(data["blocked"])
        self.assertEqual(data["blockerCount"], 0)
        self.assertEqual(data["warningCount"], 17)
        self.assertTrue(all(h["severity"] == "warning" for h in data["hits"]))

    def test_pre_tool_warning_only_passes_through_and_blocker_blocks(self) -> None:
        # 1) Real myelum: store_unwrap in a plain (non-strict) repo is warning-only -> pass-through {}
        unwrap_rs = "pub fn parse(x: Option<i32>) -> i32 {\n    x.unwrap()\n}\n"
        out_warn, stderr_warn = self._run_guard_proc(
            "pre-tool",
            self._tool_payload("write_file", {"Path": str(self.ws / "src" / "lib.rs"), "Content": unwrap_rs}),
        )
        self.assertEqual(out_warn, {}, msg=f"warning-only diff must pass through: {out_warn}")
        self.assertIn("store_unwrap", stderr_warn)

        # 2) Stub returning warning-only output -> pass-through {} + stderr diagnostic
        warn_stub = _make_script(
            self.tmp / "warn-only-stub",
            """cat <<'EOF'
{"v":1,"ok":true,"data":{"blocked":false,"blockerCount":0,"warningCount":1,"infoCount":0,"incomplete":false,"hits":[{"rule":"style_advisory","path":"src/a.py","line":4,"severity":"warning","detail":"advisory only"}],"advisories":[]}}
EOF""",
        )
        payload = self._tool_payload("write_file", {"Path": str(self.ws / "src" / "a.py"), "Content": "x = 1\n"})
        out_stub_w, stderr_stub_w = self._run_guard_proc("pre-tool", payload, env_extra={"MYELUM_BIN": str(warn_stub)})
        self.assertEqual(out_stub_w, {})
        self.assertIn("style_advisory", stderr_stub_w)

        # 3) Stub returning blocker output -> deny in auto mode
        blocker_stub = _make_script(
            self.tmp / "blocker-stub",
            """cat <<'EOF'
{"v":1,"ok":true,"data":{"blocked":true,"blockerCount":1,"warningCount":0,"infoCount":0,"incomplete":false,"hits":[{"rule":"policy_blocker","path":"src/a.py","line":4,"severity":"blocker","detail":"forbidden call"}],"advisories":[]}}
EOF""",
        )
        out_blk = self._run_guard("pre-tool", payload, env_extra={"MYELUM_BIN": str(blocker_stub)})
        self.assertEqual(out_blk.get("decision"), "deny", msg=f"out={out_blk}")
        self.assertIn("policy_blocker", out_blk["reason"])

        # 4) Stub returning non-universal error output -> ask in plain repo auto mode
        err_stub = _make_script(
            self.tmp / "error-stub",
            """cat <<'EOF'
{"v":1,"ok":true,"data":{"blocked":true,"blockerCount":1,"warningCount":0,"infoCount":0,"incomplete":false,"hits":[{"rule":"policy_review","path":"src/a.py","line":4,"severity":"error","detail":"needs review"}],"advisories":[]}}
EOF""",
        )
        out_err = self._run_guard("pre-tool", payload, env_extra={"MYELUM_BIN": str(err_stub)})
        self.assertEqual(out_err.get("decision"), "ask", msg=f"out={out_err}")
        self.assertIn("policy_review", out_err["reason"])

        # 5) Legacy v2.0.0 binary rejecting --strict falls back cleanly in strict workspace
        legacy_stub = _make_script(
            self.tmp / "legacy-stub",
            r"""for arg in "$@"; do
  if [ "$arg" = "--strict" ]; then
    echo '{"v":1,"ok":false,"error":{"code":"INVALID_INPUT","message":"unknown flag '\''--strict'\'' for `myelum guard antibodies`"}}' >&2
    exit 2
  fi
done
cat <<'EOF'
{"v":1,"ok":true,"data":{"blocked":true,"incomplete":false,"hits":[{"rule":"store_unwrap","path":"src/lib.rs","line":2,"detail":"legacy unwrap"}],"advisories":[]}}
EOF""",
        )
        out_legacy = self._run_guard(
            "pre-tool",
            self._tool_payload("write_file", {"Path": str(self.strict_ws / "src" / "lib.rs"), "Content": unwrap_rs}, ws=self.strict_ws),
            env_extra={"MYELUM_BIN": str(legacy_stub)},
        )
        self.assertEqual(out_legacy.get("decision"), "deny", msg=f"out={out_legacy}")
        self.assertIn("store_unwrap", out_legacy["reason"])

    def test_strict_sentinels_myelum_and_engram_fail_closed_on_errors(self) -> None:
        myelum_strict = self.tmp / "myelum-strict-repo"
        (myelum_strict / ".myelum").mkdir(parents=True)
        (myelum_strict / ".myelum" / "guard-strict").write_text("", encoding="utf-8")

        unwrap_rs = "pub fn bad(x: Option<i32>) -> i32 {\n    x.unwrap()\n}\n"
        # .myelum/guard-strict activates strict rule enforcement just like .engram/guard-strict
        out_rule = self._run_guard(
            "pre-tool",
            self._tool_payload("write_file", {"Path": str(myelum_strict / "src" / "a.rs"), "Content": unwrap_rs}, ws=myelum_strict),
        )
        self.assertEqual(out_rule.get("decision"), "deny", msg=f"out={out_rule}")
        self.assertIn("store_unwrap", out_rule["reason"])

        broken = _make_script(self.tmp / "strict-broken", "exit 2")
        garbage = _make_script(self.tmp / "strict-garbage", "echo 'not json'")
        bad_data = _make_script(self.tmp / "strict-bad-data", 'echo \'{"v":1,"ok":true,"data":"oops"}\'')
        hung = _make_script(self.tmp / "strict-hung", "trap '' TERM\nexec sleep 30")

        for sentinel_ws in (myelum_strict, self.strict_ws):
            edit_payload = self._tool_payload(
                "write_file",
                {"Path": str(sentinel_ws / "src" / "clean.py"), "Content": "x = 1\n"},
                ws=sentinel_ws,
            )
            for label, env_extra in [
                ("missing binary", {"MYELUM_BIN": str(self.tmp / "does-not-exist")}),
                ("non-zero exit", {"MYELUM_BIN": str(broken)}),
                ("garbage output", {"MYELUM_BIN": str(garbage)}),
                ("malformed data", {"MYELUM_BIN": str(bad_data)}),
            ]:
                out, stderr = self._run_guard_proc("pre-tool", edit_payload, env_extra=env_extra)
                self.assertEqual(out.get("decision"), "deny", msg=f"ws={sentinel_ws} case={label} out={out}")
                self.assertIn("fail-closed", out["reason"], msg=f"ws={sentinel_ws} case={label} out={out}")
                self.assertTrue(stderr.strip(), msg=f"expected stderr diagnostic for {label}")

            # Non-edit / non-commit command still fast-skips even with missing binary
            self.assertEqual(
                self._run_guard(
                    "pre-tool",
                    self._tool_payload("run_command", {"CommandLine": "git status"}, ws=sentinel_ws),
                    env_extra={"MYELUM_BIN": str(self.tmp / "does-not-exist")},
                ),
                {},
            )

        # Timeout fails closed in strict sentinel repo within bounded deadline
        t0 = time.monotonic()
        out_timeout = self._run_guard(
            "pre-tool",
            self._tool_payload(
                "write_file",
                {"Path": str(myelum_strict / "src" / "clean.py"), "Content": "x = 1\n"},
                ws=myelum_strict,
            ),
            env_extra={"MYELUM_BIN": str(hung)},
        )
        self.assertLess(time.monotonic() - t0, 5.0)
        self.assertEqual(out_timeout.get("decision"), "deny", msg=f"out={out_timeout}")
        self.assertIn("fail-closed", out_timeout["reason"])

        # Explicit MYELUM_GUARD_ON_ERROR=closed denies malformed JSON input on pre-tool
        out_bad_json, stderr_bad_json = self._run_guard_proc(
            "pre-tool",
            "{malformed json",
            env_extra={"MYELUM_GUARD_ON_ERROR": "closed"},
        )
        self.assertEqual(out_bad_json.get("decision"), "deny", msg=f"out={out_bad_json}")
        self.assertIn("malformed", out_bad_json["reason"])
        self.assertIn("malformed", stderr_bad_json)

    def test_isolated_myelum_only_path_works_for_guard_and_antigravity_hooks(self) -> None:
        iso_bin = self.tmp / "iso-myelum-bin"
        iso_bin.mkdir()
        (iso_bin / "myelum").symlink_to(REAL_MYELUM)
        for tool in (
            "bash", "sh", "jq", "timeout", "git", "head", "cat", "dirname", "basename",
            "mkdir", "chmod", "mktemp", "mv", "rm", "grep", "tail", "sed", "awk",
            "tr", "date", "stat", "flock", "sleep", "wc", "env",
        ):
            if resolved := shutil.which(tool):
                dst = iso_bin / tool
                if not dst.exists():
                    dst.symlink_to(resolved)
        iso_path = str(iso_bin)
        self.assertIsNotNone(shutil.which("myelum", path=iso_path))
        self.assertIsNone(shutil.which("engram", path=iso_path))
        self.assertIsNone(shutil.which("decide", path=iso_path))

        empty_home = self.tmp / "iso-home"
        data_dir = self.tmp / "iso-data"
        state_dir = self.tmp / "iso-state"
        p_data = self.tmp / "iso-plugin-data"
        repo = self.tmp / "iso-repo"
        for d in (empty_home, data_dir, state_dir, p_data, repo / "src"):
            d.mkdir(parents=True, exist_ok=True)
        data_dir.chmod(0o700)
        state_dir.chmod(0o700)

        iso_env = {
            "PATH": iso_path,
            "HOME": str(empty_home),
            "ENGRAM_DATA_DIR": str(data_dir),
            "XDG_STATE_HOME": str(state_dir),
            "PLUGIN_DATA": str(p_data),
        }

        # 1) guard.py PreToolUse denies secret and passes clean edit with ONLY `myelum` on PATH
        guard_deny = subprocess.run(
            [sys.executable, str(GUARD_PATH), "pre-tool"],
            input=json.dumps(
                self._tool_payload("write_file", {"Path": str(repo / "src" / "cfg.py"), "Content": f'TOKEN = "{SECRET_TOKEN}"\n'}, ws=repo)
            ).encode("utf-8"),
            capture_output=True,
            cwd=str(PLUGIN_DIR),
            env=iso_env,
            timeout=10,
            check=False,
        )
        self.assertEqual(guard_deny.returncode, 0, msg=guard_deny.stderr.decode("utf-8", "replace"))
        deny_out = json.loads(guard_deny.stdout.decode("utf-8"))
        self.assertEqual(deny_out["decision"], "deny")
        self.assertIn("hardcoded_secret", deny_out["reason"])

        guard_clean = subprocess.run(
            [sys.executable, str(GUARD_PATH), "pre-tool"],
            input=json.dumps(
                self._tool_payload("write_file", {"Path": str(repo / "src" / "ok.py"), "Content": "x = 1\n"}, ws=repo)
            ).encode("utf-8"),
            capture_output=True,
            cwd=str(PLUGIN_DIR),
            env=iso_env,
            timeout=10,
            check=False,
        )
        self.assertEqual(guard_clean.returncode, 0)
        self.assertEqual(guard_clean.stdout, b"")

        # 2) Antigravity post_tool.sh -> pre_invocation.sh -> stop.sh work with ONLY `myelum` on PATH
        _init_git_repo(repo)
        (repo / "src" / "mod.rs").write_text("pub fn v() -> i32 { 1 }\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        subprocess.run(["myelum", "init", "--root", str(repo)], env=iso_env, check=True, stdout=subprocess.DEVNULL)
        subprocess.run(
            [
                "myelum", "remember", "--root", str(repo),
                "--kind", "invariant", "--pin", "--id", "INV-agym20",
                "--title", "Antigravity isolated PATH",
                "--text", "Antigravity hooks work with myelum only on PATH",
                "--scope", "src/mod.rs",
            ],
            env=iso_env,
            check=True,
            stdout=subprocess.DEVNULL,
        )

        post_proc = subprocess.run(
            [str(PLUGIN_DIR / "hooks" / "post_tool.sh")],
            input=json.dumps({
                "conversationId": "agy-m20",
                "toolCall": {"args": {"AbsolutePath": str(repo / "src" / "mod.rs")}},
            }),
            env=iso_env, capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertEqual(post_proc.returncode, 0, msg=post_proc.stderr)

        pre_proc = subprocess.run(
            [str(PLUGIN_DIR / "hooks" / "pre_invocation.sh")],
            input=json.dumps({"conversationId": "agy-m20", "workspacePaths": [str(repo)]}),
            env=iso_env, capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertEqual(pre_proc.returncode, 0, msg=pre_proc.stderr)
        pre_out = json.loads(pre_proc.stdout)
        msg = self._assert_system_message(pre_out)
        self.assertIn("INV-agym20", msg)

        (repo / "src" / "mod.rs").write_text("pub fn v() -> i32 { 2 }\n", encoding="utf-8")
        stop_proc = subprocess.run(
            [str(PLUGIN_DIR / "hooks" / "stop.sh")],
            input=json.dumps({"conversationId": "agy-m20", "workspacePaths": [str(repo)], "fullyIdle": True}),
            env=iso_env, capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertEqual(stop_proc.returncode, 0, msg=stop_proc.stderr)
        self.assertEqual(json.loads(stop_proc.stdout), {})
        ho = subprocess.run(
            ["myelum", "handoff", "--root", str(repo), "--include-resolved"],
            env=iso_env, capture_output=True, text=True, check=True,
        )
        self.assertIn("agy-m20", ho.stdout)


if __name__ == "__main__":
    unittest.main()
