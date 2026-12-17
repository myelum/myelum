"""End-to-end adapter test with an isolated, non-Git project and two live consumers."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    script = Path(__file__).with_name("live-sync.py").resolve()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "project"
        (root / ".engram").mkdir(parents=True)
        (root / ".engram/no-egress").touch()
        env = dict(
            os.environ,
            ENGRAM_DATA_DIR=str(Path(tmp) / "db"),
            MYELUM_BIN=binary,
            DECIDE_OFFLINE="1",
            MYELUM_SYNC="on",
        )

        def cli(*args):
            raw = subprocess.check_output(
                [binary, "--offline", *args], env=env, cwd=root
            )
            assert json.loads(raw)["ok"]

        def hook(event):
            return json.loads(
                subprocess.check_output(
                    [sys.executable, "-I", "-B", script],
                    input=json.dumps(event).encode(),
                    env=env,
                    cwd=root,
                )
            )

        cli("init", "--no-index")
        a = dict(session_id="alpha", cwd=str(root), hook_event_name="UserPromptSubmit")
        b = dict(
            conversationId="beta",
            workspacePaths=[str(root)],
            hookEventName="PreInvocation",
        )
        assert hook(a) == hook(b) == {}
        cli(
            "remember",
            "--session",
            "alpha",
            "--kind",
            "decision",
            "--title",
            "A",
            "--text",
            "one",
        )
        assert hook(a) == {}
        assert hook(dict(b, workspacePaths=[str(root), tmp])) == {}
        update = hook(b)["injectSteps"][0]["systemMessage"]["systemMessage"]
        assert "one" in update and "snapshot" not in update and hook(b) == {}
        cli(
            "remember",
            "--session",
            "beta",
            "--kind",
            "decision",
            "--title",
            "B",
            "--text",
            "two",
        )
        assert hook(b) == {}
        assert (
            "two"
            in hook(dict(a, hook_event_name="PostToolUse"))["hookSpecificOutput"][
                "additionalContext"
            ]
        )
        assert hook(a) == {}
        assert hook(dict(a, session_id="../other")) == {}
        assert hook(dict(a, cwd=tmp)) == {}
        print("PASS live decision hooks")


if __name__ == "__main__":
    main()
