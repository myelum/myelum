"""Probe the CLI across syntax families without any project, model or harness dependency."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

DECL = {
    "py": "def NAME():\n    return 7",
    "rs": "pub fn NAME() -> i32 { 7 }",
    "kt": "fun NAME() = 7",
    "go": "package sample\nfunc NAME() int { return 7 }",
    "ts": "export function NAME(): number { return 7; }",
    "tsx": "export function NAME(): number { return 7; }",
    "js": "export function NAME() { return 7; }",
    "jsx": "export function NAME() { return 7; }",
    "java": "class Example { int NAME() { return 7; } }",
    "cs": "class Example { public int NAME() { return 7; } }",
    "rb": "def NAME\n  7\nend",
    "php": "<?php function NAME() { return 7; }",
    "c": "int NAME(void) { return 7; }",
    "cpp": "int NAME() { return 7; }",
    "swift": "func NAME() -> Int { return 7 }",
    "sql": "CREATE TABLE NAME (id integer primary key);",
}


def run(root, task):
    result = subprocess.run(
        [
            str(Path(sys.argv[1]).resolve()),
            "--offline",
            "brief",
            "--task-stdin",
            "--stats",
        ],
        cwd=root,
        text=True,
        input=task,
        capture_output=True,
        check=True,
        env={**os.environ, "DECIDE_OFFLINE": "1"},
        timeout=15,
    )
    return result.stdout, json.loads(result.stderr)


def probe(ext, template):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for file, name in (("alpha", "fetch_value"), ("beta", "store_value")):
            (root / f"{file}.{ext}").write_text(template.replace("NAME", name) + "\n")
        single, first = run(root, "Change fetch_value")
        both, second = run(root, "Change fetch_value and store_value")
        assert not single and first["scanned"] == first["emitted_tokens"] == 0
        if second["decision"] == "emit":
            assert (
                second["selected"] == 2
                and "fetch_value" in both
                and "store_value" in both
            )
        else:
            assert not both and second["emitted_tokens"] == 0
        return second["decision"]


if __name__ == "__main__":
    results = {ext: probe(ext, pattern) for ext, pattern in DECL.items()}
    print(json.dumps(results, sort_keys=True))
    if any(decision != "emit" for decision in results.values()):
        sys.exit("a supported declaration pair was missed")
