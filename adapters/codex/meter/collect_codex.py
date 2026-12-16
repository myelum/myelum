"""Add local numeric Codex counters to the existing shared Engram run store."""

import argparse
import collections
import hashlib
import json
import os
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

from codex_usage import scan

VERSION = 1
RUN = re.compile(r"rollout-.*-([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})\.jsonl")
DEFAULT_STORAGE = ".agents/tools/engram-telemetry"


def timestamp(value):
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def candidates(home):
    # A moved rollout keeps its identity. Do not copy transcript paths into the store.
    found = {}
    root = home / ".codex"
    for folder in ("sessions", "archived_sessions"):
        for path in (root / folder).rglob("rollout-*.jsonl"):
            match = RUN.fullmatch(path.name)
            if (
                not match
                or path.is_symlink()
                or not path.resolve().is_relative_to(root.resolve())
            ):
                continue
            info = path.stat()
            if not stat.S_ISREG(info.st_mode):
                continue
            thread = match[1]
            stamp = (info.st_size, info.st_mtime_ns)
            if thread not in found or found[thread][0] < stamp:
                found[thread] = stamp, path
    return found


def run_id(thread):
    return "codex:" + hashlib.sha256(thread.encode()).hexdigest()


def measure(path, thread, stamp):
    with path.open("rb") as stream:
        usage, meta = scan(stream, thread)
        stat_now = os.fstat(stream.fileno())
        if (stat_now.st_size, stat_now.st_mtime_ns) != stamp:
            return None
    report = usage.report(None, path.parent, None)
    if (
        report["partial"]
        or not report["models"]
        or not meta["start"]
        or not meta["end"]
    ):
        return None
    model = report["models"][0]["model"] if len(report["models"]) == 1 else None
    # Agent command text, hidden reasoning, notes, account identifiers and cwd
    # are deliberately outside the schema. Absent packet counters stay unknown.
    return {
        "run": run_id(thread),
        "parserVersion": VERSION,
        "harness": "codex",
        "kind": meta["kind"],
        "role": None,
        "model": model,
        "repo": "(unknown)",
        "startedAt": timestamp(meta["start"]),
        "endedAt": timestamp(meta["end"]),
        "tokens": {
            "input": report["uncached_input_tokens"],
            "cacheRead": report["cached_input_tokens"],
            "cacheWrite": report["cache_write_input_tokens"],
            "output": report["output_tokens"],
        },
        "reasoningOutputTokens": report["reasoning_output_tokens"],
        "modelCalls": meta["model_calls"],
        "outputIncompleteMessages": None,
        "engramCommands": {},
        "engramOtherCalls": None,
        "engramPacketBytes": None,
        "engramOutputBytes": None,
        "engramPacketTokens": None,
        "engramTokensEstimate": None,
        "engramTokensEstimateMethod": None,
        "verdict": None,
        "note": None,
        "reportedCalls": None,
        "sources": {},
        "codexSource": list(stamp),
    }


OPERATIONS = {
    "boot",
    "remember",
    "handoff",
    "handoff-save",
    "memory-search",
    "outline",
    "impact",
    "resume",
    "gather",
    "focus",
    "verify",
    "context",
    "brief",
    "pack",
    "ci-slice",
}


def activity(home, thread, prior):
    """Only explicit counters from successful calls. Never parse shell input."""
    saved = dict((prior or {}).get("engramCommands", {}))
    path = home / ".local/state/myelum/codex-activity-v1" / run_id(thread).split(":")[1]
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 2048:
            return saved
        counts = json.loads(path.read_bytes())
        if isinstance(counts, dict):
            for name in OPERATIONS:
                n = counts.get(name)
                if type(n) is int and 0 < n < 2**63:
                    saved[name] = max(saved.get(name, 0), n)
    except (OSError, ValueError, RecursionError):
        pass
    return saved


def collect(home, store, dry_run):
    path = store.store_path(home)
    counts = collections.Counter()
    with store.locked(path):
        snapshot = store.load(path)
        rows = dict(snapshot.rows)
        for thread, (stamp, source) in candidates(home).items():
            key = run_id(thread)
            prior = rows.get(key)
            commands = activity(home, thread, prior)
            if prior:
                if prior.get("harness") != "codex":
                    raise ValueError
                if prior.get("parserVersion") == VERSION and prior.get(
                    "codexSource"
                ) == list(stamp):
                    if prior.get("engramCommands") != commands:
                        rows[key] = dict(prior, engramCommands=commands)
                        counts["updated"] += 1
                    else:
                        counts["unchanged"] += 1
                    continue
                if prior.get("codexSource", [0])[0] > stamp[0]:
                    counts["kept"] += 1
                    continue
            try:
                row = measure(source, thread, stamp)
            except (OSError, ValueError, TypeError, RecursionError, OverflowError):
                counts["failed"] += 1
                continue
            if row is None:
                counts["skipped"] += 1
                continue
            if prior and any(n < prior["tokens"][k] for k, n in row["tokens"].items()):
                counts["kept"] += 1
                continue
            row["engramCommands"] = commands
            rows[key] = row
            counts["updated" if prior else "added"] += 1
        if not dry_run and rows != snapshot.rows:
            store.save(snapshot, rows)
        counts["codex"] = sum(row.get("harness") == "codex" for row in rows.values())
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    home = Path.home()
    # Use the same lock, atomic save, backup and loss checks as the other harnesses.
    try:
        sys.path.insert(0, str(home / DEFAULT_STORAGE))
        import store

    except (ImportError, SyntaxError):
        print("Engram collector library unavailable.", file=sys.stderr)
        return 1
    try:
        counts = collect(home, store, args.dry_run)
    except (
        store.StoreError,
        OSError,
        ValueError,
        TypeError,
        IndexError,
        KeyError,
        RecursionError,
    ):
        print(
            "Codex telemetry unavailable. Check the local Engram store.",
            file=sys.stderr,
        )
        return 1
    print(json.dumps(counts, sort_keys=True))
    return int(bool(counts["failed"]))


if __name__ == "__main__":
    sys.exit(main())
