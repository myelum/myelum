"""Summarize a single local Codex JSONL stream without copying the conversation."""

import json
import re
import sys
from pathlib import Path

from usage import UNKNOWN, Usage

LIMIT = 1 << 20


def scan(stream, thread=None):
    """Choose one source for the entire thread. Never sum provider and UI snapshots."""
    usage = Usage()
    records = Usage()
    start = end = None
    own = False
    malformed = False
    other_thread = False
    kind_name = "main"
    calls = 0
    while line := stream.readline(LIMIT):
        prefix = line[:240]
        kind = prefix.partition(b'"payload"')[0]
        # Bound memory even for very large inline media. Unknown turns invalidate
        # model attribution until another verified turn establishes it again.
        if len(line) == LIMIT and not line.endswith(b"\n"):
            while line and not line.endswith(b"\n"):
                line = stream.readline(LIMIT)
            if b'"turn_context"' in kind:
                usage.context(None)
            if b'"token_usage_record"' in kind:
                malformed = True
            if b'"token_count"' in prefix:
                usage.partial = True
            continue
        if b'"session_meta"' in kind and start is None:
            # Only read the metadata prefix. Base instructions are not telemetry.
            header = line[:4096].partition(b'"base_instructions"')[0]
            match = re.search(rb'"id"\s*:\s*"([0-9a-f-]{36})"', header)
            if match:
                identifier = match[1].decode()
                if thread is not None and thread != identifier:
                    malformed = True
                thread = identifier
            stamp = re.search(rb'"timestamp"\s*:\s*"([0-9T.:Z+-]{16,35})"', prefix)
            if stamp:
                start = stamp[1].decode()
            if b'"subagent"' in header:
                kind_name = "subagent"
        elif b'"token_usage_record"' in kind:
            try:
                event = json.loads(line)
                if event["type"] != "token_usage_record":
                    continue
                payload = event["payload"]
                if thread is not None and payload["thread_id"] != thread:
                    other_thread = True
                    continue
                model = payload.get("model")
                records.model = (
                    model
                    if isinstance(model, str)
                    and re.fullmatch(r"[a-zA-Z0-9._-]{1,96}", model)
                    else UNKNOWN
                )
                before = records.previous
                records.observe(payload["thread_token_usage"], payload.get("usage"))
                calls += records.previous != before
                own = True
                end = event.get("timestamp")
            except (ValueError, KeyError, TypeError, RecursionError, AttributeError):
                malformed = True
        elif b'"turn_context"' in kind:
            usage.context(line)
        elif b'"event_msg"' in kind and b'"token_count"' in prefix:
            try:
                event = json.loads(line)
                payload = event["payload"]
                if event["type"] != "event_msg" or payload["type"] != "token_count":
                    continue
                info = payload.get("info")
                if info is not None:
                    if not own:
                        end = event.get("timestamp")
                    usage.observe(
                        info.get("total_token_usage"), info.get("last_token_usage")
                    )
            except (ValueError, KeyError, TypeError, RecursionError, AttributeError):
                usage.partial = True
    selected = records if own else usage
    selected.partial |= malformed or (other_thread and not own)
    meta = {
        "start": start,
        "end": end,
        "kind": kind_name,
        "model_calls": calls if own else None,
    }
    return selected, meta


def summarize(stream, executable):
    usage, _ = scan(stream)
    return usage.report(executable, Path.cwd(), None)


if __name__ == "__main__":
    print(json.dumps(summarize(sys.stdin.buffer, "myelum"), allow_nan=False))
