"""Summarize a single local Codex JSONL stream without copying the conversation."""

import json
import sys
from pathlib import Path

from usage import Usage

LIMIT = 1 << 20


def summarize(stream, executable):
    usage = Usage()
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
            if b'"token_count"' in prefix:
                usage.partial = True
            continue
        if b'"turn_context"' in kind:
            usage.context(line)
        elif b'"event_msg"' in kind and b'"token_count"' in prefix:
            try:
                event = json.loads(line)
                payload = event["payload"]
                if event["type"] != "event_msg" or payload["type"] != "token_count":
                    continue
                info = payload.get("info")
                if info is not None:
                    usage.observe(
                        info.get("total_token_usage"), info.get("last_token_usage")
                    )
            except (ValueError, KeyError, TypeError, RecursionError, AttributeError):
                usage.partial = True
    return usage.report(executable, Path.cwd(), None)


if __name__ == "__main__":
    print(json.dumps(summarize(sys.stdin.buffer, "myelum"), allow_nan=False))
