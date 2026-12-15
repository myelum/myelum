"""Codex cumulative counters for one journal, independent of context occupancy."""

import json
import math
import os
import re
import subprocess
import time

FIELDS = (
    "input_tokens",
    "cached_input_tokens",
    "output_tokens",
    "cache_write_input_tokens",
)
ZERO = (0, 0, 0, 0)
UNKNOWN = "unknown"


def read_meter(executable, root, request):
    result = subprocess.run(
        [executable, "--offline", "meter", "--stdin"],
        input=json.dumps(request).encode(),
        cwd=root,
        env={**os.environ, "DECIDE_OFFLINE": "1"},
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=1,
        check=True,
    )
    reply = json.loads(result.stdout)
    if any(reply[key] != request[key] for key in ("model", *FIELDS)):
        raise ValueError("meter counters differ")
    price = reply["cost_usd"]
    if reply["pricing"] != "configured" or request["model"] == UNKNOWN:
        price = None
    elif type(price) not in (int, float) or not math.isfinite(price) or price < 0:
        raise ValueError("invalid cost")
    delta = reply.get("delta_tokens")
    return price, delta if type(delta) is int else None


class Usage:
    def __init__(self):
        self.model = UNKNOWN
        self.previous = ZERO
        self.models = {}
        self.max_request = {}
        self.cache = {}
        self.partial = False
        self.resets = 0

    def context(self, line):
        self.model = UNKNOWN
        if not line:
            return
        try:
            event = json.loads(line)
            model = event["payload"]["model"]
            if event["type"] == "turn_context" and re.fullmatch(
                r"[a-zA-Z0-9._-]{1,96}", model
            ):
                self.model = model
        except (KeyError, TypeError, ValueError, RecursionError):
            pass

    def observe(self, totals, last=None):
        if totals is None:
            return
        try:
            current = tuple(totals[key] for key in FIELDS[:3]) + (
                totals.get("cache_write_input_tokens", 0),
            )
        except (KeyError, TypeError):
            self.partial = True
            return
        if (
            any(type(n) is not int or not 0 <= n < 2**63 for n in current)
            or current[1] + current[3] > current[0]
        ):
            self.partial = True
            return
        if current == self.previous:
            return
        # The cursor spans model switches and compactions. A reset begins a new
        # series, while repeated rate-limit updates contribute nothing.
        change = tuple(n - old for n, old in zip(current, self.previous))
        if min(change) < 0:
            self.resets += 1
            change = current
        if change[1] + change[3] > change[0]:
            self.partial = True
            return
        self.previous = current
        if change != ZERO:
            size = last.get("input_tokens") if isinstance(last, dict) else None
            previous = self.max_request.get(self.model, 0)
            if type(size) is int and 0 < size == change[0] and previous is not None:
                self.max_request[self.model] = max(previous, size)
            elif change[0]:
                self.max_request[self.model] = None
            old = self.models.get(self.model, ZERO)
            self.models[self.model] = tuple(a + b for a, b in zip(old, change))

    def report(self, executable, root, ledger):
        comparison = None
        if ledger and not ledger["partial"] and ledger["delta"] is not None:
            comparison = {
                "baseline": ledger["referenceTokens"],
                "payload": ledger["payloadTokens"],
                "reread": ledger["readTokens"],
            }
        rows = []
        delta = None
        now = time.monotonic()
        # Bound meter work per poll so timeouts cannot starve the handoff guard.
        models = self.models or ({UNKNOWN: ZERO} if comparison else {})
        for model, counts in models.items():
            request = dict(zip(FIELDS, counts), model=model)
            maximum = self.max_request.get(model)
            if maximum:
                request["max_request_input_tokens"] = maximum
            if comparison:
                request["comparisons"] = [comparison]
            cached = self.cache.get(model)
            if not cached or cached[0] != request or now >= cached[3]:
                try:
                    if time.monotonic() - now < 0.5:
                        price, measured = read_meter(executable, root, request)
                        cached = (request, price, measured, now + 60)
                    else:
                        cached = (request, None, None, now)
                except (
                    OSError,
                    ValueError,
                    TypeError,
                    KeyError,
                    OverflowError,
                    RecursionError,
                    subprocess.SubprocessError,
                ):
                    cached = (request, None, None, now + 30)
                self.cache[model] = cached
            if comparison:
                delta = cached[2]
                comparison = None
            if counts != ZERO:
                rows.append(
                    dict(
                        zip(FIELDS, counts),
                        model=model,
                        max_request_input_tokens=maximum,
                        cost_usd=cached[1],
                    )
                )
        price = None
        if (
            rows
            and not self.partial
            and all(row["cost_usd"] is not None for row in rows)
        ):
            price = math.fsum(row["cost_usd"] for row in rows)
        totals = {key: sum(row[key] for row in rows) for key in FIELDS}
        return dict(
            models=rows,
            partial=self.partial,
            resets=self.resets,
            cost_usd=price,
            delta_tokens=delta,
            uncached_input_tokens=totals["input_tokens"]
            - totals["cached_input_tokens"]
            - totals["cache_write_input_tokens"],
            **totals,
        )
