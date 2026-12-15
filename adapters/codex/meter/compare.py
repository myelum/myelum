#!/usr/bin/python3 -B
"""Compare two explicitly selected local Codex rollouts, A minus B."""

import argparse
import json
import math
import os
import subprocess
import sys

from codex_usage import summarize
from usage import FIELDS, UNKNOWN


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default diagnostics can echo private paths.
        self.print_usage(sys.stderr)
        self.exit(2)


def record(path):
    with open(path, "rb") as stream:
        report = summarize(stream, None)
    if report["partial"] or len(report["models"]) != 1:
        raise ValueError
    row = report["models"][0]
    # Usage.context validates the model ID and Usage.report omits zero rows.
    if row["model"] == UNKNOWN:
        raise ValueError
    keys = ("model", *FIELDS, "reasoning_output_tokens", "max_request_input_tokens")
    return {key: row[key] for key in keys}


def numeric(reply, *keys):
    result = {}
    for key in keys:
        value = reply[key]
        if value is not None and (
            type(value) not in (int, float) or not math.isfinite(value)
        ):
            raise ValueError
        result[key] = value
    return result


def compare(pair, prices):
    command = ["myelum", "--offline", "meter", "--compare", "--stdin"]
    if prices is not None:
        command.extend(["--prices", prices])
    completed = subprocess.run(
        command,
        input=json.dumps(pair).encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={**os.environ, "DECIDE_OFFLINE": "1"},
        check=True,
        timeout=5,
    )
    reply = json.loads(completed.stdout)
    result = numeric(
        reply,
        "delta_tokens",
        "delta_output_tokens",
        "delta_reasoning_output_tokens",
        "delta_usd",
    )
    for side, request in pair.items():
        row = reply[side]
        for key in ("model", *FIELDS, "reasoning_output_tokens"):
            if row[key] != request[key]:
                raise ValueError
        result[side] = {
            "model": request["model"],
            **numeric(
                row,
                *FIELDS,
                "uncached_input_tokens",
                "reasoning_output_tokens",
                "non_reasoning_output_tokens",
                "total_tokens",
                "cost_usd",
            ),
        }
    return result


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("a", metavar="A.jsonl")
    parser.add_argument("b", metavar="B.jsonl")
    parser.add_argument("--prices", metavar="PATH")
    args = parser.parse_args()
    try:
        pair = {"a": record(args.a), "b": record(args.b)}
    except (OSError, ValueError, OverflowError):
        parser.exit(
            2, "Each rollout needs readable, nonpartial usage for one known model.\n"
        )
    if pair["a"]["model"] != pair["b"]["model"]:
        parser.exit(2, "Both rollouts must use the same model.\n")
    try:
        result = compare(pair, args.prices)
    except (
        OSError,
        ValueError,
        OverflowError,
        TypeError,
        KeyError,
        RecursionError,
        subprocess.SubprocessError,
    ):
        parser.exit(
            2, "Offline comparison failed. Check Myelum and the price catalog.\n"
        )
    print(json.dumps(result, allow_nan=False))


if __name__ == "__main__":
    main()
