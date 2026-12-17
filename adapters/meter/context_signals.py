"""Standalone numeric context signal extraction for Myelum."""

from __future__ import annotations

import json
import re
import sys
from typing import Any

MAX_BYTES = 4 * 1024 * 1024
MAX_ITEMS = 10_000
_TOP_KEYS = frozenset(("targets", "delivered"))
_ROW_KEYS = frozenset(("file", "target", "sha256"))
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII).fullmatch


def _index_rows(rows: Any, *, non_empty: bool) -> dict[tuple[str, str], str]:
    if not isinstance(rows, list) or (non_empty and not rows) or len(rows) > MAX_ITEMS:
        raise ValueError("invalid list")
    indexed: dict[tuple[str, str], str] = {}
    for row in rows:
        if not isinstance(row, dict) or row.keys() != _ROW_KEYS:
            raise ValueError("invalid row")
        vals = (row["file"], row["target"], row["sha256"])
        if not all(isinstance(v, str) and _HEX64(v) for v in vals):
            raise ValueError("invalid field")
        key, digest = (vals[0], vals[1]), vals[2]
        prev = indexed.get(key)
        if prev is not None and prev != digest:
            raise ValueError("conflicting duplicate")
        indexed[key] = digest
    return indexed


def derive(targets: Any, delivered: Any) -> dict[str, int]:
    target_map = _index_rows(targets, non_empty=True)
    delivered_map = _index_rows(delivered, non_empty=False)
    verified = sum(1 for k, d in target_map.items() if delivered_map.get(k) == d)
    return {
        "files": len({f for f, _ in target_map}),
        "targets": len(target_map),
        "verified": verified,
    }


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def _reject_constant(_: str) -> Any:
    raise ValueError("invalid constant")


def _read_stdin_json() -> Any:
    buf = getattr(sys.stdin, "buffer", None)
    if buf is None:
        raw = sys.stdin.read(MAX_BYTES + 1).encode("utf-8")
    else:
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_BYTES and (chunk := buf.read(MAX_BYTES + 1 - total)):
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
    if len(raw) > MAX_BYTES:
        raise ValueError("payload too large")
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_strict_object,
        parse_constant=_reject_constant,
    )


def main(argv: list[str] | None = None) -> int:
    try:
        if argv:
            raise ValueError("unexpected arguments")
        payload = _read_stdin_json()
        if not isinstance(payload, dict) or payload.keys() != _TOP_KEYS:
            raise ValueError("invalid payload")
        result = derive(payload["targets"], payload["delivered"])
    except (ValueError, UnicodeDecodeError, RecursionError):
        sys.stderr.write("error: invalid input\n")
        return 1
    sys.stdout.write(json.dumps(result, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
