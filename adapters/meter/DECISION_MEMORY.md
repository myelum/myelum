# Decision Memory

Decision Memory is an explicit local opt-in companion to Engram and Delta using Python stdlib, independent of model, harness, or language. It makes no claims of global installation, autonomous memory, statistical benefits, or synchronization.

## Core API

A trusted host supplies all inputs, never LLM output. `adapters/meter/decision_memory.py` is a pure synchronous API with no IO or dependencies.

- `remember(scope, key, choice, requirements, evidence, checks, now, ttl)` returns a sealed record dict or raises `ValueError`.
- `recall(record, scope, key, requirements, evidence, checks, now)` returns a dict of `status` (`"reuse"` or `"review"`), short stable `reason`, and `choice` (`str` or `""`).

Strict JSON types apply. `scope` and `key` are short opaque ASCII identifiers. `choice` is a single-line Unicode string up to 180 chars with an explicit decision only, never reasoning, secrets, logs, or source. `requirements` is a nonempty bounded stable requirement contract string, not raw prompts. `evidence` is a nonempty dict of opaque labels to exact nonempty source strings. `checks` is a nonempty dict of labels to booleans, all `True`. `now` and `ttl` are positive int epoch seconds, `ttl <= 2592000`.

## Persistence and Invalidation

Records persist only version, scope, key, choice, created and expiry times, and SHA256 hashes of the contract, stably sorted labeled evidence with unambiguous boundaries, and passed checks, never raw source or checks content. A canonical JSON SHA256 checksum seals each record against corruption, not authentication.

`recall` fails closed with `"review"`, `""` choice, and no exception on new, missing, or changed dependency or check, failed checks, changed contract, wrong scope or key, malformed data or bad checksum, clock rollback or expiry, or missing evidence.

## Local Store

`decision_store.save(directory, scope, key, choice, requirements, evidence, checks, now, ttl)` returns `None`. `decision_store.lookup(directory, scope, key, requirements, evidence, checks, now)` returns the `recall` dict. `directory` must be an existing trusted absolute POSIX `pathlib.Path`, user-owned, mode `0700`, without symlinks.

## Example

```python
from pathlib import Path
import tempfile
from adapters.meter import decision_store

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp).resolve()
    req, ev, chk = "v1.utf8", {"s1": "a=1"}, {"c1": True}
    decision_store.save(d, "sc1", "k1", "use_utf8", req, ev, chk, 1700000000, 3600)
    res = decision_store.lookup(d, "sc1", "k1", "v2.utf8", {"s1": "a=2"}, chk, 1700000010)
    choice = "" if res["status"] == "review" else res["choice"]
```
