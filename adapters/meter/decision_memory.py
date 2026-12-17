import hashlib
import hmac
import json

VERSION, MAX_ID_LEN, MAX_CHOICE_LEN, MAX_REQ_LEN, MAX_TTL, MAX_TS = (
    1,
    128,
    180,
    8192,
    2592000,
    2**63 - 1,
)
_HEX = frozenset("0123456789abcdef")
_HASH_KEYS = ("contract_sha256", "evidence_sha256", "checks_sha256")
_STR_KEYS = ("scope", "key", "choice", *_HASH_KEYS)
_BODY_KEYS = ("version", "created_at", "expires_at", *_STR_KEYS)
_RECORD_KEYS = frozenset((*_BODY_KEYS, "checksum"))


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _cjson(obj: object) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")


def _utf8_ok(s: str) -> bool:
    try:
        s.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _is_id(v: object) -> bool:
    return (
        type(v) is str
        and 1 <= len(v) <= MAX_ID_LEN
        and all(33 <= ord(c) <= 126 for c in v)
    )


def _is_line(v: object, limit: int, trimmed: bool = False) -> bool:
    return (
        type(v) is str
        and 1 <= len(v) <= limit
        and bool(v.strip())
        and (not trimmed or v == v.strip())
        and v.splitlines() == [v]
        and all(ord(c) >= 32 and not (0x7F <= ord(c) <= 0x9F) for c in v)
        and _utf8_ok(v)
    )


def _is_req(v: object) -> bool:
    return (
        type(v) is str
        and 1 <= len(v) <= MAX_REQ_LEN
        and bool(v.strip())
        and _utf8_ok(v)
    )


def _is_sha256(v: object) -> bool:
    return type(v) is str and len(v) == 64 and all(c in _HEX for c in v)


def _valid_evidence(ev: object) -> bool:
    return (
        type(ev) is dict
        and bool(ev)
        and all(
            _is_line(k, MAX_ID_LEN, True) and type(v) is str and bool(v) and _utf8_ok(v)
            for k, v in ev.items()
        )
    )


def _valid_checks(ch: object) -> bool:
    return (
        type(ch) is dict
        and bool(ch)
        and all(
            _is_line(k, MAX_ID_LEN, True) and type(v) is bool for k, v in ch.items()
        )
    )


def _hash_contract(req: str) -> str:
    return _sha256(_cjson(["contract", req]))


def _hash_evidence(ev: dict[str, str]) -> str:
    return _sha256(
        _cjson(["evidence", [[k, _sha256(ev[k].encode("utf-8"))] for k in sorted(ev)]])
    )


def _hash_checks(ch: dict[str, bool]) -> str:
    return _sha256(_cjson(["checks", sorted(ch)]))


def _review(reason: str) -> dict[str, str]:
    return {"status": "review", "reason": reason, "choice": ""}


def remember(scope, key, choice, requirements, evidence, checks, now, ttl) -> dict:
    if not (_is_id(scope) and _is_id(key)):
        raise ValueError("invalid scope or key")
    if not _is_line(choice, MAX_CHOICE_LEN):
        raise ValueError("invalid choice")
    if not _is_req(requirements):
        raise ValueError("invalid requirements")
    if not _valid_evidence(evidence):
        raise ValueError("invalid evidence")
    if not _valid_checks(checks) or not all(checks.values()):
        raise ValueError("invalid or failed checks")
    if not (
        type(now) is int
        and type(ttl) is int
        and 0 < ttl <= MAX_TTL
        and 1 <= now <= MAX_TS - ttl
    ):
        raise ValueError("invalid now or ttl")
    body = {
        "version": VERSION,
        "scope": scope,
        "key": key,
        "choice": choice,
        "created_at": now,
        "expires_at": now + ttl,
        "contract_sha256": _hash_contract(requirements),
        "evidence_sha256": _hash_evidence(evidence),
        "checks_sha256": _hash_checks(checks),
    }
    return {**body, "checksum": _sha256(_cjson(body))}


def recall(record, scope, key, requirements, evidence, checks, now) -> dict:
    if type(record) is not dict or set(record.keys()) != _RECORD_KEYS:
        return _review("malformed_record")
    body = {k: record[k] for k in _BODY_KEYS}
    if not (
        type(body["version"]) is int
        and body["version"] == VERSION
        and type(body["created_at"]) is int
        and 1 <= body["created_at"] <= MAX_TS
        and type(body["expires_at"]) is int
        and 1 <= body["expires_at"] <= MAX_TS
        and all(type(body[k]) is str and _utf8_ok(body[k]) for k in _STR_KEYS)
        and _is_sha256(record["checksum"])
    ):
        return _review("malformed_record")
    if not hmac.compare_digest(record["checksum"], _sha256(_cjson(body))):
        return _review("bad_checksum")
    if not (
        body["version"] == VERSION
        and _is_id(body["scope"])
        and _is_id(body["key"])
        and _is_line(body["choice"], MAX_CHOICE_LEN)
        and body["created_at"] > 0
        and 0 < body["expires_at"] - body["created_at"] <= MAX_TTL
        and all(_is_sha256(body[k]) for k in _HASH_KEYS)
    ):
        return _review("malformed_record")
    if not (_is_id(scope) and _is_id(key)):
        return _review("invalid_identity")
    if not (type(now) is int and 1 <= now <= MAX_TS):
        return _review("invalid_time")
    if not _is_req(requirements):
        return _review("invalid_contract")
    if type(evidence) is not dict or not evidence:
        return _review("no_evidence")
    if not _valid_evidence(evidence):
        return _review("invalid_evidence")
    if not _valid_checks(checks):
        return _review("invalid_checks")
    if body["scope"] != scope or body["key"] != key:
        return _review("scope_key_mismatch")
    if now < body["created_at"]:
        return _review("clock_rollback")
    if now >= body["expires_at"]:
        return _review("expired")
    if not all(checks.values()):
        return _review("checks_failed")
    if not hmac.compare_digest(body["contract_sha256"], _hash_contract(requirements)):
        return _review("contract_changed")
    if not hmac.compare_digest(body["evidence_sha256"], _hash_evidence(evidence)):
        return _review("evidence_changed")
    if not hmac.compare_digest(body["checks_sha256"], _hash_checks(checks)):
        return _review("checks_changed")
    return {"status": "reuse", "reason": "ok", "choice": body["choice"]}
