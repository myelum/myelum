from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import secrets
import stat
import sys
from pathlib import Path

MAX_FILE, MAX_STDIN = 32 * 1024, 2 * 1024 * 1024
SAVE_KEYS = frozenset(
    ("scope", "key", "choice", "requirements", "evidence", "checks", "now", "ttl")
)
LOOKUP_KEYS = frozenset(("scope", "key", "requirements", "evidence", "checks", "now"))
_CLOEXEC, _NONBLOCK = getattr(os, "O_CLOEXEC", 0), getattr(os, "O_NONBLOCK", 0)


def _REVIEW(r):
    return {"status": "review", "reason": r, "choice": ""}


def _SAFE(st):
    return (
        stat.S_ISREG(st.st_mode)
        and stat.S_IMODE(st.st_mode) == 0o600
        and st.st_uid == os.geteuid()
    )


def _load_memory():
    here = Path(__file__)
    if os.name != "posix" or not here.is_absolute() or here.is_symlink():
        raise RuntimeError("unsafe module path")
    target = here.parent / "decision_memory.py"
    st = os.lstat(target)
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o002):
        raise RuntimeError("unsafe sibling module")
    spec = importlib.util.spec_from_file_location("_decision_memory_sibling", target)
    if spec is None or spec.loader is None:
        raise RuntimeError("sibling load failed")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    if not (
        callable(getattr(mod, "remember", None))
        and callable(getattr(mod, "recall", None))
    ):
        raise TypeError("invalid sibling module")
    return mod


_MEMORY = _load_memory()


def _loads_strict(raw: bytes) -> dict:
    def _no_dup(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate key")
            out[k] = v
        return out

    def _bad(_):
        raise ValueError("invalid constant")

    obj = json.loads(
        raw.decode("utf-8"), object_pairs_hook=_no_dup, parse_constant=_bad
    )
    if not isinstance(obj, dict):
        raise TypeError("expected object")
    return obj


def _read_bounded(reader, limit: int) -> bytes:
    chunks, total = [], 0
    while chunk := reader(min(65536, limit + 1 - total)):
        total += len(chunk)
        if total > limit:
            raise ValueError("too large")
        chunks.append(chunk)
    return b"".join(chunks)


def _entry_name(scope: str, key: str) -> str:
    return (
        hashlib.sha256(
            json.dumps([scope, key], separators=(",", ":"), ensure_ascii=True).encode(
                "ascii"
            )
        ).hexdigest()
        + ".json"
    )


def _open_dir(directory: Path) -> int:
    if (
        os.name != "posix"
        or not isinstance(directory, Path)
        or not directory.is_absolute()
        or ".." in directory.parts
    ):
        raise ValueError("invalid directory")
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _CLOEXEC)
    try:
        st = os.fstat(dfd)
        if (
            not stat.S_ISDIR(st.st_mode)
            or stat.S_IMODE(st.st_mode) != 0o700
            or st.st_uid != os.geteuid()
        ):
            raise PermissionError("unsafe directory")
        return dfd
    except Exception:
        os.close(dfd)
        raise


def save(
    directory, scope, key, choice, requirements, evidence, checks, now, ttl
) -> None:
    rec = _MEMORY.remember(scope, key, choice, requirements, evidence, checks, now, ttl)
    if not isinstance(rec, dict):
        raise TypeError("invalid record")
    data = json.dumps(
        rec, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")
    if len(data) > MAX_FILE:
        raise ValueError("record too large")
    name, dfd, tmp = _entry_name(scope, key), _open_dir(directory), None
    try:
        try:
            if not _SAFE(os.lstat(name, dir_fd=dfd)):
                raise PermissionError("unsafe target")
        except FileNotFoundError:
            pass
        cand = f".tmp.{secrets.token_hex(12)}"
        fd = os.open(
            cand,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _CLOEXEC,
            0o600,
            dir_fd=dfd,
        )
        tmp = cand
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                if n <= 0:
                    raise OSError("short write")
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None
        try:
            os.fsync(dfd)
        except OSError:
            pass
    except Exception:
        if tmp is not None:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass
        raise
    finally:
        os.close(dfd)


def lookup(directory, scope, key, requirements, evidence, checks, now) -> dict:
    try:
        dfd = _open_dir(directory)
    except (OSError, ValueError):
        return _REVIEW("unsafe_directory")
    try:
        if not (isinstance(scope, str) and isinstance(key, str)):
            return _REVIEW("invalid_input")
        try:
            fd = os.open(
                _entry_name(scope, key),
                os.O_RDONLY | os.O_NOFOLLOW | _NONBLOCK | _CLOEXEC,
                dir_fd=dfd,
            )
        except FileNotFoundError:
            return _REVIEW("missing")
        except OSError:
            return _REVIEW("unsafe_file")
        try:
            st = os.fstat(fd)
            if not _SAFE(st) or st.st_size > MAX_FILE:
                return _REVIEW("unsafe_file")
            raw = _read_bounded(lambda n: os.read(fd, n), MAX_FILE)
        except (OSError, ValueError):
            return _REVIEW("unsafe_file")
        finally:
            os.close(fd)
        try:
            rec = _loads_strict(raw)
        except (UnicodeDecodeError, TypeError, ValueError, RecursionError):
            return _REVIEW("corrupt_file")
        return _MEMORY.recall(rec, scope, key, requirements, evidence, checks, now)
    finally:
        os.close(dfd)


def main(argv=None) -> int:
    try:
        args = sys.argv[1:] if argv is None else list(argv)
        if len(args) != 2 or args[0] not in ("save", "lookup"):
            raise ValueError("invalid args")
        cmd, directory = args[0], Path(args[1])
        payload = _loads_strict(_read_bounded(sys.stdin.buffer.read, MAX_STDIN))
        if payload.keys() != (SAVE_KEYS if cmd == "save" else LOOKUP_KEYS):
            raise ValueError("invalid keys")
        out = (
            (save(directory, **payload) or {"status": "saved"})
            if cmd == "save"
            else lookup(directory, **payload)
        )
        sys.stdout.write(
            json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            + "\n"
        )
        return 0
    except (OSError, TypeError, ValueError, OverflowError, RuntimeError):
        sys.stderr.write("error\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
