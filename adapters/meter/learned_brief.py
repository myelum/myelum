#!/usr/bin/env python3
import argparse
import errno
import importlib.util
import json
import math
import os
import re
import stat
import subprocess
import sys

MAX_HISTORY, MAX_TASK, MAX_FEATURES = 1048576, 16384, 256
MAX_DELTA_STDIN, MAX_VERIFIED = 262144, 1024
FEATURE_KEYS = frozenset(("files", "targets", "verified"))
DELTA_KEYS = frozenset(("task", "verified"))
CACHE_RE = re.compile(r"^([0-9]{1,19})/([0-9]{1,19})$")
OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


class _Err(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise _Err("invalid_args")


def _emit(err, action, reason, eligible=0, rows=0, task_bytes=0, out_bytes=0, rc=0):
    line = (
        json.dumps(
            {
                "action": action,
                "reason": reason,
                "eligible": int(eligible),
                "rows": int(rows),
                "task_bytes": int(task_bytes),
                "out_bytes": int(out_bytes),
                "rc": int(rc),
            },
            separators=(",", ":"),
        )
        + "\n"
    )
    try:
        err.write(line)
    except TypeError:
        err.write(line.encode("ascii"))
    err.flush()


def _read_regular(path, max_bytes, private=False):
    if not os.path.isabs(path):
        raise _Err("history_invalid")
    try:
        fd = os.open(path, OPEN_FLAGS)
    except OSError as exc:
        raise _Err(
            "history_symlink" if exc.errno == errno.ELOOP else "history_unreadable"
        )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _Err("history_special")
        if (
            private
            and os.name == "posix"
            and (st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & ~0o600))
        ):
            raise _Err("history_not_private")
        if st.st_size > max_bytes:
            raise _Err("history_oversize")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                return b"".join(chunks)
            total += len(chunk)
            if total > max_bytes:
                raise _Err("history_oversize")
            chunks.append(chunk)
    finally:
        os.close(fd)


def _has_no_egress(cwd, canon):
    for cur in dict.fromkeys((cwd, canon)):
        while True:
            for name in (".engram", ".myelum"):
                try:
                    os.lstat(os.path.join(cur, name, "no-egress"))
                    return True
                except (FileNotFoundError, NotADirectoryError):
                    pass
                except OSError:
                    return True
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    return False


def _opted_in(filename, canon):
    path = os.path.join(os.path.expanduser("~"), ".config", "myelum", filename)
    try:
        return canon in _read_regular(path, MAX_HISTORY).decode("utf-8").splitlines()
    except (UnicodeDecodeError, _Err):
        return False


def _load_policy(session=False):
    name, fname = (
        ("_myelum_session_policy", "session_policy.py")
        if session
        else ("_myelum_cost_policy", "cost_policy.py")
    )
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), fname)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise _Err("policy_error")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop(spec.name, None)
        raise
    return mod


def _load_delta():
    path = os.path.join(
        os.path.dirname(os.path.realpath(__file__)), "evidence_delta.py"
    )
    spec = importlib.util.spec_from_file_location("_myelum_evidence_delta", path)
    if spec is None or spec.loader is None:
        raise _Err("delta_error")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop(spec.name, None)
        raise
    return mod


def _load_workspace_hint():
    import importlib.util

    path = os.path.join(
        os.path.dirname(os.path.realpath(__file__)), "workspace_hint.py"
    )
    spec = importlib.util.spec_from_file_location("_myelum_workspace_hint", path)
    if spec is None or spec.loader is None:
        raise _Err("delta_error")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _parse_delta_stdin(inp):
    chunks, total = [], 0
    while True:
        chunk = inp.read(MAX_DELTA_STDIN + 1 - total)
        if not chunk:
            break
        if isinstance(chunk, str):
            try:
                chunk = chunk.encode("utf-8")
            except UnicodeEncodeError:
                raise _Err("delta_invalid")
        total += len(chunk)
        if total > MAX_DELTA_STDIN:
            raise _Err("delta_oversize")
        chunks.append(chunk)
    try:
        text = b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise _Err("delta_invalid")

    def _nd(ps):
        d = {}
        for k, v in ps:
            if k in d:
                raise _Err("delta_invalid")
            d[k] = v
        return d

    def _bad(_):
        raise _Err("delta_invalid")

    try:
        obj = json.loads(
            text,
            object_pairs_hook=_nd,
            parse_float=_bad,
            parse_constant=_bad,
        )
    except _Err:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError):
        raise _Err("delta_invalid")
    if not isinstance(obj, dict) or set(obj.keys()) != DELTA_KEYS:
        raise _Err("delta_invalid")
    task_str, raw_verified = obj["task"], obj["verified"]
    if not isinstance(task_str, str) or not isinstance(raw_verified, list):
        raise _Err("delta_invalid")
    if len(raw_verified) > MAX_VERIFIED:
        raise _Err("delta_invalid")
    try:
        task = task_str.encode("utf-8")
    except UnicodeEncodeError:
        raise _Err("delta_invalid")
    if len(task) > MAX_TASK:
        raise _Err("task_oversize")
    verified = []
    for item in raw_verified:
        if not isinstance(item, list) or len(item) != 3:
            raise _Err("delta_invalid")
        rel, start, body = item
        if (
            not isinstance(rel, str)
            or not rel.strip()
            or len(rel) > 4096
            or os.path.isabs(rel)
            or rel.startswith(("/", "\\"))
            or "\\" in rel
            or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in rel)
            or any(seg in ("", ".", "..") for seg in rel.split("/"))
            or type(start) is not int
            or start < 1
            or start > 1000000000
            or not isinstance(body, str)
        ):
            raise _Err("delta_invalid")
        try:
            rel.encode("utf-8")
            body.encode("utf-8")
        except UnicodeEncodeError:
            raise _Err("delta_invalid")
        verified.append((rel, start, body))
    return task, verified


def _extract_standard_hint(raw_stderr):
    if not raw_stderr or len(raw_stderr) > MAX_HISTORY:
        return ""
    try:
        text = (
            raw_stderr.decode("utf-8")
            if isinstance(raw_stderr, (bytes, bytearray))
            else raw_stderr
        )
    except UnicodeDecodeError:
        return ""
    candidates = [text.strip()]
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) > 1:
        candidates.extend(reversed(lines))
    for cand in candidates:
        if not cand.startswith("{"):
            continue
        try:
            obj = json.loads(cand)
        except (json.JSONDecodeError, ValueError, RecursionError):
            continue
        if not isinstance(obj, dict):
            continue
        stats = obj.get("stats")
        if isinstance(stats, dict) and "guidance" in stats:
            return stats["guidance"] if isinstance(stats["guidance"], str) else ""
        hint = obj.get("guidance")
        if isinstance(hint, str):
            return hint
    return ""


def _parse_features(raw):
    if not isinstance(raw, str):
        raise _Err("invalid_args")
    try:
        raw_bytes = raw.encode("utf-8")
    except UnicodeEncodeError:
        raise _Err("invalid_args")
    if len(raw_bytes) >= MAX_FEATURES:
        raise _Err("invalid_args")

    def _nd(ps):
        d = {}
        for k, v in ps:
            if k in d:
                raise _Err("invalid_args")
            d[k] = v
        return d

    def _bad(_):
        raise _Err("invalid_args")

    try:
        obj = json.loads(
            raw,
            object_pairs_hook=_nd,
            parse_float=_bad,
            parse_constant=_bad,
        )
    except _Err:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError):
        raise _Err("invalid_args")
    if not isinstance(obj, dict) or set(obj.keys()) != FEATURE_KEYS:
        raise _Err("invalid_args")
    for v in obj.values():
        if type(v) is not int:
            raise _Err("invalid_args")
    files, targets, verified = obj["files"], obj["targets"], obj["verified"]
    if (
        files < 1
        or files > 10000
        or targets < 1
        or targets > 10000
        or files > targets
        or verified < 0
        or verified > targets
    ):
        raise _Err("invalid_args")
    return {"files": files, "targets": targets, "verified": verified}


def run(argv=None, stdin=None, stdout=None, stderr=None):
    inp = getattr(sys.stdin, "buffer", sys.stdin) if stdin is None else stdin
    out = getattr(sys.stdout, "buffer", sys.stdout) if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    eligible = nrows = task_bytes = 0
    try:
        p = _Parser(prog="learned_brief.py")
        p.add_argument("--myelum", required=True)
        p.add_argument("--history", required=True)
        p.add_argument("--phase", required=True, choices=("first", "followup"))
        p.add_argument("--session", required=True)
        p.add_argument("--cache-window", default="0/0")
        p.add_argument("--budget", type=int, default=1800)
        p.add_argument("--engine", action="store_true")
        p.add_argument("--boot-supplied", action="store_true")
        p.add_argument("--features", default=None)
        p.add_argument("--session-policy", action="store_true")
        p.add_argument("--delta-stdin", action="store_true")
        a = p.parse_args(sys.argv[1:] if argv is None else argv)
        cm = CACHE_RE.fullmatch(a.cache_window)
        if (
            not os.path.isabs(a.myelum)
            or not os.path.isabs(a.history)
            or not a.session.strip()
            or a.session.startswith("-")
            or any(c in a.session for c in "\x00\r\n")
            or not cm
            or int(cm.group(1)) > int(cm.group(2))
            or a.budget <= 0
            or (a.session_policy and a.features is None)
            or (a.delta_stdin and not a.session_policy)
        ):
            raise _Err("invalid_args")
        features = _parse_features(a.features) if a.features is not None else None
        if os.environ.get("MYELUM_BRIEF_DISABLE") == "1":
            _emit(err, "skip", "disabled_env")
            return 0
        cwd = os.getcwd()
        canon = os.path.realpath(cwd)
        if _has_no_egress(cwd, canon):
            _emit(err, "skip", "no_egress")
            return 0
        if not _opted_in("brief-roots", canon):
            _emit(err, "skip", "not_opted_in")
            return 0
        if a.engine and not _opted_in("engine-roots", canon):
            _emit(err, "skip", "engine_not_opted_in")
            return 0

        def _nd(ps):
            d = {}
            for k, v in ps:
                if k in d:
                    raise _Err("history_invalid")
                d[k] = v
            return d

        def _nc(_):
            raise _Err("history_invalid")

        try:
            rows = json.loads(
                _read_regular(a.history, MAX_HISTORY, True).decode("utf-8"),
                object_pairs_hook=_nd,
                parse_constant=_nc,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
            raise _Err("history_invalid")
        if not isinstance(rows, list):
            raise _Err("history_invalid")
        stk = [(rows, 0)]
        while stk:
            x, d = stk.pop()
            if d > 32:
                raise _Err("history_invalid")
            stk.extend(
                (v, d + 1)
                for v in (x.values() if isinstance(x, dict) else x)
                if isinstance(v, (dict, list))
            )
        nrows = len(rows)
        try:
            if a.session_policy:
                dec = _load_policy(session=True).decide_session(rows, a.phase, features)
            elif features is not None:
                dec = _load_policy().decide_context(rows, a.phase, features)
            else:
                dec = _load_policy().decide(rows, a.phase)
        except _Err:
            raise
        except (
            ArithmeticError,
            AttributeError,
            ImportError,
            LookupError,
            OSError,
            RuntimeError,
            SyntaxError,
            TypeError,
            ValueError,
        ):
            raise _Err("policy_error")
        if not isinstance(dec, dict) or dec.get("action") not in ("adaptive", "skip"):
            raise _Err("policy_error")
        elig = dec.get("eligible", 0)
        eligible = elig if isinstance(elig, int) and not isinstance(elig, bool) else 0
        if dec["action"] == "skip":
            _emit(err, "skip", "policy_skip", eligible, nrows)
            return 0
        try:
            mst = os.stat(a.myelum)
        except OSError:
            raise _Err("invalid_myelum")
        if not stat.S_ISREG(mst.st_mode) or not os.access(a.myelum, os.X_OK):
            raise _Err("invalid_myelum")
        verified = None
        if a.delta_stdin:
            task, verified = _parse_delta_stdin(inp)
        else:
            task = inp.read(MAX_TASK + 1)
            task = task.encode("utf-8") if isinstance(task, str) else task
            if len(task) > MAX_TASK:
                raise _Err("task_oversize")
        task_bytes = len(task)
        cmd = (
            [
                a.myelum,
                "--offline",
                "brief",
                "--bundle",
                "--task-stdin",
                "--policy",
                "auto",
                "--stats",
                "--session",
                a.session,
                "--cache-window",
                a.cache_window,
                "--budget",
                str(a.budget),
            ]
            + (["--engine"] if a.engine else [])
            + (["--boot-supplied"] if a.boot_supplied else [])
        )
        try:
            proc = subprocess.run(
                cmd,
                input=task,
                capture_output=True,
                env=dict(os.environ, DECIDE_OFFLINE="1"),
                check=False,
                timeout=5,
            )
        except subprocess.TimeoutExpired:
            raise _Err("exec_timeout")
        except OSError:
            raise _Err("exec_error")
        if proc.returncode != 0:
            _emit(
                err,
                "error",
                "exec_failed",
                eligible,
                nrows,
                task_bytes,
                0,
                proc.returncode,
            )
            return 1
        if a.delta_stdin:
            try:
                packet_text = proc.stdout.decode("utf-8")
            except UnicodeDecodeError:
                raise _Err("delta_error")
            standard_hint = _extract_standard_hint(proc.stderr)
            try:
                res = _load_delta().compact_brief(packet_text, standard_hint, verified)
            except _Err:
                raise
            except (
                ArithmeticError,
                AttributeError,
                ImportError,
                LookupError,
                OSError,
                RuntimeError,
                SyntaxError,
                TypeError,
                ValueError,
            ):
                raise _Err("delta_error")
            if not isinstance(res, (tuple, list)) or len(res) != 3:
                raise _Err("delta_error")
            packet, guidance, audit = res
            if (
                not isinstance(packet, str)
                or not isinstance(guidance, str)
                or not isinstance(audit, dict)
                or not all(
                    isinstance(k, str)
                    and isinstance(v, (int, float))
                    and not isinstance(v, bool)
                    and (isinstance(v, int) or math.isfinite(v))
                    for k, v in audit.items()
                )
            ):
                raise _Err("delta_error")
            if audit.get("applied") == 1:
                try:
                    guidance = _load_workspace_hint().add_workspace_hint(
                        guidance, os.getcwd()
                    )
                except _Err:
                    raise
                except (
                    ArithmeticError,
                    AttributeError,
                    ImportError,
                    LookupError,
                    OSError,
                    RuntimeError,
                    SyntaxError,
                    TypeError,
                    ValueError,
                    subprocess.SubprocessError,
                ):
                    raise _Err("delta_error")
                if not isinstance(guidance, str):
                    raise _Err("delta_error")
            try:
                payload = (
                    json.dumps(
                        {"packet": packet, "guidance": guidance, "audit": audit},
                        separators=(",", ":"),
                        allow_nan=False,
                    )
                    + "\n"
                ).encode("utf-8")
            except (TypeError, ValueError, UnicodeEncodeError):
                raise _Err("delta_error")
            out.write(payload)
            out.flush()
            _emit(
                err,
                "adaptive",
                "ok",
                eligible,
                nrows,
                task_bytes,
                len(payload),
                0,
            )
            return 0
        out.write(proc.stdout)
        out.flush()
        _emit(err, "adaptive", "ok", eligible, nrows, task_bytes, len(proc.stdout), 0)
        return 0
    except _Err as exc:
        _emit(err, "error", exc.args[0], eligible, nrows, task_bytes, 0, 1)
        return 1
    except OSError:
        _emit(err, "error", "io_error", eligible, nrows, task_bytes, 0, 1)
        return 1


if __name__ == "__main__":
    raise SystemExit(run())
