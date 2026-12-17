"""Linux end-to-end check for the installed MCP transport, including atomic upgrades."""

import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def atomic_install(source, target):
    staged = target.with_suffix(".new")
    shutil.copyfile(source, staged)
    staged.chmod(0o755)
    staged.replace(target)


def children(pid):
    tasks = Path(f"/proc/{pid}/task")
    return {
        int(i) for path in tasks.glob("*/children") for i in path.read_text().split()
    }


def check_version(server, binary):
    for pid in children(server.pid) | {server.pid}:
        try:
            if Path(f"/proc/{pid}/exe").samefile(binary):
                return
        except FileNotFoundError:
            continue
    raise AssertionError("MCP is not serving from the replacement executable")


def send(server, **frame):
    server.stdin.write(json.dumps(dict(jsonrpc="2.0", **frame)).encode() + b"\n")
    server.stdin.flush()


def receive(server):
    if not select.select([server.stdout], [], [], 12)[0]:
        raise AssertionError("MCP did not respond")
    return json.loads(server.stdout.readline())


def request(server, seq, method, **params):
    send(server, id=seq, method=method, params=params)
    response = receive(server)
    assert response.get("id") == seq and "result" in response, (seq, method)
    return response["result"]


def boot(server, seq):
    response = request(server, seq, "tools/call", name="engram_boot", arguments={})
    assert response.get("content") and not response.get("isError"), seq


def exercise(server, exe, source, root):
    init = request(
        server,
        1,
        "initialize",
        protocolVersion="2025-06-18",
        capabilities={"roots": {"listChanged": True}},
        clientInfo={"name": "upgrade-test", "version": "1"},
    )
    assert init["protocolVersion"] == "2025-06-18"
    send(server, method="notifications/initialized")
    first = receive(server)
    assert first["method"] == "roots/list"
    roots = {"roots": [{"uri": root.as_uri()}]}
    send(server, id=first["id"], result=roots)
    boot(server, 2)
    tools = request(server, 3, "tools/list")
    atomic_install(source, exe)
    boot(server, 4)
    check_version(server, exe)
    assert request(server, 5, "tools/list") == tools

    # Change binaries with an outstanding server request and a buffered client frame.
    send(server, method="notifications/roots/list_changed")
    second = receive(server)
    assert second["method"] == "roots/list" and second["id"] != first["id"]
    atomic_install(source, exe)
    send(server, id=second["id"], result=roots)
    boot(server, 6)
    check_version(server, exe)
    pids = children(server.pid)
    assert len(pids) == 1

    # Candidate exits, hangs before the handshake or fails filesystem policy.
    for seq, (body, mode) in enumerate(
        [
            (b"exit 1", 0o755),
            (b"exec sleep 25", 0o755),
            (b"touch unexpected", 0o777),
        ],
        7,
    ):
        staged = exe.with_suffix(".bad")
        staged.write_bytes(b"#!/bin/sh\n" + body + b"\n")
        staged.chmod(mode)
        staged.replace(exe)
        boot(server, seq)
        assert not (root.parent / "unexpected").exists()
        assert children(server.pid) == pids

    atomic_install(source, exe)
    # Strict parsing must still see duplicate keys after the upgrade.
    server.stdin.write(b'{"jsonrpc":"2.0","id":10,"method":"ping","method":"ping"}\n')
    server.stdin.flush()
    assert "error" in receive(server)
    boot(server, 11)
    check_version(server, exe)
    assert len(children(server.pid)) == 1


def main():
    source = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        root = base / "registered"
        exe = base / "myelum"
        env = dict(
            os.environ,
            HOME=tmp,
            ENGRAM_DATA_DIR=str(base / "data"),
            MYELUM_MCP_HOT_RELOAD="1",
            DECIDE_OFFLINE="1",
        )
        atomic_install(source, exe)
        subprocess.run(["git", "init", "-q", root], check=True, env=env)
        subprocess.run(
            [exe, "--offline", "memory", "init"],
            cwd=root,
            env=env,
            stdout=subprocess.DEVNULL,
            check=True,
            timeout=15,
        )
        with subprocess.Popen(
            [
                exe,
                "--offline",
                "--tokenizer",
                "o200k_base",
                "mcp",
                "--allow-cache-refresh",
            ],
            cwd=base,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as server:
            try:
                exercise(server, exe, source, root)
                server.stdin.close()
                assert server.wait(timeout=5) == 0
            finally:
                if server.poll() is None:
                    server.kill()
    print("MCP upgrades, dynamic roots, rollback and recovery passed")


if __name__ == "__main__":
    main()
