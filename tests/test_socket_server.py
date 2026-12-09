"""Component tests of the socket server: limits, line reading, and the peer identification on a fake host."""
from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import pytest

from daemons import NAME, call, daemon, docker_daemon
from fakes import CALLER_ID, FakeDockerEngine, FakePeerSource, caller, compose_labels, write_grants
from peercred_rpc import Limits
from peercred_rpc._connection import LineReader

ECHO = {"jsonrpc": "2.0", "id": 1, "method": "echo", "params": {"text": "hello"}}
REQUEST_SIZE_MAX = Limits().request_size_max


@pytest.fixture
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    deploy = tmp_path / "deploy"
    write_grants(deploy, NAME, "echo:\n  - {text: hello}\n")
    return deploy


def test_large_request_is_refused(tmp_path: Path, folder: Path) -> None:
    with daemon(tmp_path, caller(str(folder))) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            response = call(client, lines, b'{"x": "' + b"a" * REQUEST_SIZE_MAX + b'"}\n')
            assert response["error"] == {"code": -32600, "message": "invalid request"}
            assert lines.readline() == b""                  # the daemon closed the connection
        # A line of exactly request_size_max bytes is a request: the connection stays open after it.
        line = b'{"jsonrpc": "2.0", "id": 1, "method": "echo", "params": {"text": "hello", "pad": "'
        line += b"a" * (REQUEST_SIZE_MAX - len(line) - 3) + b'"}}'
        assert len(line) == REQUEST_SIZE_MAX
        with running.connect() as client, client.makefile("rb") as lines:
            assert call(client, lines, line + b"\n")["error"] == {"code": -32602, "message": "invalid params"}
            assert "result" in call(client, lines, ECHO)


def test_slow_request_line_is_closed() -> None:
    server, client = socket.socketpair()
    stop = threading.Event()

    def trickle() -> None:                      # one byte in each 0.05 s: each recv() gets data in time
        while not stop.wait(0.05):
            try:
                client.sendall(b"a")
            except OSError:
                return
    thread = threading.Thread(target=trickle, daemon=True)
    thread.start()
    try:
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            LineReader(server, timeout_s=0.3).readline(REQUEST_SIZE_MAX + 1)
        assert time.monotonic() - started < 2
    finally:
        stop.set()
        thread.join(2)
        server.close()
        client.close()


def test_idle_connection_is_closed(tmp_path: Path, folder: Path) -> None:
    with daemon(tmp_path, caller(str(folder)), Limits(idle_timeout_s=0.2)) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            client.sendall(b'{"jsonrpc"')
            assert lines.readline() == b""


def test_line_reader_keeps_the_next_line() -> None:
    server, client = socket.socketpair()
    with server, client:
        client.sendall(b'{"a": 1}\n{"b"')
        reader = LineReader(server, timeout_s=1)
        assert reader.readline(100) == b'{"a": 1}\n'
        client.sendall(b": 2}\n")
        assert reader.readline(100) == b'{"b": 2}\n'
        client.sendall(b"x" * 20)
        assert reader.readline(10) == b"x" * 10           # a line longer than the limit gives the limit


def test_connections_of_one_caller_are_limited(tmp_path: Path, folder: Path) -> None:
    limit = 4
    with daemon(tmp_path, caller(str(folder)), Limits(caller_connections_max=limit)) as running:
        clients = [running.connect() for _ in range(limit)]
        try:
            for client in clients:              # each connection is identified and counted
                client.sendall(json.dumps(ECHO).encode() + b"\n")
                assert "result" in json.loads(client.recv(65536))
            with running.connect() as extra, extra.makefile("rb") as lines:
                assert call(extra, lines, ECHO)["error"] == {"code": -32001, "message": "not granted"}
                assert lines.readline() == b""
            record = running.records()[-1]
            assert record["result"] == "refused" and isinstance(record["caller"], dict)
            assert record["caller"]["service"] == "svc"
            assert "maximum number of connections" in str(record["details"])
        finally:
            for client in clients:
                client.close()
        for _ in range(200):                    # the daemon sees the closed connections
            with running.connect() as client, client.makefile("rb") as lines:
                if "result" in call(client, lines, ECHO):
                    break
            threading.Event().wait(0.01)
        else:
            raise AssertionError("the connections of the caller are not released")


def test_peer_identification_over_socket(tmp_path: Path, folder: Path) -> None:
    engine = FakeDockerEngine()
    engine.add_caller(str(folder), "claude")
    with docker_daemon(tmp_path, engine) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            assert call(client, lines, ECHO)["result"] == {"text": "hello", "caller": "claude"}
    caller_record = running.records()[0]["caller"]
    assert caller_record == {"deploy_folder": str(folder), "service": "claude", "project": "proj",
                             "container_id": CALLER_ID, "image_id": "sha256:" + "1" * 64}


def test_refused_peer_over_socket(tmp_path: Path, folder: Path) -> None:
    engine = FakeDockerEngine()
    engine.add_container(CALLER_ID, "run", {**compose_labels(str(folder), "svc"), "example.created-by": "x"})
    with docker_daemon(tmp_path, engine) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            assert call(client, lines, ECHO)["error"] == {"code": -32001, "message": "not granted"}
    with docker_daemon(tmp_path, engine, FakePeerSource(has_credentials=False)) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            assert call(client, lines, ECHO)["error"] == {"code": -32001, "message": "not granted"}
    assert running.records()[0]["details"] == {"reason": "no peer credentials"}


def test_writable_mount_of_the_grants_over_socket(tmp_path: Path, folder: Path) -> None:
    engine = FakeDockerEngine()
    engine.add_caller(str(folder))
    engine.add_container("e" * 64, "other", {}, mounts=[{"Type": "bind", "Source": str(folder), "RW": True}])
    with docker_daemon(tmp_path, engine) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            assert call(client, lines, ECHO)["error"] == {"code": -32001, "message": "not granted"}
