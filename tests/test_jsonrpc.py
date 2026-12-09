"""Component tests of the JSON-RPC layer: the test daemon on a Unix socket in .local_assets/."""
from __future__ import annotations

import json
import threading
from base64 import b64decode
from pathlib import Path

import pytest

from daemons import NAME, call, daemon
from fakes import caller, write_grants

GRANTS = "echo:\n  - {text: hello}\ncount: {}\nwatch: {}\n"
ECHO = {"jsonrpc": "2.0", "id": 1, "method": "echo", "params": {"text": "hello"}}


@pytest.fixture
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)                 # the daemon changes the folder: monkeypatch restores it
    deploy = tmp_path / "deploy"
    write_grants(deploy, NAME, GRANTS)
    return deploy


def error_code(response: dict[str, object]) -> object:
    error = response.get("error")
    return error.get("code") if isinstance(error, dict) else None


def test_sequential_requests_on_one_connection(tmp_path: Path, folder: Path) -> None:
    with daemon(tmp_path, caller(str(folder))) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            for number in range(3):
                response = call(client, lines, {**ECHO, "id": f"r{number}"})
                assert response == {"jsonrpc": "2.0", "id": f"r{number}", "result": {"text": "hello", "caller": "svc"}}
    records = running.records()
    assert [r["result"] for r in records] == ["allowed"] * 3
    assert records[0]["op"] == "echo" and records[0]["daemon"] == NAME
    assert records[0]["details"] == {"text": "hello"}


def test_parse_error_closes_the_connection(tmp_path: Path, folder: Path) -> None:
    with daemon(tmp_path, caller(str(folder))) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            response = call(client, lines, b"not json\n")
            assert response == {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
            assert lines.readline() == b""
        with running.connect() as client, client.makefile("rb") as lines:
            assert error_code(call(client, lines, b"[" * 60000 + b"\n")) == -32700    # too deeply nested
            assert lines.readline() == b""


@pytest.mark.parametrize("message, request_id", [
    ({"id": 1, "method": "echo", "params": {"text": "hello"}}, 1),                      # no jsonrpc
    ({"jsonrpc": "1.0", "id": 2, "method": "echo"}, 2),
    ({"jsonrpc": "2.0", "id": 3, "method": 5}, 3),
    ({"jsonrpc": "2.0", "id": 4, "method": "echo", "extra": 1}, 4),
    ({"jsonrpc": "2.0", "id": 5, "method": "echo", "params": "text"}, 5),
    ({"jsonrpc": "2.0", "id": True, "method": "echo"}, None),                           # a boolean is no id
    ({"jsonrpc": "2.0", "id": 1.5, "method": "echo"}, None),
    ([ECHO, ECHO], None),                                                                # a batch
    ("text", None),
])
def test_invalid_request_keeps_the_connection(tmp_path: Path, folder: Path, message: object, request_id: object) -> None:
    with daemon(tmp_path, caller(str(folder))) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            response = call(client, lines, json.dumps(message).encode() + b"\n")
            assert response == {"jsonrpc": "2.0", "id": request_id,
                                "error": {"code": -32600, "message": "invalid request"}}
            assert call(client, lines, ECHO)["result"] == {"text": "hello", "caller": "svc"}
    assert running.records()[0]["result"] == "refused"


def test_unknown_method(tmp_path: Path, folder: Path) -> None:
    with daemon(tmp_path, caller(str(folder))) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            response = call(client, lines, {"jsonrpc": "2.0", "id": 7, "method": "rpc.discover"})
            assert response == {"jsonrpc": "2.0", "id": 7, "error": {"code": -32601, "message": "method not found"}}
            assert "result" in call(client, lines, ECHO)


@pytest.mark.parametrize("params", [
    None,                                       # text is missing
    {"text": ""},
    {"text": 5},
    {"text": "hello", "unknown": 1},
    {"text": "x" * 101},
    ["hello"],                                  # by position
])
def test_invalid_params(tmp_path: Path, folder: Path, params: object) -> None:
    message: dict[str, object] = {"jsonrpc": "2.0", "id": 8, "method": "echo"}
    if params is not None:
        message["params"] = params
    with daemon(tmp_path, caller(str(folder))) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            response = call(client, lines, message)
            assert response == {"jsonrpc": "2.0", "id": 8, "error": {"code": -32602, "message": "invalid params"}}
            assert "result" in call(client, lines, ECHO)
    assert running.records()[0]["result"] == "refused"


def test_not_granted_gives_no_detail(tmp_path: Path, folder: Path) -> None:
    with daemon(tmp_path, caller(str(folder))) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            response = call(client, lines, {**ECHO, "params": {"text": "other"}})
            assert response == {"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": "not granted"}}
            assert "result" in call(client, lines, ECHO)
    record = running.records()[0]
    assert record["result"] == "refused"
    assert record["details"] == {"text": "other", "reason": "no grant entry gives the text"}


def test_invalid_grants_file_refuses_each_method(tmp_path: Path, folder: Path) -> None:
    write_grants(folder, NAME, GRANTS, "echo:\n  - {text: hello, extra: x}\n")
    with daemon(tmp_path, caller(str(folder))) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            assert error_code(call(client, lines, ECHO)) == -32001
    record = running.records()[0]
    details = record["details"]
    assert isinstance(details, dict) and "override.yaml is not valid" in str(details["reason"])


@pytest.mark.parametrize("mode", ["fail", "crash"])
def test_failed(tmp_path: Path, folder: Path, mode: str) -> None:
    with daemon(tmp_path, caller(str(folder))) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            response = call(client, lines, {**ECHO, "params": {"text": "hello", "mode": mode}})
            assert response == {"jsonrpc": "2.0", "id": 1, "error": {"code": -32002, "message": "failed"}}
            assert "result" in call(client, lines, ECHO)            # the connection stays open
    assert running.records()[0]["result"] == "failed"


def test_client_notification_gets_no_response(tmp_path: Path, folder: Path) -> None:
    with daemon(tmp_path, caller(str(folder))) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            client.sendall(json.dumps({"jsonrpc": "2.0", "method": "echo", "params": {"text": "hello"}}).encode() + b"\n")
            assert call(client, lines, ECHO)["id"] == 1             # the next line is the response of the request
    assert [r["result"] for r in running.records()] == ["refused", "allowed"]


def test_notifications_then_response_then_close(tmp_path: Path, folder: Path) -> None:
    with daemon(tmp_path, caller(str(folder))) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            client.sendall(json.dumps({"jsonrpc": "2.0", "id": 9, "method": "count", "params": {"count": 3}}).encode()
                           + b"\n")
            messages = [json.loads(line) for line in lines]          # until the daemon closes the connection
    assert len(messages) == 4
    for number, message in enumerate(messages[:3]):
        assert message["jsonrpc"] == "2.0" and message["method"] == "stream.data" and "id" not in message
        assert message["params"]["stream"] == "stdout"
        assert b64decode(message["params"]["data"]) == f"part {number}\n".encode()
    assert messages[3] == {"jsonrpc": "2.0", "id": 9, "result": {"exit_code": 0}}
    record = running.records()[0]
    assert record["result"] == "allowed" and record["details"] == {"count": 3}


def test_stream_error_closes_the_connection(tmp_path: Path, folder: Path) -> None:
    write_grants(folder, NAME, "echo: []\n")            # count is not granted
    with daemon(tmp_path, caller(str(folder))) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            response = call(client, lines, {"jsonrpc": "2.0", "id": 10, "method": "count", "params": {"count": 1}})
            assert error_code(response) == -32001
            assert lines.readline() == b""


def test_watch_stream_ends_without_response(tmp_path: Path, folder: Path) -> None:
    with daemon(tmp_path, caller(str(folder))) as running:
        client = running.connect()
        with client.makefile("rb") as lines:
            client.sendall(json.dumps({"jsonrpc": "2.0", "id": 11, "method": "watch"}).encode() + b"\n")
            event = json.loads(lines.readline())
            assert event["method"] == "stream.data" and event["params"]["stream"] == "event"
            assert running.records()[0]["result"] == "allowed"       # the audit line comes before the end
            client.close()
        assert running.watch.ended.wait(5)
    assert len(running.records()) == 1


def test_unknown_caller_is_refused_and_closed(tmp_path: Path, folder: Path) -> None:
    with daemon(tmp_path, None) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            response = call(client, lines, ECHO)
            assert response == {"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": "not granted"}}
            assert lines.readline() == b""
    record = running.records()[0]
    assert record["caller"] is None and record["op"] == "echo" and record["result"] == "refused"


def test_grants_folder_outside_the_deploy_root_is_refused(tmp_path: Path, folder: Path) -> None:
    with daemon(tmp_path, caller("/elsewhere/deploy")) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            assert error_code(call(client, lines, ECHO)) == -32001


def test_parallel_connections(tmp_path: Path, folder: Path) -> None:
    results: list[object] = []

    def one() -> None:
        with running.connect() as client, client.makefile("rb") as lines:
            results.append(call(client, lines, ECHO).get("result"))
    with daemon(tmp_path, caller(str(folder))) as running:
        threads = [threading.Thread(target=one) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
    assert results == [{"text": "hello", "caller": "svc"}] * 8
