"""A test daemon on a Unix socket in tmp_path, with one request method and two stream methods.

A Unix socket path has at most 107 bytes. Thus the socket has a relative path, and the test runs in tmp_path.
"""
from __future__ import annotations

import json
import os
import socket
import threading
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from fakes import AuditLines, FakeDockerEngine, FakePeerSource
from peercred_rpc import (NO_RESPONSE, CallContext, Caller, ClientClosed, ContainerMount, Failed, GrantEntry,
                          GrantForm, GrantsLocation, InvalidGrant, JsonValue, Limits, Method, NoResponse, NotGranted,
                          Params, PathKind, RequestMethod, RpcServer, ServerBuilder, ServerConfig, Stream,
                          StreamMethod)
from peercred_rpc._host import DockerHost
from peercred_rpc._server import bound_listener
from peercred_rpc.builder import assemble

NAME = "testd"
SOCKET = "testd.sock"


@dataclass(frozen=True)
class EchoParams:
    text: str
    mode: str


class Echo(RequestMethod[EchoParams]):
    """Give the text back if a grant entry gives it. The mode "fail" raises Failed, "crash" raises a bug."""

    def parse(self, params: Params) -> EchoParams:
        return EchoParams(params.text("text", max_length=100), params.optional_text("mode") or "ok")

    def check_grant(self, entry: GrantEntry) -> None:
        if set(entry) != {"text"} or not isinstance(entry["text"], str):
            raise InvalidGrant("an echo entry has exactly the text field text")

    def call(self, params: EchoParams, context: CallContext) -> JsonValue:
        context.audit(text=params.text)
        if not any(entry["text"] == params.text for entry in context.grants.of("echo")):
            raise NotGranted("no grant entry gives the text")
        if params.mode == "fail":
            raise Failed("the test asks for a failure")
        if params.mode == "crash":
            raise KeyError("a bug")
        return {"text": params.text, "caller": context.caller.service}


class Count(StreamMethod[int]):
    """Send `count` parts on stdout, then the result {"exit_code": 0}."""

    grant_form = GrantForm.FLAG

    def parse(self, params: Params) -> int:
        return params.integer("count", minimum=0, maximum=100)

    def call(self, params: int, context: CallContext, stream: Stream) -> JsonValue | NoResponse:
        if not context.grants.allows("count"):
            raise NotGranted("count is not granted")
        for number in range(params):
            stream.send("stdout", f"part {number}\n".encode())
        context.audit(count=params)
        return {"exit_code": 0}


class Watch(StreamMethod[None]):
    """Send one event, then wait until the client closes the connection. No final response."""

    grant_form = GrantForm.FLAG

    def __init__(self) -> None:
        self.ended = threading.Event()

    def parse(self, params: Params) -> None:
        return None

    def call(self, params: None, context: CallContext, stream: Stream) -> JsonValue | NoResponse:
        if not context.grants.allows("watch"):
            raise NotGranted("watch is not granted")
        context.audit_now()
        stream.send("event", b'{"Action": "start"}')
        try:
            while not stream.wait_closed(0.05):
                pass
            stream.send("event", b"never")
        except ClientClosed:
            pass
        finally:
            self.ended.set()
        return NO_RESPONSE


@dataclass(frozen=True)
class FolderParams:
    folder: str
    fresh: bool


class CheckFolder(RequestMethod[FolderParams]):
    """Check a folder with the path guard of the server. Give its owner."""

    grant_form = GrantForm.FLAG

    def parse(self, params: Params) -> FolderParams:
        return FolderParams(params.text("folder"), params.boolean("fresh", default=False))

    def call(self, params: FolderParams, context: CallContext) -> JsonValue:
        context.audit(folder=params.folder)
        if not context.grants.allows("folder.check"):
            raise NotGranted("folder.check is not granted")
        return {"owner": context.paths.check(params.folder, kind=PathKind.FOLDER, fresh=params.fresh).owner}


class Daemon:
    def __init__(self, server: RpcServer, audit: AuditLines, watch: Watch) -> None:
        self.server = server
        self.audit = audit
        self.watch = watch
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def connect(self) -> socket.socket:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(10)
        client.connect(SOCKET)
        return client

    def records(self) -> list[dict[str, object]]:
        found: list[dict[str, object]] = []
        for line in self.audit.lines:
            value = json.loads(line.removeprefix("AUDIT "))
            if isinstance(value, dict):
                found.append(value)
        return found

    def stop(self) -> None:
        self.server.shutdown()
        self.thread.join(5)
        os.unlink(SOCKET)


def config(deploy_root: Path, audit: AuditLines, limits: Limits | None = None) -> ServerConfig:
    return ServerConfig(NAME, GrantsLocation(str(deploy_root)), socket_path=SOCKET, limits=limits or Limits(),
                        audit=audit, refused_labels=frozenset({"example.created-by"}))


@contextmanager
def daemon(tmp_path: Path, test_caller: Caller | None, limits: Limits | None = None,
           mounts: Sequence[ContainerMount] = ()) -> Iterator[Daemon]:
    """The test daemon with the test caller of the builder."""
    os.chdir(tmp_path)
    audit = AuditLines()
    watch = Watch()
    server = (ServerBuilder(config(tmp_path, audit, limits)).method("echo", Echo()).method("count", Count())
              .method("watch", watch).method("folder.check", CheckFolder())
              .with_test_caller(test_caller, mounts).build())
    running = Daemon(server, audit, watch)
    try:
        yield running
    finally:
        running.stop()


@contextmanager
def docker_daemon(tmp_path: Path, engine: FakeDockerEngine, peer: FakePeerSource | None = None) -> Iterator[Daemon]:
    """The test daemon with the peer identification on a fake Docker Engine and a fake kernel."""
    os.chdir(tmp_path)
    audit = AuditLines()
    watch = Watch()
    cfg = config(tmp_path, audit)
    methods: dict[str, Method] = {"echo": Echo(), "count": Count(), "watch": watch, "folder.check": CheckFolder()}
    host = DockerHost(peer or FakePeerSource(), engine, cfg.refused_labels, 0.1)
    running = Daemon(assemble(cfg, methods, host, bound_listener(SOCKET)), audit, watch)
    try:
        yield running
    finally:
        running.stop()


def call(client: socket.socket, lines: Iterator[bytes], message: Mapping[str, object] | bytes) -> dict[str, object]:
    """Send one line and give the next response line."""
    client.sendall(message if isinstance(message, bytes) else json.dumps(message).encode() + b"\n")
    value = json.loads(next(lines))
    if not isinstance(value, dict):
        raise AssertionError(f"the response is not an object: {value!r}")
    return value
