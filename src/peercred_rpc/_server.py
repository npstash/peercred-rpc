"""The socket server: accept connections, read one JSON-RPC request on each line, give it to its method."""
from __future__ import annotations

import os
import socket
import sys
import threading
from base64 import b64encode
from collections.abc import Mapping

from peercred_rpc import _jsonrpc as rpc
from peercred_rpc._audit import ALLOWED, FAILED, REFUSED, AuditLog
from peercred_rpc._connection import Connection, LineReader
from peercred_rpc._grants import GrantsLoader
from peercred_rpc._host import Host
from peercred_rpc.config import Limits
from peercred_rpc.errors import ClientClosed, Failed, InvalidParams, NotGranted, RpcError
from peercred_rpc.interfaces import CallContext, RpcServer, Stream
from peercred_rpc.methods import NO_RESPONSE, Method, Params, StreamMethod
from peercred_rpc.paths import PathGuard
from peercred_rpc.values import Caller, Grants, JsonValue

SD_LISTEN_FDS_START = 3
CLOSED_REASON = "the caller closed the connection"


class _Stream(Stream):
    def __init__(self, conn: Connection) -> None:
        self._conn = conn

    def send(self, stream: str, data: bytes) -> None:
        self.notify(rpc.STREAM_DATA, {"stream": stream, "data": b64encode(data).decode()})

    def notify(self, method: str, params: Mapping[str, JsonValue]) -> None:
        if self._conn.gone():
            raise ClientClosed(CLOSED_REASON)
        try:
            self._conn.send(rpc.notification(method, params))
        except OSError:
            raise ClientClosed(CLOSED_REASON) from None

    def closed(self) -> bool:
        return self._conn.gone()

    def wait_closed(self, timeout_s: float | None) -> bool:
        return self._conn.wait_gone(timeout_s)


class _Context(CallContext):
    """One request. It writes the audit line one time."""

    def __init__(self, method: str, caller: Caller, audit: AuditLog, loader: GrantsLoader, paths: PathGuard) -> None:
        self._method = method
        self._paths = paths
        self._caller = caller
        self._audit = audit
        self._loader = loader
        self._grants: Grants | None = None
        self._details: dict[str, object] = {}
        self._written = False

    @property
    def method(self) -> str:
        return self._method

    @property
    def caller(self) -> Caller:
        return self._caller

    @property
    def grants(self) -> Grants:
        if self._grants is None:
            raise RuntimeError("the grants are not loaded")
        return self._grants

    def load_grants(self) -> None:
        self._grants = self._loader.load(self._caller)

    def audit(self, **details: object) -> None:
        self._details.update(details)

    def audit_now(self) -> None:
        self.finish(ALLOWED)

    @property
    def paths(self) -> PathGuard:
        return self._paths

    def finish(self, result: str, reason: str | None = None) -> None:
        if self._written:
            return
        self._written = True
        details = dict(self._details)
        if reason is not None:
            details["reason"] = reason
        self._audit.write(self._method, self._caller, result, details)


class SocketServer(RpcServer):
    def __init__(self, listener: socket.socket, host: Host, methods: Mapping[str, Method], loader: GrantsLoader,
                 paths: PathGuard, audit: AuditLog, limits: Limits) -> None:
        self._paths = paths
        self._listener = listener
        self._host = host
        self._methods = dict(methods)
        self._loader = loader
        self._audit = audit
        self._limits = limits
        self._slots = threading.BoundedSemaphore(limits.connections_max)
        self._stopped = threading.Event()
        self._callers: dict[str, int] = {}           # container ID -> open connections
        self._callers_lock = threading.Lock()

    def serve_forever(self) -> None:
        self._host.start()
        try:
            while not self._stopped.is_set():
                try:
                    conn, _ = self._listener.accept()
                except OSError:
                    if self._stopped.is_set():
                        return
                    raise
                if not self._slots.acquire(blocking=False):
                    conn.close()
                    continue
                threading.Thread(target=self._serve_slot, args=(conn,), name="connection", daemon=True).start()
        finally:
            self._host.stop()

    def shutdown(self) -> None:
        self._stopped.set()
        try:
            self._listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._listener.close()

    def _serve_slot(self, conn: socket.socket) -> None:
        try:
            self.serve_connection(conn)
        finally:
            self._slots.release()

    def _enter(self, container_id: str) -> bool:
        """Count a connection of a caller. False if the caller has the maximum number of connections already."""
        with self._callers_lock:
            count = self._callers.get(container_id, 0)
            if count >= self._limits.caller_connections_max:
                return False
            self._callers[container_id] = count + 1
            return True

    def _leave(self, container_id: str) -> None:
        with self._callers_lock:
            self._callers[container_id] -= 1
            if not self._callers[container_id]:
                del self._callers[container_id]

    def serve_connection(self, sock: socket.socket) -> None:
        with sock:
            conn = Connection(sock)
            caller: Caller | None
            reason = ""
            try:
                caller = self._host.identify(sock)
            except NotGranted as exc:
                caller, reason = None, exc.detail
            except Exception as exc:   # noqa: BLE001 - each other failure is a refusal too
                caller, reason = None, f"identification failed: {type(exc).__name__}"
            counted = caller.container_id if caller is not None else None
            if counted is not None and not self._enter(counted):
                # One caller cannot take all connections of the daemon. The audit line keeps the caller.
                reason, counted = "the caller has the maximum number of connections already", None
            try:
                lines = LineReader(sock, self._limits.idle_timeout_s)
                while not conn.gone():
                    line = lines.readline(self._limits.request_size_max + 1)
                    if not line:
                        return
                    if not self._one(line, caller, reason, conn):
                        return
            except OSError:
                return
            finally:
                if counted is not None:
                    self._leave(counted)
                try:
                    # shutdown() also wakes the thread that waits for the close of a stream client.
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def _one(self, line: bytes, caller: Caller | None, reason: str, conn: Connection) -> bool:
        """Do one request line. A `reason` refuses the request. False closes the connection."""
        if len(line) > self._limits.request_size_max and not line.endswith(b"\n"):
            self._audit.write("?", caller, REFUSED, {"reason": "the request line is too long"})
            conn.send(rpc.error(None, rpc.InvalidRequest))
            return False
        if caller is None or reason:
            request_id, op = rpc.peek(line)
            self._audit.write(op, caller, REFUSED, {"reason": reason})
            conn.send(rpc.error(request_id, NotGranted))
            return False
        try:
            request = rpc.decode(line)
        except rpc.ParseError as exc:
            self._audit.write("?", caller, REFUSED, {"reason": exc.detail})
            conn.send(rpc.error(None, exc))
            return False
        except rpc.InvalidRequest as exc:
            self._audit.write(exc.method, caller, REFUSED, {"reason": exc.detail})
            conn.send(rpc.error(exc.request_id, exc))
            return True
        name = rpc.short(request.method)
        if request.notification:
            self._audit.write(name, caller, REFUSED, {"reason": "a notification of a client is not supported"})
            return True
        method = self._methods.get(request.method)
        if method is None:
            self._audit.write(name, caller, REFUSED, {"reason": "unknown method"})
            conn.send(rpc.error(request.request_id, rpc.MethodNotFound))
            return True
        return self._call(request, method, _Context(name, caller, self._audit, self._loader, self._paths), conn)

    def _call(self, request: rpc.Request, method: Method, context: _Context, conn: Connection) -> bool:
        """Do one request of a known method. False closes the connection."""
        streams = isinstance(method, StreamMethod)    # the connection closes after a stream method, also after an error
        try:
            if isinstance(request.params, list):
                raise InvalidParams("params must be an object")
            params = Params(request.params or {})
            invocation = method.invocation(params)
            unknown = params.unknown()
            if unknown:
                raise InvalidParams(f"unknown params: {', '.join(unknown)}")
            context.load_grants()
            stream: Stream | None = None
            if invocation.streams:
                conn.watch_close()
                stream = _Stream(conn)
            outcome = invocation.run(context, stream)
            line = None if outcome is NO_RESPONSE else rpc.encode(rpc.result(request.request_id, outcome))
        except RpcError as exc:
            # The audit line keeps the detail. The caller gets only the code.
            context.finish(FAILED if isinstance(exc, Failed) else REFUSED, exc.detail)
            return self._send_error(conn, request, exc) and not streams
        except ClientClosed:
            context.finish(ALLOWED, CLOSED_REASON)
            return False
        except Exception as exc:   # noqa: BLE001 - a fault in one request must not stop the daemon
            print(f"error: {context.method}: {type(exc).__name__}: {exc}", file=sys.stderr)
            context.finish(FAILED, type(exc).__name__)
            return self._send_error(conn, request, Failed()) and not streams
        context.finish(ALLOWED)
        if line is not None and not conn.gone():
            try:
                conn.send_line(line)
            except OSError:
                return False
        if streams:
            conn.mark_gone()
        return not streams

    @staticmethod
    def _send_error(conn: Connection, request: rpc.Request, exc: RpcError) -> bool:
        if conn.gone():
            return False
        try:
            conn.send(rpc.error(request.request_id, exc))
        except OSError:
            return False
        return True


def systemd_listener() -> socket.socket:
    """The socket that the socket unit gives (sd_listen_fds protocol)."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise RuntimeError("start the daemon through its socket unit: LISTEN_FDS must be 1")
    for name in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        os.environ.pop(name, None)
    os.set_inheritable(SD_LISTEN_FDS_START, False)
    return socket.socket(fileno=SD_LISTEN_FDS_START)


def bound_listener(path: str) -> socket.socket:
    """A new listening socket at `path`."""
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(16)
    return listener
