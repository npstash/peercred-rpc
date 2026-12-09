"""One client connection: the request lines in, the JSON lines out."""
from __future__ import annotations

import socket
import threading
import time
from collections.abc import Mapping

from peercred_rpc._jsonrpc import encode


class Connection:
    """send() writes one JSON line. gone() tells if the client went away."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self._lock = threading.Lock()
        self._gone = threading.Event()

    def send(self, message: Mapping[str, object]) -> None:
        self.send_line(encode(message))

    def send_line(self, line: bytes) -> None:
        with self._lock:
            try:
                self.sock.sendall(line)
            except OSError:
                self._gone.set()
                raise

    def mark_gone(self) -> None:
        self._gone.set()

    def gone(self) -> bool:
        return self._gone.is_set()

    def wait_gone(self, timeout_s: float | None) -> bool:
        return self._gone.wait(timeout_s)

    def watch_close(self) -> None:
        """Start a thread that marks the connection gone when the client closes it. For stream methods."""
        def watch() -> None:
            try:
                self.sock.settimeout(None)
                while self.sock.recv(4096):
                    pass
            except OSError:
                pass
            self._gone.set()
        threading.Thread(target=watch, name="connection-close", daemon=True).start()


class LineReader:
    """The request lines of a connection. Each line must be complete in `timeout_s`.

    A time limit for each recv() is not sufficient: a client that sends one byte in each interval keeps the connection.
    """

    def __init__(self, sock: socket.socket, timeout_s: float) -> None:
        self._sock = sock
        self._timeout_s = timeout_s
        self._buffer = b""

    def readline(self, limit: int) -> bytes:
        """One line with its line break, or at most `limit` bytes. b"" at the end. TimeoutError after the time limit."""
        deadline = time.monotonic() + self._timeout_s
        while b"\n" not in self._buffer[:limit] and len(self._buffer) < limit:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("the request line is not complete in the time limit")
            self._sock.settimeout(remaining)
            chunk = self._sock.recv(65536)
            if not chunk:
                line, self._buffer = self._buffer, b""
                return line
            self._buffer += chunk
        end = self._buffer.find(b"\n", 0, limit)
        cut = end + 1 if end >= 0 else limit
        line, self._buffer = self._buffer[:cut], self._buffer[cut:]
        return line
