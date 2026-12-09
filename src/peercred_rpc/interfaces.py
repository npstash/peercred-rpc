"""The interfaces between the server and a daemon."""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence

from peercred_rpc.values import Caller, Grants, JsonValue


class AuditSink(ABC):
    """The destination of the audit lines."""

    @abstractmethod
    def write(self, line: str) -> None:
        """Write one complete audit line. The line has no line break."""


class Stream(ABC):
    """The notifications of a stream method to its client."""

    @abstractmethod
    def send(self, stream: str, data: bytes) -> None:
        """Send the notification stream.data with `stream` and `data` as base64. Raise ClientClosed if the client went away."""

    @abstractmethod
    def notify(self, method: str, params: Mapping[str, JsonValue]) -> None:
        """Send a notification with another method. Raise ClientClosed if the client went away."""

    @abstractmethod
    def closed(self) -> bool:
        """True if the client closed the connection."""

    @abstractmethod
    def wait_closed(self, timeout_s: float | None) -> bool:
        """Wait until the client closes the connection, at most `timeout_s`. True if it closed."""


class CallContext(ABC):
    """One request: the caller, its grants and the details of the audit line."""

    @property
    @abstractmethod
    def method(self) -> str:
        """The name of the method of the request."""

    @property
    @abstractmethod
    def caller(self) -> Caller:
        """The identified caller."""

    @property
    @abstractmethod
    def grants(self) -> Grants:
        """The grants of the caller, read for this request."""

    @abstractmethod
    def audit(self, **details: object) -> None:
        """Add details to the audit line of the request. Give no secret, no env value and no system name."""

    @abstractmethod
    def audit_now(self) -> None:
        """Write the audit line "allowed" now, e.g. before a stream without end. The server writes no other line."""

    @abstractmethod
    def check_folder(self, folder: str, files: Sequence[str] = ()) -> int:
        """Check a folder of the host as the server checks a grants folder. Give the UID of its owner.

        Raise NotGranted if the folder is a link, is writable by a user other than its owner, or if a container
        has a writable mount of the folder, of a parent of it, or of one of `files`.
        """


class RpcServer(ABC):
    """A JSON-RPC server on a Unix socket."""

    @abstractmethod
    def serve_forever(self) -> None:
        """Accept connections until shutdown()."""

    @abstractmethod
    def shutdown(self) -> None:
        """Stop the server and close its socket."""
