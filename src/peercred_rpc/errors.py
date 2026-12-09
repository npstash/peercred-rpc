"""The errors that a method raises. The server maps each error to a JSON-RPC error code."""
from __future__ import annotations

from typing import ClassVar


class RpcError(Exception):
    """An error response. `detail` goes only into the audit line, never to the caller."""

    code: ClassVar[int] = -32002
    message: ClassVar[str] = "failed"

    def __init__(self, detail: str = "") -> None:
        super().__init__(f"{self.message}: {detail}" if detail else self.message)
        self.detail = detail


class NotGranted(RpcError):
    """A refusal. Each refusal gives the same error to the caller, without detail."""

    code: ClassVar[int] = -32001
    message: ClassVar[str] = "not granted"


class Failed(RpcError):
    """A granted request that the daemon cannot do."""

    code: ClassVar[int] = -32002
    message: ClassVar[str] = "failed"


class InvalidParams(RpcError):
    """A parameter is missing, unknown, or has a wrong type or value."""

    code: ClassVar[int] = -32602
    message: ClassVar[str] = "invalid params"


class InvalidGrant(Exception):
    """A grant entry is not valid. The complete grants file is then not valid."""


class ClientClosed(Exception):
    """The client closed the connection. A stream method stops when it gets this error."""
