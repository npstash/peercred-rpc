"""JSON-RPC 2.0 messages: one JSON object on each line."""
from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import ClassVar

from peercred_rpc.errors import RpcError

RequestId = str | int | None
MEMBERS = frozenset({"jsonrpc", "method", "params", "id"})
STREAM_DATA = "stream.data"


class ParseError(RpcError):
    code: ClassVar[int] = -32700
    message: ClassVar[str] = "parse error"


class InvalidRequest(RpcError):
    code: ClassVar[int] = -32600
    message: ClassVar[str] = "invalid request"

    def __init__(self, detail: str, request_id: RequestId = None, method: str = "?") -> None:
        super().__init__(detail)
        self.request_id = request_id
        self.method = method


class MethodNotFound(RpcError):
    code: ClassVar[int] = -32601
    message: ClassVar[str] = "method not found"


@dataclass(frozen=True)
class Request:
    """A request object. `notification` is True if the object has no id."""

    request_id: RequestId
    notification: bool
    method: str
    params: dict[str, object] | list[object] | None


def short(method: object) -> str:
    """The method of a request for the audit line: a short text."""
    return method[:64] if isinstance(method, str) else "?"


def _valid_id(value: object) -> bool:
    return value is None or isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool))


def _plain(value: object) -> object:
    """A JSON form of a mapping or a sequence that json.dumps does not know."""
    if isinstance(value, Mapping):
        return {str(k): v for k, v in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return list(value)
    raise TypeError(f"{type(value).__name__} is not a JSON value")


def encode(message: Mapping[str, object]) -> bytes:
    """One line. json.dumps escapes each control character, thus the line has no other line break."""
    return json.dumps(message, separators=(",", ":"), ensure_ascii=True, default=_plain).encode() + b"\n"


def result(request_id: RequestId, value: object) -> dict[str, object]:
    return {"jsonrpc": "2.0", "id": request_id, "result": value}


def error(request_id: RequestId, exc: type[RpcError] | RpcError) -> dict[str, object]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": exc.code, "message": exc.message}}


def notification(method: str, params: Mapping[str, object]) -> dict[str, object]:
    return {"jsonrpc": "2.0", "method": method, "params": params}


def decode(line: bytes) -> Request:
    """The request of a line. Raise ParseError or InvalidRequest."""
    try:
        value = json.loads(line)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):    # RecursionError: too deeply nested
        raise ParseError("the line is not JSON") from None
    if isinstance(value, list):
        raise InvalidRequest("a batch request is not supported")
    if not isinstance(value, dict):
        raise InvalidRequest("the request is not an object")
    request_id = value.get("id")
    if not _valid_id(request_id):
        raise InvalidRequest("the id is not a text, an integer or null", method=short(value.get("method")))
    method = value.get("method")
    if value.get("jsonrpc") != "2.0":
        raise InvalidRequest("jsonrpc is not 2.0", request_id, short(method))
    if not isinstance(method, str) or not method:
        raise InvalidRequest("the method is not a text", request_id)
    unknown = sorted(str(k) for k in set(value) - MEMBERS)
    if unknown:
        raise InvalidRequest(f"unknown members: {', '.join(unknown)}", request_id, short(method))
    params = value.get("params")
    if params is not None and not isinstance(params, (dict, list)):
        raise InvalidRequest("params is not an object or an array", request_id, short(method))
    if isinstance(params, dict):
        params = {str(k): v for k, v in params.items()}
    return Request(request_id, "id" not in value, method, params)


def peek(line: bytes) -> tuple[RequestId, str]:
    """The id and the method of a line, for a refusal before the request is read. (None, "?") if not readable."""
    try:
        value = json.loads(line)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None, "?"
    if not isinstance(value, dict):
        return None, "?"
    request_id = value.get("id")
    return (request_id if _valid_id(request_id) else None), short(value.get("method"))
