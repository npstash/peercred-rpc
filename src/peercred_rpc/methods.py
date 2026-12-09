"""The method handlers of a daemon, and the reader of their parameters."""
from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Generic, TypeVar, final

from peercred_rpc.errors import InvalidParams
from peercred_rpc.interfaces import CallContext, Stream
from peercred_rpc.values import GrantEntry, JsonValue

P = TypeVar("P")


class NoResponse(Enum):
    """The result of a stream method that ends without a final response."""

    NO_RESPONSE = "no-response"


NO_RESPONSE = NoResponse.NO_RESPONSE


class GrantForm(Enum):
    """The form of the grant of a method in a grants file."""

    ENTRIES = "entries"     # a list of entries, e.g. "secrets.get: [{vault: vault-example}]"
    FLAG = "flag"           # the value {}, e.g. "containers.list: {}"


class Params:
    """The named parameters of one request. Each getter raises InvalidParams for a missing or wrong value.

    The server refuses a request with a parameter that the method did not read or ignore.
    """

    def __init__(self, values: Mapping[str, object]) -> None:
        self._values = dict(values)
        self._read: set[str] = set()

    def _get(self, name: str) -> object:
        self._read.add(name)
        return self._values.get(name)

    def has(self, name: str) -> bool:
        """True if the request gives `name` with a value that is not null."""
        return self._values.get(name) is not None

    def ignore(self, *names: str) -> None:
        """Accept these parameters without a check."""
        self._read.update(names)

    def unknown(self) -> list[str]:
        """The parameters that the method did not read and did not ignore."""
        return sorted(set(self._values) - self._read)

    def value(self, name: str) -> object:
        """The raw value, or None. The method checks it."""
        return self._get(name)

    def text(self, name: str, *, pattern: str | None = None, max_length: int | None = None) -> str:
        """A text that is not empty."""
        value = self._get(name)
        if not isinstance(value, str) or not value:
            raise InvalidParams(f"{name} must be a text that is not empty")
        if max_length is not None and len(value) > max_length:
            raise InvalidParams(f"{name} is longer than {max_length} characters")
        if pattern is not None and not re.fullmatch(pattern, value):
            raise InvalidParams(f"{name} has a wrong format")
        return value

    def optional_text(self, name: str, *, pattern: str | None = None, max_length: int | None = None) -> str | None:
        """A text that is not empty, or None if the request does not give it."""
        if self._get(name) is None:
            return None
        return self.text(name, pattern=pattern, max_length=max_length)

    def text_list(self, name: str, *, required: bool = True, min_items: int = 0, max_items: int | None = None,
                  pattern: str | None = None) -> list[str]:
        """A list of texts that are not empty. An empty list if the parameter is optional and missing."""
        value = self._get(name)
        if value is None and not required:
            return []
        if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
            raise InvalidParams(f"{name} must be a list of texts that are not empty")
        items = [str(v) for v in value]
        if len(items) < min_items or (max_items is not None and len(items) > max_items):
            raise InvalidParams(f"{name} has a wrong number of items")
        if pattern is not None and not all(re.fullmatch(pattern, v) for v in items):
            raise InvalidParams(f"an item of {name} has a wrong format")
        return items

    def text_map(self, name: str, *, required: bool = False) -> dict[str, str]:
        """An object of texts. An empty object if the parameter is optional and missing."""
        value = self._get(name)
        if value is None and not required:
            return {}
        if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
            raise InvalidParams(f"{name} must be an object of texts")
        return {str(k): str(v) for k, v in value.items()}

    def integer(self, name: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
        """An integer. A boolean is not an integer."""
        value = self._get(name)
        if not isinstance(value, int) or isinstance(value, bool):
            raise InvalidParams(f"{name} must be an integer")
        if (minimum is not None and value < minimum) or (maximum is not None and value > maximum):
            raise InvalidParams(f"{name} is out of range")
        return value

    def optional_integer(self, name: str, *, minimum: int | None = None, maximum: int | None = None) -> int | None:
        """An integer, or None if the request does not give it."""
        if self._get(name) is None:
            return None
        return self.integer(name, minimum=minimum, maximum=maximum)

    def boolean(self, name: str, *, default: bool | None = None) -> bool:
        """A boolean. Without `default`, the parameter is required."""
        value = self._get(name)
        if value is None and default is not None:
            return default
        if not isinstance(value, bool):
            raise InvalidParams(f"{name} must be a boolean")
        return value


@dataclass(frozen=True)
class Invocation:
    """A request with checked parameters, ready to run. The server makes it from a method."""

    streams: bool
    run: Callable[[CallContext, Stream | None], JsonValue | NoResponse]


class Method(ABC):
    """A method of a daemon. Extend RequestMethod or StreamMethod."""

    grant_form: GrantForm = GrantForm.ENTRIES

    def check_grant(self, entry: GrantEntry) -> None:
        """Check one grant entry of this method when the grants file is read. Raise InvalidGrant if it is not valid.

        The default accepts each entry.
        """
        return None

    @abstractmethod
    def invocation(self, params: Params) -> Invocation:
        """Check the parameters and give the invocation. Raise InvalidParams."""


class RequestMethod(Method, Generic[P]):
    """A method with one response."""

    @abstractmethod
    def parse(self, params: Params) -> P:
        """Read and check the parameters. Raise InvalidParams."""

    @abstractmethod
    def call(self, params: P, context: CallContext) -> JsonValue:
        """Do the request and give its result. Raise NotGranted, Failed or InvalidParams."""

    @final
    def invocation(self, params: Params) -> Invocation:
        parsed = self.parse(params)
        return Invocation(False, lambda context, _stream: self.call(parsed, context))


class StreamMethod(Method, Generic[P]):
    """A method that sends notifications, then a final response or no response. The connection closes after it."""

    @abstractmethod
    def parse(self, params: Params) -> P:
        """Read and check the parameters. Raise InvalidParams."""

    @abstractmethod
    def call(self, params: P, context: CallContext, stream: Stream) -> JsonValue | NoResponse:
        """Do the request: send notifications, then give the result, or NO_RESPONSE for no final response.

        Raise NotGranted, Failed or InvalidParams. After a notification, an error is still a response.
        """

    @final
    def invocation(self, params: Params) -> Invocation:
        parsed = self.parse(params)

        def run(context: CallContext, stream: Stream | None) -> JsonValue | NoResponse:
            if stream is None:
                raise RuntimeError("a stream method needs a stream")
            return self.call(parsed, context, stream)
        return Invocation(True, run)
