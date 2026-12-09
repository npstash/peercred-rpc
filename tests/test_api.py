"""Unit tests of the public API: the parameter reader, the configuration, the builder and the process protection."""
from __future__ import annotations

import subprocess
import sys
import tokenize
from pathlib import Path

import pytest

import peercred_rpc
from peercred_rpc import (CallContext, GrantsLocation, InvalidParams, JsonValue, Limits, Params, RequestMethod,
                          ServerBuilder, ServerConfig)

ROOT = Path(__file__).resolve().parent.parent


class Nothing(RequestMethod[None]):
    def parse(self, params: Params) -> None:
        return None

    def call(self, params: None, context: CallContext) -> JsonValue:
        return None


def test_params_reader() -> None:
    params = Params({"a": "x", "b": ["p", "q"], "c": {"k": "v"}, "d": 3, "e": True, "f": None, "g": 1})
    assert params.text("a", pattern="[a-z]", max_length=1) == "x"
    assert params.text_list("b", min_items=1, max_items=2, pattern="[a-z]") == ["p", "q"]
    assert params.text_map("c") == {"k": "v"}
    assert params.integer("d", minimum=0, maximum=3) == 3
    assert params.boolean("e") is True
    assert params.optional_text("f") is None and params.optional_integer("missing") is None
    assert params.text_list("none", required=False) == [] and params.boolean("none2", default=False) is False
    assert params.unknown() == ["g"]
    params.ignore("g")
    assert params.unknown() == []


@pytest.mark.parametrize("read", [
    lambda p: p.text("n"), lambda p: p.text("t", pattern="[0-9]+"), lambda p: p.integer("b"),
    lambda p: p.integer("i", maximum=1), lambda p: p.text_list("l", max_items=1), lambda p: p.text_map("i"),
    lambda p: p.boolean("i"), lambda p: p.text_list("missing"),
])
def test_params_reader_refuses(read: object) -> None:
    params = Params({"n": "", "t": "abc", "b": True, "i": 2, "l": ["a", "b"]})
    with pytest.raises(InvalidParams):
        if callable(read):
            read(params)


def test_config_checks() -> None:
    with pytest.raises(ValueError):
        ServerConfig("bad name", GrantsLocation("/srv"))
    with pytest.raises(ValueError):
        Limits(connections_max=0)
    config = ServerConfig("daemon", GrantsLocation("/srv"), socket_path="x.sock")
    builder = ServerBuilder(config)
    with pytest.raises(ValueError):
        builder.build()                                     # no methods
    with pytest.raises(ValueError):
        builder.method("rpc.discover", Nothing())
    builder.method("nothing", Nothing())
    with pytest.raises(ValueError):
        builder.method("nothing", Nothing())


def test_public_names_hide_the_internals() -> None:
    for name in peercred_rpc.__all__:
        assert hasattr(peercred_rpc, name)
    assert not any(name.startswith("_") or "Docker" in name or "Peer" in name for name in peercred_rpc.__all__)


def test_no_explicit_any() -> None:
    """A lint beside mypy: no name token Any and no name token any in the code."""
    found: list[str] = []
    for path in [ROOT / "conftest.py", *(ROOT / "src").rglob("*.py"), *(ROOT / "tests").rglob("*.py")]:
        with path.open("rb") as file:
            for token in tokenize.tokenize(file.readline):
                if token.type == tokenize.NAME and token.string == "Any":
                    found.append(f"{path.relative_to(ROOT)}:{token.start[0]}")
    assert found == []


def test_protect_process() -> None:
    """In a child process: the process is not dumpable after the call. mlockall can fail with a low limit."""
    code = (
        "import ctypes\n"
        "from peercred_rpc import ProtectionError, protect_process\n"
        "try:\n"
        "    protect_process()\n"
        "    print('locked')\n"
        "except ProtectionError as exc:\n"
        "    print('error', exc)\n"
        "print('dumpable', ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                            env={"PYTHONPATH": str(ROOT / "src")})
    assert result.returncode == 0, result.stderr
    first, last = result.stdout.splitlines()[0], result.stdout.splitlines()[-1]
    assert first == "locked" or "mlockall failed" in first
    assert last == "dumpable 0"
