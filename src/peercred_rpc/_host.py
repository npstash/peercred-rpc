"""The host view of the server: who is the caller of a connection, and which mounts the containers have."""
from __future__ import annotations

import socket
from abc import ABC, abstractmethod
from collections.abc import Set

from peercred_rpc._docker import DockerEngine, DockerState, Mount
from peercred_rpc._peer import PeerIdentification, PeerSource
from peercred_rpc.errors import NotGranted
from peercred_rpc.values import Caller


class Host(ABC):
    @abstractmethod
    def identify(self, conn: socket.socket) -> Caller:
        """The caller of `conn`. Raise NotGranted for a caller that is not identified."""

    @abstractmethod
    def mounts(self) -> list[Mount]:
        """The mounts of all containers. Raise EngineError."""

    def start(self) -> None:
        return None

    def stop(self) -> None:
        return None


class DockerHost(Host):
    """Peer credentials, then the Docker container and its compose labels."""

    def __init__(self, source: PeerSource, engine: DockerEngine, refused_labels: Set[str], retry_s: float) -> None:
        self._state = DockerState(engine, retry_s)
        self._identification = PeerIdentification(source, engine, self._state, refused_labels)

    def identify(self, conn: socket.socket) -> Caller:
        return self._identification.identify(conn)

    def mounts(self) -> list[Mount]:
        return self._state.mounts()

    def start(self) -> None:
        self._state.start()

    def stop(self) -> None:
        self._state.stop()


class FixedHost(Host):
    """A host for the tests of a daemon: each connection has the same caller, and no container has a mount.

    The caller None refuses each connection.
    """

    def __init__(self, caller: Caller | None) -> None:
        self._caller = caller

    def identify(self, conn: socket.socket) -> Caller:
        if self._caller is None:
            raise NotGranted("the test host refuses each caller")
        return self._caller

    def mounts(self) -> list[Mount]:
        return []
