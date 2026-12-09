"""The Docker Engine calls of the server, and the caches that the Docker events keep up to date.

A cache is used only while the events stream is open. Without the stream, each call asks the Docker Engine.
Each container event clears the mount list. The stop events remove the facts of a container.
"""
from __future__ import annotations

import sys
import threading
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass

from peercred_rpc.values import ContainerMount

JsonObject = dict[str, object]
STREAM_TIMEOUT_S = 86400      # s: the read timeout of the events stream
STOP_EVENTS = frozenset({"die", "destroy", "stop", "kill", "oom"})


class EngineError(Exception):
    """A call of the Docker Engine API failed."""


class EventStream(ABC):
    """The Docker events of containers. close() stops the iteration from another thread."""

    @abstractmethod
    def __iter__(self) -> Iterator[JsonObject]: ...

    @abstractmethod
    def close(self) -> None: ...


class DockerEngine(ABC):
    """The calls of the Docker Engine API. Each failure is an EngineError."""

    @abstractmethod
    def inspect_container(self, ref: str) -> JsonObject | None:
        """The inspect result of a container, or None if it does not exist."""

    @abstractmethod
    def list_containers(self) -> list[JsonObject]:
        """Each container of the host, also the stopped ones."""

    @abstractmethod
    def container_events(self) -> EventStream:
        """The events of type container from now on."""


def _object(value: object, what: str) -> JsonObject:
    if not isinstance(value, dict):
        raise EngineError(f"the Docker Engine gave no object for {what}")
    return {str(k): v for k, v in value.items()}


class _SdkEventStream(EventStream):
    def __init__(self, stream: object) -> None:
        self._stream = stream

    def __iter__(self) -> Iterator[JsonObject]:
        import docker.errors
        import requests.exceptions
        if not isinstance(self._stream, Iterator):
            raise EngineError("the Docker events stream is not iterable")
        try:
            for event in self._stream:
                if isinstance(event, dict):
                    yield _object(event, "an event")
        except (docker.errors.DockerException, requests.exceptions.RequestException, OSError) as exc:
            raise EngineError(f"the Docker events stream stopped: {exc}") from exc

    def close(self) -> None:
        close = getattr(self._stream, "close", None)
        if callable(close):
            close()


class SdkDockerEngine(DockerEngine):
    """The Docker Engine through the low-level API client of the Docker SDK."""

    def __init__(self, base_url: str, timeout_s: int) -> None:
        import docker
        self._api = docker.APIClient(base_url=base_url, version="auto", timeout=timeout_s)
        # The events stream can be silent for a long time: it has a long read timeout.
        self._stream_api = docker.APIClient(base_url=base_url, version="auto", timeout=STREAM_TIMEOUT_S)

    @staticmethod
    def _errors() -> tuple[type[BaseException], ...]:
        import docker.errors
        import requests.exceptions
        return docker.errors.DockerException, requests.exceptions.RequestException, OSError

    def inspect_container(self, ref: str) -> JsonObject | None:
        import docker.errors
        try:
            return _object(self._api.inspect_container(ref), "a container")
        except self._errors() as exc:
            if isinstance(exc, docker.errors.NotFound):
                return None
            raise EngineError(f"inspect of a container failed: {exc}") from exc

    def list_containers(self) -> list[JsonObject]:
        try:
            found = self._api.containers(all=True)
        except self._errors() as exc:
            raise EngineError(f"the list of the containers failed: {exc}") from exc
        if not isinstance(found, list):
            raise EngineError("the Docker Engine gave no list for the containers")
        return [_object(c, "a container") for c in found]

    def container_events(self) -> EventStream:
        try:
            return _SdkEventStream(self._stream_api.events(decode=True, filters={"type": "container"}))
        except self._errors() as exc:
            raise EngineError(f"the Docker events stream failed: {exc}") from exc


@dataclass(frozen=True)
class ContainerInfo:
    """The facts of a caller container that do not change while it runs."""

    container_id: str
    image_id: str
    deploy_folder: str
    service: str
    project: str


def mounts_of(containers: list[JsonObject]) -> list[ContainerMount]:
    """The mounts of the containers of a container list. A mount with an unknown mode counts as writable."""
    found: list[ContainerMount] = []
    for container in containers:
        cid = container.get("Id")
        entries = container.get("Mounts")
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            source = entry.get("Source")
            if isinstance(source, str) and source:
                found.append(ContainerMount(str(cid), source, entry.get("RW") is not False))
    return found


class DockerState:
    def __init__(self, engine: DockerEngine, retry_s: float = 5.0) -> None:
        self._engine = engine
        self._retry_s = retry_s
        self._lock = threading.Lock()
        self._watching = False
        self._generation = 0
        self._containers: dict[str, ContainerInfo] = {}
        self._mounts: list[ContainerMount] | None = None
        self._stream: EventStream | None = None
        self._stopped = threading.Event()

    # -- events -----------------------------------------------------------------------------

    def start(self) -> None:
        """Start the thread that reads the Docker events."""
        threading.Thread(target=self._watch, name="docker-events", daemon=True).start()

    def stop(self) -> None:
        self._stopped.set()
        stream = self._stream
        if stream is not None:
            stream.close()

    def _watch(self) -> None:
        while not self._stopped.is_set():
            try:
                stream = self._engine.container_events()
                self._stream = stream
                with self._lock:
                    self._watching = True
                    self._clear()
                for event in stream:
                    self.apply(event)
            except EngineError as exc:
                print(f"warning: Docker events: {exc}", file=sys.stderr)
            finally:
                with self._lock:
                    self._watching = False
                    self._clear()
            self._stopped.wait(self._retry_s)

    def _clear(self) -> None:
        self._generation += 1
        self._containers.clear()
        self._mounts = None

    def apply(self, event: JsonObject) -> None:
        """Update the caches for one container event."""
        actor = event.get("Actor")
        cid = actor.get("ID") if isinstance(actor, dict) else None
        action = event.get("Action") or event.get("status")
        with self._lock:
            self._generation += 1
            self._mounts = None
            if isinstance(cid, str) and (not isinstance(action, str) or action.split(":")[0] in STOP_EVENTS):
                self._containers.pop(cid, None)

    def set_watching(self, value: bool) -> None:
        """For tests: act as if the events stream is open."""
        with self._lock:
            self._watching = value
            self._clear()

    # -- containers -------------------------------------------------------------------------

    def container(self, container_id: str) -> ContainerInfo | None:
        with self._lock:
            return self._containers.get(container_id) if self._watching else None

    def remember(self, info: ContainerInfo, generation: int) -> None:
        """Keep `info` if no event came after `generation`."""
        with self._lock:
            if self._watching and generation == self._generation:
                self._containers[info.container_id] = info

    def generation(self) -> int:
        with self._lock:
            return self._generation

    # -- mounts -----------------------------------------------------------------------------

    def fresh_mounts(self) -> list[ContainerMount]:
        """The mounts of all containers from the Docker Engine, without the cache."""
        return mounts_of(self._engine.list_containers())

    def mounts(self) -> list[ContainerMount]:
        """The mounts of all containers, also of the stopped ones."""
        with self._lock:
            if self._watching and self._mounts is not None:
                return list(self._mounts)
            generation = self._generation
        found = mounts_of(self._engine.list_containers())
        with self._lock:
            if self._watching and generation == self._generation:
                self._mounts = found
        return list(found)
