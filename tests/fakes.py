"""Test doubles: the Docker Engine, the peer credentials and /proc, an audit sink, and grants files."""
from __future__ import annotations

import queue
import socket
import threading
from collections.abc import Iterator, Mapping
from pathlib import Path

from peercred_rpc import AuditSink, Caller, NotGranted
from peercred_rpc._docker import DockerEngine, EventStream, JsonObject
from peercred_rpc._peer import COMPOSE_FOLDER_LABEL, COMPOSE_PROJECT_LABEL, COMPOSE_SERVICE_LABEL, PeerCredentials, PeerSource

CALLER_ID = "c" * 64
OTHER_ID = "d" * 64


class FakeEventStream(EventStream):
    def __init__(self, events: list[JsonObject]) -> None:
        self._queue: queue.Queue[JsonObject | None] = queue.Queue()
        for event in events:
            self._queue.put(event)
        self.closed = threading.Event()

    def __iter__(self) -> Iterator[JsonObject]:
        while True:
            item = self._queue.get()
            if item is None:
                return
            yield item

    def close(self) -> None:
        self.closed.set()
        self._queue.put(None)


def compose_labels(folder: str, service: str, project: str = "proj") -> dict[str, str]:
    return {COMPOSE_FOLDER_LABEL: folder, COMPOSE_SERVICE_LABEL: service, COMPOSE_PROJECT_LABEL: project}


class FakeDockerEngine(DockerEngine):
    """The Docker Engine in memory."""

    def __init__(self) -> None:
        self.containers: dict[str, JsonObject] = {}       # ID -> inspect result
        self.streams: list[FakeEventStream] = []

    def add_container(self, cid: str, name: str, labels: Mapping[str, str], running: bool = True,
                      readonly: bool = True, mounts: list[JsonObject] | None = None, user: str = "1000:1000",
                      security_opt: list[str] | None = None, cap_drop: list[str] | None = None,
                      group_add: list[str] | None = None) -> None:
        """A container. By default it runs as 1000:1000 with no-new-privileges and a read-only root filesystem."""
        self.containers[cid] = {
            "Id": cid, "Name": f"/{name}", "Image": "sha256:" + "1" * 64,
            "State": {"Running": running},
            "HostConfig": {"ReadonlyRootfs": readonly,
                           "SecurityOpt": ["no-new-privileges:true"] if security_opt is None else security_opt,
                           "CapDrop": cap_drop or [], "GroupAdd": group_add},
            "Config": {"Labels": dict(labels), "User": user}, "Mounts": mounts or [],
        }

    def add_caller(self, folder: str, service: str = "svc", cid: str = CALLER_ID) -> None:
        self.add_container(cid, service, compose_labels(folder, service))

    def inspect_container(self, ref: str) -> JsonObject | None:
        return self.containers.get(ref)

    def list_containers(self) -> list[JsonObject]:
        return [{"Id": cid, "Mounts": c["Mounts"]} for cid, c in self.containers.items()]

    def container_events(self) -> EventStream:
        stream = FakeEventStream([])
        self.streams.append(stream)
        return stream


def docker_cgroup(cid: str) -> str:
    return f"0::/system.slice/docker-{cid}.scope\n"


class FakePeerSource(PeerSource):
    """The kernel for each connection: the same peer, with a cgroup file and a pidfd state."""

    def __init__(self, pid: int = 4242, uid: int = 1000, gid: int = 1000, cgroup: str = docker_cgroup(CALLER_ID),
                 alive: bool = True, has_credentials: bool = True) -> None:
        self.pid, self.uid, self.gid = pid, uid, gid
        self.cgroup_text = cgroup
        self.is_alive = alive
        self.has_credentials = has_credentials
        self.released: list[int] = []

    def credentials(self, conn: socket.socket) -> PeerCredentials:
        if not self.has_credentials:
            raise NotGranted("no peer credentials")
        return PeerCredentials(self.pid, self.uid, self.gid, 99)

    def cgroup(self, pid: int) -> str:
        return self.cgroup_text

    def alive(self, pidfd: int) -> bool:
        return self.is_alive

    def release(self, peer: PeerCredentials) -> None:
        self.released.append(peer.pidfd)


class AuditLines(AuditSink):
    """An audit sink that keeps its lines."""

    def __init__(self) -> None:
        self.lines: list[str] = []

    def write(self, line: str) -> None:
        self.lines.append(line)


def caller(folder: str, service: str = "svc", cid: str = CALLER_ID) -> Caller:
    return Caller(cid, "sha256:" + "1" * 64, folder, service, "proj", 1000, 1000)


def write_grants(folder: Path, daemon: str, base: str, override: str | None = None) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o755)
    path = folder / f"{daemon}-grants.yaml"
    path.write_text(base)
    path.chmod(0o644)
    if override is not None:
        other = folder / f"{daemon}-grants.override.yaml"
        other.write_text(override)
        other.chmod(0o644)
