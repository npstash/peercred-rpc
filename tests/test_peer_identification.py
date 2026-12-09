"""Unit tests of the peer identification."""
from __future__ import annotations

import os
import socket
import struct
from typing import cast

import pytest

from fakes import CALLER_ID, FakeDockerEngine, FakePeerSource, compose_labels, docker_cgroup
from peercred_rpc import Caller, NotGranted
from peercred_rpc._docker import DockerState
from peercred_rpc._peer import LinuxPeerSource, PeerIdentification, container_id_of

FOLDER = "/srv/deploy/svc"
REFUSED_LABEL = "example.created-by"


def identify(engine: FakeDockerEngine, source: FakePeerSource, state: DockerState | None = None) -> Caller:
    a, b = socket.socketpair()
    with a, b:
        return PeerIdentification(source, engine, state or DockerState(engine), {REFUSED_LABEL}).identify(a)


def test_docker_scope_gives_container_id() -> None:
    assert container_id_of(docker_cgroup(CALLER_ID)) == CALLER_ID
    assert container_id_of(f"0::/system.slice/docker-{CALLER_ID}.scope") == CALLER_ID


@pytest.mark.parametrize("cgroup", [
    "0::/user.slice/user-1000.slice/session-3.scope\n",                      # a host session
    "0::/system.slice/ssh.service\n",                                          # a system unit
    f"0::/system.slice/docker-{CALLER_ID}.scope/nested\n",                    # a nested cgroup
    f"0::/system.slice/docker-{CALLER_ID[:63]}.scope\n",                      # not 64 hex digits
    f"1:name=systemd:/x\n0::/system.slice/docker-{CALLER_ID}.scope\n",        # more than one line
    "",
])
def test_other_cgroup_is_refused(cgroup: str) -> None:
    with pytest.raises(NotGranted):
        container_id_of(cgroup)
    engine = FakeDockerEngine()
    engine.add_caller(FOLDER)
    with pytest.raises(NotGranted):
        identify(engine, FakePeerSource(cgroup=cgroup))


def test_stopped_peer_is_refused() -> None:
    engine = FakeDockerEngine()
    engine.add_caller(FOLDER)
    source = FakePeerSource(alive=False)
    with pytest.raises(NotGranted, match="stopped"):
        identify(engine, source)
    assert source.released == [99]          # the pidfd is closed also after a refusal


def test_writable_rootfs_is_refused() -> None:
    engine = FakeDockerEngine()
    engine.add_container(CALLER_ID, "svc", compose_labels(FOLDER, "svc"), readonly=False)
    with pytest.raises(NotGranted, match="writable root"):
        identify(engine, FakePeerSource())
    engine.add_container(CALLER_ID, "svc", compose_labels(FOLDER, "svc"), running=False)
    with pytest.raises(NotGranted, match="does not run"):
        identify(engine, FakePeerSource())


def test_identity_is_folder_service_and_project() -> None:
    engine = FakeDockerEngine()
    engine.add_caller(FOLDER, "worker")
    found = identify(engine, FakePeerSource(uid=1001, gid=1002))
    assert found == Caller(CALLER_ID, "sha256:" + "1" * 64, FOLDER, "worker", "proj", 1001, 1002)

    engine.add_container(CALLER_ID, "plain", {})                                 # no compose labels
    with pytest.raises(NotGranted, match="no compose labels"):
        identify(engine, FakePeerSource())
    engine.add_container(CALLER_ID, "rel", compose_labels("srv/deploy", "svc"))  # a relative folder
    with pytest.raises(NotGranted, match="no compose labels"):
        identify(engine, FakePeerSource())
    engine.add_container(CALLER_ID, "run", {**compose_labels(FOLDER, "svc"), REFUSED_LABEL: "svc@/x"})
    with pytest.raises(NotGranted, match="refused label"):
        identify(engine, FakePeerSource())


def test_identity_cache_lasts_until_the_container_stops() -> None:
    engine = FakeDockerEngine()
    engine.add_caller(FOLDER)
    state = DockerState(engine)
    state.set_watching(True)
    identify(engine, FakePeerSource(), state)
    engine.containers.clear()                                   # a cache hit needs no inspect
    identify(engine, FakePeerSource(), state)
    state.apply({"Type": "container", "Action": "die", "Actor": {"ID": CALLER_ID}})
    with pytest.raises(NotGranted, match="does not exist"):
        identify(engine, FakePeerSource(), state)


@pytest.mark.parametrize("uid, gid", [(0, 1000), (1000, 0)])
def test_root_peer_is_refused(uid: int, gid: int) -> None:
    engine = FakeDockerEngine()
    engine.add_caller(FOLDER)
    source = FakePeerSource(uid=uid, gid=gid)
    with pytest.raises(NotGranted, match="peer process runs as root"):
        identify(engine, source)
    assert source.released == [99]


@pytest.mark.parametrize("group_add", [["0"], ["root"], ["44", "0"]])
def test_container_with_root_group_is_refused(group_add: list[str]) -> None:
    engine = FakeDockerEngine()
    engine.add_container(CALLER_ID, "svc", compose_labels(FOLDER, "svc"), group_add=group_add)
    with pytest.raises(NotGranted, match="container runs as root"):
        identify(engine, FakePeerSource())


def test_container_with_other_added_group_is_accepted() -> None:
    engine = FakeDockerEngine()
    engine.add_container(CALLER_ID, "svc", compose_labels(FOLDER, "svc"), group_add=["44"])
    identify(engine, FakePeerSource())


@pytest.mark.parametrize("user", ["", "0", "root", "0:1000", "root:root", "00", "1000:0", "1000:root", "1000:00"])
def test_container_of_root_is_refused(user: str) -> None:
    engine = FakeDockerEngine()
    engine.add_container(CALLER_ID, "svc", compose_labels(FOLDER, "svc"), user=user)
    with pytest.raises(NotGranted, match="container runs as root"):
        identify(engine, FakePeerSource())


@pytest.mark.parametrize("security_opt, cap_drop", [
    (["no-new-privileges"], []),
    (["no-new-privileges:true"], []),
    (["no-new-privileges=true"], []),
    (["label=disable", "no-new-privileges=1"], []),
    ([], ["ALL"]),
    (["no-new-privileges:false"], ["ALL"]),
])
def test_container_without_privileges_is_accepted(security_opt: list[str], cap_drop: list[str]) -> None:
    engine = FakeDockerEngine()
    engine.add_container(CALLER_ID, "svc", compose_labels(FOLDER, "svc"), user="1000",
                         security_opt=security_opt, cap_drop=cap_drop)
    identify(engine, FakePeerSource())


@pytest.mark.parametrize("security_opt, cap_drop", [
    ([], []),
    (["no-new-privileges:false"], []),
    (["no-new-privileges=no"], ["NET_RAW"]),
    (["seccomp=unconfined"], ["all"]),
])
def test_container_that_can_get_privileges_is_refused(security_opt: list[str], cap_drop: list[str]) -> None:
    engine = FakeDockerEngine()
    engine.add_container(CALLER_ID, "svc", compose_labels(FOLDER, "svc"), security_opt=security_opt, cap_drop=cap_drop)
    with pytest.raises(NotGranted, match="neither no-new-privileges nor CapDrop ALL"):
        identify(engine, FakePeerSource())


class KernelPeer:
    """A connection for LinuxPeerSource: SO_PEERCRED gives PID 0, SO_PEERPIDFD gives an open file descriptor."""

    def __init__(self, fd: int) -> None:
        self.fd = fd

    def getsockopt(self, level: int, option: int, size: int = 0) -> bytes | int:
        if option == socket.SO_PEERCRED:
            return struct.pack("3i", 0, 1000, 1000)
        return self.fd


def test_pidfd_is_closed_when_the_kernel_gives_no_process() -> None:
    fd = os.open(os.devnull, os.O_RDONLY)
    with pytest.raises(NotGranted, match="no peer process"):
        LinuxPeerSource().credentials(cast(socket.socket, KernelPeer(fd)))
    with pytest.raises(OSError):
        os.fstat(fd)                                            # the refusal closed the pidfd


def test_linux_peer_source_gives_this_process() -> None:
    a, b = socket.socketpair(socket.AF_UNIX)
    with a, b:
        source = LinuxPeerSource()
        peer = source.credentials(a)
        try:
            assert (peer.pid, peer.uid, peer.gid) == (os.getpid(), os.getuid(), os.getgid())
            assert source.alive(peer.pidfd)
            assert source.cgroup(peer.pid)
        finally:
            source.release(peer)
