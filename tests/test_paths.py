"""Unit tests of the path guard, and the path guard through the server with the mounts of the test caller."""
from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

import pytest

from daemons import NAME, call, daemon
from fakes import OTHER_ID, FakeDockerEngine, caller, write_grants
from peercred_rpc import (ContainerMount, HostPathGuard, NotGranted, PathFacts, PathKind, docker_path_guard,
                          is_clean_absolute)
from peercred_rpc import paths as paths_module
from peercred_rpc._docker import DockerState, mounts_of


def guard(*mounts: ContainerMount) -> HostPathGuard:
    return HostPathGuard(lambda: list(mounts))


def rw(source: Path | str, writable: bool = True) -> ContainerMount:
    return ContainerMount(OTHER_ID, str(source), writable)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """tmp_path/root/deploy/deploy.sh, each part with the usual modes."""
    folder = tmp_path / "root" / "deploy"
    folder.mkdir(parents=True)
    for part in (tmp_path / "root", folder):
        part.chmod(0o755)
    script = folder / "deploy.sh"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    return folder


def test_accepted_folder_and_file(tree: Path) -> None:
    facts = guard().check(str(tree), kind=PathKind.FOLDER, owner=os.getuid())
    assert facts == PathFacts(str(tree), str(tree), True, os.getuid())
    assert guard().check(str(tree / "deploy.sh"), kind=PathKind.FILE, owner=os.getuid()).exists
    assert guard().check(str(tree / "deploy.sh")).owner == os.getuid()        # FILE_OR_FOLDER, no owner


@pytest.mark.parametrize("path", ["relative/x", "/a/../b", "/a/./b", "/a//b", "/a/", "", "/a\0b"])
def test_path_must_be_clean_absolute(path: str) -> None:
    with pytest.raises(NotGranted, match="not an absolute normalized path"):
        guard().check(path)


def test_missing_path(tree: Path) -> None:
    with pytest.raises(NotGranted, match="does not exist"):
        guard().check(str(tree / "missing"))
    facts = guard().check(str(tree / "a" / "b" / "compose.yaml"), kind=PathKind.FILE, missing_ok=True)
    assert (facts.exists, facts.checked) == (False, str(tree))           # the deepest existing parent


def test_deepest_existing_parent_is_checked(tree: Path) -> None:
    with pytest.raises(NotGranted, match="cannot be read"):         # a file as a parent: the kernel refuses the path
        guard().check(str(tree / "deploy.sh" / "x"), missing_ok=True)
    tree.chmod(0o757)
    with pytest.raises(NotGranted, match="writable by a user other than its owner"):
        guard().check(str(tree / "new" / "file"), missing_ok=True)
    tree.chmod(0o755)
    with pytest.raises(NotGranted, match="owner other than the expected owner"):
        guard().check(str(tree / "new" / "file"), owner=os.getuid() + 1, missing_ok=True)


def test_symbolic_link_is_refused(tree: Path, tmp_path: Path) -> None:
    (tmp_path / "file-link").symlink_to(tree / "deploy.sh")
    (tmp_path / "folder-link").symlink_to(tree)
    for link in ("file-link", "folder-link"):
        with pytest.raises(NotGranted, match="symbolic link"):
            guard().check(str(tmp_path / link))


def test_kind_is_checked(tree: Path) -> None:
    with pytest.raises(NotGranted, match="not a folder"):
        guard().check(str(tree / "deploy.sh"), kind=PathKind.FOLDER)
    with pytest.raises(NotGranted, match="not a regular file"):
        guard().check(str(tree), kind=PathKind.FILE)
    os.mkfifo(tree / "pipe", 0o644)
    with pytest.raises(NotGranted, match="not a regular file or a folder"):
        guard().check(str(tree / "pipe"))


def test_owner_is_checked(tree: Path) -> None:
    with pytest.raises(NotGranted, match="owner other than the expected owner"):
        guard().check(str(tree), owner=os.getuid() + 1)


def test_writable_by_others_is_refused(tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = tree / "deploy.sh"
    script.chmod(0o757)
    with pytest.raises(NotGranted, match="writable by a user other than its owner"):
        guard().check(str(script))
    script.chmod(0o775)                                         # writable by the group
    monkeypatch.setattr(paths_module, "group_has_other_users", lambda gid, owner: True)
    with pytest.raises(NotGranted, match="writable by a user other than its owner"):
        guard().check(str(script))
    monkeypatch.setattr(paths_module, "group_has_other_users", lambda gid, owner: False)
    guard().check(str(script))                                  # a private group of the owner


@pytest.mark.parametrize("source", ["{folder}", "{folder}/deploy.sh", "{root}", "/"])
def test_writable_mount_is_refused(tree: Path, source: str) -> None:
    mount = source.format(folder=tree, root=tree.parent)
    with pytest.raises(NotGranted, match="writable mount"):
        guard(rw(mount)).check(str(tree / "deploy.sh"))
    guard(rw(mount, writable=False)).check(str(tree / "deploy.sh"))     # a read-only mount


def test_mount_of_a_sibling_or_a_child_is_no_refusal(tree: Path) -> None:
    guard(rw(f"{tree}-data"), rw(tree / "data")).check(str(tree), kind=PathKind.FOLDER)


def test_mount_through_a_link_is_refused(tree: Path, tmp_path: Path) -> None:
    (tmp_path / "alias").symlink_to(tree)
    with pytest.raises(NotGranted, match="writable mount"):     # the resolved path has the mount
        guard(rw(tree)).check(str(tmp_path / "alias" / "deploy.sh"))
    with pytest.raises(NotGranted, match="writable mount"):     # the given path has the mount
        guard(rw(tmp_path / "alias")).check(str(tmp_path / "alias" / "deploy.sh"))


def test_mount_of_a_missing_path_is_refused(tree: Path) -> None:
    missing = tree / "data" / "out"
    with pytest.raises(NotGranted, match="writable mount"):
        guard(rw(missing)).check(str(missing), missing_ok=True)


def test_mount_with_unknown_mode_counts_as_writable() -> None:
    found = mounts_of([{"Id": OTHER_ID, "Mounts": [{"Source": "/srv/a"}, {"Source": "/srv/b", "RW": False}]}])
    assert found == [ContainerMount(OTHER_ID, "/srv/a", True), ContainerMount(OTHER_ID, "/srv/b", False)]


def test_failed_mount_list_is_a_refusal(tree: Path) -> None:
    def broken() -> Sequence[ContainerMount]:
        raise OSError("no engine")
    with pytest.raises(NotGranted, match="mounts cannot be listed"):
        HostPathGuard(broken).check(str(tree))
    with pytest.raises(NotGranted, match="mounts cannot be listed"):
        docker_path_guard("unix:///nonexistent/docker.sock", 1).check(str(tree))


def test_test_caller_mounts_through_the_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    deploy = tmp_path / "deploy"
    write_grants(deploy, NAME, "folder.check: {}\necho: []\n")
    target = tmp_path / "target"
    target.mkdir()
    target.chmod(0o755)
    request = {"jsonrpc": "2.0", "id": 1, "method": "folder.check", "params": {"folder": str(target)}}
    with daemon(tmp_path, caller(str(deploy)), mounts=[rw(target, writable=False)]) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            assert call(client, lines, request)["result"] == {"owner": os.getuid()}
    with daemon(tmp_path, caller(str(deploy)), mounts=[rw(target)]) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            assert call(client, lines, request)["error"] == {"code": -32001, "message": "not granted"}
    details = running.records()[0]["details"]
    assert isinstance(details, dict) and "writable mount" in str(details["reason"])
    with daemon(tmp_path, caller(str(deploy)), mounts=[rw(deploy)]) as running:      # a mount of the grants folder
        with running.connect() as client, client.makefile("rb") as lines:
            assert call(client, lines, request)["error"] == {"code": -32001, "message": "not granted"}


@pytest.fixture
def private_groups(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The parents of tmp_path are outside the test: they look as folders of root without write for others.

    The group bits of each folder do not depend on the groups of the host.
    """
    real = os.lstat
    base = str(tmp_path)

    def lstat(path: str) -> os.stat_result:
        info = real(path)
        if path == base or path.startswith(base + "/"):
            return info
        values = list(info[:10])
        values[0] = info.st_mode & ~0o022
        values[4] = 0
        return os.stat_result(values)
    monkeypatch.setattr(os, "lstat", lstat)
    monkeypatch.setattr(paths_module, "group_has_other_users", lambda gid, owner: False)


def other_owner_of(monkeypatch: pytest.MonkeyPatch, target: Path, uid: int) -> None:
    real = os.lstat

    def lstat(path: str) -> os.stat_result:
        info = real(path)
        if path != str(target):
            return info
        values = list(info[:10])
        values[4] = uid
        return os.stat_result(values)
    monkeypatch.setattr(os, "lstat", lstat)


def test_parents_are_accepted(tree: Path, private_groups: None) -> None:
    guard().check(str(tree / "deploy.sh"), kind=PathKind.FILE, owner=os.getuid(), parents=True)
    guard().check(str(tree / "new" / "file"), owner=os.getuid(), missing_ok=True, parents=True)


def test_parents_are_not_checked_by_default(tree: Path) -> None:
    tree.parent.chmod(0o757)
    guard().check(str(tree / "deploy.sh"))
    tree.parent.chmod(0o755)


def test_parent_writable_by_others_is_refused(tree: Path, private_groups: None) -> None:
    tree.chmod(0o757)
    with pytest.raises(NotGranted, match=f"the parent {tree} is writable by a user other than its owner"):
        guard().check(str(tree / "deploy.sh"), owner=os.getuid(), parents=True)


def test_parent_writable_by_a_shared_group_is_refused(tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tree.chmod(0o775)
    monkeypatch.setattr(paths_module, "group_has_other_users", lambda gid, owner: True)
    with pytest.raises(NotGranted, match=f"the parent {tree} is writable"):
        guard().check(str(tree / "deploy.sh"), owner=os.getuid(), parents=True)


def test_parent_link_is_refused(tree: Path, tmp_path: Path, private_groups: None) -> None:
    (tmp_path / "alias").symlink_to(tree)
    path = str(tmp_path / "alias" / "deploy.sh")
    guard().check(path)                                         # the path itself is no link
    with pytest.raises(NotGranted, match=f"the parent {tmp_path / 'alias'} is a symbolic link"):
        guard().check(path, owner=os.getuid(), parents=True)


def test_parent_of_another_owner_is_refused(tree: Path, monkeypatch: pytest.MonkeyPatch, private_groups: None) -> None:
    other_owner_of(monkeypatch, tree.parent, os.getuid() + 1)
    with pytest.raises(NotGranted, match=f"the parent {tree.parent} has an owner other than root or the expected"):
        guard().check(str(tree / "deploy.sh"), owner=os.getuid(), parents=True)


def test_parent_of_root_is_accepted(tree: Path, monkeypatch: pytest.MonkeyPatch, private_groups: None) -> None:
    other_owner_of(monkeypatch, tree.parent, 0)
    guard().check(str(tree / "deploy.sh"), owner=os.getuid(), parents=True)


def test_without_owner_each_parent_must_belong_to_root(tree: Path, private_groups: None) -> None:
    if os.getuid() == 0:
        pytest.fail("run the tests as a user other than root")
    with pytest.raises(NotGranted, match="has an owner other than root or the expected owner"):
        guard().check(str(tree / "deploy.sh"), parents=True)


def test_parents_of_the_deepest_existing_parent(tree: Path, private_groups: None) -> None:
    tree.parent.chmod(0o757)
    try:
        with pytest.raises(NotGranted, match=f"the parent {tree.parent} is writable"):
            guard().check(str(tree / "new" / "file"), owner=os.getuid(), missing_ok=True, parents=True)
    finally:
        tree.parent.chmod(0o755)


def test_fresh_check_reads_the_fresh_mounts(tree: Path) -> None:
    cached: list[ContainerMount] = []
    fresh = [rw(tree)]
    paths = HostPathGuard(lambda: cached, lambda: fresh)
    paths.check(str(tree))                                      # the cache does not have the new container
    with pytest.raises(NotGranted, match="writable mount"):
        paths.check(str(tree), fresh=True)


def test_failed_fresh_read_is_a_refusal(tree: Path) -> None:
    def broken() -> Sequence[ContainerMount]:
        raise OSError("no engine")
    paths = HostPathGuard(lambda: [], broken)
    paths.check(str(tree))
    with pytest.raises(NotGranted, match="mounts cannot be listed"):
        paths.check(str(tree), fresh=True)
    with pytest.raises(NotGranted, match="mounts cannot be listed"):
        docker_path_guard("unix:///nonexistent/docker.sock", 1).check(str(tree), fresh=True)


def test_without_fresh_source_both_checks_use_the_mounts(tree: Path) -> None:
    with pytest.raises(NotGranted, match="writable mount"):
        guard(rw(tree)).check(str(tree), fresh=True)


def test_fresh_check_bypasses_the_docker_cache(tree: Path) -> None:
    engine = FakeDockerEngine()
    state = DockerState(engine)
    state.set_watching(True)                                    # the events stream is open: the cache is used
    paths = HostPathGuard(state.mounts, state.fresh_mounts)
    paths.check(str(tree))                                      # fills the cache with no mounts
    engine.add_container(OTHER_ID, "new", {}, mounts=[{"Type": "bind", "Source": str(tree), "RW": True}])
    paths.check(str(tree))                                      # no event yet: the cache does not have it
    with pytest.raises(NotGranted, match="writable mount"):
        paths.check(str(tree), fresh=True)


def test_fresh_check_with_the_test_caller(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    deploy = tmp_path / "deploy"
    write_grants(deploy, NAME, "folder.check: {}\n")
    target = tmp_path / "target"
    target.mkdir()
    target.chmod(0o755)
    with daemon(tmp_path, caller(str(deploy)), mounts=[rw(target)]) as running:
        with running.connect() as client, client.makefile("rb") as lines:
            for fresh in (False, True):
                request = {"jsonrpc": "2.0", "id": 1, "method": "folder.check",
                           "params": {"folder": str(target), "fresh": fresh}}
                assert call(client, lines, request)["error"] == {"code": -32001, "message": "not granted"}


@pytest.mark.parametrize("path, clean", [
    ("/srv/deploy", True), ("/", True), ("srv", False), ("/srv/", False), ("/srv//x", False),
    ("/srv/./x", False), ("/srv/../x", False), ("", False), ("/a\0b", False), ("//srv", False),
])
def test_is_clean_absolute(path: str, clean: bool) -> None:
    assert is_clean_absolute(path) is clean
