"""Unit tests of the path guard, and the path guard through the server with the mounts of the test caller."""
from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

import pytest

from daemons import NAME, call, daemon
from fakes import OTHER_ID, caller, write_grants
from peercred_rpc import ContainerMount, HostPathGuard, NotGranted, PathFacts, PathKind, docker_path_guard
from peercred_rpc import paths as paths_module
from peercred_rpc._docker import mounts_of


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
