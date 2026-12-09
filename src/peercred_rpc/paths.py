"""The path guard: the checks of a host path that a daemon reads, runs or gives to a container."""
from __future__ import annotations

import grp
import os
import posixpath
import pwd
import stat
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum

from peercred_rpc.errors import NotGranted
from peercred_rpc.values import ContainerMount

MountSource = Callable[[], Sequence[ContainerMount]]


def is_clean_absolute(path: str) -> bool:
    """True for an absolute path without "." and ".." parts, double slashes and a NUL."""
    return path.startswith("/") and posixpath.normpath(path) == path and not path.startswith("//") and "\0" not in path


class PathKind(Enum):
    """The file type that a path must have."""

    FOLDER = "folder"
    FILE = "file"                       # a regular file
    FILE_OR_FOLDER = "file-or-folder"


@dataclass(frozen=True)
class PathFacts:
    """The result of a check.

    `checked` is the path that the guard examined: `path`, or its deepest existing parent if `path` is missing.
    """

    path: str
    checked: str
    exists: bool
    owner: int


class PathGuard(ABC):
    """Checks a host path for a daemon. Each refusal is NotGranted with a detail for the audit line."""

    @abstractmethod
    def check(self, path: str, *, kind: PathKind = PathKind.FILE_OR_FOLDER, owner: int | None = None,
              missing_ok: bool = False, parents: bool = False, fresh: bool = False) -> PathFacts:
        """Check `path` and give its facts. Raise NotGranted in these cases:

        - `path` is not an absolute normalized path;
        - the path is a symbolic link, or it does not have the file type `kind`;
        - `owner` is given, and the path has another owner;
        - a user other than the owner can write the path: write for others, or for a group with other users;
        - a container has a writable mount of `path` or of a parent of it, also through a resolved link.

        With `missing_ok`, a missing path is not a refusal. The guard then checks the deepest existing parent as a
        folder, with the same `owner`. The mount check always uses `path`.

        With `parents`, the guard also checks each parent folder of the checked path up to "/". A parent must not
        be a symbolic link, and a user other than its owner must not be able to write it. Its owner must be root,
        or `owner` if it is given.

        With `fresh`, the guard reads the mounts from the Docker Engine for this check, not from a cache. Use it when
        a container can be new, e.g. just before a container starts with a mount of `path`.
        """


def group_has_other_users(gid: int, owner: int) -> bool:
    """True if a user other than `owner` is in the group `gid`: as a member or with it as primary group.

    An unknown group or owner counts as a group with other users.
    """
    try:
        group = grp.getgrgid(gid)
        name = pwd.getpwuid(owner).pw_name
    except KeyError:
        return True
    if any(member != name for member in group.gr_mem):
        return True
    return any(user.pw_gid == gid and user.pw_uid != owner for user in pwd.getpwall())


def writable_by_others(info: os.stat_result) -> bool:
    """True if a user other than the owner of the file can write it: write for others, or for a shared group."""
    if info.st_mode & stat.S_IWOTH:
        return True
    return bool(info.st_mode & stat.S_IWGRP) and group_has_other_users(info.st_gid, info.st_uid)


def check_stat(path: str, info: os.stat_result, kind: PathKind, owner: int | None) -> None:
    """The checks of one stat result (lstat or fstat). Raise NotGranted."""
    if stat.S_ISLNK(info.st_mode):
        raise NotGranted(f"{path} is a symbolic link")
    folder, regular = stat.S_ISDIR(info.st_mode), stat.S_ISREG(info.st_mode)
    if kind is PathKind.FOLDER and not folder:
        raise NotGranted(f"{path} is not a folder")
    if kind is PathKind.FILE and not regular:
        raise NotGranted(f"{path} is not a regular file")
    if kind is PathKind.FILE_OR_FOLDER and not (folder or regular):
        raise NotGranted(f"{path} is not a regular file or a folder")
    if owner is not None and info.st_uid != owner:
        raise NotGranted(f"{path} has an owner other than the expected owner")
    if writable_by_others(info):
        raise NotGranted(f"{path} is writable by a user other than its owner")


def check_parents(path: str, owner: int | None) -> None:
    """Check each parent folder of `path` up to "/". Raise NotGranted with the name of the parent."""
    owners = {0} if owner is None else {0, owner}
    parent = path
    while parent != "/":
        parent = posixpath.dirname(parent)
        try:
            info = os.lstat(parent)
        except OSError as exc:
            raise NotGranted(f"the parent {parent} cannot be read: {exc.strerror}") from None
        if stat.S_ISLNK(info.st_mode):
            raise NotGranted(f"the parent {parent} is a symbolic link")
        if not stat.S_ISDIR(info.st_mode):
            raise NotGranted(f"the parent {parent} is not a folder")
        if info.st_uid not in owners:
            raise NotGranted(f"the parent {parent} has an owner other than root or the expected owner")
        if writable_by_others(info):
            raise NotGranted(f"the parent {parent} is writable by a user other than its owner")


def covers(source: str, path: str) -> bool:
    """True if `source` is `path` or a parent of it."""
    source = posixpath.normpath(source)
    return source == path or source == "/" or path.startswith(source.rstrip("/") + "/")


def writable_mount(mounts: Sequence[ContainerMount], path: str) -> ContainerMount | None:
    """A writable mount of `path` or of a parent of it. The check uses the path and the path with each link resolved."""
    wanted = {posixpath.normpath(path), os.path.realpath(path)}
    for mount in mounts:
        if mount.writable and any(covers(mount.source, p) for p in wanted):
            return mount
    return None


def _shown(path: str) -> str:
    return repr(path[:200])


class HostPathGuard(PathGuard):
    """The path guard of a host. `mounts` gives the mounts of all containers, also of the stopped ones.

    `fresh_mounts` gives them without a cache, for a check with `fresh`. Without it, `mounts` has no cache and
    serves both. A failure of a mount source is a refusal.
    """

    def __init__(self, mounts: MountSource, fresh_mounts: MountSource | None = None) -> None:
        self._mounts = mounts
        self._fresh_mounts = fresh_mounts or mounts

    def check(self, path: str, *, kind: PathKind = PathKind.FILE_OR_FOLDER, owner: int | None = None,
              missing_ok: bool = False, parents: bool = False, fresh: bool = False) -> PathFacts:
        if not is_clean_absolute(path):
            raise NotGranted(f"{_shown(path)} is not an absolute normalized path")
        checked = path
        while True:
            try:
                info = os.lstat(checked)
                break
            except FileNotFoundError:
                if not missing_ok:
                    raise NotGranted(f"{path} does not exist") from None
                checked = posixpath.dirname(checked)
            except OSError as exc:
                raise NotGranted(f"{checked} cannot be read: {exc.strerror}") from None
        exists = checked == path
        check_stat(checked, info, kind if exists else PathKind.FOLDER, owner)
        if parents:
            check_parents(checked, owner)
        try:
            mounts = self._fresh_mounts() if fresh else self._mounts()
        except Exception as exc:   # noqa: BLE001 - without the mount list, each path is refused
            raise NotGranted(f"the mounts cannot be listed: {type(exc).__name__}: {exc}") from None
        mount = writable_mount(mounts, path)
        if mount is not None:
            raise NotGranted(f"container {mount.container_id[:12]} has a writable mount of {path}")
        return PathFacts(path, checked, exists, info.st_uid)


def docker_path_guard(docker_url: str = "unix:///run/docker.sock", timeout_s: int = 60) -> PathGuard:
    """A path guard that asks the Docker Engine for the mounts at each check. For a daemon outside a request.

    This guard has no cache: each check is fresh.
    """
    from peercred_rpc._docker import DockerEngine, SdkDockerEngine, mounts_of
    engines: list[DockerEngine] = []

    def mounts() -> list[ContainerMount]:
        # The client connects at its creation: the first check makes it, thus a missing engine is a refusal.
        if not engines:
            engines.append(SdkDockerEngine(docker_url, timeout_s))
        return mounts_of(engines[0].list_containers())
    return HostPathGuard(mounts)
