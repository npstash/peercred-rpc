"""Grants loader: find, check and read the grants files of a caller."""
from __future__ import annotations

import grp
import os
import posixpath
import pwd
import re
import stat
from collections.abc import Callable, Mapping, Sequence

import yaml

from peercred_rpc._docker import EngineError, Mount
from peercred_rpc.config import GrantsLocation, is_clean_absolute
from peercred_rpc.errors import InvalidGrant, NotGranted
from peercred_rpc.methods import GrantForm, Method
from peercred_rpc.values import Caller, GrantEntry, Grants

FIELD_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")   # a compose project or service name: one path part

MountList = Callable[[], list[Mount]]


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


def covers(source: str, path: str) -> bool:
    """True if `source` is `path` or a parent of it."""
    source = posixpath.normpath(source)
    return source == path or source == "/" or path.startswith(source.rstrip("/") + "/")


def writable_mount(mounts: list[Mount], paths: Sequence[str]) -> Mount | None:
    """A writable mount of one of `paths` or of a parent of it.

    The check uses the path and the path with each link resolved.
    """
    wanted = {posixpath.normpath(p) for p in paths} | {os.path.realpath(p) for p in paths}
    for mount in mounts:
        if mount.writable and any(covers(mount.source, path) for path in wanted):
            return mount
    return None


def check_folder(folder: str) -> os.stat_result:
    """The stat of a folder. It must be a folder, not a link, and not writable by a user other than its owner."""
    if not is_clean_absolute(folder):
        raise NotGranted("the folder is not an absolute normalized path")
    try:
        info = os.lstat(folder)
    except OSError as exc:
        raise NotGranted(f"the folder cannot be read: {exc.strerror}") from None
    if not stat.S_ISDIR(info.st_mode):
        raise NotGranted("the folder is not a folder")
    if writable_by_others(info):
        raise NotGranted("the folder is writable by a user other than its owner")
    return info


def check_tree(folder: str, files: Sequence[str], mounts: MountList) -> os.stat_result:
    """Check a folder and refuse a writable mount of the folder, of a parent of it or of one of `files`."""
    info = check_folder(folder)
    try:
        mount = writable_mount(mounts(), [folder, *files])
    except EngineError as exc:
        raise NotGranted(f"the mounts cannot be listed: {exc}") from None
    if mount is not None:
        raise NotGranted(f"container {mount.container_id[:12]} has a writable mount of {folder}")
    return info


def read_checked(path: str, owner: int, size_max: int) -> bytes | None:
    """The content of a grants file, None if it does not exist, or NotGranted."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise NotGranted(f"a grants file cannot be read: {exc.strerror}") from None
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise NotGranted("a grants file is not a regular file")
        if info.st_uid != owner:
            raise NotGranted("a grants file has an owner other than the owner of the grants folder")
        if writable_by_others(info):
            raise NotGranted("a grants file is writable by a user other than its owner")
        data = file.read(size_max + 1)
    if len(data) > size_max:
        raise NotGranted("a grants file is too large")
    return data


def parse_grants(document: object, methods: Mapping[str, Method], flags: set[str],
                 entries: dict[str, list[GrantEntry]]) -> None:
    """Add the grants of one document to `flags` and `entries`. An unknown method makes the file invalid."""
    if document is None:
        return
    if not isinstance(document, dict):
        raise InvalidGrant("a grants file must be a mapping")
    for name, value in document.items():
        method = methods.get(name) if isinstance(name, str) else None
        if method is None:
            raise InvalidGrant(f"unknown method {name!r}")
        if method.grant_form is GrantForm.FLAG:
            if value != {}:
                raise InvalidGrant(f"{name} takes {{}}")
            flags.add(str(name))
            continue
        if not isinstance(value, list):
            raise InvalidGrant(f"{name} takes a list of entries")
        for item in value:
            if not isinstance(item, dict) or not all(isinstance(k, str) for k in item):
                raise InvalidGrant(f"an entry of {name} must be a mapping")
            entry: GrantEntry = {str(k): v for k, v in item.items()}
            method.check_grant(entry)
            entries.setdefault(str(name), []).append(entry)


def grants_folder(location: GrantsLocation, caller: Caller) -> str:
    """The grants folder of a caller, or NotGranted."""
    values = {"deploy_root": location.deploy_root, "deploy_folder": caller.deploy_folder,
              "project": caller.project, "service": caller.service}
    for name in ("project", "service"):
        if f"{{{name}}}" in location.folder and not FIELD_VALUE.fullmatch(values[name]):
            raise NotGranted(f"the {name} of the caller cannot give a grants folder")
    if not is_clean_absolute(caller.deploy_folder):
        raise NotGranted("the deploy folder of the caller is not an absolute normalized path")
    folder = location.folder.format_map(values)
    if not is_clean_absolute(folder):
        raise NotGranted("the grants folder is not an absolute normalized path")
    if not covers(location.deploy_root, folder):
        raise NotGranted("the grants folder is not inside the deploy root")
    return folder


class GrantsLoader:
    def __init__(self, daemon: str, location: GrantsLocation, methods: Mapping[str, Method], mounts: MountList,
                 size_max: int) -> None:
        self._daemon = daemon
        self._location = location
        self._methods = dict(methods)
        self._mounts = mounts
        self._size_max = size_max

    def files(self, folder: str) -> list[str]:
        return [posixpath.join(folder, f"{self._daemon}-grants.yaml"),
                posixpath.join(folder, f"{self._daemon}-grants.override.yaml")]

    def load(self, caller: Caller) -> Grants:
        """The grants of `caller`, or NotGranted. A changed file takes effect at the next call."""
        folder = grants_folder(self._location, caller)
        files = self.files(folder)
        info = check_tree(folder, files, self._mounts)
        flags: set[str] = set()
        entries: dict[str, list[GrantEntry]] = {}
        for path in files:
            data = read_checked(path, info.st_uid, self._size_max)
            if data is None:
                continue
            try:
                parse_grants(yaml.safe_load(data), self._methods, flags, entries)
            except (yaml.YAMLError, InvalidGrant, UnicodeDecodeError) as exc:
                raise NotGranted(f"{posixpath.basename(path)} is not valid: {exc}") from None
        return Grants(frozenset(flags), {k: tuple(v) for k, v in entries.items()})

    def check_tree(self, folder: str, files: Sequence[str]) -> int:
        return check_tree(folder, files, self._mounts).st_uid
