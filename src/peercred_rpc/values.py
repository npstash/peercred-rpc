"""The values that a method gets: the caller, its grants, and the JSON types."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TypeAlias, Union

JsonValue: TypeAlias = Union[None, bool, int, float, str, Sequence["JsonValue"], Mapping[str, "JsonValue"]]
GrantEntry: TypeAlias = Mapping[str, object]


@dataclass(frozen=True)
class Caller:
    """The caller of one connection: its container, its compose labels, and the UID and GID of the peer process."""

    container_id: str
    image_id: str
    deploy_folder: str      # the label com.docker.compose.project.working_dir
    service: str            # the label com.docker.compose.service
    project: str            # the label com.docker.compose.project; empty if the container does not have it
    uid: int
    gid: int


@dataclass(frozen=True)
class Grants:
    """The grants of one caller: the base file and the override file together.

    A grant name with the value {} is a flag. A grant name with a list has entries. The daemon interprets the entries.
    """

    flags: frozenset[str] = frozenset()
    entries: Mapping[str, tuple[GrantEntry, ...]] = field(default_factory=dict)

    def allows(self, name: str) -> bool:
        """True if the grants give the flag `name`."""
        return name in self.flags

    def of(self, name: str) -> tuple[GrantEntry, ...]:
        """The entries of the grant `name`. No entries if the grants do not give it."""
        return self.entries.get(name, ())


@dataclass(frozen=True)
class ContainerMount:
    """A mount of a container: the host path and if the container can write to it."""

    container_id: str
    source: str
    writable: bool
