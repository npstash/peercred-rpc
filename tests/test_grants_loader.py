"""Unit tests of the grants loader and the grants location."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from fakes import OTHER_ID, FakeDockerEngine, caller, write_grants
from peercred_rpc import GrantEntry, GrantForm, GrantsLocation, InvalidGrant, NotGranted
from peercred_rpc import _grants as grants_module
from peercred_rpc._docker import DockerState
from peercred_rpc._grants import GrantsLoader, grants_folder
from peercred_rpc.methods import Invocation, Method, Params

NAME = "opsd"
BASE = """\
containers.list: {}
containers.watch:
  - {container: app}
containers.run:
  - image: ghcr.io/x/scanner
    networks: [none]
    max_timeout_s: 600
"""
OVERRIDE = """\
containers.watch:
  - {container: db}
packages.upgrade: {}
"""


class Grant(Method):
    """A method that only has a grant form and an entry check. The loader does not call it."""

    def __init__(self, form: GrantForm = GrantForm.ENTRIES, fields: frozenset[str] | None = None) -> None:
        self.grant_form = form
        self._fields = fields

    def check_grant(self, entry: GrantEntry) -> None:
        if self._fields is not None and set(entry) != self._fields:
            raise InvalidGrant(f"an entry must have exactly the fields {', '.join(sorted(self._fields))}")

    def invocation(self, params: Params) -> Invocation:
        raise AssertionError("not called")


METHODS: dict[str, Method] = {
    "containers.list": Grant(GrantForm.FLAG),
    "containers.watch": Grant(fields=frozenset({"container"})),
    "containers.run": Grant(),
    "packages.upgrade": Grant(GrantForm.FLAG),
    "images.list": Grant(GrantForm.FLAG),
}


def loader(engine: FakeDockerEngine, root: Path, folder: str = "{deploy_folder}") -> GrantsLoader:
    return GrantsLoader(NAME, GrantsLocation(str(root), folder), METHODS, DockerState(engine).mounts, 1048576)


def test_base_and_override_are_merged(tmp_path: Path) -> None:
    folder = tmp_path / "deploy"
    write_grants(folder, NAME, BASE, OVERRIDE)
    found = loader(FakeDockerEngine(), tmp_path).load(caller(str(folder)))
    assert found.of("containers.watch") == ({"container": "app"}, {"container": "db"})
    assert found.allows("containers.list") and found.allows("packages.upgrade")
    assert not found.allows("images.list") and found.of("images.list") == ()
    assert [entry["image"] for entry in found.of("containers.run")] == ["ghcr.io/x/scanner"]


def test_missing_files_give_no_grants(tmp_path: Path) -> None:
    folder = tmp_path / "deploy"
    folder.mkdir()
    folder.chmod(0o755)
    found = loader(FakeDockerEngine(), tmp_path).load(caller(str(folder)))
    assert not found.flags and not found.entries


@pytest.mark.parametrize("text", [
    "unknown.method: {}\n",
    "containers.list: []\n",                                # a flag takes {}
    "containers.watch: {}\n",                               # entries take a list
    "containers.watch:\n  - {container: app, extra: x}\n",  # the entry check of the method
    "containers.watch:\n  - app\n",                         # an entry is a mapping
    "- not a mapping\n",
    "containers.list: {\n",                                 # not YAML
    "1: {}\n",
])
def test_invalid_file_is_refused(tmp_path: Path, text: str) -> None:
    folder = tmp_path / "deploy"
    write_grants(folder, NAME, text)
    with pytest.raises(NotGranted, match="not valid"):
        loader(FakeDockerEngine(), tmp_path).load(caller(str(folder)))


def test_large_file_is_refused(tmp_path: Path) -> None:
    folder = tmp_path / "deploy"
    write_grants(folder, NAME, BASE)
    small = GrantsLoader(NAME, GrantsLocation(str(tmp_path)), METHODS, DockerState(FakeDockerEngine()).mounts, 10)
    with pytest.raises(NotGranted, match="too large"):
        small.load(caller(str(folder)))


def test_writable_file_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / "deploy"
    write_grants(folder, NAME, BASE)
    path = folder / f"{NAME}-grants.yaml"
    monkeypatch.setattr(grants_module, "group_has_other_users", lambda gid, owner: True)
    path.chmod(0o664)                                         # writable by the group
    with pytest.raises(NotGranted, match="writable by a user other than its owner"):
        loader(FakeDockerEngine(), tmp_path).load(caller(str(folder)))
    path.chmod(0o646)                                         # writable by others
    with pytest.raises(NotGranted, match="writable by a user other than its owner"):
        loader(FakeDockerEngine(), tmp_path).load(caller(str(folder)))
    # A group without other users, e.g. the private group of the owner, cannot write as another user.
    monkeypatch.setattr(grants_module, "group_has_other_users", lambda gid, owner: False)
    path.chmod(0o664)
    loader(FakeDockerEngine(), tmp_path).load(caller(str(folder)))


def test_writable_folder_is_refused(tmp_path: Path) -> None:
    folder = tmp_path / "deploy"
    write_grants(folder, NAME, BASE)
    folder.chmod(0o757)
    with pytest.raises(NotGranted, match="writable by a user other than its owner"):
        loader(FakeDockerEngine(), tmp_path).load(caller(str(folder)))


def test_wrong_owner_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / "deploy"
    write_grants(folder, NAME, BASE)
    real = grants_module.check_folder

    def other_owner(path: str) -> os.stat_result:
        info = real(path)
        values = list(info[:10])
        values[4] = info.st_uid + 1                          # st_uid: the folder belongs to another user
        return os.stat_result(values)

    monkeypatch.setattr(grants_module, "check_folder", other_owner)
    with pytest.raises(NotGranted, match="owner other than the owner of the grants folder"):
        loader(FakeDockerEngine(), tmp_path).load(caller(str(folder)))


def test_link_is_refused(tmp_path: Path) -> None:
    folder = tmp_path / "deploy"
    write_grants(folder, NAME, BASE)
    (tmp_path / "elsewhere.yaml").write_text(BASE)
    (folder / f"{NAME}-grants.yaml").unlink()
    (folder / f"{NAME}-grants.yaml").symlink_to(tmp_path / "elsewhere.yaml")
    with pytest.raises(NotGranted):
        loader(FakeDockerEngine(), tmp_path).load(caller(str(folder)))
    (tmp_path / "linked").symlink_to(folder)
    with pytest.raises(NotGranted, match="not a folder"):
        loader(FakeDockerEngine(), tmp_path).load(caller(str(tmp_path / "linked")))


@pytest.mark.parametrize("source", ["{folder}", "{parent}", "/", "{folder}/opsd-grants.override.yaml"])
def test_writable_mount_of_folder_is_refused(tmp_path: Path, source: str) -> None:
    folder = tmp_path / "deploy"
    write_grants(folder, NAME, BASE, OVERRIDE)
    mount_source = source.format(folder=folder, parent=tmp_path)
    engine = FakeDockerEngine()
    engine.add_container(OTHER_ID, "other", {}, mounts=[{"Type": "bind", "Source": mount_source, "RW": True}])
    with pytest.raises(NotGranted, match="writable mount"):
        loader(engine, tmp_path).load(caller(str(folder)))
    engine.add_container(OTHER_ID, "other", {}, mounts=[{"Type": "bind", "Source": mount_source, "RW": False}])
    loader(engine, tmp_path).load(caller(str(folder)))       # a read-only mount is no refusal


def test_mount_of_a_sibling_is_no_refusal(tmp_path: Path) -> None:
    folder = tmp_path / "deploy"
    write_grants(folder, NAME, BASE)
    engine = FakeDockerEngine()
    engine.add_container(OTHER_ID, "other", {}, mounts=[
        {"Type": "bind", "Source": str(tmp_path / "deploy-data"), "RW": True},
        {"Type": "bind", "Source": str(folder / "data"), "RW": True}])
    loader(engine, tmp_path).load(caller(str(folder)))


def test_folder_pattern_with_the_service(tmp_path: Path) -> None:
    folder = tmp_path / "grants" / "worker"
    write_grants(folder, NAME, BASE)
    found = loader(FakeDockerEngine(), tmp_path, "{deploy_root}/grants/{service}").load(caller("/x/y", "worker"))
    assert found.allows("containers.list")


@pytest.mark.parametrize("pattern, service, deploy_folder", [
    ("{deploy_folder}", "svc", "/outside/deploy"),              # outside the deploy root
    ("{deploy_root}/{service}", "..", "/x"),                    # a service that is no name
    ("{deploy_root}/{service}", ".hidden", "/x"),
    ("{deploy_root}/{project}/../x", "svc", "/x"),              # not normalized
    ("{deploy_folder}", "svc", "/root/./x"),
])
def test_grants_folder_is_refused(tmp_path: Path, pattern: str, service: str, deploy_folder: str) -> None:
    location = GrantsLocation(str(tmp_path), pattern)
    with pytest.raises(NotGranted):
        grants_folder(location, caller(deploy_folder, service))


@pytest.mark.parametrize("pattern", ["{home}/x", "{service!r}", "{service:>10}", "/x/{0}"])
def test_unknown_pattern_field_is_an_error(pattern: str) -> None:
    with pytest.raises(ValueError):
        GrantsLocation("/srv", pattern)


@pytest.mark.parametrize("root", ["srv", "/srv/", "/srv/../x", ""])
def test_deploy_root_must_be_clean_absolute(root: str) -> None:
    with pytest.raises(ValueError):
        GrantsLocation(root)


def test_check_folder_of_the_context(tmp_path: Path) -> None:
    folder = tmp_path / "project"
    folder.mkdir()
    folder.chmod(0o755)
    engine = FakeDockerEngine()
    checked = loader(engine, tmp_path)
    assert checked.check_tree(str(folder), [str(folder / "compose.yaml")]) == os.getuid()
    engine.add_container(OTHER_ID, "other", {}, mounts=[{"Source": str(folder / "compose.yaml")}])   # unknown mode
    with pytest.raises(NotGranted, match="writable mount"):
        checked.check_tree(str(folder), [str(folder / "compose.yaml")])
