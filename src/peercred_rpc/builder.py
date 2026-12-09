"""The construction of a server: a builder and a preset."""
from __future__ import annotations

import socket
from collections.abc import Mapping, Sequence

from peercred_rpc._audit import AuditLog, StdoutAudit
from peercred_rpc._docker import SdkDockerEngine
from peercred_rpc._grants import GrantsLoader
from peercred_rpc._host import DockerHost, FixedHost, Host
from peercred_rpc._peer import LinuxPeerSource
from peercred_rpc._server import SocketServer, bound_listener, systemd_listener
from peercred_rpc.config import ServerConfig
from peercred_rpc.interfaces import RpcServer
from peercred_rpc.methods import Method
from peercred_rpc.paths import HostPathGuard
from peercred_rpc.values import Caller, ContainerMount

RESERVED_PREFIX = "rpc."


class ServerBuilder:
    """Make a server from a configuration and the methods of a daemon.

    By default the server identifies each caller from the peer credentials and the Docker Engine.
    with_test_caller() replaces this for the tests of a daemon.
    """

    def __init__(self, config: ServerConfig) -> None:
        self._config = config
        self._methods: dict[str, Method] = {}
        self._test_host: Host | None = None

    def method(self, name: str, handler: Method) -> ServerBuilder:
        """Add the method `name`. Its grants in a grants file have the same name."""
        if not name or name.startswith(RESERVED_PREFIX):
            raise ValueError(f"the method name {name!r} is not valid")
        if name in self._methods:
            raise ValueError(f"the method {name!r} is already added")
        self._methods[name] = handler
        return self

    def methods(self, handlers: Mapping[str, Method]) -> ServerBuilder:
        """Add each method of `handlers`."""
        for name, handler in handlers.items():
            self.method(name, handler)
        return self

    def with_test_caller(self, caller: Caller | None, mounts: Sequence[ContainerMount] = ()) -> ServerBuilder:
        """For tests: each connection has the caller `caller`, and the containers of the host have `mounts`.

        The caller None refuses each connection. The grants files and the paths are checked as usual. A path check
        with `fresh` uses the same `mounts`.
        """
        self._test_host = FixedHost(caller, mounts)
        return self

    def build(self) -> RpcServer:
        """The server. It takes or binds its socket now."""
        if not self._methods:
            raise ValueError("the server has no methods")
        config = self._config
        host = self._test_host or DockerHost(LinuxPeerSource(), SdkDockerEngine(config.docker_url,
                                                                                 config.docker_timeout_s),
                                             config.refused_labels, config.events_retry_s)
        listener = bound_listener(config.socket_path) if config.socket_path is not None else systemd_listener()
        return assemble(config, self._methods, host, listener)


def assemble(config: ServerConfig, methods: Mapping[str, Method], host: Host, listener: socket.socket) -> RpcServer:
    """The server from its parts."""
    audit = AuditLog(config.name, config.audit or StdoutAudit())
    paths = HostPathGuard(host.mounts, host.fresh_mounts)
    loader = GrantsLoader(config.name, config.grants, methods, paths, config.limits.grants_file_size_max)
    return SocketServer(listener, host, methods, loader, paths, audit, config.limits)


def rpc_server(config: ServerConfig, methods: Mapping[str, Method]) -> RpcServer:
    """The server of a daemon in production: peer credentials, Docker Engine, the socket of the configuration."""
    return ServerBuilder(config).methods(methods).build()
