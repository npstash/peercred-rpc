# peercred-rpc

A server library for JSON-RPC 2.0 over a Unix socket. The server identifies each caller from the peer
credentials of the socket and checks the grants of the caller.

- Socket server: one JSON object on each line.
- Peer identification: peer credentials, then the Docker container and its compose project.
- Grants loader, audit log, process protection.

The design is in [ADR-20261209-credential_store_and_split](https://github.com/npstash/maya-auth/blob/main/adr/ADR-20261209-credential_store_and_split.md).

## Install and test

```sh
./run.sh test        # makes .venv/, installs the dependencies, runs pytest, mypy and the lint
```

The tests write only into `.local_assets/`. The wheel is `peercred-rpc`. The package is `peercred_rpc`.

## Public API

Import each name from `peercred_rpc`. The other modules are internal.

| Name | Role |
| --- | --- |
| `ServerConfig`, `GrantsLocation`, `Limits` | The configuration of the server. |
| `rpc_server(config, methods)` | The preset: the server of a daemon in production. |
| `ServerBuilder` | Makes a server. `with_test_caller()` replaces the peer identification in the tests of a daemon. |
| `RpcServer` | `serve_forever()` and `shutdown()`. |
| `RequestMethod[P]` | A method with one response. |
| `StreamMethod[P]` | A method that sends notifications, then a response or no response. |
| `Params` | Reads and checks the named parameters of a request. |
| `CallContext` | The caller, its grants, the path guard, and the details of the audit line. |
| `PathGuard`, `PathKind`, `PathFacts` | Checks a host path. See [Path guard](#path-guard). |
| `HostPathGuard`, `docker_path_guard()` | The implementation of `PathGuard`, and its preset. |
| `is_clean_absolute(path)` | True for an absolute normalized path. Use it to check a path parameter. |
| `ContainerMount` | A mount of a container. |
| `Stream` | Sends the notifications of a stream method. |
| `Caller`, `Grants`, `GrantEntry`, `GrantForm` | The values that a method gets. |
| `NotGranted`, `Failed`, `InvalidParams` | The errors that a method raises. |
| `InvalidGrant` | The error of a grant entry check. |
| `ClientClosed` | `Stream` raises it when the client closed the connection. |
| `AuditSink` | The destination of the audit lines. The default is stdout. |
| `protect_process()`, `ProtectionError` | Process protection. |
| `NO_RESPONSE` | The result of a stream method without a final response. |

### Example

A daemon with one request method and one stream method:

```python
from dataclasses import dataclass

from peercred_rpc import (NO_RESPONSE, CallContext, ClientClosed, GrantEntry, GrantForm, GrantsLocation,
                          InvalidGrant, JsonValue, NoResponse, NotGranted, Params, RequestMethod, ServerConfig,
                          Stream, StreamMethod, protect_process, rpc_server)


@dataclass(frozen=True)
class NoteParams:
    book: str
    note: str


class GetNote(RequestMethod[NoteParams]):
    def parse(self, params: Params) -> NoteParams:
        return NoteParams(params.text("book", pattern=r"[a-z0-9-]+"), params.text("note", max_length=256))

    def check_grant(self, entry: GrantEntry) -> None:
        if set(entry) != {"book"}:
            raise InvalidGrant("an entry has exactly the field book")

    def call(self, params: NoteParams, context: CallContext) -> JsonValue:
        context.audit(book=params.book)
        if not any(entry["book"] == params.book for entry in context.grants.of("notes.get")):
            raise NotGranted("no grant entry gives the book")
        return {"text": "example text"}


class FollowLog(StreamMethod[None]):
    grant_form = GrantForm.FLAG

    def parse(self, params: Params) -> None:
        return None

    def call(self, params: None, context: CallContext, stream: Stream) -> JsonValue | NoResponse:
        if not context.grants.allows("log.follow"):
            raise NotGranted("log.follow is not granted")
        context.audit_now()
        try:
            while not stream.wait_closed(1.0):
                stream.send("event", b'{"tick": 1}')
        except ClientClosed:
            pass
        return NO_RESPONSE


protect_process()
config = ServerConfig("exampled", GrantsLocation("/srv/deploy"))
rpc_server(config, {"notes.get": GetNote(), "log.follow": FollowLog()}).serve_forever()
```

The grants file `exampled-grants.yaml` in the compose working directory of a caller, e.g. `/srv/deploy/app`:

```yaml
notes.get:
  - {book: example-book}
log.follow: {}
```

### Tests of a daemon

Use the builder with a test caller. The server then needs no Docker Engine and no peer credentials. The
server still reads and checks the grants files and the paths.

Give the containers of the test host with `mounts`. A test can then make sure that the server refuses a
writable mount. A path check with `fresh=True` uses the same mounts.

```python
server = (ServerBuilder(ServerConfig("exampled", GrantsLocation(str(tmp_path)), socket_path="exampled.sock"))
          .method("notes.get", GetNote())
          .with_test_caller(Caller("c" * 64, "sha256:1", str(tmp_path / "svc"), "svc", "proj", 1000, 1000),
                            mounts=[ContainerMount("d" * 64, str(tmp_path / "svc"), writable=True)])
          .build())
```

The caller `None` refuses each connection.

## Path guard

A daemon checks each host path that it reads, runs or gives to a container. Use `context.paths` in a method.
It uses the same mount list as the grants check. Outside a request, use `docker_path_guard()`.

```python
facts = context.paths.check("/srv/deploy/app", kind=PathKind.FOLDER, owner=1000, parents=True)
context.paths.check("/srv/deploy/app/deploy.sh", kind=PathKind.FILE, owner=facts.owner)
context.paths.check("/srv/data/out", owner=1000, missing_ok=True)
```

`check(path, *, kind, owner, missing_ok, parents, fresh)` raises `NotGranted` in these cases:

- `path` is not an absolute normalized path;
- the path is a symbolic link, or it does not have the file type `kind`;
- `owner` is given, and the path has another owner;
- a user other than the owner can write the path: write for others, or for a group with other users;
- a container has a writable mount of `path` or of a parent of it, also through a resolved link.

The mount check includes stopped containers. A mount with an unknown mode counts as writable. A failure of the
mount list is a refusal.

The guard of `context.paths` keeps the mount list in a cache. A Docker event clears the cache. Thus a container
that started a moment ago can be missing from the cache until its event arrives. With `fresh=True`, the guard
reads the mounts from the Docker Engine for this check. Use it just before a container starts with a mount of
the path. The guard of `docker_path_guard()` has no cache: each check is fresh.

A path is absolute and normalized if it starts with `/` and has no `.` or `..` parts, no double slash, no slash at
the end and no NUL. `is_clean_absolute(path)` gives this check.

With `missing_ok=True`, a missing path is not a refusal. The guard then checks the deepest existing parent as a
folder, with the same `owner`. The mount check always uses the given path. `PathFacts` gives `exists`,
`checked` (the path that the guard examined) and `owner`.

With `parents=True`, the guard also checks each parent folder of the checked path up to `/`. It refuses a parent
in these cases:

- the parent is a symbolic link;
- a user other than its owner can write the parent: write for others, or for a group with other users;
- the owner of the parent is not root, and not `owner` if `owner` is given.

The refusal detail names the parent. The default is `parents=False`. The grants loader does not check the parents.

Use cases:

| Path | Check |
| --- | --- |
| A deploy folder whose script runs as root | The folder with `PathKind.FOLDER`, the expected owner and `parents=True`, then the script with `PathKind.FILE`. |
| A compose file | `PathKind.FILE` and the owner of the project folder. |
| The mount source of a container to run | `PathKind.FILE_OR_FOLDER` and `fresh=True`. Add `missing_ok=True` if the source can be missing. |

Without `parents=True`, another user can replace a folder through a writable parent. The owner check then
detects the replaced folder only at the time of the check.

## Configuration

`ServerConfig`:

| Field | Default | Meaning |
| --- | --- | --- |
| `name` | required | The daemon name in the audit lines and in the names of the grants files. |
| `grants` | required | A `GrantsLocation`. |
| `socket_path` | `None` | `None` takes the socket of systemd socket activation (`LISTEN_FDS=1`). A path binds a new socket. |
| `limits` | `Limits()` | The limits. |
| `refused_labels` | empty | The server refuses a caller container with one of these labels. |
| `audit` | `None` | An `AuditSink`. `None` writes to stdout. |
| `docker_url` | `unix:///run/docker.sock` | The Docker Engine API. |
| `docker_timeout_s` | `60` | The timeout of a Docker Engine API call. |
| `events_retry_s` | `5.0` | The wait before the Docker events stream opens again. |

`GrantsLocation`:

| Field | Default | Meaning |
| --- | --- | --- |
| `deploy_root` | required | The grants folder must be in this folder. |
| `folder` | `{deploy_folder}` | The pattern of the grants folder. |

The pattern has these fields:

- `{deploy_root}`: the deploy root of the configuration;
- `{deploy_folder}`: the label `com.docker.compose.project.working_dir` of the caller;
- `{project}`: the label `com.docker.compose.project`;
- `{service}`: the label `com.docker.compose.service`.

The grants folder holds `<name>-grants.yaml` and `<name>-grants.override.yaml`. Each file is a mapping. A key is a
method name. The value of a method with `GrantForm.FLAG` is `{}`. The value of a method with
`GrantForm.ENTRIES` is a list of entries. Each entry is a mapping. The method checks its entries in
`check_grant()`. The daemon interprets the entries.

`Limits`:

| Field | Default | Meaning |
| --- | --- | --- |
| `request_size_max` | `65536` | Bytes: the largest request line. |
| `connections_max` | `64` | Connections at the same time. The server closes more connections at once. |
| `caller_connections_max` | `16` | Connections of one caller container at the same time. The server refuses more. |
| `idle_timeout_s` | `60.0` | A connection must send each complete request line in this time. |
| `grants_file_size_max` | `1048576` | Bytes: the largest grants file. |

## Protocol

- Each request, response and notification is one JSON object in UTF-8 on one line.
- A client sends requests one after the other on one connection. Batches are not supported.
- Parameters are by name. Parameters by position get `-32602`.
- A request without `id` is a notification. The server does not do it and sends no response.
- A stream method sends the notification `stream.data` with `stream` and `data` (base64). Then it sends the
  response, or no response. The connection closes after a stream method.

| Code | Message | Cause |
| --- | --- | --- |
| `-32700` | `parse error` | The line is not JSON. The connection closes. |
| `-32600` | `invalid request` | The object is not a valid request. A line that is too long also closes the connection. |
| `-32601` | `method not found` | The method is unknown. |
| `-32602` | `invalid params` | A parameter is missing, unknown or has a wrong type or value. |
| `-32001` | `not granted` | Each refusal. The connection closes if the caller is not identified. |
| `-32002` | `failed` | The daemon cannot do a granted request, or a method has a fault. |

## Security behaviour

Peer identification, for each connection:

1. Get the PID, the UID, the GID and a pidfd of the peer from the kernel. Refuse UID 0 and GID 0.
2. Read `/proc/<pid>/cgroup`. It must be exactly `0::/system.slice/docker-<64 hex>.scope`.
3. Check the pidfd again. Refuse a peer process that stopped.
4. Inspect the container. Refuse a container in these cases:
   - it does not run, or its root filesystem is writable;
   - it runs as root, or it adds the group `0` or `root`;
   - it has neither `no-new-privileges` nor `CapDrop` `ALL`;
   - it has a label of `refused_labels`;
   - it has no compose labels, or its deploy folder is not an absolute normalized path.
5. Keep the container facts in a cache until the container stops. Use the cache only while the Docker events
   stream is open.

Grants, for each request:

1. Refuse a grants folder that is outside the deploy root, a link, or writable by a user other than its owner.
2. Refuse a grants file that is a link, not a regular file, too large or not valid.
3. Refuse a grants file with an owner other than the owner of the folder, or writable by another user.
4. Refuse the request if a container has a writable mount of a grants file, of the folder or of a parent of it.
   The grants loader uses the path guard for steps 1 to 4.
5. Read the files again for each request. A changed file takes effect at the next request.

Other behaviour:

- Each refusal gives the same error, `-32001`, without detail. Only the audit line has the reason.
- The server writes one audit line for each request: `AUDIT <JSON object>` with `time`, `daemon`, `op`,
  `caller`, `details` and `result` (`allowed`, `refused` or `failed`).
- A method writes no secret, no env value and no system name into the audit details.
- One caller container cannot take all connections: see `caller_connections_max`.
- `protect_process()` stops core dumps and keeps the memory out of swap. Call it before a secret is in memory.
  It needs a sufficient memory lock limit, e.g. `LimitMEMLOCK=` of the systemd unit.
