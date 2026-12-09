# peercred-rpc

A server library for JSON-RPC 2.0 over a Unix socket. The server identifies each caller from the peer
credentials of the socket and checks the grants of the caller.

- Socket server: one JSON object on each line.
- Peer identification: peer credentials, then the container and its compose project.
- Grants loader, audit log, process protection.

The design is in [ADR-20261209-credential_store_and_split](https://github.com/npstash/maya-auth/blob/main/adr/ADR-20261209-credential_store_and_split.md).
