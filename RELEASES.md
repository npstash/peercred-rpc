# Releases

## 0.0.1 — 2026-12-10 — c88fa46348b0

### Functional changes
- The wheel `peercred-rpc` gives a server library for JSON-RPC 2.0 over a Unix socket.
- The server identifies each caller from the peer credentials and the Docker container.
- A daemon registers request methods and stream methods.
- The server checks the grants file of the caller for each request.
- The public `PathGuard` checks host paths, their parent folders and the container mounts.
- The server writes one audit line for each request.
- `protect_process()` stops core dumps and keeps the memory out of swap.
