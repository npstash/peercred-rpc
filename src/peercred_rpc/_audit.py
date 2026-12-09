"""The audit log: one line for each request.

The line is "AUDIT <JSON object>". The default sink is stdout: systemd gives stdout of a unit to journald.
The caller of `write` gives no secret, no env value and no system name in `details`.
"""
from __future__ import annotations

import json
import sys
import threading
from collections.abc import Mapping
from datetime import datetime, timezone

from peercred_rpc.interfaces import AuditSink
from peercred_rpc.values import Caller

ALLOWED = "allowed"
REFUSED = "refused"
FAILED = "failed"


class StdoutAudit(AuditSink):
    def write(self, line: str) -> None:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


def caller_record(caller: Caller) -> dict[str, object]:
    return {"deploy_folder": caller.deploy_folder, "service": caller.service, "project": caller.project,
            "container_id": caller.container_id, "image_id": caller.image_id}


class AuditLog:
    def __init__(self, daemon: str, sink: AuditSink) -> None:
        self._daemon = daemon
        self._sink = sink
        self._lock = threading.Lock()

    def write(self, op: str, caller: Caller | None, result: str, details: Mapping[str, object] | None = None) -> None:
        record: dict[str, object] = {
            "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "daemon": self._daemon,
            "op": op,
            "caller": caller_record(caller) if caller is not None else None,
            "details": dict(details or {}),
            "result": result,
        }
        line = "AUDIT " + json.dumps(record, separators=(",", ":"), ensure_ascii=True, default=str)
        with self._lock:
            self._sink.write(line)
