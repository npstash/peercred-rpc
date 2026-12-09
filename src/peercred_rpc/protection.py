"""Process protection: no core dump, no memory in swap."""
from __future__ import annotations

import ctypes
import os

PR_SET_DUMPABLE = 4
MCL_CURRENT = 1
MCL_FUTURE = 2


class ProtectionError(RuntimeError):
    """The process protection failed. The daemon must stop."""


def protect_process() -> None:
    """Call prctl(PR_SET_DUMPABLE, 0) and mlockall(MCL_CURRENT | MCL_FUTURE). Call it before a secret is in memory.

    mlockall needs a sufficient memory lock limit, e.g. LimitMEMLOCK= of the systemd unit.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    result: int = libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    if result != 0:
        raise ProtectionError(f"prctl(PR_SET_DUMPABLE, 0) failed: {os.strerror(ctypes.get_errno())}")
    result = libc.mlockall(MCL_CURRENT | MCL_FUTURE)
    if result != 0:
        raise ProtectionError(f"mlockall failed: {os.strerror(ctypes.get_errno())}; increase the memory lock limit")
