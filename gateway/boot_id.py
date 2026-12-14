"""Identity of the gateway life that spawned a kanban worker run.

A run row stamps the boot id of the gateway process that spawned it. A worker that
disappears while *that* boot id no longer matches the live gateway did not fail --
the supervisor it belonged to was replaced (ordered restart, ``hermes gateway
restart``, an OS shutdown, a crash-relaunch). The dispatcher books such a run as
``interrupted`` and does not spend the card's retry budget.

The id is derived from the lifecycle sentinel (``state/gateway.lifecycle.json``),
which every gateway already claims at boot with its pid and process birth time, so
there is no new file to keep in sync:

    gw:<pid>:<birth-ms>

A respawn gets a new pid; an OS reboot gets a new pid *and* a new birth time; a PID
reuse is rejected by comparing the recorded birth time with the live process. An
empty id means "no gateway owns this board right now" (a bare ``hermes kanban
dispatch`` tick, or a sentinel that could not be written) -- callers must treat that
as "cannot attribute", never as a mismatch.

Note the sentinel is per HERMES_HOME, and ``mark_exited`` rewrites it in place; that
is why a live owner is checked by pid+birth rather than by ``phase`` alone when this
process is not the owner.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Optional

from hermes_constants import get_hermes_home, get_process_hermes_home

_SENTINEL_RELATIVE = ("state", "gateway.lifecycle.json")

# Birth time of THIS process, resolved once. ``create_time`` is absolute, so caching it
# cannot make the id drift; the import-time fallback only covers a host where psutil
# cannot report the birth time at all.
_this_process_identity: Optional[tuple[int, float]] = None


def _process_home(home: Optional[Path] = None) -> Path:
    """HERMES_HOME for process-level identity files (an explicit home wins)."""
    if home is not None:
        return Path(home)
    return get_process_hermes_home() if os.environ.get("HERMES_HOME", "").strip() else get_hermes_home()


def lifecycle_sentinel_path(home: Optional[Path] = None) -> Path:
    return _process_home(home).joinpath(*_SENTINEL_RELATIVE)


def boot_id_for(pid: Any, create_time: Any = None, start_time: Any = None) -> str:
    """``gw:<pid>:<ms>`` for one process incarnation; birth time when known.

    Milliseconds, not seconds: two lives of the same pid inside one second (a fast
    ``os.execv`` relaunch) must not share an id.
    """
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return ""
    for stamp in (create_time, start_time):
        try:
            if stamp is not None:
                return f"gw:{pid_int}:{int(float(stamp) * 1000)}"
        except (TypeError, ValueError):
            continue
    return f"gw:{pid_int}:0"


def _this_process_id() -> str:
    global _this_process_identity
    if _this_process_identity is None:
        from hermes_cli.process_identity import _process_create_time

        birth = _process_create_time(os.getpid())
        _this_process_identity = (os.getpid(), birth if birth is not None else time.time())
    return boot_id_for(*_this_process_identity)


def current_process_boot_id() -> str:
    """Boot id of THIS process, whether or not it owns the lifecycle sentinel.

    ``current_boot_id()`` answers "who owns this home", which is the owner's id when another
    process holds the sentinel -- right for a reader, wrong for a record ABOUT this life (a
    duplicate-start refusal, say). This is this life's own id.
    """
    try:
        return _this_process_id()
    except Exception:
        return ""


def _read_sentinel(home: Optional[Path]) -> Optional[dict[str, Any]]:
    try:
        raw = lifecycle_sentinel_path(home).read_text(encoding="utf-8-sig")
        data = json.loads(raw)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _live_owner(pid: Any, create_time: Any) -> bool:
    """True when *pid* is alive AND still the incarnation the sentinel recorded."""
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return False
    if pid_int <= 0:
        return False
    from gateway.status import _pid_exists

    if not _pid_exists(pid_int):
        return False
    if type(create_time) not in (int, float):
        return True  # legacy sentinel: pid equality is all the evidence there is
    from hermes_cli.process_identity import _process_create_time

    actual = _process_create_time(pid_int)
    return actual is None or abs(actual - float(create_time)) <= 2.0


def current_boot_id(home: Optional[Path] = None) -> str:
    """The live gateway's boot id, or ``""`` when no gateway owns *home*.

    Reads the lifecycle sentinel and, when it names another process, verifies that
    process is still the same incarnation. Never raises.
    """
    try:
        sentinel = _read_sentinel(home)
    except Exception:
        return ""
    if not sentinel:
        return ""
    pid = sentinel.get("pid")
    try:
        own = pid is not None and int(pid) == os.getpid()
    except (TypeError, ValueError):
        own = False
    if own:
        return _this_process_id()
    if sentinel.get("phase") != "running":
        return ""
    if not _live_owner(pid, sentinel.get("create_time")):
        return ""
    return boot_id_for(pid, sentinel.get("create_time"), sentinel.get("start_time"))
