"""``logs/gateway-exit.log`` -- one JSON record per gateway end, and who asked for it.

Why this file exists: the gateway can end in several ways, and until now only the
graceful ones left anything behind. ``gateway-exit-diag.log`` is a forensic stream
with ad-hoc ``tag`` records; ``state/gateway.lifecycle.json`` answers "was the last
life clean?" but not "when, with what code, after how long, and on whose order".
This is the one flat, append-only record an operator (or the next boot) can read.

Every line is a JSON object with at least::

    ts, pid, start_time, exit_code, uptime_s, reason

plus, when known: ``requester`` (actor who ordered the stop), ``command`` (the
command as run), ``signal`` (signal / console event), ``boot_id``, ``event``
(``exit`` or ``intent``), ``observed_by`` (``process``, ``console_ctrl_handler``,
``shutdown_watchdog``, ``next_boot``).

WHAT THIS FILE CANNOT RECORD, stated rather than assumed:

* ``taskkill /F``, ``SIGKILL``, an OOM kill, power loss, and a VM death run no
  user-space code in the dying process at all. A native crash (segfault) reaches
  :func:`faulthandler` only on the fault paths Python installs -- its stack dump
  goes to ``logs/gateway-fatal.log``.
* For every one of those, the record is written by the **next boot** from the
  lifecycle sentinel, with ``observed_by=next_boot``, ``exit_code=null`` and
  ``signal=unobserved``. It names the prior pid, its last heartbeat and its boot
  id, so a restart is never anonymous -- but it cannot name a cause the process
  was never alive to see.
* A stopped machine may never boot this home again; then the last line is simply
  absent and the sentinel still reads ``phase=running``. Absence is the signal.

The Windows console/session-end handler (:mod:`gateway.console_ctrl`) journals
``reason=os_shutdown`` (and ``console_close`` / ``console_logoff``) *before* it
drains, inside the OS budget; see that module for the deadline.

Best-effort by contract: forensics must never take the gateway down.
"""

from __future__ import annotations

import atexit
import json
import logging
import os
import threading
import time
import uuid
from datetime import datetime, UTC
from pathlib import Path
from typing import Any, Optional

from hermes_constants import get_hermes_home, get_process_hermes_home, mkdir_under_hermes_home

logger = logging.getLogger(__name__)

EXIT_LOG_NAME = "gateway-exit.log"
FATAL_LOG_NAME = "gateway-fatal.log"

# Wall-clock at import. ``start_time`` in the records is this epoch, so ``uptime_s`` is
# "how long this process lived", not "how long the event loop ran".
PROCESS_START = time.time()

_HEADER = (
    "# gateway-exit.log -- one JSON object per line; the first lines are this header.\n"
    "# Required fields: ts pid start_time exit_code uptime_s reason\n"
    "# Optional fields: requester command signal boot_id event observed_by detail nonce intent_nonce\n"
    "# requester is the process IMAGE that asked (e.g. python.exe), NOT a principal name: the full\n"
    "#   command line the stop was issued with is in command. A requester-written line also carries\n"
    "#   requester_claimed (what that process says it is), requester_observed (an independent\n"
    "#   reading, where the path offers one) and requester_verdict (agree | unattributed).\n"
    "# event=intent: the stop was requested (written before draining); its nonce names the request.\n"
    "# event=exit: how this life ended -- by the process, by the NEXT boot, or by the requester.\n"
    "# reason=refused_duplicate: a second gateway asked for a home that already has one and exited 0\n"
    "#   without serving (detail.why says which gate refused it). NOT a failed exit -- a query that\n"
    "#   counts failed lives must exclude this reason explicitly.\n"
    "# observed_by: mark_exited (the shutdown funnel), atexit, shutdown_watchdog, next_boot,\n"
    "#   requester (the CLI that ordered the stop and outlived the grace).\n"
    "# Caught in-process: graceful shutdown, ordered restart, signals, Windows console /\n"
    "# session-end events, the shutdown watchdog, and interpreter exit (atexit).\n"
    "# NOT caught in-process: taskkill /F, SIGKILL, OOM kill, power loss, VM death.\n"
    "# Those appear at the next boot as reason=unclean_prior_life, exit_code=null,\n"
    "# signal=unobserved -- EXCEPT when the process that killed it wrote the requester line\n"
    "# (observed_by=requester, reason=grace_expired): that line names the cause, and the\n"
    "# next boot then adds none. A faulthandler stack dump, if one ran, is in gateway-fatal.log.\n"
    "# An intent with NO matching exit line is an ANOMALY, not a clean stop: someone asked this\n"
    "# life to stop and it never recorded its end. Read it with classify_life(); the next boot\n"
    "# books such a life as reason=unclean_after_request, citing the intent in detail.cited_intent.\n"
    "# Absence of a line where one is expected means the machine never booted this home again.\n"
)

_lock = threading.Lock()
_exit_written = False
_intent_written: set[tuple[Any, Any, Any]] = set()
_fault_handle: Optional[Any] = None
_atexit_installed = False
_request: dict[str, Any] = {"reason": None, "actor": None, "command": None, "signal": None, "nonce": None}


def _home(home: Optional[Path] = None) -> Path:
    if home is not None:
        return Path(home)
    return get_process_hermes_home() if os.environ.get("HERMES_HOME", "").strip() else get_hermes_home()


def exit_log_path(home: Optional[Path] = None) -> Path:
    return _home(home) / "logs" / EXIT_LOG_NAME


def fatal_log_path(home: Optional[Path] = None) -> Path:
    return _home(home) / "logs" / FATAL_LOG_NAME


def _boot_id(home: Optional[Path]) -> str:
    try:
        from gateway.boot_id import current_boot_id

        return current_boot_id(home)
    except Exception:
        return ""


def _uptime() -> float:
    return round(max(0.0, time.time() - PROCESS_START), 3)


def _append(record: dict[str, Any], home: Optional[Path]) -> None:
    path = exit_log_path(home)
    mkdir_under_hermes_home(path.parent)
    with _lock:
        empty = not path.exists() or path.stat().st_size == 0
        with path.open("a", encoding="utf-8", newline="\n") as fh:
            if empty:
                fh.write(_HEADER)
            fh.write(json.dumps(record, default=str) + "\n")
            fh.flush()
            os.fsync(fh.fileno())


def _int_epoch(value: Any) -> Optional[float]:
    """Epoch seconds from an ISO timestamp or a number; ``None`` when unreadable."""
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value).timestamp()
    except (TypeError, ValueError):
        return None


def _record(
    *, reason: str, exit_code: Optional[int], event: str, observed_by: str,
    requester: Optional[str], command: Optional[str], signal: Optional[str],
    home: Optional[Path], detail: Optional[dict] = None,
    start_time: Optional[float] = None, uptime_s: Optional[float] = None,
) -> dict[str, Any]:
    started = PROCESS_START if start_time is None else float(start_time)
    out: dict[str, Any] = {
        "ts": datetime.now(UTC).isoformat(),
        "pid": os.getpid(),
        "start_time": round(started, 3),
        "exit_code": exit_code,
        "uptime_s": _uptime() if uptime_s is None else round(max(0.0, uptime_s), 3),
        "reason": reason,
        "requester": requester,
        "command": command,
        "signal": signal,
        "boot_id": _boot_id(home),
        "event": event,
        "observed_by": observed_by,
    }
    if detail:
        out["detail"] = detail
    return out


def note_planned_stop(marker: Optional[dict[str, Any]], *, signal: Optional[str] = None,
                      home: Optional[Path] = None) -> Optional[dict[str, Any]]:
    """Name the CLI that wrote the planned-stop marker (``stopper_pid``), from its own process.

    ``actor``/``command`` come from the live stopper process (image + command line); when
    that process has already exited the line says ``unattributed`` rather than guessing.
    A marker whose command names ``restart`` is booked as ``planned_restart``, anything
    else as ``planned_stop`` -- the marker itself is written by both verbs.
    """
    pid = (marker or {}).get("stopper_pid")
    actor, command = describe_process(pid)
    verb = "planned_restart" if "restart" in command.lower() else "planned_stop"
    return note_shutdown_request(actor, command, signal=signal, reason=verb, home=home)


def describe_process(pid: Any) -> tuple[str, str]:
    """``(actor, command)`` for a live pid: image name and command line, never invented.

    ``("unattributed", "<pid N not running>")`` when the process is gone, because a stop
    whose author cannot be named must read as unattributed, not as a confidently wrong PID.
    """
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return "unattributed", "unrecorded"
    if pid_int <= 0:
        return "unattributed", "unrecorded"
    actor = ""
    try:
        import psutil

        actor = psutil.Process(pid_int).name()
    except Exception:
        actor = ""
    command = ""
    try:
        from gateway.status import _read_process_cmdline

        command = str(_read_process_cmdline(pid_int) or "").strip()
    except Exception:
        command = ""
    if not command:
        return (actor or "unattributed"), f"<pid {pid_int} cmdline unreadable>"
    if len(command) > 300:
        command = command[:299] + "…"
    if not actor:
        first = command.split()[0]
        actor = first.replace("\\", "/").rsplit("/", 1)[-1] or "unattributed"
    return actor, command


def current_request() -> dict[str, Any]:
    """``{reason, actor, command, signal}`` as recorded by :func:`note_shutdown_request`."""
    with _lock:
        return dict(_request)


def exit_reason(default: str = "graceful_shutdown") -> str:
    """The reason a shutdown was requested, else *default*."""
    return str(current_request().get("reason") or default)


def note_shutdown_request(
    actor: Optional[str], command: Optional[str], *, signal: Optional[str] = None,
    reason: Optional[str] = None, home: Optional[Path] = None,
) -> Optional[dict[str, Any]]:
    """Name the requester, log it, and journal an ``intent`` line before draining.

    Called on the command-driven paths (planned-stop marker consumed for
    ``hermes gateway restart``/``stop``, SIGTERM/SIGINT, SIGUSR1, ``/restart``, the
    updater's pause, Windows session end). ``actor`` is the process image or channel
    that asked; ``command`` is the command/signal as seen, never an invented one.
    Repeated calls with the same triple do not duplicate the line.
    """
    actor = str(actor).strip() if actor else "unattributed"
    command = str(command).strip() if command else "unrecorded"
    # "UNKNOWN" is the snapshot's placeholder for "no signal was involved", which is the truth for a
    # planned stop: the CLI asked, nothing was signalled. Storing the placeholder makes a reader chase
    # a signal that never existed, so it normalises to null at the one place that writes the field.
    if signal is not None and str(signal).strip().upper() in ("", "UNKNOWN", "NONE"):
        signal = None
    if reason:
        with _lock:
            _request.update({"reason": reason, "actor": actor, "command": command, "signal": signal})
    else:
        with _lock:
            _request.update({"actor": actor, "command": command, "signal": signal})
            reason = str(_request.get("reason") or "shutdown_requested")
    logger.warning("shutdown requested by %s (%s)", actor, command)
    key = (actor, command, reason)
    with _lock:
        if key in _intent_written:
            return None
        _intent_written.add(key)
        # The request's own id. It is what lets the exit line -- written by this process, by the
        # next boot, or by the CLI that ran out of grace -- prove it belongs to THIS request
        # rather than to another stop of the same pid.
        nonce = uuid.uuid4().hex[:16]
        _request["nonce"] = nonce
    try:
        record = _record(
            reason=reason, exit_code=None, event="intent", observed_by="process",
            requester=actor, command=command, signal=signal, home=home,
            detail={"uptime_at_request_s": _uptime()},
        )
        record["nonce"] = nonce
        _append(record, home)
        return record
    except OSError:
        logger.debug("Failed to append shutdown-request record", exc_info=True)
        return None


def record_exit(
    exit_code: Optional[int], reason: str, *, requester: Optional[str] = None,
    command: Optional[str] = None, signal: Optional[str] = None,
    event: str = "exit", observed_by: str = "process", home: Optional[Path] = None,
    detail: Optional[dict] = None, boot_id: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """Append the end-of-life record; the first ``event="exit"`` per process wins.

    ``requester``/``command``/``signal`` default to whatever
    :func:`note_shutdown_request` recorded, so the exit line and the intent line
    agree. ``boot_id`` overrides the life id read from the sentinel, for a record
    written by a process that does NOT own it (a refused duplicate start: the
    sentinel names the instance that is serving, not this one). Never raises.
    """
    global _exit_written
    request = current_request()
    with _lock:
        if event == "exit" and _exit_written:
            return None
    try:
        record = _record(
            reason=reason, exit_code=None if exit_code is None else int(exit_code),
            event=event, observed_by=observed_by,
            requester=requester if requester is not None else request.get("actor"),
            command=command if command is not None else request.get("command"),
            signal=signal if signal is not None else request.get("signal"),
            home=home, detail=detail,
        )
        if event == "exit":
            nonce = request.get("nonce")
            if nonce:
                record["intent_nonce"] = nonce
        if boot_id:
            record["boot_id"] = boot_id
        _append(record, home)
    except Exception:
        logger.debug("Failed to append gateway exit record", exc_info=True)
        return None
    if event == "exit":
        with _lock:
            _exit_written = True
    return record


def read_exit_records(home: Optional[Path] = None, *, tail_bytes: int = 512 * 1024) -> list[dict[str, Any]]:
    """Every complete JSON record in the ledger, parsed; a torn last line is skipped, never raised."""
    path = exit_log_path(home)
    try:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - tail_bytes))
            data = fh.read()
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for raw in data.decode("utf-8", "replace").splitlines():
        if not raw.strip() or raw.startswith("#"):
            continue
        try:
            payload = json.loads(raw)
        except ValueError:
            continue
        if isinstance(payload, dict):
            out.append(payload)
    return out


# Same-life start-time tolerance. ``start_time`` has three producers -- the process's own import
# clock, the lifecycle sentinel's claim clock and psutil's birth time -- and on a slow import the
# first two differ by seconds (measured: 10.6 s between a life's birth and its sentinel claim).
# ``boot_id`` (``gw:<pid>:<birth-ms>``) settles identity exactly; the clock only separates lives.
_LIFE_START_TOLERANCE_S = 0.5


def _matches_life(rec: dict[str, Any], pid: int, starts: list[float],
                  boot_id: Optional[str] = None) -> bool:
    """True when *rec* describes the life ``(pid, boot_id, starts)`` -- never a recycled pid.

    Two keys, because the writers measure ``start_time`` from different instants: a requester line
    carries the target's *birth* (psutil create_time), a next-boot line the *claim* time the
    sentinel recorded. ``boot_id`` is exact and needs no clock: the requester reads it from the
    sentinel, the next boot has it as ``detail.prior_boot_id`` or ``boot_id``. When no key can be
    established the conservative answer is "the same life": the duplicate-per-life line is what
    produced the phantom-death counts, so never risk one to gain a line.
    """
    try:
        rec_pid = int(rec.get("pid") or 0)
    except (TypeError, ValueError):
        return False
    if rec_pid != pid:
        return False
    raw_detail = rec.get("detail")
    detail = raw_detail if isinstance(raw_detail, dict) else {}
    if boot_id and boot_id in (rec.get("boot_id"), detail.get("prior_boot_id")):
        return True
    other = rec.get("start_time")
    if not starts or not isinstance(other, (int, float)):
        return True  # indistinguishable lives: assume the line already exists
    return any(abs(float(other) - start) <= _LIFE_START_TOLERANCE_S for start in starts)


def _start_candidates(start_epoch: Optional[float],
                      extra: Optional[list[Any]] = None) -> list[float]:
    """Epoch-second readings to compare against, from an epoch value and/or raw start readings."""
    out: list[float] = []
    for value in [start_epoch] + list(extra or []):
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            epoch = _epoch_seconds(value)
        else:
            epoch = _int_epoch(value)
        if epoch is not None and epoch > 0 and epoch not in out:
            out.append(epoch)
    return out


def find_exit_record(pid: Any, start_epoch: Optional[float] = None,
                     home: Optional[Path] = None, boot_id: Optional[str] = None, *,
                     start_candidates: Optional[list[Any]] = None) -> Optional[dict[str, Any]]:
    """The newest ``event=exit`` line for this life, or ``None`` (newest line supersedes)."""
    try:
        wanted = int(pid)
    except (TypeError, ValueError):
        return None
    starts = _start_candidates(start_epoch, start_candidates)
    found: Optional[dict[str, Any]] = None
    for rec in read_exit_records(home):
        if str(rec.get("event") or "") == "exit" and _matches_life(rec, wanted, starts, boot_id):
            found = rec
    return found


def find_intent_record(pid: Any, start_epoch: Optional[float] = None,
                       home: Optional[Path] = None, boot_id: Optional[str] = None, *,
                       start_candidates: Optional[list[Any]] = None) -> Optional[dict[str, Any]]:
    """The newest ``event=intent`` line for this life, or ``None`` -- the stop someone asked for."""
    try:
        wanted = int(pid)
    except (TypeError, ValueError):
        return None
    starts = _start_candidates(start_epoch, start_candidates)
    found: Optional[dict[str, Any]] = None
    for rec in read_exit_records(home):
        if str(rec.get("event") or "") == "intent" and _matches_life(rec, wanted, starts, boot_id):
            found = rec
    return found


def has_exit_record(pid: Any, start_epoch: Optional[float] = None,
                    home: Optional[Path] = None, boot_id: Optional[str] = None) -> bool:
    """True when the ledger already carries an ``event=exit`` line for this *life*.

    Same life = same pid AND (``boot_id`` agrees OR start reading within
    :data:`_LIFE_START_TOLERANCE_S`). ``event=intent`` lines never count -- an intent is a request
    to stop, not the record of an end.
    """
    return find_exit_record(pid, start_epoch, home, boot_id) is not None


# ``observed_by`` values that mean the end was WATCHED (by the life, its boot, or the CLI that
# killed it). ``next_boot`` is a reconstruction: the life died without recording anything, so the
# successor guessed from the sentinel. After a requested stop that difference is the whole finding.
_UNOBSERVED_END_WRITERS = ("next_boot",)


def _end_was_observed(exit_record: Optional[dict[str, Any]]) -> bool:
    return (exit_record is not None
            and str(exit_record.get("observed_by") or "") not in _UNOBSERVED_END_WRITERS)


def classify_life(pid: Any, start_epoch: Optional[float] = None,
                  home: Optional[Path] = None, boot_id: Optional[str] = None, *,
                  start_candidates: Optional[list[Any]] = None) -> dict[str, Any]:
    """Read one life's ledger state, so an asked-for-but-unrecorded stop is not read as clean.

    ``state`` is one of:

    * ``requested_and_exited`` -- a request and an observed end: the healthy pair (record 17).
    * ``requested_end_unobserved`` -- a request and only the successor's reconstruction
      (``observed_by=next_boot``): someone asked, the life never recorded its end, and no requester
      named the kill. **An anomaly** -- this is record 14/15's shape.
    * ``intent_without_exit`` -- a request and no end line at all. **An anomaly.**
    * ``clean`` -- an observed end with no request.
    * ``unclean`` -- no request, end reconstructed by the successor (an ordinary anonymous death).
    * ``no_record`` -- nothing for this life.

    ``anomaly`` is true for the two requested-but-unobserved states; it is what separates "someone
    asked this to stop and we cannot see how it ended" from a clean stop.
    """
    intent = find_intent_record(pid, start_epoch, home, boot_id, start_candidates=start_candidates)
    ended = find_exit_record(pid, start_epoch, home, boot_id, start_candidates=start_candidates)
    if ended is not None:
        if intent is not None:
            state = "requested_and_exited" if _end_was_observed(ended) else "requested_end_unobserved"
        else:
            state = "clean" if _end_was_observed(ended) else "unclean"
    elif intent is not None:
        state = "intent_without_exit"
    else:
        state = "no_record"
    return {"state": state,
            "anomaly": state in ("intent_without_exit", "requested_end_unobserved"),
            "intent": intent, "exit": ended}


def intents_without_exits(home: Optional[Path] = None) -> list[dict[str, Any]]:
    """Every life that asked to stop and whose end was never observed -- the ledger's open anomalies.

    That covers both shapes of the same defect: no exit line at all, and an exit line the NEXT boot
    reconstructed (``observed_by=next_boot``). Each intent is joined to its end with the same
    life matcher the writers use (``boot_id`` first, start reading second), so a line written by a
    different boot still lands on the life it describes. Oldest first; empty for a healthy ledger.
    Never raises.
    """
    records = read_exit_records(home)
    exits_by_pid: dict[int, list[dict[str, Any]]] = {}
    for rec in records:
        if str(rec.get("event") or "") != "exit":
            continue
        try:
            exits_by_pid.setdefault(int(rec.get("pid") or 0), []).append(rec)
        except (TypeError, ValueError):
            continue
    out: list[dict[str, Any]] = []
    seen: set[tuple[Any, Any]] = set()
    for intent in records:
        if str(intent.get("event") or "") != "intent":
            continue
        try:
            pid = int(intent.get("pid") or 0)
        except (TypeError, ValueError):
            continue
        if pid <= 0:
            continue
        boot = str(intent.get("boot_id") or "")
        key = (pid, boot or intent.get("nonce") or intent.get("start_time"))
        if key in seen:
            continue
        seen.add(key)
        starts = _start_candidates(_epoch_seconds(intent.get("start_time")))
        ended: Optional[dict[str, Any]] = None
        for candidate in exits_by_pid.get(pid, []):
            if _matches_life(candidate, pid, starts, boot or None):
                ended = candidate
        if _end_was_observed(ended):
            continue
        out.append({
            "pid": pid, "boot_id": boot or None,
            "requested_at": intent.get("ts"), "reason": intent.get("reason"),
            "requester": intent.get("requester"), "command": intent.get("command"),
            "nonce": intent.get("nonce"), "start_time": intent.get("start_time"),
            "exit_observed_by": (ended or {}).get("observed_by"),
            "exit_reason": (ended or {}).get("reason"),
        })
    return out


def _sentinel_boot_id(pid: int, home: Optional[Path]) -> str:
    """The recorded life's OWN boot id, and only when the sentinel still names that pid."""
    try:
        from gateway.lifecycle_ledger import get_lifecycle_sentinel_path

        data = json.loads(get_lifecycle_sentinel_path(home).read_text(encoding="utf-8"))
        sentinel_pid = data.get("pid")
        if sentinel_pid is None or int(sentinel_pid) != pid:
            return ""
    except Exception:
        return ""
    return str(data.get("boot_id") or "")


def _epoch_seconds(value: Any) -> Optional[float]:
    """Epoch seconds from a start-time reading, or ``None`` when it names no wall clock.

    ``gateway.status.get_process_start_time`` returns ``psutil.create_time() * 100`` (centiseconds
    since the epoch) on Windows/macOS but /proc ticks *since boot* on Linux, and a boot-relative
    tick count converted to a date would be a fabricated uptime. Only the two epoch scales convert.
    """
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
        return None
    v = float(value)
    if 1e11 <= v < 2e11:  # psutil centiseconds ~ 2001..2033
        return v / 100.0
    if 1e9 <= v < 2e9:  # already epoch seconds
        return v
    return None


def requester_identity(pid: Optional[int] = None, home: Optional[Path] = None, *,
                       max_ancestors: int = 4) -> dict[str, Any]:
    """``{pid, image, ancestors, boot}`` for a live process -- the claim side of the requester triple.

    Every field is read, none invented: ``image`` is the process image name (``unattributed`` when
    psutil cannot answer), ``ancestors`` the parent chain outward, nearest first and bounded, and
    ``boot`` the life's boot id from :mod:`gateway.boot_id`.
    """
    try:
        target = os.getpid() if pid is None else int(pid)
    except (TypeError, ValueError):
        return {}
    image = ""
    ancestors: list[int] = []
    try:
        import psutil

        proc = psutil.Process(target)
        image = proc.name()
        parent = proc.parent()
        while parent is not None and len(ancestors) < max_ancestors:
            ancestors.append(int(parent.pid))
            parent = parent.parent()
    except Exception:
        pass
    boot = ""
    try:
        from gateway.boot_id import current_boot_id

        boot = current_boot_id(home)
    except Exception:
        boot = ""
    return {"pid": target, "image": image or "unattributed", "ancestors": ancestors, "boot": boot}


def requester_verdict(claimed: Optional[dict[str, Any]], observed: Optional[dict[str, Any]]) -> str:
    """``agree`` only when both sides name the same pid; anything less is ``unattributed``.

    ``observed`` is what a named-pipe peer can be read to be (``GetNamedPipeClientProcessId`` in
    :mod:`gateway.runtime_bootstrap_windows`), which is not available to a console restart: there
    the requester would be observing itself. Absent evidence is reported as ``unattributed``
    rather than assumed to agree with the claim.
    """
    if not isinstance(claimed, dict) or not isinstance(observed, dict):
        return "unattributed"
    try:
        c_pid = int(claimed.get("pid") or 0)
        o_pid = int(observed.get("pid") or 0)
    except (TypeError, ValueError):
        return "unattributed"
    return "agree" if c_pid and c_pid == o_pid else "unattributed"


def record_requester_exit(
    pid: Any, *, actor: str = "restart", reason: str = "grace_expired",
    exit_code: Optional[int] = None, signal: Optional[str] = None,
    command: Optional[str] = None, start_time: Optional[float] = None,
    claimed: Optional[dict[str, Any]] = None, observed: Optional[dict[str, Any]] = None,
    verdict_reason: Optional[str] = None,
    home: Optional[Path] = None, detail: Optional[dict[str, Any]] = None,
) -> Optional[dict[str, Any]]:
    """Record the end of ANOTHER process -- the life that was killed before it could record itself.

    Called by the process that ordered the stop, after the grace ran out and it force-killed the
    target: TerminateProcess/SIGKILL runs no user-space code, so without this line the only later
    record is the next boot's ``unclean_prior_life``, which cannot name the cause or the actor.
    ``observed_by=requester`` / ``written_by=requester`` is what separates it from every line the
    dying life wrote.

    The requester split is written as three fields, never collapsed into one name: *claimed* is
    what this writer says about itself (``requester_identity`` when not supplied), *observed* is
    an independent reading where the path offers one (a named-pipe peer), and *verdict* is
    ``agree`` only when both name the same pid -- otherwise ``unattributed``, with the reason kept.

    Idempotent by the ledger itself, keyed on ``(pid, start_time)``: when an ``event=exit`` line
    already exists for this life nothing is appended, so a graceful exit that won the race keeps
    its own record and no life ever carries two. ``start_time`` is the target's reading, captured
    BEFORE the kill; when it is unknown, or is a boot-relative tick count rather than an epoch, the
    record says ``None`` and ``detail.start_time_raw`` keeps the raw value -- borrowing the
    requester's own start would be a wrong answer dressed as a right one. Never raises.
    """
    try:
        target = int(pid)
    except (TypeError, ValueError):
        return None
    if target <= 0:
        return None
    started = _epoch_seconds(start_time)
    life_boot = _sentinel_boot_id(target, home)
    if has_exit_record(target, started, home, life_boot or None):
        logger.debug("exit line for pid %s already present; requester appends none", target)
        return None
    # The request this kill answers. Copied, not invented: when the stopped life journalled an
    # intent, the exit line carries its nonce and boot id so the two read as one request.
    intent = find_intent_record(target, started, home, life_boot or None,
                                start_candidates=[start_time])
    extra: dict[str, Any] = dict(detail or {})
    if intent is not None:
        extra.setdefault("cited_intent", {
            "ts": intent.get("ts"), "reason": intent.get("reason"),
            "requester": intent.get("requester"), "nonce": intent.get("nonce"),
        })
    extra.setdefault("requester_pid", os.getpid())
    extra.setdefault("uptime_source", "requester-observed" if started else "unknown")
    if started is None and start_time not in (None, 0):
        extra.setdefault("start_time_raw", start_time)
    claim = claimed if isinstance(claimed, dict) else requester_identity(home=home)
    verdict = requester_verdict(claim, observed)
    if verdict != "agree":
        extra.setdefault(
            "verdict_reason",
            verdict_reason or "no observed peer identity on this path; the claim is unconfirmed",
        )
    try:
        record = _record(
            reason=reason, exit_code=exit_code, event="exit", observed_by="requester",
            requester=actor, command=command, signal=signal, home=home,
            start_time=PROCESS_START if started is None else started,
            uptime_s=None if started is None else max(0.0, time.time() - started),
            detail=extra,
        )
    except Exception:
        logger.debug("Failed to build requester exit record", exc_info=True)
        return None
    record["pid"] = target
    if started is None:
        # The requester's import time is not this life's start; unknown is the honest field value.
        record["start_time"] = None
        record["uptime_s"] = None
    record["boot_id"] = life_boot or (str(intent.get("boot_id") or "") if intent else "")
    if intent is not None:
        record["intent_nonce"] = intent.get("nonce")
        record["intent_ts"] = intent.get("ts")
    record["written_by"] = "requester"
    record["requester_claimed"] = claim
    record["requester_observed"] = observed if isinstance(observed, dict) else None
    record["requester_verdict"] = verdict
    try:
        _append(record, home)
    except Exception:
        logger.debug("Failed to append requester exit record", exc_info=True)
        return None
    return record


def record_unclean_prior_life(evidence: dict[str, Any], home: Optional[Path] = None) -> Optional[dict[str, Any]]:
    """Name the previous life that ran no exit path, from the next boot.

    *evidence* is :func:`gateway.lifecycle_ledger.detect_unclean_exit`'s dict. The
    record's ``pid`` is the PRIOR pid, ``start_time`` its claim time and
    ``uptime_s`` the span to its last heartbeat (``null`` when unknown). This is the
    only record a ``power-loss`` / VM death can ever have, and the only one a
    ``taskkill /F`` / SIGKILL death has unless the process that killed it wrote the
    requester line.

    One line per life: when an ``event=exit`` line already exists for this life -- typically
    ``observed_by=requester``, written by the CLI that ran out of grace -- nothing is appended
    here. Otherwise an ordinary grace kill would be recorded twice: once attributed, once
    anonymous.

    When the life journalled an ``event=intent`` and no exit, the reason is
    ``unclean_after_request`` rather than ``unclean_prior_life``: someone asked this process to
    stop and it never recorded its end, which is a different finding from a life nobody asked
    about. ``detail.cited_intent`` carries the intent line's own fields, so the fallback can no
    longer make an ordered stop read as an anonymous death.
    """
    try:
        started = _int_epoch(evidence.get("prior_start_time"))
        prior_pid = evidence.get("prior_pid")
        life_boot = evidence.get("prior_boot_id") or None
        # The life's birth reading is a second clock for the same life: the sentinel's claim time
        # can sit seconds after the birth, and older records carry no boot id to bridge that.
        candidates = [evidence.get("prior_create_time"), evidence.get("prior_start_time")]
        if find_exit_record(prior_pid, _epoch_seconds(started), home, life_boot,
                            start_candidates=candidates) is not None:
            logger.debug(
                "prior life pid %s already has an exit line; the next boot adds none", prior_pid,
            )
            return None
        intent = find_intent_record(prior_pid, _epoch_seconds(started), home, life_boot,
                                    start_candidates=candidates)
        heartbeat = _int_epoch(evidence.get("last_heartbeat_at"))
        uptime = None if (started is None or heartbeat is None) else max(0.0, heartbeat - started)
        detail: dict[str, Any] = {
            "prior_pid": evidence.get("prior_pid"),
            "prior_boot_id": evidence.get("prior_boot_id"),
            "prior_started_at": evidence.get("prior_started_at"),
            "last_heartbeat_at": evidence.get("last_heartbeat_at"),
            "suspected_oom": bool(evidence.get("suspected_oom")),
            "naming_pid": os.getpid(),
        }
        if intent is not None:
            detail["cited_intent"] = {
                "ts": intent.get("ts"), "reason": intent.get("reason"),
                "requester": intent.get("requester"), "command": intent.get("command"),
                "nonce": intent.get("nonce"), "boot_id": intent.get("boot_id"),
                "start_time": intent.get("start_time"),
            }
        record = _record(
            reason="unclean_after_request" if intent is not None else "unclean_prior_life",
            exit_code=None, event="exit", observed_by="next_boot", requester=None, command=None,
            signal="unobserved", home=home, start_time=started, uptime_s=uptime, detail=detail,
        )
        if intent is not None:
            record["intent_nonce"] = intent.get("nonce")
        record["pid"] = evidence.get("prior_pid")
        # This record is written by the NEXT life; its own boot id is the one that will be
        # claimed a moment later, so the pair (this boot, detail.prior_boot_id) names the change.
        try:
            from hermes_cli.process_identity import _process_create_time

            from gateway.boot_id import boot_id_for

            record["boot_id"] = boot_id_for(os.getpid(), _process_create_time(os.getpid()), PROCESS_START)
        except Exception:
            pass
        _append(record, home)
        return record
    except Exception:
        logger.debug("Failed to append unclean-prior-life record", exc_info=True)
        return None


def install_fault_dump(home: Optional[Path] = None) -> bool:
    """Enable :mod:`faulthandler` into ``logs/gateway-fatal.log`` (stderr is discarded
    by the windowless Windows launcher, so a native fault left no stack anywhere).
    Covers SIGSEGV/SIGFPE/SIGABRT/SIGBUS/SIGILL; nothing covers TerminateProcess.
    """
    global _fault_handle
    if _fault_handle is not None:
        return True
    try:
        import faulthandler

        path = fatal_log_path(home)
        mkdir_under_hermes_home(path.parent)
        handle = path.open("a", encoding="utf-8", buffering=1)
        faulthandler.enable(file=handle, all_threads=True)
        _fault_handle = handle
        return True
    except Exception:
        logger.debug("faulthandler could not be enabled", exc_info=True)
        return False


def _atexit_record() -> None:
    record_exit(None, exit_reason("atexit"), event="exit", observed_by="atexit")


def install_atexit() -> None:
    """Record an exit for interpreter-exit paths that bypass the main funnel."""
    global _atexit_installed
    if _atexit_installed:
        return
    _atexit_installed = True
    atexit.register(_atexit_record)


def reset_for_tests() -> None:
    """Clear the per-process dedupe/registry state (tests only)."""
    global _exit_written, _atexit_installed, _fault_handle
    with _lock:
        _exit_written = False
        _intent_written.clear()
        _request.update({"reason": None, "actor": None, "command": None, "signal": None, "nonce": None})
    _atexit_installed = False
    _fault_handle = None
