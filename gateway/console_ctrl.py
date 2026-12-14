"""Windows console / session-end handler: journal the end before Windows takes it.

A clean Windows shutdown is not clean for a console process: Windows sends
``CTRL_SHUTDOWN_EVENT`` (or ``CTRL_CLOSE_EVENT`` / ``CTRL_LOGOFF_EVENT`` when the
window or session goes) to every console process attached to the session and then
terminates it. The gateway installed no handler, so none of its own stop code ran,
the lifecycle sentinel stayed ``phase=running``, and the *next* boot reported the
previous life as ``UNCLEANLY`` -- a normal shutdown was indistinguishable from a
crash (and every worker alive at that moment lost its retry budget).

The budget is the OS's, not ours: Windows gives roughly 5 s at ``CTRL_SHUTDOWN`` on
Windows 11 (20 s for a real service). So the order here is fixed and short:

1. write the ``intent`` line to ``logs/gateway-exit.log`` naming the event;
2. write ``phase=exited`` to the lifecycle sentinel (so the next boot does not
   report an unclean death);
3. ask the gateway to drain (best-effort hook onto the loop) and wait at most
   :data:`DRAIN_BUDGET_S`, leaving headroom inside the OS budget;
4. hard-exit. A handler that blocks past the budget is killed anyway, and we are
   back to "no exit path".

``CTRL_C``/``CTRL_BREAK`` are journaled as intent but return ``False`` so the normal
Python path (and the gateway's own drain) still runs; only session end forces a hard
exit, because there is nothing left to wait for.
"""

from __future__ import annotations

import contextlib
import logging
import os
import time
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

CTRL_C_EVENT = 0
CTRL_BREAK_EVENT = 1
CTRL_CLOSE_EVENT = 2
CTRL_LOGOFF_EVENT = 5
CTRL_SHUTDOWN_EVENT = 6

# Headroom under the ~5 s Windows 11 budget for a console process at CTRL_SHUTDOWN.
DRAIN_BUDGET_S = 4.0

_REASONS = {
    CTRL_C_EVENT: "console_ctrl_c",
    CTRL_BREAK_EVENT: "console_break",
    CTRL_CLOSE_EVENT: "console_close",
    CTRL_LOGOFF_EVENT: "console_logoff",
    CTRL_SHUTDOWN_EVENT: "os_shutdown",
}
_NAMES = {
    CTRL_C_EVENT: "CTRL_C_EVENT",
    CTRL_BREAK_EVENT: "CTRL_BREAK_EVENT",
    CTRL_CLOSE_EVENT: "CTRL_CLOSE_EVENT",
    CTRL_LOGOFF_EVENT: "CTRL_LOGOFF_EVENT",
    CTRL_SHUTDOWN_EVENT: "CTRL_SHUTDOWN_EVENT",
}
_SESSION_END = frozenset({CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT})

# Test seams: the handler hard-exits, which a test process must not do.
_hard_exit: Callable[[int], None] = os._exit
_installed = False
_stop_hook: Optional[Callable[[str], Any]] = None
_callback_ref: Any = None


def event_name(event: int) -> str:
    return _NAMES.get(int(event), f"CTRL_EVENT_{int(event)}")


def reason_for(event: int) -> str:
    return _REASONS.get(int(event), f"console_event_{int(event)}")


def handle_event(event: int, *, home: Optional[Any] = None) -> bool:
    """Journal one console event; ``True`` means "do not run the default handler".

    Never raises. For session-end events it also drains (bounded) and hard-exits, so
    the return value is only ever observed for ``CTRL_C``/``CTRL_BREAK``.
    """
    from gateway import exit_record
    from gateway.lifecycle_ledger import mark_exited

    name = event_name(event)
    reason = reason_for(event)
    with contextlib.suppress(Exception):
        exit_record.note_shutdown_request(
            "windows", f"{name} (console control event)", signal=name, reason=reason, home=home,
        )
    with contextlib.suppress(Exception):
        mark_exited(None, reason=reason, home=home)
    if int(event) not in _SESSION_END:
        return False
    hook = _stop_hook
    if hook is not None:
        try:
            hook(reason)
        except Exception:
            logger.debug("console_ctrl: stop hook failed", exc_info=True)
    time.sleep(DRAIN_BUDGET_S)
    _hard_exit(0)
    return True


def install(stop_hook: Optional[Callable[[str], Any]] = None) -> bool:
    """Install the handler for this process; ``False`` off Windows or on failure.

    *stop_hook* is called with the reason before the bounded wait; the gateway passes
    one that sets its shutdown event on the loop, so the ordinary drain runs.
    """
    global _installed, _stop_hook, _callback_ref
    if os.name != "nt":
        return False
    if _installed:
        if stop_hook is not None:
            _stop_hook = stop_hook
        return True
    try:
        import ctypes

        callback_type = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)

        def _handler(event: int) -> int:
            try:
                return 1 if handle_event(event) else 0
            except Exception:  # a handler must never raise into Windows
                logger.debug("console_ctrl: handler raised", exc_info=True)
                return 0

        callback = callback_type(_handler)
        if not ctypes.windll.kernel32.SetConsoleCtrlHandler(callback, True):
            logger.debug("SetConsoleCtrlHandler refused the handler")
            return False
        _callback_ref = callback  # keep the C callback alive for the process lifetime
        _stop_hook = stop_hook
        _installed = True
        logger.debug("Installed Windows console control handler (session end is journaled)")
        return True
    except Exception:
        logger.debug("Could not install the Windows console control handler", exc_info=True)
        return False
