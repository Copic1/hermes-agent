"""``reload.mcp`` coalescing and its reported rev (the local path): the behaviours
``specs/tla/McpReloadCoalesce.tla`` checks, run through the real handler."""

from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

from tui_gateway import server


class _HeldLock:
    """Stands in for ``_mcp_reload_lock`` while another reload holds it: the non-blocking acquire fails,
    and the blocking one waits until the test lets it through."""

    def __init__(self):
        self.waiting, self.release = threading.Event(), threading.Event()

    def acquire(self, blocking=True):
        return False

    def __enter__(self):
        self.waiting.set()
        self.release.wait(timeout=30)
        return self

    def __exit__(self, *_exc):
        return False


@pytest.fixture
def reload_env(monkeypatch):
    from agent import tool_snapshot
    from tools.mcp import manager, runtime

    events = []
    monkeypatch.setattr(manager, "retry_mcp_connections_now", lambda: None)
    monkeypatch.setattr(manager, "reconcile_mcp_servers_with_config", lambda: events.append("reconcile"))
    monkeypatch.setattr(manager, "mcp_servers_ready", lambda: ["srv"])
    monkeypatch.setattr(manager, "mcp_servers_not_connected", list)
    monkeypatch.setattr(runtime, "wake_disconnected_mcp_servers", lambda **_: events.append("wake") or [])
    monkeypatch.setattr(runtime, "refresh_live_mcp_server_tools", lambda: None)
    monkeypatch.setattr(tool_snapshot, "reprobe_tool_availability", lambda: None)
    monkeypatch.setattr(server, "_refresh_live_sessions", lambda *_a, **_k: events.append("refresh_sessions"))
    monkeypatch.setattr(server, "_session_uses_compute_host", lambda *_a, **_k: False)
    return SimpleNamespace(events=events)


def _reload(params):
    return server._methods["reload.mcp"]("rid", {"confirm": True, **params})


def _reload_while_another_finishes(monkeypatch, params, *, loaded_rev):
    """Send ``reload.mcp`` while another reload holds the lock, let that one finish having loaded
    ``loaded_rev`` for this profile, and return the response."""
    from hermes_constants import get_process_hermes_home, hermes_home_key

    lock = _HeldLock()
    monkeypatch.setattr(server, "_mcp_reload_lock", lock)
    result = {}
    caller = threading.Thread(target=lambda: result.update(response=_reload(params)))
    caller.start()
    assert lock.waiting.wait(timeout=30)
    monkeypatch.setattr(server, "_mcp_reload_gen", server._mcp_reload_gen + 1)
    monkeypatch.setattr(server, "_mcp_reload_loaded_rev", loaded_rev)
    monkeypatch.setattr(server, "_mcp_reload_loaded_scope", hermes_home_key(get_process_hermes_home()))
    lock.release.set()
    caller.join(timeout=30)
    return result["response"]


def test_a_revless_reload_never_rides_a_reload_that_finished_while_it_waited(monkeypatch, reload_env):
    """That reload may have read the config before the user's edit, and only a rev-less pass wakes
    disconnected servers."""
    monkeypatch.setattr(server, "_compute_mcp_rev", lambda: "rev-1")

    response = _reload_while_another_finishes(monkeypatch, {}, loaded_rev="rev-1")

    assert "coalesced" not in response["result"]
    assert "reconcile" in reload_env.events and "wake" in reload_env.events


def test_a_watcher_reload_for_the_loaded_rev_coalesces(monkeypatch, reload_env):
    monkeypatch.setattr(server, "_compute_mcp_rev", lambda: "rev-1")

    response = _reload_while_another_finishes(monkeypatch, {"rev": "rev-1"}, loaded_rev="rev-1")

    assert response["result"]["coalesced"] is True
    assert reload_env.events == ["refresh_sessions"]


def test_a_reload_whose_config_never_settles_reports_no_rev(monkeypatch, reload_env):
    """Reporting the last rev read would let the config watcher record a config the servers never
    loaded, and skip it."""
    revs = iter(f"rev-{n}" for n in range(100))
    monkeypatch.setattr(server, "_compute_mcp_rev", lambda: next(revs))

    response = _reload({"rev": "rev-0"})

    assert response["result"]["loaded_rev"] == ""
    assert reload_env.events.count("reconcile") == server._MCP_RELOAD_MAX_PASSES


def test_a_reload_whose_config_settles_reports_it(monkeypatch, reload_env):
    monkeypatch.setattr(server, "_compute_mcp_rev", lambda: "rev-1")

    assert _reload({"rev": "rev-1"})["result"]["loaded_rev"] == "rev-1"
