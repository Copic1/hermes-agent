"""Restart-killed workers are ``interrupted``, not ``crashed`` -- both paths asserted.

Tonight's defect: the gateway was restarted (and later the machine was shut down),
three in-flight workers died with it, and the next dispatcher booked them as
``crashed=3``, spending retry budget for a death the cards had nothing to do with.

The rule under test: a run row carries the boot id of the gateway life that spawned
it (``gateway.boot_id``); a dead worker whose run stamp no longer matches the live
gateway is a supervisor restart, so the run closes as ``interrupted`` and the card
returns to ready/review with ``consecutive_failures`` untouched. A dead worker whose
stamp still matches (or that predates the stamp) stays a real ``crashed`` failure --
the classification must not swallow the case it exists to report.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from gateway import boot_id
from hermes_cli import kanban_db as kb
from hermes_cli import kanban_db_connect as kbc
from hermes_cli import kanban_db_dispatch as kbd


def _write_live_sentinel(home: Path, pid: int | None = None, create_time: float | None = None) -> str:
    """Claim the lifecycle sentinel for *pid* (default: this process) and return its boot id."""
    pid = os.getpid() if pid is None else pid
    if create_time is None:
        from hermes_cli.process_identity import _process_create_time

        create_time = _process_create_time(pid)
    state = home / "state"
    state.mkdir(parents=True, exist_ok=True)
    payload = {
        "phase": "running", "pid": pid, "start_time": time.time(),
        "started_at": "2026-12-06T00:00:00+00:00",
    }
    if create_time is not None:
        payload["create_time"] = create_time
    (state / "gateway.lifecycle.json").write_text(json.dumps(payload), encoding="utf-8")
    return boot_id.boot_id_for(pid, create_time, payload["start_time"])


@pytest.fixture
def kanban_home(tmp_path, monkeypatch):
    home = tmp_path / ".hermes"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setenv("HERMES_KANBAN_HOME", str(home))
    monkeypatch.setenv("HERMES_KANBAN_CRASH_GRACE_SECONDS", "0")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    db_path = kb.kanban_db_path(board="default")
    kb._INITIALIZED_PATHS.discard(str(db_path.resolve()))
    kb.init_db()
    _write_live_sentinel(home)  # this test process stands in for the live gateway
    return home


@pytest.fixture
def conn(kanban_home):
    with kbc.connect() as c:
        yield c


def _claim_with_dead_worker(conn, title: str = "card", label: str = "A"):
    """Claim a task, point it at a dead pid, and rewind the launch grace window."""
    host = kb._claimer_id().split(":", 1)[0]
    tid = kb.create_task(conn, title=title, assignee="w")
    kb.claim_task(conn, tid, claimer=f"{host}:{label}")
    # A pid that is provably gone. ``sys.executable`` (not "true") so this runs on Windows
    # too, where there is no /usr/bin/true.
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    kbd._set_worker_pid(conn, tid, dead.pid)
    conn.execute("UPDATE tasks SET started_at = started_at - 9999 WHERE id = ?", (tid,))
    conn.execute("UPDATE task_runs SET started_at = started_at - 9999 WHERE task_id = ?", (tid,))
    conn.commit()
    return tid, dead.pid


def _run_row(conn, tid):
    row = conn.execute(
        "SELECT status, outcome, runtime_epoch, error FROM task_runs "
        "WHERE task_id = ? AND ended_at IS NOT NULL ORDER BY id DESC LIMIT 1",
        (tid,),
    ).fetchone()
    assert row is not None, "the run was not closed"
    return row


def _task_row(conn, tid):
    return conn.execute(
        "SELECT status, consecutive_failures, last_failure_error FROM tasks WHERE id = ?", (tid,)
    ).fetchone()


def _event_kinds(conn, tid):
    return [r["kind"] for r in conn.execute(
        "SELECT kind FROM task_events WHERE task_id = ? ORDER BY id", (tid,)
    ).fetchall()]


def test_claim_stamps_the_live_gateway_boot_id(conn, kanban_home):
    tid, _ = _claim_with_dead_worker(conn)
    row = conn.execute(
        "SELECT runtime_epoch FROM task_runs WHERE task_id = ? AND ended_at IS NULL", (tid,)
    ).fetchone()
    assert row["runtime_epoch"] == boot_id.current_boot_id()
    assert row["runtime_epoch"].startswith(f"gw:{os.getpid()}:")


def test_restart_killed_worker_is_interrupted_and_spends_no_retry(conn, kanban_home):
    tid, pid = _claim_with_dead_worker(conn)
    # The run was spawned by the PREVIOUS gateway life; the live one is this process.
    conn.execute(
        "UPDATE task_runs SET runtime_epoch = 'gw:111:222' WHERE task_id = ? AND ended_at IS NULL",
        (tid,),
    )
    conn.execute("UPDATE tasks SET consecutive_failures = 2 WHERE id = ?", (tid,))
    conn.commit()
    kbd._record_worker_exit(pid, 1 << 8)  # a restart kill is a nonzero exit

    assert kbd.detect_crashed_workers(conn) == []
    assert getattr(kbd.detect_crashed_workers, "_last_interrupted", []) == [tid]

    task = _task_row(conn, tid)
    assert task["status"] == "ready"
    assert task["consecutive_failures"] == 2, "a restart interruption must not spend a retry"
    run = _run_row(conn, tid)
    assert run["outcome"] == "interrupted" and run["status"] == "interrupted"
    assert "gateway restart" in run["error"]
    assert run["runtime_epoch"] == "gw:111:222"
    kinds = _event_kinds(conn, tid)
    assert "interrupted" in kinds and "crashed" not in kinds


def test_genuinely_dead_worker_is_still_crashed(conn, kanban_home):
    """Same boot id, dead worker, gateway untouched: this must stay a crash."""
    tid, pid = _claim_with_dead_worker(conn)
    assert _task_row(conn, tid)["consecutive_failures"] == 0
    conn.execute("UPDATE tasks SET consecutive_failures = 0 WHERE id = ?", (tid,))
    conn.commit()
    kbd._record_worker_exit(pid, 1 << 8)

    assert kbd.detect_crashed_workers(conn) == [tid]
    assert getattr(kbd.detect_crashed_workers, "_last_interrupted", []) == []

    task = _task_row(conn, tid)
    assert task["status"] in ("ready", "blocked", "todo")
    assert task["consecutive_failures"] == 1, "a real crash must still spend one retry"
    assert _run_row(conn, tid)["outcome"] == "crashed"
    assert "crashed" in _event_kinds(conn, tid)


def test_no_live_gateway_is_not_a_mismatch(conn, kanban_home):
    """With no gateway owning the board, an old stamp must not excuse a failure."""
    tid, pid = _claim_with_dead_worker(conn)
    conn.execute(
        "UPDATE task_runs SET runtime_epoch = 'gw:111:222' WHERE task_id = ? AND ended_at IS NULL",
        (tid,),
    )
    # The sentinel now says the last life exited: there is no live boot id to compare with.
    (kanban_home / "state" / "gateway.lifecycle.json").write_text(
        json.dumps({"phase": "exited", "pid": 2_000_000_000}), encoding="utf-8"
    )
    conn.commit()
    kbd._record_worker_exit(pid, 1 << 8)

    assert boot_id.current_boot_id() == ""
    assert kbd.detect_crashed_workers(conn) == [tid]
    assert getattr(kbd.detect_crashed_workers, "_last_interrupted", []) == []
    assert _task_row(conn, tid)["consecutive_failures"] == 1


def test_expired_claim_after_reboot_is_interrupted_too(conn, kanban_home):
    """The overnight case: the machine came back hours later, so the claim TTL expired
    before the crash sweep could look. That reclaim must not spend a retry either."""
    tid, _pid = _claim_with_dead_worker(conn)
    conn.execute(
        "UPDATE task_runs SET runtime_epoch = 'gw:111:222' WHERE task_id = ? AND ended_at IS NULL",
        (tid,),
    )
    conn.execute(
        "UPDATE tasks SET claim_expires = ? WHERE id = ?", (int(time.time()) - 60, tid)
    )
    conn.commit()

    current = boot_id.current_boot_id()
    assert current.startswith(f"gw:{os.getpid()}:")
    reclaimed = kb.release_stale_claims(
        conn,
        failure_limit=3,
        interrupted_fn=lambda c, task_id: kbd._restart_interrupted(
            kbd._active_run_epoch(c, task_id), current
        ),
    )
    assert reclaimed == 1
    assert getattr(kb.release_stale_claims, "_last_interrupted", []) == [tid]

    task = _task_row(conn, tid)
    assert task["status"] == "ready"
    assert task["consecutive_failures"] == 0
    assert task["last_failure_error"] is None
    assert _run_row(conn, tid)["outcome"] == "interrupted"
    assert "interrupted" in _event_kinds(conn, tid)


def test_dispatch_result_exposes_the_interrupted_bucket():
    from hermes_cli.kanban_db_dispatch import DispatchResult

    result = DispatchResult()
    assert result.crashed == [] and result.interrupted == []
