"""The requester-side exit line: one line for a life the requester had to force-kill.

The bug this covers: a gateway that journals ``planned_stop`` and then outlives its grace is
terminated by the CLI, writes no code of its own, and is booked by the successor as
``unclean_prior_life`` with no actor and no cause. These cases drive the helper directly with a
throwaway process -- no gateway, no restart -- which is the branch's only real dependency.

Case 1: no line for the pid -> the helper writes exactly one, ``observed_by=requester``.
Case 2: a line already exists for that ``(pid, start_time)`` -> zero lines appended.
Case 3: the same pid with a different start reading is a different life -> a line is written.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from gateway import exit_record


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    home = tmp_path / ".hermes"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    exit_record.reset_for_tests()
    yield home
    exit_record.reset_for_tests()


def _records(home: Path) -> list[dict]:
    path = home / "logs" / exit_record.EXIT_LOG_NAME
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")]


def _exits(home: Path) -> list[dict]:
    return [r for r in _records(home) if r.get("event") == "exit"]


def _spawn_sleeper() -> subprocess.Popen:
    """A real pid with a resolvable cmdline. Never a hermes gateway: the suite's live-system
    guard blocks spawning one, and a plain sleeper is the same thing this branch needs."""
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)  # hermes restart --yes"])


def _stop(proc: subprocess.Popen) -> None:
    try:
        proc.kill()
        proc.wait(timeout=10)
    except Exception:
        pass


def _sentinel(home: Path, **overrides) -> dict:
    payload = {
        "phase": "running", "pid": os.getpid(), "start_time": time.time(),
        "started_at": "2026-12-06T00:00:00+00:00", "boot_id": "gw:test:0",
    }
    payload.update(overrides)
    state = home / "state"
    state.mkdir(parents=True, exist_ok=True)
    (state / "gateway.lifecycle.json").write_text(json.dumps(payload), encoding="utf-8")
    return payload


def test_no_line_for_the_pid_writes_exactly_one_requester_line(isolated_home):
    proc = _spawn_sleeper()
    try:
        # The production reading: get_process_start_time returns psutil create_time() * 100.
        started = round((time.time() - 42.0) * 100)
        _stop(proc)

        record = exit_record.record_requester_exit(
            proc.pid, start_time=started, signal=None,
            detail={"grace_s": 5.0, "timeout_s": 10.0},
        )

        exits = _exits(isolated_home)
        assert len(exits) == 1, "exactly one line for the killed life"
        row = exits[0]
        assert record is not None and row == record
        assert row["pid"] == proc.pid, "the line names the life it ends, not the writer's own pid"
        assert row["observed_by"] == "requester"
        assert row["written_by"] == "requester"
        assert row["reason"] == "grace_expired"
        assert row["requester"] == "restart"
        assert row["event"] == "exit"
        assert row["signal"] is None, "taskkill /F is TerminateProcess: no signal was sent"
        assert row["exit_code"] is None, "SIGKILL runs no code, so there is no exit code to report"
        assert abs(row["uptime_s"] - 42.0) < 2.0, "uptime from the target's own start reading"
        assert abs(row["start_time"] - started / 100.0) < 1.0, "centiseconds read as epoch seconds"
        # The claimed / observed / verdict split: the writer's own identity is the claim, and a
        # console restart offers no independent observation, so the verdict must not claim one.
        assert row["requester_claimed"]["pid"] == os.getpid()
        assert row["requester_claimed"]["image"]
        assert isinstance(row["requester_claimed"]["ancestors"], list)
        assert row["requester_observed"] is None
        assert row["requester_verdict"] == "unattributed"
        assert row["detail"]["verdict_reason"]
        # An intent line is a request to stop, never the record of an end.
        exit_record.note_shutdown_request("hermes.exe", "hermes gateway restart --yes",
                                          reason="planned_restart")
        assert exit_record.has_exit_record(os.getpid()) is False
    finally:
        _stop(proc)


def test_a_prior_line_for_the_same_life_appends_nothing(isolated_home):
    proc = _spawn_sleeper()
    try:
        started = round((time.time() - 5.0) * 100)
        _stop(proc)
        first = exit_record.record_requester_exit(proc.pid, start_time=started)
        assert first is not None
        count = len(_records(isolated_home))

        again = exit_record.record_requester_exit(proc.pid, start_time=started)
        assert again is None, "the ledger already names this (pid, start_time)"
        assert len(_records(isolated_home)) == count, "zero lines appended"

        # The graceful-exit race: the life wrote its own line inside the window, so the requester
        # stays silent rather than adding a second line to a life that already ended.
        own = exit_record.record_exit(0, "graceful_shutdown", observed_by="mark_exited")
        assert own is not None
        assert exit_record.record_requester_exit(os.getpid(), start_time=own["start_time"]) is None
        assert [r["observed_by"] for r in _exits(isolated_home)] == ["requester", "mark_exited"]
    finally:
        _stop(proc)


def test_a_recycled_pid_is_a_new_life_not_a_duplicate(isolated_home):
    proc = _spawn_sleeper()
    try:
        _stop(proc)
        first = exit_record.record_requester_exit(proc.pid, start_time=(time.time() - 500.0) * 100)
        assert first is not None
        # Same pid number, different start reading: the ledger's key is (pid, start_time), so this
        # life has no line yet and must get one.
        second = exit_record.record_requester_exit(proc.pid, start_time=(time.time() - 3.0) * 100)
        assert second is not None
        assert len(_exits(isolated_home)) == 2
        assert _exits(isolated_home)[0]["start_time"] != _exits(isolated_home)[1]["start_time"]
    finally:
        _stop(proc)

def test_the_next_boot_adds_no_second_line_for_a_recorded_life(isolated_home):
    """The other half of "one line per life": the successor must not book an attributed kill again.

    ``record_unclean_prior_life`` re-derives the prior start time from the lifecycle sentinel, so
    the suppression only works if both sides read that fingerprint on the same scale.
    """
    from gateway import lifecycle_ledger

    prior_pid = 2_000_000_000
    started_cs = round((time.time() - 700.0) * 100)
    _sentinel(isolated_home, phase="running", pid=prior_pid, start_time=started_cs,
              create_time=None, started_at="2026-12-06T08:00:00+00:00", boot_id="gw:2000000000:1")

    written = exit_record.record_requester_exit(prior_pid, start_time=started_cs)
    assert written is not None

    evidence = lifecycle_ledger.record_startup()
    assert evidence is not None and evidence["prior_pid"] == prior_pid
    assert [r["observed_by"] for r in _exits(isolated_home)] == ["requester"], (
        "the requester line stands and the next boot adds none"
    )

    # The guard is not over-broad: a life nobody recorded is still booked by the successor.
    other = exit_record.record_unclean_prior_life(
        {"prior_pid": 2_000_000_001, "prior_start_time": round((time.time() - 90.0) * 100),
         "prior_started_at": "2026-12-06T08:10:00+00:00", "prior_boot_id": "gw:2000000001:1"},
        home=isolated_home,
    )
    assert other is not None and other["observed_by"] == "next_boot"
