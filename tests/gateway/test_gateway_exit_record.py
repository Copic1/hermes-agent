"""``logs/gateway-exit.log``: the exit record, the requester, and the unclean-at-boot path.

Covers the four things the exit log has to do:
  * one flat JSON record per life with ``{ts, pid, start_time, exit_code, uptime_s, reason}``;
  * a header that states what cannot be caught (``taskkill /F``, SIGKILL, OOM, power loss);
  * the requester named before draining when a command asked for the stop;
  * the Windows console/session-end handler journaling ``os_shutdown`` before it exits.

The last test kills a real child with ``taskkill /F`` (TerminateProcess runs no Python
code) and asserts the NEXT boot writes the record -- the only shape that death can have.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from gateway import boot_id, console_ctrl, exit_record, lifecycle_ledger
from gateway import status as status_mod
import gateway.run as run_mod
import gateway.shutdown_forensics as forensics

REPO = Path(__file__).resolve().parents[2]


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
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        out.append(json.loads(line))
    return out


def _header_lines(home: Path) -> list[str]:
    path = home / "logs" / exit_record.EXIT_LOG_NAME
    return [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.startswith("#")]


def _spawn_sleeper(*, tag: str = "hermes restart --yes") -> subprocess.Popen:
    """A REAL live process whose cmdline can be resolved (for requester naming)."""
    code = f"import time; time.sleep(30)  # {tag}"
    return subprocess.Popen([sys.executable, "-c", code])


def _stop(proc: subprocess.Popen) -> None:
    try:
        proc.kill()
        proc.wait(timeout=10)
    except Exception:
        pass


def _sentinel(home: Path, **overrides) -> dict:
    payload = {
        "phase": "running", "pid": os.getpid(), "start_time": time.time(),
        "started_at": "2026-12-06T00:00:00+00:00", "boot_id": boot_id.boot_id_for(os.getpid()),
    }
    payload.update(overrides)
    state = home / "state"
    state.mkdir(parents=True, exist_ok=True)
    (state / "gateway.lifecycle.json").write_text(json.dumps(payload), encoding="utf-8")
    return payload


# --------------------------------------------------------------------------- schema


def test_exit_record_has_the_required_fields_and_one_header(isolated_home):
    record = exit_record.record_exit(78, "planned_restart", requester="hermes.exe",
                                     command="hermes gateway restart --yes")
    assert record is not None
    exit_record.record_exit(0, "graceful_shutdown")  # second exit record is ignored

    rows = _records(isolated_home)
    assert len(rows) == 1, "one exit record per process"
    row = rows[0]
    for field in ("ts", "pid", "start_time", "exit_code", "uptime_s", "reason"):
        assert field in row, f"missing required field {field}"
    assert row["exit_code"] == 78 and row["reason"] == "planned_restart"
    assert row["requester"] == "hermes.exe"
    assert row["command"] == "hermes gateway restart --yes"
    assert row["uptime_s"] >= 0.0
    assert row["event"] == "exit"
    assert isinstance(row["pid"], int)

    header = "\n".join(_header_lines(isolated_home))
    assert "Required fields" in header
    assert "taskkill /F" in header and "NOT caught in-process" in header
    assert "unclean_prior_life" in header

    # A later write must not repeat the header.
    exit_record.note_shutdown_request("signal", "SIGTERM", reason="signal_stop", signal="SIGTERM")
    assert len(_header_lines(isolated_home)) == len(header.splitlines())


def test_shutdown_request_is_logged_before_draining_and_reaches_the_exit_line(
    isolated_home, caplog,
):
    with caplog.at_level(logging.WARNING):
        intent = exit_record.note_shutdown_request(
            "hermes.exe", "hermes gateway restart --yes", reason="planned_restart",
        )
    assert intent is not None and intent["event"] == "intent"
    assert any("shutdown requested by hermes.exe (hermes gateway restart --yes)" in r.message
               for r in caplog.records)

    # Deduplicated: a second identical request does not add a line.
    exit_record.note_shutdown_request("hermes.exe", "hermes gateway restart --yes", reason="planned_restart")
    assert len([r for r in _records(isolated_home) if r["event"] == "intent"]) == 1

    exit_record.record_exit(78, exit_record.exit_reason())
    row = _records(isolated_home)[-1]
    assert row["reason"] == "planned_restart"
    assert row["requester"] == "hermes.exe"
    assert row["command"] == "hermes gateway restart --yes"


def test_unclean_prior_life_is_written_by_the_next_boot(isolated_home):
    _sentinel(isolated_home, phase="running", pid=2_000_000_000, start_time=1000.0,
              create_time=None, started_at="2026-12-05T23:45:00+00:00",
              boot_id="gw:2000000000:1000000")
    evidence = lifecycle_ledger.record_startup()
    assert evidence is not None and evidence["prior_pid"] == 2_000_000_000

    unclean = [r for r in _records(isolated_home) if r["reason"] == "unclean_prior_life"]
    assert len(unclean) == 1
    row = unclean[0]
    assert row["pid"] == 2_000_000_000, "the record names the PRIOR life's pid"
    assert row["exit_code"] is None
    assert row["signal"] == "unobserved"
    assert row["observed_by"] == "next_boot"
    assert row["detail"]["prior_pid"] == 2_000_000_000
    assert row["detail"]["prior_boot_id"] == "gw:2000000000:1000000"
    assert row["boot_id"].startswith(f"gw:{os.getpid()}:"), "the naming life's own boot id"

    sentinel = json.loads((isolated_home / "state" / "gateway.lifecycle.json").read_text(encoding="utf-8"))
    assert sentinel["phase"] == "running" and sentinel["pid"] == os.getpid()
    assert sentinel["boot_id"].startswith(f"gw:{os.getpid()}:")


def test_a_live_owner_is_not_reported_unclean(isolated_home):
    _sentinel(isolated_home)  # names THIS process, which is alive
    assert lifecycle_ledger.record_startup() is None
    assert [r for r in _records(isolated_home) if r["reason"] == "unclean_prior_life"] == []


@pytest.mark.skipif(os.name != "nt", reason="taskkill /F is the Windows TerminateProcess path")
def test_taskkill_leaves_a_record_at_the_next_boot(isolated_home):
    """A real ``taskkill /F`` runs no handler; the next boot must name the death."""
    child_script = isolated_home / "child_gateway.py"
    child_script.write_text(
        "import os, sys, time\n"
        f"sys.path.insert(0, {str(REPO)!r})\n"
        "from gateway.lifecycle_ledger import record_startup\n"
        "record_startup()\n"
        # The venv shim can exec a real interpreter, so report the pid that owns the sentinel.
        "print(f'READY {os.getpid()}', flush=True)\n"
        "time.sleep(120)\n",
        encoding="utf-8",
    )
    env = dict(os.environ, HERMES_HOME=str(isolated_home), PYTHONPATH=str(REPO))
    child = subprocess.Popen([sys.executable, str(child_script)], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=env, text=True)
    try:
        deadline = time.time() + 90
        line = ""
        while time.time() < deadline and "READY" not in line:
            line = child.stdout.readline()
        assert "READY" in line, f"child gateway never claimed its sentinel: {child.stderr.read()}"
        real_pid = int(line.split()[1])
        sentinel = json.loads(
            (isolated_home / "state" / "gateway.lifecycle.json").read_text(encoding="utf-8")
        )
        assert sentinel["pid"] == real_pid, "the sentinel must name the reporting process"
        old_boot = sentinel["boot_id"]

        killed = subprocess.run(
            ["taskkill", "/F", "/PID", str(real_pid)], capture_output=True, text=True, timeout=30,
            check=False,
        )
        assert killed.returncode == 0, killed.stderr
        child.wait(timeout=30)
    finally:
        _stop(child)

    evidence = lifecycle_ledger.record_startup()
    assert evidence is not None, "a taskkill /F must read as an unclean previous life"
    assert evidence["prior_pid"] == real_pid

    row = [r for r in _records(isolated_home) if r["reason"] == "unclean_prior_life"][-1]
    assert row["pid"] == real_pid
    assert row["signal"] == "unobserved" and row["exit_code"] is None
    assert row["detail"]["prior_pid"] == real_pid
    assert row["detail"]["prior_boot_id"] == old_boot
    new_boot = json.loads(
        (isolated_home / "state" / "gateway.lifecycle.json").read_text(encoding="utf-8")
    )["boot_id"]
    assert new_boot != old_boot, "the restart must produce a new boot id"


# ------------------------------------------------------- duplicate-start refusal


def test_a_refused_duplicate_start_is_booked_exit_0_not_a_failed_exit(isolated_home):
    """A second gateway on a home that already has one exits 0 without serving.

    ``refused_duplicate`` is the reason an acceptance query excludes explicitly; the line names
    the life that refused (its own pid and boot id), not the instance that kept the home.
    """
    from gateway import run_bootstrap

    owner = _spawn_sleeper()  # never a gateway-shaped cmdline: the suite's live-system guard blocks those
    try:
        from hermes_cli.process_identity import _process_create_time

        _sentinel(isolated_home, pid=owner.pid, create_time=_process_create_time(owner.pid),
                  boot_id=f"gw:{owner.pid}:1")
        run_bootstrap._note_refused_duplicate("runtime lock already held", owner.pid)

        exits = [r for r in _records(isolated_home) if r["event"] == "exit"]
        assert len(exits) == 1
        row = exits[0]
        assert row["reason"] == "refused_duplicate"
        assert row["exit_code"] == 0, "a refused duplicate is not a failed exit"
        assert row["pid"] == os.getpid(), "the life that refused, not the owner"
        assert row["boot_id"].startswith(f"gw:{os.getpid()}:"), "its own boot id, not the owner's"
        assert row["detail"]["owner_pid"] == owner.pid
        assert row["detail"]["why"] == "runtime lock already held"
    finally:
        _stop(owner)


# ------------------------------------------------------------------- console handler

def test_console_shutdown_journals_os_shutdown_then_exits(isolated_home, monkeypatch):
    _sentinel(isolated_home)
    exits: list[int] = []
    monkeypatch.setattr(console_ctrl, "_hard_exit", exits.append)
    monkeypatch.setattr(console_ctrl, "DRAIN_BUDGET_S", 0.0)

    assert console_ctrl.handle_event(console_ctrl.CTRL_SHUTDOWN_EVENT) is True
    assert exits == [0], "a session end must hard-exit after journaling"

    rows = _records(isolated_home)
    assert rows[0]["event"] == "intent" and rows[0]["reason"] == "os_shutdown"
    assert rows[0]["signal"] == "CTRL_SHUTDOWN_EVENT"
    assert rows[-1]["event"] == "exit" and rows[-1]["reason"] == "os_shutdown"
    assert "windows" == rows[-1]["requester"]

    sentinel = json.loads((isolated_home / "state" / "gateway.lifecycle.json").read_text(encoding="utf-8"))
    assert sentinel["phase"] == "exited" and sentinel["exit_reason"] == "os_shutdown"


def test_console_ctrl_c_is_journaled_but_does_not_hard_exit(isolated_home, monkeypatch):
    exits: list[int] = []
    monkeypatch.setattr(console_ctrl, "_hard_exit", exits.append)
    assert console_ctrl.handle_event(console_ctrl.CTRL_C_EVENT) is False
    assert exits == []
    assert _records(isolated_home)[0]["reason"] == "console_ctrl_c"


# ----------------------------------------------------------------- requester naming


def test_planned_stop_names_the_cli_that_wrote_the_marker(isolated_home):
    child = _spawn_sleeper()
    try:
        record = exit_record.note_planned_stop({"stopper_pid": child.pid}, signal="SIGTERM")
        assert record is not None
        assert record["reason"] == "planned_restart", "the marker's own command names restart"
        assert record["requester"], "the actor is the live CLI process, not a guess"
        assert "time.sleep(30)" in record["command"]
        assert record["signal"] == "SIGTERM"
    finally:
        _stop(child)


def test_planned_stop_with_a_dead_stopper_is_unattributed(isolated_home):
    dead = subprocess.Popen([sys.executable, "-c", "pass"])  # portable "already exited" pid
    dead.wait()
    record = exit_record.note_planned_stop({"stopper_pid": dead.pid}, signal="SIGTERM")
    assert record["requester"] == "unattributed"
    assert str(dead.pid) in record["command"]


def test_shutdown_handler_names_the_requester_from_the_marker(isolated_home, monkeypatch, caplog):
    """The production SIGTERM/planned-stop handler must log and journal the requester."""
    import types

    child = _spawn_sleeper(tag="hermes restart --yes")
    marker = isolated_home / ".gateway-planned-stop.json"
    marker.write_text(json.dumps({
        "target_pid": os.getpid(),
        "target_start_time": status_mod._get_process_start_time(os.getpid()),
        "stopper_pid": child.pid,
        "written_at": status_mod._utc_now_iso(),
    }), encoding="utf-8")
    monkeypatch.setattr(status_mod, "_get_planned_stop_marker_path", lambda: marker)
    monkeypatch.setattr(forensics, "snapshot_shutdown_context", lambda *a, **k: None)
    monkeypatch.setattr(run_mod.asyncio, "create_task", lambda coro: coro.close())

    async def _noop() -> None:
        return None

    runner = types.SimpleNamespace(
        _signal_initiated_shutdown=False, _running=True, _draining=False, stop=_noop,
    )
    handler = run_mod._start_gateway_make_shutdown_signal_handler(runner, [False])
    try:
        with caplog.at_level(logging.WARNING):
            handler(None)  # the planned-stop watcher path
        assert any("shutdown requested by" in r.message for r in caplog.records)
        intent = [r for r in _records(isolated_home) if r["event"] == "intent"][-1]
        assert intent["reason"] == "planned_restart"
        assert "time.sleep(30)" in intent["command"]
        assert not marker.exists(), "the handler must still consume the marker"
    finally:
        _stop(child)


# ------------------------------------------------------------------------ boot ids


def test_boot_id_changes_with_the_gateway_life_and_rejects_pid_reuse(isolated_home):
    _sentinel(isolated_home)  # this process stands in for the live gateway
    mine = boot_id.current_boot_id()
    assert mine.startswith(f"gw:{os.getpid()}:")

    child = _spawn_sleeper()
    try:
        from hermes_cli.process_identity import _process_create_time

        birth = _process_create_time(child.pid)
        _sentinel(isolated_home, pid=child.pid, create_time=birth, start_time=time.time())
        theirs = boot_id.current_boot_id()
        assert theirs.startswith(f"gw:{child.pid}:") and theirs != mine

        # Same pid, different birth time: a recycled PID is not the recorded life.
        _sentinel(isolated_home, pid=child.pid, create_time=1.0, start_time=1.0)
        assert boot_id.current_boot_id() == ""
    finally:
        _stop(child)
