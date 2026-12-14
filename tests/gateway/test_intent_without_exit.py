"""An ``intent`` with no ``exit``: the ledger's finding, and the next boot must not erase it.

Measured defect this covers (records #14/#15 of the live ledger): a life journalled
``planned_stop`` at 08:27:44 and was force-terminated 58 s later; it wrote no exit line, so the
successor booked it ``unclean_prior_life`` -- indistinguishable from a life nobody had asked to
stop. Three behaviours are asserted here, each from the records rather than from the code:

* the requester writes the exit when the dying process does not, joined to the intent by nonce and
  boot id (driven through the production ``_wait_for_gateway_exit`` against a real pid);
* a life that drains on its own still writes intent + exit, and the next boot adds nothing;
* an intent with no exit anywhere becomes ``unclean_after_request`` citing the intent -- never
  ``unclean_prior_life`` -- and ``classify_life``/``intents_without_exits`` read it as an anomaly.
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
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")]


def _exits(home: Path, pid: int | None = None) -> list[dict]:
    return [r for r in _records(home)
            if r.get("event") == "exit" and (pid is None or r.get("pid") == pid)]


def _intents(home: Path, pid: int | None = None) -> list[dict]:
    return [r for r in _records(home)
            if r.get("event") == "intent" and (pid is None or r.get("pid") == pid)]


# A throwaway "gateway life": claims the lifecycle sentinel as itself, journals the stop request the
# CLI wrote, then either sleeps past the grace (the timeout case) or drains and exits (the clean
# case). It is a plain python process -- never a real gateway -- so no live system is touched.
_CHILD = r"""
import json, os, sys, time
repo, home, mode = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, repo)
os.environ["HERMES_HOME"] = home
from gateway import exit_record
from gateway.boot_id import boot_id_for
from gateway.lifecycle_ledger import get_lifecycle_sentinel_path, mark_exited
from hermes_cli.process_identity import _process_create_time

birth = _process_create_time(os.getpid())
claimed = time.time()
sentinel = {
    "phase": "running", "pid": os.getpid(), "start_time": claimed,
    "started_at": "2026-12-06T08:27:40+00:00", "create_time": birth,
    "boot_id": boot_id_for(os.getpid(), birth, claimed),
}
path = get_lifecycle_sentinel_path()
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps(sentinel), encoding="utf-8")
intent = exit_record.note_shutdown_request(
    "python.exe",
    r"C:\tools\python.exe -I ...\hermes.exe --profile default gateway restart --detach",
    reason="planned_stop",
)
print(json.dumps({"pid": os.getpid(), "nonce": (intent or {}).get("nonce"),
                  "boot_id": sentinel["boot_id"], "birth": birth}), flush=True)
if mode == "drain":
    mark_exited(0, "planned_stop")
    sys.exit(0)
time.sleep(120)  # a drain that never finishes: only the requester can record the end
"""


def _spawn_life(home: Path, mode: str) -> tuple[subprocess.Popen, dict]:
    # The venv's ``python.exe`` is a redirector: Popen's pid is the shim, not the interpreter that
    # runs this code, so the child's own handshake pid is the one every assertion below uses.
    proc = subprocess.Popen(
        [sys.executable, "-c", _CHILD, str(REPO), str(home), mode],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    line = proc.stdout.readline()
    assert line.strip(), f"child produced no handshake: {proc.stderr.read() if proc.stderr else ''}"
    return proc, json.loads(line)


def _kill(proc: subprocess.Popen, pid: int | None = None) -> None:
    for target in filter(None, (pid, proc.pid)):
        try:
            subprocess.run(["taskkill", "/PID", str(target), "/T", "/F"],
                           capture_output=True, timeout=10, check=False)
        except Exception:
            pass
    try:
        proc.wait(timeout=10)
    except Exception:
        pass


def test_grace_expiry_writes_the_exit_the_dying_life_could_not(isolated_home, monkeypatch):
    """The timeout case, driven through production code: intent -> exit(requester, grace_expired)."""
    from gateway import status as gateway_status
    from hermes_cli import gateway as cli_gateway

    proc, claimed = _spawn_life(isolated_home, "sleep")
    try:
        monkeypatch.setattr(
            gateway_status, "get_running_pid",
            lambda *a, **k: claimed["pid"] if gateway_status._pid_exists(claimed["pid"]) else None,
        )
        exited = cli_gateway._wait_for_gateway_exit(timeout=10.0, force_after=0.5, requester="restart")
        assert exited is True, "the loop reports the process gone"
        assert proc.wait(timeout=10) is not None, "the process is gone, not just asked to stop"
        assert not gateway_status._pid_exists(claimed["pid"]), "the killed pid is gone"

        rows = _records(isolated_home)
        intents = [r for r in rows if r.get("event") == "intent" and r.get("pid") == claimed["pid"]]
        exits = _exits(isolated_home, claimed["pid"])
        assert len(intents) == 1 and len(exits) == 1, f"one intent + one exit, got {rows}"
        intent, line = intents[0], exits[0]
        assert line["observed_by"] == "requester"
        assert line["written_by"] == "requester"
        assert line["reason"] == "grace_expired"
        assert line["exit_code"] is None
        assert line["signal"] is None, "taskkill /F is TerminateProcess: nothing was signalled"
        # The pair joins on the request's own id and the life's boot id, not on a clock.
        assert line["intent_nonce"] == intent["nonce"] == claimed["nonce"]
        assert line["boot_id"] == intent["boot_id"] == claimed["boot_id"]
        assert line["detail"]["cited_intent"]["nonce"] == intent["nonce"]

        # The successor boot must add nothing: this life already has its end recorded.
        from gateway import lifecycle_ledger

        evidence = lifecycle_ledger.record_startup(home=isolated_home, defer_integrity_check=True)
        assert evidence is not None and evidence["prior_pid"] == claimed["pid"]
        assert [r["reason"] for r in _exits(isolated_home)] == ["grace_expired"], (
            "no next_boot line may overwrite an attributed kill"
        )
        assert exit_record.classify_life(
            claimed["pid"], home=isolated_home, boot_id=claimed["boot_id"], start_candidates=[claimed["birth"]]
        )["state"] == "requested_and_exited"
    finally:
        _kill(proc, claimed["pid"])


def test_a_life_that_drains_on_its_own_writes_intent_and_exit(isolated_home, monkeypatch):
    """Record 17's shape: the healthy case, where the requester must stay silent."""
    from gateway import status as gateway_status
    from hermes_cli import gateway as cli_gateway

    proc, claimed = _spawn_life(isolated_home, "drain")
    try:
        monkeypatch.setattr(gateway_status, "get_running_pid", lambda *a, **k: None)
        assert cli_gateway._wait_for_gateway_exit(timeout=5.0, force_after=0.5) is True
        assert proc.wait(timeout=10) is not None

        exits = _exits(isolated_home, claimed["pid"])
        assert len(exits) == 1 and exits[0]["observed_by"] == "mark_exited"
        assert exits[0]["exit_code"] == 0
        assert exits[0]["intent_nonce"] == claimed["nonce"], "the exit names the request it answers"
        assert [r["observed_by"] for r in _records(isolated_home)].count("requester") == 0
    finally:
        _kill(proc, claimed["pid"])


def test_an_intent_without_any_exit_is_booked_unclean_after_request(isolated_home):
    """Neither the life nor the requester recorded an end: cite the request, not the void."""
    intent = exit_record.note_shutdown_request("python.exe", "hermes gateway restart --detach",
                                               reason="planned_stop")
    assert intent is not None and intent["nonce"]

    row = exit_record.record_unclean_prior_life(
        {"prior_pid": os.getpid(), "prior_start_time": intent["start_time"],
         "prior_started_at": "2026-12-06T08:27:40+00:00", "prior_boot_id": intent["boot_id"],
         "last_heartbeat_at": "2026-12-06T08:27:21+00:00"},
        home=isolated_home,
    )
    assert row is not None
    assert row["reason"] == "unclean_after_request"
    assert row["observed_by"] == "next_boot"
    assert row["intent_nonce"] == intent["nonce"]
    assert row["detail"]["cited_intent"]["nonce"] == intent["nonce"]
    assert row["detail"]["cited_intent"]["reason"] == "planned_stop"
    assert row["detail"]["cited_intent"]["requester"] == "python.exe"
    assert "unclean_prior_life" not in [r["reason"] for r in _records(isolated_home)], (
        "the pair intent + unclean_prior_life is the finding this card removes"
    )

    # A life nobody asked about keeps the anonymous booking -- the guard is not over-broad.
    other = exit_record.record_unclean_prior_life(
        {"prior_pid": os.getpid() + 1, "prior_start_time": intent["start_time"] - 60,
         "prior_started_at": "2026-12-06T08:20:00+00:00", "prior_boot_id": "gw:other:1"},
        home=isolated_home,
    )
    assert other is not None and other["reason"] == "unclean_prior_life"


def test_a_slow_boot_is_joined_by_boot_id_not_by_the_claim_clock(isolated_home):
    """Measured on this box: birth and sentinel claim were 10.6 s apart, twenty times the tolerance."""
    intent = exit_record.note_shutdown_request("python.exe", "hermes gateway restart --detach",
                                               reason="planned_stop")
    assert intent is not None
    requester_line = exit_record.record_requester_exit(
        os.getpid(), start_time=intent["start_time"] + 10.6, actor="restart",
    )
    assert requester_line is not None
    assert requester_line["boot_id"] == intent["boot_id"]

    # The successor sees the claim clock, which is 10.6 s off the birth; it must still see the
    # requester's line and add none of its own.
    suppressed = exit_record.record_unclean_prior_life(
        {"prior_pid": os.getpid(), "prior_start_time": intent["start_time"] + 10.6,
         "prior_create_time": intent["start_time"], "prior_started_at": "2026-12-06T08:27:40+00:00",
         "prior_boot_id": intent["boot_id"]},
        home=isolated_home,
    )
    assert suppressed is None
    assert [r["reason"] for r in _exits(isolated_home)] == ["grace_expired"]


def test_a_reconstructed_end_after_a_request_is_an_anomaly_not_a_clean_stop(isolated_home):
    """Record 14/15's shape, as it stands in the live ledger: intent, then the successor's guess.

    This is the historical pair the fix cannot rewrite, so a reader must still be able to see it:
    the life asked to stop, nothing observed the end, and ``next_boot`` reconstructed it.
    """
    intent = exit_record.note_shutdown_request("python.exe", "hermes gateway stop", reason="planned_stop")
    assert intent is not None
    # A successor running with a different boot id books the prior life anonymously (pre-fix shape).
    exit_record.record_unclean_prior_life(
        {"prior_pid": os.getpid(), "prior_start_time": intent["start_time"],
         "prior_started_at": "2026-12-06T08:27:40+00:00", "prior_boot_id": intent["boot_id"]},
        home=isolated_home,
    )
    verdict = exit_record.classify_life(os.getpid(), home=isolated_home, boot_id=intent["boot_id"])
    assert verdict["state"] == "requested_end_unobserved"
    assert verdict["anomaly"] is True

    open_rows = exit_record.intents_without_exits(isolated_home)
    assert len(open_rows) == 1
    assert open_rows[0]["exit_observed_by"] == "next_boot"
    assert open_rows[0]["requested_at"] == intent["ts"]


def test_classify_life_and_open_anomalies_read_the_pair(isolated_home):
    intent = exit_record.note_shutdown_request("python.exe", "hermes gateway stop", reason="planned_stop")
    assert intent is not None

    verdict = exit_record.classify_life(os.getpid(), home=isolated_home, boot_id=intent["boot_id"])
    assert verdict["state"] == "intent_without_exit"
    assert verdict["anomaly"] is True
    assert verdict["intent"]["nonce"] == intent["nonce"]
    assert verdict["exit"] is None

    open_rows = exit_record.intents_without_exits(isolated_home)
    assert [r["pid"] for r in open_rows] == [os.getpid()]
    assert open_rows[0]["nonce"] == intent["nonce"]

    # Recording the end closes the anomaly -- and only the same life's end does.
    assert exit_record.record_exit(0, "planned_stop", observed_by="mark_exited") is not None
    assert exit_record.intents_without_exits(isolated_home) == []
    assert exit_record.classify_life(os.getpid(), home=isolated_home,
                                     boot_id=intent["boot_id"])["state"] == "requested_and_exited"
