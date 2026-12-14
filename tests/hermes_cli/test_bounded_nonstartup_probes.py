"""The unbounded-drain class outside the startup paths: clipboard, dashboard scans, launchd.

``subprocess.run(timeout=)`` kills only the direct child on ``TimeoutExpired``, then drains the
captured pipes with **no** deadline, so a descendant holding the inherited stdout handle keeps the
caller waiting for ever. On an interactive paste that reads as a frozen app; a wedged
``ps``/``taskkill``/``launchctl`` stalls ``hermes dashboard --stop`` or a gateway restart.

The fixture is the real ``.exe`` stub from ``tests/_fixtures/fake_git``: it sleeps **and starts a
grandchild that inherits the caller's stdout**, so the drain can never reach EOF. Every converted
funnel is asserted to come back inside its bound — as ``None``/``TimeoutExpired``/a failure answer,
never as a hang.

``frozen pastes and stuck stops``: the clip tool, the ``ps`` scan and ``launchctl`` are all spawned
on paths a user is waiting on, so the bound is the product behaviour, not just hygiene.
"""

from __future__ import annotations

import subprocess
import time
from types import SimpleNamespace

import pytest

from hermes_cli import clipboard, dashboard_procs, gateway_launchd, gateway_launchd_runtime
from tests._fixtures.fake_git import install_stub, prepend_path, stub_available
from tests.hermes_cli.test_bounded_startup_probes import SLACK_S, _assert_tree_gone, _reap

pytestmark = [pytest.mark.platforms("windows"),
              pytest.mark.spawns_gateway_lookalike]  # the stub probe is named ps/taskkill/launchctl

requires_stub = pytest.mark.skipif(not stub_available(),
                                   reason="needs the .NET Framework C# compiler shipped with Windows")


@pytest.fixture
def probe_bin(tmp_path):
    """Factory: ``probe_bin("launchctl")`` -> a compiled stub exe named launchctl.exe."""
    def factory(name: str) -> "object":
        return install_stub(tmp_path / "fake-bin", name)

    return factory


# ── clipboard (an interactive paste must never freeze) ───────────────────


@requires_stub
def test_clipboard_probe_reads_a_wedge_as_no_answer(probe_bin):
    from hermes_cli import clipboard as clip

    exe = probe_bin("wl-paste")
    started = time.monotonic()
    assert clip._probe([str(exe), "--sleep=600000"], 1, lambda result: True) is False
    elapsed = time.monotonic() - started

    assert elapsed < 1.0 + SLACK_S, f"clipboard._probe took {elapsed:.2f}s for a 1s bound"
    _assert_tree_gone(exe, "clipboard._probe")

    # The same funnel still reads a well-behaved tool's exit code.
    assert clip._probe([str(exe), "--exit=0"], 10, lambda result: result.returncode == 0) is True
    assert clip._probe([str(exe), "--exit=3"], 10, lambda result: result.returncode == 0) is False
    _reap(exe)


@requires_stub
def test_ps_clipboard_tries_every_strategy_inside_its_bound(probe_bin):
    """Three strategies, three bounds: the paste fails instead of hanging on the first one."""
    exe = probe_bin("powershell")
    started = time.monotonic()
    assert clipboard._ps_clipboard(str(exe), 1, "Windows") is False
    elapsed = time.monotonic() - started

    # Each strategy gets its bound plus the 1s drain its tree-kill allows.
    assert elapsed < 3 * (1.0 + 1.5) + SLACK_S, f"3 clipboard strategies took {elapsed:.2f}s"
    _assert_tree_gone(exe, "clipboard._ps_clipboard")
    _reap(exe)


@requires_stub
def test_write_clipboard_text_gives_up_within_the_bound(probe_bin, monkeypatch):
    exe = probe_bin("pbcopy")
    monkeypatch.setattr(clipboard, "_WRITE_TIMEOUT_S", 1)
    monkeypatch.setattr(clipboard, "_write_clipboard_commands",
                        lambda data: [([str(exe), "--sleep=600000"], {})])

    started = time.monotonic()
    assert clipboard.write_clipboard_text("hello") is False
    elapsed = time.monotonic() - started

    assert elapsed < 1.0 + SLACK_S, f"write_clipboard_text took {elapsed:.2f}s for a 1s bound"
    _assert_tree_gone(exe, "write_clipboard_text")
    _reap(exe)


def test_write_clipboard_text_still_pipes_the_utf8_bytes(monkeypatch):
    """The conversion must not lose the payload: binary mode, exact bytes, on stdin."""
    seen: dict = {}

    def fake_probe(argv, **kwargs):
        seen["argv"] = argv
        seen.update(kwargs)
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(clipboard, "bounded_probe_run", fake_probe)
    # The pbcopy shape: a pipe payload rather than a stdin-less argument string.
    monkeypatch.setattr(clipboard, "_write_clipboard_commands",
                        lambda data: [(["pbcopy"], {"input": data})])

    assert clipboard.write_clipboard_text("héllo") is True
    assert seen["argv"] == ["pbcopy"]
    assert seen["input"] == "héllo".encode()
    assert seen["text"] is False  # binary: no newline translation, no decode


@requires_stub
def test_pipe_to_file_is_bounded_and_takes_the_tree_with_it(probe_bin, tmp_path):
    """``stdout=<file>`` cannot use ``bounded_probe_run`` (it always captures), so this is the
    ``Popen`` + ``kill_and_drain`` form: bounded wait, tree-kill on the miss, same exception."""
    exe = probe_bin("wl-paste")
    dest = tmp_path / "out.png"

    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        clipboard._pipe_to_file([str(exe), "--sleep=600000"], dest, timeout=1)
    elapsed = time.monotonic() - started

    assert elapsed < 1.0 + SLACK_S, f"_pipe_to_file took {elapsed:.2f}s for a 1s bound"
    _assert_tree_gone(exe, "clipboard._pipe_to_file")

    # A well-behaved backend streams into the file; a non-zero exit still raises CalledProcessError.
    assert clipboard._pipe_to_file([str(exe), "--exit=0"], dest, timeout=10) is True
    with pytest.raises(subprocess.CalledProcessError):
        clipboard._pipe_to_file([str(exe), "--exit=3"], dest, timeout=10)
    _reap(exe)


# ── dashboard_procs (a dashboard sweep must not wedge) ───────────────────


@requires_stub
def test_dashboard_process_scan_is_bounded(probe_bin, monkeypatch):
    exe = probe_bin("ps")
    prepend_path(monkeypatch, exe.parent)
    # The ps branch is POSIX-only. Only this module's view of sys is replaced: patching the real
    # sys.platform would also route the tree-kill through POSIX signal code on a Windows host.
    monkeypatch.setattr(dashboard_procs, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(dashboard_procs, "_SCAN_TIMEOUT_S", 1)

    started = time.monotonic()
    assert dashboard_procs._iter_process_table() == []
    elapsed = time.monotonic() - started

    assert elapsed < 1.0 + SLACK_S, f"the ps scan took {elapsed:.2f}s for a 1s bound"
    _assert_tree_gone(exe, "dashboard_procs._iter_process_table")
    _reap(exe)


@requires_stub
def test_dashboard_descendant_scan_falls_back_to_root_only(probe_bin, monkeypatch):
    """A wedged ``ps -A -o pid=,ppid=,tty=`` reads as "no descendants" (root-only kill), not a hang."""
    exe = probe_bin("ps")
    prepend_path(monkeypatch, exe.parent)
    monkeypatch.setattr(dashboard_procs, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(dashboard_procs, "_SCAN_TIMEOUT_S", 1)

    started = time.monotonic()
    assert dashboard_procs._posix_descendants([4242]) == {}
    elapsed = time.monotonic() - started

    assert elapsed < 1.0 + SLACK_S, f"_posix_descendants took {elapsed:.2f}s for a 1s bound"
    _assert_tree_gone(exe, "dashboard_procs._posix_descendants")
    _reap(exe)


@requires_stub
def test_windows_taskkill_wedge_is_a_failed_stop(probe_bin, monkeypatch):
    """``taskkill`` hanging must land in the ``failed`` list, which ``--stop`` reports and exits on.

    ``taskkill`` is resolved by ``CreateProcess`` from System32 *before* PATH, so the stub cannot
    stand in by name: the seam swaps argv[0] for the stub and hands the rest to the real bounded
    probe, which keeps the production bounds, tree-kill and drain under test.
    """
    exe = probe_bin("taskkill")
    orig_probe = dashboard_procs.bounded_probe_run
    monkeypatch.setattr(dashboard_procs, "bounded_probe_run",
                        lambda argv, **kw: orig_probe([str(exe), *argv[1:]], **kw))
    monkeypatch.setattr(dashboard_procs, "_KILL_TIMEOUT_S", 1)
    monkeypatch.setattr("hermes_cli._subprocess_compat.pid_is_hermes", lambda *a, **k: True)
    monkeypatch.setattr("gateway.status.get_process_start_time", lambda pid: 1)

    killed: list[int] = []
    failed: list[tuple[int, str]] = []
    started = time.monotonic()
    dashboard_procs._kill_pids_windows([4242], killed, failed)
    elapsed = time.monotonic() - started

    assert killed == []
    assert failed and failed[0][0] == 4242 and "timed out" in failed[0][1]
    assert elapsed < 1.0 + SLACK_S, f"taskkill took {elapsed:.2f}s for a 1s bound"
    _assert_tree_gone(exe, "dashboard_procs._kill_pids_windows")
    _reap(exe)


@requires_stub
def test_windows_taskkill_still_reports_a_successful_stop(probe_bin, monkeypatch):
    exe = probe_bin("taskkill")
    orig_probe = dashboard_procs.bounded_probe_run
    monkeypatch.setattr(dashboard_procs, "bounded_probe_run",
                        lambda argv, **kw: orig_probe([str(exe), *argv[1:]], **kw))
    monkeypatch.setenv("FAKE_PROBE_MODE", "exit:0")
    monkeypatch.setattr("hermes_cli._subprocess_compat.pid_is_hermes", lambda *a, **k: True)
    monkeypatch.setattr("gateway.status.get_process_start_time", lambda pid: 1)

    killed: list[int] = []
    failed: list[tuple[int, str]] = []
    dashboard_procs._kill_pids_windows([4242], killed, failed)

    assert (killed, failed) == ([4242], [])
    _reap(exe)


# ── launchd (a restart must not stall on a wedged launchctl) ─────────────


@requires_stub
def test_launchctl_funnel_keeps_the_completed_process_contract(probe_bin):
    """A bounded miss is ``TimeoutExpired`` (never a silent ``None``), and ``check=True`` still
    raises ``CalledProcessError`` — the two contracts every launchd caller already handles."""
    exe = probe_bin("launchctl")

    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        gateway_launchd._run_bounded([str(exe), "print", "gui/501/x"], timeout=1)
    elapsed = time.monotonic() - started
    assert elapsed < 1.0 + SLACK_S, f"_run_bounded took {elapsed:.2f}s for a 1s bound"
    _assert_tree_gone(exe, "gateway_launchd._run_bounded")

    ok = gateway_launchd._run_bounded([str(exe), "--exit=0"], timeout=10)
    assert ok.returncode == 0 and "fake-probe" in ok.stdout

    with pytest.raises(subprocess.CalledProcessError) as captured:
        gateway_launchd._run_bounded([str(exe), "--exit=3"], timeout=10, check=True)
    assert captured.value.returncode == 3 and "fake-probe" in (captured.value.stdout or "")

    # A call that never captured keeps the ``None`` streams ``subprocess.run`` gave it.
    with pytest.raises(subprocess.CalledProcessError) as uncaptured:
        gateway_launchd._run_bounded([str(exe), "--exit=3"], timeout=10, check=True, capture=False)
    assert (uncaptured.value.stdout, uncaptured.value.stderr) == (None, None)

    with pytest.raises(FileNotFoundError):
        gateway_launchd._run_bounded(["hermes-no-such-launchctl"], timeout=5)
    _reap(exe)


@requires_stub
def test_supervised_pid_probe_reads_a_wedge_as_no_process(probe_bin, monkeypatch):
    """``launchctl list`` hanging must read as "launchd runs nothing", not as a stalled scan."""
    exe = probe_bin("launchctl")
    prepend_path(monkeypatch, exe.parent)

    started = time.monotonic()
    assert gateway_launchd._launchctl_supervised_pid("ai.hermes.gateway") is None
    elapsed = time.monotonic() - started

    assert elapsed < 10.0 + SLACK_S, f"_launchctl_supervised_pid took {elapsed:.2f}s for a 10s bound"
    _assert_tree_gone(exe, "gateway_launchd._launchctl_supervised_pid")
    _reap(exe)


@requires_stub
def test_runtime_launchctl_reads_a_wedge_as_no_answer(probe_bin, monkeypatch):
    """The startup-path job poll must come back ``None`` (keep polling), never block the boot."""
    exe = probe_bin("launchctl")
    prepend_path(monkeypatch, exe.parent)

    started = time.monotonic()
    assert gateway_launchd_runtime._launchctl("print", "gui/501/x", timeout=1) is None
    elapsed = time.monotonic() - started

    assert elapsed < 1.0 + SLACK_S, f"runtime _launchctl took {elapsed:.2f}s for a 1s bound"
    assert gateway_launchd_runtime._launchctl("print", "gui/501/x", timeout=0) is None
    _assert_tree_gone(exe, "gateway_launchd_runtime._launchctl")
    _reap(exe)


@requires_stub
def test_runtime_gateway_job_falls_back_to_the_wrapper_pid(probe_bin, monkeypatch):
    """``pgrep -P`` hanging leaves the wrapper pid, so a startup-failure report still has an id."""
    exe = probe_bin("pgrep")
    prepend_path(monkeypatch, exe.parent)
    job = gateway_launchd_runtime.GatewayJob("gui/501/x", time.monotonic() + 1.0)

    started = time.monotonic()
    job._record_gateway_pid(4321)
    elapsed = time.monotonic() - started

    assert job.pid == 4321
    assert elapsed < 1.0 + SLACK_S, f"_record_gateway_pid took {elapsed:.2f}s for a 1s budget"
    _assert_tree_gone(exe, "gateway_launchd_runtime._record_gateway_pid")
    _reap(exe)
