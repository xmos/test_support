# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""Check diagnostic handling without requiring the internal Timing Analysis tool (XTA)."""

from pathlib import Path
import shutil
import subprocess

import pytest

import Pyxta


SUMMARY = """Route(0) endpoints: start to done
    Pass with 1 unknown, Num Paths: 2, Slack: 58.3 ns, Required: 1200.0 ns, Worst: 1141.7 ns, \
Min Core Frequency: 570 MHz
Route(1) function: count
    Pass, Num Paths: 4, Slack: 8.3 ns, Required: 600.0 ns, Worst: 591.7 ns, Min Core Frequency: 591 MHz

Pass, Min Core Frequency: 591 MHz
"""
WAIT = "WARNING: Time taken for instruction (0x84138: { in (2r) ; nop (0r) }) is unknown, pc: 0x84138, backtrace: \n"


@pytest.fixture
def report(monkeypatch):
    def set_report(output, status=0):
        def run(command, **kwargs):
            return subprocess.CompletedProcess(command, status, stdout=output)
        monkeypatch.setattr(subprocess, "run", run)
    return set_report


def test_channel_wait_requires_explicit_permission(report):
    report(SUMMARY + WAIT)
    with pytest.raises(Pyxta.TimingError, match="in at 0x84138"):
        Pyxta.check("app.xe", "test.xta")
    first, second = Pyxta.check("app.xe", "test.xta", allowed_unknowns={"in"})
    assert (first.worst_ns, first.unknowns) == (1141.7, 1)
    assert (second.description, second.worst_ns, second.unknowns) == ("function: count", 591.7, 0)


@pytest.mark.parametrize("output", [
    "", SUMMARY, SUMMARY + WAIT * 2, SUMMARY + WAIT.replace("in (", "waiteu ("),
    SUMMARY.replace("Pass,", "Fail (timing violation),") + WAIT,
    SUMMARY.replace("591.7 ns", "Unresolved") + WAIT,
    SUMMARY + WAIT + "xta: error: missing label",
    SUMMARY + WAIT + 'Exception in thread "main" java.lang.AssertionError',
])
def test_incomplete_or_invalid_check(report, output):
    report(output)
    with pytest.raises(Pyxta.TimingError):
        Pyxta.check("app.xe", "test.xta", allowed_unknowns={"in"})


def test_probe_is_not_a_check(report):
    probe = "Route(0) loop: select_loop\n    No Timing Specified\n\nFail, Timing Unspecified\n"
    diagnostic = "ERROR: Loop iterations (node id: 17) are unknown, pc: 0x8214, backtrace: poll:\n"
    report(probe + WAIT, 1)
    assert not Pyxta.probe_loop("app.xe", "select_loop").unbounded
    report(probe + WAIT + diagnostic, 1)
    info = Pyxta.probe_loop("app.xe", "select_loop")
    assert info.unbounded == (("poll", 0x8214),)
    assert info.waits == (("in", 0x84138),)
    with pytest.raises(Pyxta.TimingError, match="Loop iterations"):
        Pyxta.check("app.xe", "test.xta")
    report(probe + diagnostic + "ERROR: unexpected failure", 1)
    with pytest.raises(Pyxta.TimingError):
        Pyxta.probe_loop("app.xe", "select_loop")


def test_inlined_endpoints(report):
    def record(tile, label, pc, line=10):
        return (f"tile[{tile}], label: {label}, pc: {pc}, compilation dir: /tmp, "
                f"filename: ping.xc, line number: {line}, exists: {str(pc != '0x0').lower()}\n")

    text = (record(0, "a,request", "0x18") + record(0, "b,request", "0x20") +
            record(1, "request", "0x0") + record(1, "reply", "0x18"))
    report(text)
    assert Pyxta.endpoints("app.xe", "request", "reply") == {
        (0, 24): "request", (0, 32): "request", (1, 24): "reply"}
    with pytest.raises(ValueError, match="Missing"):
        Pyxta.endpoints("app.xe", "absent")
    report(text + record(0, "reply", "0x18"))
    with pytest.raises(ValueError, match="share"):
        Pyxta.endpoints("app.xe", "request", "reply")
    report(text + record(0, "request", "0x30", 20))
    with pytest.raises(ValueError, match="Ambiguous"):
        Pyxta.endpoints("app.xe", "request")


@pytest.mark.skipif(not shutil.which("xta"), reason="The internal Timing Analysis tool (XTA) is not installed")
def test_script(tmp_path):
    example = Path(__file__).resolve().parents[2] / "examples" / "pyxta"
    xe = tmp_path / "ping.xe"
    subprocess.run(["xcc", "-O3", "-g", "-target=XK-EVK-XU316", example / "ping.xc", "-o", xe],
                   cwd=tmp_path, check=True, timeout=60)
    script = example / "ping.xta"
    routes = Pyxta.check(xe, script, allowed_unknowns={"out"})
    assert all(0 < r.worst_ns <= 500 and r.unknowns == 1 for r in routes)
    assert {tile for tile, _ in Pyxta.endpoints(xe, "request", "reply", "send")} == {0, 1}
    tight = tmp_path / "tight.xta"
    tight.write_text(script.read_text().replace("500 ns", "1 ns"))
    with pytest.raises(Pyxta.TimingError, match="timing violation"):
        Pyxta.check(xe, tight, allowed_unknowns={"out"})
