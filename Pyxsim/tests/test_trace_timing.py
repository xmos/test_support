# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.

from pathlib import Path
import shutil
import subprocess

import pytest

from Pyxsim.timing import periods, responses, timestamps
from Pyxsim.trace import Interrupt, interrupts, processor_events, vcd_observations
from Pyxta import endpoints


def test_shared_code():
    # A paused input on thread 1 is retried after thread 2 enters the same code.
    records = [
        b"tile[0]@1-P-DI w-p-.00080012 : ... @50\n",
        b"tile[0]@2- -DI w-p-.00080012 : ... @60\n",
        b"tile[0]@1- -DI w-p-.00080012 : ... @75\n",
        b"tile[0]@1- -SI w-p-.00080012 : ... @95\n",
    ]
    events = list(processor_events(records, {(0, 0x80012): "input"}))
    with pytest.raises(ValueError, match="Multiple producers"):
        timestamps(events, "input")
    assert timestamps(events, "input", thread=1) == [75, 95]
    assert timestamps(events, "input", thread=1, first_attempt=True) == [50, 95]
    assert timestamps(events, "input", thread=1, start=75, stop=95) == [75]
    assert timestamps(events, "input", thread=2) == [60]
    with pytest.raises(ValueError, match="Unfinished"):
        timestamps(events[:2], "input", thread=1)


def test_interrupt_reentry():
    irq = b"tile[0]@1 Interrupt on thread 1 caused by res 0x2, SPC=0x81000, SSR=0x102, V=0x82000, EV=0x2"
    lines = [
        irq + b" @20",
        b"tile[0]@1- -SI w-I-w-w-.--k-.00082000 : ... @25",
        b"tile[0]@2- -SI w-I-w-w-.--k-.00081000 : ... @30",
        b"tile[1]@1- -SI w-I-w-w-.--k-.00081000 : ... @35",
        irq + b" @90",
        b"tile[0]@1- -SI w-I-w-w-.--k-.00082000 : ... @95",
        b"tile[0]@1-P-DI w-Aiw-w-.----.00081000 : ... @160",
    ]
    assert list(interrupts(lines, tile=0, thread=1)) == [
        Interrupt(0x82000, 20, 90, False), Interrupt(0x82000, 90, 160, True)
    ]
    with pytest.raises(ValueError, match="Unfinished"):
        list(interrupts(lines[:-1], tile=0, thread=1))
    with pytest.raises(ValueError, match="Nested"):
        list(interrupts(lines[:2] + [irq.replace(b"81000", b"82004") + b" @50"], tile=0, thread=1))


def test_vcd_thread_change():
    lines = b"""$timescale
  1666 ps
$end
$var wire 32 p tile[0]_INSTRUCTION_PC $end
$var wire 8 t tile[0]_INSTRUCTION_THREAD_ID $end
$dumpvars
bxxxxxxxx t
$end
#20
b00000000000010000000000000010010 p
b00000011 t
#25
b00000000000010000000000000010100 p
""".splitlines()
    events = list(vcd_observations(lines, {(0, 0x80012): "a", (0, 0x80014): "b"}))
    assert [(e.name, e.thread, e.tick) for e in events] == [("a", 3, 33320), ("b", 3, 41650)]


def test_pairing():
    assert responses([1, 10], [2, 4, 11, 15], per_request=2) == [3, 5]
    with pytest.raises(ValueError, match="replies"):
        responses([1, 10], [4])
    with pytest.raises(ValueError, match="outstanding"):
        responses([1, 10], [11, 15])
    with pytest.raises(ValueError, match="out of order"):
        responses([1, 10], [4, 9])
    with pytest.raises(ValueError, match="increasing"):
        periods([2, 1])


@pytest.mark.skipif(not shutil.which("xta"), reason="The internal Timing Analysis tool (XTA) is not installed")
def test_ping(tmp_path):
    source = Path(__file__).resolve().parents[2] / "examples" / "pyxta" / "ping.xc"
    xe = tmp_path / "ping.xe"
    subprocess.run(["xcc", "-O3", "-g", "-target=XK-EVK-XU316", source, "-o", xe],
                   check=True, timeout=60, cwd=tmp_path)
    locations = endpoints(xe, "request", "reply", "send", "ack")
    vcd = "-o ping.vcd -tile tile[0] -instructions -tile tile[1] -instructions"
    subprocess.run(["xsim", "--max-cycles", "200000", "--trace-to", "ping.trace",
                    "--vcd-tracing", vcd, xe], check=True, timeout=30, cwd=tmp_path)
    with (tmp_path / "ping.trace").open("rb") as trace:
        events = list(processor_events(trace, locations))
    requests = timestamps(events, "request")
    replies = timestamps(events, "reply")
    assert len(requests) == len(replies) == 3
    assert all(a < b < c for a, b, c in zip(timestamps(events, "send"), replies,
                                            timestamps(events, "ack"), strict=True))
    # The responder waits 100, 150 and 200 reference ticks (six cycles per tick).
    for cycles, delay in zip(responses(requests, replies), [600, 900, 1200], strict=True):
        assert delay <= cycles < delay + 100
    assert sum(e.paused for e in events if e.name == "reply") >= 3
    with (tmp_path / "ping.vcd").open("rb") as trace:
        observations = list(vcd_observations(trace, locations))
    assert {e.tile for e in observations} == {0, 1}
    with pytest.raises(ValueError, match="VCD"):
        timestamps(observations, "reply")
