# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""Run the internal Timing Analysis tool (XTA) on a linked executable."""

from dataclasses import dataclass
import re
import subprocess


class TimingError(Exception):
    """Analysis failed or the tool did not establish the requested bounds."""


@dataclass(frozen=True)
class Route:
    """One passing route, in script order. The bound excludes unknown waits."""

    description: str
    worst_ns: float
    unknowns: int


def _run(xe, *args, xta, timeout):
    command = [xta, "--console-basic", "-load", xe, "-config", "scale", "false", *args, "-exit"]
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, timeout=timeout)
    if re.search(r"xta: error:|Exception in thread|java\.lang\.\w+Error", result.stdout):
        raise TimingError(f"{xe}:\n{result.stdout}")
    return result


_PASS = re.compile(r"Pass(?: with (\d+) unknowns?)?, .*?Worst: (\d+(?:\.\d+)?) ns,")
_WAIT = re.compile(r"WARNING: Time taken for instruction \(0x[\da-f]+: (?:\{ )?(\w+) \(.*?pc: (0x[\da-f]+),", re.I)


def check(xe, script, *, allowed_unknowns=(), xta="xta", timeout=90):
    """Check a .xta script. Return a tuple of Route objects or raise TimingError.

    The script sets the requirements. Do not print summaries or list unknowns
    in the script: this function requests both for all routes. Unknown instruction
    times fail the check unless their mnemonics are explicitly allowed.
    """
    result = _run(xe, "-source", script, "-print", "summary", "-list", "unknowns", "*",
                  xta=xta, timeout=timeout)
    text = result.stdout

    def fail(reason):
        raise TimingError(f"{xe} ({script}): {reason}\n{text}")

    if result.returncode or "ERROR:" in text:
        fail(f"analysis failed (exit status {result.returncode})")

    routes = []
    for index, description, summary in re.findall(r"^Route\((\d+)\) (.+)\n[ \t]*(.*)$", text, re.M):
        match = _PASS.match(summary)
        if int(index) != len(routes) or not match:
            fail(f"incomplete or failed route {index}")
        routes.append(Route(description, float(match[2]), int(match[1] or 0)))
    if not routes or len(routes) != text.count("Route("):
        fail("missing or incomplete route summary")

    waits = _WAIT.findall(text)
    if len(waits) != sum(route.unknowns for route in routes) or len(waits) != text.count("WARNING: Time taken"):
        fail("unknown instruction count does not match the summary")
    for instruction, pc in waits:
        if instruction not in allowed_unknowns:
            fail(f"unexpected unknown time for {instruction} at {pc}")
    return tuple(routes)


_LABEL = re.compile(
    r"^tile\[(\d+)\], label: (.+?), pc: (0x[\da-fA-F]+), .*?"
    r"filename: (.*), line number: (\d+), exists: true$", re.M
)


def _locations(text, names):
    """Keep all inlined copies of one source location per requested name."""
    sources = {}
    locations = {}
    for tile, label, pc, source, line in _LABEL.findall(text):
        name = label.rsplit(",", 1)[-1]
        if name not in names:
            continue
        if sources.setdefault(name, (source, line)) != (source, line):
            raise ValueError(f"Ambiguous annotation {name}: {sources[name]} and {(source, line)}")
        key = int(tile), int(pc, 16)
        other = locations.setdefault(key, name)
        if other != name:
            raise ValueError(f"{other} and {name} share tile[{tile}] {pc}")
    missing = set(names) - sources.keys()
    if missing:
        raise ValueError(f"Missing annotations: {', '.join(sorted(missing))}")
    return locations


def endpoints(xe, *names, xta="xta", timeout=90):
    """Return {(tile, pc): name} for named I/O endpoints in this executable."""
    if not names:
        raise ValueError("Select at least one endpoint")
    result = _run(xe, "-list", "endpoints", xta=xta, timeout=timeout)
    if result.returncode:
        raise TimingError(f"{xe}:\n{result.stdout}")
    return _locations(result.stdout, names)


@dataclass(frozen=True)
class LoopInfo:
    """Locations for constructing a script. A probe gives no timing bound."""

    labels: dict[tuple[int, int], str]
    waits: tuple[tuple[str, int], ...]
    unbounded: tuple[tuple[str, int], ...]


def probe_loop(xe, loop, *labels, xta="xta", timeout=90):
    """Find source labels, waits and unbounded loops before timing a linked loop.

    ``waits`` contains (mnemonic, pc) and ``unbounded`` contains (backtrace, pc).
    A loop without a bound is expected here only. The caller must establish
    valid bounds for a separate check() of the same executable.
    """
    result = _run(xe, "-list", "srclabels", "-analyze", "loop", loop,
                  "-print", "summary", "-list", "unknowns", "0", xta=xta, timeout=timeout)
    text = result.stdout
    # This discovery pass deliberately sets no timing requirement. Expect
    # status 1 even if the compiler has bounded every loop.
    loops = re.findall(r"^ERROR: Loop iterations .*? are unknown, pc: (0x[\da-f]+), backtrace: (.*)$", text, re.M)
    waits = _WAIT.findall(text)
    if (result.returncode != 1 or "Fail, Timing Unspecified" not in text or text.count("Route(") != 1
            or len(loops) != text.count("ERROR:") or len(waits) != text.count("WARNING: Time taken")):
        raise TimingError(f"{xe}: unexpected loop diagnostics\n{text}")
    return LoopInfo(_locations(text, labels),
                    tuple((op, int(pc, 16)) for op, pc in waits),
                    tuple((trace.rstrip(":"), int(pc, 16)) for pc, trace in loops))
