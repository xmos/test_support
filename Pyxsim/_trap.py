# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""Notice when a simulated application traps, on every version of the tools.

The simulator reports a trap by printing ``Unhandled exception: <type>, data:
<value>`` on stdout. Only some tools also return a non-zero XSI result for it,
so Pyxsim looks for the report in the output it captures.
"""
import ctypes
import os
import re

# The whole report, so that other output which starts the same way is not one. It
# continues whatever line the application left unterminated.
_REPORT = re.compile(r"Unhandled exception: [A-Za-z_][A-Za-z0-9_]*, data: 0x[0-9a-fA-F]+\b")


def flush_c_stdio():
    """Flush stdio buffers of the C library that the XSI library prints through.

    A simulation worker ends with os._exit(), which discards them, losing output
    the simulator printed last, such as a trap report.
    """
    if os.name == "nt":
        names = ("ucrtbase", "msvcrt")
    else:
        names = (None,)
    for name in names:
        try:
            ctypes.CDLL(name).fflush(None)
        except (OSError, AttributeError):
            pass


def find_trap(lines):
    """Return the simulator's first trap report in the captured output, or None."""
    for line in lines:
        report = _REPORT.search(line)
        if report:
            return report.group()
    return None


def trap_problem(trap, expect_trap):
    """Return why a run fails for trapping or for not trapping, or None if it does not."""
    if expect_trap and trap is None:
        return "The application was expected to trap but did not"
    if trap is not None and not expect_trap:
        return f"The application trapped: {trap}"
    return None
