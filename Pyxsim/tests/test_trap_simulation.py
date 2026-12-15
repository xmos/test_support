# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""Simulate applications that exit or trap, and check how Pyxsim.run() decides them.

Needs xcc. The applications are built for the first target the tools accept,
so the tests run with both XS and VX tools.
"""
import shutil
import subprocess

import pytest

import Pyxsim
from Pyxsim.testers import ComparisonTester

pytestmark = pytest.mark.skipif(shutil.which("xcc") is None, reason="needs xcc")

SOURCES = {
    "exits": '#include <stdio.h>\nint main(void) { printf("done\\n"); return 0; }\n',
    "traps": '#include <stdio.h>\nint main(void) { printf("done\\n"); __builtin_trap(); }\n',
    "traps_mid_line": ('#include <stdio.h>\nint main(void) '
                       '{ printf("checking..."); fflush(stdout); __builtin_trap(); }\n'),
}
TARGETS = ("XK-EVK-XU316", "XK-EVK-XU416")
SIMARGS = ["--max-cycles", "20000000"]


@pytest.fixture(scope="module")
def apps(tmp_path_factory):
    folder = tmp_path_factory.mktemp("trap_apps")
    built = {}
    for name, source in SOURCES.items():
        (folder / f"{name}.c").write_text(source)
        for target in TARGETS:
            xe = folder / f"{name}.xe"
            result = subprocess.run(
                ["xcc", f"-target={target}", "-O2", f"{name}.c", "-o", xe.name],
                cwd=folder, capture_output=True, text=True, timeout=120,
            )
            if result.returncode == 0:
                built[name] = xe
                break
        else:
            pytest.fail(f"xcc could not build {name}.c for any of {TARGETS}:\n{result.stderr}")
    return built


def test_an_application_that_exits_passes(apps, capfd):
    assert Pyxsim.run(apps["exits"], ComparisonTester(["done"]), capfd=capfd, simargs=SIMARGS)


def test_an_unexpected_trap_fails_and_is_named(apps, capfd):
    assert Pyxsim.run(apps["traps"], capfd=capfd, simargs=SIMARGS) is False
    assert "The application trapped: Unhandled exception:" in capfd.readouterr().err


def test_an_expected_trap_passes_and_its_report_is_compared(apps, capfd):
    """The trap report is in the output, whether or not pytest runs in parallel."""
    tester = ComparisonTester(["done", "Unhandled exception: .*"], regexp=True)
    assert Pyxsim.run(apps["traps"], tester, capfd=capfd, simargs=SIMARGS, expect_trap=True)


def test_an_expected_trap_that_does_not_happen_fails(apps, capfd):
    assert Pyxsim.run(apps["exits"], capfd=capfd, simargs=SIMARGS, expect_trap=True) is False
    assert "expected to trap but did not" in capfd.readouterr().err


def test_a_trap_after_unterminated_output_is_still_a_trap(apps, capfd):
    """The simulator's report then continues the application's last line."""
    assert Pyxsim.run(apps["traps_mid_line"], capfd=capfd, simargs=SIMARGS) is False
    assert "The application trapped: Unhandled exception:" in capfd.readouterr().err
    tester = ComparisonTester(["checking...Unhandled exception: .*"], regexp=True)
    assert Pyxsim.run(apps["traps_mid_line"], tester, capfd=capfd, simargs=SIMARGS,
                      expect_trap=True)
