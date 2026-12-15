# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""How Pyxsim decides a run in which the application traps, without simulating.

XTC Tools and XSI are required for package imports; no simulation is launched.
"""
import ctypes
import sys
import warnings
from types import SimpleNamespace

import pytest

import Pyxsim
from Pyxsim._trap import find_trap
from Pyxsim.pyxsim import ResultError
from Pyxsim.testers import ComparisonTester, TestError

TRAP = "Unhandled exception: ECALL, data: 0x00000000"


def test_report_is_found_wherever_it_is_in_the_output():
    assert find_trap(["ready", TRAP, "later"]) == TRAP
    # The report continues a line the application left unterminated
    assert find_trap([f"checking...{TRAP}"]) == TRAP
    assert find_trap(["Unhandled exception: ILLEGAL_INSTRUCTION, data: 0x00000c00"]) is not None
    assert find_trap(["ready", "done"]) is None


@pytest.mark.parametrize("line", [
    "Unhandled exceptions are reported elsewhere",
    "Unhandled exception: handled by application",
    "Unhandled exception: ECALL",
    "Unhandled exception: ECALL, data: none",
    "Unhandled exception: ECALL, data: 0x00000000G",
    "Unhandled exception: ECALL, data: 0x",
])
def test_output_that_only_resembles_a_report_is_not_a_trap(line):
    assert find_trap([line]) is None
    assert find_trap([line, TRAP]) == TRAP


@pytest.fixture
def simulator(monkeypatch):
    """Stands in for the simulation: prints the given output and reports success."""
    state = SimpleNamespace(output=["ready"], success=True, options=None)

    def execute(xe, threads, **options):
        state.options = options
        print("\n".join(state.output))
        return state.success

    monkeypatch.setattr(Pyxsim, "run_with_pyxsim", execute)
    return state


def test_a_run_without_a_trap_passes(simulator, capfd):
    assert Pyxsim.run("test.xe", ComparisonTester(["ready"]), capfd=capfd) is True
    assert simulator.options["expect_trap"] is False


@pytest.mark.parametrize("with_tester", [False, True])
def test_an_unexpected_trap_fails_and_is_named(simulator, capfd, with_tester):
    simulator.output = ["ready", TRAP]
    tester = SimpleNamespace(run=lambda lines: pytest.fail("must not compare a failed run"))
    assert Pyxsim.run("test.xe", tester if with_tester else None, capfd=capfd) is False
    assert f"The application trapped: {TRAP}" in capfd.readouterr().err


def test_an_expected_trap_passes_and_the_tester_sees_its_report(simulator, capfd):
    simulator.output = ["ready", TRAP]
    seen = []
    tester = SimpleNamespace(run=lambda lines: seen.extend(lines) or True)
    assert Pyxsim.run("test.xe", tester, capfd=capfd, expect_trap=True) is True
    assert seen == ["ready", TRAP]
    assert simulator.options["expect_trap"] is True


def test_an_expected_trap_does_not_excuse_a_wrong_output(simulator, capfd):
    simulator.output = ["unexpected", TRAP]
    assert Pyxsim.run("test.xe", ComparisonTester(["ready", TRAP]), capfd=capfd,
                      expect_trap=True) is False


def test_an_expected_trap_that_does_not_happen_fails(simulator, capfd):
    tester = SimpleNamespace(run=lambda lines: pytest.fail("must not compare a failed run"))
    assert Pyxsim.run("test.xe", tester, capfd=capfd, expect_trap=True) is False
    assert "expected to trap but did not" in capfd.readouterr().err


def test_a_failed_simulation_that_trapped_is_named(simulator, capfd):
    """Tools that report a result fail the simulation itself; the trap is still named."""
    simulator.output, simulator.success = ["ready", TRAP], False
    assert Pyxsim.run("test.xe", capfd=capfd) is False
    assert f"The application trapped: {TRAP}" in capfd.readouterr().err


def test_expecting_a_trap_needs_the_output_captured(simulator):
    with pytest.raises(ValueError, match="capfd is required with expect_trap"):
        Pyxsim.run("test.xe", expect_trap=True)
    assert simulator.options is None


def test_output_stays_captured_for_a_caller_without_a_tester(simulator, capfd):
    simulator.output = ["ready", "done"]
    assert Pyxsim.run("test.xe", capfd=capfd) is True
    assert capfd.readouterr().out.splitlines() == ["ready", "done"]


def test_legacy_runner_accepts_expect_trap(simulator, capfd):
    simulator.output = ["ready", TRAP]
    tester = SimpleNamespace(run=lambda lines: "checked")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        assert Pyxsim.run_on_simulator_("test.xe", tester, capfd=capfd,
                                        expect_trap=True) == "checked"
        assert Pyxsim.run_on_simulator_("test.xe", tester, capfd=capfd) is False


class FakeBackend:
    """Stands in for Xsi: ends with the given error, as for a non-zero result."""

    error = None
    terminated = False

    def __init__(self, *args, **kwargs):
        pass

    def register_simthread(self, thread):
        pass

    def register_plugin(self, plugin):
        pass

    def run(self):
        if self.error:
            raise self.error

    def terminate(self):
        FakeBackend.terminated = True


@pytest.fixture
def backend(monkeypatch):
    monkeypatch.setattr(Pyxsim.pyxsim, "Xsi", FakeBackend)
    monkeypatch.delenv("XSI_ENDPOINT", raising=False)
    FakeBackend.error, FakeBackend.terminated = None, False
    return FakeBackend


def test_worker_accepts_a_non_zero_result_only_when_a_trap_is_expected(backend):
    backend.error = ResultError("Simulation returned non-zero result: 3")
    Pyxsim.do_run_pyxsim("test.xe", [], [], [], expect_trap=True)
    assert backend.terminated
    with pytest.raises(ResultError):
        Pyxsim.do_run_pyxsim("test.xe", [], [], [])


def test_worker_does_not_excuse_other_failures_when_a_trap_is_expected(backend):
    """Such as an exception in a simulator thread of the test's own."""
    backend.error = TestError("Simthread encountered an exception")
    with pytest.raises(TestError, match="Simthread"):
        Pyxsim.do_run_pyxsim("test.xe", [], [], [], expect_trap=True)
    assert backend.terminated


@pytest.mark.skipif(sys.platform == "win32", reason="relies on fork and the C library's printf")
def test_worker_keeps_what_the_simulator_printed_last(monkeypatch, capfd, tmp_path):
    """Output still in the C library's buffer when the worker ends is not lost."""
    class PrintsThroughC(FakeBackend):
        def run(self):
            ctypes.CDLL(None).printf(b"printed last, still buffered\n")

    monkeypatch.setattr(Pyxsim.pyxsim, "Xsi", PrintsThroughC)
    monkeypatch.delenv("XSI_ENDPOINT", raising=False)
    assert Pyxsim.run_with_pyxsim(str(tmp_path / "test.xe"), [], simargs=[], timeout=30)
    assert "printed last, still buffered" in capfd.readouterr().out


@pytest.mark.parametrize("verbosity", [0, 1, 2])
def test_run_reports_why_execution_failed(simulator, monkeypatch, capfd, verbosity):
    """The worker's reason stays, as written, in the captured stderr that pytest reports."""
    reason = "Traceback:\n    indented line\n\nSimulator timed out\n"

    def execute(xe, threads, **options):
        print("partial output")
        sys.stderr.write(reason)
        return False

    monkeypatch.setattr(Pyxsim, "run_with_pyxsim", execute)
    tester = SimpleNamespace(run=lambda lines: pytest.fail("must not compare a failed run"))
    assert Pyxsim.run("test.xe", tester, capfd=capfd, verbosity=verbosity) is False
    assert capfd.readouterr().err == reason


def test_expecting_a_trap_from_a_remote_simulation_is_rejected(monkeypatch, capfd):
    """Its output is not seen here, so a trap could never be found."""
    monkeypatch.setenv("XSI_ENDPOINT", "localhost:1234")
    monkeypatch.setattr(Pyxsim, "_simulate", lambda *args: pytest.fail("must not simulate"))
    with pytest.raises(ValueError, match="expect_trap is not supported for a remote simulation"):
        Pyxsim.run("test.xe", capfd=capfd, expect_trap=True)
