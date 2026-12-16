test_support Change Log
=======================

UNRELEASED
----------

  * ADDED:     Pyxsim.run(expect_trap=True) for a test of code that is meant to
    trap: the run fails unless the application traps, and the tester checks the
    output, including the simulator's Unhandled exception line. It requires capfd
  * CHANGED:   Pyxsim fails a run whose captured output holds the simulator's
    Unhandled exception line, so a trap fails a test with every version of the
    tools, including those whose XSI library cannot report the application's
    result, such as XTC 15.3.1. A test that traps on purpose and passed with
    those tools now fails until it sets expect_trap=True
  * FIXED:     Output the simulator printed last, such as the Unhandled exception
    line, could be lost from Pyxsim's capture when pytest ran tests serially
  * FIXED:     Pyxsim shows why a simulation failed in the test's captured stderr
    instead of discarding it

3.0.0
-----

  * ADDED:     Pyxrun.run(echo=False) suppresses stdout replay without changing
    capture or comparison, so benchmarks need no custom quiet-execution wrapper
  * ADDED:     Pyxrun package to run or flash an application on a board, with output
    captured while it runs, deadlines, retained logs and safe teardown. Pyxrun.run()
    runs an executable and checks its output, to exit or until a given line;
    Pyxrun.Session is for multi-step tests. Based on hardware_test_tools' XcoreApp
  * ADDED:     Pyxsim.run() runs an already-built executable, matching Pyxrun.run()
  * ADDED:     Pyxsim.build() and Pyxrun.build() build the one target of an executable
    in a configured CMake build directory, for tests that build what they are about
    to run
  * ADDED:     AssertiveComparisonChecker's suppress_multidrive_messages support/param to
    ComparisonChecker
  * ADDED:     BusWire resolved-wire model for Python testbenches, including pull-up
    handling and hard-clash detection
  * ADDED:     Methods in Xsi class for getting the xsim tick frequency
  * CHANGED:   Turned into a plain python package instead of a lib
  * CHANGED:   Pyxsim CMake build uses XCommon CMake
  * CHANGED:   The way time is incremented by time_step for better floating point precision
  * CHANGED:   ComparisonChecker only prints expected output when verbosity is 2 or higher (i.e.
    -vv)
  * CHANGED:   Pyxsim prints captured simulator output when verbosity is enabled while still
    preserving output capture for tester comparisons
  * CHANGED:   ComparisonChecker verbose output uses colour to highlight expected and missing
    output
  * CHANGED:   ComparisonChecker filters suppressed output from verbose Pyxsim logs and reports
    colourised suppression counts for multidrive and ignored lines
  * DEPRECATED: Pyxsim.run_on_simulator_(); use Pyxsim.run(). The build-and-run
    Pyxsim.run_on_simulator() is unchanged
  * FIXED:     Pyxsim appargs are passed to the application; the simulator previously
    failed to start when any were given
  * FIXED:     Resolved issues with stdout/stderr capture in Pyxsim
  * FIXED:     Subprocess exit code checking in Pyxsim to properly report errors from
    failed commands
  * FIXED:     Pyxsim now joins and terminates simulator/subprocess workers on timeout to avoid
    leaking child processes
  * FIXED:     Pyxsim checks the xsim exit result after the simulation ends, so an
    application that asserts or exits non-zero is reported as a failure
  * FIXED:     Pyxsim finds the XSI library through XMOS_TOOL_PATH, with a warning,
    when XCC_EXEC_PREFIX is not set, as in tools without xcc

2.0.0
-----

  * ADDED:     Support for basic VCD tracing
  * ADDED:     NOCOVERSTART and NOCOVEREND for adding coverage exclusions
  * ADDED:     AssertiveComparisonTester, which asserts on errors rather than
    printing
  * ADDED:     Initial CMake support
  * FIXED:     Use of 32bit ports in Pyxsim

1.0.0
-----

  * Initial release
