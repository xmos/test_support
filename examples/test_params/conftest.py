# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
from pathlib import Path

import Pyxsim
from Pyxsim import testers

# The parameters of every test here. test_params.cmake declares the builds
# from the same file.
TEST_PARAMS = Pyxsim.TestParams(Path(__file__).parent / "test_params.json")


def pytest_addoption(parser):
    parser.addoption("--testlevel", choices=TEST_PARAMS.levels, default="default",
                     help="the test level to run")


def pytest_generate_tests(metafunc):
    # Give each test the values of the parameters it takes as arguments
    TEST_PARAMS.parametrize(metafunc, metafunc.config.getoption("testlevel"))


def build_and_run(test, expected, capfd, **params):
    """Build the configuration of a test for these parameters and check what it prints."""
    config = TEST_PARAMS.config_name(**params)
    xe = Path(__file__).parent / test / "bin" / config / f"{test}_{config}.xe"
    Pyxsim.build(xe)
    assert Pyxsim.run(xe, testers.ComparisonTester(expected), capfd=capfd)
