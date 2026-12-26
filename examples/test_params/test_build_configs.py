# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
from pathlib import Path

from conftest import TEST_PARAMS


def test_build_configs():
    """This copy of test_params.cmake declares the configurations the tests run."""
    TEST_PARAMS.check_cmake(Path(__file__).parent / "test_params.cmake")
