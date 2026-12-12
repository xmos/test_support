# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
from conftest import build_and_run


# test_params.json gives this test a count of two at every level
def test_pair(count, size, capfd):
    build_and_run("test_pair", f"a pair of {size}-byte items", capfd, count=count, size=size)
