# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
from conftest import build_and_run


def test_total(count, size, capfd):
    expected = f"{count} items of {size} bytes: {count * size} bytes in total"
    build_and_run("test_total", expected, capfd, count=count, size=size)
