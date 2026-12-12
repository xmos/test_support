# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
from conftest import build_and_run


def test_frame(channels, bits, capfd):
    expected = f"{channels} channels of {bits} bits: {channels * bits // 8} bytes in a frame"
    build_and_run("test_frame", expected, capfd, channels=channels, bits=bits)
