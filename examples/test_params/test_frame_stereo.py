# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
from conftest import build_and_run


# test_params.json gives this test two channels at every level
def test_frame_stereo(channels, bits, capfd):
    build_and_run("test_frame_stereo", f"left and right samples of {bits} bits", capfd, channels=channels, bits=bits)
