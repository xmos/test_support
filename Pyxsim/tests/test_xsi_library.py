# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""Locating the XSI library, including tools that do not set XCC_EXEC_PREFIX."""
import os
import warnings

import pytest

if "XCC_EXEC_PREFIX" not in os.environ and "XMOS_TOOL_PATH" not in os.environ:
    pytest.skip("Pyxsim.pyxsim needs XTC Tools", allow_module_level=True)

from Pyxsim import pyxsim

LIB = "xsidevice.dll" if pyxsim.platform_is_windows() else "libxsidevice.so"


def test_xcc_exec_prefix_is_used_when_set(tmp_path):
    """XCC_EXEC_PREFIX keeps precedence, with or without a trailing separator."""
    expected = str(tmp_path / "tools" / "lib" / LIB)
    for prefix in (tmp_path / "tools" / "libexec", f"{tmp_path / 'tools' / 'libexec'}{os.sep}"):
        env = {"XCC_EXEC_PREFIX": str(prefix), "XMOS_TOOL_PATH": str(tmp_path / "other")}
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            assert pyxsim.find_xsi_lib(env) == expected


def test_falls_back_to_xmos_tool_path(tmp_path):
    """Tools without xcc set XMOS_TOOL_PATH but not XCC_EXEC_PREFIX.

    The fallback warns, naming the library it uses.
    """
    env = {"XMOS_TOOL_PATH": str(tmp_path / "tools")}
    expected = str(tmp_path / "tools" / "lib" / LIB)
    with pytest.warns(RuntimeWarning, match="XCC_EXEC_PREFIX is not set") as caught:
        assert pyxsim.find_xsi_lib(env) == expected
    assert expected in str(caught[0].message)


def test_inactive_environment_is_reported():
    with pytest.raises(KeyError, match="activate the XTC Tools environment"):
        pyxsim.find_xsi_lib({})


def test_both_variables_name_the_loaded_library():
    """In tools that set both, the fallback finds the library that was loaded."""
    if "XCC_EXEC_PREFIX" not in os.environ or "XMOS_TOOL_PATH" not in os.environ:
        pytest.skip("The active tools do not set both variables")
    with pytest.warns(RuntimeWarning):
        fallback = pyxsim.find_xsi_lib({"XMOS_TOOL_PATH": os.environ["XMOS_TOOL_PATH"]})
    assert os.path.realpath(fallback) == os.path.realpath(pyxsim.xsi_lib_path)
    assert os.path.exists(fallback)
