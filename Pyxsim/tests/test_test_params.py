# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""TestParams, and its agreement with the CMake file that reads the same parameters.

XTC Tools and XSI are required for package imports; the CMake checks run
``cmake -P`` and compile nothing, except the example at the end.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import Pyxrun
import Pyxsim
from Pyxsim import TestParams

EXAMPLE = Path(__file__).parents[2] / "examples" / "test_params"
CMAKE_FILE = EXAMPLE / "test_params.cmake"

PARAMS = {
    "config_name": "{arch}_{freq}_{ep}_{speed}_{hbw}",
    "levels": {
        "smoke": {"arch": ["xs3"], "ep": [1], "speed": ["HS", "FS"], "freq": [600], "hbw": ["on", "off"]},
        "default": {"arch": ["xs3"], "ep": [1, 4], "speed": ["HS", "FS"], "freq": [600], "hbw": ["on", "off"]},
        "extended": {"arch": ["xs3"], "ep": [1, 4], "speed": ["HS", "FS"], "freq": [600, 800], "hbw": ["on", "off"]},
    },
    "exclude": [{"speed": ["FS"], "hbw": ["on"]}],
    "tests": {
        "test_control": {"ep": [0]},
        "test_crc": {"ep": [1], "speed": ["HS"], "freq": [600]},
        "test_iso_hbw": {"freq": [600, 800], "hbw": ["on"]},
    },
}


def write(tmp_path, data):
    path = tmp_path / "test_params.json"
    path.write_text(data if isinstance(data, str) else json.dumps(data))
    return path


@pytest.fixture
def params(tmp_path):
    return TestParams(write(tmp_path, PARAMS))


def names(configs):
    return [config.name for config in configs]


def test_exported_by_both_packages():
    assert Pyxrun.TestParams is Pyxsim.TestParams and Pyxrun.Config is Pyxsim.Config


def test_level_gives_every_combination_in_file_order(params):
    assert params.levels == ("smoke", "default", "extended")
    assert params.names == ("arch", "ep", "speed", "freq", "hbw")
    assert names(params.configs("test_bulk", "default")) == [
        "xs3_600_1_HS_on", "xs3_600_1_HS_off", "xs3_600_1_FS_off",
        "xs3_600_4_HS_on", "xs3_600_4_HS_off", "xs3_600_4_FS_off"]


def test_config_is_the_parameter_values_and_the_name(params):
    config = params.configs("test_bulk", "smoke")[0]
    assert config == {"arch": "xs3", "ep": 1, "speed": "HS", "freq": 600, "hbw": "on"}
    assert config.name == str(config) == "xs3_600_1_HS_on"
    assert params.config_name(**config) == config.name


def test_test_replaces_values_at_every_level(params):
    assert params.tests == ("test_control", "test_crc", "test_iso_hbw")
    for level in params.levels:
        assert {config["ep"] for config in params.configs("test_control", level)} == {0}
    assert names(params.configs("test_crc", "extended")) == ["xs3_600_1_HS_on", "xs3_600_1_HS_off"]
    # A level's own values do not narrow what the test asks for
    assert names(params.configs("test_iso_hbw", "smoke")) == ["xs3_600_1_HS_on", "xs3_800_1_HS_on"]


def test_exclude_leaves_out_matching_combinations(params):
    assert all((config["speed"], config["hbw"]) != ("FS", "on") for config in params.configs("test_bulk"))
    assert any(config["speed"] == "FS" for config in params.configs("test_bulk"))


def test_without_a_level_every_level_is_covered_once(params):
    every = names(params.configs("test_bulk"))
    assert len(every) == len(set(every)) == 12
    for level in params.levels:
        assert set(names(params.configs("test_bulk", level))) <= set(every)
    assert set(every) == set(names(params.configs("test_bulk", "extended")))


def test_levels_need_not_nest(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "{a}_{b}",
        "levels": {"one": {"a": [1], "b": [1]}, "two": {"a": [2], "b": [2]}}}))
    # Not the four combinations of every value: only those some level runs
    assert names(params.configs()) == ["1_1", "2_2"]


def test_where_keeps_the_combinations_with_a_value(params):
    assert {config["freq"] for config in params.configs("test_bulk", freq=800)} == {800}
    assert names(params.configs("test_bulk", freq="800")) == names(params.configs("test_bulk", freq=800))
    assert params.configs("test_crc", freq=800) == []
    assert params.configs("test_bulk", "default", freq=800) == []
    assert len(params.configs("test_bulk", freq=600)) + len(params.configs("test_bulk", freq=800)) == 12


def test_parameter_outside_the_name_shares_a_configuration(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "{channels}ch",
        "levels": {"default": {"channels": [2, 8], "seed": [1, 2, 3]}}}))
    configs = params.configs()
    assert len(configs) == 6
    assert sorted(set(names(configs))) == ["2ch", "8ch"]
    params.check_cmake(CMAKE_FILE)


def test_unknown_level_or_parameter_is_an_error(params):
    with pytest.raises(ValueError, match="no test level 'nightly'"):
        params.configs("test_bulk", "nightly")
    with pytest.raises(ValueError, match="unknown parameters"):
        params.configs("test_bulk", frequency=600)


class Metafunc:
    def __init__(self, module, fixturenames):
        self.module = SimpleNamespace(__name__=module)
        self.fixturenames = fixturenames
        self.calls = []

    def parametrize(self, argnames, argvalues):
        self.calls.append((argnames, argvalues))


def test_parametrize_gives_a_function_the_parameters_it_takes(params):
    metafunc = Metafunc("tests.test_control", ["capfd", "hbw", "ep", "speed"])
    params.parametrize(metafunc, "default")
    assert metafunc.calls == [(["ep", "speed", "hbw"], [(0, "HS", "on"), (0, "HS", "off"), (0, "FS", "off")])]


def test_parametrize_does_not_repeat_values_of_the_parameters_taken(params):
    metafunc = Metafunc("test_bulk", ["speed"])
    params.parametrize(metafunc, "extended", freq=600)
    assert metafunc.calls == [(["speed"], [("HS",), ("FS",)])]


def test_parametrize_leaves_other_functions_alone(params):
    metafunc = Metafunc("test_bulk", ["capfd"])
    params.parametrize(metafunc)
    assert metafunc.calls == []


def test_parametrize_names_the_test(params):
    metafunc = Metafunc("some_module", ["ep"])
    params.parametrize(metafunc, "smoke", test="test_control")
    assert metafunc.calls == [(["ep"], [(0,)])]


LEVEL = {"a": [1, 2], "b": ["x"]}


@pytest.mark.parametrize("data, message", [
    ("[]", "must hold an object"),
    ({"levels": {"default": LEVEL}}, '"levels" and "config_name" are required'),
    ({"config_name": "{a}", "levels": {}}, "at least one level"),
    ({"config_name": "{a}", "levels": {"default": LEVEL}, "test": {}}, "unknown keys"),
    ({"config_name": "{a}", "levels": {"one": LEVEL, "two": {"a": [1]}}}, "same parameters"),
    ({"config_name": "{a}", "levels": {"default": {"a": []}}}, "non-empty array"),
    ({"config_name": "{a}", "levels": {"default": {"a": 1}}}, "non-empty array"),
    ({"config_name": "{a}", "levels": {"default": {"a": [True]}}}, "must be an integer"),
    ({"config_name": "{a}", "levels": {"default": {"a": [1.5]}}}, "must be an integer"),
    ({"config_name": "{a}", "levels": {"default": {"a": ["x;y"]}}}, "must be an integer"),
    ({"config_name": "{a}", "levels": {"default": {"a": [1, "1"]}}}, "repeats a value"),
    ({"config_name": "{a}", "levels": {"default": {"a b": [1]}}}, "not a usable parameter name"),
    ({"config_name": "{a}", "levels": {"default": LEVEL}, "tests": {"test_x": {"c": [1]}}}, "unknown parameter 'c'"),
    ({"config_name": "{a}", "levels": {"default": LEVEL}, "exclude": [{"c": [1]}]}, "unknown parameter 'c'"),
    ({"config_name": "{a}", "levels": {"default": LEVEL}, "exclude": [{}]}, "names no parameters"),
    ({"config_name": "{a}", "levels": {"default": LEVEL}, "exclude": [{"b": ["y"]}]}, "never has the values"),
    ({"config_name": "fixed", "levels": {"default": LEVEL}}, "uses no parameters"),
    ({"config_name": "{a}_{c}", "levels": {"default": LEVEL}}, "unknown parameters"),
    ({"config_name": "{a} {b}", "levels": {"default": LEVEL}}, '"config_name" may hold'),
    ({"config_name": "{a:02}", "levels": {"default": LEVEL}}, '"config_name" may hold'),
    ('{"config_name": "{a}", "levels": {"default": {"a": [1]}},'
     ' "tests": {"test_x": {"a": [1]}, "test_x": {"a": [1]}}}', "'test_x' appears more than once"),
])
def test_file_mistakes_are_reported(tmp_path, data, message):
    with pytest.raises(ValueError, match=message):
        TestParams(write(tmp_path, data))


def test_mistake_names_the_file(tmp_path):
    path = write(tmp_path, {"levels": {}})
    with pytest.raises(ValueError, match=str(path.resolve())):
        TestParams(path)


def test_cmake_declares_the_same_configurations(params):
    params.check_cmake(CMAKE_FILE)
    params.check_cmake(CMAKE_FILE, tests=["test_bulk", "test_control", "test_crc", "test_iso_hbw"])


@pytest.mark.parametrize("freq", [600, 800, 900])
def test_cmake_where_keeps_the_same_configurations(params, freq):
    params.check_cmake(CMAKE_FILE, freq=freq)
    params.check_cmake(CMAKE_FILE, freq=freq, speed="HS")


def test_cmake_agrees_when_levels_do_not_nest_and_nothing_is_optional(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "cfg-{b}.{a}+{a}",
        "levels": {"one": {"a": [1, 3], "b": ["p"]}, "two": {"a": [2], "b": ["q", "r"]}}}))
    params.check_cmake(CMAKE_FILE)


def test_cmake_agrees_for_the_example():
    TestParams(EXAMPLE / "test_params.json").check_cmake(CMAKE_FILE)


@pytest.mark.parametrize("old, new, difference", [
    ("if(excluded)", "if(FALSE)", "CMake declares xs3_600_1_FS_on, which no test level runs"),
    ('GET "${json}" tests "${test}" "${param}")', 'GET "${json}" tests "none" "${param}")',
     "test_control: CMake does not declare xs3_600_0_HS_on"),
    ('"${CMAKE_MATCH_2}" PARENT_SCOPE', '"0${CMAKE_MATCH_2}" PARENT_SCOPE', "expected {'arch': 'xs3'"),
])
def test_copy_that_has_fallen_out_of_step_fails_the_check(tmp_path, params, old, new, difference):
    text = CMAKE_FILE.read_text()
    assert text.count(old) == 1
    copy = tmp_path / "test_params.cmake"
    copy.write_text(text.replace(old, new))
    with pytest.raises(AssertionError, match=difference):
        params.check_cmake(copy)


def test_cmake_error_fails_the_check(tmp_path, params):
    copy = tmp_path / "test_params.cmake"
    copy.write_text("message(FATAL_ERROR \"broken copy\")\n")
    with pytest.raises(AssertionError, match="broken copy"):
        params.check_cmake(copy)


def test_example_builds_and_runs_what_its_parameters_give(tmp_path):
    """Configure the example with XCommon CMake, then run its smoke and default levels."""
    # A copy, so that a run leaves nothing in the repository
    example = tmp_path / "test_support" / "examples" / "test_params"
    shutil.copytree(EXAMPLE, example, ignore=shutil.ignore_patterns("build", "bin", "__pycache__", "logs"))
    subprocess.run(["cmake", "-G", "Unix Makefiles", "-S", str(example), "-B", str(example / "build")],
                   check=True, capture_output=True, text=True)
    for level, passed in (("smoke", 3), ("default", 8)):
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--testlevel={level}"],
            cwd=example, capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr
        assert f"{passed} passed" in result.stdout
    # Only the configurations the tests ran were built
    built = sorted(xe.stem for xe in example.glob("test_*/bin/*/*.xe"))
    assert built == ["test_frame_1ch_16bit", "test_frame_1ch_32bit", "test_frame_2ch_16bit",
                     "test_frame_2ch_32bit", "test_frame_8ch_16bit",
                     "test_frame_stereo_2ch_16bit", "test_frame_stereo_2ch_32bit"]
