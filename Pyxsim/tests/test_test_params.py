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
    "config_name": "{variant}_{limit}_{index}_{mode}_{option}",
    "levels": {
        "smoke": {"variant": ["std"], "index": [1], "mode": ["fast", "slow"], "limit": [600], "option": ["on", "off"]},
        "default": {"variant": ["std"], "index": [1, 4], "mode": ["fast", "slow"], "limit": [600], "option": ["on", "off"]},
        "extended": {"variant": ["std"], "index": [1, 4], "mode": ["fast", "slow"], "limit": [600, 800], "option": ["on", "off"]},
    },
    "exclude": [{"mode": ["slow"], "option": ["on"]}],
    "tests": {
        "test_zero": {"index": [0]},
        "test_single": {"index": [1], "mode": ["fast"], "limit": [600]},
        "test_option": {"limit": [600, 800], "option": ["on"]},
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
    assert params.names == ("variant", "index", "mode", "limit", "option")
    assert names(params.configs("test_basic", "default")) == [
        "std_600_1_fast_on", "std_600_1_fast_off", "std_600_1_slow_off",
        "std_600_4_fast_on", "std_600_4_fast_off", "std_600_4_slow_off"]


def test_config_is_the_parameter_values_and_the_name(params):
    config = params.configs("test_basic", "smoke")[0]
    assert config == {"variant": "std", "index": 1, "mode": "fast", "limit": 600, "option": "on"}
    assert config.name == str(config) == "std_600_1_fast_on"
    assert params.config_name(**config) == config.name


def test_test_replaces_values_at_every_level(params):
    assert params.tests == ("test_zero", "test_single", "test_option")
    for level in params.levels:
        assert {config["index"] for config in params.configs("test_zero", level)} == {0}
    assert names(params.configs("test_single", "extended")) == ["std_600_1_fast_on", "std_600_1_fast_off"]
    # A level's own values do not narrow what the test asks for
    assert names(params.configs("test_option", "smoke")) == ["std_600_1_fast_on", "std_800_1_fast_on"]


def test_exclude_leaves_out_matching_combinations(params):
    assert all((config["mode"], config["option"]) != ("slow", "on") for config in params.configs("test_basic"))
    assert any(config["mode"] == "slow" for config in params.configs("test_basic"))


def test_without_a_level_every_level_is_covered_once(params):
    every = names(params.configs("test_basic"))
    assert len(every) == len(set(every)) == 12
    for level in params.levels:
        assert set(names(params.configs("test_basic", level))) <= set(every)
    assert set(every) == set(names(params.configs("test_basic", "extended")))


def test_levels_need_not_nest(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "{a}_{b}",
        "levels": {"one": {"a": [1], "b": [1]}, "two": {"a": [2], "b": [2]}}}))
    # Not the four combinations of every value: only those some level runs
    assert names(params.configs()) == ["1_1", "2_2"]


def test_where_keeps_the_combinations_with_a_value(params):
    assert {config["limit"] for config in params.configs("test_basic", limit=800)} == {800}
    assert names(params.configs("test_basic", limit="800")) == names(params.configs("test_basic", limit=800))
    assert params.configs("test_single", limit=800) == []
    assert params.configs("test_basic", "default", limit=800) == []
    assert len(params.configs("test_basic", limit=600)) + len(params.configs("test_basic", limit=800)) == 12


def test_parameter_outside_the_name_shares_a_configuration(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "n{count}",
        "levels": {"default": {"count": [2, 8], "seed": [1, 2, 3]}}}))
    configs = params.configs()
    assert len(configs) == 6
    assert sorted(set(names(configs))) == ["n2", "n8"]
    params.check_cmake(CMAKE_FILE)


def test_unknown_level_or_parameter_is_an_error(params):
    with pytest.raises(ValueError, match="no test level 'nightly'"):
        params.configs("test_basic", "nightly")
    with pytest.raises(ValueError, match="unknown parameters"):
        params.configs("test_basic", limits=600)


class Metafunc:
    def __init__(self, module, fixturenames):
        self.module = SimpleNamespace(__name__=module)
        self.fixturenames = fixturenames
        self.calls = []

    def parametrize(self, argnames, argvalues):
        self.calls.append((argnames, argvalues))


def test_parametrize_gives_a_function_the_parameters_it_takes(params):
    metafunc = Metafunc("tests.test_zero", ["capfd", "option", "index", "mode"])
    params.parametrize(metafunc, "default")
    assert metafunc.calls == [(["index", "mode", "option"], [(0, "fast", "on"), (0, "fast", "off"), (0, "slow", "off")])]


def test_parametrize_does_not_repeat_values_of_the_parameters_taken(params):
    metafunc = Metafunc("test_basic", ["mode"])
    params.parametrize(metafunc, "extended", limit=600)
    assert metafunc.calls == [(["mode"], [("fast",), ("slow",)])]


def test_parametrize_leaves_other_functions_alone(params):
    metafunc = Metafunc("test_basic", ["capfd"])
    params.parametrize(metafunc)
    assert metafunc.calls == []


def test_parametrize_names_the_test(params):
    metafunc = Metafunc("some_module", ["index"])
    params.parametrize(metafunc, "smoke", test="test_zero")
    assert metafunc.calls == [(["index"], [(0,)])]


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
    params.check_cmake(CMAKE_FILE, tests=["test_basic", "test_zero", "test_single", "test_option"])


@pytest.mark.parametrize("limit", [600, 800, 900])
def test_cmake_where_keeps_the_same_configurations(params, limit):
    params.check_cmake(CMAKE_FILE, limit=limit)
    params.check_cmake(CMAKE_FILE, limit=limit, mode="fast")


def test_cmake_agrees_when_levels_do_not_nest_and_nothing_is_optional(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "cfg-{b}.{a}+{a}",
        "levels": {"one": {"a": [1, 3], "b": ["p"]}, "two": {"a": [2], "b": ["q", "r"]}}}))
    params.check_cmake(CMAKE_FILE)


def test_cmake_agrees_for_the_example():
    TestParams(EXAMPLE / "test_params.json").check_cmake(CMAKE_FILE)


@pytest.mark.parametrize("old, new, difference", [
    ("if(excluded)", "if(FALSE)", "CMake declares std_600_1_slow_on, which no test level runs"),
    ('GET "${json}" tests "${test}" "${param}")', 'GET "${json}" tests "none" "${param}")',
     "test_zero: CMake does not declare std_600_0_fast_on"),
    ('"${CMAKE_MATCH_2}" PARENT_SCOPE', '"0${CMAKE_MATCH_2}" PARENT_SCOPE', "expected {'variant': 'std'"),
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
    assert built == ["test_pair_2x16", "test_pair_2x32",
                     "test_total_1x16", "test_total_1x32", "test_total_2x16",
                     "test_total_2x32", "test_total_8x16"]
