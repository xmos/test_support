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


def test_levels_can_name_the_parameters_in_a_different_order(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "{a}_{b}",
        "levels": {"one": {"a": [1], "b": [2]}, "two": {"b": [1], "a": [2]}}}))
    # Not one combination: (1, 2) is a=1, b=2 at the first level and b=1, a=2 at the second
    assert names(params.configs()) == ["1_2", "2_1"]
    assert [dict(config) for config in params.configs()] == [{"a": 1, "b": 2}, {"a": 2, "b": 1}]
    params.check_cmake(CMAKE_FILE)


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


def test_same_name_for_different_build_values_is_an_error(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "{a}{b}",
        "levels": {"default": {"a": [1, 12], "b": [23, 3]}}}))
    # a=1, b=23 and a=12, b=3 need different builds, but both would be named 123
    with pytest.raises(ValueError, match="gives the name 123 to"):
        params.configs()
    assert names(params.configs(a=1)) == ["123", "13"]
    with pytest.raises(AssertionError, match="gives the name 123 to a=1"):
        params.check_cmake(CMAKE_FILE)
    params.check_cmake(CMAKE_FILE, a=1)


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


def test_parametrize_leaves_the_request_fixture_of_pytest(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "{request}_{a}", "levels": {"default": {"request": ["get", "put"], "a": [1, 2]}}}))
    # capfd brings "request" into the fixture names of a function
    metafunc = Metafunc("test_basic", ["capfd", "request", "a"])
    params.parametrize(metafunc)
    assert metafunc.calls == [(["a"], [(1,), (2,)])]
    assert names(params.configs(request="put")) == ["put_1", "put_2"]


def test_parametrize_names_the_test(params):
    metafunc = Metafunc("some_module", ["index"])
    params.parametrize(metafunc, "smoke", "test_zero")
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
    ({"config_name": "{a}", "levels": {"default": {"a": [2**64]}}}, "too large for a number in CMake"),
    ({"config_name": "{a}", "levels": {"default": {"a": [-2**63 - 1]}}}, "too large for a number in CMake"),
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
    params.check_cmake(CMAKE_FILE, ["test_basic", "test_zero", "test_single", "test_option"])


@pytest.mark.parametrize("limit", [600, 800, 900])
def test_cmake_where_keeps_the_same_configurations(params, limit):
    params.check_cmake(CMAKE_FILE, limit=limit)
    params.check_cmake(CMAKE_FILE, limit=limit, mode="fast")


def test_cmake_agrees_when_levels_do_not_nest_and_nothing_is_optional(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "cfg-{b}.{a}+{a}",
        "levels": {"one": {"a": [1, 3], "b": ["p"]}, "two": {"a": [2], "b": ["q", "r"]}}}))
    params.check_cmake(CMAKE_FILE)


def test_cmake_agrees_for_parameters_named_as_its_own_variables(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "{params}_{names}_{level}",
        "levels": {"default": {"params": [1, 2], "names": [3, 4], "level": ["x"]}},
        "exclude": [{"params": [1]}, {"names": [4], "params": [2]}]}))
    assert names(params.configs()) == ["2_3_x"]
    params.check_cmake(CMAKE_FILE)
    params.check_cmake(CMAKE_FILE, names=3, params=2)


@pytest.mark.parametrize("where, message", [
    ("WHERE limits 600", "WHERE names the unknown parameter limits"),
    ("WHERE limit 600 mod fast", "WHERE names the unknown parameter mod"),
    ("WHERE", "WHERE takes pairs of <param> <value>"),
    ("WHERE limit", "WHERE takes pairs of <param> <value>"),
    ("WHERE limit 600 OFF", "WHERE takes pairs of <param> <value>"),
    ("WHERE OFF 1", "WHERE names the unknown parameter OFF"),
    ("WHERE WHERE 1", "WHERE names the unknown parameter WHERE"),
    ("WHERE limit 600 limit 800", "WHERE gives limit more than once"),
    ('WHERE "limit;600" 1', "WHERE names the unknown parameter limit;600"),
    ("WHERE limit 600 mode fast limit 600", "WHERE gives limit more than once"),
    ("WHEN limit 600", "unexpected arguments WHEN;limit;600"),
])
def test_cmake_where_must_give_known_parameters_and_values(tmp_path, params, where, message):
    script = tmp_path / "where.cmake"
    script.write_text("cmake_minimum_required(VERSION 3.21)\n"
                      f"include([==[{CMAKE_FILE.as_posix()}]==])\n"
                      f"test_params_configs(configs [==[{params.path.as_posix()}]==] test_basic {where})\n")
    result = subprocess.run(["cmake", "-P", str(script)], capture_output=True, text=True)
    assert result.returncode != 0 and message in result.stderr, result.stderr
    # Python gives the same result for an unknown parameter
    with pytest.raises(AssertionError, match="WHERE names the unknown parameter limits"):
        params.check_cmake(CMAKE_FILE, limits=600)


def test_cmake_does_not_use_variables_of_the_caller(tmp_path, params):
    def configs(before):
        script = tmp_path / "caller.cmake"
        script.write_text("cmake_minimum_required(VERSION 3.21)\n"
                          f"include([==[{CMAKE_FILE.as_posix()}]==])\n{before}"
                          f"test_params_configs(configs [==[{params.path.as_posix()}]==] test_basic)\n"
                          'message("${configs}")\n')
        result = subprocess.run(["cmake", "-P", str(script)], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        return result.stderr

    assert "std_800_4_slow_off" in configs("")
    assert configs("set(where_limit 600)\nset(where_mode fast)\nset(exclude_names_0 variant)\n") == configs("")
    assert configs('set(arg_WHERE "limit;600" CACHE STRING "")\n') == configs("")


def test_cmake_takes_an_argument_with_a_semicolon_as_one_value(params):
    # Not the two filters limit=600 and mode=fast
    assert params.configs("test_basic", limit="600;mode;fast") == []
    params.check_cmake(CMAKE_FILE, limit="600;mode;fast")


@pytest.mark.parametrize("value", ["]==]", "600]==", "]=]", "\n600", "${limit}", '600"', "600 mode fast"])
def test_check_gives_each_value_to_cmake_as_it_is(params, value):
    assert params.configs("test_basic", limit=value) == []
    params.check_cmake(CMAKE_FILE, limit=value)


def test_check_takes_a_test_name_that_is_not_one_word(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "n{n}", "levels": {"default": {"n": [1, 2]}},
        "tests": {"test pair": {"n": [1]}, "a;b": {"n": [2]}, "]=]": {"n": [1, 2]}}}))
    assert names(params.configs("test pair")) == ["n1"]
    params.check_cmake(CMAKE_FILE)
    # The check still finds a difference for such a test
    copy = tmp_path / "test_params.cmake"
    copy.write_text(CMAKE_FILE.read_text().replace('"${CMAKE_MATCH_2}" PARENT_SCOPE', '"0${CMAKE_MATCH_2}" PARENT_SCOPE'))
    with pytest.raises(AssertionError, match="test pair: n1 has {'n': '01'} in CMake"):
        params.check_cmake(copy)


def test_check_does_not_use_the_values_of_the_test_before(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "n{n}", "levels": {"default": {"n": [1]}},
        "tests": {"test_first": {"n": [1]}, "test_second": {"n": [1]}}}))
    params.check_cmake(CMAKE_FILE)
    # A copy that gives the value of n only for the first test
    copy = tmp_path / "test_params.cmake"
    copy.write_text("function(test_params_configs out file test)\n"
                    "    set(${out} n1 PARENT_SCOPE)\n"
                    '    if("${test}" STREQUAL "test_first")\n'
                    "        set(${out}_n1_n 1 PARENT_SCOPE)\n"
                    "    endif()\n"
                    "endfunction()\n")
    with pytest.raises(AssertionError, match="test_second: n1 has {'n': ''} in CMake"):
        params.check_cmake(copy)


def test_cmake_takes_where_as_a_parameter_and_as_a_value(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "{WHERE}_{mode}",
        "levels": {"default": {"WHERE": ["WHERE", "x"], "mode": ["WHERE", "y"]}}}))
    assert names(params.configs(WHERE="WHERE", mode="WHERE")) == ["WHERE_WHERE"]
    params.check_cmake(CMAKE_FILE, WHERE="WHERE")
    params.check_cmake(CMAKE_FILE, mode="WHERE", WHERE="x")


def test_cmake_agrees_for_names_and_values_that_are_cmake_keywords(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "{LISTS}_{ITEMS}",
        "levels": {"default": {"LISTS": ["PARENT_SCOPE", "x"], "ITEMS": ["CACHE", "y"], "seed": [1, 2]}},
        "tests": {"LISTS": {"ITEMS": ["y"]}, "ITEMS": {"LISTS": ["PARENT_SCOPE"]}, "PARENT_SCOPE": {"seed": [1]}}}))
    # The two values of seed share each build
    assert sorted(set(names(params.configs("ITEMS")))) == ["PARENT_SCOPE_CACHE", "PARENT_SCOPE_y"]
    params.check_cmake(CMAKE_FILE)
    params.check_cmake(CMAKE_FILE, LISTS="PARENT_SCOPE")
    params.check_cmake(CMAKE_FILE, ["LISTS", "ITEMS"], LISTS="PARENT_SCOPE", ITEMS="CACHE")


def test_cmake_agrees_for_the_largest_numbers(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "n{n}",
        "levels": {"default": {"n": [2**64 - 1, -2**63, "18446744073709551616"]}}}))
    assert names(params.configs()) == ["n18446744073709551615", "n-9223372036854775808", "n18446744073709551616"]
    params.check_cmake(CMAKE_FILE)


def test_check_takes_the_tests_from_an_iterator(tmp_path, params):
    params.check_cmake(CMAKE_FILE, iter(["test_zero", "test_basic"]))
    copy = tmp_path / "test_params.cmake"
    copy.write_text("function(test_params_configs out file test)\n    set(${out} \"\" PARENT_SCOPE)\nendfunction()\n")
    with pytest.raises(AssertionError, match="test_zero: CMake does not declare std_600_0_fast_on"):
        params.check_cmake(copy, iter(["test_zero"]))


def test_check_includes_a_test_that_the_file_does_not_name(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "{a}", "levels": {"default": {"a": [1, 2]}},
        "tests": {"any_other_test": {"a": [1]}}}))
    params.check_cmake(CMAKE_FILE)
    # A copy that gives no values to a test without an entry in "tests"
    text = CMAKE_FILE.read_text()
    old = 'string(JSON array GET "${json}" levels "${level}" "${param}")'
    assert text.count(old) == 1
    copy = tmp_path / "test_params.cmake"
    copy.write_text(text.replace(old, 'set(array "[]")'))
    with pytest.raises(AssertionError, match="any_other_test_: CMake does not declare 1"):
        params.check_cmake(copy)


def test_arguments_of_the_methods_can_be_parameter_names(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "{self}_{test}_{level}_{tests}",
        "levels": {"default": {"self": [1, 2], "test": ["a"], "level": ["x", "y"], "tests": [3], "metafunc": [4, 5]}}}))
    assert params.config_name(self=1, test="a", level="x", tests=3) == "1_a_x_3"
    assert len(params.configs()) == 8
    assert names(params.configs(None, "default", self=2, level="x", metafunc=4)) == ["2_a_x_3"]
    metafunc = Metafunc("test_basic", ["level"])
    params.parametrize(metafunc, None, None, self=2, test="a", level="y")
    assert metafunc.calls == [(["level"], [("y",)])]
    params.check_cmake(CMAKE_FILE)
    params.check_cmake(CMAKE_FILE, None, self=2, test="a", level="y", tests=3, metafunc=5)


def test_cmake_stops_if_two_values_need_the_same_variable(tmp_path):
    params = TestParams(write(tmp_path, {
        "config_name": "{a}_{b_a}",
        "levels": {"default": {"a": ["x"], "b_a": ["y", "y_b"]}}}))
    assert names(params.configs()) == ["x_y", "x_y_b"]
    # b_a of the configuration x_y, and a of the configuration x_y_b
    with pytest.raises(AssertionError, match="configs_x_y_b_a is the variable of two"):
        params.check_cmake(CMAKE_FILE)
    params.check_cmake(CMAKE_FILE, b_a="y")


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
