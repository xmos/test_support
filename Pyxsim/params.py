# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""Test parameters read from one file by pytest and by CMake. Shared by Pyxsim and Pyxrun."""
import itertools
import json
import re
import subprocess
import tempfile
from pathlib import Path

_KEYS = {"config_name", "levels", "tests", "exclude"}
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_VALUE = re.compile(r"[A-Za-z0-9_.+-]+")
_FIELD = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_CMAKE_OUTPUT = "test_params:"


def _cmake_arg(text):
    """A CMake bracket argument for ``text``: CMake evaluates no part of it."""
    # More "=" than the text has, so that the text cannot end the argument.
    # CMake ignores the newline after the opening bracket.
    equals = "=" * (str(text).count("=") + 1)
    return f"[{equals}[\n{text}]{equals}]"


class Config(dict):
    """One combination of parameter values, by parameter name.

    ``name`` is the build configuration that the combination uses, and is what
    ``str()`` returns, so ``ids=str`` names pytest cases after it.
    """

    def __init__(self, name, params):
        super().__init__(params)
        self.name = name

    def __str__(self):
        return self.name


class TestParams:
    """The parameters of a set of tests, read from a JSON file that CMake reads too.

    The file gives the values of each parameter at each test level, the values
    that individual tests replace, the combinations to leave out, and how a build
    configuration is named after its parameters::

        {
            "config_name": "{count}x{size}",
            "levels": {
                "smoke":   {"count": [2],    "size": [16]},
                "default": {"count": [2, 8], "size": [16, 32]}
            },
            "exclude": [{"count": [8], "size": [32]}],
            "tests": {"test_pair": {"count": [2]}}
        }

    ``levels`` and ``config_name`` are required. Every level names the same
    parameters. A test's entry in ``tests`` replaces the values of the parameters
    it names, at every level. An entry in ``exclude`` leaves out the combinations
    in which each parameter it names has one of the values it lists. A parameter
    that ``config_name`` does not use is not a build parameter: the combinations
    that differ only in it share a build configuration. Combinations that
    differ in a build parameter must have different names.

    ``examples/test_params/test_params.cmake`` declares the same configurations
    to CMake; check_cmake() checks a copy of it against this class.
    """

    __test__ = False  # Tell pytest this is not a test class, wherever it is imported

    def __init__(self, path):
        self.path = Path(path).resolve()
        with open(self.path, encoding="utf-8") as file:
            data = json.load(file, object_pairs_hook=self._no_duplicates)
        self._check(isinstance(data, dict), "the file must hold an object")
        self._check(set(data) <= _KEYS, f"unknown keys {sorted(set(data) - _KEYS)}; expected {sorted(_KEYS)}")
        self._check("levels" in data and "config_name" in data, '"levels" and "config_name" are required')

        self._levels = data["levels"]
        self._check(isinstance(self._levels, dict) and self._levels, '"levels" must be an object with at least one level')
        self._names = None
        for level, params in self._levels.items():
            self._check_params(params, f'level "{level}"')
            if self._names is None:
                self._names = tuple(params)
                self._check(self._names, f'level "{level}" has no parameters')
            self._check(set(params) == set(self._names), f'level "{level}" does not name the same parameters as the other levels')

        self._tests = data.get("tests", {})
        self._check(isinstance(self._tests, dict), '"tests" must be an object')
        for test, params in self._tests.items():
            self._check_params(params, f'test "{test}"')

        self._exclude = data.get("exclude", [])
        self._check(isinstance(self._exclude, list), '"exclude" must be an array')
        for index, entry in enumerate(self._exclude):
            self._check_params(entry, f'"exclude" entry {index}')
            self._check(entry, f'"exclude" entry {index} names no parameters, so would leave out every combination')
            for name, values in entry.items():
                used = {str(value) for params in (*self._levels.values(), *self._tests.values())
                        for value in params.get(name, [])}
                unused = [value for value in values if str(value) not in used]
                self._check(not unused, f'"exclude" entry {index}: {name} never has the values {unused}')

        self._template = data["config_name"]
        self._check(isinstance(self._template, str), '"config_name" must be a string')
        self._check(_VALUE.fullmatch(_FIELD.sub("0", self._template)),
                    '"config_name" may hold {name} fields, letters, digits and any of _.+-')
        self._fields = tuple(dict.fromkeys(_FIELD.findall(self._template)))
        self._check(self._fields, '"config_name" uses no parameters; write each as {name}')
        self._check(set(self._fields) <= set(self._names),
                    f'"config_name" uses unknown parameters {sorted(set(self._fields) - set(self._names))}')

    @staticmethod
    def _no_duplicates(pairs):
        keys = [key for key, _ in pairs]
        repeated = sorted({key for key in keys if keys.count(key) > 1})
        if repeated:
            raise ValueError(f"key {repeated[0]!r} appears more than once in an object")
        return dict(pairs)

    def _check(self, condition, message):
        if not condition:
            raise ValueError(f"{self.path}: {message}")

    def _check_params(self, params, where):
        self._check(isinstance(params, dict), f"{where} must be an object of parameter names and their values")
        for name, values in params.items():
            self._check(_NAME.fullmatch(name), f"{where}: {name!r} is not a usable parameter name")
            self._check(self._names is None or name in self._names, f"{where}: unknown parameter {name!r}")
            self._check(isinstance(values, list) and values, f"{where}: {name} must be a non-empty array of values")
            for value in values:
                # Values become part of configuration names and CMake lists, so keep them plain
                self._check(type(value) in (int, str) and _VALUE.fullmatch(str(value)),
                            f"{where}: {name} value {value!r} must be an integer, or a string of "
                            "letters, digits and any of _.+-")
                # CMake reads a number outside this range as floating point
                self._check(type(value) is str or -2**63 <= value < 2**64,
                            f"{where}: {name} value {value} is too large for a number in CMake; write it as a string")
            texts = [str(value) for value in values]
            self._check(len(set(texts)) == len(texts), f"{where}: {name} repeats a value")

    @property
    def levels(self):
        """The names of the test levels, in file order."""
        return tuple(self._levels)

    @property
    def names(self):
        """The names of the parameters, in file order."""
        return self._names

    @property
    def tests(self):
        """The names of the tests that replace the values of some parameters."""
        return tuple(self._tests)

    def config_name(self, /, **params):
        """The name of the build configuration for a value of each build parameter."""
        return _FIELD.sub(lambda field: str(params[field.group(1)]), self._template)

    def configs(self, test=None, level=None, /, **where):
        """The combinations a test runs, each a Config: a dict of values with a ``name``.

        ``level`` selects one test level; without it the result covers every
        level, which is what CMake declares builds for. ``where`` keeps the
        combinations with the given values, such as ``core_freq=600`` for a
        build directory that holds one frequency. ``test`` and ``level`` are
        positional, so each keyword is a parameter, whatever its name.
        """
        if level is not None and level not in self._levels:
            raise ValueError(f"{self.path}: no test level {level!r}; the levels are {list(self._levels)}")
        unknown = sorted(set(where) - set(self._names))
        if unknown:
            raise ValueError(f"{self.path}: unknown parameters {unknown}")

        configs = {}
        builds = {}
        for level_name in self._levels if level is None else [level]:
            # The same order of parameters for each level, so that a
            # combination is the same key at each level
            values = {name: self._levels[level_name][name] for name in self._names}
            values.update(self._tests.get(test, {}))
            for name, wanted in where.items():
                values[name] = [value for value in values[name] if str(value) == str(wanted)]
            for combination in itertools.product(*values.values()):
                params = dict(zip(values, combination))
                if combination not in configs and not self._excluded(params):
                    config = Config(self.config_name(**params), params)
                    build = {name: str(params[name]) for name in self._fields}
                    if builds.setdefault(config.name, build) != build:
                        raise ValueError(f'{self.path}: "config_name" gives the name {config.name} to '
                                         f"{builds[config.name]} and to {build}")
                    configs[combination] = config
        return list(configs.values())

    def _excluded(self, params):
        return any(all(str(params[name]) in map(str, values) for name, values in entry.items())
                   for entry in self._exclude)

    def parametrize(self, metafunc, level=None, test=None, /, **where):
        """Parametrize a test function, from ``pytest_generate_tests(metafunc)``.

        Each parameter that the function takes as an argument, directly or
        through a fixture, receives its values from configs(). ``test`` defaults
        to the name of the function's module. As for configs(), each keyword
        is a parameter. A parameter named ``request`` is not given to the
        function: that name is a fixture of pytest. Take it from configs().
        """
        if test is None:
            test = metafunc.module.__name__.rpartition(".")[2]
        # pytest does not let a test parametrize its own fixture "request"
        names = [name for name in self._names if name in metafunc.fixturenames and name != "request"]
        if names:
            configs = self.configs(test, level, **where)
            metafunc.parametrize(names, list(dict.fromkeys(tuple(config[name] for name in names) for config in configs)))

    def check_cmake(self, cmake_file, tests=None, /, **where):
        """Check that a copy of ``test_params.cmake`` agrees with configs().

        Runs ``test_params_configs()`` from ``cmake_file`` with ``cmake -P``, for
        each of ``tests``, and raises AssertionError if it returns other
        configurations, or other parameter values for one. ``tests`` defaults to
        every test the file names and one it does not. As for configs(), each
        keyword is a parameter. Call this from a test, so that a copy which has
        fallen out of step fails the run.
        """
        cmake_file = Path(cmake_file).resolve()
        if tests is None:
            other = "any_other_test"
            while other in self._tests:
                other += "_"
            tests = [*self._tests, other]
        tests = list(tests)  # More than one use, and it can be an iterator
        where_args = "".join(f" {_cmake_arg(name)} {_cmake_arg(value)}" for name, value in where.items())
        script = "\n".join([
            "cmake_minimum_required(VERSION 3.21)",
            f"include({_cmake_arg(cmake_file.as_posix())})",
            # Not IN ITEMS with the names: LISTS and ITEMS are also keywords of foreach()
            *(f"list(APPEND fields {_cmake_arg(field)})" for field in self._fields),
            # A function for each test, so that it cannot read the values of the test before.
            # A line of the output has the index of the test: its name can have spaces.
            "function(check index test)",
            f'    test_params_configs(configs {_cmake_arg(self.path.as_posix())} "${{test}}"' + (f" WHERE{where_args})" if where else ")"),
            "    foreach(config IN LISTS configs)",
            f'        set(line "{_CMAKE_OUTPUT} ${{index}} ${{config}}")',
            "        foreach(param IN LISTS fields)",
            '            string(APPEND line " ${param}=${configs_${config}_${param}}")',
            "        endforeach()",
            '        message("${line}")',
            "    endforeach()",
            "endfunction()",
            *(f"check({index} {_cmake_arg(test)})" for index, test in enumerate(tests)),
            ""])
        with tempfile.TemporaryDirectory() as directory:
            script_file = Path(directory) / "check_test_params.cmake"
            script_file.write_text(script, encoding="utf-8")
            result = subprocess.run(["cmake", "-P", str(script_file)], capture_output=True, text=True, timeout=300)
        if result.returncode != 0:
            raise AssertionError(f"{cmake_file} failed when run for {self.path}:\n{result.stderr}")

        declared = [{} for test in tests]
        for line in result.stderr.splitlines():
            if line.startswith(_CMAKE_OUTPUT):
                index, config, *values = line[len(_CMAKE_OUTPUT):].split()
                declared[int(index)][config] = dict(value.split("=", 1) for value in values)

        differences = []
        for test, found in zip(tests, declared):
            expected = {config.name: {name: str(config[name]) for name in self._fields}
                        for config in self.configs(test, **where)}
            for config in sorted(set(expected) | set(found)):
                if config not in found:
                    differences.append(f"{test}: CMake does not declare {config}")
                elif config not in expected:
                    differences.append(f"{test}: CMake declares {config}, which no test level runs")
                elif found[config] != expected[config]:
                    differences.append(f"{test}: {config} has {found[config]} in CMake, "
                                       f"expected {expected[config]}")
        if differences:
            raise AssertionError(f"{cmake_file} does not agree with TestParams for {self.path}:\n  "
                                 + "\n  ".join(differences))
