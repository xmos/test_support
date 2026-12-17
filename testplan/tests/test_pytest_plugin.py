# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.

from xml.etree import ElementTree


pytest_plugins = ["pytester"]


def test_testplan_marker_writes_verifies_property(pytester):
    pytester.makeconftest('pytest_plugins = ["testplan.pytest_plugin"]')
    pytester.makeini("[pytest]\njunit_family = xunit1")
    pytester.makepyfile(
        """
        import pytest

        @pytest.mark.testplan("TEST_SPEC_ONE")
        def test_example():
            pass
        """
    )
    report = pytester.path / "report.xml"

    result = pytester.runpytest("-q", f"--junitxml={report}")

    result.assert_outcomes(passed=1)
    properties = ElementTree.parse(report).findall(".//testcase/properties/property")
    assert [(prop.get("name"), prop.get("value")) for prop in properties] == [
        ("verifies", "TEST_SPEC_ONE"),
        ("outcome", "passed"),
    ]


def test_outcome_property_separates_skip_xfail_and_xpass(pytester):
    pytester.makeconftest(
        """
        import pytest

        pytest_plugins = ["testplan.pytest_plugin"]

        @pytest.fixture
        def broken_teardown():
            yield
            raise RuntimeError("teardown")
        """
    )
    pytester.makeini("[pytest]\njunit_family = xunit1")
    pytester.makepyfile(
        """
        import pytest

        def test_passed():
            pass

        def test_failed():
            assert False

        @pytest.fixture
        def broken_setup():
            raise RuntimeError("setup")

        def test_setup_error(broken_setup):
            pass

        def test_teardown_error(broken_teardown):
            pass

        @pytest.mark.skip(reason="not here")
        def test_skipped_by_mark():
            pass

        def test_skipped_in_body():
            pytest.skip("not here")

        @pytest.mark.xfail(reason="known")
        def test_xfailed():
            assert False

        @pytest.mark.xfail(reason="known", run=False)
        def test_xfailed_not_run():
            pass

        def test_xfailed_imperatively():
            pytest.xfail("known")

        @pytest.mark.xfail(reason="known")
        def test_xpassed():
            pass

        @pytest.mark.xfail(reason="known", strict=True)
        def test_xpassed_strict():
            pass
        """
    )
    report = pytester.path / "report.xml"

    pytester.runpytest("-q", f"--junitxml={report}")

    outcomes = {
        case.get("name"): [
            prop.get("value")
            for prop in case.findall("properties/property")
            if prop.get("name") == "outcome"
        ]
        for case in ElementTree.parse(report).iter("testcase")
    }
    assert outcomes == {
        "test_passed": ["passed"],
        "test_failed": ["failed"],
        "test_setup_error": ["error"],
        "test_teardown_error": ["error"],
        "test_skipped_by_mark": ["skipped"],
        "test_skipped_in_body": ["skipped"],
        "test_xfailed": ["xfailed"],
        "test_xfailed_not_run": ["xfailed"],
        "test_xfailed_imperatively": ["xfailed"],
        "test_xpassed": ["xpassed"],
        "test_xpassed_strict": ["failed"],
    }


def test_testplan_marker_rejects_missing_requirement_ids(pytester):
    pytester.makeconftest('pytest_plugins = ["testplan.pytest_plugin"]')
    pytester.makepyfile(
        """
        import pytest

        @pytest.mark.testplan()
        def test_example():
            pass
        """
    )

    result = pytester.runpytest("-q")

    assert result.ret == 4
    result.stderr.fnmatch_lines(
        ["*testplan marker requires at least one specification ID*"]
    )


TESTPLAN = """
Plan
====

.. test-spec:: First
   :id: SPEC_ONE
   :status: implemented
   :speed: 100, 400

   Body.

.. test-spec:: Second
   :id: SPEC_TWO
   :status: implemented
   :mode: fast

.. test-spec:: Not applicable
   :id: SPEC_NA
   :status: not-applicable
"""

CONFTEST = """
import pytest
from testplan.pytest_plugin import deselect_outside_testplan, spec_values

pytest_plugins = ["testplan.pytest_plugin"]

DEFAULT_SPEEDS = [100, 200]


def pytest_generate_tests(metafunc):
    if "speed" in metafunc.fixturenames:
        values = spec_values(metafunc, "speed")
        speeds = DEFAULT_SPEEDS if values is None else [int(value) for value in values]
        metafunc.parametrize("speed", speeds)


def pytest_collection_modifyitems(config, items):
    deselect_outside_testplan(config, items)
"""


def _setup_testplan(pytester, skip_not_applicable=False):
    pytester.makeconftest(CONFTEST)
    (pytester.path / "testplan.rst").write_text(TESTPLAN, encoding="utf-8")
    pytester.makeini(
        "[pytest]\n"
        "junit_family = xunit1\n"
        "testplan_files = testplan.rst\n"
        "testplan_parameters = speed mode\n"
        f"testplan_skip_not_applicable = {str(skip_not_applicable).lower()}\n"
    )


def test_testplan_marker_accepts_several_ids(pytester):
    _setup_testplan(pytester)
    pytester.makepyfile(
        """
        import pytest

        @pytest.mark.testplan("SPEC_ONE, SPEC_TWO")
        def test_comma(): pass

        @pytest.mark.testplan("SPEC_ONE", "SPEC_TWO")
        def test_args(): pass
        """
    )
    report = pytester.path / "report.xml"

    result = pytester.runpytest("-q", f"--junitxml={report}")

    result.assert_outcomes(passed=2)
    values = [
        p.get("value")
        for p in ElementTree.parse(report).findall(".//property")
        if p.get("name") == "verifies"
    ]
    assert values == ["SPEC_ONE, SPEC_TWO", "SPEC_ONE, SPEC_TWO"]


def test_testplan_marker_rejects_unknown_id(pytester):
    _setup_testplan(pytester)
    pytester.makepyfile(
        """
        import pytest

        @pytest.mark.testplan("SPEC_MISSING")
        def test_example(): pass
        """
    )

    result = pytester.runpytest("-q")

    assert result.ret == 4
    result.stderr.fnmatch_lines(["*not found in the test plan: SPEC_MISSING*"])


def test_spec_fields_select_parameters(pytester):
    _setup_testplan(pytester)
    pytester.makepyfile(
        """
        import pytest

        @pytest.mark.testplan("SPEC_ONE")
        def test_from_spec(speed): pass

        @pytest.mark.testplan("SPEC_TWO")
        def test_default(speed): pass

        def test_unlinked(speed): pass
        """
    )

    result = pytester.runpytest("-v")

    result.assert_outcomes(passed=6)
    result.stdout.fnmatch_lines_random(
        [
            "*test_from_spec?100?*PASSED*",
            "*test_from_spec?400?*PASSED*",
            "*test_default?100?*PASSED*",
            "*test_default?200?*PASSED*",
            "*test_unlinked?100?*PASSED*",
            "*test_unlinked?200?*PASSED*",
        ]
    )


def test_param_level_marks_deselect_unlisted_values(pytester):
    _setup_testplan(pytester)
    pytester.makepyfile(
        """
        import pytest

        @pytest.mark.parametrize(
            "case",
            [
                pytest.param("a", marks=pytest.mark.testplan("SPEC_ONE")),
                pytest.param("b", marks=pytest.mark.testplan("SPEC_TWO")),
            ],
        )
        def test_matrix(speed, case): pass
        """
    )

    result = pytester.runpytest("-v")

    # SPEC_ONE allows 100 and 400, so only the 100 variant of the default
    # speeds remains for case "a"; SPEC_TWO does not set speed.
    result.assert_outcomes(passed=3, deselected=1)
    result.stdout.fnmatch_lines_random(
        ["*test_matrix?100-a?*PASSED*", "*test_matrix?100-b?*PASSED*", "*test_matrix?200-b?*PASSED*"]
    )


def test_conflicting_spec_parameters_are_rejected(pytester):
    _setup_testplan(pytester)
    (pytester.path / "testplan.rst").write_text(
        TESTPLAN + "\n.. test-spec:: Other\n   :id: SPEC_THREE\n   :speed: 200\n",
        encoding="utf-8",
    )
    pytester.makepyfile(
        """
        import pytest

        @pytest.mark.testplan("SPEC_ONE, SPEC_THREE")
        def test_example(speed): pass
        """
    )

    result = pytester.runpytest("-q")

    assert result.ret != 0
    result.stdout.fnmatch_lines(["*SPEC_ONE and SPEC_THREE set different values for 'speed'*"])


def test_testplan_params_fixture(pytester):
    _setup_testplan(pytester)
    pytester.makepyfile(
        """
        import pytest

        @pytest.mark.testplan("SPEC_ONE, SPEC_TWO")
        def test_example(testplan_params):
            assert testplan_params == {"speed": ["100", "400"], "mode": ["fast"]}

        def test_unlinked(testplan_params):
            assert testplan_params == {}
        """
    )

    pytester.runpytest("-q").assert_outcomes(passed=2)


def test_not_applicable_spec_is_skipped_when_enabled(pytester):
    _setup_testplan(pytester, skip_not_applicable=True)
    pytester.makepyfile(
        """
        import pytest

        @pytest.mark.testplan("SPEC_NA")
        def test_example(): pass
        """
    )

    pytester.runpytest("-q").assert_outcomes(skipped=1)
