# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""Link pytest JUnit tests to authored test specifications.

``@pytest.mark.testplan("SPEC_ID")`` records which test specification a test
verifies. When the ``testplan_files`` ini option names the test plan, the
plugin also:

- rejects marks that name a specification missing from the test plan;
- makes the project-specific fields of each specification available, so a
  project's ``pytest_generate_tests`` can parametrize from them
  (:func:`spec_values`) and its ``pytest_collection_modifyitems`` can drop
  variants the specification does not list (:func:`deselect_outside_testplan`);
- provides the ``testplan_params`` fixture with those fields for the test body;
- optionally skips tests whose specification is ``not-applicable``.

Every test also gets an ``outcome`` JUnit property: ``passed``, ``failed``,
``error``, ``skipped``, ``xfailed`` or ``xpassed``. JUnit XML writes an xfail
as a skip and a (non-strict) xpass as a pass, so without it a report cannot
tell those apart.

ini options::

    testplan_files = ../doc/rst/testplan.rst
    testplan_parameters = speed build_type shim
    testplan_skip_not_applicable = true
"""

from __future__ import annotations

from typing import Collection, Iterable

import pytest

from .spec import Testplan, TestplanError, load_testplan, value_text

_TESTPLAN_KEY = pytest.StashKey["Testplan | None"]()


def pytest_addoption(parser):
    parser.addini(
        "testplan_files",
        type="paths",
        default=[],
        help="reStructuredText test plans whose test-spec directives the testplan marker refers to",
    )
    parser.addini(
        "testplan_parameters",
        type="args",
        default=[],
        help="test-spec fields that select values of pytest parameters of the same name",
    )
    parser.addini(
        "testplan_skip_not_applicable",
        type="bool",
        default=False,
        help="skip tests whose test specification has status not-applicable",
    )


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "testplan(*specification_ids): link a test result to one or more authored test specifications",
    )
    files = config.getini("testplan_files")
    try:
        config.stash[_TESTPLAN_KEY] = load_testplan(files) if files else None
    except TestplanError as exc:
        raise pytest.UsageError(f"testplan: {exc}") from exc


def get_testplan(config) -> Testplan | None:
    """The loaded test plan, or None when ``testplan_files`` is not set."""
    return config.stash.get(_TESTPLAN_KEY, None)


def testplan_parameter_names(config) -> list[str]:
    return list(config.getini("testplan_parameters"))


def marker_spec_ids(marker) -> list[str]:
    """Specification IDs of a testplan marker.

    IDs may be given as separate arguments or comma separated in one string.
    """
    if marker.kwargs:
        raise ValueError("testplan marker accepts specification IDs as positional arguments only")
    ids = []
    for arg in marker.args:
        if not isinstance(arg, str):
            raise ValueError("testplan specification IDs must be strings")
        ids.extend(part.strip() for part in arg.split(",") if part.strip())
    if not ids:
        raise ValueError("testplan marker requires at least one specification ID")
    return list(dict.fromkeys(ids))


def spec_ids(node) -> list[str]:
    """Specification IDs linked to a test item or function definition."""
    marker = node.get_closest_marker("testplan")
    return [] if marker is None else marker_spec_ids(marker)


def spec_parameters(node, names: Iterable[str] | None = None) -> dict[str, list[str]]:
    """Merged project-specific fields of the specifications linked to ``node``."""
    testplan = get_testplan(node.config)
    if testplan is None:
        return {}
    try:
        return testplan.parameters(spec_ids(node), names)
    except (TestplanError, ValueError) as exc:
        raise pytest.UsageError(f"{node.nodeid}: {exc}") from exc


def spec_values(metafunc, name: str) -> list[str] | None:
    """Values the linked test specifications give for parameter ``name``.

    For use in ``pytest_generate_tests``; returns None when no linked
    specification sets the parameter, so the caller uses its default.
    Only marks on the test function itself are visible here: marks applied
    through ``pytest.param(..., marks=...)`` are handled after collection by
    :func:`deselect_outside_testplan`.
    """
    return spec_parameters(metafunc.definition, [name]).get(name)


def deselect_outside_testplan(config, items, ignore: Collection[str] = ()) -> None:
    """Deselect parametrized variants whose values their specification does not list.

    Applies to the parameters named by the ``testplan_parameters`` ini option,
    except those in ``ignore`` (for example parameters a command-line option
    has overridden). Values are compared as text; enum members compare by value.
    """
    names = [name for name in testplan_parameter_names(config) if name not in ignore]
    if get_testplan(config) is None or not names:
        return

    kept, removed = [], []
    for item in items:
        params = getattr(getattr(item, "callspec", None), "params", {})
        allowed = spec_parameters(item, names)
        if any(
            name in params and value_text(params[name]) not in values
            for name, values in allowed.items()
        ):
            removed.append(item)
        else:
            kept.append(item)

    if removed:
        config.hook.pytest_deselected(items=removed)
        items[:] = kept


OUTCOME_PROPERTY = "outcome"


def report_outcome(report) -> str | None:
    """Outcome a test phase report settles, or None when the phase leaves it open.

    A passing setup or teardown settles nothing; a failing one is an error, as
    in JUnit XML. A skip or pass with ``wasxfail`` is an xfail or an xpass; a
    strict xpass is reported by pytest as a failure.
    """
    xfail = hasattr(report, "wasxfail")
    if report.failed:
        return "failed" if report.when == "call" else "error"
    if report.skipped:
        return "xfailed" if xfail else "skipped"
    if report.when == "call":
        return "xpassed" if xfail else "passed"
    return None


def _set_property(properties: list, name: str, value: str) -> None:
    properties[:] = [prop for prop in properties if prop[0] != name]
    properties.append((name, value))


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    report = (yield).get_result()
    outcome = report_outcome(report)
    if outcome is None:
        return
    # JUnit XML writes the properties of the teardown report, which copies
    # item.user_properties when it is made; a teardown error arrives after that.
    _set_property(item.user_properties, OUTCOME_PROPERTY, outcome)
    if report.when == "teardown":
        _set_property(report.user_properties, OUTCOME_PROPERTY, outcome)


@pytest.fixture
def testplan_params(request) -> dict[str, list[str]]:
    """Project-specific fields of the test's specifications, as lists of strings."""
    return spec_parameters(request.node)


def pytest_collection_modifyitems(config, items):
    testplan = get_testplan(config)
    skip_not_applicable = config.getini("testplan_skip_not_applicable")
    errors = []

    for item in items:
        marker = item.get_closest_marker("testplan")
        if marker is None:
            continue

        try:
            ids = marker_spec_ids(marker)
        except ValueError as exc:
            errors.append(f"{item.nodeid}: {exc}")
            continue

        if testplan is not None:
            unknown = [spec_id for spec_id in ids if spec_id not in testplan]
            if unknown:
                errors.append(
                    f"{item.nodeid}: testplan specification ID not found in the test plan: "
                    f"{', '.join(unknown)}"
                )
                continue
            if skip_not_applicable:
                not_applicable = [
                    spec_id for spec_id in ids if testplan[spec_id].status == "not-applicable"
                ]
                if not_applicable:
                    item.add_marker(
                        pytest.mark.skip(
                            reason=f"test specification not applicable: {', '.join(not_applicable)}"
                        )
                    )

        # sphinx-test-reports reads one property per name and splits it on commas.
        item.user_properties.append(("verifies", ", ".join(ids)))

    if errors:
        raise pytest.UsageError("\n".join(errors))
