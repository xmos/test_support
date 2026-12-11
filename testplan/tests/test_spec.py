# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.

import enum

import pytest

from testplan.spec import TestplanError, load_testplan, parse_testplan_text, value_text


def test_parse_fields_and_parameters():
    specs = parse_testplan_text(
        """
Heading
=======

.. req:: Not a test spec
   :id: REQ_ONE

.. test-spec:: Timing test
   :id: SPEC_ONE
   :status: implemented
   :tags: timing, start
   :specifies: REQ_ONE
   :speed: 1000,
      12500
   :build_type: Release

   :not_a_field: this is body text

   Body text.
"""
    )

    assert len(specs) == 1
    spec = specs[0]
    assert (spec.id, spec.title, spec.status, spec.line) == ("SPEC_ONE", "Timing test", "implemented", 8)
    assert spec.parameters == {"speed": ["1000", "12500"], "build_type": ["Release"]}


def test_nested_directive():
    specs = parse_testplan_text(
        ".. only:: html\n\n   .. test-spec:: Nested\n      :id: SPEC_NESTED\n      :speed: 1\n"
    )
    assert [(s.id, s.parameters) for s in specs] == [("SPEC_NESTED", {"speed": ["1"]})]


def test_missing_id_is_an_error():
    with pytest.raises(TestplanError, match="has no :id:"):
        parse_testplan_text(".. test-spec:: No id\n   :status: planned\n")


def test_duplicate_id_across_files(tmp_path):
    for name in ("a.rst", "b.rst"):
        (tmp_path / name).write_text(".. test-spec:: T\n   :id: SPEC_DUP\n", encoding="utf-8")
    with pytest.raises(TestplanError, match="already defined"):
        load_testplan([tmp_path / "a.rst", tmp_path / "b.rst"])


def test_merge_parameters(tmp_path):
    path = tmp_path / "plan.rst"
    path.write_text(
        ".. test-spec:: A\n   :id: SPEC_A\n   :speed: 1, 2\n\n"
        ".. test-spec:: B\n   :id: SPEC_B\n   :speed: 1, 2\n   :mode: x\n\n"
        ".. test-spec:: C\n   :id: SPEC_C\n   :speed: 3\n",
        encoding="utf-8",
    )
    testplan = load_testplan([path])

    assert testplan.parameters(["SPEC_A", "SPEC_B"]) == {"speed": ["1", "2"], "mode": ["x"]}
    assert testplan.parameters(["SPEC_B"], ["mode"]) == {"mode": ["x"]}
    with pytest.raises(TestplanError, match="different values for 'speed'"):
        testplan.parameters(["SPEC_A", "SPEC_C"])


def test_value_text():
    class Mode(enum.Enum):
        SHIM = "shim"

    assert value_text(Mode.SHIM) == "shim"
    assert value_text(12500) == "12500"
