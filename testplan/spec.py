# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""Read ``test-spec`` directives from reStructuredText test plans.

The parser deliberately does not depend on Sphinx: pytest must be able to read
the test plan before the documentation (which consumes the test results) is
built. It understands the subset of directive syntax used by test plans: a
``.. test-spec:: Title`` line followed by an indented field list.
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping

# Fields with a fixed meaning to sphinx-needs. Every other field on a
# test specification is a project-specific parameter.
STANDARD_FIELDS = frozenset(
    {
        "id",
        "status",
        "tags",
        "specifies",
        "verifies",
        "derives",
        "links",
        "collapse",
        "hide",
        "layout",
        "style",
        "template",
        "pre_template",
        "post_template",
        "constraints",
        "duration",
        "completion",
        "delete",
        "jinja_content",
    }
)

_DIRECTIVE_RE = re.compile(r"^(?P<indent>[ \t]*)\.\.[ \t]+test-spec::[ \t]*(?P<title>.*)$")
_FIELD_RE = re.compile(r"^:(?P<name>[A-Za-z0-9_-]+):(?:[ \t]+(?P<value>.*))?$")


class TestplanError(ValueError):
    """A test plan, or a reference to it, is invalid."""

    __test__ = False


@dataclass(frozen=True)
class TestSpec:
    """One ``test-spec`` directive from a test plan."""

    __test__ = False  # not a pytest test class

    id: str
    title: str
    status: str | None
    fields: Mapping[str, str]
    path: Path
    line: int

    @property
    def parameters(self) -> dict[str, list[str]]:
        """Project-specific fields, each split into its comma separated values."""
        return {
            name: split_values(value)
            for name, value in self.fields.items()
            if name not in STANDARD_FIELDS
        }

    @property
    def location(self) -> str:
        return f"{self.path}:{self.line}"


@dataclass
class Testplan:
    """All test specifications read from one or more test plan files."""

    __test__ = False  # not a pytest test class

    specs: dict[str, TestSpec] = field(default_factory=dict)

    def __contains__(self, spec_id: str) -> bool:
        return spec_id in self.specs

    def __getitem__(self, spec_id: str) -> TestSpec:
        return self.specs[spec_id]

    def get(self, spec_id: str) -> TestSpec | None:
        return self.specs.get(spec_id)

    def parameters(self, spec_ids: Iterable[str], names: Iterable[str] | None = None) -> dict[str, list[str]]:
        """Merge the parameters of several test specifications.

        A parameter set by more than one specification must have the same values
        in each; otherwise the test cannot satisfy them all and a TestplanError
        is raised. Unknown specification IDs are ignored here: callers validate
        IDs separately so they can report the test that used them.
        """
        wanted = None if names is None else set(names)
        merged: dict[str, list[str]] = {}
        source: dict[str, str] = {}
        for spec_id in spec_ids:
            spec = self.specs.get(spec_id)
            if spec is None:
                continue
            for name, values in spec.parameters.items():
                if wanted is not None and name not in wanted:
                    continue
                if name in merged and merged[name] != values:
                    raise TestplanError(
                        f"test specifications {source[name]} and {spec_id} set "
                        f"different values for '{name}': "
                        f"{', '.join(merged[name])} and {', '.join(values)}"
                    )
                merged[name] = values
                source[name] = spec_id
        return merged


def split_values(value: str) -> list[str]:
    """Split a comma separated field value, dropping empty entries."""
    return [part.strip() for part in value.split(",") if part.strip()]


def value_text(value: object) -> str:
    """The text a pytest parameter value is written as in a test plan."""
    if isinstance(value, enum.Enum):
        return str(value.value)
    return str(value)


def _indent_width(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def parse_testplan_text(text: str, path: Path | str = "<string>") -> list[TestSpec]:
    """Parse every ``test-spec`` directive in one reStructuredText document."""
    path = Path(path)
    lines = text.splitlines()
    specs = []
    index = 0
    while index < len(lines):
        match = _DIRECTIVE_RE.match(lines[index])
        if match is None:
            index += 1
            continue

        directive_line = index + 1
        directive_indent = len(match.group("indent"))
        title = match.group("title").strip()
        fields: dict[str, str] = {}
        field_indent = None
        current = None
        index += 1

        # The field list directly follows the directive line and ends at the
        # first blank line or at a line that is not part of it.
        while index < len(lines):
            line = lines[index]
            if not line.strip():
                break
            indent = _indent_width(line)
            if indent <= directive_indent:
                break
            stripped = line.strip()
            field_match = _FIELD_RE.match(stripped)
            if field_match and (field_indent is None or indent == field_indent):
                field_indent = indent
                current = field_match.group("name")
                if current in fields:
                    raise TestplanError(f"{path}:{index + 1}: field '{current}' is repeated")
                fields[current] = (field_match.group("value") or "").strip()
            elif current is not None and indent > field_indent:
                # Continuation of a field value over several lines.
                fields[current] = f"{fields[current]} {stripped}".strip()
            else:
                break
            index += 1

        spec_id = fields.get("id")
        if not spec_id:
            raise TestplanError(f"{path}:{directive_line}: test-spec '{title}' has no :id:")
        specs.append(
            TestSpec(
                id=spec_id,
                title=title,
                status=fields.get("status"),
                fields=fields,
                path=path,
                line=directive_line,
            )
        )
    return specs


def load_testplan(paths: Iterable[Path | str]) -> Testplan:
    """Read the test specifications from one or more test plan files."""
    testplan = Testplan()
    for path in paths:
        path = Path(path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise TestplanError(f"cannot read test plan {path}: {exc}") from exc
        for spec in parse_testplan_text(text, path):
            if spec.id in testplan.specs:
                raise TestplanError(
                    f"{spec.location}: test-spec ID {spec.id} is already defined at "
                    f"{testplan.specs[spec.id].location}"
                )
            testplan.specs[spec.id] = spec
    return testplan
