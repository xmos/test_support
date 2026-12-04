# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""What a mutant is, for each language xmutate knows.

A language is a set of rules. Each rule is a pattern and what to put in its
place, and every rule is written so that the result still compiles: an
operator is only swapped for another that fits in the same place, a number is
only changed as a whole literal, never inside a name. A mutant that does not
compile costs a build and says nothing about the tests.

For one line, a language gives its mutants in order of preference: the first
is the one most worth trying if only one can be. Running the first of every
line, then the second of every line, covers a file evenly however few are
run.

To add a language, add a ``Language`` to ``LANGUAGES``.
"""
import ast
import re

_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'')
_NUMBER = r"(?<![\w.])(\d+)(?![\w.])"
_HEX = r"(?<![\w.])0[xX]([0-9a-fA-F]+)(?![\w.])"


def _plus_one(m):
    return str(int(m.group(1)) + 1)


def _to_zero_or_one(m):
    return "1" if int(m.group(1)) == 0 else "0"


def _hex_plus_one(m):
    digits = m.group(1)
    return "0x" + format(int(digits, 16) + 1, "X" if digits.isupper() else "x")


class Rule:
    """One kind of change: wherever ``pattern`` matches in the code of a
    line, each of ``replacements`` in turn. A replacement is text, with
    ``\\1`` for a group, or a function of the match."""

    def __init__(self, name, pattern, *replacements):
        self.name, self.pattern, self.replacements = name, re.compile(pattern), replacements

    def apply(self, line, code, most=2):
        """Each (preference, changed line) this rule makes of a line. ``code``
        is the line with what is not code blanked out, so that nothing is
        changed inside a string or a comment. At most ``most`` places on the
        line are used."""
        out = []
        for n, replacement in enumerate(self.replacements):
            for m in list(self.pattern.finditer(code))[:most]:
                new = m.expand(replacement) if isinstance(replacement, str) else replacement(m)
                changed = line[:m.start()] + new + line[m.end():]
                if changed != line:
                    out.append((n, changed))
        return out


def _ordered(found):
    """Mutants as (rule name, changed line), best first, each once."""
    found.sort(key=lambda f: (f[0], f[1]))
    seen, out = set(), []
    for _, _, name, changed in found:
        if changed not in seen:
            seen.add(changed)
            out.append((name, changed))
    return out


class Language:
    """A language's rules, and how to tell its code from what is not code.

    ``skip`` matches lines not worth mutating: nothing on them changes what
    the code computes. ``delete`` gives the line that stands for a statement
    taken out, or None for a line that cannot be taken out safely."""
    name = ""
    extensions = ()
    line_comment = "//"
    rules = ()
    skip = re.compile(r"^\s*$")
    brackets = "()[]"           # what a statement can run on to the next line inside

    def code_only(self, line):
        """The line with string literals blanked and a trailing comment cut
        off, the same length up to that point."""
        blanked = _STRING.sub(lambda m: " " * len(m.group(0)), line)
        cut = blanked.find(self.line_comment)
        return blanked if cut < 0 else blanked[:cut]

    def delete(self, line, code):
        return None

    def exclusion(self, original, mutated):
        """Why an edit is known to be equivalent, or nothing if unsure."""
        return ""

    def scopes(self, lines, noncode):
        """Recognisable enclosing symbol names, by source line."""
        return {}

    def not_code(self, lines):
        """The numbers of the lines, from 1, that are inside something
        spanning lines which is not to be mutated, such as a block comment."""
        return set()

    def runs_on(self, lines):
        """The numbers of the lines, from 1, that carry on a statement begun
        on an earlier line, inside brackets. What is on them can be changed,
        but they cannot be taken out: they are not a statement."""
        inside, depth = set(), 0
        opening, closing = self.brackets[0::2], self.brackets[1::2]
        for number, line in enumerate(lines, 1):
            if depth > 0:
                inside.add(number)
            code = self.code_only(line)
            depth = max(0, depth + sum(code.count(c) for c in opening)
                        - sum(code.count(c) for c in closing))
        return inside

    def line_mutants(self, line, whole=True):
        """Every mutant of one line, best first: (rule name, changed line).
        ``whole`` says the line is a statement by itself, not part of one
        that runs over several lines."""
        if self.skip.match(line):
            return []
        code = self.code_only(line)
        if not code.strip():
            return []
        found = []          # (preference, rule order, name, changed)
        for order, rule in enumerate(self.rules):
            for n, changed in rule.apply(line, code):
                found.append((n, order, rule.name, changed))
        gone = self.delete(line, code) if whole else None
        if gone is not None and gone != line:
            # Taking a statement out is tried second: after the best change
            # to what the line computes, before the alternatives.
            found.append((0.5, -1, "statement deleted", gone))
        return _ordered(found)

    def mutants(self, lines):
        """Every mutant of a file: (line number from 1, rank on its line from
        0, rule name, changed line)."""
        skip, inside = self.not_code(lines), self.runs_on(lines)
        out = []
        for number, line in enumerate(lines, 1):
            if number in skip:
                continue
            for rank, (name, changed) in enumerate(self.line_mutants(line, number not in inside)):
                out.append((number, rank, name, changed))
        return out


# --- C, XC and C++ ---------------------------------------------------------------

_C_RULES = (
    Rule("relational", r"(?<![<>=!-])<=(?!=)", "<", ">"),
    Rule("relational", r"(?<![<>=!-])>=(?!=)", ">", "<"),
    Rule("relational", r"(?<![<>=!-])<(?![<=])", "<=", ">="),
    Rule("relational", r"(?<![<>=!-])>(?![>=])", ">=", "<="),
    Rule("equality", r"==", "!="),
    Rule("equality", r"!=", "=="),
    Rule("logical", r"&&", "||"),
    Rule("logical", r"\|\|", "&&"),
    Rule("negation", r"(?<![=!<>\w)\]])!(?=[\w(])", ""),
    Rule("arithmetic", r"(?<=[\w)\]])\s\+\s(?=[\w(])", " - ", " * "),
    Rule("arithmetic", r"(?<=[\w)\]])\s-\s(?=[\w(])", " + "),
    Rule("arithmetic", r"(?<=[\w)\]])\s\*\s(?=[\w(])", " / ", " + "),
    Rule("arithmetic", r"(?<=[\w)\]])\s/\s(?=[\w(])", " * "),
    Rule("arithmetic", r"(?<=[\w)\]])\s%\s(?=[\w(])", " / "),
    Rule("bitwise", r"(?<=[\w)\]])\s&\s(?=[\w(~])", " | "),
    Rule("bitwise", r"(?<=[\w)\]])\s\|\s(?=[\w(~])", " & "),
    Rule("bitwise", r"(?<=[\w)\]])\s\^\s(?=[\w(~])", " & "),
    Rule("increment", r"\+\+", "--"),
    Rule("increment", r"(?<!-)--(?![->])", "++"),
    Rule("assignment", r"\+=", "-="),
    Rule("assignment", r"(?<!-)-=", "+="),
    Rule("assignment", r"<<=", ">>="),
    Rule("assignment", r">>=", "<<="),
    Rule("assignment", r"\|=", "&="),
    Rule("assignment", r"(?<!&)&=", "|="),
    Rule("shift", r"<<(?!=)", ">>"),
    Rule("shift", r">>(?!=)", "<<"),
    Rule("boolean", r"\btrue\b", "false"),
    Rule("boolean", r"\bfalse\b", "true"),
    Rule("constant", _NUMBER, _plus_one, _to_zero_or_one),
    Rule("constant", _HEX, _hex_plus_one),
)

# A #define's value is mutated, but only its numbers and arithmetic: the rest
# of a macro is as likely to be a declaration as an expression.
_DEFINE = re.compile(r"^(\s*#\s*define\s+\w+(?:\([^)]*\))?\s+)(\S.*)$")
_C_DEFINE_RULES = tuple(r for r in _C_RULES if r.name in ("constant", "arithmetic"))

_C_SKIP = re.compile(r"""^\s*(
      \#                                  # preprocessor (a #define's value is handled apart)
    | // | /\* | \*                       # comment
    | [{}]\s*;?\s*$                       # a lone brace
    | _Static_assert\b | static_assert\b  # checked by the compiler, not by a test
    | return\s*;\s*$
    | (break|continue)\s*;
    | (case\b.*|default\s*):\s*$
    | else\s*\{?\s*$
    | (typedef|extern|struct|union|enum)\b
)""", re.X)

# A statement that can be taken out and leave code that still compiles: a
# call or an assignment that is a whole line, and not a declaration, whose
# name is used further down.
_C_STATEMENT = re.compile(r"""^(\s*)
    (?!(return|break|continue|goto|case|default|else|if|for|while|do|switch)\b)
    [\w>.\[\]()*-]+ \s*
    ( \( .* \)                            # a call
    | (=|[-+*/|&^%]=|<<=|>>=) (?!=) .*    # an assignment
    | \+\+ | -- )
    \s*;\s*$""", re.X)
_C_DECLARATION = re.compile(
    r"^\s*((const|static|unsigned|signed|volatile|register|inline|struct|enum|union|auto)\s+)*"
    r"[A-Za-z_]\w*[\s*]+\**\s*[A-Za-z_]\w*\s*(=|;|\[|,)")
_C_ADD_ZERO = re.compile(r"return\s+((?:0|[1-9][0-9]*)[uU]?)\s*([+-])\s*(0[uU]?)\s*;")
_C_FUNCTION = re.compile(r"(?:\w+[\s*]+)+(\w+)\s*\([^;{}]*\)\s*(?:\{)?")


class CLike(Language):
    name = "c"
    extensions = (".c", ".h", ".xc", ".cpp", ".cc", ".hpp", ".cxx")
    rules = _C_RULES
    skip = _C_SKIP

    def scopes(self, lines, noncode):
        found, depth, name, signature = {}, 0, "", ""
        for number, line in enumerate(lines, 1):
            if number in noncode:
                continue
            code = self.code_only(line).strip()
            if not code or code.startswith("#"):
                continue
            if depth == 0:
                if match := _C_FUNCTION.fullmatch(code):
                    signature = match[1]
                    if code.endswith("{"):
                        name, signature = signature, ""
                elif code == "{":
                    name, signature = signature, ""
                else:
                    signature = ""
            if name:
                found[number] = name
            depth = max(0, depth + code.count("{") - code.count("}"))
            if depth == 0:
                name = ""
        return found

    def exclusion(self, original, mutated):
        before = _C_ADD_ZERO.fullmatch(original.strip())
        after = _C_ADD_ZERO.fullmatch(mutated.strip())
        if (before and after and before[1] == after[1] and before[3] == after[3]
                and before[2] != after[2]):
            return "adding or subtracting integer zero from the same integer literal is equivalent"
        return ""

    def line_mutants(self, line, whole=True):
        m = _DEFINE.match(line)
        if not m:
            return super().line_mutants(line, whole)
        head, body = m.group(1), m.group(2)
        code = self.code_only(body)
        found = []
        for order, rule in enumerate(_C_DEFINE_RULES):
            for n, changed in rule.apply(body, code):
                found.append((n, order, rule.name, head + changed))
        return _ordered(found)

    def delete(self, line, code):
        m = _C_STATEMENT.match(code.rstrip())
        if not m or _C_DECLARATION.match(code):
            return None
        return m.group(1) + ";"

    def not_code(self, lines):
        skip, in_comment, in_assert = set(), False, False
        for number, line in enumerate(lines, 1):
            if in_comment:
                skip.add(number)
                in_comment = "*/" not in line
                continue
            if in_assert:
                skip.add(number)
                in_assert = ";" not in line
                continue
            if "/*" in line and "*/" not in line.split("/*", 1)[1]:
                in_comment = True
                if line.lstrip().startswith("/*"):
                    skip.add(number)
            if re.match(r"\s*_?[Ss]tatic_assert\b", line) and ";" not in line:
                in_assert = True
            if line.rstrip().endswith("\\"):
                skip.add(number + 1)      # the next line of a macro that runs on
        return skip


# --- Python ----------------------------------------------------------------------

_PY_RULES = (
    Rule("relational", r"(?<![<>=!])<=", "<", ">"),
    Rule("relational", r"(?<![<>=!-])>=", ">", "<"),
    Rule("relational", r"(?<![<>=!])<(?![<=])", "<=", ">="),
    Rule("relational", r"(?<![<>=!-])>(?![>=])", ">=", "<="),
    Rule("equality", r"==", "!="),
    Rule("equality", r"!=", "=="),
    Rule("logical", r"\band\b", "or"),
    Rule("logical", r"\bor\b", "and"),
    Rule("negation", r"(?<!is )\bnot\s+(?!in\b)", ""),
    Rule("membership", r"\bnot in\b", "in"),
    Rule("identity", r"\bis not\b", "is"),
    Rule("arithmetic", r"(?<=[\w)\]])\s\+\s(?=[\w(\[])", " - ", " * "),
    Rule("arithmetic", r"(?<=[\w)\]])\s-\s(?=[\w(\[])", " + "),
    Rule("arithmetic", r"(?<=[\w)\]])\s\*\s(?=[\w(\[])", " // ", " + "),
    Rule("arithmetic", r"(?<=[\w)\]])\s//\s(?=[\w(\[])", " * "),
    Rule("arithmetic", r"(?<=[\w)\]])\s/\s(?=[\w(\[])", " * "),
    Rule("arithmetic", r"(?<=[\w)\]])\s%\s(?=[\w(\[])", " // "),
    Rule("assignment", r"\+=", "-="),
    Rule("assignment", r"(?<!-)-=", "+="),
    Rule("shift", r"<<(?!=)", ">>"),
    Rule("shift", r">>(?!=)", "<<"),
    Rule("boolean", r"\bTrue\b", "False"),
    Rule("boolean", r"\bFalse\b", "True"),
    Rule("constant", _NUMBER, _plus_one, _to_zero_or_one),
    Rule("constant", _HEX, _hex_plus_one),
)

_PY_SKIP = re.compile(r"""^\s*(
      \# | @                              # comment, decorator
    | (import|from|def|class|global|nonlocal|pass|raise|del)\b
    | (else|try|finally)\s*:
    | if\s+__name__\b
    | ["']                                # a string on its own: a docstring
    | [\])}]+\s*,?\s*$                    # the close of something that runs on
)""", re.X)

_PY_STATEMENT = re.compile(r"""^(\s*)
    (?!(return|yield|break|continue|if|elif|else|for|while|with|try|except|finally|lambda|await|async)\b)
    [\w.\[\]]+ \s*
    ( \( .* \)
    | (=|[-+*/|&^%]=|//=|<<=|>>=) (?!=) .* )
    \s*$""", re.X)


class Python(Language):
    name = "python"
    extensions = (".py",)
    line_comment = "#"
    brackets = "()[]{}"
    rules = _PY_RULES
    skip = _PY_SKIP

    def scopes(self, lines, noncode):
        try:
            module = ast.parse("\n".join(lines))
        except (SyntaxError, ValueError):
            return {}
        found = {}

        def visit(node, scope=""):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                scope = f"{scope}.{node.name}" if scope else node.name
                for number in range(node.lineno, node.end_lineno + 1):
                    found[number] = scope
            for child in ast.iter_child_nodes(node):
                visit(child, scope)

        visit(module)
        return found

    def delete(self, line, code):
        text = code.rstrip()
        m = _PY_STATEMENT.match(text)
        # Only a statement that is whole on its line: brackets left open run on.
        if not m or any(text.count(a) != text.count(b) for a, b in ("()", "[]", "{}")):
            return None
        return m.group(1) + "pass"

    def not_code(self, lines):
        skip, quote = set(), ""
        for number, line in enumerate(lines, 1):
            if quote:
                skip.add(number)
                if quote in line:
                    quote = ""
                continue
            for q in ('"""', "'''"):
                if line.count(q) % 2:
                    quote = q
                    skip.add(number)
                    break
        return skip


# --- xcore assembly --------------------------------------------------------------

def _swap(a, b):
    return (Rule("instruction", rf"^(\s*){a}\b", rf"\g<1>{b}"),
            Rule("instruction", rf"^(\s*){b}\b", rf"\g<1>{a}"))


_ASM_RULES = (
    *_swap("add", "sub"), *_swap("and", "or"), *_swap("shl", "shr"), *_swap("bt", "bf"),
    *_swap("lss", "lsu"), *_swap("zip", "unzip"), *_swap("divs", "divu"), *_swap("rems", "remu"),
    Rule("constant", _NUMBER, _plus_one, _to_zero_or_one),
    Rule("constant", _HEX, _hex_plus_one),
)

_ASM_SKIP = re.compile(r"""^\s*(
      \# | // | /\* | \*                  # preprocessor, comment
    | \.                                  # a directive
    | [\w.$]+\s*:\s*$                     # a label on its own
    | nop\b
)""", re.X)

# Instructions that set up or leave a function, or move control: taking one
# out breaks the program in ways that say nothing about the tests.
_ASM_KEEP = ("entsp", "retsp", "ret", "kentsp", "krestsp", "kret", "extsp", "dualentsp",
             "bu", "bl", "bla", "bau", "blat", "waiteu", "ssync", "freet", "ecallf", "ecallt")
_ASM_INSTRUCTION = re.compile(r"^(\s*)([a-z][a-z0-9_]*)\b(?!\s*:)")


class Assembly(Language):
    name = "asm"
    extensions = (".S", ".s", ".asm")
    rules = _ASM_RULES
    skip = _ASM_SKIP

    def delete(self, line, code):
        m = _ASM_INSTRUCTION.match(code)
        if not m or m.group(2) in _ASM_KEEP:
            return None
        return m.group(1) + "nop"

    def not_code(self, lines):
        skip, in_comment = set(), False
        for number, line in enumerate(lines, 1):
            if in_comment:
                skip.add(number)
                in_comment = "*/" not in line
            elif "/*" in line and "*/" not in line.split("/*", 1)[1]:
                in_comment = True
        return skip


LANGUAGES = (CLike(), Python(), Assembly())


def language_for(path, name=""):
    """The language of a file, by its extension, or the one named. None if
    xmutate has no rules for it."""
    if name:
        return next((lang for lang in LANGUAGES if lang.name == name), None)
    for lang in LANGUAGES:
        if any(path.endswith(ext) for ext in lang.extensions):
            return lang
    return None
