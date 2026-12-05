# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""Tests of xmutate: the mutants each language makes, and a whole run on a
small project built and tested with ordinary commands."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from xmutate import candidates, language_for, main
from xmutate.languages import LANGUAGES
from xmutate.mutate import BACKUP, lock_path, restore

C, PY, ASM = (language_for(f"x{ext}") for ext in (".c", ".py", ".S"))


def changes(lang, line):
    return [changed for _, changed in lang.line_mutants(line)]


def names(lang, line):
    return [name for name, _ in lang.line_mutants(line)]


# --- Which language ---------------------------------------------------------------

@pytest.mark.parametrize("path,name", [
    ("src/a.c", "c"), ("src/a.h", "c"), ("src/a.xc", "c"), ("src/a.cpp", "c"),
    ("tools/a.py", "python"), ("src/a.S", "asm"), ("src/a.s", "asm"),
])
def test_language_is_chosen_by_extension(path, name):
    assert language_for(path).name == name


def test_a_file_with_no_rules_has_no_language_unless_one_is_named():
    assert language_for("notes.txt") is None
    assert language_for("notes.txt", "python") is PY
    assert {lang.name for lang in LANGUAGES} == {"c", "python", "asm"}


# --- C and XC ---------------------------------------------------------------------

def test_c_operators_are_swapped_for_ones_that_fit():
    assert changes(C, "    if (a < b) {")[:2] == ["    if (a <= b) {", "    if (a >= b) {"]
    assert "    if (a != b) {" in changes(C, "    if (a == b) {")
    assert "    if (a || b) {" in changes(C, "    if (a && b) {")
    assert "    x = a - b;" in changes(C, "    x = a + b;")
    assert "    x = a >> 2;" in changes(C, "    x = a << 2;")
    assert "    t -= BIT;" in changes(C, "    t += BIT;")
    assert "    i--;" in changes(C, "    i++;")
    assert "    if (ready) {" in changes(C, "    if (!ready) {")


def test_c_longer_operators_and_pointers_are_left_whole():
    """The mistakes a one-character rule makes: `<` inside `<<`, `+` inside
    `++`, the `*` of a pointer, `-` inside `->`."""
    for line in ("    x = a << 2;", "    for (i = 0; i < n; i++) {", "    word <<= 1;",
                 "void f(ws2812_t *ws)", "    ws->count--;", "    p = &ws->port;"):
        for changed in changes(C, line):
            for bad in ("<>", "<=<", "<!=", "-+", "+-", "*+", "t -ws", "t /ws", "-->", "+>", "< <"):
                assert bad not in changed, (line, changed)
    assert changes(C, "void ws2812_deinit(ws2812_t *ws)") == []


def test_c_numbers_are_changed_whole_and_never_inside_a_name():
    assert changes(C, "    ws->brightness = 255;")[0] == "    ws->brightness = 256;"
    assert "    ws->brightness = 0;" in changes(C, "    ws->brightness = 255;")
    assert "    port_out(p, 1);" in changes(C, "    port_out(p, 0);")
    assert "    m = 0x10000;" in changes(C, "    m = 0xFFFF;")
    for changed in changes(C, "    uint32_t r2 = ws2812_scale(c8, 3);"):
        assert "uint32_t" in changed and "ws2812_scale" in changed and "c8" in changed and "r2" in changed
    assert names(C, "    x = 1.5f;") == ["statement deleted"]    # not a whole number: left alone


def test_c_statements_can_be_taken_out_but_declarations_cannot():
    assert names(C, "    port_enable(p);") == ["statement deleted"]
    assert changes(C, "    port_enable(p);") == ["    ;"]
    assert "    ;" in changes(C, "    ws->p = p;")
    assert "    ;" in changes(C, "    t += BIT;")
    # A declaration's name is used below it; a return or a jump changes the function's shape.
    for line in ("    uint32_t t = start(p) + DELAY;", "    const port_t p = ws->p;", "    int n;",
                 "    return f(x);", "    break;", "    goto out;"):
        assert "    ;" not in changes(C, line), line


def test_c_a_define_has_its_numbers_and_arithmetic_changed_only():
    assert changes(C, "#define START_DELAY     (100)") == [
        "#define START_DELAY     (101)", "#define START_DELAY     (0)"]
    assert "#define T0H (T0H_NS * NS_PER_TICK)" in changes(C, "#define T0H (T0H_NS / NS_PER_TICK)")
    assert changes(C, "#define GUARD_H") == []
    assert changes(C, "#define REG r0") == []


@pytest.mark.parametrize("line", [
    "#include <stdio.h>", "#if X == 1", "// a < b", "    /* a + b */", "    }", "{",
    '_Static_assert(RESET <= 65000, "too long");', "    return;", "    break;", "    case 3:",
    "    default:", "    } else {", "typedef struct { int a; } t;", "",
])
def test_c_lines_that_are_not_worth_mutating_give_nothing(line):
    assert changes(C, line) == []


def test_c_nothing_is_changed_inside_a_string_or_a_trailing_comment():
    assert names(C, '    s = "a < b";') == ["statement deleted"]
    assert changes(C, "    x = y;  // was x + 1") == ["    ;"]      # only taken out: the comment is not code


def test_output_and_runtime_assertions_are_not_blanket_excluded():
    assert '    printf("%d", ++i);' in changes(C, '    printf("%d", --i);')
    assert "    xassert(n != 3);" in changes(C, "    xassert(n == 3);")
    assert '    print("a < b", a - b)' in changes(PY, '    print("a < b", a + b)')
    assert "    assert a >= b" in changes(PY, "    assert a < b")


def test_c_block_comments_static_asserts_and_macros_that_run_on_are_skipped():
    lines = ["/* a block",
             "   a < b",
             "*/",
             "_Static_assert(A % B == 0 &&",
             '               C % B == 0, "multiples");',
             "#define M(x) \\",
             "    ((x) + 1)",
             "    y = a < b;"]
    assert {number for number, *_ in C.mutants(lines)} == {8}


def test_mutants_of_a_line_come_best_first_with_a_rank():
    found = C.mutants(["    port_out_at_time(p, (t + high) & MASK, 0);"])
    assert [rank for _, rank, _, _ in found] == list(range(len(found)))
    assert found[0][2:] == ("arithmetic", "    port_out_at_time(p, (t - high) & MASK, 0);")
    # Taking the line out comes after the first choice of each rule, and before their alternatives.
    order = [name for _, _, name, _ in found]
    assert order.index("statement deleted") == 3 and order[:3] == ["arithmetic", "bitwise", "constant"]
    assert len({changed for *_, changed in found}) == len(found)


def test_a_line_that_carries_on_a_statement_is_changed_but_never_taken_out():
    c = ["    total = add(first,", "                second + 1);", "    done(total);"]
    found = {(n, name) for n, _, name, _ in C.mutants(c)}
    assert (2, "arithmetic") in found and (2, "statement deleted") not in found
    assert (3, "statement deleted") in found
    py = ["    proc = run(command,", "               timeout=limit + 1,", "               check=True)", "    done(proc)"]
    found = {(n, name) for n, _, name, _ in PY.mutants(py)}
    assert (2, "arithmetic") in found and (4, "statement deleted") in found
    assert not {(n, name) for n, name in found if name == "statement deleted" and n in (1, 2, 3)}


# --- Python -----------------------------------------------------------------------

def test_python_operators():
    assert "    if a or b:" in changes(PY, "    if a and b:")
    assert "    if ready:" in changes(PY, "    if not ready:")
    assert "    if x in seen:" in changes(PY, "    if x not in seen:")
    assert "    if x is None:" in changes(PY, "    if x is not None:")
    assert "    return a - b" in changes(PY, "    return a + b")
    assert "    ok = False" in changes(PY, "    ok = True")
    assert "    n = 4" in changes(PY, "    n = 3")
    assert "    if a <= b:" in changes(PY, "    if a < b:")
    assert "    return a * b" in changes(PY, "    return a // b")


def test_python_statements_are_replaced_by_pass():
    assert "    pass" in changes(PY, "    self.count = 0")
    assert "    pass" in changes(PY, "    port.write(x)")
    for line in ("    return f(x)", "    x = f(a,", "    if a == b:", "    for i in range(n):"):
        assert "    pass" not in changes(PY, line), line


@pytest.mark.parametrize("line", [
    "import os", "from a import b", "def f(a=1):", "class A:", "@decorator(3)", "    # a < b",
    "    raise ValueError(n + 1)",
    '    """A docstring with a < b."""', "    else:", "if __name__ == '__main__':", "    )",
])
def test_python_lines_that_are_not_worth_mutating_give_nothing(line):
    assert changes(PY, line) == []


def test_python_docstrings_that_run_on_are_skipped():
    lines = ['def f(a, b):', '    """Compare.', '    Returns a < b.', '    """', '    return a < b']
    assert {number for number, *_ in PY.mutants(lines)} == {5}


# --- xcore assembly ---------------------------------------------------------------

def test_asm_instructions_are_swapped_and_immediates_changed():
    assert "  sub r0, r0, r1" in changes(ASM, "  add r0, r0, r1")
    assert "  bf r0, .Lloop" in changes(ASM, "  bt r0, .Lloop")
    assert "  shr r1, r1, 1" in changes(ASM, "  shl r1, r1, 1")
    assert "  zip b, a, 0" in changes(ASM, "  unzip b, a, 0")
    assert "  ldw r0, sp[2]" in changes(ASM, "  ldw r0, sp[1]")
    # A register's number is part of its name.
    for name, changed in ASM.line_mutants("  ldw r0, sp[1]"):
        assert "r0" in changed or name == "statement deleted"


def test_asm_an_instruction_can_become_a_nop_unless_it_frames_the_function():
    assert "  nop" in changes(ASM, "  std b, a, x[0]")
    for line in ("  entsp NSTACKWORDS", "  retsp NSTACKWORDS", "  bu .Lend", "  bl helper"):
        assert "  nop" not in changes(ASM, line), line


@pytest.mark.parametrize("line", [
    "#define NSTACKWORDS   0", ".globl deinterleave2", ".align 16", "deinterleave2:", ".L_end:",
    "// add r0, r0, r1", "  nop", ".linkset f.nstackwords, 4",
])
def test_asm_directives_labels_and_comments_give_nothing(line):
    assert changes(ASM, line) == []


# --- Choosing which mutants to run ------------------------------------------------

def test_a_cap_takes_the_best_of_every_line_before_the_second_best_of_any(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.c").write_text("int f(int a, int b)\n{\n    if (a < b) {\n        a += 2;\n    }\n"
                                  "    return a + b;\n}\n")
    everything = candidates(["a.c"], limit=0, per_line=9)
    lines = [n for _, n, *_ in everything]
    assert lines[:3] == [3, 4, 6] and len(everything) > 6      # one of each line first
    capped = candidates(["a.c"], limit=3, per_line=9)
    assert [n for _, n, *_ in capped] == [3, 4, 6]
    one_each = candidates(["a.c"], limit=0, per_line=1)
    assert [n for _, n, *_ in one_each] == [3, 4, 6]


def test_files_with_no_rules_are_left_out_with_a_message(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "notes.txt").write_text("a < b\n")
    assert candidates(["notes.txt"]) == []
    assert "no rules for notes.txt" in capsys.readouterr().err
    assert len(candidates(["notes.txt"], language="c")) > 0


def test_equivalent_literal_arithmetic_is_reported_without_using_the_cap(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("a.c").write_text("int f(void)\n{\n    return 3 + 0u;\n}\n")
    assert main(["--test", "true", "--max", "1", "a.c"]) == 0
    report = json.loads(Path("mutation_results.json").read_text())
    assert report["version"] == 2 and report["summary"]["total"] == 1
    skipped, = report["excluded"]
    assert skipped["mutated"] == "return 3 - 0u;" and skipped["status"] == "skipped"
    assert skipped["reason"] and skipped["id"]


def test_targeted_rerun_ignores_the_cap_and_follows_a_line_move(project):
    Path("test_lib.py").write_text("from lib import clamp\n\ndef test_clamp():\n    assert clamp(-1, 0, 10) == 0\n")
    assert main(["--test", "true", "--max", "0", "lib.py"]) == 0
    report = json.loads(Path("mutation_results.json").read_text())
    target = next(m for m in report["mutants"] if m["mutated"] == "if x >= low:")
    Path("lib.py").write_text("# Another line above the mutant.\n" + PROJECT)
    command = f"{sys.executable} -m pytest -q -x test_lib.py"
    assert main(["--test", command, "--target", target["id"], "--per-line", "1", "lib.py"]) == 0
    report = json.loads(Path("mutation_results.json").read_text())
    caught, = report["mutants"]
    assert (caught["id"], caught["line"], caught["status"]) == (target["id"], target["line"] + 1, "killed")
    assert "test_clamp" in caught["reason"]


def test_a_target_that_becomes_ambiguous_is_not_run(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    block = "    x++;\n    alpha();\n    beta();\n    gamma();\n"
    prefix = "void f(int x)\n{\n"
    Path("a.c").write_text(prefix + block + "}\n")
    assert main(["--test", "true", "a.c"]) == 0
    report = json.loads(Path("mutation_results.json").read_text())
    key = report["mutants"][0]["id"]
    Path("a.c").write_text(prefix + block + block + "}\n")
    assert main(["--test", "false", "--target", key, "a.c"]) == 0
    report = json.loads(Path("mutation_results.json").read_text())
    assert report["mutants"] == []
    assert report["excluded"][0]["status"] == "ambiguous"


def test_targeted_command_error_is_not_a_kill(project):
    assert main(["--test", "true", "lib.py"]) == 0
    report = json.loads(Path("mutation_results.json").read_text())
    target = next(m["id"] for m in report["mutants"] if m["mutated"] == "if x >= low:")
    Path("check.py").write_text("import sys\nfrom lib import clamp\nsys.exit(clamp(-1, 0, 1) == -1)\n")
    assert main(["--test", f"{sys.executable} check.py", "--target", target, "lib.py"]) == 0
    report = json.loads(Path("mutation_results.json").read_text())
    assert report["mutants"][0]["status"] == "test_error"


def test_ordinary_run_records_which_unity_or_pytest_test_killed_a_mutant(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("a.c").write_text("int f(int x) { return x == 0; }\n")
    Path("runner.py").write_text(
        "import pathlib, sys\n"
        "if '==' in pathlib.Path('a.c').read_text():\n"
        "    print('1 Tests 0 Failures 0 Ignored\\nOK')\n"
        "    sys.exit(0)\n"
        "print('TEST(pixel, rgbw_order)test_a.c:12::FAIL: Expected 1 Was 0')\n"
        "print('1 Tests 1 Failures 0 Ignored\\nFAIL')\n"
        "sys.exit(1)\n"
    )
    assert main(["--test", f"{sys.executable} runner.py", "--max", "1", "a.c"]) == 0
    report = json.loads(Path("mutation_results.json").read_text())
    assert report["mutants"][0]["status"] == "killed"
    assert report["mutants"][0]["reason"] == "Unity assertion failed: pixel.rgbw_order"


# --- A whole run ------------------------------------------------------------------

PROJECT = '''def clamp(x, low, high):
    if x < low:
        return low
    if x > high:
        return high
    return x


def scale(x):
    return x * 2 + 1
'''

TESTS = '''import sys
from lib import clamp, scale
assert clamp(5, 0, 10) == 5
assert clamp(-3, 0, 10) == 0
assert clamp(30, 0, 10) == 10
assert scale(0) >= 0          # weak: it does not pin the result down
'''


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "lib.py").write_text(PROJECT)
    (tmp_path / "check.py").write_text(TESTS)
    return tmp_path


def test_a_run_reports_what_was_killed_and_what_survived(project):
    status = main(["--test", f"{sys.executable} check.py", "--max", "0", "--out", "out.json", "lib.py"])
    assert status == 0
    results = json.loads((project / "out.json").read_text())
    by_line = {}
    for m in results["mutants"]:
        by_line.setdefault(m["line"], set()).add(m["status"])
    # The tests catch a comparison turned round, but not one moved to its
    # boundary, and they do not pin down the arithmetic in scale().
    turned = {m["mutated"]: m["status"] for m in results["mutants"]}
    assert turned["if x >= low:"] == "killed" and turned["if x <= low:"] == "survived"
    assert "killed" in by_line[4] and "survived" in by_line[10]
    assert results["summary"]["total"] == len(results["mutants"]) > 4
    assert results["summary"]["survived"] >= 1 and results["summary"]["killed"] >= 2
    assert (project / "lib.py").read_text() == PROJECT          # put back as it was
    left = sorted(p.name for p in project.iterdir() if p.name != "__pycache__")
    assert left == ["check.py", "lib.py", "out.json"]            # nothing of the tool's left behind


def test_a_file_put_back_is_newer_than_the_build_of_the_last_mutant(project):
    """An incremental build decides by date. If the source were put back with
    an older date than the last mutant's build, the build would keep the
    mutant, and every later run would test it."""
    built = project / "built.txt"
    build = f"{sys.executable} -c \"import shutil; shutil.copy('lib.py', 'built.txt')\""
    rebuild = f"{sys.executable} -c \"import os, shutil; os.path.getmtime('lib.py') > os.path.getmtime('built.txt') and shutil.copy('lib.py', 'built.txt')\""
    subprocess.run(build, shell=True, check=True)
    assert main(["--build", rebuild, "--test", f"{sys.executable} check.py", "--max", "3",
                 "--out", "out.json", "lib.py"]) == 0
    assert built.read_text() == PROJECT          # the final rebuild saw the source change back


def test_a_build_that_dates_files_to_the_second_still_sees_every_change(project):
    """Make compares dates to the whole second. With tests quicker than that, a
    mutant written, or a file put back, in the second its last build finished
    would not be rebuilt, and the next mutant would be tested against the
    build of the one before. Here the tests run against what was built, as a
    compiled program's would."""
    (project / "check.py").write_text(TESTS.replace("from lib import", "from built import"))
    build = (f"{sys.executable} -c \"import os, shutil; "
             f"os.path.exists('built.py') and int(os.path.getmtime('lib.py')) <= int(os.path.getmtime('built.py')) "
             f"or shutil.copy('lib.py', 'built.py')\"")
    assert main(["--build", build, "--test", f"{sys.executable} -B check.py", "--max", "4",
                 "--out", "out.json", "lib.py"]) == 0
    results = json.loads((project / "out.json").read_text())
    turned = {m["mutated"]: m["status"] for m in results["mutants"]}

    (project / "direct.py").write_text(TESTS)                 # the same tests, on the source itself
    assert main(["--test", f"{sys.executable} -B direct.py", "--max", "4", "--out", "direct.json", "lib.py"]) == 0
    direct = {m["mutated"]: m["status"] for m in json.loads((project / "direct.json").read_text())["mutants"]}
    assert turned == direct                                   # each mutant tested as itself
    assert (project / "built.py").read_text() == PROJECT      # and the build left as the source is


def test_a_run_stops_if_the_tests_fail_before_anything_is_changed(project):
    (project / "check.py").write_text("assert False\n")
    assert main(["--test", f"{sys.executable} check.py", "--out", "out.json", "lib.py"]) == 2
    assert "fail before any change" in json.loads((project / "out.json").read_text())["error"]


def test_a_mutant_that_hangs_is_a_timeout_and_a_command_cannot_wait_for_input(project):
    # `cat` with no file reads its input: it must get end-of-input, not wait.
    assert main(["--test", "cat", "--max", "1", "--out", "out.json", "lib.py"]) == 0
    assert json.loads((project / "out.json").read_text())["summary"]["survived"] == 1


def test_a_file_left_changed_by_a_killed_run_is_put_back(project):
    (project / ("lib.py" + BACKUP)).write_text(PROJECT)
    (project / "lib.py").write_text(PROJECT.replace("x < low", "x <= low"))
    assert restore(".") == ["./lib.py"]
    assert (project / "lib.py").read_text() == PROJECT
    (project / ("lib.py" + BACKUP)).write_text(PROJECT)
    (project / "lib.py").write_text("broken")
    assert main(["--restore"]) == 0 and (project / "lib.py").read_text() == PROJECT


def test_a_second_run_in_the_same_tree_is_refused(project):
    import fcntl
    held = open(lock_path(project), "w")
    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        root = str(Path(__file__).resolve().parents[2])
        proc = subprocess.run([sys.executable, "-m", "xmutate", "--test", "true", "lib.py"],
                              capture_output=True, text=True,
                              env={**os.environ, "PYTHONPATH": root})
        assert proc.returncode == 3 and "another run" in proc.stderr
    finally:
        held.close()
    assert (project / "lib.py").read_text() == PROJECT


def test_only_lines_changed_since_a_git_ref_are_mutated(project):
    git = lambda *a: subprocess.run(["git", *a], cwd=project, check=True, capture_output=True)
    git("init", "-q")
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "add", "lib.py")
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "base")
    git("branch", "base")
    (project / "lib.py").write_text(PROJECT.replace("x * 2 + 1", "x * 3 + 1"))
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-am", "change")
    assert {n for _, n, *_ in candidates(["lib.py"], base="base")} == {10}


# --- What the Jenkins shared library relies on ------------------------------------

def test_version_says_which_interface_this_is(capsys):
    from xmutate.mutate import VERSION
    with pytest.raises(SystemExit) as stopped:
        main(["--version"])
    assert stopped.value.code == 0
    assert capsys.readouterr().out.strip() == f"xmutate {VERSION}"


def test_the_options_and_results_the_jenkins_shared_library_uses(project):
    """runMutationTests in xmos_jenkins_shared_library runs xmutate with these
    options and reads these fields of its results. Changing either means a new
    VERSION, and a matching change there."""
    status = main(["--test", f"{sys.executable} check.py", "--build", "", "--max", "3",
                   "--budget", "600", "--out", "mutation_results.json", "lib.py"])
    assert status == 0
    results = json.loads((project / "mutation_results.json").read_text())
    from xmutate.mutate import VERSION
    assert results["version"] == VERSION
    assert {"total", "found", "seconds"} <= set(results["summary"])
    for m in results["mutants"]:
        assert {"file", "line", "operator", "original", "mutated", "status", "seconds"} <= set(m)
        assert m["status"] in {"killed", "survived", "timeout", "build_failed"}


def test_with_nothing_to_mutate_nothing_is_built_or_tested(project):
    """A pull request that changes no source has nothing to mutate, and no
    reason to spend a build and a test run timing a run that will not happen."""
    subprocess.run(["git", "init", "-q"], check=True)
    subprocess.run(["git", "add", "."], check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base"], check=True)
    status = main(["--build", f"{sys.executable} -c \"open('built', 'w')\"", "--test", "false",
                   "--diff-base", "HEAD", "--out", "out.json", "lib.py"])
    assert status == 0
    assert not (project / "built").exists()                  # not built, and the failing test never ran
    results = json.loads((project / "out.json").read_text())
    assert results["mutants"] == [] and results["summary"]["found"] == 0
    assert "error" not in results
