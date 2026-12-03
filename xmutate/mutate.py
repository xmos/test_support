#!/usr/bin/env python3
# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""Mutation testing by changing source text.

A mutant is one small change to one line of source: `<` for `<=`, a constant
one higher, a condition negated. For each mutant the given build command and
test command are run. If the tests still pass, the mutant survived: nothing
in the tests notices that change, which is a gap in them.

The source is changed as text, so the compiler does not matter. It works for
C and XC built with xcc, where compiler-level tools cannot be used. The rules
for each language are in ``languages``: C, XC and C++; Python; and xcore
assembly.

    python -m xmutate --build 'xmake -C build -j' --test 'pytest -x -q' \\
                   --diff-base origin/develop --out mutation_results.json \\
                   'lib_foo/src/**/*.c' 'lib_foo/src/**/*.xc'

Each mutant ends as one of:

  killed        the tests failed, as they should
  timeout       the build or the tests ran far longer than normal; counted as
                killed, since a change that hangs the code has been noticed
  survived      the tests passed: the finding
  build_failed  the mutant did not compile; it says nothing about the tests

The file being mutated is always put back. Before it is changed, a copy is
kept beside it (``<file>.xmutate-orig``). If the tool is killed part way, as a
cancelled CI job does, the next run puts the file back from that copy before
it does anything else, and ``--restore`` does only that.
"""
import argparse
import fcntl
import glob
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time

from .languages import LANGUAGES, language_for

# The version of xmutate's interface: its command-line options and the layout
# of its results file. Tools that drive xmutate, such as the Jenkins shared
# library's runMutationTests, check it. Raise it when either changes in a way
# they would notice; keep old options working for at least one version.
VERSION = 1

def changed_lines(base, path):
    """The line numbers of ``path`` that differ from ``base``, from git."""
    proc = subprocess.run(["git", "diff", "--unified=0", f"{base}...HEAD", "--", path],
                          capture_output=True, text=True)
    lines = set()
    for m in re.finditer(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", proc.stdout, re.M):
        start, count = int(m.group(1)), int(m.group(2) or 1)
        lines.update(range(start, start + count))
    return lines


def candidates(patterns, base=None, limit=0, per_line=3, language=""):
    """The mutants to try, in the order to try them:
    (path, line number, rule name, original line, changed line).

    With ``base``, only on lines changed since it. Each line gives up to
    ``per_line`` mutants. They are ordered so that the best mutant of every
    line comes before the second-best of any, and ``limit`` keeps the first
    so many, spread evenly over the files: however few are run, they cover
    the code and not just the top of the first file."""
    by_rank = {}
    paths = sorted({p for pattern in patterns for p in glob.glob(pattern, recursive=True)
                    if os.path.isfile(p)})
    for path in paths:
        lang = language_for(path, language)
        if lang is None:
            print(f"xmutate: no rules for {path}; give --language to say what it is",
                  file=sys.stderr)
            continue
        only = changed_lines(base, path) if base else None
        if base and not only:
            continue
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            lines = f.read().split("\n")
        for number, rank, name, changed in lang.mutants(lines):
            if (only is None or number in only) and rank < per_line:
                by_rank.setdefault(rank, []).append((path, number, name, lines[number - 1], changed))
    found = []
    for rank in sorted(by_rank):
        level = by_rank[rank]
        room = limit - len(found) if limit else len(level)
        if room <= 0:
            break
        if len(level) > room:
            step = len(level) / room
            level = [level[int(i * step)] for i in range(room)]
        found += level
    return found


def run(command, timeout):
    """Run a shell command. Returns (exit status or None on timeout, seconds).
    The command is its own process group, so that on a timeout everything it
    started is stopped, not only the shell."""
    started = time.monotonic()
    # No input: a command that stops to ask for some, or opens an interactive
    # shell, gets end-of-input at once and cannot sit waiting for ever.
    proc = subprocess.Popen(command, shell=True, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    try:
        status = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        status = None
    return status, time.monotonic() - started


BACKUP = ".xmutate-orig"

# When the last build finished, by the clock files are dated by.
_last_build = 0.0


def _build(command, timeout):
    """Run the build command, noting when it finished."""
    global _last_build
    result = run(command, timeout)
    _last_build = time.time()
    return result


def _after_last_build():
    """Wait, if need be, until the clock is in a later whole second than the
    end of the last build. Make, xmake among them, compares dates to the
    second: a source changed in the same second its object was built looks no
    newer than it, and is not rebuilt. With tests that take under a second, a
    file put back or changed straight after a build would otherwise leave the
    build of the last mutant in place."""
    while int(time.time()) <= int(_last_build):
        time.sleep(0.05)


def _put_back(backup, path):
    """Put a file back from its copy, dated now. The copy is older than the
    build of the mutant, so with its own date an incremental build would take
    the mutant's build as up to date and keep it."""
    os.replace(backup, path)
    os.utime(path, None)


def restore(root="."):
    """Put back any file a run that was killed left changed, from the copy
    kept beside it. Returns the files put back."""
    put_back = []
    for backup in glob.glob(os.path.join(root, "**", "*" + BACKUP), recursive=True):
        path = backup[:-len(BACKUP)]
        _put_back(backup, path)
        put_back.append(path)
    return put_back


def lock_path(root="."):
    """The file a run holds a lock on for a source tree. It is kept outside
    the tree, so that nothing is left behind in it."""
    name = hashlib.sha1(os.path.realpath(root).encode()).hexdigest()[:16]
    return os.path.join(tempfile.gettempdir(), f"xmutate-{name}.lock")


def _stop(signum, frame):
    # Turn a polite kill into an exit, so that the file being mutated is put back.
    raise SystemExit(128 + signum)


def try_mutant(path, number, changed, build, test, build_timeout, test_timeout):
    """Apply one mutant, build and test, and put the file back.
    Returns (status, seconds)."""
    with open(path, encoding="utf-8", errors="surrogateescape") as f:
        original = f.read()
    lines = original.split("\n")
    lines[number - 1] = changed
    started = time.monotonic()
    backup = path + BACKUP
    with open(backup, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(original)
    try:
        if build:
            _after_last_build()
        with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.write("\n".join(lines))
        if build:
            status, _ = _build(build, build_timeout)
            if status is None:
                return "timeout", time.monotonic() - started
            if status != 0:
                return "build_failed", time.monotonic() - started
        status, _ = run(test, test_timeout)
        if status is None:
            return "timeout", time.monotonic() - started
        return ("survived" if status == 0 else "killed"), time.monotonic() - started
    finally:
        if build:
            _after_last_build()
        _put_back(backup, path)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m xmutate", description="Mutation testing by changing source text.")
    parser.add_argument("files", nargs="*", help="source files to mutate; ** globs are understood")
    parser.add_argument("--test", default="", help="command that runs the tests; 0 means they pass")
    parser.add_argument("--build", default="", help="command that rebuilds after a source change")
    parser.add_argument("--diff-base", default="",
                        help="only mutate lines changed since this git ref, e.g. origin/develop")
    parser.add_argument("--max", type=int, default=20, help="most mutants to try (default 20; 0 for all)")
    parser.add_argument("--per-line", type=int, default=3,
                        help="most mutants to make of one line (default 3)")
    parser.add_argument("--language", default="", choices=[""] + [lang.name for lang in LANGUAGES],
                        help="treat every file as this language; default: by each file's extension")
    parser.add_argument("--budget", type=float, default=0,
                        help="stop starting new mutants after this many seconds (default: no limit)")
    parser.add_argument("--timeout-factor", type=float, default=3.0,
                        help="a build or test run this many times slower than normal is a timeout")
    parser.add_argument("--first-run-timeout", type=float, default=3600,
                        help="most seconds the unchanged build, or tests, may take (default 3600)")
    parser.add_argument("--out", default="mutation_results.json", help="where to write the results")
    parser.add_argument("--list", action="store_true", help="list the mutants and run nothing")
    parser.add_argument("--restore", action="store_true",
                        help="put back any file an earlier, killed run left changed, and stop")
    parser.add_argument("--version", action="version", version=f"xmutate {VERSION}",
                        help="print the version of xmutate's options and results file, and stop")
    args = parser.parse_args(argv)

    # One run at a time in a source tree: two would mutate the same files and
    # put back each other's changes.
    lock = open(lock_path(), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("xmutate: another run is already mutating this source tree", file=sys.stderr)
        return 3
    for path in restore():
        print(f"xmutate: put back {path}, which an earlier run left changed", flush=True)
    if args.restore:
        return 0
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGHUP, _stop)

    if not args.files or not (args.test or args.list):
        parser.error("give the files to mutate, and --test")
    found = candidates(args.files, args.diff_base or None, args.max, args.per_line, args.language)
    if args.list:
        for path, n, name, before, after in found:
            print(f"{path}:{n}: {name}: {before.strip()}  ->  {after.strip()}")
        print(f"{len(found)} mutants")
        return 0

    results = {"version": VERSION, "build": args.build, "test": args.test,
               "diff_base": args.diff_base, "mutants": [], "baseline": {}}

    def write():
        counts = {}
        for m in results["mutants"]:
            counts[m["status"]] = counts.get(m["status"], 0) + 1
        results["summary"] = {"total": len(results["mutants"]), **counts,
                              "found": len(found), "seconds": round(time.monotonic() - began, 1)}
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)

    began = time.monotonic()
    if not found:
        # Nothing to mutate, as when a pull request changes no source: no
        # need to build and test only to time a run that will not happen.
        write()
        print("xmutate: nothing to mutate" + (f": no line changed since {args.diff_base}"
                                               if args.diff_base else ""), flush=True)
        return 0
    # The tests must pass before anything is changed, or nothing can be told
    # from a mutant failing them. This also says how long a normal run takes.
    build_seconds = 0.0
    if args.build:
        status, build_seconds = _build(args.build, args.first_run_timeout)
        if status != 0:
            results["error"] = ("the build did not finish before any change was made" if status is None
                                else "the build fails before any change is made")
            write()
            print(f"xmutate: {results['error']}", file=sys.stderr)
            return 2
    status, test_seconds = run(args.test, args.first_run_timeout)
    results["baseline"] = {"build_seconds": round(build_seconds, 1), "test_seconds": round(test_seconds, 1)}
    if status != 0:
        results["error"] = ("the tests did not finish before any change was made" if status is None
                            else "the tests fail before any change is made")
        write()
        print(f"xmutate: {results['error']}", file=sys.stderr)
        return 2
    build_timeout = max(60.0, build_seconds * args.timeout_factor + 30)
    test_timeout = max(30.0, test_seconds * args.timeout_factor + 10)
    print(f"xmutate: {len(found)} mutants; a normal run builds in {build_seconds:.0f} s and "
          f"tests in {test_seconds:.0f} s", flush=True)

    for path, n, name, before, after in found:
        if args.budget and time.monotonic() - began > args.budget:
            results["stopped"] = f"the time budget of {args.budget:.0f} s was used up"
            break
        status, seconds = try_mutant(path, n, after, args.build, args.test, build_timeout, test_timeout)
        results["mutants"].append({"file": path, "line": n, "operator": name,
                                   "original": before.strip(), "mutated": after.strip(),
                                   "status": status, "seconds": round(seconds, 1)})
        print(f"  {status:12s} {path}:{n}: {before.strip()}  ->  {after.strip()}", flush=True)
        write()
    if args.build:
        run(args.build, build_timeout)       # leave the build as it was: built from the unchanged source
    write()
    s = results["summary"]
    print(f"xmutate: {s['total']} tried in {s['seconds']:.0f} s: {s.get('killed', 0)} killed, "
          f"{s.get('timeout', 0)} timed out, {s.get('survived', 0)} survived, "
          f"{s.get('build_failed', 0)} did not build")
    return 0


if __name__ == "__main__":
    sys.exit(main())
