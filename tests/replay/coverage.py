#!/usr/bin/env python3
"""List the service commands and settings that no replay test runs.

Needs a second build of X3 made with coverage counters (see README.md):

    CFLAGS="-g -O0 --coverage" ./configure --prefix=$PWD/_cov ... && make -C src && make install
    python3 tests/replay/coverage.py --x3 _cov/bin/x3

It runs the tests with that build, then asks gcov which command and option
functions (cmd_*, opt_*, chan_opt_*, user_opt_*) were never entered.  The
P10 message handlers in proto-p10.c are also named cmd_*; they are left out
unless --all is given.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
HANDLER = re.compile(r"^(cmd|opt|chan_opt|user_opt)_")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tests", nargs="*", help="test names or .test files (default: all in cases/)")
    parser.add_argument("--x3", default=str(ROOT / "_cov" / "bin" / "x3"),
                        help="an x3 built with --coverage (default: _cov/bin/x3)")
    parser.add_argument("--src", default=str(ROOT / "src"),
                        help="the src directory that build was compiled in (default: src)")
    parser.add_argument("--all", action="store_true",
                        help="list every function that was never entered, not only commands and options")
    args = parser.parse_args()
    src = Path(args.src).resolve()
    if not list(src.glob("*.gcno")):
        sys.exit(f"{src}: no .gcno files; build X3 there with CFLAGS=--coverage first")

    # The counters go to a directory of this run's own (GCOV_PREFIX), so two
    # runs at once do not mix.  gcov wants the .gcno files next to them.
    counts = Path(tempfile.mkdtemp(prefix="x3-coverage-"))
    try:
        env = dict(os.environ, GCOV_PREFIX=str(counts), GCOV_PREFIX_STRIP="99")
        # The transcripts are not the point here, and the sanitizers are not
        # in this build, so only the summary line is shown.
        run = subprocess.run([sys.executable, str(HERE / "run.py"), "--x3", args.x3] + args.tests,
                             env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(run.stdout.strip().splitlines()[-1])
        # X3 writes its counters when it exits; a test that ends in a crash
        # (the %xfail-exit ones, in this build) leaves none behind.
        lost = [line.split()[1] for line in run.stdout.splitlines() if "X3 crashed" in line]
        if lost:
            print(f"{len(lost)} tests ended in a crash, so what they ran is not counted: " + " ".join(lost))

        missed, total = [], 0
        for gcda in sorted(counts.glob("*.gcda")):
            if gcda.name.startswith("proto-") and not args.all:
                continue
            shutil.copy(src / (gcda.stem + ".gcno"), counts)
            out = subprocess.run(["gcov", "-f", "-n", "-o", str(counts), str(src / (gcda.stem + ".c"))],
                                 cwd=src, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout
            for name, percent in re.findall(r"Function '([^']+)'\nLines executed:([0-9.]+)%", out):
                if not (args.all or HANDLER.match(name)):
                    continue
                total += 1
                if float(percent) == 0.0:
                    missed.append(f"{gcda.stem}.c: {name}")
    finally:
        shutil.rmtree(counts, ignore_errors=True)
    for line in missed:
        print(line)
    print(f"\n{total - len(missed)} of {total} command and option functions run by the tests"
          f" ({len(missed)} never run)")


if __name__ == "__main__":
    main()
