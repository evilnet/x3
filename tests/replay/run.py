#!/usr/bin/env python3
"""Replay tests: run the real X3 against a scripted uplink and a scripted clock.

X3's replay mode (x3 -r FILE) reads the lines its uplink would send from a
file instead of a socket and takes the time from the timestamps in that file.
Each test in cases/ is such a script.  This runner feeds it to X3, collects
everything X3 sent and logged, and compares that transcript with the reviewed
one stored next to the script.  See README.md.
"""

import argparse
import difflib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CASES = HERE / "cases"

# Every script starts at this moment (UTC) and each line it sends is stamped
# STEP later than the one before, so nothing depends on the real clock.
START = datetime(2027, 1, 1, 12, 0, 0)
STEP = timedelta(seconds=5)
START_EPOCH = int(START.replace(tzinfo=timezone.utc).timestamp())

# What the fake uplink says first.  The password is the example config's.
PREAMBLE = [
    "PASS :laoo,rpe",
    f"SERVER irc.test 1 {START_EPOCH} {START_EPOCH} J10 AB]]] +h6 :Test ircd",
]

# The test config is x3.conf.example with these exact-text replacements, so
# the tests run on the shipped defaults.  Each left side must occur exactly
# once; if the example changes under one of them, the run stops and says so.
BASE_CONF_EDITS = [
    # Short server name for scripts to address: AuthServ@x3.test
    ('"hostname" "X3.AfterNET.Services";  // The servers name',
     '"hostname" "x3.test";  // The servers name'),
    # The scripted uplink never answers a PING, so X3 must never send one, or
    # a script that moves the clock forward ends in a ping timeout.
    ('    "ping_freq" "60";', '    "ping_freq" "1000000000";'),
    # No mail: REGISTER completes at once and nothing runs sendmail.
    ('"email_enabled" "1";', '"email_enabled" "0";'),
    ('"mail" {\n    "enable" "1";', '"mail" {\n    "enable" "0";'),
    # No snoop channel: it would add a line to the transcript for every event.
    ('    "snoop" {', '    "snoop-off" {'),
    # Log to stdout only, where the runner reads it; nothing to IRC or files.
    ('"*.*" ("std:out", "file:everything.log");', '"*.*" "std:out";'),
    ('    "*.override,error,fatal" "irc:#TheOps";', '    //"*.override,error,fatal" "irc:#TheOps";'),
    ('    "*.staff" "irc:#MrSnoopy";', '    //"*.staff" "irc:#MrSnoopy";'),
    ('    "ChanServ.*" "file:chanserv.log";', '    //"ChanServ.*" "file:chanserv.log";'),
    # The database goes in the test's own scratch directory.
    ('        "filename" "x3.db";', '        "filename" "@RUNDIR@/x3.db";'),
]

UNEXPECTED = "error: Unexpected output during replay: "
REPLAY_START = "info: Beginning replay..."
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class TestError(Exception):
    """A problem with the test itself (not with X3)."""


def parse_duration(text, where):
    try:
        if not text[:-1].isdigit():
            raise ValueError
        return timedelta(seconds=int(text[:-1]) * UNITS[text[-1]])
    except (KeyError, ValueError, IndexError):
        raise TestError(f"{where}: bad clock step '@+{text}' (use e.g. @+90s, @+5m, @+2h, @+3d)")


class Script:
    """A .test file, read: what to send, and how to judge the result."""

    def __init__(self):
        self.now = START
        self.extra = timedelta()
        self.replay = [stamp(self.now, line) for line in PREAMBLE]
        self.edits = []     # (old, new) config replacements
        self.masks = []     # compiled regexes blanked out of the transcript
        self.xfail = None   # why X3 is expected to crash, if it is
        self.xfail_exit = None  # why X3 is expected to crash while shutting down
        self.last = None    # the last line of the script proper

    def read(self, path, including=()):
        if path in including:
            raise TestError(f"{path.name} includes itself")
        try:
            text = path.read_text()
        except OSError as err:
            raise TestError(f"cannot read {path}: {err.strerror}")
        for number, raw in enumerate(text.splitlines(), 1):
            line = raw.rstrip()
            where = f"{path.name}:{number}"
            if not line or line.startswith("#"):
                continue
            if line.startswith("%conf "):
                old, sep, new = line[len("%conf "):].partition(" => ")
                if not sep:
                    raise TestError(f"{where}: expected '%conf OLD TEXT => NEW TEXT'")
                self.edits.append((old, new))
            elif line.startswith("%include "):
                self.read(path.parent / line[len("%include "):].strip(), including + (path,))
            elif line.startswith("%mask "):
                try:
                    self.masks.append(re.compile(line[len("%mask "):]))
                except re.error as err:
                    raise TestError(f"{where}: bad %mask pattern: {err}")
            elif line.startswith("%xfail-exit "):
                self.xfail_exit = line[len("%xfail-exit "):].strip()
            elif line.startswith("%xfail "):
                self.xfail = line[len("%xfail "):].strip()
            elif line == "@same":
                self.extra -= STEP
            elif line.startswith("@+"):
                self.extra += parse_duration(line[2:], where)
            elif line.startswith(("%", "@")):
                raise TestError(f"{where}: unknown directive '{line}'")
            else:
                self.now += max(STEP + self.extra, timedelta())
                self.extra = timedelta()
                self.replay.append(stamp(self.now, line))
                self.last = line
        return self


def stamp(when, line):
    # The layout x3 -r expects: timestamp, "(info) ", three spaces, the line.
    return f"[{when:%H:%M:%S %m/%d/%Y}] (info)    {line}"


def make_conf(rundir, edits):
    text = (ROOT / "x3.conf.example").read_text()
    for old, new in BASE_CONF_EDITS + edits:
        count = text.count(old)
        if count != 1:
            raise TestError(
                f"config edit must match x3.conf.example exactly once, "
                f"but matches {count} times: {old!r}")
        text = text.replace(old, new)
    return text.replace("@RUNDIR@", str(rundir))


def transcript_of(output, masks=()):
    """Turn X3's raw output into the transcript that is compared."""
    lines = output.splitlines()
    if REPLAY_START not in lines:
        return None
    result = []
    for line in lines[lines.index(REPLAY_START) + 1:]:
        if not line or line.startswith("    -") or line == "Initializing daemon...":
            continue  # start-up banner, which carries the build date
        for mask in masks:
            line = mask.sub("<masked>", line)
        if line.startswith(UNEXPECTED):
            result.append("<- " + line[len(UNEXPECTED):])
        elif line.startswith("   "):
            result.append("-> " + line[3:])
        else:
            result.append("log " + line)
    return "\n".join(result) + "\n"


def sanitizer_report(output, markers=("ERROR: AddressSanitizer", "ERROR: LeakSanitizer")):
    for marker in markers:
        at = output.find(marker)
        if at >= 0:
            start = output.rfind("\n", 0, at) + 1
            return "\n".join(output[start:].splitlines()[:45])
    return None


def run_case(x3, path, update):
    """Run one test.  Returns (failure description or None, note or None)."""
    expected_path = path.with_suffix(".expected")
    script = Script().read(path)
    rundir = Path(tempfile.mkdtemp(prefix="x3-replay-"))
    try:
        (rundir / "x3.conf").write_text(make_conf(rundir, script.edits))
        (rundir / "script.replay").write_text("\n".join(script.replay) + "\n")
        env = dict(os.environ, TZ="UTC")
        env.setdefault("ASAN_OPTIONS", "detect_leaks=1:detect_stack_use_after_return=1")
        env.setdefault("LSAN_OPTIONS", f"suppressions={HERE / 'lsan.supp'}:print_suppressions=0")
        try:
            done = subprocess.run(
                [str(x3), "-c", str(rundir / "x3.conf"), "-r", str(rundir / "script.replay"), "-f", "-d"],
                cwd=rundir, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        except subprocess.TimeoutExpired:
            return "X3 did not finish within 120 seconds", None
        output = done.stdout.decode("utf-8", "replace")
    finally:
        shutil.rmtree(rundir, ignore_errors=True)

    if script.xfail:
        # A test for a bug X3 still has: it passes while X3 still crashes.
        # There is no transcript to compare, because a crash cuts it short.
        crashed = sanitizer_report(output, ("ERROR: AddressSanitizer",)) or done.returncode < 0
        if crashed:
            return None, f"known bug: {script.xfail}"
        return None, (f"X3 no longer crashes here ({script.xfail}).  If this x3 was built with "
                      f"AddressSanitizer, the bug is fixed: remove the %xfail line and commit the transcript.")

    note = None
    report = sanitizer_report(output)
    if script.xfail_exit:
        # A bug in X3's shutdown: everything up to the crash is still compared,
        # so the test keeps its transcript.  The leak check never gets to run.
        at = output.find("ERROR: AddressSanitizer")
        if at >= 0:
            output = output[:output.rfind("\n", 0, output.rfind("\n", 0, at)) + 1]
            report = None
            note = f"known bug at exit: {script.xfail_exit}"
        elif done.returncode < 0:
            # A build without the sanitizer died instead; how far its output
            # got is not dependable, so there is nothing to compare.
            return None, f"known bug at exit: {script.xfail_exit}; X3 crashed, transcript not compared"
        elif not report:
            note = (f"X3 no longer crashes at exit ({script.xfail_exit}).  If this x3 was built with "
                    f"AddressSanitizer, the bug is fixed: remove the %xfail-exit line and run --update.")
    if report:
        return "sanitizer error in X3:\n" + report, None
    transcript = transcript_of(output, script.masks)
    if transcript is None:
        return "X3 did not get as far as the replay; its output:\n" + output[-3000:], None
    if script.xfail_exit:
        if f"-> {script.last}\n" not in transcript_of(output):
            return "X3 crashed before the end of the script; end of its output:\n" + output[-3000:], None
    elif done.returncode != 0:
        return f"X3 exited with status {done.returncode}; end of its output:\n" + output[-3000:], None

    if update:
        if not expected_path.exists() or expected_path.read_text() != transcript:
            expected_path.write_text(transcript)
            print(f"  wrote {os.path.relpath(expected_path)}")
        return None, note
    if not expected_path.exists():
        return f"no {expected_path.name}; run with --update, review the file, and commit it", None
    expected = expected_path.read_text()
    if expected == transcript:
        return None, note
    diff = difflib.unified_diff(
        expected.splitlines(), transcript.splitlines(),
        f"{expected_path.name} (expected)", "this run", lineterm="")
    return "transcript differs:\n" + "\n".join(diff), None


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tests", nargs="*", help="test names or .test files (default: all in cases/)")
    parser.add_argument("--x3", default=os.environ.get("X3", str(ROOT / "_replay" / "bin" / "x3")),
                        help="the x3 binary to test (default: _replay/bin/x3, or $X3)")
    parser.add_argument("--update", action="store_true",
                        help="rewrite the .expected transcripts from this run instead of comparing")
    args = parser.parse_args()

    x3 = Path(args.x3).resolve()
    if not x3.is_file():
        sys.exit(f"{x3}: no such x3 binary; build one with its own --prefix (see tests/replay/README.md)")
    # X3 changes into its compiled-in data directory if that exists, and would
    # then read and write the pid file and databases of a real installation.
    if (x3.parent.parent / "var" / "x3").is_dir():
        sys.exit(f"{x3} looks like an installed X3 with a data directory; "
                 f"refusing to run tests with it.  Use a build with its own --prefix.")

    if args.tests:
        paths = [Path(t) if t.endswith(".test") else CASES / f"{t}.test" for t in args.tests]
    else:
        paths = sorted(CASES.glob("*.test"))
    if not paths:
        sys.exit("no tests found")

    failed = 0
    for path in paths:
        try:
            problem, note = run_case(x3, path, args.update)
        except (TestError, OSError) as err:
            problem, note = str(err), None
        if problem:
            failed += 1
            print(f"FAIL {path.stem}")
            print("  " + problem.replace("\n", "\n  "))
        elif note:
            print(f"ok   {path.stem}  [{note}]")
        else:
            print(f"ok   {path.stem}")
    print(f"\n{len(paths) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
