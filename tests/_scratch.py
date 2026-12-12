# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Scratch directories for tests that need a certain file system (round 13, E2 suite gate).

Two E2 test families pull TMPDIR in opposite directions: test_buildbox needs a PCG_HOME whose
real path is NOT under $HOME (it asserts the build profile names no home path), while the patch
and K1-patch tests need reflink copies (cp --reflink=always), which a tmpfs /tmp cannot do. One
TMPDIR cannot serve both, so each test asks here for the kind it needs and makes its own
directory there. Nothing is weakened: a test whose kind of directory does not exist on this host
is skipped with a reason that starts with "NOT RUN:" (the kits count it as NOT RUN)."""
from __future__ import annotations

import os
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _home() -> str:
    return os.path.realpath(os.path.expanduser("~"))


def _writable(d: str | None) -> bool:
    return bool(d) and os.path.isdir(d) and os.access(d, os.W_OK | os.X_OK)


def outside_home_root() -> str | None:
    """A writable directory whose real path is outside $HOME, or None."""
    home = _home()
    for d in (os.environ.get("PCG_TEST_NONHOME_TMP"), tempfile.gettempdir(), "/dev/shm",
              "/tmp", "/var/tmp"):
        if _writable(d):
            r = os.path.realpath(d)
            if r != home and not r.startswith(home + os.sep):
                return d
    return None


def _reflinks(d: str) -> bool:
    try:
        t = tempfile.mkdtemp(prefix=".pcg-reflink-probe-", dir=d)
    except OSError:
        return False
    try:
        a = os.path.join(t, "a")
        with open(a, "wb") as f:
            f.write(b"x")
        return subprocess.run(["cp", "--reflink=always", a, a + "2"],
                              capture_output=True).returncode == 0
    finally:
        subprocess.run(["rm", "-rf", "--", t], capture_output=True)


def reflink_root() -> str | None:
    """A writable directory where cp --reflink=always works, or None: the explicit settings
    first, then the system tmp dir, PCG_HOME and the directory holding this tree."""
    seen = set()
    for d in (os.environ.get("PCG_REFLINK_TMP"), os.environ.get("PCG_PATCH_TMP"),
              tempfile.gettempdir(), os.environ.get("PCG_HOME"), os.path.dirname(ROOT)):
        if not _writable(d) or os.path.realpath(d) in seen:
            continue
        seen.add(os.path.realpath(d))
        if _reflinks(d):
            return d
    return None


NOT_RUN_NONHOME = ("NOT RUN: no writable directory outside $HOME (set PCG_TEST_NONHOME_TMP); the "
                   "build profile check needs a PCG_HOME there")
NOT_RUN_REFLINK = ("NOT RUN: no writable directory with reflink copies (set PCG_REFLINK_TMP); "
                   "tmpfs has none")
