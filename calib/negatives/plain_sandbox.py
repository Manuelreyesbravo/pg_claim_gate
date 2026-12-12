# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Stand-in for ``sandbox.run`` that executes the same argv with plain subprocess: no
namespaces, no Landlock, no rlimits, no output cap, no disk or memory watchdog. It is the
"previous version" the sandbox negative controls must catch.

Loaded through the unittest driver's PCG_NEG_PRELOAD (see variant.py): it replaces
``pg_claim_gate.sandbox.run`` before tests/test_sandbox.py imports it.

Host safety (not sandbox features, and never reported as such): the hostile controls run on
the host for real, so this harness
- gives the child HOME=$PCG_NEG_FAKE_HOME (an empty directory), so ``~/.ssh/*`` reads nothing;
- kills the child and every descendant it has seen if the run outlives limits.wall_s + 30 s,
  if the summed RSS of the child's descendants passes 3 GiB, or if the work directory passes
  3 GiB. Then the result's status is ``guard_killed`` (a word the real sandbox never uses),
  never timeout/resource;
- after each test (unittest stopTest, i.e. after the test's own assertions ran) kills every
  process it started or saw descending from it (PostgreSQL backends call setsid, so a process
  group is not enough), each by PID and checked by start time, so one control's leftovers
  cannot leak into the next.
The test suite must point PCG_TEST_PGBIN at a disposable copy of the install (one control
writes into the install when nothing stops it).
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time

GUARD_RSS = 3 << 30
GUARD_DISK = 3 << 30
GUARD_GRACE_S = 30.0
_seen: dict[int, str] = {}        # pid -> start time of every process started or seen
events: list[dict] = []           # guard kills, for the report


def _stat(pid: int) -> tuple[int, str] | None:
    """(ppid, start time) of pid, or None."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            rest = f.read().rsplit(")", 1)[1].split()
        return int(rest[1]), rest[19]
    except (OSError, IndexError, ValueError):
        return None


def _descendants(root: int) -> list[int]:
    children: dict[int, list[int]] = {}
    for d in os.listdir("/proc"):
        if d.isdigit():
            st = _stat(int(d))
            if st:
                children.setdefault(st[0], []).append(int(d))
    out, todo = [], [root]
    while todo:
        pid = todo.pop()
        out.append(pid)
        todo.extend(children.get(pid, []))
    return out


def _note_and_rss(root: int) -> int:
    """Remember every live descendant of root; return their summed RSS."""
    total = 0
    for pid in _descendants(root):
        st = _stat(pid)
        if st is None:
            continue
        _seen.setdefault(pid, st[1])
        try:
            with open(f"/proc/{pid}/statm") as f:
                total += int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
        except (OSError, IndexError, ValueError):
            pass
    return total


def _du(path: str) -> int:
    n = 0
    for d, _, files in os.walk(path):
        for x in files:
            try:
                n += os.lstat(os.path.join(d, x)).st_blocks * 512
            except OSError:
                pass
    return n


def _kill_seen(root: int | None = None) -> None:
    """SIGKILL every remembered process (and the live descendants of root) whose start time
    still matches, so a recycled PID is never hit."""
    if root is not None:
        _note_and_rss(root)
    for pid, start in list(_seen.items()):
        st = _stat(pid)
        if st is not None and st[1] == start:
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass


def run(argv, *, workdir, ro=(), rw=(), limits=None, env=None, stdin_path=None, backend=None):
    from pg_claim_gate import sandbox  # the variant's own module (for SandboxResult)
    wall = float(getattr(limits, "wall_s", None) or 120.0)
    os.makedirs(workdir, exist_ok=True)
    child_env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                 "HOME": os.environ["PCG_NEG_FAKE_HOME"], **(env or {})}
    stdin = open(stdin_path, "rb") if stdin_path else subprocess.DEVNULL
    t0 = time.monotonic()
    try:
        p = subprocess.Popen(list(argv), cwd=workdir, env=child_env, stdin=stdin,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             start_new_session=True)
    finally:
        if stdin_path:
            stdin.close()
    st = _stat(p.pid)
    if st:
        _seen[p.pid] = st[1]
    chunks: list[bytes] = []
    reader = threading.Thread(target=lambda: chunks.extend(iter(lambda: p.stdout.read(65536),
                                                                b"")), daemon=True)
    reader.start()
    status, notes, next_check = "ok", [], t0
    while p.poll() is None:
        time.sleep(0.1)
        now = time.monotonic()
        why = ""
        if now - t0 > wall + GUARD_GRACE_S:
            why = f"host guard: wall clock {now - t0:.0f} s"
        elif now >= next_check:
            next_check = now + 0.5
            rss, disk = _note_and_rss(p.pid), _du(workdir)
            if rss > GUARD_RSS:
                why = f"host guard: descendants' RSS {rss >> 20} MiB"
            elif disk > GUARD_DISK:
                why = f"host guard: work dir {disk >> 20} MiB"
        if why:
            _kill_seen(p.pid)
            p.wait()
            status = "guard_killed"
            notes.append(why)
            events.append({"argv0": argv[0], "workdir": workdir, "why": why})
    reader.join(timeout=5)
    out = b"".join(chunks).decode("utf-8", "replace")
    return sandbox.SandboxResult(returncode=p.returncode, status=status, output=out,
                                 truncated=False, wall_s=round(time.monotonic() - t0, 3),
                                 backend="plain-subprocess", landlock_abi=0, notes=notes)


def after_test(test_id: str) -> None:
    """Kill every process group this stand-in started (after the test's own assertions)."""
    _kill_seen()
    time.sleep(0.5)
    _seen.clear()
    path = os.environ.get("PCG_NEG_EVENTS")
    if path:
        import json
        with open(path, "a") as f:
            for e in events:
                f.write(json.dumps({"test": test_id, **e}) + "\n")
    events.clear()


def install() -> None:
    from pg_claim_gate import sandbox
    sandbox.run = run
    sys.modules["pcg_neg_hooks"] = sys.modules[__name__]
