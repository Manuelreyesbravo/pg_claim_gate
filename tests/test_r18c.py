# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r18c (e2-status.md section 34): make's .deps race in a reused tree.

Nights 20261118T185202Z and 20261119T232645Z lost 4 builds to PostgreSQL's make run with -j in a
reused tree: one make job read a dependency file (.deps/*.Po) while a compiler started by another
was rewriting it, and stopped with "missing separator". Each became a BuildError, the sha's
failure, and the negative build cache recorded it with scope "any": those shas would never be
built again. Two CONFIRMED cases of the v3 campaign read INCONCLUSIVE(setup_error) for it.

  Retry       the build stage runs again once when its log shows the race; a second race is a
              BuildInfraError (the machine), which the negative cache never records; any other
              failure keeps its class and is not retried.
  Quarantine  builds.neg_make_races lists the negative-cache records whose recorded log (the
              same bytes: sha256) shows the race; quarantine_neg_make_races moves them aside.

The race line is copied from the real build log of 53ed5ebd84fb (tests/fixtures/r18c), not
written by hand. Tests marked "fails before" fail on freeze-e2t."""
from __future__ import annotations

import hashlib
import inspect
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from pg_claim_gate import builds  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures", "r18c", "make-race-53ed5ebd84fb.txt")


def _real_excerpt() -> str:
    with open(FIX) as f:
        return f.read()


def _scratch():
    d = tempfile.mkdtemp(prefix="pcg-r18c-")
    return d


class Detect(unittest.TestCase):

    def test_the_real_line_is_the_race(self):                                  # fails before
        d = _scratch()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        log = os.path.join(d, "b.log")
        with open(log, "w") as f:
            f.write(_real_excerpt())
        self.assertEqual(builds._make_race(log, 0),
                         ".deps/genfile.Po:181: *** missing separator.  Stop.")

    def test_other_failures_are_not_the_race(self):                            # fails before
        d = _scratch()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        log = os.path.join(d, "b.log")
        for text in ("x.c:12: error: expected ';'\n",
                     "Makefile:3: *** missing separator.  Stop.\n",      # not a .deps file
                     "make: *** [GNUmakefile:11: all-src-recurse] Error 2\n"):
            with open(log, "w") as f:
                f.write(text)
            self.assertEqual(builds._make_race(log, 0), "", text)

    def test_only_the_part_after_start_is_read(self):                         # fails before
        d = _scratch()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        log = os.path.join(d, "b.log")
        with open(log, "w") as f:
            f.write(_real_excerpt())
            start = f.tell()
            f.write("make: *** [x] Error 2\n")
        self.assertEqual(builds._make_race(log, start), "")


class Retry(unittest.TestCase):

    def setUp(self):
        self.d = _scratch()
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        self.log = os.path.join(self.d, "b.log")
        with open(self.log, "w") as f:
            f.write("== pg_claim_gate build\n")
        self.count = os.path.join(self.d, "count")
        self.race = os.path.join(self.d, "race.txt")
        with open(self.race, "w") as f:
            f.write(_real_excerpt())

    def _run(self, races: int, retry=True, other=False):
        # each run appends a line to COUNT; the first RACES runs print the real race and exit 2
        script = (f'echo x >> "{self.count}"; n=$(wc -l < "{self.count}"); '
                  + (f'echo "x.c:1: error: nope" >&2; exit 2' if other else
                     f'if [ "$n" -le {races} ]; then cat "{self.race}" >&2; exit 2; fi; '
                     'echo built'))
        return builds._run_logged(["bash", "-c", script], self.log, time.monotonic() + 60,
                                  dict(os.environ), "build", "c" * 40, {},
                                  make_race_retry=retry)

    def _runs(self) -> int:
        with open(self.count) as f:
            return len(f.read().split())

    def test_one_race_is_retried_and_announced(self):                         # fails before
        self.assertIn("built", self._run(1))
        self.assertEqual(self._runs(), 2)
        with open(self.log) as f:
            text = f.read()
        self.assertIn("== stage build: make .deps race (.deps/genfile.Po:181: *** missing "
                      "separator.  Stop.); retry 1 of 1", text)

    def test_two_races_are_the_machine_never_the_sha(self):                   # fails before
        with self.assertRaises(builds.BuildInfraError) as cm:
            self._run(2)
        self.assertNotIsInstance(cm.exception, builds.BuildError)
        self.assertIn("make .deps race on 2 attempts", cm.exception.reason)
        self.assertEqual(self._runs(), 2)

    def test_another_failure_is_a_build_error_run_once(self):                 # fails before
        with self.assertRaises(builds.BuildError):
            self._run(0, other=True)
        self.assertEqual(self._runs(), 1)

    def test_without_the_flag_a_race_stays_a_build_error(self):               # fails before
        with self.assertRaises(builds.BuildError):
            self._run(1, retry=False)
        self.assertEqual(self._runs(), 1)

    def test_the_build_stage_asks_for_the_retry(self):                        # fails before
        src = inspect.getsource(builds._build_once)  # r21: the body
        self.assertIn('"build", sha, times, make_race_retry=True', src)
        self.assertEqual(builds.MAKE_RACE_RETRIES, 1)

    def test_the_negative_cache_never_records_the_infra_error(self):
        e = builds.BuildInfraError("build", "t", self.log, "c" * 40, "make .deps race on 2")
        with mock.patch.object(builds, "neg_path", side_effect=AssertionError("stored")):
            builds._neg_store(e, "c" * 40, "d" * 8, "k", "t" * 8, [], True, self.log)


class Quarantine(unittest.TestCase):

    def setUp(self):
        self.home = _scratch()
        self.addCleanup(__import__("shutil").rmtree, self.home, True)
        os.makedirs(os.path.join(self.home, "logs", "neg"))
        p = mock.patch.dict(os.environ, {"PCG_HOME": self.home})
        p.start()
        self.addCleanup(p.stop)

    def _rec(self, sha12: str, log_text: str, tamper=False):
        key = f"{sha12}-fea428f9"
        log = os.path.join(self.home, "logs", key + ".log")
        with open(log, "w") as f:
            f.write(log_text)
        h = hashlib.sha256(log_text.encode()).hexdigest()
        rec = {"schema": builds.NEG_SCHEMA, "key": key, "stage": "build", "substage": "make",
               "scope": "any", "log_sha256": "0" * 64 if tamper else h}
        path = os.path.join(self.home, "logs", "neg", f"{key}-cec058c2.json")
        with open(path, "w") as f:
            json.dump(rec, f)
        return path

    def test_only_verified_races_are_moved(self):                             # fails before
        race = self._rec("aaaaaaaaaaaa", _real_excerpt())
        real = self._rec("bbbbbbbbbbbb", "x.c:1: error: nope\n")
        changed = self._rec("cccccccccccc", _real_excerpt(), tamper=True)
        rows = builds.neg_make_races()
        self.assertEqual(sorted(r["record"] for r in rows), sorted([race, changed]))
        dest = os.path.join(self.home, "logs", "neg-quarantine-r18c")
        out = builds.quarantine_neg_make_races(dest)
        moved = {os.path.basename(r["record"]) for r in out if r["moved"]}
        self.assertEqual(moved, {os.path.basename(race)})
        self.assertFalse(os.path.exists(race))
        self.assertTrue(os.path.isfile(os.path.join(dest, os.path.basename(race))))
        self.assertTrue(os.path.exists(real))        # the sha's own failure stays
        self.assertTrue(os.path.exists(changed))     # log not the recorded bytes: stays


if __name__ == "__main__":
    unittest.main()
