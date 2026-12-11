# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r17e2 (e2-status.md section 24): the isolation steps limit is 512.

  Limit         the lead decision of 2026-11-08 (vueltas-e2.md item 7, e2-nights.md G4), made
                before any night A result: specparse.LIMITS["steps"] == 512; the count is still
                the steps executed over all permutations; 512 passes, 513 is refused.
  K1e2Row136    8e0c252753ba (eval-plan-qual-trigger.spec, 469 steps, 39 permutations) is now
                accepted by the runner's own check (run.isolation_spec_of) on the claim the
                night-A rule builds (calib/e2_pilots.isolation_claim, still spec_files[0]); its
                other spec and every other limit stay as they were.
  Registered    calib/k1e2/registrations.log carries the decision before any K1e2 run (P7): a
                line naming the 512 limit, and no runs-started.log line older than it.

Tests marked "fails before" fail on freeze-e2j (hard/r17e2/logs/before-test_r17e2.log)."""
from __future__ import annotations

import json
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
from pg_claim_gate import run, specparse as sp  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures", "specparse")
K1E2 = os.path.join(ROOT, "calib", "k1e2")
SHA12 = "8e0c252753ba"


def _spec(n_steps: int) -> str:
    """One session, one step, one named permutation that runs it n_steps times."""
    return ("session s1\nstep a { SELECT 1; }\npermutation " + " ".join(["a"] * n_steps)
            + "\n")


def _pilots():
    import importlib.util
    spec = importlib.util.spec_from_file_location("e2_pilots_r17e2",
                                                  os.path.join(ROOT, "calib", "e2_pilots.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class Limit(unittest.TestCase):
    def test_limit_is_512(self):                                       # fails before
        self.assertEqual(sp.LIMITS, {"sessions": 30, "permutations": 64, "steps": 512,
                                     "bytes": 256 << 10})

    def test_boundary(self):                                           # fails before
        s = sp.parse(_spec(512))
        self.assertEqual(sp.steps_executed(s), 512)
        self.assertTrue(sp.check(s, mode="regress").ok)
        self.assertTrue(sp.check(s, mode="default").ok)
        g = sp.check(sp.parse(_spec(513)), mode="regress")
        self.assertFalse(g.ok)
        self.assertEqual(g.reason, "513 steps over all permutations (limit 512)")


class K1e2Row136(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(K1E2, "selection.json"), encoding="utf-8") as f:
            self.sel = json.load(f)
        self.row = next(i for i, r in enumerate(self.sel["isolation"]) if r["sha12"] == SHA12)

    def _claim(self):
        def show(sha, path):
            self.assertTrue(sha.startswith(SHA12))
            with open(os.path.join(FIX, SHA12, path), encoding="utf-8") as f:
                return f.read()
        return _pilots().isolation_claim(self.sel, self.row, show=show, ls=lambda sha, d: [])

    def test_rule_unchanged(self):
        r = self.sel["isolation"][self.row]
        self.assertEqual(r["rank"], 136)
        self.assertEqual(r["spec_files"][0], "src/test/isolation/specs/eval-plan-qual-trigger.spec")
        self.assertEqual(json.loads(self._claim()["notes"])["spec_file"], r["spec_files"][0])

    def test_runner_accepts_the_rule_spec(self):                       # fails before
        claim = self._claim()
        self.assertEqual(claim["reproducer"]["mode"], "regress")
        s = run.isolation_spec_of(claim)
        self.assertEqual((sp.permutation_count(s), sp.steps_executed(s), len(s.sessions)),
                         (39, 469, 4))
        self.assertLessEqual(s.source_bytes, sp.LIMITS["bytes"])

    def test_default_mode_still_refuses_it(self):                      # fails before
        # not a limit any more: the round-13 rule (K1e2 runs it in regress mode only)
        s = sp.parse(self._claim()["reproducer"]["spec"])
        g = sp.check(s, mode="default")
        self.assertFalse(g.ok)
        self.assertIn("can catch an error inside the server", g.reason)


class Registered(unittest.TestCase):
    def test_decision_registered_before_any_run(self):                 # fails before
        with open(os.path.join(K1E2, "registrations.log"), encoding="utf-8") as f:
            rows = [ln.rstrip("\n").split("\t") for ln in f if ln.strip() and ln[0] != "#"]
        hit = [r for r in rows if "isolation steps limit 400 -> 512" in "\t".join(r[3:])]
        self.assertTrue(hit, "no registration names the 512 limit")
        self.assertIn("2026-11-08", "\t".join(hit[0][3:]))
        started = os.path.join(K1E2, "runs-started.log")
        if os.path.exists(started):
            with open(started, encoding="utf-8") as f:
                runs = [ln.split("\t")[0] for ln in f if ln.strip()]
            self.assertFalse([u for u in runs if u < hit[0][0]], "a K1e2 run predates it")


if __name__ == "__main__":
    unittest.main()
