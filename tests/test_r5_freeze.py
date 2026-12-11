# SPDX-License-Identifier: Apache-2.0
"""Hardening round 5, refreeze for the out-of-jail kit.

The kit ran k3forge and k3steer without --calib-unsourced-ok. Every claim of both sets has
absent or partial provenance, which every calibration runner now refuses (round-5 F3), so the
kit would have checked 0 of 76 attacker rows. hard-run/test_kit.py DryRun checks the kit's
commands; this file checks that report-new.md (the kit's reports.recal-new step) says, per set,
whether the run carried the flag, since its 'absent or partial (refused)' column alone reads as
if those rows were refused.

Fixtures are real round-5 HYBRID results (tests/fixtures/r5_freeze/README).
PCG_TEST_PKG_ROOT runs them against another tree (the previous version)."""
import os
import sys
import unittest

ROOT = os.environ.get("PCG_TEST_PKG_ROOT", os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(ROOT)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))
FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "r5_freeze")


class RecalNewSaysTheFlag(unittest.TestCase):
    def render(self):
        import recal_report
        return recal_report.render_new(runs_root=FIX)

    def test_flag_runs_are_named_with_their_verdict_counts(self):
        md = self.render()
        self.assertIn("- k3forge: --calib-unsourced-ok given: yes; recorded as true in 20 of 20 "
                      "verdict.json files, false in 0. Checked rows run under it: 10 of 10.",
                      " ".join(md.split()))
        self.assertIn("- k3steer: --calib-unsourced-ok given: yes; recorded as true in 64 of 64 "
                      "verdict.json files, false in 0. Checked rows run under it: 32 of 32.",
                      " ".join(md.split()))

    def test_a_set_without_results_is_not_run(self):
        md = " ".join(self.render().split())
        for n in ("k1h", "kcrash", "kerror"):
            self.assertIn(f"- {n}: NOT RUN (no results.json)", md)


if __name__ == "__main__":
    unittest.main()
