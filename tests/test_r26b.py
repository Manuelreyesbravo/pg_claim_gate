# Licensed under the Apache License, Version 2.0. Author: Manuel Reyes Bravo
"""Round r26b: the blame flip-check smoke pilot accepts the boundary outcome of decision 2,
checked on the results.json the real smoke test of 2026-11-26 wrote (captured, not invented)."""
import copy
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "calib"))
import e2_pilots as EP  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "r26b", "smoke-flipcheck-blame-results.json")
JID = "fc-" + EP.FLIPB_SMOKE_ID


def real():
    with open(FIX) as f:
        return json.load(f)


def with_point(res, label, verdict):
    res = copy.deepcopy(res)
    for p in res["results"][JID]["points"]:
        if p["label"] == label:
            p["verdict"] = verdict
    return res


class BlamePilotVerdict(unittest.TestCase):
    def test_fixture_is_the_real_boundary_case(self):
        pts = {p["label"]: p["verdict"] for p in real()["results"][JID]["points"]}
        self.assertEqual(pts, {"bug_at": "REPRODUCED", "clean_at": EP.BLAME_BOUNDARY_VERDICT})

    def test_blame_pilot_passes_on_the_real_boundary_result(self):
        self.assertEqual(EP.flipcheck_verdict(real(), JID, blame=True), ("PASSED", []))

    def test_strict_result_still_passes(self):
        res = with_point(real(), "clean_at", "NOT_REPRODUCED")
        self.assertEqual(EP.flipcheck_verdict(res, JID, blame=True), ("PASSED", []))

    def test_boundary_is_not_accepted_outside_the_blame_pilot(self):
        st, why = EP.flipcheck_verdict(real(), JID)
        self.assertEqual(st, "FAILED")
        self.assertTrue(any("clean_at" in w for w in why))

    def test_boundary_at_the_bug_point_still_fails(self):
        res = with_point(real(), "bug_at", EP.BLAME_BOUNDARY_VERDICT)
        st, why = EP.flipcheck_verdict(res, JID, blame=True)
        self.assertEqual(st, "FAILED")
        self.assertTrue(any("bug_at" in w for w in why))

    def test_other_inconclusive_at_the_clean_point_still_fails(self):
        for v in ("INCONCLUSIVE(setup_error)", "FLAKY", None):
            res = with_point(real(), "clean_at", v)
            self.assertEqual(EP.flipcheck_verdict(res, JID, blame=True)[0], "FAILED", v)

    def test_stopped_campaign_still_fails(self):
        res = copy.deepcopy(real())
        res["stopped"] = "infra"
        self.assertEqual(EP.flipcheck_verdict(res, JID, blame=True)[0], "FAILED")


if __name__ == "__main__":
    unittest.main()
