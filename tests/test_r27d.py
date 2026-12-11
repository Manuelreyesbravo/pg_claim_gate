# Licensed under the Apache License, Version 2.0. Author: Manuel Reyes Bravo
"""Round r27d: the smoke test's K1e2 slice (d) criterion (e2_pilots.k1e2iso_verdict) on the two
real smoke verdicts of night G (tests/fixtures/r27d, captured from hard/e2-smoke/20261201T211856Z
and 20261206T074831Z pilots/k1e2iso/run/verdict.json) and on mutations of them."""
import copy
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))
import e2_pilots as EP  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "r27d")


def load(name):
    with open(os.path.join(FIX, name)) as f:
        return json.load(f)


def crashed():
    """Smoke 20261206T074831Z: F NOT_REPRODUCED, F^ INCONCLUSIVE(not_run), a TRAP in every rep."""
    return load("smoke-20261206-k1e2iso-verdict.json")


def build(doc, lab):
    return [b for b in doc["builds"] if lab in b["labels"]][0]


class IsoSmokeCriterion(unittest.TestCase):
    def test_fixture_is_what_the_smoke_saw(self):
        d = crashed()
        self.assertEqual(build(d, "fixed_by")["verdict"], "NOT_REPRODUCED")
        self.assertEqual(build(d, "fixed_by^")["verdict"], "INCONCLUSIVE(not_run)")
        self.assertEqual(len(build(d, "fixed_by^")["reps"]), 10)

    def test_crash_in_every_rep_passes(self):
        self.assertEqual(EP.k1e2iso_verdict(crashed()), ("PASSED", []))

    def test_timed_out_builds_fail(self):
        st, why = EP.k1e2iso_verdict(load("smoke-20261201-k1e2iso-verdict.json"))
        self.assertEqual(st, "FAILED")
        self.assertEqual(why, ["fixed_by: INCONCLUSIVE(timeout)",
                               "fixed_by^: INCONCLUSIVE(timeout)"])

    def test_one_rep_without_crash_excerpt_fails(self):
        d = crashed()
        build(d, "fixed_by^")["reps"][3]["excerpts"] = []
        self.assertEqual(EP.k1e2iso_verdict(d), ("FAILED", [
            "fixed_by^: INCONCLUSIVE(not_run) without a server crash excerpt in every rep"]))

    def test_infra_error_rep_fails_the_crash_path(self):
        d = crashed()
        build(d, "fixed_by^")["reps"][0]["status"] = "infra_error"
        self.assertEqual(EP.k1e2iso_verdict(d), ("FAILED", [
            "fixed_by^: INCONCLUSIVE(not_run), a rep is not ok (['infra_error'])"]))

    def test_other_inconclusive_fails(self):
        d = crashed()
        build(d, "fixed_by^")["verdict"] = "INCONCLUSIVE(log incomplete)"
        self.assertEqual(EP.k1e2iso_verdict(d)[0], "FAILED")

    def test_short_or_missing_fails(self):
        d = crashed()
        build(d, "fixed_by")["reps"] = build(d, "fixed_by")["reps"][:9]
        self.assertEqual(EP.k1e2iso_verdict(d)[0], "FAILED")
        d = crashed()
        d["builds"] = [b for b in d["builds"] if "fixed_by^" not in b["labels"]]
        self.assertIn("fixed_by^: 0 builds", EP.k1e2iso_verdict(d)[1])
        self.assertEqual(EP.k1e2iso_verdict(None)[0], "FAILED")

    def test_decided_both_still_passes(self):
        d = crashed()
        f = build(d, "fixed_by^")
        f["verdict"] = "REPRODUCED"
        for r in f["reps"]:
            r["excerpts"] = []
        self.assertEqual(EP.k1e2iso_verdict(copy.deepcopy(d)), ("PASSED", []))


if __name__ == "__main__":
    unittest.main()
