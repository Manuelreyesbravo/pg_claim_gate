# Licensed under the Apache License, Version 2.0. Author: Manuel Reyes Bravo
"""Round r29b: the bisect rerun (calib/e2_rerun.py, design-e2 8.4), K1e2 set B's registration
rule (calib/k1_build.py k1e2b) and night I (noche-a.sh --night i). The rerun is checked on three
real jobs of night B 20261207T000425Z (FOUND, BOUNDS_INVALID, AMBIGUOUS), captured with their
claims and results in tests/fixtures/r29b/inv; claim paths are rewritten into a scratch copy."""
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))
sys.path.insert(0, os.path.join(ROOT, "hard-run-e2"))
import e2_rerun as RR  # noqa: E402
import kit_e2 as KE  # noqa: E402
from tests import test_r19 as R19  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "r29b", "inv")


def scratch_campaign(test) -> str:
    """A copy of the fixture campaign with absolute claim paths; returns its directory."""
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d, ignore_errors=True)
    shutil.copytree(FIX, os.path.join(d, "orig"))
    o = os.path.join(d, "orig")
    with open(os.path.join(o, "campaign.json")) as f:
        camp = json.load(f)
    for j in camp["jobs"]:
        j["claim"] = os.path.join(o, "claims", os.path.basename(j["claim"]))
    with open(os.path.join(o, "campaign.json"), "w") as f:
        json.dump(camp, f, indent=1, sort_keys=True)
    return d


def results(d: str) -> dict:
    with open(os.path.join(d, "runs", "results.json")) as f:
        return json.load(f)["results"]


class FinalPair(unittest.TestCase):
    def test_only_found_jobs_and_the_final_pair(self):
        d = scratch_campaign(self)
        o = os.path.join(d, "orig")
        self.assertEqual(RR.write("final-pair", o, os.path.join(d, "fp"), "fp"), 0)
        with open(os.path.join(d, "fp", "campaign.json")) as f:
            camp = json.load(f)
        found = [k for k, v in results(o).items() if v["status"] == "FOUND"]
        self.assertEqual([j["truth"]["of"] for j in camp["jobs"]], found)
        job = camp["jobs"][0]
        r = results(o)[found[0]]
        x = r["first"]["idx"]
        at = {s["idx"]: s["sha"] for s in r["steps"]}
        # inverse: the bug is present at X^ and fixed at X
        self.assertEqual((job["bug_at"], job["clean_at"]), (at[x - 1], at[x]))
        self.assertEqual(job["type"], "twopoint")
        with open(job["claim"], "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), job["claim_sha256"])
        # a second write never overwrites
        self.assertEqual(RR.write("final-pair", o, os.path.join(d, "fp"), "fp"), 2)

    def test_direct_direction_swaps_the_pair(self):
        d = scratch_campaign(self)
        o = os.path.join(d, "orig")
        with open(os.path.join(o, "campaign.json")) as f:
            camp = json.load(f)
        for j in camp["jobs"]:
            j["direction"] = "direct"
        jobs, _files, _sk = RR.final_pair_jobs(camp, results(o), os.path.join(d, "x"))
        r = results(o)[jobs[0]["truth"]["of"]]
        x = r["first"]["idx"]
        at = {s["idx"]: s["sha"] for s in r["steps"]}
        self.assertEqual((jobs[0]["bug_at"], jobs[0]["clean_at"]), (at[x], at[x - 1]))

    def test_frozen_sha_is_enforced(self):
        d = scratch_campaign(self)
        o = os.path.join(d, "orig")
        self.assertEqual(RR.write("final-pair", o, os.path.join(d, "fp"), "fp",
                                  expect_campaign="0" * 64), 2)
        self.assertFalse(os.path.exists(os.path.join(d, "fp")))

    def test_claim_tampering_is_refused(self):
        d = scratch_campaign(self)
        o = os.path.join(d, "orig")
        with open(os.path.join(o, "campaign.json")) as f:
            camp = json.load(f)
        found = {k for k, v in results(o).items() if v["status"] == "FOUND"}
        job = [j for j in camp["jobs"] if j["id"] in found][0]
        with open(job["claim"], "ab") as f:
            f.write(b" ")
        with self.assertRaises(ValueError):
            RR.final_pair_jobs(camp, results(o), os.path.join(d, "x"))

    def test_report_same_and_different(self):
        """The rerun's points are the bisect's own step records at X^ and X (real fields)."""
        d = scratch_campaign(self)
        o, fp = os.path.join(d, "orig"), os.path.join(d, "fp")
        RR.write("final-pair", o, fp, "fp")
        with open(os.path.join(fp, "campaign.json")) as f:
            camp = json.load(f)
        res = {}
        for j in camp["jobs"]:
            r = results(o)[j["truth"]["of"]]
            st = {s["sha"]: s for s in r["steps"]}
            res[j["id"]] = {"done": True, "id": j["id"], "schema": "pg_claim_gate/matrix/v1",
                            "points": [dict(st[j["bug_at"]], label="bug_at"),
                                       dict(st[j["clean_at"]], label="clean_at")]}
        os.makedirs(os.path.join(fp, "runs"))
        with open(os.path.join(fp, "runs", "results.json"), "w") as f:
            json.dump({"results": res}, f)
        rep = RR.report(o, fp)
        self.assertEqual((rep["same"], rep["n"], rep["different"]), (1, 1, []))
        res[camp["jobs"][0]["id"]]["points"][1]["obs"] = "R"
        with open(os.path.join(fp, "runs", "results.json"), "w") as f:
            json.dump({"results": res}, f)
        rep = RR.report(o, fp)
        self.assertEqual((rep["same"], len(rep["different"])), (0, 1))
        self.assertIn("final-pair SAME 0 of 1", RR.render(rep))


class Research(unittest.TestCase):
    def test_rule_is_sha256_of_F(self):
        d = scratch_campaign(self)
        o = os.path.join(d, "orig")
        with open(os.path.join(o, "campaign.json")) as f:
            camp = json.load(f)
        jobs, _ = RR.research_jobs(camp, os.path.join(d, "rs"), n=2)
        want = sorted(camp["jobs"], key=lambda j: RR.sens_key(j["truth"]["F"]))[:2]
        self.assertEqual([j["truth"]["of"] for j in jobs], [j["id"] for j in want])
        for j in jobs:
            self.assertTrue(j["id"].startswith("rs-"))

    def test_report_on_identical_results_is_same(self):
        d = scratch_campaign(self)
        o, rs = os.path.join(d, "orig"), os.path.join(d, "rs")
        RR.write("research", o, rs, "rs", n=3)
        with open(os.path.join(rs, "campaign.json")) as f:
            camp = json.load(f)
        res = {j["id"]: results(o)[j["truth"]["of"]] for j in camp["jobs"]}
        os.makedirs(os.path.join(rs, "runs"))
        with open(os.path.join(rs, "runs", "results.json"), "w") as f:
            json.dump({"results": res}, f)
        rep = RR.report(o, rs)
        self.assertEqual((rep["same"], rep["n"]), (3, 3))


class NightI(unittest.TestCase):
    def test_plan_i(self):
        plan = R19._shell_fn("plan_i")
        p = subprocess.run(["bash", "-c", "SUITE_MODULES=(test_a)\n" + plan + "\nplan_i"],
                           capture_output=True, text=True, timeout=60)
        ids = [ln.split("\t")[0] for ln in p.stdout.splitlines()]
        self.assertEqual(ids[:3], ["suite.test_a", "negatives", "gate.suite"])
        for s in ("rerun-fp-inv", "rerun-fp-blame", "rerun-rs-inv", "k1e2b-twopoint"):
            self.assertLess(ids.index(f"camp.{s}.write"), ids.index(f"camp.{s}.run"))
            self.assertIn(f"camp.{s}.run", KE.INFRA_STEPS)

    def test_steps_pin_the_frozen_campaigns(self):
        body = R19._shell_fn("step_body")
        src = open(os.path.join(ROOT, "hard-run-e2", "noche-a.sh")).read()
        for v in ("RERUN_INV_CAMP", "RERUN_INV_RES", "RERUN_BLAME_CAMP", "RERUN_BLAME_RES"):
            self.assertRegex(src, rf"(?m)^{v}=[0-9a-f]{{64}}$")
            self.assertIn(f'"${v}"', body)
        self.assertIn("calib/k1e2b/selection.json", body)
        i = body.index("camp.rerun-fp-inv.run|")
        self.assertIn("--trusted-regress", body[i:body.index(";;", i)])

    def test_smoke_wiring(self):
        smoke = R19._shell_fn("smoke_run")
        self.assertIn("if [[ $NIGHT == i ]]; then", smoke)
        self.assertEqual([n for n, _ in KE.SMOKE_PILOTS_I][-1], "suite-installs")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "night"), "w") as f:
            f.write("i\n")
        self.assertEqual(KE.smoke_night(d), "i")


if __name__ == "__main__":
    unittest.main()
