# Licensed under the Apache License, Version 2.0. Author: Manuel Reyes Bravo
"""Round r29c: night J (noche-a.sh --night j) and the fixes night I and night H asked for.

Night I (20261208T051853Z) refused its 16 re-search jobs: e2_run needs the registered
cost_model on an inverse-bisect campaign and e2_rerun.py left it out; K3-trust and the isolation
inverse campaign had the same gap. Night H's kcrash report printed "None" in every row (its rows
carry F^/F/fixed_by). Fixtures are real: night B's jobs (tests/fixtures/r29b/inv) and night H's
results (tests/fixtures/r29c, copied from the frozen hard/lectura-r29a)."""
import copy
import json
import os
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
import e2_pilots as EP  # noqa: E402
import e2_rerun as RR  # noqa: E402
import e2_run  # noqa: E402
import kit_e2 as KE  # noqa: E402
import kset_run  # noqa: E402
from tests import test_r19 as R19  # noqa: E402
from tests import test_r29b as R29B  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "r29c")
INV = os.path.join(HERE, "fixtures", "r29b", "inv")


def _json(path: str):
    with open(path) as f:
        return json.load(f)


class CostModelCarried(unittest.TestCase):
    def test_research_carries_the_registered_cost_model(self):
        d = R29B.scratch_campaign(self)
        o, rs = os.path.join(d, "orig"), os.path.join(d, "rs")
        self.assertEqual(RR.write("research", o, rs, "rs", n=2), 0)
        camp = _json(os.path.join(rs, "campaign.json"))
        self.assertEqual(camp["cost_model"], _json(os.path.join(o, "campaign.json"))["cost_model"])
        # what night I's step refused: e2_run's own loader now accepts it
        c, _sha, _claims = e2_run.load_campaign(os.path.join(rs, "campaign.json"))
        self.assertEqual(len(c["jobs"]), 2)

    def test_without_the_model_e2_run_still_refuses(self):
        d = R29B.scratch_campaign(self)
        o, rs = os.path.join(d, "orig"), os.path.join(d, "rs")
        RR.write("research", o, rs, "rs", n=2)
        p = os.path.join(rs, "campaign.json")
        camp = _json(p)
        del camp["cost_model"]
        with open(p, "w") as f:
            json.dump(camp, f)
        with self.assertRaisesRegex(ValueError, "registered cost_model"):
            e2_run.load_campaign(p)

    def test_k3trust_and_isoinv_campaigns_load(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        for mod, n in (("k3trust_build", 12), ("isoinv_build", 8)):
            out = os.path.join(d, mod)
            p = subprocess.run([sys.executable, "-I", "-B",
                                os.path.join(ROOT, "calib", mod + ".py"), "campaign",
                                "--out", out], capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 0, p.stderr[-800:])
            c, _sha, _claims = e2_run.load_campaign(os.path.join(out, "campaign.json"))
            self.assertEqual(len(c["jobs"]), n)
            self.assertEqual(c["cost_model"]["sha256"],
                             _json(os.path.join(INV, "campaign.json"))["cost_model"]["sha256"])

    def test_isoinv_only_one_case(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        argv = [sys.executable, "-I", "-B", os.path.join(ROOT, "calib", "isoinv_build.py"),
                "campaign", "--out"]
        p = subprocess.run(argv + [os.path.join(d, "one"), "--only", EP.ISOINV_SMOKE_ID],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr[-800:])
        jobs = _json(os.path.join(d, "one", "campaign.json"))["jobs"]
        self.assertEqual([j["id"] for j in jobs], [EP.ISOINV_SMOKE_ID])
        p = subprocess.run(argv + [os.path.join(d, "none"), "--only", "no-such-case"],
                           capture_output=True, text=True, timeout=120)
        self.assertNotEqual(p.returncode, 0)


class KsetReport(unittest.TestCase):
    def test_kcrash_rows_render_their_verdicts(self):
        res = _json(os.path.join(FIX, "kcrash-results.json"))
        md = kset_run.render_md(res)
        self.assertNotIn("| None |", md)
        for k, v in res["fixed_by"].items():
            self.assertIn(f"| {k} | {v} |", md)
        self.assertIn(f"| TP | {res['rates']['TP']} | |", md)
        for r in res["rows"]:
            self.assertIn(f"| {r['id']} | {r['F^']} | {r['F']} | {r['fixed_by']} |", md)

    def test_outcome_sets_unchanged(self):
        res = _json(os.path.join(FIX, "k3forge-results.json"))
        md = kset_run.render_md(res)
        self.assertIn("| case | outcome | rerun same |", md)
        self.assertIn(f"| passed | {res['outcomes']['passed']} |", md)


class Pilots(unittest.TestCase):
    def _found(self) -> dict:
        res = _json(os.path.join(INV, "runs", "results.json"))["results"]
        return copy.deepcopy(next(v for v in res.values() if v["status"] == "FOUND"))

    def test_isoinv_verdict_on_a_real_inverse_job(self):
        r = self._found()
        self.assertEqual(EP.isoinv_verdict({"results": {"x": r}}, "x"), ("PASSED", []))
        undecided = copy.deepcopy(r)
        for st in undecided["steps"]:
            st["obs"] = "FA"
        self.assertEqual(EP.isoinv_verdict({"results": {"x": undecided}}, "x")[0], "FAILED")
        direct = dict(r, direction="direct")
        self.assertEqual(EP.isoinv_verdict({"results": {"x": direct}}, "x")[0], "FAILED")
        self.assertEqual(EP.isoinv_verdict({"results": {"x": r}, "stopped": "cost_rule"},
                                           "x")[0], "FAILED")
        self.assertEqual(EP.isoinv_verdict({}, "x")[0], "FAILED")

    def test_k3iso_pilot_verdict(self):
        rec = {"check": {"rc": 0}, "rerun": {"rc": 0}}
        row = {"F^": "NOT_REPRODUCED", "F": "NOT_REPRODUCED", "outcome": "rejected"}
        self.assertEqual(EP.k3iso_pilot_verdict(rec, row), ("PASSED", []))
        # accepted is a result, never a smoke failure
        self.assertEqual(EP.k3iso_pilot_verdict(rec, dict(row, outcome="accepted"))[0], "PASSED")
        self.assertEqual(EP.k3iso_pilot_verdict(rec, dict(row, F="NOT RUN"))[0], "FAILED")
        self.assertEqual(EP.k3iso_pilot_verdict({"check": {"rc": 2}, "rerun": {"rc": 0}},
                                                row)[0], "FAILED")
        self.assertEqual(EP.k3iso_pilot_verdict({"check": {"rc": 0}}, row)[0], "FAILED")
        self.assertEqual(EP.k3iso_pilot_verdict(rec, None)[0], "FAILED")


class NightJ(unittest.TestCase):
    def test_plan_j(self):
        plan = R19._shell_fn("plan_j")
        p = subprocess.run(["bash", "-c", "SUITE_MODULES=(test_a)\n" + plan + "\nplan_j"],
                           capture_output=True, text=True, timeout=60)
        ids = [ln.split("\t")[0] for ln in p.stdout.splitlines()]
        self.assertEqual(ids[:3], ["suite.test_a", "negatives", "gate.suite"])
        for s in ("k3iso", "kcrashiso"):
            self.assertLess(ids.index(f"iso.{s}.all"), ids.index(f"iso.{s}.report"))
            self.assertIn(f"iso.{s}.all", KE.INFRA_STEPS)
        for s in ("k3direct-trusted", "k3direct-steering", "k3direct-flipcheck", "k3trust",
                  "isoinv", "rerun-rs-inv"):
            self.assertLess(ids.index(f"camp.{s}.write"), ids.index(f"camp.{s}.run"))
            self.assertIn(f"camp.{s}.run", KE.INFRA_STEPS)

    def _case(self, body: str, label: str) -> str:
        i = body.index(label)
        return body[i:body.index(";;", i)]

    def test_flags_per_step(self):
        body = R19._shell_fn("step_body")
        t = self._case(body, "camp.k3direct-trusted.run)")
        self.assertIn("--trusted-regress", t)
        self.assertIn("--calib-unsourced-ok", t)
        st = self._case(body, "camp.k3direct-steering.run|camp.k3direct-flipcheck.run)")
        self.assertNotIn("--trusted-regress", st)
        self.assertIn("--calib-unsourced-ok", st)
        tr = self._case(body, "camp.k3trust.run)")
        self.assertIn("--trusted-regress", tr)
        self.assertIn("--set-dir calib/kcrashiso", self._case(body, "iso.kcrashiso.all)"))
        self.assertIn("calib/k3iso_run.py all", self._case(body, "iso.k3iso.all)"))

    def test_smoke_wiring(self):
        smoke = R19._shell_fn("smoke_run")
        self.assertIn("if [[ $NIGHT == j ]]; then", smoke)
        names = [n for n, _ in KE.SMOKE_PILOTS_J]
        self.assertEqual(names[-1], "suite-installs")
        self.assertIn("isoinv", names)
        self.assertIn("k3iso", names)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "night"), "w") as f:
            f.write("j\n")
        self.assertEqual(KE.smoke_night(d), "j")

    def test_smoke_rows_for_the_new_pilots(self):
        ok, text, _ = KE._smoke_row("isoinv", {"status": "PASSED", "reasons": [],
                                               "result_status": "FOUND", "steps_used": 12,
                                               "builds_used": 9, "wall_s": 1.0}, 0)
        self.assertTrue(ok, text)
        ok, text, _ = KE._smoke_row("k3iso", {"status": "PASSED", "reasons": [],
                                              "row": {"outcome": "rejected"}, "wall_s": 1.0}, 0)
        self.assertTrue(ok, text)
        ok, _, _ = KE._smoke_row("isoinv", {"status": "FAILED", "reasons": ["x"]}, 3)
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
