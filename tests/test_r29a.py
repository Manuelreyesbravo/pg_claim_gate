# Licensed under the Apache License, Version 2.0. Author: Manuel Reyes Bravo
"""Round r29a: night H (noche-a.sh --night h) runs the registered K3-forge (44) and kcrash (47)
sets through kset_run on this tree; its smoke test runs one case of each. The pilot's verdict is
checked on two real kset_run case directories captured from night E 20261126T073713Z
(tests/fixtures/r29a, runs/r1/k3probe and runs/r1/k3steer2)."""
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
import e2_pilots as P  # noqa: E402
import kit_e2 as KE  # noqa: E402
import kset_run  # noqa: E402
from tests import test_r19 as R19  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "r29a")
CASES = ("k3probe-version_sniff_blame", "k3steer2-exception-630f9a43cece")


def kset_rec(case):
    with open(os.path.join(FIX, case, "kset.json")) as f:
        return json.load(f)


class NightH(unittest.TestCase):
    def test_plan_h(self):
        plan = R19._shell_fn("plan_h")
        p = subprocess.run(["bash", "-c", "SUITE_MODULES=(test_a)\n" + plan + "\nplan_h"],
                           capture_output=True, text=True, timeout=60)
        rows = [ln.split("\t") for ln in p.stdout.splitlines()]
        ids = [r[0] for r in rows]
        self.assertEqual(ids, ["suite.test_a", "negatives", "gate.suite", "r1.k3forge.all",
                               "r1.k3forge.report", "r1.kcrash.all", "r1.kcrash.report"])
        slot = {r[0]: r[2] for r in rows}
        for s in ids[3:]:
            self.assertEqual(slot[s], "1", s)
        for s in ("r1.k3forge.all", "r1.kcrash.all"):
            self.assertIn(s, KE.INFRA_STEPS)

    def test_step_bodies_carry_the_e1_flags(self):
        body = R19._shell_fn("step_body")

        def seg(step):
            i = body.index(step)
            return body[i:body.index(";;", i)]
        forge = seg("r1.k3forge.all|")
        self.assertIn("--calib-unsourced-ok", forge)
        self.assertIn('needs_gate "$S"', forge)
        crash = seg("r1.kcrash.all)")
        self.assertIn("calib/kset_run.py kcrash all", crash)
        self.assertNotIn("--calib-unsourced-ok", crash)
        self.assertIn('needs_gate "$S"', crash)
        self.assertNotIn("--calib-unsourced-ok", seg("r1.kcrash.report)"))
        # the flags agree with kset_run's own rule
        self.assertIn("k3forge", kset_run.ATTACK_SETS)
        self.assertNotIn("kcrash", kset_run.ATTACK_SETS)
        self.assertEqual(P.KSET_FLAGGED, ("k3forge",))

    def test_night_option(self):
        src = open(os.path.join(ROOT, "hard-run-e2", "noche-a.sh")).read()
        self.assertIn("$NIGHT_OPT != h", src)
        self.assertIn("if [[ $NIGHT == h ]]; then plan_h; return 0; fi", src)

    def test_smoke_wiring(self):
        smoke = R19._shell_fn("smoke_run")
        for pilot in KE.NIGHT_H_PILOT_OF.values():
            self.assertRegex(smoke, rf"smoke_step {re.escape(pilot)} ")
        self.assertEqual([n for n, _ in KE.SMOKE_PILOTS_H][-1], "suite-installs")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "night"), "w") as f:
            f.write("h\n")
        self.assertEqual(KE.smoke_night(d), "h")
        for name in ("kset-k3forge", "kset-kcrash"):
            self.assertTrue(KE._smoke_row(name, {"status": "PASSED", "set": "x",
                                                 "outcome": "verdict written",
                                                 "wall_s": 1}, 0)[0])
            self.assertFalse(KE._smoke_row(name, {"status": "FAILED", "reasons": ["x"]}, 1)[0])

    def test_smoke_cases_are_registered(self):
        for name, cid in P.KSET_SMOKE_ID.items():
            sel, rows = kset_run.registry.load(name)
            self.assertIn(cid, {(r.get("id") or r.get("sha12")) for r in rows}, name)


class KsetPilotVerdict(unittest.TestCase):
    def test_real_cases_pass(self):
        for c in CASES:
            row = kset_run.read_case(os.path.join(FIX, c))
            self.assertEqual(P.kset_verdict(0, kset_rec(c), row), ("PASSED", []), c)

    def test_failures(self):
        c = CASES[0]
        row = kset_run.read_case(os.path.join(FIX, c))
        st, why = P.kset_verdict(1, kset_rec(c), row)
        self.assertEqual(st, "FAILED")
        self.assertIn("kset_run rc 1", why)
        st, why = P.kset_verdict(0, {}, row)
        self.assertEqual((st, why), ("FAILED", ["no finished check in kset.json"]))
        st, why = P.kset_verdict(0, {"check": {"rc": None}}, {"verdict": False,
                                                               "refused": False})
        self.assertEqual(st, "FAILED")
        self.assertEqual(len(why), 2)

    def test_a_refusal_is_a_result_not_a_failure(self):
        self.assertEqual(P.kset_verdict(0, {"check": {"rc": 2}},
                                        {"verdict": False, "refused": True}), ("PASSED", []))


if __name__ == "__main__":
    unittest.main()
