# Licensed under the Apache License, Version 2.0. Author: Manuel Reyes Bravo
"""Round r27b: R1's 7-branch matrix pinned to E1's tips (decision 2 of hard/r27/decisiones-p7.md),
checked against E1's own matrix (tests/fixtures/r27b/k1e1-matrix.json, captured from
hard/calib/k1e1/results.json)."""
import copy
import json
import os
import shutil
import tempfile
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))
import k1_run as K  # noqa: E402
import recal_report as RR  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "r27b")


def e1():
    with open(os.path.join(FIX, "k1e1-matrix.json")) as f:
        return json.load(f)


class PinnedMatrix(unittest.TestCase):
    def test_tips_are_e1s(self):
        tips = {}
        for e in e1()["matrix"]:
            for b in e["branches"]:
                tips.setdefault(b["branch"], set()).add(b["sha"])
        self.assertEqual({b: {s} for b, s in K.E1_MATRIX_TIPS.items()}, tips)
        self.assertEqual(list(K.E1_MATRIX_TIPS), K.MATRIX)

    @unittest.skipUnless(shutil.which("git") and os.path.isdir(
        os.path.expanduser("~/Proyectos/postgresql")), "needs the PostgreSQL origin")
    def test_pins_resolve_to_themselves(self):
        self.assertEqual(K.matrix_pins(True), K.E1_MATRIX_TIPS)

    @unittest.skipUnless(shutil.which("git") and os.path.isdir(
        os.path.expanduser("~/Proyectos/postgresql")), "needs the PostgreSQL origin")
    def test_same_six_cases_as_e1(self):
        got = [c["sha12"] for c in K.matrix_cases(K.load_cases())]
        self.assertEqual(len(got), K.MATRIX_N)
        self.assertEqual(sorted(got), sorted(e["sha12"] for e in e1()["matrix"]))

    def test_backpatch_takes_the_pinned_ref(self):
        seen = []
        real = K.subprocess.run

        class R:
            returncode = 0

        def fake(argv, **kw):
            seen.append(argv)
            return R()
        K.subprocess.run = fake
        try:
            out = K.backpatch_on({"sha": "a" * 40}, "REL_18_STABLE", K.E1_MATRIX_TIPS[
                "REL_18_STABLE"])
        finally:
            K.subprocess.run = real
        self.assertEqual(out["how"], "ancestor")
        self.assertEqual(seen[0][-1], K.E1_MATRIX_TIPS["REL_18_STABLE"])


class MatrixDelta(unittest.TestCase):
    def test_e1_against_itself(self):
        L = RR.matrix_delta(e1(), e1())
        self.assertTrue(L[0].startswith("Matrix: 0 of 42 cells changed"), L[0])
        self.assertIn("other than E1's: 0", L[0])

    def test_a_changed_cell_and_a_moved_sha_are_listed(self):
        new = copy.deepcopy(e1())
        new["matrix"][0]["branches"][2]["verdict"] = "REPRODUCED"
        new["matrix"][1]["branches"][0]["sha"] = "b" * 40
        L = RR.matrix_delta(new, e1())
        self.assertTrue(L[0].startswith("Matrix: 2 of 42 cells changed"), L[0])
        self.assertIn("other than E1's: 1", L[0])
        self.assertTrue(any("(moved)" in x for x in L))

    def test_not_run(self):
        self.assertIn("NOT RUN", RR.matrix_delta({"matrix": []}, e1())[0])


if __name__ == "__main__":
    unittest.main()


# ------------------------------------------------------------------ isolation crash at F^
import subprocess  # noqa: E402
from unittest import mock  # noqa: E402
from pg_claim_gate import runner_inner  # noqa: E402
from tests import test_r16c, test_r16d  # noqa: E402


class SentinelAfterUnseenCrash(unittest.TestCase):
    """Night A 20261121T002250Z, isolation pilot at F^: the server hit a TRAP, isolationtester
    returned before the postmaster exited, the sentinel's psql got rc 2 and the run was filed
    INCONCLUSIVE(log incomplete) instead of a crash. A real Runner, a fake psql (test_r16d)."""

    def setUp(self):
        self.d = test_r16c._shm()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.rn = test_r16c._runner(self.d)
        self.sent = []

        def psql(args, script, tag, timeout, user="postgres", pgoptions=None):
            self.sent.append(tag)
            return "", 2, False          # the session cannot connect: a crash in progress
        self.rn.psql = psql

    def test_postmaster_exits_during_the_wait_is_skipped(self):
        # fails before: log_incomplete "steps end sentinel not in ... (psql rc 2)"
        self.rn.pm = test_r16d._GonePM()
        self.assertTrue(self.rn.log_sentinel("steps"))
        self.assertEqual(self.rn.res["log_sentinels"], {"steps": "skipped: postmaster gone"})
        self.assertNotIn("log_incomplete", self.rn.res)
        self.assertEqual(self.rn.pm.waits, [10])

    def test_postmaster_still_alive_keeps_log_incomplete(self):
        self.rn.pm = test_r16d._StuckPM()
        self.assertFalse(self.rn.log_sentinel("steps"))
        self.assertIn("psql rc 2", self.rn.res["log_incomplete"][0])
        self.assertEqual(self.rn.pm.waits, [10])

    def test_psql_ok_and_missing_never_waits(self):
        # the 16c rule unchanged: the statement ran, its record did not arrive
        self.rn.pm = test_r16d._StuckPM()

        def psql(args, script, tag, timeout, user="postgres", pgoptions=None):
            return "", 0, False
        self.rn.psql = psql
        with mock.patch.object(runner_inner, "LOG_END_WAIT_S", 0.3):
            self.assertFalse(self.rn.log_sentinel("steps"))
        self.assertEqual(self.rn.pm.waits, [])


# ------------------------------------------------------------------ K1e2 slice (d) claims
import k1e2iso_build as IB  # noqa: E402
from pg_claim_gate import specparse, verdict  # noqa: E402

ORIGIN = os.path.isdir(os.path.expanduser("~/Proyectos/postgresql")) and shutil.which("git")


def iso_fix():
    with open(os.path.join(FIX, "iso-specs.json")) as f:
        return json.load(f)["cases"]


class IsoClaims(unittest.TestCase):
    def test_judge_is_the_permutations_f_added(self):
        c = iso_fix()[0]
        j = IB.judge_permutations(c["spec_F"], c["spec_parent"])
        new = specparse.permutations(specparse.parse(c["spec_F"]))
        old = set(specparse.permutations(specparse.parse(c["spec_parent"])))
        self.assertEqual(j, [i for i, p in enumerate(new) if p not in old])
        self.assertEqual(len(j), 3)

    def test_new_spec_judges_every_block(self):
        c = iso_fix()[1]                      # the spec is new at F
        self.assertIsNone(c["spec_parent"])
        self.assertIsNone(IB.judge_permutations(c["spec_F"], None))

    def test_no_added_permutation_judges_every_block(self):
        c = iso_fix()[0]
        self.assertIsNone(IB.judge_permutations(c["spec_F"], c["spec_F"]))

    def test_claim_for_uses_spec_files_0_and_provenance(self):
        c = iso_fix()[0]
        files = {(c["row"]["sha"], c["row"]["spec_files"][0]): c["spec_F"],
                 (c["row"]["sha"] + "^", c["row"]["spec_files"][0]): c["spec_parent"]}
        t = os.path.splitext(os.path.basename(c["row"]["spec_files"][0]))[0]
        show = lambda sha, p: files.get((sha, p), "expected text")   # noqa: E731
        ls = lambda sha, d: [d + "/" + t + ".out", d + "/" + t + "_1.out", d + "/x.out"]  # noqa
        cl = IB.claim_for(c["row"], show, ls)
        self.assertEqual(cl["provenance"], [{"part": "spec",
                                             "path": c["row"]["spec_files"][0]}])
        self.assertEqual(json.loads(cl["notes"])["test_file"], c["row"]["spec_files"][0])
        self.assertEqual(sorted(cl["oracle"]["expected_files"]), [t + ".out", t + "_1.out"])
        self.assertEqual(len(cl["reproducer"]["judge_permutations"]), 3)
        self.assertNotIn("path", cl["source"])

    @unittest.skipUnless(ORIGIN, "needs the PostgreSQL origin")
    def test_real_claim_is_full_and_a_change_is_not(self):
        sel = json.load(open(IB.SELECTION))["isolation"]
        row = [r for r in sel if r["sha12"] == "1b92fe7bb9d8"][0]
        cl = IB.claim_for(row, IB._git_show, IB._git_ls)
        self.assertEqual(verdict.provenance_level(cl), "full")
        for mutate in (lambda c: c["reproducer"].update(judge_permutations=[0]),
                       lambda c: c["reproducer"].update(spec=c["reproducer"]["spec"] + "\n"),
                       lambda c: c["reproducer"].pop("judge_permutations"),
                       lambda c: c["oracle"]["expected_files"].popitem()):
            m = copy.deepcopy(cl)
            mutate(m)
            self.assertNotEqual(verdict.provenance_level(m), "full")


# ------------------------------------------------------------------ slice (d) runner and pilot
import e2_pilots as EP  # noqa: E402
import k1e2iso_run as IR  # noqa: E402


def _iso_doc(vb, vf, fb=10, ff=0, n=10, fx="CONFIRMED"):
    rep = lambda k: [{"fired": i < k} for i in range(n)]   # noqa: E731
    return {"builds": [{"labels": ["fixed_by^"], "verdict": vb, "reps": rep(fb)},
                       {"labels": ["fixed_by"], "verdict": vf, "reps": rep(ff)}],
            "claimed_vs_measured": {"fixed_by": {"status": fx}}}


class IsoRunner(unittest.TestCase):
    def test_registered_set_loads(self):
        self.assertEqual(len(IR.load()), 17)

    def test_a_changed_claim_is_refused(self):
        d = os.path.join(os.environ.get("TMPDIR", "/tmp"), "iso-set-copy")
        shutil.rmtree(d, True)
        shutil.copytree(IR.SET, d)
        self.addCleanup(shutil.rmtree, d, True)
        p = sorted(os.listdir(os.path.join(d, "claims")))[0]
        with open(os.path.join(d, "claims", p), "a") as f:
            f.write(" ")
        with self.assertRaises(IR.Refused):
            IR.load(d)

    def test_rows_rates_and_histogram(self):
        rows = [IR.row_of("a", _iso_doc("REPRODUCED", "NOT_REPRODUCED"), {"rerun": {"same": True}}),
                IR.row_of("b", _iso_doc("FLAKY(4/10)", "NOT_REPRODUCED", fb=4), {}),
                IR.row_of("c", None, {})]
        res = IR.report(rows)
        self.assertEqual((res["rates"]["TP"], res["rates"]["TN"]), (1, 2))
        self.assertEqual(res["fired_histogram"]["F^"], {"0/0": 1, "10/10": 1, "4/10": 1})
        self.assertEqual(rows[2]["F^"], "NOT RUN")
        self.assertIn("| b | FLAKY(4/10) | 4/10 |", IR.render(res))


class IsoPilot(unittest.TestCase):
    def test_decided_both_points(self):
        self.assertEqual(EP.k1e2iso_verdict(_iso_doc("REPRODUCED", "NOT_REPRODUCED")),
                         ("PASSED", []))
        self.assertEqual(EP.k1e2iso_verdict(_iso_doc("NOT_REPRODUCED", "NOT_REPRODUCED",
                                                     fb=0))[0], "PASSED")

    def test_undecided_or_short_fails(self):
        self.assertEqual(EP.k1e2iso_verdict(_iso_doc("INCONCLUSIVE(log incomplete)",
                                                     "NOT_REPRODUCED"))[0], "FAILED")
        self.assertEqual(EP.k1e2iso_verdict(_iso_doc("REPRODUCED", "NOT_REPRODUCED",
                                                     n=3))[0], "FAILED")
        self.assertEqual(EP.k1e2iso_verdict(None)[0], "FAILED")

    def test_smoke_case_is_registered(self):
        self.assertTrue(os.path.exists(os.path.join(IR.CLAIMS, EP.ISO_SMOKE_ID + ".json")))


# ------------------------------------------------------------------ night G
import re  # noqa: E402
sys.path.insert(0, os.path.join(ROOT, "hard-run-e2"))
import kit_e2 as KE  # noqa: E402
from tests import test_r19 as R19  # noqa: E402


class NightG(unittest.TestCase):
    def test_plan_g(self):
        plan = R19._shell_fn("plan_g")
        p = subprocess.run(["bash", "-c", "SUITE_MODULES=(test_a)\n" + plan + "\nplan_g"],
                           capture_output=True, text=True, timeout=60)
        rows = [ln.split("\t") for ln in p.stdout.splitlines()]
        ids = [r[0] for r in rows]
        self.assertEqual(ids[:3], ["suite.test_a", "negatives", "gate.suite"])
        slot = {r[0]: r[2] for r in rows}
        self.assertEqual((slot["iso.k1e2iso.all"], slot["iso.k1e2iso.report"]), ("1", "1"))
        for s in ("r1.k1.all", "r1.k1.matrix", "r1.k1.report", "r1.k3.all", "r1.recal-k1k3"):
            self.assertEqual(slot[s], "2", s)
        # the matrix reads round 1 of the same runs dir, and the report includes it
        self.assertLess(ids.index("r1.k1.all"), ids.index("r1.k1.matrix"))
        self.assertLess(ids.index("r1.k1.matrix"), ids.index("r1.k1.report"))
        self.assertLess(ids.index("r1.k1.report"), ids.index("r1.recal-k1k3"))
        for s in ("iso.k1e2iso.all", "r1.k1.matrix"):
            self.assertIn(s, KE.INFRA_STEPS)

    def test_step_bodies(self):
        body = R19._shell_fn("step_body")

        def seg(step):
            i = body.index(step)
            return body[i:body.index(";;", i)]
        self.assertIn("--pinned-e1", seg("r1.k1.matrix)"))
        self.assertIn("calib/k1e2iso_run.py all", seg("iso.k1e2iso.all)"))
        for s in ("r1.k1.matrix)", "iso.k1e2iso.all)"):
            self.assertIn('needs_gate "$S"', seg(s), s)
        self.assertNotIn("--calib-unsourced-ok", seg("iso.k1e2iso.all)"))

    def test_smoke_wiring(self):
        smoke = R19._shell_fn("smoke_run")
        for pilot in KE.NIGHT_G_PILOT_OF.values():
            self.assertRegex(smoke, rf"smoke_step {re.escape(pilot)} ")
        self.assertEqual([n for n, _ in KE.SMOKE_PILOTS_G][-1], "suite-installs")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "night"), "w") as f:
            f.write("g\n")
        self.assertEqual(KE.smoke_night(d), "g")
        self.assertTrue(KE._smoke_row("k1e2iso", {"status": "PASSED", "wall_s": 1}, 0)[0])
        self.assertFalse(KE._smoke_row("k1e2iso", {"status": "FAILED", "reasons": ["x"]}, 1)[0])
