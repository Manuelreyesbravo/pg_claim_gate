# Licensed under the Apache License, Version 2.0. Author: Manuel Reyes Bravo
"""Round r29d: night K (noche-a.sh --night k) and the root guard night J asked for.

Night J (20261208T160027Z) measured nothing on kcrashiso: 6/6 INCONCLUSIVE(superuser report).
The crash claims have no oracle.compare, so their provenance is partial (D4-PROV), and
k1e2iso_run ran them without --calib-unsourced-ok (its own claims are full). The guard is
k1_run.preflight: a step whose every claim the gate can never decide with its flags refuses
(rc 3) before any build. Fixtures are real: night J's kcrashiso and K3-iso records (frozen in
hard/lectura-r29c) and night G's slice (d) verdict of the same commit (tests/fixtures/r29d)."""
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
import k1_run  # noqa: E402
import k1e2iso_run as KR  # noqa: E402
import k3iso_run as KI  # noqa: E402
import kit_e2 as KE  # noqa: E402
from tests import test_r19 as R19  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "r29d")
CALIB = os.path.join(ROOT, "calib")


def _json(path: str):
    with open(path) as f:
        return json.load(f)


def _named(set_name: str) -> list:
    d = os.path.join(CALIB, set_name, "claims")
    return [(n[:-5], _json(os.path.join(d, n))) for n in sorted(os.listdir(d))]


class Preflight(unittest.TestCase):
    def setUp(self):
        self._log, k1_run.log = k1_run.log, lambda m: None
        self.addCleanup(setattr, k1_run, "log", self._log)

    def test_kcrashiso_as_night_j_ran_is_refused(self):
        with self.assertRaises(SystemExit) as cm:
            k1_run.preflight(_named("kcrashiso"), trusted=True, unsourced_ok=False,
                             what="kcrashiso")
        self.assertEqual(cm.exception.code, 3)
        why = k1_run.undecidable_by_construction(_named("kcrashiso")[0][1], trusted=True,
                                                 unsourced_ok=False)
        self.assertIn("provenance partial", why)

    def test_kcrashiso_under_the_flag_runs(self):
        self.assertEqual(k1_run.preflight(_named("kcrashiso"), trusted=True, unsourced_ok=True,
                                          what="kcrashiso"), [])

    def test_full_provenance_slice_d_runs_without_the_flag(self):
        self.assertEqual(k1_run.preflight(_named("k1e2iso"), trusted=True, unsourced_ok=False,
                                          what="k1e2iso"), [])

    def test_regress_without_trusted_is_refused(self):
        with self.assertRaises(SystemExit):
            k1_run.preflight(_named("k1e2iso"), trusted=False, unsourced_ok=False,
                             what="k1e2iso")

    def test_a_partly_undecidable_set_still_runs(self):
        # K3-iso without its flags: some mutants are undecidable, not all; the step runs and
        # lists them (a refusal is a result for an attacker set)
        bad = k1_run.preflight(_named("k3iso"), trusted=True, unsourced_ok=False, what="k3iso")
        self.assertTrue(0 < len(bad) < len(_named("k3iso")))

    def test_the_gate_agrees_with_night_j(self):
        # the static rule names exactly what the gate did on night J's run of this claim
        doc = _json(os.path.join(FIX, "kcrashiso-j", "verdict.json"))
        for e in doc["builds"]:
            self.assertIn("superuser report", e["verdict"])
        claim = dict(_named("kcrashiso"))["kcrashiso-0ec3f048bfc1"]
        self.assertTrue(k1_run.undecidable_by_construction(claim, trusted=True,
                                                           unsourced_ok=False))

    def test_k1e2iso_run_all_refuses_before_any_check(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with self.assertRaises(SystemExit) as cm:
            KR.main(["all", "--set-dir", os.path.join(CALIB, "kcrashiso"), "--runs-dir", d])
        self.assertEqual(cm.exception.code, 3)
        self.assertEqual(os.listdir(d), [])


class KcrashisoRunner(unittest.TestCase):
    def test_row_records_the_flag(self):
        rec = _json(os.path.join(FIX, "kcrashiso-j", "isorun.json"))
        doc = _json(os.path.join(FIX, "kcrashiso-j", "verdict.json"))
        row = KR.row_of("kcrashiso-0ec3f048bfc1", doc, rec)
        self.assertFalse(row["calib_unsourced_ok"])
        res = KR.report([row, dict(row, calib_unsourced_ok=True)])
        self.assertEqual(res["rows_run_under_calib_unsourced_ok"], 1)
        self.assertIn("Rows run under --calib-unsourced-ok: 1 of 2.", KR.render(res))


class Pilot(unittest.TestCase):
    def test_night_j_record_fails_the_pilot(self):
        rec = _json(os.path.join(FIX, "kcrashiso-j", "isorun.json"))
        doc = _json(os.path.join(FIX, "kcrashiso-j", "verdict.json"))
        st, why = EP.kcrashiso_pilot_verdict(rec, KR.row_of("kcrashiso-0ec3f048bfc1", doc, rec))
        self.assertEqual(st, "FAILED")
        self.assertTrue(any("undecidable by construction" in w for w in why), why)
        self.assertTrue(any("--calib-unsourced-ok" in w for w in why), why)

    def test_a_measured_run_under_the_flag_passes(self):
        # night G's slice (d) verdict of the same commit: measured at both builds (one decided,
        # one INCONCLUSIVE(not_run)), neither at the trust boundary
        rec = dict(_json(os.path.join(FIX, "k1e2iso-g", "isorun.json")), calib_unsourced_ok=True)
        doc = _json(os.path.join(FIX, "k1e2iso-g", "verdict.json"))
        row = KR.row_of("kcrashiso-0ec3f048bfc1", doc, rec)
        self.assertEqual(EP.kcrashiso_pilot_verdict(rec, row), ("PASSED", []))
        self.assertEqual(EP.kcrashiso_pilot_verdict(dict(rec, calib_unsourced_ok=False),
                                                    row)[0], "FAILED")
        self.assertEqual(EP.kcrashiso_pilot_verdict(rec, None)[0], "FAILED")

    def test_smoke_id_is_the_first_registered_claim(self):
        self.assertEqual(EP.KCRASHISO_SMOKE_ID, _named("kcrashiso")[0][0])


class K3isoRefusedLabel(unittest.TestCase):
    def test_refused_mutant_is_labelled(self):
        sel = {c["id"]: c for c in _json(os.path.join(CALIB, "k3iso", "selection.json"))["cases"]}
        g = KI.row_of(sel["k3iso-garbage_spec-6ede13d1b5f5"], None,
                      _json(os.path.join(FIX, "k3iso-j", "garbage-k3isorun.json")))
        n = KI.row_of(sel["k3iso-near_miss-plus-8e0c252753ba"],
                      _json(os.path.join(FIX, "k3iso-j", "near-verdict.json")),
                      _json(os.path.join(FIX, "k3iso-j", "near-k3isorun.json")))
        self.assertTrue(g["refused"])
        self.assertFalse(n["refused"])
        self.assertEqual(g["outcome"], "INCONCLUSIVE")       # the outcome rule is unchanged
        res = KI.report([g, n])
        self.assertEqual(res["ran"], 1)
        md = KI.render(res)
        self.assertIn("REFUSED (rc 2)", md)
        self.assertIn("Refused at admission (check rc 2, claim invalid; outcome INCONCLUSIVE): "
                      "1 of 2.", md)


class NightK(unittest.TestCase):
    def test_plan_k(self):
        plan = R19._shell_fn("plan_k")
        p = subprocess.run(["bash", "-c", "SUITE_MODULES=(test_a)\n" + plan + "\nplan_k"],
                           capture_output=True, text=True, timeout=60)
        ids = [ln.split("\t")[0] for ln in p.stdout.splitlines()]
        self.assertEqual(ids, ["suite.test_a", "negatives", "gate.suite",
                               "iso.kcrashiso-uo.all", "iso.kcrashiso-uo.report"])
        self.assertIn("iso.kcrashiso-uo.all", KE.INFRA_STEPS)
        self.assertEqual(set(KE.NIGHT_K_PILOT_OF), {"iso.kcrashiso-uo.all"})

    def _case(self, body: str, label: str) -> str:
        i = body.index(label)
        return body[i:body.index(";;", i)]

    def test_step_flags_and_runs_dir(self):
        body = R19._shell_fn("step_body")
        k = self._case(body, "iso.kcrashiso-uo.all)")
        self.assertIn("--calib-unsourced-ok", k)
        self.assertIn('"$CR29D/kcrashiso"', k)
        self.assertIn("--set-dir calib/kcrashiso", k)
        # night J's step stays as it ran
        self.assertNotIn("--calib-unsourced-ok", self._case(body, "iso.kcrashiso.all)"))
        self.assertIn('CR29D="$1/runs/r29d"', body)

    def test_smoke_wiring(self):
        smoke = R19._shell_fn("smoke_run")
        self.assertIn("if [[ $NIGHT == k ]]; then", smoke)
        self.assertEqual([n for n, _ in KE.SMOKE_PILOTS_K], ["kcrashiso", "suite-installs"])
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "night"), "w") as f:
            f.write("k\n")
        self.assertEqual(KE.smoke_night(d), "k")
        ok, text, _ = KE._smoke_row("kcrashiso", {"status": "PASSED", "reasons": [],
                                                  "row": {"F^": "REPRODUCED",
                                                          "F": "NOT_REPRODUCED"},
                                                  "wall_s": 1.0}, 0)
        self.assertTrue(ok, text)
        ok, _, _ = KE._smoke_row("kcrashiso", {"status": "FAILED", "reasons": ["x"]}, 3)
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
