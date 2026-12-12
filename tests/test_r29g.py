# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r29g: night M, the inverse bisect of K1e2 set B (hard/r29/diseno-r29.md D).

Night I (20261208T051853Z) ran set B's two-point check; no night bisected it. This round
registers set B's inverse set from that night's two-point report (the frozen copy is
tests/fixtures/r29g/k1e2b-twopoint-report.json, byte for byte the report the set pins) and wires
night M: night B's protocol, flag and cost model on set B, a one-case smoke pilot, and the
two-point report no longer prints K1e2's 8.2 slices for a selection that has none."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from tests import test_r19 as R19

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import sys  # noqa: E402
for _p in (ROOT, os.path.join(ROOT, "calib"), os.path.join(ROOT, "hard-run-e2")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import e2_campaign as EC  # noqa: E402
import e2_pilots as EP  # noqa: E402
import e2_report as ER  # noqa: E402
import kit_e2 as KE  # noqa: E402

K1E2 = os.path.join(ROOT, "calib", "k1e2")
K1E2B = os.path.join(ROOT, "calib", "k1e2b")
FIX = os.path.join(ROOT, "tests", "fixtures", "r29g", "k1e2b-twopoint-report.json")


def _raw(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class InverseSetB(unittest.TestCase):
    """calib/k1e2b/inverse-set.json: written once from night I's two-point report."""

    def setUp(self):
        self.sel_raw = _raw(os.path.join(K1E2B, "selection.json"))
        self.sel = json.loads(self.sel_raw)
        self.inv_raw = _raw(os.path.join(K1E2B, "inverse-set.json"))
        self.inv = json.loads(self.inv_raw)
        self.rep_raw = _raw(FIX)

    def test_pins_the_selection_and_the_frozen_report(self):
        self.assertEqual(self.inv["schema"], EC.INVERSE_SET_SCHEMA)
        self.assertEqual(self.inv["selection"], {"path": "calib/k1e2b/selection.json",
                                                 "sha256": _sha(self.sel_raw)})
        tp = self.inv["twopoint_report"]
        self.assertEqual(tp["sha256"], _sha(self.rep_raw))
        self.assertEqual(tp["campaign"], "k1e2b-twopoint")
        self.assertEqual(tp["claim_layouts"], ["v3"])
        self.assertTrue(tp["path"].endswith("/hard/r29g/report/20261208T051853Z/results.json"))

    def test_rebuilds_byte_for_byte_from_the_report(self):
        rep = json.loads(self.rep_raw)
        doc = EC.inverse_set(self.sel, _sha(self.sel_raw), rep, _sha(self.rep_raw),
                             selection_path="calib/k1e2b/selection.json",
                             report_path=self.inv["twopoint_report"]["path"])
        self.assertEqual(EC._dump(doc), self.inv_raw)

    def test_counts_and_rows(self):
        self.assertEqual(self.inv["count"], {"bisect": 123, "not_bisected": 18})
        core = {r["rank"]: r for r in self.sel["core_contrib"]}
        rows = self.inv["bisect"] + self.inv["not_bisected"]
        self.assertEqual(sorted(e["rank"] for e in rows), list(range(141)))
        for e in rows:
            self.assertEqual(e["sha"], core[e["rank"]]["sha"])
        self.assertTrue(all(e["twopoint"] == "CONFIRMED" for e in self.inv["bisect"]))
        nb = sorted(e["twopoint"] for e in self.inv["not_bisected"])
        self.assertEqual(nb, ["UNTESTED"] * 3 + ["WRONG"] * 15)

    def test_the_report_is_of_a_finished_trusted_campaign(self):
        rep = json.loads(self.rep_raw)
        c = rep["campaign"]
        self.assertEqual((c["finished"], c["count"], c["stopped"], c["trusted_regress"]),
                         (141, 141, "", True))
        self.assertEqual(rep["selection"]["sha256"], _sha(self.sel_raw))

    def test_same_grid_as_k1e2(self):
        k1 = json.loads(_raw(os.path.join(K1E2, "selection.json")))
        self.assertEqual(self.sel["grid"]["sha256"], k1["grid"]["sha256"])
        self.assertFalse(set(r["sha"] for r in self.sel["core_contrib"]) &
                         set(r["sha"] for r in k1["core_contrib"]))   # never pooled: disjoint


class Slices(unittest.TestCase):
    """e2_report twopoint: the 8.2 slices are K1e2's ranks; set B has none."""

    def test_which_selection_has_slices(self):
        k1 = json.loads(_raw(os.path.join(K1E2, "selection.json")))
        kb = json.loads(_raw(os.path.join(K1E2B, "selection.json")))
        self.assertTrue(ER.slices_apply(k1))
        self.assertFalse(ER.slices_apply(kb))
        self.assertFalse(ER.slices_apply({}))

    def test_set_b_report_prints_no_slice(self):
        rep = json.loads(_raw(FIX))
        self.assertEqual(rep["slices"], {})
        self.assertEqual(rep["by_slice"], {})
        self.assertEqual(rep["slices_note"], ER.NO_SLICES_NOTE)
        md = ER.render(rep)
        self.assertNotIn("E1-56", md)
        self.assertNotIn("PRIMARY holdout", md)
        self.assertIn("this\nselection's parent carries no E1 prefix", md)

    def _data(self, sel_dir: str) -> dict:
        sel = json.loads(_raw(os.path.join(sel_dir, "selection.json")))
        rows = [{"rank": r, "case": f"{r:012d}", "F^": "CONFIRMED", "F": "REFUTED",
                 "claim_layout": "v1", "stratum": None, "subject": None, "id": f"j{r}",
                 "fixed_by": "CONFIRMED", "fixed_by_why": "", "steering_flagged": False,
                 "steering_exempt": False} for r in (0, 60, 100)]
        camp = {"name": "t", "grid": None, "flavor": None,
                "registered_from": {"rows": "core_contrib[0:120]", "count": 3}}
        return {"campaign": camp, "campaign_sha256": "0" * 64, "selection": sel,
                "selection_path": os.path.join(sel_dir, "selection.json"),
                "selection_sha256": "0" * 64, "results": {"finished": True},
                "journal_records": 0, "trusted_regress": True, "rows": rows, "checks": []}

    def test_report_wires_the_predicate(self):
        # report() itself, not the frozen fixture: set B gets no slice, K1e2 keeps them
        rb = ER.report(self._data(K1E2B), generated_utc="t")
        self.assertEqual((rb["slices"], rb["by_slice"]), ({}, {}))
        self.assertEqual(rb["slices_note"], ER.NO_SLICES_NOTE)
        r1 = ER.report(self._data(K1E2), generated_utc="t")
        self.assertTrue(r1["slices"])
        self.assertEqual(r1["slices_note"], "")


class NightM(unittest.TestCase):
    """noche-a.sh --night m: plan, step commands, smoke wiring."""

    def test_step_body_declares_each_local_once(self):
        # r29d had declared CK twice (runs/k3e2-bisect, then runs/r29d): the second won and
        # sent night C's camp.k3e2-bisect.* under runs/r29d
        import re
        sh = _raw(os.path.join(ROOT, "hard-run-e2", "noche-a.sh")).decode()
        body = sh[sh.index("step_body() {"):sh.index("    case \"$id\" in", sh.index("step_body() {"))]
        names = re.findall(r"(?:local |\s)([A-Z][A-Z0-9]*)=", body)
        dup = sorted({n for n in names if names.count(n) > 1})
        self.assertEqual(dup, [])
        self.assertIn('CK="$1/runs/k3e2-bisect"', body)
        self.assertIn('CR29D="$1/runs/r29d"', body)

    def _case(self, body: str, label: str) -> str:
        i = body.index(label)
        return body[i:body.index(";;", i)]

    def test_plan_m(self):
        plan = R19._shell_fn("plan_m")
        p = subprocess.run(["bash", "-c", "SUITE_MODULES=(test_a)\n" + plan + "\nplan_m"],
                           capture_output=True, text=True, timeout=60)
        rows = [ln.split("\t") for ln in p.stdout.splitlines()]
        self.assertEqual([r[0] for r in rows],
                         ["suite.test_a", "negatives", "gate.suite", "camp.k1e2b-inverse.write",
                          "camp.k1e2b-inverse.run"])
        self.assertEqual({r[2] for r in rows[3:]}, {"1"})
        self.assertIn("camp.k1e2b-inverse.run", KE.INFRA_STEPS)
        self.assertNotIn("camp.k1e2b-inverse.write", KE.INFRA_STEPS)

    def test_steps_are_night_b_protocol_on_set_b(self):
        body = R19._shell_fn("step_body")
        self.assertIn('CIB="$1/runs/k1e2b-inverse"', body)
        self.assertIn("CM=calib/k1e2/inverse-cost-model.json", body)
        w = self._case(body, "camp.k1e2b-inverse.write)")
        for s in ("calib/e2_campaign.py inverse --selection calib/k1e2b/selection.json",
                  "--set calib/k1e2b/inverse-set.json", '--cost-model "$CM"',
                  "--cases calib/k1e2b/cases", "--name k1e2b-inverse", '--out "$CIB"',
                  'camp_written "$CIB" && return 0', 'needs_gate "$S"'):
            self.assertIn(s, w)
        r = self._case(body, "camp.k1e2b-inverse.run)")
        self.assertIn('camp_run "$S" "$CIB" --trusted-regress', r)
        b = self._case(body, "camp.k1e2-inverse.run)")
        self.assertIn("--trusted-regress", b)                  # the same flag as night B

    def test_night_m_is_accepted_and_n_is_not(self):
        sh = os.path.join(ROOT, "hard-run-e2", "noche-a.sh")
        with open(sh) as f:
            s = f.read()
        self.assertIn("if [[ $NIGHT == m ]]; then plan_m; return 0; fi", s)
        self.assertIn("$NIGHT_OPT != m ]]", s)

    def test_smoke_wiring(self):
        smoke = R19._shell_fn("smoke_run")
        self.assertIn("if [[ $NIGHT == m ]]; then", smoke)
        self.assertIn("calib/e2_pilots.py inverse-b", smoke)
        self.assertEqual([n for n, _ in KE.SMOKE_PILOTS_M], ["inverse-b", "suite-installs"])
        self.assertEqual(KE.NIGHT_M_PILOT_OF, {"camp.k1e2b-inverse.run": "inverse-b"})
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "night"), "w") as f:
            f.write("m\n")
        self.assertEqual(KE.smoke_night(d), "m")
        ok, text, _ = KE._smoke_row("inverse-b", {"status": "PASSED", "reasons": [],
                                                  "sha": "b43f8aa4cb30" + "0" * 28,
                                                  "result_status": "FOUND", "steps_used": 12,
                                                  "builds_used": 9, "wall_s": 1.0}, 0)
        self.assertTrue(ok, text)
        self.assertIn("b43f8aa4cb30", text)
        self.assertFalse(KE._smoke_row("inverse-b", {"status": "FAILED", "reasons": ["x"]},
                                       0)[0])
        self.assertFalse(KE._smoke_row("inverse-b", {"status": "PASSED", "reasons": []}, 1)[0])


class PilotB(unittest.TestCase):
    """e2_pilots inverse-b: one set B case by rule, through the night's own path."""

    def test_case_is_the_lowest_rank(self):
        with open(os.path.join(K1E2B, "inverse-set.json")) as f:
            inv = json.load(f)
        c = EP.set_b_smoke_case(inv)
        self.assertEqual(c["rank"], min(e["rank"] for e in inv["bisect"]))
        self.assertEqual(c["sha12"], "b43f8aa4cb30")
        self.assertEqual(EP.set_b_smoke_case({"bisect": [{"rank": 5, "sha": "a"},
                                                         {"rank": 2, "sha": "b"}]})["sha"], "b")
        with self.assertRaises(ValueError):
            EP.set_b_smoke_case({"bisect": []})

    def _run(self, result: dict, rc: int = 0):
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        calls = []

        def fake(argv, timeout):
            calls.append(argv)
            if argv[0].endswith("e2_run.py"):
                rd = os.path.join(argv[argv.index("--dir") + 1], "runs")
                os.makedirs(rd, exist_ok=True)
                with open(os.path.join(rd, "results.json"), "w") as f:
                    json.dump(result, f)
                return subprocess.CompletedProcess(argv, rc)
            os.makedirs(argv[argv.index("--out") + 1], exist_ok=True)
            return subprocess.CompletedProcess(argv, 0)

        a = mock.Mock(out=out, timeout=60.0)
        with mock.patch.object(EP, "_run_py", fake):
            got = EP.cmd_inverse_b(a)
        with open(os.path.join(out, "pilot.json")) as f:
            return got, json.load(f), calls

    def _res(self, status: str, steps: list) -> dict:
        return {"stopped": "", "results": {"inv-b43f8aa4cb30": {
            "status": status, "direction": "inverse", "cap": 16, "steps_used": len(steps),
            "steps": [{"obs": o} for o in steps], "builds_used": 3}}}

    def test_argv_is_the_night_step(self):
        rc, rec, calls = self._run(self._res("FOUND", ["R", "NR"]))
        w, r = calls
        self.assertEqual(w[0], os.path.join(ROOT, "calib", "e2_campaign.py"))
        for flag, val in (("--selection", os.path.join(K1E2B, "selection.json")),
                          ("--set", os.path.join(K1E2B, "inverse-set.json")),
                          ("--cost-model", os.path.join(K1E2, "inverse-cost-model.json")),
                          ("--cases", os.path.join(K1E2B, "cases")),
                          ("--only", "b43f8aa4cb30")):
            self.assertEqual(w[w.index(flag) + 1], val)
        self.assertEqual(r[1:], ["start", "--dir", r[3], "--trusted-regress"])
        self.assertEqual((rc, rec["status"], rec["rank"]), (EP.RC_OK, "PASSED", 0))

    def test_any_final_outcome_passes_aborted_and_undecided_fail(self):
        for st in ("FOUND", "AMBIGUOUS", "BOUNDS_INVALID"):
            self.assertEqual(self._run(self._res(st, ["R"]))[1]["status"], "PASSED", st)
        self.assertEqual(self._run(self._res("ABORTED", ["R"]))[1]["status"], "FAILED")
        self.assertEqual(self._run(self._res("FOUND", ["X"]))[1]["status"], "FAILED")
        self.assertEqual(self._run(self._res("FOUND", ["R"]), rc=2)[1]["status"], "FAILED")


if __name__ == "__main__":
    unittest.main()
