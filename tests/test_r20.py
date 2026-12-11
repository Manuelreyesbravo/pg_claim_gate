# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r20: the K1e2 inverse-bisect report (design-e2 7.3), frozen before night B is read.

Bootstrap   e2_inverse_report.bootstrap: seed and draws fixed, nearest-rank quantiles
Report      a synthetic campaign (the r19 fixture) run end to end by e2_run with the fake
            executor of test_sched, then collect/report/render: EXACT, an OFF with its signed
            distance and shared probes, the not-bisected list, NOT RUN lines
Refusals    a changed results.json, check file, journal record, inverse set or claim refuses
            (nothing is computed from inputs that disagree)
Cli         e2_report.py inverse is wired and refuses without writing
Classify    the outcome rule on hand-made rows (FLIPS_AT, outside statuses, non_monotone)
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CALIB = os.path.join(ROOT, "calib")
for _p in (ROOT, CALIB, os.path.join(ROOT, "hard-run-e2")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import e2_campaign as EC  # noqa: E402
import e2_inverse_report as IR  # noqa: E402
import e2_report  # noqa: E402
import e2_run  # noqa: E402
from tests import test_r19 as R19  # noqa: E402
from tests import test_sched as TS  # noqa: E402

G = R19.G


class Bootstrap(unittest.TestCase):
    def test_all_exact_and_none(self):
        self.assertEqual(IR.bootstrap([(3, 3), (2, 2)]), [1.0, 1.0])
        self.assertEqual(IR.bootstrap([]), [None, None])
        self.assertEqual(IR.bootstrap([(0, 0)]), [None, None])

    def test_deterministic_and_bounded(self):
        b = [(4, 5), (0, 3), (7, 7), (1, 2)]
        a1, a2 = IR.bootstrap(b), IR.bootstrap(b)
        self.assertEqual(a1, a2)
        self.assertLessEqual(a1[0], 12 / 17)
        self.assertGreaterEqual(a1[1], 12 / 17)
        self.assertEqual((IR.BOOT_DRAWS, IR.BOOT_SEED), (10000, 0))


class Fixture(unittest.TestCase):
    """The r19 synthetic campaign (cases at 700, 1500, 1999 CONFIRMED; 1100 WRONG), run with a
    truth whose transition for the 1500 case is off by +3 (an OFF)."""
    SHIFT = {1500: 3}

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="r20-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        sel = R19.selection_doc()
        ssha = "a" * 64
        cases = R19.write_cases(self.d, sel, ssha)
        inv = EC.inverse_set(sel, ssha, R19.report_doc(ssha), "r" * 64)
        self.iset = os.path.join(self.d, "inverse-set.json")
        with open(self.iset, "w") as f:
            json.dump(inv, f, indent=1)
        isha = IR.base._sha256_file(self.iset)
        cost = EC.cost_model(R19.pilot_doc(), "p" * 64, R19.journal_lines(), "j" * 64)
        self.camp_dir = os.path.join(self.d, "camp")
        camp, files = EC.inverse_campaign(sel, ssha, inv, isha, cost, "m" * 64, cases, G,
                                          os.path.join(self.camp_dir, "claims"), name="t")
        for p, data in files.items():
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
        with open(os.path.join(self.camp_dir, "campaign.json"), "w") as f:
            json.dump(camp, f, indent=1)
        self.camp = camp
        truth = {j["claim_sha256"]: TS.monotone(j["truth"]["t"]
                                                + self.SHIFT.get(j["truth"]["t"], 0))
                 for j in camp["jobs"]}
        lines = []
        rc = e2_run.run_campaign(self.camp_dir, resume=False, trusted_regress=True, serial=True,
                                 executor=TS.FakeExecutor(truth), grid=G, out=lines.append,
                                 install_signals=False)
        self.assertEqual(rc, 0, "\n".join(lines))

    def collect(self):
        return IR.collect(self.camp_dir, inverse_set=self.iset, grid=G,
                          subject=lambda sha: f"subject of {sha[:8]}")

    def path(self, *p):
        return os.path.join(self.camp_dir, "runs", *p)


class Report(Fixture):
    def test_outcomes_and_numbers(self):
        rep = IR.report(self.collect(), generated_utc="2026-11-21T00:00:00Z")
        self.assertEqual(rep["outcomes"], {"EXACT": 2, "OFF": 1})
        self.assertEqual((rep["exact"], rep["denominator"]), (2, 3))
        self.assertTrue(rep["d1_fewer_than_100"])
        off = rep["off"]
        self.assertEqual(len(off), 1)
        self.assertEqual(off[0]["distance"], 3)
        self.assertEqual(off[0]["first"], G.at(1503))
        self.assertEqual(off[0]["subject"], f"subject of {G.at(1503)[:8]}")
        self.assertEqual(rep["wilson95"], IR.k1_run.wilson(2, 3))
        # 700 is alone in block 0..1024; 1500 and 1999 share the merged block 1024..2099
        blocks = {(b["lo_idx"], b["hi_idx"]): b for b in rep["blocks"]}
        self.assertEqual(set(blocks), {(0, 1024), (1024, 2099)})
        self.assertEqual((blocks[(1024, 2099)]["EXACT"], blocks[(1024, 2099)]["OFF"]), (1, 1))
        listed = blocks[(1024, 2099)]["cases_listed"]
        self.assertEqual(len(listed), 2)
        self.assertTrue(all(1024 in x["shared_probes"] for x in listed), listed)
        self.assertNotIn("cases_listed", blocks[(0, 1024)])
        self.assertEqual(sum(h["cases"] for h in rep["offset_histogram"]), 3)
        self.assertEqual([n["sha12"] for n in rep["not_bisected"]], [G.at(1100)[:12]])
        self.assertEqual(rep["sensitivity"]["status"], "NOT RUN")
        self.assertEqual(rep["cpu"]["status"], "NOT RECORDED")
        self.assertEqual(len(rep["cost_rule"]), 0)        # 3 cases < the rule's 20
        self.assertLessEqual(rep["steps_per_case"]["max"], 16)

    def test_render_lines(self):
        md = IR.render(IR.report(self.collect(), generated_utc="2026-11-21T00:00:00Z"))
        self.assertIn("EXACT 2 of 3", md)
        self.assertIn("fewer than 100", md)
        self.assertIn("| +3 |", md)
        self.assertIn("Sensitivity, per-case windows: NOT RUN", md)
        self.assertTrue(all(len(ln) <= 100 or ln.startswith(("|", "#"))
                            for ln in md.splitlines()))


class Refusals(Fixture):
    def edit_json(self, p, fn):
        with open(p) as f:
            doc = json.load(f)
        fn(doc)
        with open(p, "w") as f:
            json.dump(doc, f, indent=1, sort_keys=True)

    def test_results_json_changed(self):
        jid = self.camp["jobs"][0]["id"]

        def f(doc):
            doc["results"][jid]["first"]["idx"] += 1
        self.edit_json(self.path("results.json"), f)
        with self.assertRaisesRegex(IR.Refused, "differs from the journal's replay"):
            self.collect()

    def test_check_file_changed(self):
        name = sorted(os.listdir(self.path("checks")))[0]
        with open(self.path("checks", name), "a") as f:
            f.write(" ")
        with self.assertRaisesRegex(IR.Refused, "does not match its sha256"):
            self.collect()

    def test_journal_obs_changed(self):
        with open(self.path("journal.jsonl")) as f:
            lines = f.read().splitlines()
        for i, ln in enumerate(lines):
            rec = json.loads(ln)
            if rec.get("type") == "obs":
                rec["obs"]["obs"] = "NR" if rec["obs"]["obs"] == "R" else "R"
                lines[i] = json.dumps(rec)
                break
        with open(self.path("journal.jsonl"), "w") as f:
            f.write("\n".join(lines) + "\n")
        with self.assertRaises(IR.Refused):
            self.collect()

    def test_inverse_set_changed(self):
        self.edit_json(self.iset, lambda d: d.setdefault("x", 1))
        with self.assertRaisesRegex(IR.Refused, "registered from inverse set"):
            self.collect()

    def test_claim_changed(self):
        p = self.camp["jobs"][0]["claim"]
        with open(p, "a") as f:
            f.write("\n")
        with self.assertRaisesRegex(IR.Refused, "no claim file"):
            self.collect()


class Cli(Fixture):
    def test_writes_and_refuses(self):
        out = os.path.join(self.d, "out")
        real = IR.collect
        IR.collect = lambda d, **k: real(d, inverse_set=self.iset, grid=G,
                                         subject=lambda s: "s")
        self.addCleanup(setattr, IR, "collect", real)
        self.assertEqual(e2_report.main(["inverse", "--dir", self.camp_dir, "--out", out]), 0)
        self.assertEqual(sorted(os.listdir(out)), ["results.json", "results.md"])
        with open(os.path.join(out, "results.json")) as f:
            self.assertEqual(json.load(f)["schema"], IR.SCHEMA)
        IR.collect = real
        out2 = os.path.join(self.d, "out2")
        rc = e2_report.main(["inverse", "--dir", self.camp_dir, "--out", out2,
                             "--inverse-set", os.path.join(self.d, "nope.json")])
        self.assertEqual(rc, 2)
        self.assertFalse(os.path.exists(out2))


class Classify(unittest.TestCase):
    """The outcome rule on hand-made rows: FLIPS_AT is in the denominator and never EXACT;
    BOUNDS_INVALID, ABORTED and NOT RUN are outside; AMBIGUOUS(non_monotone) has its line."""

    def row(self, i, outcome, reason="", first=None, lo=0):
        F = f"{i:040x}"
        return {"rank": i, "case": F[:12], "F": F, "id": f"inv-{i}", "t": lo + 5,
                "lo_idx": lo, "hi_idx": lo + 1024, "offset": 5, "status": outcome,
                "reason": reason, "outcome": outcome, "first": first, "distance": None,
                "first_subject": None, "steps_used": 10, "builds_used": 8, "probes": [lo]}

    def test_rule(self):
        rows = [self.row(0, "EXACT"), self.row(1, "FLIPS_AT", first=f"{1:040x}"),
                self.row(2, "AMBIGUOUS", "non_monotone"), self.row(3, "BOUNDS_INVALID", "lo"),
                self.row(4, "ABORTED", "infra_at"), self.row(5, "NOT RUN"),
                self.row(6, "BUDGET"), self.row(7, "STOPPED", "flaky_at", lo=1024)]
        data = {"rows": rows, "campaign": {"name": "x"}, "campaign_sha256": "c",
                "inverse_set": {"not_bisected": []}, "inverse_set_path": "p",
                "inverse_set_sha256": "s", "results": {}, "journal_records": 0,
                "trusted_regress": True, "cost_records": [], "obs": []}
        rep = IR.report(data, generated_utc="t")
        self.assertEqual((rep["exact"], rep["denominator"]), (1, 5))
        self.assertEqual(rep["flips_at"], {"n": 1, "at_F": 1})
        self.assertEqual(rep["ambiguous_non_monotone"], 1)
        self.assertEqual(sorted(o["outcome"] for o in rep["outside"]),
                         ["ABORTED", "BOUNDS_INVALID", "NOT RUN"])
        self.assertEqual(rep["bootstrap"]["blocks"], 2)
        md = IR.render(rep)
        self.assertIn("FLIPS_AT (steering cap, counted, never EXACT): 1, of them at F: 1", md)
        self.assertIn("AMBIGUOUS(non_monotone): 1.", md)


if __name__ == "__main__":
    unittest.main()
