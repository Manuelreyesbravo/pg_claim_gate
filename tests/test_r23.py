# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r23 (e2-status.md section 41): the night C reports, frozen before night C is read.

Sensitivity  a synthetic 7.3 subset (SENS_N patched to 3 on test_sched's grid): the aligned arm
             is the inverse campaign of round r20's fixture, the per-case arm the sensitivity
             campaign run with one case's transition shifted (a discordant pair); numbers,
             render, refusals
Blame        a synthetic blame set run end to end by e2_run with test_sched's fake executor
             (strict, feature boundary, OFF), backpatch facts injected; numbers, render,
             refusals
RealSmoke    the night C smoke's blame pilot (stamp 20261124T001419Z, captured whole in
             tests/fixtures/r23/blame-smoke) through the report with the registered blame set,
             grid and origin: a --only campaign, its other 25 eligible rows NOT RUN
Rules        branch_name, the Backpatch-through line, the blame outcome rule on hand-made results
Cli          e2_report.py sensitivity and blame are wired and refuse without writing
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CALIB = os.path.join(ROOT, "calib")
for _p in (ROOT, CALIB, os.path.join(ROOT, "hard-run-e2")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import e2_campaign as EC  # noqa: E402
import e2_campaign_c as C  # noqa: E402
import e2_campaign_c_report as CR  # noqa: E402
import e2_inverse_report as IR  # noqa: E402
import e2_report  # noqa: E402
import e2_run  # noqa: E402
from tests import test_r19 as R19  # noqa: E402
from tests import test_sched as TS  # noqa: E402

G = R19.G
SMOKE = os.path.join(HERE, "fixtures", "r23", "blame-smoke")


def _write_campaign(d, camp, files):
    for p, data in files.items():
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
    with open(os.path.join(d, "campaign.json"), "w") as f:
        json.dump(camp, f, indent=1)


def _run(tc, d, truth):
    lines = []
    rc = e2_run.run_campaign(d, resume=False, trusted_regress=True, serial=True,
                             executor=TS.FakeExecutor(truth), grid=G, out=lines.append,
                             install_signals=False)
    tc.assertEqual(rc, 0, "\n".join(lines))


def _edit_json(p, fn):
    with open(p) as f:
        doc = json.load(f)
    fn(doc)
    with open(p, "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)


class Sensitivity(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="r23-s-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        p = mock.patch.object(C, "SENS_N", 3)
        p.start()
        self.addCleanup(p.stop)
        sel = R19.selection_doc()
        ssha = "a" * 64
        cases = R19.write_cases(self.d, sel, ssha)
        inv = EC.inverse_set(sel, ssha, R19.report_doc(ssha), "r" * 64)
        self.iset = os.path.join(self.d, "inverse-set.json")
        with open(self.iset, "w") as f:
            json.dump(inv, f, indent=1)
        isha = IR.base._sha256_file(self.iset)
        cost = EC.cost_model(R19.pilot_doc(), "p" * 64, R19.journal_lines(), "j" * 64)
        self.adir = os.path.join(self.d, "aligned")
        camp, files = EC.inverse_campaign(sel, ssha, inv, isha, cost, "m" * 64, cases, G,
                                          os.path.join(self.adir, "claims"), name="b")
        _write_campaign(self.adir, camp, files)
        _run(self, self.adir, {j["claim_sha256"]: TS.monotone(j["truth"]["t"])
                               for j in camp["jobs"]})
        self.sdir = os.path.join(self.d, "sens")
        camp, files = C.sensitivity_campaign(sel, ssha, inv, isha, cost, "m" * 64, cases, G,
                                             os.path.join(self.sdir, "claims"), name="s")
        _write_campaign(self.sdir, camp, files)
        self.camp = camp
        # one case whose per-case window holds t + 3 runs with its transition shifted by +3
        self.shifted = next(j for j in camp["jobs"]
                            if j["truth"]["hi_idx"] >= j["truth"]["t"] + 3)
        truth = {j["claim_sha256"]: TS.monotone(j["truth"]["t"]) for j in camp["jobs"]}
        truth[self.shifted["claim_sha256"]] = TS.monotone(self.shifted["truth"]["t"] + 3)
        _run(self, self.sdir, truth)

    def collect(self, **kw):
        return CR.collect_sensitivity(self.sdir, self.adir, inverse_set=self.iset, grid=G,
                                      subject=lambda s: f"subject of {s[:8]}", **kw)

    def test_numbers_and_render(self):
        rep = CR.report_sensitivity(self.collect(), generated_utc="2026-11-24T00:00:00Z")
        self.assertEqual(rep["aligned"]["outcomes"], {"EXACT": 3})
        self.assertEqual(rep["per_case"]["outcomes"], {"EXACT": 2, "OFF": 1})
        self.assertEqual(rep["per_case"]["off"][0]["distance"], 3)
        self.assertEqual(rep["per_case"]["off"][0]["case"], self.shifted["truth"]["F"][:12])
        self.assertEqual(rep["per_case"]["wilson95"], IR.k1_run.wilson(2, 3))
        self.assertEqual(rep["pairs"], {"n": 3, "both": 2, "per_case_only": 0,
                                        "aligned_only": 1, "neither": 0})
        self.assertEqual([x["case"] for x in rep["discordant"]],
                         [self.shifted["truth"]["F"][:12]])
        by = {x["case"]: x for x in rep["cases"]}
        for j in self.camp["jobs"]:
            x = by[j["truth"]["F"][:12]]
            self.assertEqual((x["per_case"]["lo_idx"], x["aligned"]["lo_idx"]),
                             (j["truth"]["lo_idx"], j["truth"]["aligned"]["lo_idx"]))
            self.assertEqual(x["a"], j["truth"]["a"])
        md = CR.render_sensitivity(rep)
        self.assertIn("Per-case windows: EXACT 2 of 3", md)
        self.assertIn("Aligned windows (same cases): EXACT 3 of 3", md)
        self.assertIn("EXACT only with the aligned window 1", " ".join(md.split()))
        self.assertIn("(n = 3, the 7.3 subset)", md)
        self.assertTrue(all(len(ln) <= 100 or ln.startswith(("|", "#"))
                            for ln in md.splitlines()))

    def test_refusals(self):
        jid = self.camp["jobs"][0]["id"]
        _edit_json(os.path.join(self.sdir, "runs", "results.json"),
                   lambda d: d["results"][jid]["first"].update(idx=d["results"][jid]["first"]
                                                               ["idx"] + 1))
        with self.assertRaisesRegex(CR.Refused, "differs from the journal's replay"):
            self.collect()

    def test_aligned_must_be_the_aligned_campaign(self):
        with self.assertRaises(CR.Refused):          # the sensitivity campaign is not aligned
            CR.collect_sensitivity(self.sdir, self.sdir, inverse_set=self.iset, grid=G,
                                   subject=str)

    def test_inverse_set_changed(self):
        _edit_json(self.iset, lambda d: d.setdefault("x", 1))
        with self.assertRaisesRegex(CR.Refused, "registered from inverse set"):
            self.collect()


class Blame(unittest.TestCase):
    """Introducers at 600, 1000, 1300, 1700 for F at 700, 1100, 1500, 1999. The 1100 case is FA
    before its I (feature boundary); the 1500 case turns at 1302 (OFF +2)."""
    INTRO = {700: 600, 1100: 1000, 1500: 1300, 1999: 1700}

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="r23-b-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        sel = R19.selection_doc()
        ssha = "a" * 64
        cases = R19.write_cases(self.d, sel, ssha)
        rows = []
        for r in sel["core_contrib"]:
            i = self.INTRO[G.idx(r["sha"])]
            rows.append({"kind": "core", "rank": r["rank"], "sha": r["sha"], "sha12": r["sha12"],
                         "status": "eligible", "I": G.at(i), "I_idx": i,
                         "good": G.at(i - 32), "good_idx": i - 32})
        bset = {"schema": C.BLAME_SET_SCHEMA, "selection": {"sha256": ssha}, "rows": rows,
                "eligible_core": [r["sha12"] for r in rows], "regex": C.STRICT_RE_TEXT,
                "rule": C.BLAME_RULE, "count": {"core.eligible": 4},
                "eligible_isolation_not_run": ["5022ff250eeb"]}
        self.bpath = os.path.join(self.d, "blame-set.json")
        with open(self.bpath, "w") as f:
            json.dump(bset, f, indent=1)
        bsha = IR.base._sha256_file(self.bpath)
        self.cdir = os.path.join(self.d, "camp")
        camp, files = C.blame_campaign(sel, ssha, bset, bsha, cases, G,
                                       os.path.join(self.cdir, "claims"), name="t",
                                       set_path=self.bpath)
        _write_campaign(self.cdir, camp, files)
        self.camp = camp
        truth = {}
        for j in camp["jobs"]:
            i, t = j["truth"]["I_idx"], j["truth"]["t"]
            if t == 1100:
                truth[j["claim_sha256"]] = (lambda i: lambda x: "R" if x >= i else "FA")(i)
            elif t == 1500:
                truth[j["claim_sha256"]] = (lambda i: lambda x: "R" if x >= i else "NR")(i + 2)
            else:
                truth[j["claim_sha256"]] = (lambda i: lambda x: "R" if x >= i else "NR")(i)
        _run(self, self.cdir, truth)
        # backpatch facts: 1999 has no line; 1500's branch point is just before its first
        bp = {700: 1650, 1100: 1650, 1500: 1301}
        self.facts = {G.at(t): ({"through": "17", "branch": "REL_17_STABLE",
                                 "branch_point": G.at(b), "why": ""}) for t, b in bp.items()}
        self.facts[G.at(1999)] = {"through": None, "branch": None, "branch_point": None,
                                  "why": "no Backpatch-through line"}

    def collect(self, **kw):
        return CR.collect_blame(self.cdir, blame_set=self.bpath, grid=G,
                                subject=lambda s: f"subject of {s[:8]}",
                                backpatch=lambda F: dict(self.facts[F]),
                                is_ancestor=lambda a, b: G.idx(a) <= G.idx(b), **kw)

    def test_numbers_and_render(self):
        rep = CR.report_blame(self.collect(), generated_utc="2026-11-24T00:00:00Z")
        self.assertEqual(rep["outcomes"], {"EXACT_AT_FEATURE_BOUNDARY": 1, "EXACT_STRICT": 2,
                                           "OFF": 1})
        self.assertEqual(rep["n"], 4)
        self.assertEqual(rep["exact_strict"]["k"], 2)
        self.assertEqual(rep["exact_at_feature_boundary"]["k"], 1)
        self.assertEqual(rep["exact_strict"]["wilson95"], IR.k1_run.wilson(2, 4))
        self.assertEqual([(o["distance"], o["first"]) for o in rep["off"]], [(2, G.at(1302))])
        bp = rep["backpatch"]
        self.assertEqual((bp["violations"], bp["n"], bp["I_violations"], bp["I_n"]),
                         (1, 3, 0, 3))
        self.assertEqual([x["why"] for x in bp["not_checked"]], ["no Backpatch-through line"])
        self.assertEqual(rep["not_in_campaign"], [])
        self.assertEqual(rep["isolation_not_run"], ["5022ff250eeb"])
        md = CR.render_blame(rep)
        self.assertIn("- EXACT_STRICT 2 of 4 = 50.0%", md)
        self.assertIn("- EXACT_AT_FEATURE_BOUNDARY 1 of 4 = 25.0%", md)
        self.assertIn("Violations 1 of 3", md)
        self.assertNotIn("EXACT 3", md)                       # never summed
        self.assertTrue(all(len(ln) <= 100 or ln.startswith(("|", "#"))
                            for ln in md.splitlines()))

    def test_blame_set_changed(self):
        _edit_json(self.bpath, lambda d: d.setdefault("x", 1))
        with self.assertRaisesRegex(CR.Refused, "registered from blame set"):
            self.collect()

    def test_results_changed(self):
        jid = self.camp["jobs"][0]["id"]
        _edit_json(os.path.join(self.cdir, "runs", "results.json"),
                   lambda d: d["results"][jid].update(boundary="feature"))
        with self.assertRaisesRegex(CR.Refused, "differs from the journal's replay"):
            self.collect()


class RealSmoke(unittest.TestCase):
    def test_smoke_pilot(self):
        origin = os.environ.get("PCG_PG_ORIGIN") or os.path.expanduser("~/Proyectos/postgresql")
        if not os.path.isdir(origin):
            self.skipTest("no origin here")
        with open(os.path.join(SMOKE, "campaign.json")) as f:
            g = json.load(f)["grid"]
        try:
            from pg_claim_gate import grid as gridmod
            grid = gridmod.load_grid(g["root"], g["tip"])
        except Exception as e:  # noqa: BLE001
            self.skipTest(f"the registered grid is not loadable here: {type(e).__name__}")
        self.assertEqual(grid.sha256, g["sha256"])
        data = CR.collect_blame(SMOKE, claims_dir=os.path.join(SMOKE, "claims"), grid=grid,
                                origin=origin)
        rep = CR.report_blame(data, generated_utc="t")
        self.assertEqual([r["case"] for r in rep["cases"]], ["f14ea34d6e56"])
        self.assertEqual(len(rep["not_in_campaign"]), 25)
        r = rep["cases"][0]
        self.assertIn(r["outcome"], CR.BLAME_IN_DENOM)
        self.assertEqual(r["backpatch"]["through"], "15")
        self.assertEqual(r["backpatch"]["branch"], "REL_15_STABLE")
        self.assertIsNotNone(r["backpatch"]["branch_point"])
        self.assertIn("f14ea34d6e56", CR.render_blame(rep))


class Rules(unittest.TestCase):
    def test_branch_name_and_line(self):
        self.assertEqual(CR.branch_name("13"), "REL_13_STABLE")
        self.assertEqual(CR.branch_name("9.6"), "REL9_6_STABLE")
        msg = "Fix x.\n\nBack-patch to v14, where y.\n\nBackpatch-through: 14\n"
        self.assertEqual(CR.BACKPATCH_RE.findall(msg), ["14"])
        self.assertEqual(CR.BACKPATCH_RE.findall("Backpatch to 17, where z.\n"), [])

    def row(self, first_idx, boundary, status="FOUND"):
        j = {"rank": 1, "id": "blame-x"}
        tr = {"F": G.at(900), "t": 900, "I": G.at(800), "I_idx": 800, "lo_idx": 768,
              "hi_idx": 899}
        r = {"status": status, "reason": "", "steps_used": 9, "builds_used": 7,
             "boundary": boundary, "first": {"sha": G.at(first_idx), "idx": first_idx}}
        return CR._brow(j, tr, r, subject=str)["outcome"]

    def test_outcome_rule(self):
        self.assertEqual(self.row(800, "strict"), "EXACT_STRICT")
        self.assertEqual(self.row(800, "feature"), "EXACT_AT_FEATURE_BOUNDARY")
        self.assertEqual(self.row(801, "strict"), "OFF")
        self.assertEqual(self.row(800, "strict", "FLIPS_AT"), "FLIPS_AT")
        with self.assertRaises(CR.Refused):
            self.row(800, None)
        self.assertIn("FLIPS_AT", CR.BLAME_IN_DENOM)
        self.assertNotIn("BOUNDS_INVALID", CR.BLAME_IN_DENOM)


class Cli(unittest.TestCase):
    def test_refuses_without_writing(self):
        d = tempfile.mkdtemp(prefix="r23-cli-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        out = os.path.join(d, "out")
        rc = e2_report.main(["blame", "--dir", os.path.join(d, "nope"), "--out", out])
        self.assertEqual(rc, 2)
        rc = e2_report.main(["sensitivity", "--dir", os.path.join(d, "nope"), "--aligned-dir",
                             os.path.join(d, "nope2"), "--out", out])
        self.assertEqual(rc, 2)
        self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
