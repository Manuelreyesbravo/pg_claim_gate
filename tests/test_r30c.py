# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r30c: the calibration drivers under bisect/v2 (E3 part D).

C1: a campaign runs under the bisect rule it was registered with: no bisect_schema (E1, E2)
is v1, so their journals still replay; E3 declares v2; an unknown schema refuses.
C2: the final-pair rerun takes PRESENT_SINCE bounds as well as FOUND.
C3: the E3 outcome rule (preregistration-d.md) and the K1e2-blame row of a PRESENT_SINCE.
C4: e3_blame.wilson equals the E2 report's figures (4 of 12: [0.1381, 0.6094])."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

from pg_claim_gate import bisect
from tests.test_bisect import G, _k1_claim, go, monotone

CALIB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "calib")
if CALIB not in sys.path:
    sys.path.insert(0, CALIB)
import e2_campaign_c_report as CR  # noqa: E402
import e2_rerun  # noqa: E402
import e2_run  # noqa: E402
import e3_blame  # noqa: E402


def _camp(**kw):
    camp = {"flavor": "cassert", "jobs": [{"id": "j", "type": "bisect", "direction": "direct",
                                           "claim_sha256": "c", "lo": G.at(0), "hi": G.at(1024),
                                           "reps": 3}]}
    camp.update(kw)
    return camp


class C1CampaignRule(unittest.TestCase):

    def _job(self, **kw):
        return e2_run.build_jobs(_camp(**kw), {"c": _k1_claim()}, trusted_regress=False,
                                 grid=G)[0]

    def test_unregistered_rule_is_v1(self):
        self.assertFalse(self._job().present_since)

    def test_v2_campaign(self):
        self.assertTrue(self._job(bisect_schema=bisect.BISECT_SCHEMA).present_since)

    def test_unknown_schema_refuses(self):
        with self.assertRaises(ValueError):
            self._job(bisect_schema="pg_claim_gate/bisect/v9")


class C2FinalPair(unittest.TestCase):

    def test_present_since_gets_a_final_pair(self):
        d = tempfile.mkdtemp(prefix="pcg-c2-")
        self.addCleanup(shutil.rmtree, d, True)
        claim = os.path.join(d, "c.json")
        raw = b"{}"
        with open(claim, "wb") as f:
            f.write(raw)
        import hashlib
        res = go("direct", 0, 1024, monotone("direct", 700, fa_below=700))[0]
        self.assertEqual(res["status"], "PRESENT_SINCE")
        camp = {"jobs": [{"id": "blame-x", "direction": "direct", "claim": claim,
                          "claim_sha256": hashlib.sha256(raw).hexdigest(), "reps": 3}]}
        jobs, _files, skipped = e2_rerun.final_pair_jobs(camp, {"blame-x": res}, d)
        self.assertEqual(skipped, [])
        self.assertEqual(len(jobs), 1)
        self.assertEqual((jobs[0]["bug_at"], jobs[0]["clean_at"]), (G.at(700), G.at(699)))


class C3Outcome(unittest.TestCase):

    def test_rule(self):
        anc = {("i", "x"): True}

        def is_anc(a, b):
            return anc.get((a, b), False)
        o = e3_blame.outcome
        self.assertEqual(o("FOUND", "i", "i", "strict", is_anc), "EXACT_STRICT")
        self.assertEqual(o("FOUND", "y", "i", "strict", is_anc), "OFF")
        self.assertEqual(o("PRESENT_SINCE", "x", "i", "feature", is_anc), "PRESENT_SINCE")
        self.assertEqual(o("PRESENT_SINCE", "i", "i", "feature", is_anc), "PRESENT_SINCE")
        self.assertEqual(o("PRESENT_SINCE", "z", "i", "feature", is_anc), "OFF")
        self.assertEqual(o("BOUNDS_INVALID", None, "i", None, is_anc), "BOUNDS_INVALID")
        with self.assertRaises(ValueError):
            o("FOUND", "i", "i", "feature", is_anc)

    def test_blame_row_of_a_bound(self):
        res = go("direct", 0, 1024, monotone("direct", 700, fa_below=700))[0]
        j = {"id": "blame-x", "rank": 1}
        tr = {"F": "f" * 40, "t": 1025, "I": G.at(650), "I_idx": 650, "lo_idx": 0,
              "hi_idx": 1024}
        row = CR._brow(j, tr, res, subject=lambda s: "subject")
        self.assertEqual((row["outcome"], row["first"], row["distance"]),
                         ("PRESENT_SINCE", G.at(700), 50))

    def test_prior_shas(self):
        d = tempfile.mkdtemp(prefix="pcg-c3-")
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "a.json"), "w") as f:
            json.dump({"x": "a" * 40, "y": "not" + "b" * 40}, f)
        self.assertEqual(e3_blame.prior_shas(d), {"a" * 40})


class C4Wilson(unittest.TestCase):

    def test_matches_e2(self):
        self.assertEqual(e3_blame.wilson(4, 12), [0.1381, 0.6094])
        self.assertEqual(e3_blame.wilson(2, 12), [0.047, 0.4480])
        self.assertIsNone(e3_blame.wilson(0, 0))
