# SPDX-License-Identifier: PostgreSQL
"""Round r7/e2: the round-7 sync (E1.1 round 7, NEW-PROV-2) on the E2 claim layouts.

Round 7 compares the WHOLE oracle with one the harness's case builders derive for
source.commit (calib/sets_build.py derived_oracles), and the output calibration key carries
the polarity (output/<compare>/<match>). E2 extracts K1e2 claims under layout v2
(verdict.harness_extraction(commit, layout)); these tests pin that both rules hold together:
every registered layout-v2 claim is still its own extraction, oracle included, and any oracle
field a v2 claim adds, drops or changes makes it partial with that field named.

Fixtures: the registered calib/k1e2/cases claims (built by calib/k1_build.py from real
commits), read from the tree under test. PCG_TEST_PKG_ROOT runs these against another tree."""
import copy
import glob
import importlib
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.environ.get("PCG_TEST_PKG_ROOT",
                                      os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))
_KEYDIR = tempfile.TemporaryDirectory()
V2DIR = os.path.join(ROOT, "calib", "k1e2", "cases")
V2 = os.path.join(V2DIR, "0417bf52969a.json")


def setUpModule():
    os.environ.setdefault("PCG_VERDICT_KEY", os.path.join(_KEYDIR.name, "verdict.key"))


def _json(path):
    with open(path) as f:
        return json.load(f)


class LayoutV2WholeOracle(unittest.TestCase):
    def setUp(self):
        self.verdict = importlib.import_module("pg_claim_gate.verdict")
        self.oracles = importlib.import_module("pg_claim_gate.oracles")
        if not os.path.exists(V2):
            self.skipTest("NOT RUN: no calib/k1e2 in this tree")
        self.v2 = _json(V2)
        cov = self.verdict.provenance_coverage(self.v2)
        if cov["level"] != "full" and any("not readable" in e["why"]
                                          for e in cov["unsourced_elements"]):
            self.skipTest("NOT RUN: the PostgreSQL tree lacks the K1e2 commit")

    def test_registered_v2_claim_is_full(self):
        # control: holds before and after the sync
        self.assertEqual(self.verdict.claim_layout(self.v2), "v2")
        self.assertIsNone(self.verdict.extraction_difference(self.v2))
        self.assertEqual(self.verdict.provenance_level(self.v2), "full")

    def test_every_v2_oracle_is_the_derived_k1_oracle(self):
        n = 0
        for p in sorted(glob.glob(os.path.join(V2DIR, "*.json"))):
            c = _json(p)
            x = self.verdict.harness_extraction(c["source"]["commit"], "v2")
            self.assertIn("oracles", x, p)
            self.assertTrue(self.verdict._same(c["oracle"], x["oracles"][0]), p)
            self.assertTrue(self.verdict._same(c["reproducer"], x["reproducer"]), p)
            self.assertIsNone(self.verdict.extraction_difference(c), p)
            n += 1
        self.assertEqual(n, 128)

    def test_v2_oracle_field_changes_are_partial(self):
        muts = [("oracle.match", lambda o: o.update(match="bug")),
                ("oracle.match", lambda o: o.pop("match")),
                ("oracle.compare", lambda o: o.update(compare="multiset")),
                ("oracle.float_digits", lambda o: o.update(float_digits=3)),
                ("oracle.kind", lambda o: o.update(kind="error_present"))]
        for element, fn in muts:
            c = copy.deepcopy(self.v2)
            fn(c["oracle"])
            d = self.verdict.extraction_difference(c)
            self.assertIsNotNone(d, element)
            self.assertEqual(d["element"], element)
            self.assertEqual(self.verdict.provenance_level(c), "partial", element)

    def test_v2_calibration_key_carries_the_polarity(self):
        k = self.oracles.calibration_key
        self.assertEqual(k(self.v2), "output/regress/correct")
        c = copy.deepcopy(self.v2)
        c["oracle"]["match"] = "bug"
        self.assertEqual(k(c), "output/regress/bug")
        self.assertIsNone(self.oracles.CALIBRATION.get(k(c)))


if __name__ == "__main__":
    unittest.main()
