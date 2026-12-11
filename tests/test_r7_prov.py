# SPDX-License-Identifier: Apache-2.0
"""Hardening round 7: the round-6 verifier's NEW-PROV-2 and the n1x calibration label.

H1 'full' provenance compares the WHOLE oracle object as well as the whole reproducer: the
   claim's oracle must be, field for field, one that this tree's case builders derive for
   source.commit (calib/sets_build.py derived_oracles: K1 output/regress, kcrash, kerror).
   A flipped or omitted match, a changed compare or kind, an added field, or a 0 standing
   for false is partial with the element named. calibration_key carries the output
   polarity, so a match-bug oracle never inherits K1+K3.
H2 the calibration label comes from what ran: no rep that reached the oracle, no label.

Fixtures are real files (tests/fixtures/r7/README). Tests that read git objects skip as NOT
RUN when the PostgreSQL tree lacks the commits. PCG_TEST_PKG_ROOT runs them against another
tree (the previous version)."""
import copy
import importlib
import json
import os
import sys
import tempfile
import types
import unittest

ROOT = os.environ.get("PCG_TEST_PKG_ROOT", os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(ROOT)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))
HERE = os.path.dirname(os.path.abspath(__file__))
FIX7 = os.path.join(HERE, "fixtures", "r7")
_KEYDIR = tempfile.TemporaryDirectory()


def setUpModule():
    os.environ.setdefault("PCG_VERDICT_KEY", os.path.join(_KEYDIR.name, "verdict.key"))


def _json(path):
    with open(path) as f:
        return json.load(f)


def _measured_from(verify, doc):
    m = verify.Measured()
    for b in doc["builds"]:
        m.builds.append(dict(b))
        m.runs[b["sha"]] = [types.SimpleNamespace(trusted_regress=r.get("trusted_regress"),
                                                  mode="regress") for r in b["reps"]]
    return m


class _Base(unittest.TestCase):
    def setUp(self):
        self.verdict = importlib.import_module("pg_claim_gate.verdict")
        self.verify = importlib.import_module("pg_claim_gate.verify")
        self.oracles = importlib.import_module("pg_claim_gate.oracles")
        self.reg = importlib.import_module("registry")
        self.k1 = _json(os.path.join(ROOT, "calib", "cases", "k1", "0417bf52969a.json"))
        self.ke = _json(os.path.join(ROOT, "calib", "cases", "kerror", "0a27c3d0f733.json"))
        self.kc = _json(os.path.join(ROOT, "calib", "cases", "kcrash", "022a80fe6c1d.json"))

    def need_git(self):
        cov = self.verdict.provenance_coverage(self.k1)
        if cov["level"] != "full" and any("not readable" in e["why"]
                                          for e in cov["unsourced_elements"]):
            self.skipTest("NOT RUN: the PostgreSQL tree lacks the K1 commit (git source)")

    def partial_at(self, c, elem, name=""):
        cov = self.verdict.provenance_coverage(c)
        self.assertEqual(cov["level"], "partial", name)
        self.assertEqual(cov["unsourced"], 1, name)
        self.assertEqual(cov["unsourced_elements"][0]["element"], elem, name)
        self.assertEqual(self.verdict.provenance_origin(c)["by"], "claim", name)
        self.assertIsNotNone(self.reg.provenance_refusal(c, registered=True), name)


# ------------------------------------------------------------------ H1
class WholeOracleIsTheExtraction(_Base):
    VARIANTS = {"a2c_match_flipped": "oracle.match", "a2d_compare_multiset": "oracle.compare",
                "a2f_match_flipped_blame": "oracle.match", "p1_match_omitted": "oracle.match",
                "p2_kerror_kind_flipped": "oracle.kind",
                "p3_kerror_kind_flipped_blame": "oracle.kind"}

    def test_round6_forgeries_and_polarity_variants_are_partial(self):
        self.need_git()
        for name, elem in self.VARIANTS.items():
            self.partial_at(_json(os.path.join(FIX7, name + ".json")), elem, name)

    def test_an_added_or_changed_oracle_field_is_partial(self):
        self.need_git()
        c = copy.deepcopy(self.k1)
        c["oracle"]["float_digits"] = 3                  # a field make_claim never sets
        self.partial_at(c, "oracle.float_digits")
        c = copy.deepcopy(self.kc)
        c["oracle"]["sqlstate"] = "XX000"                # crash oracle with an extra field
        self.partial_at(c, "oracle.sqlstate")
        c = copy.deepcopy(self.ke)
        c["oracle"]["step"] += 1                         # kerror oracle on another step
        self.partial_at(c, "oracle.step")
        c = copy.deepcopy(self.k1)
        c["oracle"] = {"kind": "crash"}                  # 0417bf52969a's message names no crash
        self.partial_at(c, "oracle.kind")

    def test_zero_is_not_false_in_a_block(self):
        # Python's == says 0 == False, the judge does not ("judged": 0 is judged)
        self.need_git()
        c = copy.deepcopy(self.k1)
        i = next(i for i, b in enumerate(c["oracle"]["blocks"]) if b.get("judged") is False)
        c["oracle"]["blocks"][i]["judged"] = 0
        self.partial_at(c, f"oracle.blocks[{i}]")

    def test_every_case_builder_oracle_is_derived(self):
        self.need_git()
        x = self.verdict.harness_extraction(self.kc["source"]["commit"])
        self.assertIn({"kind": "crash"}, x["oracles"])
        x = self.verdict.harness_extraction(self.ke["source"]["commit"])
        self.assertIn(self.ke["oracle"], x["oracles"])
        self.assertIn(self.k1["oracle"]["kind"], [o["kind"] for o in x["oracles"]])

    def test_polarity_is_in_the_calibration_key(self):
        k = self.oracles.calibration_key
        self.assertEqual(k(self.k1), "output/regress/correct")
        for name in ("a2c_match_flipped", "p1_match_omitted"):
            c = _json(os.path.join(FIX7, name + ".json"))
            self.assertEqual(k(c), "output/regress/bug", name)
            self.assertIsNone(self.oracles.calibration_name(c), name)
        self.assertEqual(self.oracles.calibration_name(self.k1), "K1+K3")

    def test_flipped_blame_is_not_confirmed(self):
        # the verifier's a2f run, re-judged: the round-6 code said full, K1+K3, CONFIRMED
        self.need_git()
        doc = _json(os.path.join(FIX7, "a2f_match_flipped_blame.pre.verdict.json"))
        c = doc["claim"]["document"]
        m = _measured_from(self.verify, doc)
        self.assertTrue(self.verify.trusted_regress_claim(c, m))
        self.assertFalse(self.verify.steering_exempt(c, m))
        d = self.verdict.make_doc(c, json.dumps(c).encode(), m,
                                  self.verify.Options(reps=1, trusted_regress=True))
        self.assertEqual(d["claimed_vs_measured"]["blame"]["status"], "FLIPS_AT")
        self.assertEqual(d["summary"]["calibration"], "uncalibrated")
        self.assertIn("provenance: partial", d["summary"]["headline"])


# ------------------------------------------------------------------ H2
class CalibrationLabelFromWhatRan(_Base):
    def _redo(self, name):
        doc = _json(os.path.join(FIX7, name))
        c = doc["claim"]["document"]
        return self.verdict.make_doc(c, json.dumps(c).encode(), _measured_from(self.verify, doc),
                                     self.verify.Options(reps=1, trusted_regress=True))

    def test_no_rep_ran_no_label(self):
        d = self._redo("n1x_crossfile_extractor.pre.verdict.json")
        self.assertFalse([r for b in d["builds"] for r in b["reps"]])
        self.assertEqual(d["summary"]["calibration"], "uncalibrated")
        self.assertIn("no repetition reached the oracle", d["summary"]["calibration_note"])

    def test_full_case_that_ran_keeps_its_label(self):
        self.need_git()
        d = self._redo("k1-0417bf52969a.now.verdict.json")
        self.assertEqual(d["summary"]["provenance"]["level"], "full")
        self.assertTrue(d["summary"]["calibration"].startswith("K1+K3"))
        self.assertEqual(d["claimed_vs_measured"]["fixed_by"]["status"], "CONFIRMED")


if __name__ == "__main__":
    unittest.main()
