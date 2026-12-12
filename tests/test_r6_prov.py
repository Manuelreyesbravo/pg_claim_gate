# SPDX-License-Identifier: PostgreSQL
"""Hardening round 6: the round-5 verifier's NEW-PROV-1 and the P3 superuser exemption.

G1 'full' provenance means the reproducer IS the harness's own extraction of the committer
   test: the harness re-runs its K1 extractor (calib/k1_build.py) on source.commit and the
   claim must equal it exactly (test path, setup, steps, the other reproducer fields,
   oracle.blocks). The verifier's omission, truncation, setup move and whole-file
   extractor-added step were 'full' on the round-5 code.
G2 the superuser evidence-class exemption (P3) needs --trusted-regress AND full provenance,
   the same predicate as the steering exemption (verify.harness_chose_sql).

Fixtures are real files (tests/fixtures/r6/README). The tests that read git objects skip as
NOT RUN when the PostgreSQL tree lacks the commits. PCG_TEST_PKG_ROOT runs them against
another tree (the previous version)."""
import copy
import glob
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
FIX6 = os.path.join(HERE, "fixtures", "r6")
FIXH2 = os.path.join(HERE, "fixtures", "r5_asymh2", "runs")
_KEYDIR = tempfile.TemporaryDirectory()
TRUTH_SETS = ("k1", "k1h", "kcrash", "kerror")


def setUpModule():
    os.environ.setdefault("PCG_VERDICT_KEY", os.path.join(_KEYDIR.name, "verdict.key"))


def _json(path):
    with open(path) as f:
        return json.load(f)


def _measured_from(verify, doc):
    """The Measured a verdict.json was made from: its builds (with their reps) and one run
    per rep carrying that rep's --trusted-regress attribute."""
    m = verify.Measured()
    for b in doc["builds"]:
        m.builds.append(dict(b))
        m.runs[b["sha"]] = [types.SimpleNamespace(trusted_regress=r.get("trusted_regress"),
                                                  mode="regress") for r in b["reps"]]
    return m


def _drop_step_entry(claim, i):
    c = copy.deepcopy(claim)
    c["provenance"] = [e for e in c["provenance"]
                       if not (e.get("part") == "steps" and e.get("index") == i)]
    return c


class _Base(unittest.TestCase):
    def setUp(self):
        self.verdict = importlib.import_module("pg_claim_gate.verdict")
        self.verify = importlib.import_module("pg_claim_gate.verify")
        self.reg = importlib.import_module("registry")
        self.k1 = _json(os.path.join(ROOT, "calib", "cases", "k1", "0417bf52969a.json"))

    def need_git(self):
        cov = self.verdict.provenance_coverage(self.k1)
        if cov["level"] != "full" and any("not readable" in e["why"]
                                          for e in cov["unsourced_elements"]):
            self.skipTest("NOT RUN: the PostgreSQL tree lacks the K1 commit (git source)")

    def opts(self):
        return self.verify.Options(reps=1, trusted_regress=True)


# ------------------------------------------------------------------ G1
class FullMeansTheHarnessExtraction(_Base):
    VARIANTS = {                       # file -> (first differing element, why contains)
        "n1x_crossfile_extractor": ("steps[2]", "not the harness's extraction"),
        "n3_omit": ("steps[5]", "omitted"),
        "n3t_truncate": ("steps[6]", "truncated"),
        "n5_setup_move": ("setup[1]", "added"),
    }

    def test_round5_verifier_variants_are_partial_and_refused(self):
        self.need_git()
        for name, (elem, why) in self.VARIANTS.items():
            c = _json(os.path.join(FIX6, name + ".json"))
            cov = self.verdict.provenance_coverage(c)
            self.assertEqual(cov["level"], "partial", name)
            self.assertEqual(cov["unsourced"], 1, name)
            self.assertEqual(cov["unsourced_elements"][0]["element"], elem, name)
            self.assertIn(why, cov["unsourced_elements"][0]["why"], name)
            self.assertEqual(self.verdict.provenance_origin(c)["by"], "claim", name)
            self.assertIsNotNone(self.reg.provenance_refusal(c, registered=True), name)

    def test_registered_truth_sets_are_their_own_extraction(self):
        self.need_git()
        n = 0
        for s in TRUTH_SETS:
            for p in sorted(glob.glob(os.path.join(ROOT, "calib", "cases", s, "*.json"))):
                c = _json(p)
                self.assertIsNone(self.verdict.extraction_difference(c), p)
                self.assertEqual(self.verdict.provenance_level(c), "full", p)
                n += 1
        self.assertEqual(n, 173)

    def test_a_path_the_extractor_would_not_pick(self):
        self.need_git()
        c = copy.deepcopy(self.k1)
        notes = json.loads(c["notes"])
        notes["test_file"] = "src/test/regress/sql/numa.sql"
        c["notes"] = json.dumps(notes, sort_keys=True)
        d = self.verdict.extraction_difference(c)
        self.assertEqual(d["element"], "source.path")
        self.assertIn(json.loads(self.k1["notes"])["test_file"], d["why"])

    def test_a_dropped_last_step_or_block_is_partial(self):
        # each element is still committer text in source order: only the extraction shows
        # the omission
        self.need_git()
        c = copy.deepcopy(self.k1)
        last = len(c["reproducer"]["steps"]) - 1
        del c["reproducer"]["steps"][last]
        c = _drop_step_entry(c, last)
        c["oracle"]["blocks"] = [b for b in c["oracle"]["blocks"] if b["step"] != last]
        cov = self.verdict.provenance_coverage(c)
        self.assertEqual(cov["level"], "partial")
        self.assertEqual(cov["unsourced_elements"][0]["element"], f"steps[{last}]")
        c = copy.deepcopy(self.k1)
        judged = [i for i, b in enumerate(c["oracle"]["blocks"]) if b.get("judged")]
        c["oracle"]["blocks"][judged[0]]["judged"] = False
        cov = self.verdict.provenance_coverage(c)
        self.assertEqual(cov["level"], "partial")
        self.assertEqual(cov["unsourced_elements"][0]["element"],
                         f"oracle.blocks[{judged[0]}]")

    def test_trusted_regress_omission_is_not_steering_exempt(self):
        # the verifier's live HYBRID run of n3_omit (--trusted-regress)
        self.need_git()
        doc = _json(os.path.join(FIX6, "n3_omit.hyb.verdict.json"))
        c = _json(os.path.join(FIX6, "n3_omit.json"))
        m = _measured_from(self.verify, doc)
        self.assertTrue(self.verify.trusted_regress_claim(c, m))
        self.assertFalse(self.verify.steering_exempt(c, m))
        d = self.verdict.make_doc(c, json.dumps(c).encode(), m, self.opts())
        self.assertEqual(d["summary"]["provenance"]["level"], "partial")
        self.assertIn("provenance: partial", d["summary"]["headline"])


# ------------------------------------------------------------------ G2
class SuperuserExemptionNeedsFullProvenance(_Base):
    def _kcrash(self):
        doc = _json(os.path.join(FIX6, "kcrash-957ba9ff1406.verdict.json"))
        return doc, doc["claim"]["document"]

    def test_full_kcrash_keeps_self_evident(self):
        self.need_git()
        doc, c = self._kcrash()
        self.assertEqual(self.verdict.provenance_level(c), "full")
        d = self.verdict.make_doc(c, json.dumps(c).encode(),
                                  _measured_from(self.verify, doc), self.opts())
        self.assertEqual(d["summary"]["evidence_class"], "self_evident")

    def test_partial_trusted_superuser_run_is_a_symptom(self):
        self.need_git()
        doc, c = self._kcrash()
        for p in (_drop_step_entry(c, 1), self._omit_last(c)):
            self.assertEqual(self.verdict.provenance_level(p), "partial")
            m = _measured_from(self.verify, doc)
            self.assertTrue(self.verify.trusted_regress_claim(p, m))
            d = self.verdict.make_doc(p, json.dumps(p).encode(), m, self.opts())
            self.assertEqual(d["summary"]["evidence_class"], "symptom")
            self.assertFalse(d["summary"]["self_evident"])
            reps = [r for e in d["builds"] for r in e["reps"]]      # carried into the reps
            self.assertTrue(reps and all(r["evidence_class"] in ("symptom", "none")
                                         for r in reps))
        full = [r for e in doc["builds"] for r in e["reps"]]        # the Measured unchanged
        self.assertIn("self_evident", {r["evidence_class"] for r in full})

    def _omit_last(self, c):
        p = copy.deepcopy(c)
        last = len(p["reproducer"]["steps"]) - 1
        del p["reproducer"]["steps"][last]
        return _drop_step_entry(p, last)

    def test_partial_trusted_superuser_run_is_uncalibrated(self):
        # a real HYBRID k3asymh2 verdict (partial, --trusted-regress, superuser): the round-5
        # code gave it the K1+K3 calibration because trusted_regress alone lifted P3
        n = 0
        for vj in sorted(glob.glob(os.path.join(FIXH2, "*", "verdict.json")))[:6]:
            doc = _json(vj)
            c = doc["claim"]["document"]
            self.assertNotEqual(self.verdict.provenance_level(c), "full", vj)
            d = self.verdict.make_doc(c, json.dumps(c).encode(),
                                      _measured_from(self.verify, doc), self.opts())
            self.assertEqual(d["summary"]["calibration"], "uncalibrated", vj)
            self.assertIn("superuser", d["summary"]["calibration_note"], vj)
            n += 1
        self.assertEqual(n, 6)

    def test_one_predicate_for_p3_and_p6(self):
        self.need_git()
        doc, c = self._kcrash()
        for claim in (c, _drop_step_entry(c, 1)):
            for trusted in (True, False):
                m = _measured_from(self.verify, doc)
                for rs in m.runs.values():
                    for r in rs:
                        r.trusted_regress = trusted
                want = self.verify.harness_chose_sql(claim, m)
                self.assertEqual(want, trusted and claim is c)
                self.assertEqual(self.verify.steering_exempt(claim, m), want)
                self.assertEqual(self.verify.superuser_exempt(claim, m), want)


if __name__ == "__main__":
    unittest.main()
