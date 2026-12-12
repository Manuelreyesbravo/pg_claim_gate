# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r29h: the calibration labels say what E2 measured.

Before this round every verdict whose oracle is crash said "known-positive set kcrash (47 cases)
is registered, NOT RUN" although night H (20261208T010844Z) ran it on E2 code, and
output/regress/correct carried "measured on the E1 rule; recalibration pending" although R1
(night A) measured K1 again on E2 code and K1e2 set B's two-point (night I) measured the same
rule out of sample. The rule itself (a set calibrates an oracle key only with known positives
of that key behind it) is unchanged; only the labels catch up with the runs."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from pg_claim_gate import oracles, verify  # noqa: E402


def _sha(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _keys_of(d: str) -> dict:
    out = {}
    for fn in sorted(os.listdir(d)):
        if fn.endswith(".json"):
            with open(os.path.join(d, fn)) as f:
                doc = json.load(f)
            cl = doc.get("claim", doc)
            k = oracles.calibration_key(cl)
            out[k] = out.get(k, 0) + 1
    return out


class Labels(unittest.TestCase):
    def test_calibrated_keys(self):
        self.assertEqual({k: v for k, v in oracles.CALIBRATION.items() if v},
                         {"output/regress/correct": "K1+K3", "crash": "kcrash+K3"})

    def test_every_named_set_says_what_it_covers(self):
        for name in {v for v in oracles.CALIBRATION.values() if v}:
            self.assertTrue(oracles.CALIBRATION_SCOPE.get(name), name)

    def test_no_label_is_stale(self):
        self.assertEqual(oracles.CALIBRATION_STALE, frozenset())
        for orc in ({"kind": "output", "compare": "regress", "match": "correct"},
                    {"kind": "crash"}):
            lab = oracles.calibration_label({"oracle": orc})
            self.assertNotIn("recalibration pending", lab)
            self.assertNotIn("NOT RUN", lab)
            self.assertEqual(oracles.calibration_note({"oracle": orc}), "")

    def test_k1_label_names_the_out_of_sample_set(self):
        lab = verify.calibration_for(
            {"oracle": {"kind": "output", "compare": "regress", "match": "correct"}})
        self.assertTrue(lab.startswith("K1+K3 ("), lab)
        self.assertIn("in-sample; rerun on E2 code", lab)
        self.assertIn("out of sample on K1e2 set B", lab)

    def test_crash_label(self):
        lab = verify.calibration_for({"oracle": {"kind": "crash"}})
        self.assertTrue(lab.startswith("kcrash+K3 ("), lab)
        self.assertIn("crash or assert", lab)

    def test_kcrash_scope_says_how_it_ran(self):
        lab = verify.calibration_for({"oracle": {"kind": "crash"}})
        self.assertIn("--trusted-regress", lab)
        self.assertIn("partly in-sample", lab)
        k1 = {f for f in os.listdir(os.path.join(ROOT, "calib", "cases", "k1"))
              if f.endswith(".json")}
        kc = {f for f in os.listdir(os.path.join(ROOT, "calib", "cases", "kcrash"))
              if f.endswith(".json")}
        self.assertTrue(k1 & kc)

    def test_others_stay_uncalibrated_with_their_reason(self):
        for orc in ({"kind": "error_present"}, {"kind": "error_absent"},
                    {"kind": "output", "compare": "exact"},
                    {"kind": "output", "compare": "regress"}):
            self.assertEqual(oracles.calibration_label({"oracle": orc}), "uncalibrated", orc)
            self.assertTrue(oracles.calibration_note({"oracle": orc}), orc)


class SetsBehindTheLabels(unittest.TestCase):
    """A label may name a set only when known positives of that key are there and ran."""

    def test_known_positives_of_each_key(self):
        self.assertEqual(oracles.case_counts("kcrash"), {"crash": 47})
        self.assertEqual(oracles.case_counts("k1"), {"output/regress/correct": 56})
        self.assertEqual(_keys_of(os.path.join(ROOT, "calib", "k1e2b", "cases")),
                         {"output/regress/correct": 141})
        self.assertTrue((oracles.case_counts("k3") or {}).get("crash"))

    def test_kcrash_ran_on_a_night_with_its_registered_selection(self):
        d = os.path.join(ROOT, "calib", "kcrash")
        sel = _sha(os.path.join(d, "selection.json"))
        with open(os.path.join(d, "registrations.log")) as f:
            reg = [ln.split("\t") for ln in f if ln.strip() and not ln.startswith("#")]
        self.assertEqual(reg[-1][1], sel)
        with open(os.path.join(d, "runs-started.log")) as f:
            runs = [ln.rstrip("\n").split("\t") for ln in f if ln.strip()]
        night = [r for r in runs if "/e2-nights/" in r[2] and r[2].endswith("/runs/r1/kcrash")]
        self.assertTrue(night)
        self.assertEqual(night[-1][1], sel)

    def test_set_b_is_registered(self):
        d = os.path.join(ROOT, "calib", "k1e2b")
        with open(os.path.join(d, "registrations.log")) as f:
            reg = [ln.split("\t") for ln in f if ln.strip() and not ln.startswith("#")]
        # the log registers selection.json and registration.json (one line each)
        self.assertIn(_sha(os.path.join(d, "selection.json")), [r[1] for r in reg])
        self.assertIn(_sha(os.path.join(d, "registration.json")), [r[1] for r in reg])


if __name__ == "__main__":
    unittest.main()
