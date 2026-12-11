# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r18b (e2-status.md section 33): night 20261119T210338Z passed SMOKE and closed G1 on
K1OracleNegative.test_each_mutant_changes_k1_numbers_on_at_least_5_cases: oracle_ignores_judged
changed K1 numbers on 2 of 35 cases (11 of 35 on night 20261118T185202Z, before round r18).

  KnownWeak  oracle_ignores_judged moved K1 numbers only where a judged: false block differed
             from the expected file because the runner was not faithful to pg_regress; round
             r18 fixed that. It is declared KNOWN_WEAK with the measured count and the cause;
             the selection and MIN_CHANGED are unchanged (P7); never PASS.
  Smoke      the smoke test runs every class of the negatives step: K1OracleNegative, the one
             that closed G1, was left out of it.

The night's record (tests/fixtures/r18b) is the summary k1_oracle printed that night, copied
from its negatives.log, not written by hand. Tests marked "fails before" fail on freeze-e2s."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NEGDIR = os.path.join(ROOT, "calib", "negatives")
for _p in (ROOT, NEGDIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import k1_oracle  # noqa: E402

KIT = os.path.join(ROOT, "hard-run-e2", "kit_e2.py")
_spec = importlib.util.spec_from_file_location("kit_e2_r18b", KIT)
KE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(KE)

NIGHT = os.path.join(ROOT, "tests", "fixtures", "r18b", "k1_oracle-20261119T210338Z.json")
NEGMOD = "tests.test_capability_negatives"


def _night() -> dict:
    with open(NIGHT) as f:
        return json.load(f)


class KnownWeak(unittest.TestCase):

    def test_ignores_judged_is_declared_with_the_nights_count(self):           # fails before
        kw = k1_oracle.KNOWN_WEAK.get("oracle_ignores_judged")
        self.assertIsNotNone(kw)
        s = _night()
        n = len(s["changed_cases"]["oracle_ignores_judged"])
        self.assertEqual(kw["last_measured"], f"{n}/{s['cases']}")
        self.assertEqual(kw["last_measured"], "2/35")
        for stamp in ("20261119T210338Z", "20261118T185202Z"):
            self.assertIn(stamp, kw["source"])
        self.assertIn(s["selection_sha256"][:12], kw["source"])
        for word in ("HIDE_TABLEAM", "5069fef1cfae", "test_regress_compares_only_judged_blocks",
                     "P7"):
            self.assertIn(word, kw["reason"])

    def test_rule_and_selection_unchanged(self):
        self.assertEqual(k1_oracle.MIN_CHANGED, 5)
        self.assertEqual(k1_oracle.ORACLE_MUTANTS, ["oracle_ignores_judged", "oracle_no_rstrip"])
        self.assertEqual(_night()["selection_sha256"][:12], "7a1832fa0e79")
        with open(k1_oracle.SELECTION, "rb") as f:
            import hashlib
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), _night()["selection_sha256"])

    def test_never_pass_whatever_the_count(self):                               # fails before
        for n in (0, 2, 5, 11, 35):
            self.assertEqual(k1_oracle.mutant_status("oracle_ignores_judged", n), "KNOWN_WEAK")

    def test_the_nights_record_passes_the_gate_test_now(self):                 # fails before
        # the night's measured record, statuses recomputed from its counts by the code as it is
        # now, through the very test method that closed G1 (its KNOWN_WEAK branch warns)
        s = _night()
        s["status"] = {m: k1_oracle.mutant_status(m, len(c))
                       for m, c in s["changed_cases"].items()}
        self.assertEqual(s["status"], {"oracle_ignores_judged": "KNOWN_WEAK",
                                       "oracle_no_rstrip": "KNOWN_WEAK"})
        from tests import _kitwarn, test_capability_negatives as tcn
        saved = list(_kitwarn.WARNINGS)
        self.addCleanup(_kitwarn.WARNINGS.__setitem__, slice(None), saved)
        name = "test_each_mutant_changes_k1_numbers_on_at_least_5_cases"
        # called directly: the class is skipped unless PCG_NEGATIVES_K1=1 (it builds and runs)
        t = tcn.K1OracleNegative(name)
        t.s, t.refused = s, ""
        with contextlib.redirect_stderr(io.StringIO()) as err:
            t.setUp()
            getattr(t, name)()
        self.assertIn("KNOWN_WEAK k1 negative oracle_ignores_judged", err.getvalue())
        # and the record as that night judged it still fails it
        t0 = tcn.K1OracleNegative(name)
        t0.s, t0.refused = _night(), ""
        with self.assertRaises(AssertionError) as cm, \
                contextlib.redirect_stderr(io.StringIO()):
            getattr(t0, name)()
        self.assertIn("oracle_ignores_judged", str(cm.exception))


class Smoke(unittest.TestCase):

    def test_every_negatives_class_runs_in_the_smoke_test(self):               # fails before
        self.assertEqual(KE.NEG_SMOKE_SLOW, {})
        ids = KE.neg_smoke_ids(ROOT)
        for c in ("K1OracleNegative", "OracleRulesNegative"):
            self.assertIn(f"{NEGMOD}.{c}", ids)

    def test_the_check_line_names_no_class_left_out(self):                    # fails before
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            _ok, lines = KE.neg_smoke_check(d, ROOT)
        self.assertTrue(lines[0].endswith("left out (slow): none"), lines[0])


if __name__ == "__main__":
    unittest.main()
