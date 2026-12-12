# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r30b: the direct bisect names no culprit at a feature boundary (bisect/v2).

B1: a direct transition whose last old observation is FA (the claim cannot run at X^) is
PRESENT_SINCE (reason feature_boundary), not FOUND. A strict transition is still FOUND; the
inverse direction is unchanged; the steering cap still wins (FLIPS_AT).
B2: a bisect/v1 document (E1/E2) replays under the v1 rule, so its recorded FOUND with
boundary "feature" stays replay-consistent; the same steps under v2 are PRESENT_SINCE, and a
document whose schema and status disagree is not consistent.
B3: the check verdict carries present_since, never first_bad_commit, for PRESENT_SINCE."""
from __future__ import annotations

import copy
import unittest

from pg_claim_gate import bisect
from pg_claim_gate import verify
from tests.test_bisect import go, monotone


def _feature():
    return go("direct", 0, 1024, monotone("direct", 700, fa_below=700))[0]


class B1Engine(unittest.TestCase):

    def test_feature_boundary_is_present_since(self):
        res = _feature()
        self.assertEqual((res["status"], res["reason"], res["boundary"]),
                         ("PRESENT_SINCE", "feature_boundary", "feature"))
        self.assertEqual(res["first"]["idx"], 700)
        self.assertEqual(res["schema"], bisect.BISECT_SCHEMA)
        self.assertIn("possibly older", res["why"])

    def test_strict_transition_is_still_found(self):
        res, _ = go("direct", 0, 1024, monotone("direct", 700, fa_below=300))
        self.assertEqual((res["status"], res["boundary"]), ("FOUND", "strict"))

    def test_inverse_unchanged(self):
        res, _ = go("inverse", 0, 1024, monotone("inverse", 700, extra={512: "FA"}))
        self.assertEqual(res["status"], "FOUND")

    def test_steering_cap_still_wins(self):
        res, _ = go("direct", 0, 1024, monotone("direct", 700, fa_below=700),
                    steering=["reads version()"])
        self.assertEqual((res["status"], res["steering_risk"]), ("FLIPS_AT", True))

    def test_v1_rule_on_request(self):
        res, _ = go("direct", 0, 1024, monotone("direct", 700, fa_below=700),
                    present_since=False)
        self.assertEqual((res["status"], res["schema"]), ("FOUND", bisect.BISECT_SCHEMA_V1))


class B2Replay(unittest.TestCase):

    def test_v2_document_replays(self):
        self.assertTrue(bisect.replay_consistent(_feature()))

    def test_v1_document_replays_under_v1(self):
        v1, _ = go("direct", 0, 1024, monotone("direct", 700, fa_below=700),
                   present_since=False)
        self.assertTrue(bisect.replay_consistent(v1))

    def test_schema_and_status_must_agree(self):
        v1, _ = go("direct", 0, 1024, monotone("direct", 700, fa_below=700),
                   present_since=False)
        forged = copy.deepcopy(v1)
        forged["schema"] = bisect.BISECT_SCHEMA          # v1 FOUND relabelled as v2
        self.assertFalse(bisect.replay_consistent(forged))
        other = copy.deepcopy(_feature())
        other["schema"] = bisect.BISECT_SCHEMA_V1        # v2 PRESENT_SINCE relabelled as v1
        self.assertFalse(bisect.replay_consistent(other))

    def test_unknown_schema_is_not_consistent(self):
        res = copy.deepcopy(_feature())
        res["schema"] = "pg_claim_gate/bisect/v9"
        self.assertFalse(bisect.replay_consistent(res))


class B3Verdict(unittest.TestCase):

    def test_present_since_is_not_a_first_bad_commit(self):
        res = _feature()
        out = verify._bisect_obj(res, "blame")
        self.assertIsNone(out["first_bad_commit"])
        self.assertEqual(out["present_since"], res["first"]["sha"])
        self.assertNotIn("flips_at", out)

    def test_found_keeps_first_bad_commit(self):
        res, _ = go("direct", 0, 1024, monotone("direct", 700, fa_below=300))
        out = verify._bisect_obj(res, "blame")
        self.assertEqual(out["first_bad_commit"], res["first"]["sha"])
        self.assertNotIn("present_since", out)
