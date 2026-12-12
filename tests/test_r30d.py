# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r30d: an opt-in lower bound further back for the direct bisect (lo_back).

D1: with lo_back=0 (the default) a reproducing old bound is BOUNDS_INVALID exactly as before.
With lo_back=N the reproducing old bound becomes the new side and the old bound gallops back
(the step doubles, never past index 0); the bisect then names the flip, or PRESENT_SINCE when
the claim cannot run below it. Out of moves it is BOUNDS_INVALID (reason lo_back). A new side
that does not reproduce is untouched (BOUNDS_INVALID hi).
D2: a lo_back result replays; a document whose lo_back is altered does not; lo_back is refused
for the inverse direction and out of range.
D3: the option reaches the engine from the bisect CLI and from a calibration campaign job."""
from __future__ import annotations

import contextlib
import copy
import io
import unittest
from unittest import mock

from pg_claim_gate import bisect
from pg_claim_gate import cli
from tests.test_bisect import G, Observer, monotone


def run(lo, hi, kind, **spec_kw):
    job = bisect.BisectJob(bisect.BisectSpec("direct", lo, hi, **spec_kw), G)
    return bisect.run_job(job, Observer(kind))


class D1Engine(unittest.TestCase):

    def test_default_is_unchanged(self):
        res = run(500, 600, monotone("direct", 100))
        self.assertEqual((res["status"], res["reason"]), ("BOUNDS_INVALID", "lo"))
        self.assertNotIn("lo_back", res)          # a default result is the E2 one, key for key

    def test_gallop_finds_the_flip(self):
        res = run(500, 600, monotone("direct", 100), lo_back=4, cap=24)
        self.assertEqual(res["status"], "FOUND")
        self.assertEqual(res["first"]["idx"], 100)
        backs = [(m["from_idx"], m["to_idx"]) for m in res["window"]["moves"]
                 if m["side"] == "lo_back"]
        self.assertEqual(backs, [(500, 400), (400, 200), (200, 0)])
        self.assertNotIn(600, [s["idx"] for s in res["steps"]])   # old hi: never needed
        self.assertLessEqual(res["steps_used"], 24)

    def test_gallop_at_a_feature_boundary_is_present_since(self):
        res = run(500, 600, monotone("direct", 100, fa_below=100), lo_back=4, cap=24)
        self.assertEqual((res["status"], res["first"]["idx"]), ("PRESENT_SINCE", 100))

    def test_out_of_moves_is_bounds_invalid(self):
        res = run(500, 600, monotone("direct", 100), lo_back=1, cap=24)
        self.assertEqual((res["status"], res["reason"]), ("BOUNDS_INVALID", "lo_back"))
        self.assertEqual(res["at"]["idx"], 400)

    def test_grid_start_is_bounds_invalid(self):
        res = run(0, 100, monotone("direct", 0), lo_back=4, cap=24)
        self.assertEqual((res["status"], res["reason"]), ("BOUNDS_INVALID", "lo_back"))
        self.assertIn("first index", res["why"])

    def test_new_side_not_reproducing_is_untouched(self):
        res = run(500, 600, lambda i: "NR", lo_back=4, cap=24)
        self.assertEqual((res["status"], res["reason"]), ("BOUNDS_INVALID", "hi"))
        self.assertFalse([m for m in res["window"]["moves"] if m["side"] == "lo_back"])

    def test_step_never_exceeds_max_window(self):
        res = run(5000, 5010, monotone("direct", 10), lo_back=16, cap=40, max_window=64)
        widths = [m["from_idx"] - m["to_idx"] for m in res["window"]["moves"]]
        self.assertTrue(widths and max(widths) <= 64)


class D2Replay(unittest.TestCase):

    def test_lo_back_result_replays(self):
        self.assertTrue(bisect.replay_consistent(
            run(500, 600, monotone("direct", 100), lo_back=4, cap=24)))

    def test_altered_lo_back_does_not_replay(self):
        res = copy.deepcopy(run(500, 600, monotone("direct", 100), lo_back=4, cap=24))
        res["lo_back"] = 0
        self.assertFalse(bisect.replay_consistent(res))

    def test_refused_for_inverse_and_out_of_range(self):
        with self.assertRaises(ValueError):
            bisect.BisectSpec("inverse", 0, 10, lo_back=1)
        with self.assertRaises(ValueError):
            bisect.BisectSpec("direct", 0, 10, lo_back=17)


class D3Wiring(unittest.TestCase):

    def test_cli_flag(self):
        seen = {}

        def fake(claim, opts, **kw):
            seen["lo_back"] = opts.bisect_lo_back
            raise ValueError("stop here")
        with mock.patch.object(cli.verdict, "bisect_doc", fake), \
                contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(["bisect", "c.json", "--direction", "direct", "--good", "x",
                           "--bad", "y", "--lo-back", "3", "--quiet"])
            self.assertEqual(rc, 2)
            self.assertEqual(seen["lo_back"], 3)
            with self.assertRaises(SystemExit):
                cli.main(["bisect", "c.json", "--direction", "inverse", "--good", "x",
                          "--bad", "y", "--lo-back", "3"])

    def test_campaign_job_passes_lo_back(self):
        from calib import e2_run
        camp = {"bisect_schema": bisect.BISECT_SCHEMA,
                "jobs": [{"id": "j", "type": "bisect", "direction": "direct",
                          "claim_sha256": "c", "lo": G.at(500), "hi": G.at(600),
                          "cap": 24, "lo_back": 4}]}
        jobs = e2_run.build_jobs(camp, {"c": {}}, trusted_regress=False, grid=G)
        self.assertEqual((jobs[0].spec.lo_back, jobs[0].spec.cap), (4, 24))


class D4PartCDriver(unittest.TestCase):

    def test_widen_sets_v2_cap_and_lo_back_only(self):
        from calib import e3_wide
        camp = {"name": "x", "jobs": [{"id": "a", "cap": 16, "lo": "l", "hi": "h"}]}
        out = e3_wide.widen(camp)
        self.assertEqual(out["bisect_schema"], bisect.BISECT_SCHEMA)
        self.assertEqual(out["jobs"][0], {"id": "a", "cap": 24, "lo_back": 4, "lo": "l",
                                          "hi": "h"})
        self.assertEqual(camp["jobs"][0]["cap"], 16)               # the input is not changed
        with self.assertRaises(ValueError):
            e3_wide.widen(camp, cap=16, lo_back=4)                 # cap too small for the moves

    def test_cases_are_the_sealed_bounds_invalid(self):
        import json
        from calib import e3_wide
        with open(e3_wide.E2_REPORT) as f:
            cases = e3_wide.bounds_invalid_cases(json.load(f))
        self.assertEqual(len(cases), 14)
        self.assertEqual(sorted(r for _, r in cases).count("hi"), 3)

    def test_found_is_never_exact(self):
        from calib import e3_wide
        self.assertEqual(e3_wide.label("FOUND", "SAME"), "FLIPS_VERIFIED")
        self.assertEqual(e3_wide.label("FOUND", "NOT RUN"), "FOUND_FINAL_PAIR_NOT RUN")
        self.assertEqual(e3_wide.label("BOUNDS_INVALID", ""), "BOUNDS_INVALID")
