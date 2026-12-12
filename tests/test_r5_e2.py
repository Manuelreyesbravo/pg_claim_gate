# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""E2 after the E1.1 round-5 sync (hard/r5/e2): what the merge and the WP10 wiring left open.

- SYNC-F2: E1.1 round 5 (F2) made the steering exemption need full provenance on the check
  path (verify.steering_exempt). The E2 bisect paths took it from bisect.steering_trusted,
  which still read flag AND regress mode: a partial K3-asym claim run with --trusted-regress
  got an uncapped BisectJob. Fixed at the shared rule (bisect._exempt_claim).
- SYNC-F3: every calibration runner refuses absent/partial provenance (D4-K3); e2_run did not.
- WP5/WP8 pick_tree wiring: _ensure_miss builds in builds._tree_for (explicit pool tree or
  pick_tree by grid), e2_run builds in the tree the scheduler chose, verify routes by the grid.
- Pilot support: builds.probe_install (inst-probe/, never inst/), compare_installs,
  calib/e2_campaign.py (two-point writer), calib/e2_pilots.py (window, claims, BLOCKED rule).

Fixtures are real: registered claims under calib/cases and calib/k1e2/cases, the registered
K1e2 selection, two cached installs under ~/lab-pg/report-gate/inst (read only, never run),
and the origin's grid (read-only rev-list, cached in a tmp dir). Nothing builds."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from pg_claim_gate import bisect as bisect_mod
from pg_claim_gate import builds as b

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CALIB = os.path.join(ROOT, "calib")
if CALIB not in sys.path:
    sys.path.insert(0, CALIB)

K3ASYM = os.path.join(CALIB, "cases", "k3asym", "k3asym-call-21c69dc73f9d-72a6dad1c911.json")
K1E2 = os.path.join(CALIB, "k1e2", "cases", "44890442398c.json")
SELECTION = os.path.join(CALIB, "k1e2", "selection.json")
F_ISN = "44890442398cf3a65230d53167e61905d2b0d348"
F_ISN_PARENT = "682c5be25c28192c56e9d5e2a9ca14673a2fcf4b"    # the WP8 pilot's real bug_at
INST = os.path.expanduser("~/lab-pg/report-gate/inst")
REAL_A = os.path.join(INST, "44890442398c-fea428f9")
REAL_B = os.path.join(INST, "682c5be25c28-fea428f9")
ORIGIN = os.environ.get("PCG_PG_ORIGIN", os.path.expanduser("~/Proyectos/postgresql"))


def _load(p):
    with open(p) as f:
        return json.load(f)


class _Grid:
    def __init__(self, shas):
        self.shas = list(shas)
        self.n = len(self.shas)
        self._i = {s: i for i, s in enumerate(self.shas)}

    def idx(self, s):
        return self._i[s]

    def at(self, i):
        return self.shas[i]


_GRID_CACHE = None


def real_grid():
    global _GRID_CACHE
    if _GRID_CACHE is None:
        from pg_claim_gate import grid as gm
        sel = _load(SELECTION)
        d = tempfile.mkdtemp(prefix="pcg-r5e2-grid-")
        try:
            _GRID_CACHE = gm.load_grid(sel["grid"]["root"], sel["grid"]["tip"], cache_dir=d)
        finally:
            shutil.rmtree(d, ignore_errors=True)
    return _GRID_CACHE


def _need_origin(tc):
    if not os.path.isdir(os.path.join(ORIGIN, ".git")) and not os.path.isdir(ORIGIN + "/objects"):
        tc.skipTest(f"no PostgreSQL origin at {ORIGIN}")


# ----------------------------------------------------------------------------- SYNC-F2
class SteeringExemptionNeedsFullProvenance(unittest.TestCase):

    def setUp(self):
        _need_origin(self)
        from pg_claim_gate import verdict, verify
        self.verdict, self.verify = verdict, verify
        self.k3 = _load(K3ASYM)
        self.k1 = _load(K1E2)

    def test_fixtures_are_what_they_say(self):
        self.assertEqual(self.verdict.provenance_level(self.k3), "partial")
        self.assertTrue(self.verify.steering_flags(self.k3))
        self.assertEqual(self.verdict.provenance_level(self.k1), "full")

    def test_partial_regress_claim_is_not_steering_trusted(self):
        self.assertFalse(bisect_mod.steering_trusted(self.k3, True))

    def test_full_regress_claim_stays_trusted_control(self):
        self.assertTrue(bisect_mod.steering_trusted(self.k1, True))
        self.assertFalse(bisect_mod.steering_trusted(self.k1, False))

    def test_campaign_bisect_job_on_partial_claim_is_capped(self):
        import e2_run
        csha = hashlib.sha256(json.dumps(self.k3).encode()).hexdigest()
        from pg_claim_gate import grid as gm
        shas = [f"{i:040x}" for i in range(64)]
        g = gm.Grid(shas[0], shas[-1], shas)
        camp = {"jobs": [{"id": "b", "type": "bisect", "claim_sha256": csha,
                          "direction": "direct", "lo": g.at(0), "hi": g.at(63)}]}
        job = e2_run.build_jobs(camp, {csha: self.k3}, trusted_regress=True, grid=g)[0]
        self.assertFalse(job.trusted_regress)
        self.assertTrue(job.policy["cap"])

    def test_rerun_marks_trusted_bisect_of_partial_claim_inconsistent(self):
        self.assertFalse(bisect_mod._exempt_claim(self.k3))
        self.assertTrue(bisect_mod._exempt_claim(self.k1))


# ----------------------------------------------------------------------------- SYNC-F3
class CampaignRefusesUnsourcedClaims(unittest.TestCase):

    def setUp(self):
        _need_origin(self)
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def _campaign(self, claim_path):
        with open(claim_path, "rb") as f:
            raw = f.read()
        d = os.path.join(self.tmp.name, "camp")
        os.makedirs(d)
        camp = {"schema": "pg_claim_gate/campaign/v1", "name": "t", "jobs": [
            {"id": "tp", "type": "twopoint", "claim": claim_path,
             "claim_sha256": hashlib.sha256(raw).hexdigest(),
             "bug_at": F_ISN_PARENT, "clean_at": F_ISN}]}
        with open(os.path.join(d, "campaign.json"), "w") as f:
            json.dump(camp, f)
        return d

    def test_partial_claim_campaign_refused_without_flag(self):
        import e2_run
        d = self._campaign(K3ASYM)
        ex = mock.Mock()
        ex.build.side_effect = AssertionError("must not build")
        ex.check.side_effect = AssertionError("must not check")
        out = []
        rc = e2_run.run_campaign(d, resume=False, trusted_regress=True, serial=True,
                                 executor=ex, out=out.append, install_signals=False)
        self.assertEqual(rc, 2)
        self.assertTrue(any("refused" in x and "--calib-unsourced-ok" in x for x in out), out)
        self.assertFalse(ex.build.called or ex.check.called)

    def test_flag_is_passed_and_printed_in_resume_command(self):
        import e2_run
        self.assertIn("--calib-unsourced-ok", e2_run.resume_command("/x", True, True))
        self.assertNotIn("--calib-unsourced-ok", e2_run.resume_command("/x", True))
        ex = e2_run.RealExecutor({}, contrib=(), regress_assets=True, timeout_s=1,
                                 trusted_regress=True, calib_unsourced_ok=True)
        self.assertTrue(ex.calib_unsourced_ok)

    def test_full_claim_is_not_refused_control(self):
        import registry
        self.assertEqual(registry.refuse_unsourced([("k1e2", _load(K1E2))], False, "x"), [])


# ----------------------------------------------------------------------------- pick_tree
class _Home(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.g = _Grid([f"{i:040x}" for i in range(200)])
        self.heads = {"rg-master-cassert": self.g.at(10), "rg-master-cassert-b": self.g.at(95)}
        self.built = []

        def fake_build(sha, flavor, flags, rule, digest, key, inst, lane, tree_name, *a, **k):
            self.built.append({"tree": tree_name, "inst": inst, "gc": k.get("gc", True)})
            return mock.Mock(prefix=inst)
        self.p = [mock.patch.dict(os.environ, {"PCG_HOME": self.tmp.name}),
                  mock.patch.object(b, "_tree_head", lambda n: self.heads.get(n)),
                  mock.patch.object(b, "lane_of", return_value="master"),
                  mock.patch.object(b, "_ensure_state", return_value=None),
                  mock.patch.object(b, "_env", return_value={}),
                  mock.patch.object(b, "_ccache_stats", return_value={}),
                  mock.patch.object(b, "resolve", side_effect=lambda r: r),
                  mock.patch.object(b, "flags_for", return_value=(["--prefix=x"], "c23")),
                  mock.patch.object(b, "_build", side_effect=fake_build)]
        for x in self.p:
            x.start()
        os.makedirs(os.path.join(self.tmp.name, "locks"))
        os.makedirs(os.path.join(self.tmp.name, "logs"))

    def tearDown(self):
        for x in reversed(self.p):
            x.stop()
        self.tmp.cleanup()

    def _miss(self, sha, **kw):
        flags = ["--prefix=x"]
        dg = b.flags_digest(flags)
        key = b.install_key(sha, dg)
        return b._ensure_miss(sha, "cassert", flags, "c23", dg, key, b._p("inst", key), [],
                              False, None, 0.0, **kw)


class TreeChoiceWired(_Home):

    def test_gate_open_grid_routes_to_nearest_tree(self):
        with mock.patch.object(b, "TREE_POOL_B_ENABLED", True):
            self._miss(self.g.at(100), grid=self.g)
            self._miss(self.g.at(12), grid=self.g)
        self.assertEqual([x["tree"] for x in self.built],
                         ["rg-master-cassert-b", "rg-master-cassert"])

    def test_gate_closed_grid_gives_the_lane_tree(self):
        self._miss(self.g.at(100), grid=self.g)
        self.assertEqual(self.built[-1]["tree"], "rg-master-cassert")

    def test_explicit_tree_b_refused_while_gate_closed(self):
        with self.assertRaises(ValueError):
            self._miss(self.g.at(100), tree="rg-master-cassert-b")
        self.assertEqual(self.built, [])
        with self.assertRaises(ValueError):
            with mock.patch.object(b, "TREE_POOL_B_ENABLED", True):
                self._miss(self.g.at(100), tree="rg-master-cassert-x")

    def test_acquire_sha_and_ensure_install_route_tree_and_grid(self):
        seen = []

        def fake_miss(*a, **k):
            seen.append(k)
            raise b.BuildError("make", "stop here", "", a[0])
        with mock.patch.object(b, "_miss", side_effect=fake_miss):
            with self.assertRaises(b.BuildError):
                with b.acquire_sha(self.g.at(5), tree="rg-master-cassert", grid=self.g):
                    pass
            with self.assertRaises(b.BuildError):
                b.ensure_install(self.g.at(5), grid=self.g)
        self.assertEqual(seen[0], {"tree": "rg-master-cassert", "grid": self.g})
        self.assertEqual(seen[1], {"grid": self.g})

    def test_probe_install_goes_to_inst_probe_without_gc(self):
        b.probe_install(self.g.at(7), tree="rg-master-cassert-b")     # gate closed: probe ok
        x = self.built[-1]
        self.assertEqual(x["tree"], "rg-master-cassert-b")
        self.assertFalse(x["gc"])
        self.assertTrue(x["inst"].startswith(os.path.join(self.tmp.name, b.PROBE_DIR,
                                                          "rg-master-cassert-b") + os.sep))
        with self.assertRaises(ValueError):
            b.probe_install(self.g.at(7), tree="rg-master-other")

    def test_pool_trees_follow_the_gate(self):
        self.assertEqual(b.pool_trees("master"), ["rg-master-cassert"])
        with mock.patch.object(b, "TREE_POOL_B_ENABLED", True):
            self.assertEqual(b.pool_trees("master"), ["rg-master-cassert", "rg-master-cassert-b"])


class SchedulerTreeReachesTheBuild(unittest.TestCase):

    def _ex(self):
        import e2_run
        return e2_run.RealExecutor({}, contrib=("amcheck",), regress_assets=True, timeout_s=5,
                                   trusted_regress=True)

    def test_executor_builds_in_the_chosen_pool_tree(self):
        from pg_claim_gate import sched
        need = sched.Need(kind="trusted", sha="a" * 40)
        calls = []

        @contextlib.contextmanager
        def fake_acquire(sha, **kw):
            calls.append(kw.get("tree"))
            yield mock.Mock(cached=True)
        with mock.patch.object(b, "TREE_POOL_B_ENABLED", True), \
                mock.patch.object(b, "acquire_sha", side_effect=fake_acquire):
            out = self._ex().build(need, "rg-master-cassert-b")
        self.assertTrue(out.ok, out.error)
        self.assertEqual(calls, ["rg-master-cassert-b"])
        out.handle.__exit__(None, None, None)

    def test_executor_refuses_tree_b_while_gate_closed(self):
        from pg_claim_gate import sched
        need = sched.Need(kind="trusted", sha="a" * 40)
        with mock.patch.object(b, "acquire_sha", side_effect=AssertionError("no build")):
            out = self._ex().build(need, "rg-master-cassert-b")
        self.assertFalse(out.ok)
        self.assertEqual(out.error_class, "build_infra")

    def test_verify_default_acquire_passes_the_grid(self):
        from pg_claim_gate import verify
        g = _Grid(["a" * 40])
        seen = []
        with mock.patch.object(b, "acquire_sha", side_effect=lambda sha, **kw: seen.append(kw)):
            verify._default_acquire(_load(K1E2), verify.Options(grid=g))("a" * 40, "cassert")
            verify._default_acquire(_load(K1E2), verify.Options())("a" * 40, "cassert")
        self.assertIs(seen[0].get("grid"), g)
        self.assertNotIn("grid", seen[1])


class InstallCompare(unittest.TestCase):
    """Two real cached installs, read only (hashing their bin/ and lib/)."""

    def setUp(self):
        for d in (REAL_A, REAL_B):
            if not os.path.isfile(os.path.join(d, b._JSON)):
                self.skipTest(f"cached install {d} not present")

    def test_install_digest_unchanged_by_the_rows_refactor(self):
        for d in (REAL_A, REAL_B):
            self.assertEqual(b.install_digest(d), _load(os.path.join(d, b._JSON))["install_digest"])

    def test_compare_same_and_different(self):
        self.assertEqual(b.compare_installs(REAL_A, REAL_A)["status"], "SAME")
        r = b.compare_installs(REAL_A, REAL_B)
        self.assertEqual(r["status"], "DIFFERENT")
        self.assertGreater(r["counts"]["changed"], 0)
        # F (contrib/isn) against F^: only the module the commit changed differs
        self.assertEqual(r["changed"], ["lib/postgresql/isn.so"])


# ----------------------------------------------------------------------------- writer
class TwoPointCampaignWriter(unittest.TestCase):

    def setUp(self):
        _need_origin(self)
        import e2_campaign
        self.w = e2_campaign
        with open(SELECTION, "rb") as f:
            self.raw = f.read()
        self.sel = json.loads(self.raw)
        self.ssha = hashlib.sha256(self.raw).hexdigest()
        self.cases = os.path.join(CALIB, "k1e2", "cases")

    def test_k1e2_56_128_is_72_jobs_on_the_registered_grid(self):
        c = self.w.twopoint_campaign(self.sel, self.ssha, self.cases, (56, 128), real_grid(),
                                     name="t")
        self.assertEqual(len(c["jobs"]), 72)
        self.assertEqual(c["grid"]["sha256"], self.sel["grid"]["sha256"])
        g = real_grid()
        for j in c["jobs"]:
            self.assertEqual(j["bug_at"], g.at(g.idx(j["clean_at"]) - 1))
            with open(j["claim"], "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), j["claim_sha256"])

    def test_bug_at_is_the_real_first_parent(self):
        c = self.w.twopoint_campaign(self.sel, self.ssha, self.cases, (0, 56), real_grid(),
                                     name="t")
        j = [x for x in c["jobs"] if x["clean_at"] == F_ISN][0]
        self.assertEqual(j["bug_at"], F_ISN_PARENT)

    def test_refusals(self):
        g = real_grid()
        with self.assertRaises(ValueError):
            self.w.twopoint_campaign(self.sel, "0" * 64, self.cases, (56, 58), g, name="t")
        with self.assertRaises(ValueError):
            self.w.twopoint_campaign(self.sel, self.ssha, self.cases, (120, 200), g, name="t")
        bad = json.loads(self.raw)
        bad["grid"]["sha256"] = "f" * 64
        with self.assertRaises(ValueError):
            self.w.twopoint_campaign(bad, self.ssha, self.cases, (56, 58), g, name="t")

    def test_cli_never_rewrites_a_campaign(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "campaign.json"), "w").close()
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = self.w.main(["twopoint", "--selection", SELECTION, "--range", "56:58",
                                  "--out", d])
            self.assertEqual(rc, 2)
            self.assertIn("never rewritten", err.getvalue())


# ----------------------------------------------------------------------------- pilots
class Pilots(unittest.TestCase):

    def setUp(self):
        _need_origin(self)
        import e2_pilots
        self.P = e2_pilots
        self.sel = _load(SELECTION)

    def test_inverse_window_is_the_registered_d5_block(self):
        w = self.P.inverse_window(self.sel, F_ISN, real_grid())
        self.assertEqual((w["lo"], w["hi"], w["width"]), (5120, 6144, 1024))
        self.assertLessEqual(w["lo"], w["t"] - 1)
        self.assertGreaterEqual(w["hi"], w["t"])

    def test_stripped_claim_validates_and_has_no_fixed_by(self):
        from pg_claim_gate import verify
        c = self.P.strip_fixed_by(_load(K1E2))
        self.assertNotIn("fixed_by", c["claimed"])
        self.assertEqual(verify.validate_claim(c), [])
        self.assertIn("fixed_by", _load(K1E2)["claimed"])      # the registered file untouched

    def test_isolation_pilot_runs_the_check_at_n10(self):
        # round r6/e2: WP3 M2 exists, so the pilot is no longer BLOCKED (it was in r5/e2):
        # it starts one check at N=10 with --trusted-regress, and its claim carries F's
        # expected files
        from pg_claim_gate import verify
        c = self.P.isolation_claim(self.sel)
        self.assertEqual(verify.validate_claim(c), [])
        self.assertTrue(c["oracle"]["expected_files"])
        ok, why = self.P.runner_accepts_isolation(c)
        self.assertTrue(ok, why)
        seen = []

        def fake(argv, timeout):
            seen.append(argv)
            return mock.Mock(returncode=0)
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(self.P, "_run_cli", side_effect=fake), \
                contextlib.redirect_stdout(io.StringIO()):
            rc = self.P.main(["isolation", "--out", d, "--trusted-regress"])
            rec = _load(os.path.join(d, "pilot.json"))
        self.assertEqual(rc, self.P.RC_OK)
        self.assertEqual(rec["status"], "RAN")
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][1], "check")
        self.assertIn("--trusted-regress", seen[0])
        self.assertEqual(seen[0][seen[0].index("--reps") + 1], "10")

    def test_pilots_start_the_launcher_itself(self):
        """bin/pg_claim_gate is a /bin/sh launcher: python3 must never be asked to read it."""
        with open(self.P.GATE, "rb") as f:
            self.assertTrue(f.read(64).startswith(b"#!/bin/sh"))
        seen = []

        def fake(argv, timeout):
            seen.append(argv)
            return mock.Mock(returncode=0)
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(self.P, "_run_cli", side_effect=fake), \
                mock.patch("pg_claim_gate.grid.load_grid", return_value=real_grid()), \
                contextlib.redirect_stdout(io.StringIO()):
            rc = self.P.main(["inverse-bisect", "--out", d, "--trusted-regress"])
        self.assertEqual(rc, self.P.RC_OK)
        self.assertEqual(seen[0][0], self.P.GATE)
        self.assertEqual(seen[0][1:4], ["bisect", os.path.join(d, "claim.json"), "--direction"])

    def test_candidates_are_cached_master_installs_in_rank_order(self):
        c = self.P.candidates(self.sel, 3)
        ranks = {r["sha"]: r["rank"] for r in self.sel["core_contrib"]}
        self.assertEqual([ranks[s] for s in c], sorted(ranks[s] for s in c))
        for s in c:
            self.assertIsNotNone(self.P.cached_master_ref(s))


if __name__ == "__main__":
    unittest.main()
