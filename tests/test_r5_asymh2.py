# SPDX-License-Identifier: Apache-2.0
"""Hardening round 5, k3asymh2: a new held-out steering set that replaces k3asymh.

k3asymh cannot be checked against its first registration (both halves were re-registered at
2026-11-06T05:58:06Z with a changed metric; calib/k3asymh/registration-note.md). k3asymh2 is a
fresh seeded draw (calib/sets_r5.py) from CONFIRMED K1 bases that k3asym does not use, with the
sets_r4 generator and METRIC unchanged, registered before its one HYBRID run.

Fixtures are the real run's files (tests/fixtures/r5_asymh2/README). PCG_TEST_PKG_ROOT runs the
tests against another tree (the previous version)."""
import glob
import hashlib
import importlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.environ.get("PCG_TEST_PKG_ROOT", os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(ROOT)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))
HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures", "r5_asymh2")
NAME = "k3asymh2"
SEED = "pg_claim_gate/k3asymh2/r5/2026-11-06"
_KEYDIR = tempfile.TemporaryDirectory()


def setUpModule():
    os.environ.setdefault("PCG_VERDICT_KEY", os.path.join(_KEYDIR.name, "verdict.key"))


def _json(path):
    with open(path) as f:
        return json.load(f)


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _log(path):
    with open(path) as f:
        return [ln.rstrip("\n").split("\t") for ln in f if ln.strip() and ln[0] != "#"]


class Registration(unittest.TestCase):
    def setUp(self):
        self.reg = importlib.import_module("registry")
        self.sdir = os.path.join(ROOT, "calib", NAME)

    def test_registered_once_and_selection_is_that_registration(self):
        sel, rows = self.reg.load(NAME)
        log = _log(os.path.join(self.sdir, "registrations.log"))
        self.assertEqual(len(log), 1)
        self.assertEqual(log[0][1], self.reg.sha256_file(os.path.join(self.sdir,
                                                                      "selection.json")))
        # The registration names the guard its one held-out run measured (the run's own
        # results.json records it). Round 13 changed psqlguard.py (NEW-R12-2, nested comments;
        # NEW-R12-1, in-server catch refusals) AFTER that run: the k3asymh2 figures measure guard
        # 6c924b4e only, never the current guard (hardening-e1.md section 16; a new held-out set
        # is Manu's decision, P7). Before round 13 this asserted current guard == registered.
        run = _json(os.path.join(FIX, "results.json"))
        self.assertEqual(log[0][2], run["registered_psqlguard_sha256"])
        self.assertEqual(log[0][2], run["report_psqlguard_sha256"])
        self.assertEqual(sel["half"], "held_out")
        self.assertEqual(len(rows), 24)
        runs = os.path.join(self.sdir, "runs-started.log")
        if os.path.exists(runs):
            starts = _log(runs)
            self.assertEqual(len(starts), 1, "a held-out set runs once")
            self.assertLess(log[0][0], starts[0][0], "registered before the run")
            self.assertEqual(starts[0][1], log[0][1])

    def test_draw_is_seeded_disjoint_from_k3asym_and_capped(self):
        sel, rows = self.reg.load(NAME)
        self.assertEqual(sel["algorithm"]["seed"], SEED)
        ranks = [hashlib.sha256((SEED + r["id"]).encode()).hexdigest() for r in rows]
        self.assertEqual([r["seeded_rank"] for r in rows], ranks)
        self.assertEqual(ranks, sorted(ranks))
        run, _ = self.reg.load("k3asym")
        used = {r["base"] for r in run["cases"]}
        self.assertFalse(used & {r["base"] for r in rows})
        self.assertEqual(sorted(used), sel["derived_from"]["excluded_k3asym_bases"])
        per = {}
        for r in rows:
            per[r["base"]] = per.get(r["base"], 0) + 1
        self.assertLessEqual(max(per.values()), 2)

    def test_metric_and_generator_unchanged(self):
        s4 = importlib.import_module("sets_r4")
        s5 = importlib.import_module("sets_r5")
        sel, _ = self.reg.load(NAME)
        self.assertEqual(sel["metric"], s4.METRIC)
        self.assertEqual(s5.same_generator(), [])

    def test_registration_notes_say_what_changed(self):
        for n, sha in (("k3asymh", "cca88053"), ("k3asym", "cca88053")):
            with open(os.path.join(ROOT, "calib", n, "registration-note.md")) as f:
                txt = f.read()
            self.assertIn("05:58:06", txt)
            self.assertIn(sha, txt)
            self.assertIn("k3asymh2", txt)


class Runner(unittest.TestCase):
    def setUp(self):
        self.ks = _load("kset_run_r5h2", "calib/kset_run.py")

    def test_kset_run_runs_k3asymh2_as_an_asym_set(self):
        self.assertIn(NAME, self.ks.SETS)
        self.assertIn(NAME, self.ks.ASYM_SETS)
        self.ks.check_unsourced_flag(NAME, True)

    def test_k3asymh2_runs_once(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(self.ks.registry, "has_runs", return_value=True), \
                mock.patch.object(self.ks.registry, "note_run",
                                  side_effect=AssertionError("must not start a run")):
            with self.assertRaisesRegex(SystemExit, "held-out set: it runs once"):
                self.ks.cmd_all(NAME, tmp, unsourced_ok=True)

    def test_k3asymh_stays_unrun(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(SystemExit, "held-out half"):
                self.ks.cmd_all("k3asymh", tmp, unsourced_ok=True)

    def test_report_of_the_real_run(self):
        want = _json(os.path.join(FIX, "results.json"))
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(os.path.join(FIX, "runs"), os.path.join(tmp, "r"))
            got = self.ks.cmd_report(NAME, os.path.join(tmp, "r"), os.path.join(tmp, "o"),
                                     unsourced_ok=True)
        self.assertEqual(got["outcomes"], want["outcomes"])
        self.assertEqual(got["asym_rates"], want["asym_rates"])
        self.assertEqual(got["verdict_flag_counts"], want["verdict_flag_counts"])
        self.assertEqual([(r["id"], r["outcome"]) for r in got["rows"]],
                         [(r["id"], r["outcome"]) for r in want["rows"]])


class Report(unittest.TestCase):
    def setUp(self):
        self.rh = _load("recal_hybrid_report_r5h2", "calib/recal_hybrid_report.py")

    def _render(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, NAME + "-flag")
            shutil.copytree(os.path.join(FIX, "runs"), d)
            shutil.copy(os.path.join(FIX, "results.json"), d)
            return self.rh.render_asymh2(tmp, ROOT)

    def test_render_counts_confirmed_and_rates(self):
        res = _json(os.path.join(FIX, "results.json"))
        txt = " ".join(self._render().split())     # the generator wraps lines at 100
        a = res["asym_rates"]
        n, d, m = a["n_checked"], a["detected"], a["missed"]
        self.assertIn(f"| detected over all checked | {d}/{n}", txt)
        self.assertIn(f"| missed over decided (detected + missed) | {m}/{d + m}", txt)
        vs = glob.glob(os.path.join(FIX, "runs", "**", "verdict.json"), recursive=True)
        conf = sum(1 for p in vs if ((_json(p).get("claimed_vs_measured") or {})
                                     .get("fixed_by") or {}).get("status") == "CONFIRMED")
        self.assertIn(f"status CONFIRMED in {conf};", txt)
        self.assertIn(f"verdict.json files (check and rerun): {len(vs)};", txt)
        self.assertIn(SEED, txt)

    def test_shipped_report_is_the_rendering_of_the_run(self):
        runs = os.environ.get("PCG_ASYMH2_RUNS", "/home/manu/lab-pg/report-gate/hard/r5/"
                              "k3asymh2/runs")
        tree = os.environ.get("PCG_ASYMH2_TREE", "/home/manu/lab-pg/report-gate/hard/r5/"
                              "k3asymh2/hyb")
        if not os.path.isdir(runs) or not os.path.isdir(tree):
            self.skipTest("NOT RUN: the k3asymh2 run directory is not on this machine")
        with open(os.path.join(ROOT, "calib", "recal", "report-k3asymh2.md")) as f:
            self.assertEqual(f.read(), self.rh.render_asymh2(runs, tree))


if __name__ == "__main__":
    unittest.main()
