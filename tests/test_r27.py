# Licensed under the Apache License, Version 2.0. Author: Manuel Reyes Bravo
"""Round r27 (decision 1): a cross_version claim that pins its expected outputs to commit shas
(oracle.expect_by_branch) is decided on the builds labelled with exactly those shas. Checked on
the registered k2v2 claims (calib/k2v2/claims, captured from the real set), not invented ones."""
import copy
import glob
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from pg_claim_gate import oracles, verify  # noqa: E402
from pg_claim_gate.run import RunResult, StepResult  # noqa: E402

CLAIMS = sorted(glob.glob(os.path.join(os.path.dirname(HERE), "calib", "k2v2", "claims",
                                       "*.json")))


def claim(name="k2v2-json110-float8-scalar"):
    with open(os.path.join(os.path.dirname(HERE), "calib", "k2v2", "claims",
                           name + ".json")) as f:
        return json.load(f)


def runs(text):
    """Three ok runs whose oracle step (13 in the k2v2 claims) printed text."""
    steps = [StepResult(i, "q", text if i == 13 else "", [], False) for i in range(14)]
    return [RunResult("ok", "", steps=steps)] * 3


def measured(labels_runs):
    m = verify.Measured()
    m.builds, m.runs = [], {}
    for i, (labels, rr) in enumerate(labels_runs):
        sha = f"{i:040x}"
        m.builds.append({"labels": labels, "sha": sha, "install": object(), "reps": []})
        m.runs[sha] = rr
    return m


class PinnedCommits(unittest.TestCase):
    def test_every_registered_k2v2_claim_pins_one_commit(self):
        self.assertEqual(len(CLAIMS), 30)
        for p in CLAIMS:
            with open(p) as f:
                c = json.load(f)
            self.assertEqual(verify.pinned_commits(c),
                             {"724edf9bde9d356724ad384a2e196edc3c9f80f7"}, p)

    def test_only_cross_version_expect_keys_pin(self):
        c = claim()
        d = copy.deepcopy(c)
        d["oracle"] = {"kind": "differential"}
        self.assertEqual(verify.pinned_commits(d), set())   # affected_branches alone: no
        e = copy.deepcopy(c)
        e["oracle"]["expect_by_branch"] = {"REL_18_STABLE": "output:x", "blame": "output:y"}
        self.assertEqual(verify.pinned_commits(e), set())

    def test_scope_label(self):
        pin = {"724edf9bde9d356724ad384a2e196edc3c9f80f7"}
        for lab in ("master", "REL_18_STABLE", "724edf9bde9d356724ad384a2e196edc3c9f80f7"):
            self.assertTrue(verify.is_scope_label(lab, pin), lab)
        for lab in ("blame", "blame^", "bisect:1", "patch:x@master", "0" * 40):
            self.assertFalse(verify.is_scope_label(lab, pin), lab)


class CrossVersionOnPinnedCommit(unittest.TestCase):
    SHA = "724edf9bde9d356724ad384a2e196edc3c9f80f7"

    def test_fails_before_now_decides(self):
        # night E2: every k2v2 cell was INCONCLUSIVE(not_run); the pinned build now decides
        c = claim()
        m = measured([([self.SHA], runs("some output"))])
        cv = verify.apply_cross_version(c, m)
        pb = cv["per_branch"][self.SHA]
        sig = oracles._build_signature(c, m.runs[m.builds[0]["sha"]])
        self.assertEqual(pb["observed"], sig)
        self.assertIsNotNone(pb["match"])
        self.assertEqual(pb["match"], sig == pb["expected"])
        self.assertIn(m.builds[0]["verdict"], ("REPRODUCED", "NOT_REPRODUCED"))
        self.assertNotEqual(cv["reason"], "not_run")

    def test_matching_signature_reproduces(self):
        c = claim()
        m = measured([([self.SHA], runs("some output"))])
        sig = oracles._build_signature(c, m.runs[m.builds[0]["sha"]])
        c["oracle"]["expect_by_branch"] = {self.SHA: sig}
        verify.apply_cross_version(c, m)
        self.assertEqual(m.builds[0]["verdict"], "REPRODUCED")

    def test_unpinned_sha_still_not_run(self):
        c = claim()
        other = "1" * 40
        m = measured([([other], runs("some output"))])
        cv = verify.apply_cross_version(c, m)
        self.assertEqual(cv["reason"], "not_run")
        self.assertEqual(m.builds[0]["verdict"], "INCONCLUSIVE(not_run)")

    def test_branch_lists_measure_the_pinned_commit(self):
        c = claim()
        m = measured([([self.SHA], runs("some output"))])
        verify.apply_cross_version(c, m)
        bl = verify._branch_lists(c, m)
        self.assertIn(self.SHA, bl["measured"])
        self.assertEqual(bl["claimed_not_measured"], [])

    def test_branch_lists_unchanged_without_a_pin(self):
        c = claim()
        c["oracle"] = {"kind": "differential"}
        m = measured([([self.SHA], runs("x"))])
        m.builds[0]["verdict"] = "REPRODUCED"
        bl = verify._branch_lists(c, m)
        self.assertEqual(bl["measured"], {})
        self.assertEqual(bl["claimed_not_measured"], [self.SHA])


if __name__ == "__main__":
    unittest.main()


# ------------------------------------------------------------------ k1e2-blame2 (decision 2)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "calib"))
import e2_blame2 as B2  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "r27")


def _fix(name):
    with open(os.path.join(FIX, name)) as f:
        return json.load(f)


class Blame2(unittest.TestCase):
    def test_reading_table(self):
        fa = B2.FA
        self.assertEqual(B2.reading("R", "NR"), "strict")
        self.assertEqual(B2.reading("R", fa), "boundary")
        self.assertEqual(B2.reading("R", "R"), "always")
        self.assertEqual(B2.reading("NR", "NR"), "never")
        self.assertEqual(B2.reading(fa, fa), "absent_at_I")
        self.assertEqual(B2.reading("NR", "R"), "other")
        self.assertEqual(B2.reading("R", "FLAKY"), "other")

    def test_night_e2_registration(self):
        out = B2.build(_fix("flipcheck-blame-report.json"),
                       _fix("flipcheck-blame-campaign-results.json"))
        self.assertEqual([len(out[k]) for k in ("strict", "boundary", "excluded")], [4, 2, 20])
        self.assertIn("k1e2blame-0a16c8326c5a", {x["id"] for x in out["boundary"]})
        self.assertTrue(all(x["clean_at"] == "NR" for x in out["strict"]))

    def test_registered_file_is_the_build(self):
        with open(os.path.join(os.path.dirname(HERE), "calib", "k1e2", "blame2-set.json")) as f:
            reg = json.load(f)
        out = B2.build(_fix("flipcheck-blame-report.json"),
                       _fix("flipcheck-blame-campaign-results.json"))
        for k in ("strict", "boundary", "excluded"):
            self.assertEqual(reg[k], out[k], k)
        self.assertEqual(reg["counts"], {"strict": 4, "boundary": 2, "excluded": 20})

    def test_report_campaign_mismatch_refused(self):
        rep = _fix("flipcheck-blame-report.json")
        camp = _fix("flipcheck-blame-campaign-results.json")
        job = rep["rows"][0]["job"]
        for p in camp["results"][job]["points"]:
            if p["label"] == "clean_at":
                p["verdict"] = "NOT_REPRODUCED" if rep["rows"][0]["clean_at"] != "NR" \
                    else "REPRODUCED"
        with self.assertRaises(B2.Refused):
            B2.build(rep, camp)

    def test_stopped_campaign_refused(self):
        camp = _fix("flipcheck-blame-campaign-results.json")
        camp["stopped"] = "infra"
        with self.assertRaises(B2.Refused):
            B2.build(_fix("flipcheck-blame-report.json"), camp)

    def test_log_is_its_own_never_the_selection_log(self):
        # suite of 2026-11-29: a line in calib/k1e2/registrations.log stopped every K1e2 run
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        sel_log = os.path.join(d, "registrations.log")
        with open(sel_log, "w") as f:
            f.write("selection line\n")
        out = os.path.join(d, "blame2-set.json")
        rc = B2.main(["register", "--report", os.path.join(FIX, "flipcheck-blame-report.json"),
                      "--campaign-results",
                      os.path.join(FIX, "flipcheck-blame-campaign-results.json"),
                      "--out", out, "--night", "x", "--registered-utc", "x"])
        self.assertEqual(rc, 0)
        with open(sel_log) as f:
            self.assertEqual(f.read(), "selection line\n")
        self.assertEqual(B2.log_path(out), os.path.join(d, "blame2-set-registrations.log"))
        with open(B2.log_path(out)) as f:
            self.assertEqual(len(f.read().splitlines()), 1)

    def test_k1e2_selection_log_untouched(self):
        root = os.path.dirname(HERE)
        with open(os.path.join(root, "calib", "k1e2", "selection.json"), "rb") as f:
            sel = __import__("hashlib").sha256(f.read()).hexdigest()
        with open(os.path.join(root, "calib", "k1e2", "registrations.log")) as f:
            last = f.read().splitlines()[-1]
        self.assertEqual(last.split("\t")[1], sel)

    def test_existing_out_refused(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        out = os.path.join(d, "blame2-set.json")
        open(out, "w").close()
        rc = B2.main(["register", "--report", os.path.join(FIX, "flipcheck-blame-report.json"),
                      "--campaign-results",
                      os.path.join(FIX, "flipcheck-blame-campaign-results.json"),
                      "--out", out, "--night", "x", "--registered-utc", "x"])
        self.assertEqual(rc, 1)
        self.assertEqual(os.path.getsize(out), 0)


# ------------------------------------------------------------------ kset report.md
import kset_run as KS  # noqa: E402


class KsetReportMd(unittest.TestCase):
    def test_render_from_night_e2_results(self):
        for name, outcomes in (("k3steer2", {"flagged": 26, "refused": 6}),
                               ("k3probe", {"passed": 2})):
            res = _fix(f"{name}-results.json")
            md = KS.render_md(res)
            for k, v in outcomes.items():
                self.assertIn(f"| {k} | {v} |", md, name)
            for r in res["rows"]:
                self.assertIn(f"| {r['id']} | {r['outcome']} |", md)
            self.assertTrue(all(len(x) <= 400 for x in md.splitlines()))


# ------------------------------------------------------------------ night F (decision 1)
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "hard-run-e2"))
import e2_pilots as EP  # noqa: E402
import kit_e2 as KE  # noqa: E402
from tests import test_r19 as R19  # noqa: E402

PIN = "724edf9bde9d356724ad384a2e196edc3c9f80f7"


class NightF(unittest.TestCase):
    def test_plan_f(self):
        plan = R19._shell_fn("plan_f")
        p = subprocess.run(["bash", "-c", "SUITE_MODULES=(test_a)\n" + plan + "\nplan_f"],
                           capture_output=True, text=True, timeout=60)
        rows = [ln.split("\t") for ln in p.stdout.splitlines()]
        self.assertEqual([r[0] for r in rows],
                         ["suite.test_a", "negatives", "gate.suite", "k2v2.base"])
        self.assertEqual(rows[-1][2], "1")
        self.assertIn("k2v2.base", KE.INFRA_STEPS)

    def test_smoke_wiring(self):
        smoke = R19._shell_fn("smoke_run")
        for pilot in KE.NIGHT_F_PILOT_OF.values():
            self.assertRegex(smoke, rf"smoke_step {re.escape(pilot)} ")
        self.assertIn("calib/e2_pilots.py k2v2", smoke)
        self.assertEqual([n for n, _ in KE.SMOKE_PILOTS_F][-1], "suite-installs")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "night"), "w") as f:
            f.write("f\n")
        self.assertEqual(KE.smoke_night(d), "f")
        self.assertTrue(KE._smoke_row("k2v2", {"status": "PASSED", "wall_s": 1}, 0)[0])
        self.assertFalse(KE._smoke_row("k2v2", {"status": "FAILED", "reasons": ["x"]}, 1)[0])

    def test_pilot_cell_pins_one_commit(self):
        self.assertEqual(verify.pinned_commits(claim(EP.K2V2_SMOKE_ID)), {PIN})

    def test_pilot_fails_on_the_real_night_e2_verdict(self):
        st, why = EP.k2v2_verdict(_fix("k2v2-float8-scalar-e2-verdict.json"), PIN)
        self.assertEqual(st, "FAILED")
        self.assertTrue(any("not_run" in w for w in why))

    def test_pilot_passes_when_decided(self):
        v = _fix("k2v2-float8-scalar-e2-verdict.json")
        v["builds"][0]["verdict"] = "NOT_REPRODUCED"
        v["cross_version"]["per_branch"][PIN].update(observed="output:0123456789ab", match=False)
        self.assertEqual(EP.k2v2_verdict(v, PIN), ("PASSED", []))
        v["builds"][0]["verdict"] = "FLAKY"
        self.assertEqual(EP.k2v2_verdict(v, PIN)[0], "FAILED")
        self.assertEqual(EP.k2v2_verdict(None, PIN)[0], "FAILED")
