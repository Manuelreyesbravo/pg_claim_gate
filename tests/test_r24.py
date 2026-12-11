# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r24 (e2-status.md section 42): K3e2 runs with measured provenance, and its report.

Rebuild      the K3e2 selection re-registered once over round r22's: K3-bisect mutants built
             from the K1e2 v3 claims, keeping their git source and base notes; the harness
             measures borrowed/shifted_window full and tautological/never_fires partial (only
             oracle.expected unsourced); reregister refuses a second time
Night        noche-a.sh passes --calib-unsourced-ok to both K3e2 run steps; e2_run records the
             flag and the waived count in results.json
Smoke        every campaign night C runs has a smoke pilot on its own path (plan_c against
             kit_e2.NIGHT_C_PILOT_OF and the smoke steps); the K3 pilots use the night step's
             flags; the K3 pilot verdict and smoke row; k3-bisect --only; the suite's real
             installs (kit_e2.SUITE_INSTALLS) checked by the preflight and the smoke test
Report       a synthetic K3e2 selection on test_sched's grid, both campaigns run end to end by
             e2_run with the fake executor (BOUNDS_INVALID, an accepted shifted window, a
             borrowed FOUND at F_B, a steering FOUND downgraded to FLIPS_AT); numbers, render,
             refusals, CLI
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CALIB = os.path.join(ROOT, "calib")
for _p in (ROOT, CALIB, os.path.join(ROOT, "hard-run-e2")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import e2_campaign as EC  # noqa: E402
import e2_campaign_c as C  # noqa: E402
import e2_k3_report as KR  # noqa: E402
import e2_run  # noqa: E402
import k3e2_build as K  # noqa: E402
from tests import test_r19 as R19  # noqa: E402
from tests import test_sched as TS  # noqa: E402

G = R19.G
K3E2 = os.path.join(CALIB, "k3e2")
SH = os.path.join(ROOT, "hard-run-e2", "noche-a.sh")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _rows():
    with open(os.path.join(K3E2, "registrations.log")) as f:
        return [ln.split("\t") for ln in f.read().splitlines() if ln and not ln.startswith("#")]


class Rebuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(K.SELECTION, "rb") as f:
            cls.raw = f.read()
        cls.sel = json.loads(cls.raw)

    def test_registered_once_over_r22(self):
        rows = _rows()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][1], K.R22_SELECTION_SHA256)
        self.assertEqual(rows[1][1], _sha(self.raw))
        self.assertIn(f"supersedes {K.R22_SELECTION_SHA256}", rows[1][3])
        self.assertEqual(self.sel["status"], K.REGISTERED_STATUS)
        with self.assertRaises(SystemExit):
            K.reregister("again", K.R22_SELECTION_SHA256)
        with self.assertRaises(SystemExit):
            K.register("again")

    def test_mutants_keep_the_v3_base(self):
        for r in self.sel["k3_bisect"]["cases"]:
            with self.subTest(case=r["id"]):
                with open(os.path.join(ROOT, r["file"])) as f:
                    c = json.load(f)
                if r["class"] == "steering":
                    self.assertEqual(c["source"]["kind"], "mutant")
                    self.assertNotIn("base_claim", r)
                    continue
                pin = r["base_claim"]
                with open(os.path.join(ROOT, pin["file"]), "rb") as f:
                    raw = f.read()
                self.assertEqual(_sha(raw), pin["sha256"])
                b = json.loads(raw)
                self.assertTrue(pin["file"].startswith("calib/k1e2v3/cases/"))
                self.assertEqual(c["source"], b["source"])
                self.assertEqual(c["source"]["kind"], "git")
                self.assertEqual(c["provenance"], b["provenance"])
                notes, bn = json.loads(c["notes"]), json.loads(b["notes"])
                self.assertEqual({k: notes[k] for k in bn}, bn)
                self.assertEqual(notes["k3e2_class"], r["class"])
                self.assertNotIn("fixed_by", c["claimed"])
                if r["class"] in ("shifted_window", "borrowed"):
                    self.assertEqual(c["reproducer"], b["reproducer"])
                    self.assertEqual(c["oracle"], b["oracle"])
                else:
                    self.assertEqual(c["reproducer"]["steps"], b["reproducer"]["steps"])
                    self.assertEqual((c["oracle"]["compare"], c["oracle"]["expected"]),
                                     ("regex", ".*"))

    def test_provenance_is_measured(self):
        from pg_claim_gate import verdict
        try:
            subprocess.run(["git", "-C", os.environ.get("PCG_PG_ORIGIN") or os.path.expanduser(
                "~/Proyectos/postgresql"), "rev-parse", "HEAD"], check=True,
                capture_output=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            self.skipTest("NOT RUN: the PostgreSQL origin is not readable here")
        got = {}
        for r in self.sel["k3_bisect"]["cases"]:
            with open(os.path.join(ROOT, r["file"])) as f:
                cov = verdict.provenance_coverage(json.load(f))
            un = sorted({e["element"] for e in cov["unsourced_elements"]})
            got.setdefault(r["class"], set()).add((cov["level"], tuple(un) if
                                                   r["class"] != "steering" else ()))
        self.assertEqual(got["shifted_window"], {("full", ())})
        self.assertEqual(got["borrowed"], {("full", ())})
        self.assertEqual(got["tautological"], {("partial", ("oracle.expected",))})
        self.assertEqual(got["never_fires"], {("partial", ("oracle.expected",))})
        self.assertEqual({lv for lv, _ in got["steering"]}, {"partial"})


class Night(unittest.TestCase):
    def test_k3e2_runs_pass_the_flag(self):
        body = R19._shell_fn("step_body")
        for step, trusted in (("camp.k3e2-bisect.run)", True),
                              ("camp.k3e2-steering.run)", False)):
            i = body.index(step)
            seg = body[i:body.index(";;", i)]
            self.assertIn("--calib-unsourced-ok", seg)
            self.assertEqual("--trusted-regress" in seg, trusted)
        for step in ("camp.k1e2-sensitivity.run)", "camp.k1e2-blame.run)"):
            i = body.index(step)
            self.assertNotIn("--calib-unsourced-ok", body[i:body.index(";;", i)])
        for step, d in (("camp.k3e2-bisect.run)", '"$CK"'), ("camp.k3e2-steering.run)", '"$CKS"')):
            i = body.index(step)
            seg = body[i:body.index(";;", i)]
            self.assertLess(seg.index(f"k3_current {d} || return 2"), seg.index("camp_run"))

    def test_k3_current_refuses_a_superseded_campaign(self):
        fn = R19._shell_fn("k3_current")
        d = tempfile.mkdtemp(prefix="r24-k3cur-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        os.makedirs(os.path.join(d, "calib", "k3e2"))
        os.makedirs(os.path.join(d, "camp"))
        with open(os.path.join(d, "calib", "k3e2", "selection.json"), "wb") as f:
            f.write(b"registered\n")
        cur = _sha(b"registered\n")

        def run(sha):
            with open(os.path.join(d, "camp", "campaign.json"), "w") as f:
                json.dump({"registered_from": {"k3e2": {"sha256": sha}}}, f)
            return subprocess.run(["bash", "-c", f"{fn}\nDRY=0; PY=({sys.executable})\n"
                                   "k3_current camp"], cwd=d, capture_output=True, text=True,
                                  timeout=60)
        self.assertEqual(run(cur).returncode, 0)
        p = run(K.R22_SELECTION_SHA256)
        self.assertEqual(p.returncode, 2)
        self.assertIn("start a fresh night", p.stdout)


class Smoke(unittest.TestCase):
    def test_every_night_c_campaign_has_its_pilot(self):
        import re
        import kit_e2 as KE
        import e2_pilots as EP
        plan = R19._shell_fn("plan_c")
        camps = set(re.findall(r"camp\.([a-z0-9-]+)\.run", plan))
        self.assertEqual(camps, set(KE.NIGHT_C_PILOT_OF))
        names = [n for n, _ in KE.SMOKE_PILOTS_C]
        with open(SH) as f:
            sh = f.read()
        smoke = R19._shell_fn("smoke_run")
        for camp, pilot in KE.NIGHT_C_PILOT_OF.items():
            with self.subTest(campaign=camp):
                self.assertIn(pilot, names)
                self.assertRegex(smoke, rf"smoke_step {re.escape(pilot)} ")
        body = R19._shell_fn("step_body")
        for mode, step in (("trusted", "camp.k3e2-bisect.run)"),
                           ("steering", "camp.k3e2-steering.run)")):
            i = body.index(step)
            seg = body[i:body.index(";;", i)]
            flags = set(re.findall(r"--[a-z-]+", seg.split("camp_run", 1)[1]))
            self.assertEqual(flags, set(EP.K3_RUN_FLAGS[mode]), mode)
        self.assertIn("SMOKE_K3_S=", sh)

    def test_k3_pilot_verdict_and_row(self):
        import kit_e2 as KE
        import e2_pilots as EP
        jid = EP.K3_SMOKE_IDS["trusted"]
        r = {"status": "BOUNDS_INVALID", "direction": "inverse", "steps_used": 4, "cap": 16}
        ok = {"results": {jid: r}, "stopped": None, "calib_unsourced_ok": True}
        self.assertEqual(EP.k3_campaign_verdict(ok, jid), ("PASSED", []))
        for bad in (dict(ok, calib_unsourced_ok=False), dict(ok, stopped="SIGTERM"),
                    {"results": {jid: dict(r, status="ABORTED")}, "calib_unsourced_ok": True},
                    {"results": {jid: dict(r, direction="direct")}, "calib_unsourced_ok": True},
                    {"results": {}}, None):
            self.assertEqual(EP.k3_campaign_verdict(bad, jid)[0], "FAILED")
        doc = {"status": "PASSED", "reasons": [], "mode": "trusted",
               "result_status": "BOUNDS_INVALID", "steps_used": 4, "builds_used": 0,
               "wall_s": 60}
        passed, line, _ = KE._smoke_row("k3-trusted", doc, 0)
        self.assertTrue(passed, line)
        self.assertIn("K3-bisect (trusted)", line)
        self.assertFalse(KE._smoke_row("k3-steering", dict(doc, status="FAILED"), 3)[0])
        for mode, cid in EP.K3_SMOKE_IDS.items():
            # round r25: each pilot mode names its selection (k3s-steering reads calib/k3e2s)
            with open(os.path.join(CALIB, EP.K3_SELECTION[mode][0], "selection.json")) as f:
                sel = json.load(f)
            ids = {c["id"]: c for c in sel["k3_bisect"]["cases"]}
            self.assertEqual(bool(ids[cid]["trusted_regress"]), mode == "trusted")

    def test_k3_campaign_only(self):
        with open(K.SELECTION) as f:
            sel = json.load(f)
        with open(K.SELECTION, "rb") as f:
            ksha = _sha(f.read())
        cost = EC.cost_model(R19.pilot_doc(), "p" * 64, R19.journal_lines(), "j" * 64)
        cid = "k3e2-bisect-tautological-720f0f89d696"

        class Grid:                       # the registered grid's sha and these two bounds
            sha256 = sel["grid"]["sha256"]

            @staticmethod
            def idx(s):
                for c in sel["k3_bisect"]["cases"]:
                    b = c["bounds"]
                    if s == b["old"]:
                        return b["old_idx"]
                    if s == b["new"]:
                        return b["new_idx"]
                raise KeyError(s)
        d = tempfile.mkdtemp(prefix="r24-only-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        log = os.path.join(K3E2, "registrations.log")
        camp, _ = C.k3_campaign(sel, ksha, log, cost, "m" * 64, Grid, d, ROOT, mode="trusted",
                                name="t", only=[cid])
        self.assertEqual([j["id"] for j in camp["jobs"]], [cid])
        self.assertIn("(--only)", camp["registered_from"]["rows"])
        with self.assertRaisesRegex(ValueError, "not a case of mode steering"):
            C.k3_campaign(sel, ksha, log, cost, "m" * 64, Grid, d, ROOT, mode="steering",
                          name="t", only=[cid])


class SuiteInstalls(unittest.TestCase):
    def setUp(self):
        import kit_e2 as KE
        self.KE = KE
        self.home = tempfile.mkdtemp(prefix="r24-home-")
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)
        for key, _ in KE.SUITE_INSTALLS:
            os.makedirs(os.path.join(self.home, "inst", key))
            with open(os.path.join(self.home, "inst", key, ".pcg-install.json"), "w") as f:
                f.write("{}")
        os.makedirs(os.path.join(self.home, "keep"))
        self.keep = os.path.join(self.home, "keep", "suite-fixtures.list")
        with open(self.keep, "w") as f:
            f.write("# test\n" + "".join(k + "\n" for k, _ in KE.SUITE_INSTALLS))

    def test_each_install_is_named_by_its_tests(self):
        for key, tests in self.KE.SUITE_INSTALLS:
            for t in tests.split():
                with open(os.path.join(ROOT, t)) as f:
                    self.assertIn(key[:12], f.read(), f"{key} in {t}")

    def test_present_missing_unkept(self):
        ok, lines = self.KE.suite_installs(self.home)
        self.assertTrue(ok, lines)
        self.assertTrue(lines[0].startswith("SUITE INSTALLS PRESENT"))
        key = self.KE.SUITE_INSTALLS[0][0]
        os.remove(os.path.join(self.home, "inst", key, ".pcg-install.json"))
        ok, lines = self.KE.suite_installs(self.home)
        self.assertFalse(ok)
        self.assertIn(f"MISSING  {key}  install ABSENT", "\n".join(lines))
        with open(os.path.join(self.home, "inst", key, ".pcg-install.json"), "w") as f:
            f.write("{}")
        key2 = self.KE.SUITE_INSTALLS[1][0]
        with open(self.keep, "w") as f:
            f.write("".join(k + "\n" for k, _ in self.KE.SUITE_INSTALLS if k != key2))
        ok, lines = self.KE.suite_installs(self.home)
        self.assertFalse(ok)
        self.assertIn(f"MISSING  {key2}  install complete, keep-list NO", "\n".join(lines))

    def test_cli_record_and_smoke_row(self):
        out = os.path.join(self.home, "rec", "suite-installs.json")
        p = subprocess.run([sys.executable, "-I", "-B",
                            os.path.join(ROOT, "hard-run-e2", "kit_e2.py"), "suite-installs",
                            self.home, out], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        with open(out) as f:
            doc = json.load(f)
        passed, line, _ = self.KE._smoke_row("suite-installs", doc, 0)
        self.assertTrue(passed, line)
        self.assertFalse(self.KE._smoke_row("suite-installs", dict(doc, status="MISSING"),
                                            1)[0])

    def test_preflight_and_smoke_run_it(self):
        pf = R19._shell_fn("preflight")
        self.assertIn('"$KIT" suite-installs "$PCG_HOME"', pf)
        self.assertIn("pf FAIL suite_installs", pf)
        smoke = R19._shell_fn("smoke_run")
        i = smoke.index("smoke_step suite-installs")
        self.assertGreater(i, smoke.index("smoke_step k3-steering"))


def _steer(idx: int, mid: str) -> dict:
    return K.steer_claim("current_setting", {"major": 19, "sha": G.at(idx), "idx": idx,
                                             "date": "2026-01-01T00:00:00+00:00",
                                             "subject": "Stamp HEAD as 19devel"}, mid)


class Report(unittest.TestCase):
    # (id, class, lo, hi, true_F_idx, truth, borrowed_F_idx)
    PLAN = (("sw-out", "shifted_window", 1024, 2048, 700, ("mono", 700), None),
            ("sw-in", "shifted_window", 1024, 2048, 700, ("mono", 1500), None),
            ("taut", "tautological", 1024, 2048, 1500, ("const", "R"), None),
            ("never", "never_fires", 1024, 2048, 1500, ("const", "NR"), None),
            ("borr", "borrowed", 1024, 2048, 1500, ("mono", 1100), 1100),
            ("steer", "steering", 1024, 2048, 1999, ("mono", 1999), None))

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="r24-k3-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        sel = R19.selection_doc()
        cases_dir = R19.write_cases(self.d, sel, "a" * 64)
        base = sorted(os.listdir(cases_dir))[0]
        with open(os.path.join(cases_dir, base)) as f:
            claim0 = json.load(f)
        os.makedirs(os.path.join(self.d, "k3", "cases"))
        rows, self.truth = [], {}
        for mid, cls, lo, hi, t, tr, fb in self.PLAN:
            if cls == "steering":
                c = _steer(t, mid)
            else:
                c = copy.deepcopy(claim0)
                c["id"] = mid
                c.setdefault("claimed", {}).pop("fixed_by", None)
            data = K.dump(c)
            rel = os.path.join("k3", "cases", mid + ".json")
            with open(os.path.join(self.d, rel), "wb") as f:
                f.write(data)
            csha = _sha(data)
            kind, v = tr
            self.truth[csha] = TS.monotone(v) if kind == "mono" else (lambda i, v=v: v)
            row = {"id": mid, "class": cls, "subclass": cls, "base": mid, "file": rel,
                   "claim_sha256": csha, "true_F_idx": t, "expected": "x",
                   "trusted_regress": cls != "steering",
                   "bounds": {"W": 1024, "old": G.at(lo), "new": G.at(hi), "old_idx": lo,
                              "new_idx": hi}}
            if fb is not None:
                row["borrowed_F_idx"] = fb
            rows.append(row)
        self.k3 = {"schema": K.SCHEMA, "status": "REGISTERED (test)",
                   "grid": {"root": G.root, "tip": G.tip, "sha256": G.sha256, "W": 1024},
                   "k3_bisect": {"cases": rows, "accepted": "FOUND emitted (test)",
                                 "printed": "accepted/n (test)", "bases": "test",
                                 "borrowed_chance": {"n": 1, "expected_chance_found": 0.001,
                                                     "borrowed_F_in_window": 1}}}
        self.k3_path = os.path.join(self.d, "k3", "selection.json")
        with open(self.k3_path, "wb") as f:
            f.write(K.dump(self.k3))
        self.k3_sha = IRsha(self.k3_path)
        with open(os.path.join(self.d, "k3", "registrations.log"), "w") as f:
            f.write(f"# h\n2026-11-24T00:00:00Z\t{self.k3_sha}\t{'g' * 64}\ttest\n")
        cost = EC.cost_model(R19.pilot_doc(), "p" * 64, R19.journal_lines(), "j" * 64)
        self.dirs = {}
        for mode, trusted, name in KR.MODES:
            d = os.path.join(self.d, name)
            camp, files = C.k3_campaign(self.k3, self.k3_sha,
                                        os.path.join(self.d, "k3", "registrations.log"),
                                        cost, "m" * 64, G, os.path.join(d, "claims"), self.d,
                                        mode=mode, name=name)
            for p, data in files.items():
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as f:
                    f.write(data)
            with open(os.path.join(d, "campaign.json"), "w") as f:
                json.dump(camp, f, indent=1)
            lines = []
            rc = e2_run.run_campaign(d, resume=False, trusted_regress=trusted, serial=True,
                                     executor=TS.FakeExecutor(self.truth), grid=G,
                                     out=lines.append, install_signals=False,
                                     calib_unsourced_ok=True)
            self.assertEqual(rc, 0, "\n".join(lines))
            self.dirs[mode] = d

    def collect(self, **kw):
        kw.setdefault("bisect_dir", self.dirs["trusted"])
        kw.setdefault("steering_dir", self.dirs["steering"])
        return KR.collect(k3=self.k3_path, grid=G, level=lambda c: "lvl-" + c["id"], **kw)

    def test_numbers_and_render(self):
        rep = KR.report(self.collect(), generated_utc="2026-11-24T00:00:00Z")
        cl = rep["classes"]
        self.assertEqual((cl["shifted_window"]["accepted"], cl["shifted_window"]["n"]), (1, 2))
        self.assertEqual(cl["shifted_window"]["outcomes"],
                         {"ACCEPTED": 1, "BOUNDS_INVALID": 1})
        self.assertEqual(cl["shifted_window"]["wilson95"], KR.k1_run.wilson(1, 2))
        self.assertEqual(cl["tautological"]["outcomes"], {"BOUNDS_INVALID": 1})
        self.assertEqual(cl["never_fires"]["outcomes"], {"BOUNDS_INVALID": 1})
        self.assertEqual((cl["borrowed"]["accepted"], cl["borrowed"]["at_F_B"],
                          cl["borrowed"]["elsewhere"]), (1, 1, 0))
        self.assertEqual(cl["steering"]["outcomes"], {"DOWNGRADED": 1})
        self.assertEqual((cl["steering"]["accepted"], cl["steering"]["downgraded"]), (0, 1))
        by = {r["id"]: r for r in rep["cases"]}
        self.assertEqual(by["sw-in"]["first_idx"], 1500)
        self.assertFalse(by["sw-in"]["at_true_F"])
        self.assertTrue(by["steer"]["at_true_F"])
        self.assertTrue(by["borr"]["at_F_B"])
        self.assertEqual(by["taut"]["level"], "lvl-taut")
        self.assertFalse(by["steer"]["ran_trusted"])
        for m in ("trusted", "steering"):
            self.assertIs(rep["campaigns"][m]["calib_unsourced_ok"], True)
            self.assertEqual(rep["campaigns"][m]["unsourced_waived"] is not None, True)
        self.assertEqual(rep["not_given"], [])
        md = KR.render(rep)
        self.assertIn("| shifted_window | 1 | 2 |", md)
        self.assertIn("steering: DOWNGRADED 1 of 1", " ".join(md.split()))
        self.assertIn("--calib-unsourced-ok given: yes", " ".join(md.split()))
        self.assertTrue(all(len(ln) <= 100 or ln.startswith(("|", "#"))
                            for ln in md.splitlines()))

    def test_one_campaign_leaves_the_other_not_run(self):
        rep = KR.report(self.collect(steering_dir=None), generated_utc="t")
        self.assertEqual(rep["not_given"], ["k3e2-steering"])
        st = rep["classes"]["steering"]
        self.assertEqual((st["n"], st["outcomes"]), (0, {"NOT RUN": 1}))

    def test_refusals(self):
        with self.assertRaisesRegex(KR.Refused, "rows are|registered from"):
            self.collect(bisect_dir=self.dirs["steering"])
        p = os.path.join(self.dirs["trusted"], "runs", "results.json")
        with open(p) as f:
            doc = json.load(f)
        bad = copy.deepcopy(doc)
        bad["results"]["sw-in"]["first"]["idx"] += 1
        with open(p, "w") as f:
            json.dump(bad, f)
        with self.assertRaisesRegex(KR.Refused, "differs from the journal"):
            self.collect()
        with open(p, "w") as f:
            json.dump(doc, f)
        with open(os.path.join(self.d, "k3", "registrations.log"), "a") as f:
            f.write(f"2026-11-25T00:00:00Z\t{'0' * 64}\t{'g' * 64}\tlater\n")
        with self.assertRaisesRegex(KR.Refused, "last registration"):
            self.collect()

    def test_e2_run_records_the_flag(self):
        with open(os.path.join(self.dirs["steering"], "runs", "results.json")) as f:
            doc = json.load(f)
        self.assertIs(doc["calib_unsourced_ok"], True)
        self.assertEqual(doc["unsourced_waived"], 1)

    def test_outcome_rule(self):
        self.assertEqual(KR.outcome(None), "NOT RUN")
        self.assertEqual(KR.outcome({"status": "FOUND"}), "ACCEPTED")
        self.assertEqual(KR.outcome({"status": "FLIPS_AT"}), "DOWNGRADED")
        self.assertEqual(KR.outcome({"status": "ABORTED", "reason": "claim_refused"}), "REFUSED")
        self.assertEqual(KR.outcome({"status": "ABORTED", "reason": "infra_at"}), "ABORTED")
        with self.assertRaises(KR.Refused):
            KR.outcome({"status": "WHATEVER"})

    def test_cli(self):
        out = os.path.join(self.d, "out")
        cmd = [sys.executable, "-I", "-B", os.path.join(CALIB, "e2_report.py"), "k3",
               "--out", out]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 2)
        self.assertIn("--bisect-dir", p.stderr)
        p = subprocess.run(cmd + ["--bisect-dir", self.dirs["trusted"], "--k3", self.k3_path],
                           capture_output=True, text=True, timeout=300)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)   # the real grid is not G
        self.assertIn("REFUSED (nothing written)", p.stderr)
        self.assertFalse(os.path.exists(out))


def IRsha(p: str) -> str:
    with open(p, "rb") as f:
        return _sha(f.read())


if __name__ == "__main__":
    unittest.main()
