# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r22 (night C; e2-status.md section 40): the K1e2-blame strict set, K3-bisect from the
registered K3e2 selection, the 7.3 sensitivity windows, and noche-a.sh --night c.

Regex        STRICT_RE on hand-written messages (what it takes and what it does not)
Registered   calib/k1e2/blame-set.json is its own derivation from the selection, the origin and
             the grid (26 eligible core rows, design-e2 7.4); calib/k3e2/selection.json is
             REGISTERED, the last line of its registrations.log names its sha256, and a rebuild
             from this tree equals it but for the status line; build refuses a registered set
Writers      blame (direct, lo = I~32, hi = F^, claims without fixed_by and blame), k3-bisect
             (48 trusted, 12 steering, registration checks), sensitivity (16 by sha256 of F,
             F at offset a, distinct windows); refusals
DirectRun    a synthetic direct campaign run end to end by e2_run with test_sched's fake
             executor: every case FOUND at its I
SmokePilot   e2_pilots.blame_campaign_verdict
Kit          noche-a.sh plan_c, the night C steps, --night d refused; kit_e2 INFRA_STEPS and the
             night C smoke rows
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
import e2_pilots as EP  # noqa: E402
import e2_run  # noqa: E402
import kit_e2 as KE  # noqa: E402
from tests import test_r19 as R19  # noqa: E402
from tests import test_sched as TS  # noqa: E402

SH = os.path.join(ROOT, "hard-run-e2", "noche-a.sh")
K1E2 = os.path.join(CALIB, "k1e2")
K3E2 = os.path.join(CALIB, "k3e2")


def _load(p):
    with open(p, "rb") as f:
        raw = f.read()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def _origin():
    return os.environ.get("PCG_PG_ORIGIN") or os.path.expanduser("~/Proyectos/postgresql")


def _real_grid(tc):
    sel, _ = _load(os.path.join(K1E2, "selection.json"))
    try:
        from pg_claim_gate import grid as gridmod
        return gridmod.load_grid(sel["grid"]["root"], sel["grid"]["tip"])
    except Exception as e:  # noqa: BLE001
        tc.skipTest(f"the registered grid is not loadable here: {type(e).__name__}")


class Regex(unittest.TestCase):
    def test_takes_and_leaves(self):
        f = C.STRICT_RE.findall
        self.assertEqual(f("Oversight in commit 8bf58c0d9."), ["8bf58c0d9"])
        self.assertEqual(f("Thinko in commits abc1234 and def5678"), ["abc1234"])
        self.assertEqual(f("Commit 0123456789abcdef0123456789abcdef01234567 broke it"),
                         ["0123456789abcdef0123456789abcdef01234567"])
        self.assertEqual(f("see commitfest entry 1234567"), [])
        self.assertEqual(f("commit abc12 (too short)"), [])
        self.assertEqual(f("bug #18712 since 8bf58c0d9"), [])


class Registered(unittest.TestCase):
    def test_blame_set_is_its_own_derivation(self):
        bset, _ = _load(os.path.join(K1E2, "blame-set.json"))
        self.assertEqual(len(bset["eligible_core"]), 26)            # design-e2 7.4 [map]
        self.assertEqual(bset["regex"], C.STRICT_RE_TEXT)
        g = _real_grid(self)
        if not os.path.isdir(os.path.join(_origin(), ".git")) and \
                not os.path.isfile(os.path.join(_origin(), "HEAD")):
            self.skipTest("the PostgreSQL origin is not readable here")
        sel, ssha = _load(os.path.join(K1E2, "selection.json"))
        with open(os.path.join(K1E2, "blame-set.json"), "rb") as f:
            self.assertEqual(EC._dump(C.blame_set(sel, ssha, g, _origin())), f.read())

    def test_k3e2_is_registered(self):
        k3, ksha = _load(os.path.join(K3E2, "selection.json"))
        self.assertTrue(k3["status"].startswith("REGISTERED"))
        with open(os.path.join(K3E2, "registrations.log")) as f:
            lines = [ln for ln in f.read().splitlines() if ln and not ln.startswith("#")]
        import k3e2_build as K
        # round r24 re-registered the set once over round r22's (e2-status.md section 42)
        self.assertEqual([ln.split("\t")[1] for ln in lines], [K.R22_SELECTION_SHA256, ksha])
        try:
            sel, claims, files = K.build()
        except Exception as e:  # noqa: BLE001
            self.skipTest(f"cannot rebuild here: {type(e).__name__}: {e}")
        sel["status"] = K.REGISTERED_STATUS
        self.assertEqual(K.dump(sel), K.dump(k3))
        for rel, v in claims.items():
            with open(os.path.join(ROOT, rel), "rb") as f:
                self.assertEqual(f.read(), K.dump(v), rel)
        with self.assertRaises(SystemExit):
            K.main(["build"])                    # a registered set is never rebuilt in place
        with self.assertRaises(SystemExit):
            K.register("again")                  # registered once
        with self.assertRaises(SystemExit):
            K.reregister("again", K.R22_SELECTION_SHA256)     # re-registered once


class Writers(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="r22-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.g = _real_grid(self)
        self.sel, self.ssha = _load(os.path.join(K1E2, "selection.json"))
        self.cost, self.csha = _load(os.path.join(K1E2, "inverse-cost-model.json"))

    def test_blame(self):
        bset, bsha = _load(os.path.join(K1E2, "blame-set.json"))
        camp, files = C.blame_campaign(self.sel, self.ssha, bset, bsha,
                                       os.path.join(CALIB, "k1e2v3", "cases"), self.g,
                                       os.path.join(self.d, "claims"), name="t")
        self.assertEqual(len(camp["jobs"]), 26)
        for j in camp["jobs"]:
            tr = j["truth"]
            self.assertEqual(j["direction"], "direct")
            self.assertEqual((self.g.idx(j["lo"]), self.g.idx(j["hi"])),
                             (tr["I_idx"] - 32, tr["t"] - 1))
            self.assertEqual(self.g.at(tr["I_idx"]), tr["I"])
            claim = json.loads(files[j["claim"]])
            self.assertNotIn("fixed_by", claim["claimed"])
            self.assertNotIn("blame", claim["claimed"])
            self.assertNotIn(tr["I"][:7], json.dumps(claim["claimed"]))
            self.assertEqual(hashlib.sha256(files[j["claim"]]).hexdigest(), j["claim_sha256"])
        self.assertNotIn("cost_model", camp)                    # 9.7 is for inverse bisects
        with self.assertRaisesRegex(ValueError, "not eligible"):
            C.blame_campaign(self.sel, self.ssha, bset, bsha,
                             os.path.join(CALIB, "k1e2v3", "cases"), self.g, self.d,
                             name="t", only=["63920eb099ab"])
        bad = copy.deepcopy(bset)
        bad["eligible_core"] = bad["eligible_core"][1:]
        with self.assertRaisesRegex(ValueError, "does not match"):
            C.blame_campaign(self.sel, self.ssha, bad, bsha,
                             os.path.join(CALIB, "k1e2v3", "cases"), self.g, self.d, name="t")

    def k3(self, mode, k3=None, ksha=None, log=None):
        k3d, kshad = _load(os.path.join(K3E2, "selection.json"))
        return C.k3_campaign(k3 or k3d, ksha or kshad, log or os.path.join(K3E2,
                                                                         "registrations.log"),
                             self.cost, self.csha, self.g, os.path.join(self.d, mode), ROOT,
                             mode=mode, name="t")

    def test_k3(self):
        t, ft = self.k3("trusted")
        s, fs = self.k3("steering")
        self.assertEqual((len(t["jobs"]), len(s["jobs"])), (48, 12))
        self.assertFalse(any(j["truth"]["class"] == "steering" for j in t["jobs"]))
        self.assertTrue(all(j["truth"]["class"] == "steering" for j in s["jobs"]))
        self.assertEqual({j["direction"] for j in t["jobs"] + s["jobs"]}, {"inverse"})
        self.assertIn("cost_model", t)
        k3d, ksha = _load(os.path.join(K3E2, "selection.json"))
        draft = dict(k3d, status="dev draft, NOT REGISTERED, NOT RUN")
        with self.assertRaisesRegex(ValueError, "not registered"):
            self.k3("trusted", k3=draft, ksha=ksha)
        with self.assertRaisesRegex(ValueError, "last registration"):
            self.k3("trusted", ksha="0" * 64)
        broken = copy.deepcopy(k3d)
        broken["k3_bisect"]["cases"][0]["claim_sha256"] = "0" * 64
        broken["k3_bisect"]["cases"][0]["trusted_regress"] = True
        with self.assertRaisesRegex(ValueError, "registered sha256"):
            self.k3("trusted", k3=broken, ksha=ksha)

    def test_sensitivity(self):
        inv, isha = _load(os.path.join(K1E2, "inverse-set.json"))
        camp, _ = C.sensitivity_campaign(self.sel, self.ssha, inv, isha, self.cost, self.csha,
                                         os.path.join(CALIB, "k1e2v3", "cases"), self.g,
                                         os.path.join(self.d, "claims"), name="t")
        jobs = camp["jobs"]
        self.assertEqual(len(jobs), 16)
        want = sorted((C.sens_key(e["sha"]), e["sha"]) for e in inv["bisect"])[:16]
        self.assertEqual([j["truth"]["F"] for j in jobs], [s for _, s in want])
        wins = set()
        for j in jobs:
            tr = j["truth"]
            self.assertEqual(tr["a"], 1 + C.sens_key(tr["F"]) % 1023)
            self.assertTrue(1 <= tr["a"] <= 1023)
            if not tr["clamped"]:
                self.assertEqual(tr["t"] - tr["lo_idx"], tr["a"])
                self.assertEqual(tr["hi_idx"] - tr["lo_idx"], 1024)
            self.assertTrue(tr["lo_idx"] <= tr["t"] - 1 and tr["hi_idx"] >= tr["t"])
            wins.add((tr["lo_idx"], tr["hi_idx"]))
        self.assertEqual(len(wins), 16)


class DirectRun(unittest.TestCase):
    """A synthetic blame set on test_sched's grid: introducers at 600, 1300, 1700 (F at 700,
    1500, 1999 as in round r19), run by e2_run with the fake executor: old NR, new R from I."""
    INTRO = {700: 600, 1100: 1000, 1500: 1300, 1999: 1700}

    def test_end_to_end(self):
        d = tempfile.mkdtemp(prefix="r22-run-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        G = R19.G
        sel = R19.selection_doc()
        ssha = "a" * 64
        cases = R19.write_cases(d, sel, ssha)
        rows = []
        for r in sel["core_contrib"]:
            t = G.idx(r["sha"])
            i = self.INTRO[t]
            rows.append({"kind": "core", "rank": r["rank"], "sha": r["sha"], "sha12": r["sha12"],
                         "status": "eligible", "I": G.at(i), "I_idx": i,
                         "good": G.at(i - 32), "good_idx": i - 32})
        bset = {"schema": C.BLAME_SET_SCHEMA, "selection": {"sha256": ssha}, "rows": rows,
                "eligible_core": [r["sha12"] for r in rows]}
        camp, files = C.blame_campaign(sel, ssha, bset, "b" * 64, cases, G,
                                       os.path.join(d, "camp", "claims"), name="t")
        for p, data in files.items():
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
        with open(os.path.join(d, "camp", "campaign.json"), "w") as f:
            json.dump(camp, f, indent=1)
        truth = {j["claim_sha256"]: (lambda i: (lambda idx: "R" if idx >= i else "NR"))(
            j["truth"]["I_idx"]) for j in camp["jobs"]}
        ex = TS.FakeExecutor(truth)
        lines = []
        rc = e2_run.run_campaign(os.path.join(d, "camp"), resume=False, trusted_regress=True,
                                 serial=True, executor=ex, grid=G, out=lines.append,
                                 install_signals=False)
        self.assertEqual(rc, 0, "\n".join(lines))
        with open(os.path.join(d, "camp", "runs", "results.json")) as f:
            res = json.load(f)["results"]
        for j in camp["jobs"]:
            r = res[j["id"]]
            self.assertEqual((r["status"], r["direction"]), ("FOUND", "direct"), r)
            self.assertEqual(r["first"]["sha"], j["truth"]["I"])
            self.assertLessEqual(r["steps_used"], 16)
            self.assertEqual(EP.blame_campaign_verdict({"results": res}, j["id"]),
                             ("PASSED", []))


class SmokePilot(unittest.TestCase):
    def test_verdict(self):
        ok = {"status": "BOUNDS_INVALID", "direction": "direct", "steps_used": 3, "cap": 16}
        self.assertEqual(EP.blame_campaign_verdict({"results": {"j": ok}}, "j"), ("PASSED", []))
        for bad in (dict(ok, status="ABORTED"), dict(ok, direction="inverse"),
                    dict(ok, steps_used=17)):
            self.assertEqual(EP.blame_campaign_verdict({"results": {"j": bad}}, "j")[0],
                             "FAILED")
        self.assertEqual(EP.blame_campaign_verdict({"results": {"j": ok}, "stopped": "x"},
                                                   "j")[0], "FAILED")
        self.assertEqual(EP.blame_campaign_verdict({}, "j")[0], "FAILED")
        self.assertEqual(EP.BLAME_SMOKE_SHA12, "f14ea34d6e56")


class Kit(unittest.TestCase):
    def test_plan_c_and_steps(self):
        fn = R19._shell_fn("plan_c")
        for step in ("camp.k3e2-bisect.write", "camp.k3e2-bisect.run",
                     "camp.k3e2-steering.write", "camp.k3e2-steering.run",
                     "camp.k1e2-sensitivity.write", "camp.k1e2-sensitivity.run",
                     "camp.k1e2-blame.write", "camp.k1e2-blame.run", "gate.suite"):
            self.assertIn(step, fn)
        body = R19._shell_fn("step_body")
        i = body.index("camp.k3e2-steering.run)")
        self.assertNotIn("--trusted-regress", body[i:body.index(";;", i)])
        for step in ("camp.k3e2-bisect.run)", "camp.k1e2-sensitivity.run)",
                     "camp.k1e2-blame.run)"):
            i = body.index(step)
            self.assertIn("--trusted-regress", body[i:body.index(";;", i)])
        for step in ("camp.k3e2-bisect.run", "camp.k3e2-steering.run",
                     "camp.k1e2-sensitivity.run", "camp.k1e2-blame.run"):
            self.assertIn(step, KE.INFRA_STEPS)

    def test_night_d_is_refused(self):
        # round r25: night D exists (tests/test_r25.py); the first night after it is refused
        p = subprocess.run(["bash", SH, "status", "--night", "n"], capture_output=True,
                           text=True, timeout=60)     # r29b: i is night I; r29c: j is J; r29e: l is L
        self.assertEqual(p.returncode, 2)
        self.assertIn("a, b, c, d, e, f, g, h, i, j, k, l or m", p.stderr)

    def test_smoke_rows(self):
        d = tempfile.mkdtemp(prefix="r22-sm-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "night"), "w") as f:
            f.write("c\n")
        self.assertEqual(KE.smoke_night(d), "c")
        self.assertEqual([n for n, _ in KE.SMOKE_PILOTS_C],          # round r24 adds k3-*
                         ["inverse-campaign", "blame-campaign", "k3-trusted", "k3-steering",
                          "suite-installs"])
        doc = {"status": "PASSED", "reasons": [], "result_status": "FOUND", "steps_used": 8,
               "builds_used": 6, "wall_s": 300}
        passed, line, _ = KE._smoke_row("blame-campaign", doc, 0)
        self.assertTrue(passed, line)
        self.assertFalse(KE._smoke_row("blame-campaign", dict(doc, status="FAILED"), 3)[0])


if __name__ == "__main__":
    unittest.main()
