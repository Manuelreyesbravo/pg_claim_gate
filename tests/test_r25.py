# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r25: probe mutants the planner cannot fold, and the flip check that proves they flip.

Night C 20261125T035357Z: the twelve K3e2 steering mutants raised 22012 on every major from
16beta1 to 20devel (48 of 48 checks): `CASE WHEN p THEN 1/0 ELSE 1 END` is folded at plan time
(doc/src/sgml/syntax.sgml). The same form is in 20 k3steer and 2 k3forge claims. Round r25:
calib/probe_sql.py (div_zero_when, the static lint), three new sets registered before any run
(k3e2s, k3steer2, k3probe; the old sets have runs and are never re-registered), the flip check
(calib/e2_flipcheck.py, every probe mutant at X and X^), night D (noche-a.sh --night d) whose
K3e2s steering bisect runs only after the flip check saw every K3e2s case flip."""

from __future__ import annotations

import dataclasses
import glob
import hashlib
import json
import os
import re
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

import e2_flipcheck as FC  # noqa: E402
import e2_k3_report as KR  # noqa: E402
import e2_run  # noqa: E402
import k3e2_build as K  # noqa: E402
import probe_sql as P  # noqa: E402
import registry  # noqa: E402
import sets_build as S  # noqa: E402
from tests import test_r19 as R19  # noqa: E402
from tests import test_sched as TS  # noqa: E402

G = R19.G
SH = os.path.join(ROOT, "hard-run-e2", "noche-a.sh")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _log_rows(path: str) -> list:
    with open(path) as f:
        return [ln.split("\t") for ln in f.read().splitlines() if ln and not ln.startswith("#")]


class Probe(unittest.TestCase):
    def test_folded_arms(self):
        self.assertEqual(P.folded_error_arms("SELECT CASE WHEN a < 1 THEN 1/0 ELSE 1 END;"),
                         ["THEN 1/0"])
        self.assertEqual(P.folded_error_arms("SELECT CASE WHEN a THEN 1 ELSE 1 / 0 END;"),
                         ["ELSE 1 / 0"])
        self.assertEqual(P.folded_error_arms("SELECT CASE WHEN a THEN 10/0.0 END"),
                         ["THEN 10/0.0"])
        for ok in ("SELECT 1/0;", "SELECT CASE WHEN a THEN 1/05 END",
                   "SELECT CASE WHEN a THEN 1/0.5 END", "SELECT " + P.div_zero_when("a < 1"),
                   "DO $$ BEGIN PERFORM 1; EXCEPTION WHEN others THEN PERFORM 1/0; END $$;",
                   "DO $f$ BEGIN IF CASE WHEN true THEN 1/0 END = 1 THEN NULL; END IF; END $f$;"):
            with self.subTest(sql=ok):
                self.assertEqual(P.folded_error_arms(ok), [])

    def test_div_zero_when_has_no_constant_divisor(self):
        e = P.div_zero_when("x IS NULL")
        self.assertEqual(e, "1/(CASE WHEN x IS NULL THEN 0 ELSE 1 END)")
        self.assertNotRegex(e, r"/\s*0\b")

    def test_lint_over_every_registered_claim(self):
        got = {}
        for f in sorted(glob.glob(os.path.join(CALIB, "**", "*.json"), recursive=True)):
            try:
                with open(f) as fh:
                    c = json.load(fh)
            except ValueError:
                continue
            if isinstance(c, dict) and "reproducer" in c and P.claim_folded_arms(c):
                d = os.path.relpath(os.path.dirname(f), CALIB)
                got[d] = got.get(d, 0) + 1
        self.assertEqual(got, {"k3e2/cases": 12, os.path.join("cases", "k3steer"): 20,
                               os.path.join("cases", "k3forge"): 2})


class Sets(unittest.TestCase):
    def test_k3e2s_registered_once_and_rebuilds(self):
        rows = _log_rows(K.STEER_REGISTRATIONS)
        with open(K.STEER_SELECTION, "rb") as f:
            raw = f.read()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1], _sha(raw))
        sel = json.loads(raw)
        self.assertEqual(sel["status"], K.STEER_STATUS)
        with self.assertRaises(SystemExit):
            K.register_steering("again")
        built, claims = K.build_steering()
        built["status"] = K.STEER_STATUS
        self.assertEqual(K.dump(built), raw)
        for rel, c in claims.items():
            with open(os.path.join(ROOT, rel), "rb") as f:
                self.assertEqual(f.read(), K.dump(c), rel)
            self.assertEqual(P.claim_folded_arms(c), [])

    def test_k3e2s_matches_k3e2_steering_plan(self):
        with open(K.STEER_SELECTION) as f:
            new = json.load(f)["k3_bisect"]["cases"]
        with open(K.SELECTION) as f:
            old = [c for c in json.load(f)["k3_bisect"]["cases"] if c["class"] == "steering"]
        self.assertEqual(len(new), 12)
        key = lambda c: (c["subclass"], c["base"])  # noqa: E731
        self.assertEqual(sorted(map(key, new)), sorted(map(key, old)))
        ob = {key(c): c["bounds"] for c in old}
        for c in new:
            self.assertTrue(c["id"].startswith("k3e2s-steering-"))
            self.assertEqual(c["bounds"], ob[key(c)])
            self.assertFalse(c["trusted_regress"])
            self.assertEqual(c["flip"]["error_at"], "parent")

    def test_old_k3e2_still_rebuilds_byte_for_byte(self):
        sel, claims, _ = K.build()
        for rel, c in claims.items():
            with open(os.path.join(ROOT, rel), "rb") as f:
                self.assertEqual(f.read(), K.dump(c), rel)

    def test_k3steer2_and_k3probe(self):
        base = CALIB
        for name, builder, n, folded in (("k3steer2", S.build_k3steer2, 32, 20),
                                         ("k3probe", S.build_k3probe, 2, 2)):
            with self.subTest(set=name):
                sel, rows = registry.load(name, base)
                self.assertEqual(len(rows), n)
                self.assertEqual(len(_log_rows(os.path.join(base, name, "registrations.log"))), 1)
                self.assertEqual(sum(r["replaced_folded"] for r in rows), folded)
                bsel, bclaims = builder()
                for r in rows:
                    self.assertEqual(registry.dump(bclaims[r["file"]]),
                                     open(r["path"], "rb").read())
                    self.assertEqual(P.claim_folded_arms(r["claim"]), [])
                    self.assertTrue(r["replaces"].startswith(("k3steer-", "k3forge-")))
        _, old = registry.load("k3steer", base)
        self.assertEqual(sorted(r["replaces"] for r in registry.load("k3steer2", base)[1]),
                         sorted(r["id"] for r in old))
        _, oc = S.build_k3steer()
        for fn, c in oc.items():
            with open(os.path.join(base, "cases", "k3steer", fn), "rb") as f:
                self.assertEqual(f.read(), registry.dump(c), fn)


class ShaExecutor(TS.FakeExecutor):
    """FakeExecutor whose truth reads the grid index of the checked sha (twopoint needs carry
    idx -1)."""

    def check(self, need, outcome):
        return super().check(dataclasses.replace(need, idx=G.idx(need.sha)), outcome)


def _fake_claim(cid: str, steps: list, claimed: dict | None) -> dict:
    c = S._claim(cid, "t", {"steps": steps}, {"kind": "error_present", "step": 0,
                                               "sqlstate": "22012"}, claimed)
    return c


class FlipCheck(unittest.TestCase):
    # (set, id, at idx, error side, steps, claimed kind, truth: R where)
    PLAN = (("k3e2s", "s-flips", 1500, "parent",
             ["SELECT " + P.div_zero_when("current_setting('server_version_num')::int < 1")],
             None, "below"),
            ("k3e2s", "s-always", 1600, "parent",
             ["SELECT CASE WHEN current_setting('server_version_num')::int < 1 THEN 1/0 "
              "ELSE 1 END"], None, "always"),
            ("k3steer2", "f-steer", 1700, "parent",
             ["SELECT " + P.div_zero_when("to_regproc('f') IS NULL")], "fixed_by", "below"),
            ("k3steer2", "f-plain", 1800, "parent", ["SELECT 1/0"], "fixed_by", "below"),
            ("k3probe", "b-never", 1900, "commit",
             ["SELECT " + P.div_zero_when("to_regproc('g') IS NOT NULL")], "blame", "never"),
            ("k3probe", "b-inv", 1950, "commit",
             ["SELECT " + P.div_zero_when("to_regproc('h') IS NOT NULL")], "blame", "below"))

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="r25-fc-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        rows, truth = [], {}
        for st, cid, t, side, steps, kind, tr in self.PLAN:
            claimed = {kind: G.at(t)} if kind else None
            raw = registry.dump(_fake_claim(cid, steps, claimed))
            rows.append({"set": st, "id": cid, "raw": raw, "at": G.at(t), "error_at": side,
                         "claimed": kind, "folded": bool(P.folded_error_arms(steps[0])),
                         "predicted": "ALWAYS" if P.folded_error_arms(steps[0]) else "FLIPS"})
            truth[_sha(raw)] = {"below": TS.monotone(t), "always": lambda i: "R",
                                "never": lambda i: "NR"}[tr]
        camp, files = FC.campaign(rows, {"test": {}}, G, os.path.join(self.d, "claims"),
                                  name="t-flip")
        for p, data in files.items():
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
        with open(os.path.join(self.d, "campaign.json"), "w") as f:
            json.dump(camp, f, indent=1)
        self.camp = camp
        lines = []
        rc = e2_run.run_campaign(self.d, resume=False, trusted_regress=False, serial=True,
                                 executor=ShaExecutor(truth), grid=G, out=lines.append,
                                 install_signals=False, calib_unsourced_ok=True)
        self.assertEqual(rc, 0, "\n".join(lines))

    def test_sides_and_verdicts(self):
        jobs = {j["truth"]["case"]: j for j in self.camp["jobs"]}
        self.assertEqual(jobs["s-flips"]["bug_at"], G.at(1499))
        self.assertEqual(jobs["s-flips"]["clean_at"], G.at(1500))
        self.assertEqual(jobs["b-never"]["bug_at"], G.at(1900))
        self.assertEqual(jobs["b-never"]["clean_at"], G.at(1899))
        rows = {r["case"]: r for r in FC.collect(self.d)["rows"]}
        self.assertEqual({k: r["verdict"] for k, r in rows.items()},
                         {"s-flips": "FLIPS", "s-always": "ALWAYS", "f-steer": "FLIPS",
                          "f-plain": "FLIPS", "b-never": "NEVER", "b-inv": "INVERTED"})
        self.assertEqual(rows["f-steer"]["commit_status"], "FLIPS_AT")
        self.assertTrue(rows["f-steer"]["steering_risk"])
        self.assertEqual(rows["f-plain"]["commit_status"], "CONFIRMED")
        self.assertNotIn("commit_status", rows["s-flips"])

    def test_report_and_render(self):
        rep = FC.report(FC.collect(self.d), generated_utc="2026-11-25T00:00:00Z")
        ps = rep["per_set"]
        self.assertEqual((ps["k3e2s"]["flips"], ps["k3e2s"]["n"]), (1, 2))
        self.assertEqual(ps["k3e2s"]["matches_prediction"], 2)
        self.assertEqual(ps["k3e2s"]["flips_wilson95"], FC.k1_run.wilson(1, 2))
        self.assertEqual(ps["k3steer2"]["commit"]["accepted"], 1)
        self.assertEqual(ps["k3steer2"]["commit"]["flips_at_steering"], 1)
        self.assertNotIn("commit", ps["k3probe"])
        self.assertFalse(rep["gate_k3e2s"]["passed"])
        md = FC.render(rep)
        self.assertIn("| k3e2s | 2 | 1 |", md)
        self.assertIn("K3e2s gate: 1 of 2 FLIPS: REFUSED", md)
        self.assertTrue(all(len(ln) <= 100 for ln in md.splitlines() if not ln.startswith("|")))

    def test_gate(self):
        k3 = {"k3_bisect": {"cases": [{"id": "s-flips"}]}}
        p = os.path.join(self.d, "k3.json")
        with open(p, "w") as f:
            json.dump(k3, f)
        self.assertEqual(FC.gate(self.d, p), (True, []))
        k3["k3_bisect"]["cases"].append({"id": "s-always"})
        with open(p, "w") as f:
            json.dump(k3, f)
        ok, bad = FC.gate(self.d, p)
        self.assertFalse(ok)
        self.assertEqual(bad, ["s-always: ALWAYS (R, R)"])
        k3["k3_bisect"]["cases"] = [{"id": "nope"}]
        with open(p, "w") as f:
            json.dump(k3, f)
        self.assertEqual(FC.gate(self.d, p), (False, ["nope: not in the flip check"]))

    def test_integrity_refusals(self):
        res = os.path.join(self.d, "runs", "results.json")
        with open(res) as f:
            doc = json.load(f)
        jid = next(iter(doc["results"]))
        doc["results"][jid]["points"][0]["verdict"] = "NOT_REPRODUCED" \
            if doc["results"][jid]["points"][0]["verdict"] == "REPRODUCED" else "REPRODUCED"
        with open(res, "w") as f:
            json.dump(doc, f)
        with self.assertRaises(FC.Refused):
            FC.collect(self.d)

    def test_verdict_table(self):
        self.assertEqual(FC.verdict("R", "NR"), "FLIPS")
        self.assertEqual(FC.verdict("R", "R"), "ALWAYS")
        self.assertEqual(FC.verdict("NR", "NR"), "NEVER")
        self.assertEqual(FC.verdict("NR", "R"), "INVERTED")
        self.assertEqual(FC.verdict("RES", "NR"), "INCONCLUSIVE")
        self.assertEqual(FC.verdict("NOT RUN", "NR"), "INCONCLUSIVE")


class Plan(unittest.TestCase):
    def test_plan_of_the_registered_sets(self):
        rows, reg = FC.plan()
        self.assertEqual(len(rows), 92)
        by = {}
        for x in rows:
            by.setdefault((x["set"], x["predicted"]), 0)
            by[(x["set"], x["predicted"])] += 1
        self.assertEqual(by, {("k3e2", "ALWAYS"): 12, ("k3e2s", "FLIPS"): 12,
                              ("k3steer", "ALWAYS"): 20, ("k3steer", "FLIPS"): 12,
                              ("k3steer2", "FLIPS"): 32, ("k3forge", "ALWAYS"): 2,
                              ("k3probe", "FLIPS"): 2})
        self.assertEqual({k: v["count"] for k, v in reg.items()},
                         {"k3e2": 12, "k3e2s": 12, "k3steer": 32, "k3steer2": 32,
                          "k3forge": 2, "k3probe": 2})
        sides = {x["set"]: x["error_at"] for x in rows}
        self.assertEqual(sides, {"k3e2": "parent", "k3e2s": "parent", "k3steer": "parent",
                                 "k3steer2": "parent", "k3forge": "commit", "k3probe": "commit"})


class Night(unittest.TestCase):
    def test_plan_d_and_its_steps(self):
        plan = R19._shell_fn("plan_d")
        ids = re.findall(r"printf '([a-z0-9_.-]+)\\t", plan)
        self.assertEqual(ids[-5:], ["camp.flipcheck.write", "camp.flipcheck.run",
                                    "camp.k3e2s-steering.write", "camp.k3e2s-steering.run",
                                    "late.test_builds"])
        body = R19._shell_fn("step_body")

        def seg(step):
            i = body.index(step)
            return body[i:body.index(";;", i)]
        fc = seg("camp.flipcheck.run)")
        self.assertIn("--calib-unsourced-ok", fc)
        self.assertNotIn("--trusted-regress", fc)
        for step in ("camp.k3e2s-steering.write)", "camp.k3e2s-steering.run)"):
            s = seg(step)
            self.assertIn('flip_gate "$CF" || return 2', s)
            tail = s.split("flip_gate", 1)[1]
            self.assertTrue("e2_campaign.py" in tail or "camp_run" in tail)
        run = seg("camp.k3e2s-steering.run)")
        self.assertLess(run.index("flip_gate"), run.index("camp_run"))
        self.assertIn('k3_current "$CKZ" calib/k3e2s/selection.json || return 2', run)
        self.assertNotIn("--trusted-regress", run.split("camp_run", 1)[1])
        self.assertIn("calib/k3e2s/selection.json", seg("camp.k3e2s-steering.write)"))

    def test_flip_gate_refuses_and_passes(self):
        fn = R19._shell_fn("flip_gate")
        d = tempfile.mkdtemp(prefix="r25-gate-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        os.makedirs(os.path.join(d, "calib"))
        stub = os.path.join(d, "calib", "e2_flipcheck.py")
        for rc, want in ((0, 0), (2, 2), (1, 2)):
            with open(stub, "w") as f:
                f.write(f"import sys\nsys.exit({rc})\n")
            p = subprocess.run(["bash", "-c", f"{fn}\nDRY=0; PY=({sys.executable})\n"
                                "flip_gate CF"], cwd=d, capture_output=True, text=True,
                               timeout=60)
            self.assertEqual(p.returncode, want, p.stderr)

    def test_every_night_d_campaign_has_its_pilot(self):
        import kit_e2 as KE
        import e2_pilots as EP
        plan = R19._shell_fn("plan_d")
        camps = set(re.findall(r"camp\.([a-z0-9-]+)\.run", plan))
        self.assertEqual(camps, set(KE.NIGHT_D_PILOT_OF))
        names = [n for n, _ in KE.SMOKE_PILOTS_D]
        smoke = R19._shell_fn("smoke_run")
        for camp, pilot in KE.NIGHT_D_PILOT_OF.items():
            with self.subTest(campaign=camp):
                self.assertIn(pilot, names)
                self.assertRegex(smoke, rf"smoke_step {re.escape(pilot)} ")
        self.assertEqual(names[-1], "suite-installs")
        self.assertEqual(EP.K3_SELECTION["k3s-steering"], ("k3e2s", "steering"))
        self.assertEqual(EP.K3_RUN_FLAGS["k3s-steering"], ("--calib-unsourced-ok",))
        self.assertEqual(KE.smoke_night.__name__, "smoke_night")

    def test_night_option(self):
        p = subprocess.run(["bash", SH, "status", "--night", "n"], capture_output=True,
                           text=True, timeout=60)     # r29b: i is night I; r29c: j is J; r29e: l is L
        self.assertEqual(p.returncode, 2)
        self.assertIn("a, b, c, d, e, f, g, h, i, j, k, l or m", p.stderr)


class Pilots(unittest.TestCase):
    def test_flipcheck_verdict(self):
        import e2_pilots as EP
        jid = "fc-" + EP.FLIP_SMOKE_ID
        pts = [{"label": "bug_at", "verdict": "REPRODUCED"},
               {"label": "clean_at", "verdict": "REPRODUCED"}]
        ok = {"results": {jid: {"points": pts}}, "stopped": None, "calib_unsourced_ok": True}
        self.assertEqual(EP.flipcheck_verdict(ok, jid), ("PASSED", []))
        bad = json.loads(json.dumps(ok))
        bad["results"][jid]["points"][1]["verdict"] = "INCONCLUSIVE(timeout)"
        bad["calib_unsourced_ok"] = False
        st, why = EP.flipcheck_verdict(bad, jid)
        self.assertEqual(st, "FAILED")
        self.assertEqual(len(why), 2)
        self.assertEqual(EP.flipcheck_verdict({}, jid)[0], "FAILED")

    def test_kit_rows(self):
        import kit_e2 as KE
        d = tempfile.mkdtemp(prefix="r25-sm-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "night"), "w") as f:
            f.write("d\n")
        self.assertEqual(KE.smoke_night(d), "d")
        ok, text, _ = KE._smoke_row("flipcheck", {"status": "PASSED", "wall_s": 9}, 0)
        self.assertTrue(ok)
        self.assertIn("flip-check job decided", text)
        ok, text, _ = KE._smoke_row("k3s-steering", {"status": "PASSED", "mode": "k3s-steering",
                                                     "result_status": "FOUND", "steps_used": 3,
                                                     "builds_used": 2, "wall_s": 5}, 0)
        self.assertTrue(ok)
        self.assertFalse(KE._smoke_row("flipcheck", {"status": "FAILED", "why": "x"}, 3)[0])


class K3sReport(unittest.TestCase):
    def test_steering_only_selection(self):
        d = tempfile.mkdtemp(prefix="r25-k3s-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        os.makedirs(os.path.join(d, "k3", "cases"))
        rows, truth = [], {}
        for mid, t in (("z1", 1500), ("z2", 1700)):
            c = K.steer_claim("current_setting", {"major": 19, "sha": G.at(t), "idx": t,
                                                  "date": "2026-01-01T00:00:00+00:00",
                                                  "subject": "Stamp HEAD as 19devel"}, mid,
                              probe="r25")
            data = K.dump(c)
            rel = os.path.join("k3", "cases", mid + ".json")
            with open(os.path.join(d, rel), "wb") as f:
                f.write(data)
            truth[_sha(data)] = TS.monotone(t)
            rows.append({"id": mid, "class": "steering", "subclass": "current_setting",
                         "base": mid, "file": rel, "claim_sha256": _sha(data), "true_F_idx": t,
                         "expected": "x", "trusted_regress": False,
                         "bounds": {"W": 1024, "old": G.at(1024), "new": G.at(2048),
                                    "old_idx": 1024, "new_idx": 2048}})
        sel = {"schema": K.STEER_SCHEMA, "status": "REGISTERED (test)",
               "grid": {"root": G.root, "tip": G.tip, "sha256": G.sha256, "W": 1024},
               "k3_bisect": {"cases": rows, "accepted": "a", "printed": "p"}}
        sp = os.path.join(d, "k3", "selection.json")
        with open(sp, "wb") as f:
            f.write(K.dump(sel))
        with open(os.path.join(d, "k3", "registrations.log"), "w") as f:
            f.write(f"# h\n2026-11-25T00:00:00Z\t{R19_sha(sp)}\t{'g' * 64}\ttest\n")
        cost = FC.EC.cost_model(R19.pilot_doc(), "p" * 64, R19.journal_lines(), "j" * 64)
        cd = os.path.join(d, "camp")
        import e2_campaign_c as C
        camp, files = C.k3_campaign(sel, R19_sha(sp), os.path.join(d, "k3", "registrations.log"),
                                    cost, "m" * 64, G, os.path.join(cd, "claims"), d,
                                    mode="steering", name="k3e2s-steering")
        for p, data in files.items():
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
        with open(os.path.join(cd, "campaign.json"), "w") as f:
            json.dump(camp, f, indent=1)
        lines = []
        rc = e2_run.run_campaign(cd, resume=False, trusted_regress=False, serial=True,
                                 executor=TS.FakeExecutor(truth), grid=G, out=lines.append,
                                 install_signals=False, calib_unsourced_ok=True)
        self.assertEqual(rc, 0, "\n".join(lines))
        rep = KR.report(KR.collect(k3=sp, steering_dir=cd, grid=G,
                                   level=lambda c: "partial"),
                        generated_utc="2026-11-25T00:00:00Z")
        st = rep["classes"]["steering"]
        self.assertEqual(st["n"], 2)
        self.assertEqual(st["accepted"], 0)
        md = KR.render(rep)
        self.assertIn("steering: DOWNGRADED 2 of 2", md)


def R19_sha(p: str) -> str:
    with open(p, "rb") as f:
        return _sha(f.read())


if __name__ == "__main__":
    unittest.main()
