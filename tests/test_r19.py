# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r19 (night B): the K1e2 inverse bisect campaign (design-e2 7.3 and 9.7).

InverseSet       e2_campaign.inverse_set: the CONFIRMED cases of one finished two-point report
                 of this selection; the rest listed as not bisected; refusals
CostModel        e2_campaign.cost_model: the pilot's measured times replace the model's, the
                 model's build count stays; the formula, a torn journal line, refusals
Registered       calib/k1e2/inverse-set.json and inverse-cost-model.json agree with the tree's
                 selection and with their own derivation
InverseCampaign  e2_campaign.inverse_campaign: aligned windows, claims with fixed_by removed and
                 pinned, F kept in 'truth' only; e2_run loads the campaign and runs it end to
                 end with the fake executor of test_sched: every case FOUND at its F
SmokePilot       e2_pilots.inverse_campaign_verdict and cmd_inverse_campaign (scripts replaced)
Kit              noche-a.sh: plan_b, night_of_stamp, the night B steps; kit_e2 INFRA_STEPS and
                 the smoke test's night B row
"""
from __future__ import annotations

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

import e2_campaign as EC  # noqa: E402
import e2_pilots as EP  # noqa: E402
import e2_run  # noqa: E402
import kit_e2 as KE  # noqa: E402
from tests import test_sched as TS  # noqa: E402  (synthetic grid, monotone truth, FakeExecutor)

SH = os.path.join(ROOT, "hard-run-e2", "noche-a.sh")
K1E2 = os.path.join(CALIB, "k1e2")
REAL_CASES = sorted(f for f in os.listdir(os.path.join(CALIB, "k1e2v3", "cases"))
                    if f.endswith(".json"))


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _shell_fn(name: str) -> str:
    """The text of the top-level shell function `name` of noche-a.sh."""
    with open(SH) as f:
        text = f.read()
    m = re.search(rf"(?ms)^{re.escape(name)}\(\) \{{.*?^\}}", text)
    if not m:
        raise AssertionError(f"no function {name} in noche-a.sh")
    return m.group(0)


# ------------------------------------------------------------------ synthetic registration
G = TS.G                                        # 2100 synthetic shas, oldest first
TRANSITIONS = (700, 1100, 1500, 1999)           # F's grid index per synthetic case


def selection_doc() -> dict:
    rows = [{"rank": i, "sha": G.at(t), "sha12": G.at(t)[:12]} for i, t in enumerate(TRANSITIONS)]
    return {"core_contrib": rows,
            "grid": {"root": G.root, "tip": G.tip, "sha256": G.sha256, "W": 1024,
                     "min_last": 64}}


def report_doc(sel_sha: str, statuses=("CONFIRMED", "WRONG", "CONFIRMED", "CONFIRMED")) -> dict:
    cases = [{"rank": i, "case": G.at(t)[:12], "fixed_by": st, "F": "NOT_REPRODUCED",
              "F^": "REPRODUCED"} for i, (t, st) in enumerate(zip(TRANSITIONS, statuses))]
    return {"schema": EC.TWOPOINT_REPORT_SCHEMA, "selection": {"sha256": sel_sha},
            "campaign": {"count": len(cases), "finished": len(cases), "stopped": "",
                         "name": "tp", "sha256": "c" * 64},
            "claim_layouts": ["v3"], "generated_utc": "2026-11-21T03:59:11Z", "cases": cases}


def write_cases(d: str, sel: dict, sel_sha: str) -> str:
    """One claim file per row: a real K1e2 v3 claim with fixed_by and the selection pin
    rewritten to the synthetic row (the provenance fields stay real)."""
    cases = os.path.join(d, "cases")
    os.makedirs(cases, exist_ok=True)
    for i, row in enumerate(sel["core_contrib"]):
        with open(os.path.join(CALIB, "k1e2v3", "cases", REAL_CASES[i % len(REAL_CASES)])) as f:
            c = json.load(f)
        c["claimed"]["fixed_by"] = row["sha"]
        notes = json.loads(c.get("notes") or "{}")
        notes["selection_sha256"] = sel_sha
        c["notes"] = json.dumps(notes, sort_keys=True)
        with open(os.path.join(cases, row["sha12"] + ".json"), "w") as f:
            json.dump(c, f, indent=1, sort_keys=True)
    return cases


def pilot_doc(wall=399.3, steps=12, fresh=10, runs=(3.8, 3.7, 3.7, 3.6), status="FOUND",
              direction="inverse") -> dict:
    return {"wall_s": wall, "builds": [{"runs_s": r} for r in runs],
            "claimed_vs_measured": {"fixed_upstream": {"bisect": {
                "status": status, "direction": direction, "steps_used": steps,
                "builds_used": fresh}}}}


def journal_lines(runs=(10.0, 20.0, 30.0)) -> list:
    out = [json.dumps({"type": "start"})]
    for i, r in enumerate(runs):
        out.append(json.dumps({"type": "obs", "obs": {"check": f"k{i}", "runs_s": r}}))
    out.append(json.dumps({"type": "obs", "obs": {"check": "k0", "runs_s": 10.0}}))  # same check
    return out


class InverseSet(unittest.TestCase):
    def setUp(self):
        self.sel = selection_doc()
        self.ssha = "s" * 64

    def test_confirmed_are_bisected_the_rest_listed(self):
        inv = EC.inverse_set(self.sel, self.ssha, report_doc(self.ssha), "r" * 64)
        self.assertEqual([e["rank"] for e in inv["bisect"]], [0, 2, 3])
        self.assertEqual([(e["rank"], e["twopoint"]) for e in inv["not_bisected"]],
                         [(1, "WRONG")])
        self.assertEqual(inv["count"], {"bisect": 3, "not_bisected": 1})
        self.assertEqual(inv["bisect"][0]["sha"], G.at(TRANSITIONS[0]))
        self.assertEqual(inv["twopoint_report"]["sha256"], "r" * 64)

    def test_refusals(self):
        rep = report_doc(self.ssha)
        with self.assertRaisesRegex(ValueError, "not of this selection"):
            EC.inverse_set(self.sel, "x" * 64, rep, "r" * 64)
        bad = json.loads(json.dumps(rep))
        bad["campaign"]["finished"] = 3
        with self.assertRaisesRegex(ValueError, "did not finish"):
            EC.inverse_set(self.sel, self.ssha, bad, "r" * 64)
        bad = json.loads(json.dumps(rep))
        bad["campaign"]["stopped"] = "SIGTERM"
        with self.assertRaisesRegex(ValueError, "did not finish"):
            EC.inverse_set(self.sel, self.ssha, bad, "r" * 64)
        bad = json.loads(json.dumps(rep))
        bad["cases"][1]["case"] = "0" * 12
        with self.assertRaisesRegex(ValueError, "not the selection's row"):
            EC.inverse_set(self.sel, self.ssha, bad, "r" * 64)
        bad = json.loads(json.dumps(rep))
        bad["cases"][1] = dict(bad["cases"][0])
        with self.assertRaisesRegex(ValueError, "twice"):
            EC.inverse_set(self.sel, self.ssha, bad, "r" * 64)
        none = report_doc(self.ssha, statuses=("WRONG",) * 4)
        with self.assertRaisesRegex(ValueError, "no CONFIRMED"):
            EC.inverse_set(self.sel, self.ssha, none, "r" * 64)


class CostModel(unittest.TestCase):
    def test_formula(self):
        m = EC.cost_model(pilot_doc(), "p" * 64, journal_lines(), "j" * 64)
        build_s = (399.3 - 12 * 3.7) / 10          # pilot mean check 3.7 s
        check_s = 20.0                              # distinct checks k0, k1, k2
        bpc = 670 / 114
        self.assertEqual(m["builds_per_case"], round(bpc, 3))
        self.assertEqual(m["wall_s_per_case"], round(bpc * build_s + 12 * check_s, 1))
        self.assertEqual(m["derivation"]["build_s"], round(build_s, 2))
        self.assertEqual(m["derivation"]["twopoint_checks"], 3)
        self.assertEqual(m["sources"]["pilot_verdict"]["sha256"], "p" * 64)

    def test_a_torn_last_line_is_ignored(self):
        lines = journal_lines() + ['{"type": "obs", "obs": {"check": "k9", "runs_s": 9']
        self.assertEqual(EC.cost_model(pilot_doc(), "p", lines, "j")["derivation"]["check_s"],
                         20.0)

    def test_refusals(self):
        for doc, why in ((pilot_doc(status="BUDGET"), "FOUND"),
                         (pilot_doc(direction="direct"), "inverse"),
                         (pilot_doc(fresh=0), "no fresh build"),
                         (pilot_doc(runs=()), "no fresh build"),
                         (pilot_doc(wall=10.0), "<= 0"),
                         ({"wall_s": 1}, "no fixed_upstream bisect")):
            with self.assertRaisesRegex(ValueError, why):
                EC.cost_model(doc, "p", journal_lines(), "j")
        with self.assertRaisesRegex(ValueError, "no check"):
            EC.cost_model(pilot_doc(), "p", ['{"type": "start"}'], "j")


class Registered(unittest.TestCase):
    """The two files round r19 registered, read from this tree only."""

    def setUp(self):
        with open(os.path.join(K1E2, "selection.json"), "rb") as f:
            raw = f.read()
        self.sel, self.ssha = json.loads(raw), _sha(raw)

    def test_inverse_set(self):
        with open(os.path.join(K1E2, "inverse-set.json")) as f:
            inv = json.load(f)
        self.assertEqual(inv["schema"], EC.INVERSE_SET_SCHEMA)
        self.assertEqual(inv["selection"]["sha256"], self.ssha)
        self.assertEqual(inv["count"], {"bisect": 110, "not_bisected": 18})
        self.assertEqual(inv["twopoint_report"]["claim_layouts"], ["v3"])
        core = {r["rank"]: r for r in self.sel["core_contrib"]}
        ranks = [e["rank"] for e in inv["bisect"] + inv["not_bisected"]]
        self.assertEqual(sorted(ranks), list(range(128)))
        for e in inv["bisect"] + inv["not_bisected"]:
            self.assertEqual(e["sha"], core[e["rank"]]["sha"])
        self.assertTrue(all(e["twopoint"] == "CONFIRMED" for e in inv["bisect"]))
        self.assertFalse(any(e["twopoint"] == "CONFIRMED" for e in inv["not_bisected"]))

    def test_cost_model_is_its_own_derivation(self):
        with open(os.path.join(K1E2, "inverse-cost-model.json")) as f:
            m = json.load(f)
        d = m["derivation"]
        self.assertEqual(m["schema"], EC.COST_MODEL_SCHEMA)
        self.assertEqual(m["builds_per_case"], round(670 / 114, 3))
        mean = sum(d["pilot_check_runs_s"]) / len(d["pilot_check_runs_s"])
        build_s = (d["pilot_wall_s"] - d["pilot_steps_used"] * mean) / d["pilot_builds_used"]
        self.assertAlmostEqual(d["build_s"], build_s, places=2)
        self.assertAlmostEqual(m["wall_s_per_case"], (670 / 114) * build_s
                               + d["pilot_steps_used"] * d["check_s"], delta=0.06)
        self.assertGreater(m["wall_s_per_case"], 0)


class InverseCampaign(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="r19-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.sel = selection_doc()
        self.ssha = "a" * 64
        self.cases = write_cases(self.d, self.sel, self.ssha)
        self.inv = EC.inverse_set(self.sel, self.ssha, report_doc(self.ssha), "r" * 64)
        self.cost = EC.cost_model(pilot_doc(), "p" * 64, journal_lines(), "j" * 64)

    def camp(self, only=None, out="camp"):
        return EC.inverse_campaign(self.sel, self.ssha, self.inv, "i" * 64, self.cost, "m" * 64,
                                   self.cases, G, os.path.join(self.d, out, "claims"),
                                   name="t", only=only)

    def test_jobs_windows_claims_truth(self):
        camp, files = self.camp()
        self.assertEqual([j["id"] for j in camp["jobs"]],
                         [f"inv-{G.at(t)[:12]}" for t in (700, 1500, 1999)])
        for j in camp["jobs"]:
            t = j["truth"]["t"]
            lo, hi = G.block_window(t, 1024, 64)
            self.assertEqual((j["lo"], j["hi"]), (G.at(lo), G.at(hi)))
            self.assertEqual(j["truth"]["offset"], t - lo)
            self.assertEqual(j["truth"]["F"], G.at(t))
            self.assertEqual((j["direction"], j["cap"], j["bound_moves"], j["reps"]),
                             ("inverse", 16, 2, 3))
            data = files[j["claim"]]
            self.assertEqual(_sha(data), j["claim_sha256"])
            claim = json.loads(data)
            self.assertNotIn("fixed_by", claim["claimed"])
            self.assertNotIn(G.at(t), json.dumps(claim["claimed"]))
        # 1999 is in the last, short block (2100 shas: 2048..2099 has 51 < 64): merged
        last = camp["jobs"][-1]
        self.assertEqual((last["truth"]["lo_idx"], last["truth"]["hi_idx"]), (1024, 2099))
        self.assertEqual(camp["cost_model"]["builds_per_case"], self.cost["builds_per_case"])
        self.assertEqual(camp["cost_model"]["sha256"], "m" * 64)

    def test_only_and_refusals(self):
        camp, _ = self.camp(only=[G.at(1500)[:12]])
        self.assertEqual([j["truth"]["t"] for j in camp["jobs"]], [1500])
        with self.assertRaisesRegex(ValueError, "not in the inverse set"):
            self.camp(only=[G.at(1100)[:12]])          # WRONG in two-point: not bisected
        with self.assertRaisesRegex(ValueError, "not of this selection"):
            EC.inverse_campaign(self.sel, "b" * 64, self.inv, "i", self.cost, "m", self.cases, G,
                                self.d, name="t")
        bad = dict(self.cost, wall_s_per_case=0)
        with self.assertRaisesRegex(ValueError, "cost model"):
            EC.inverse_campaign(self.sel, self.ssha, self.inv, "i", bad, "m", self.cases, G,
                                self.d, name="t")
        os.remove(os.path.join(self.cases, G.at(700)[:12] + ".json"))
        with self.assertRaisesRegex(ValueError, "not readable"):
            self.camp()

    def test_e2_run_runs_it_end_to_end(self):
        camp, files = self.camp()
        d = os.path.join(self.d, "camp")
        for p, data in files.items():
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
        with open(os.path.join(d, "campaign.json"), "w") as f:
            json.dump(camp, f, indent=1)
        loaded, _, claims = e2_run.load_campaign(os.path.join(d, "campaign.json"))
        self.assertFalse(any("fixed_by" in (c.get("claimed") or {}) for c in claims.values()))
        truth = {j["claim_sha256"]: TS.monotone(j["truth"]["t"]) for j in camp["jobs"]}
        ex = TS.FakeExecutor(truth)
        lines = []
        rc = e2_run.run_campaign(d, resume=False, trusted_regress=True, serial=True,
                                 executor=ex, grid=G, out=lines.append, install_signals=False)
        self.assertEqual(rc, 0, "\n".join(lines))
        self.assertEqual(ex.violations, [])
        with open(os.path.join(d, "runs", "results.json")) as f:
            res = json.load(f)["results"]
        for j in camp["jobs"]:
            r = res[j["id"]]
            self.assertEqual(r["status"], "FOUND", r)
            self.assertEqual(r["first"]["sha"], j["truth"]["F"])
            self.assertLessEqual(r["steps_used"], 16)


class SmokePilot(unittest.TestCase):
    F = EP.INVERSE_SMOKE_SHA

    def res(self, status="FOUND", first=None, stopped=""):
        r = {"status": status, "reason": "", "why": "", "steps_used": 12, "builds_used": 3,
             "first": {"sha": first or self.F}}
        return {"results": {"inv-" + self.F[:12]: r}, "stopped": stopped, "calls": {}}

    def test_verdict(self):
        j = "inv-" + self.F[:12]
        self.assertEqual(EP.inverse_campaign_verdict(self.res(), j, self.F), ("PASSED", []))
        st, why = EP.inverse_campaign_verdict(self.res(first="1" * 40), j, self.F)
        self.assertEqual(st, "FAILED")
        self.assertIn("not at F", why[0])
        st, why = EP.inverse_campaign_verdict(self.res(status="BUDGET"), j, self.F)
        self.assertIn("BUDGET", why[0])
        st, why = EP.inverse_campaign_verdict(self.res(stopped="cost rule"), j, self.F)
        self.assertEqual(st, "FAILED")
        self.assertEqual(EP.inverse_campaign_verdict(None, j, self.F)[0], "FAILED")

    def _cmd(self, e2_run_rc=0, **kw):
        d = tempfile.mkdtemp(prefix="r19p-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        calls = []
        doc = self.res(**kw)

        def fake(argv, timeout):
            calls.append(argv)
            if argv[0].endswith("e2_run.py"):
                cd = argv[argv.index("--dir") + 1]
                os.makedirs(os.path.join(cd, "runs"), exist_ok=True)
                with open(os.path.join(cd, "runs", "results.json"), "w") as f:
                    json.dump(doc, f)
                return subprocess.CompletedProcess(argv, e2_run_rc)
            os.makedirs(argv[argv.index("--out") + 1], exist_ok=True)
            return subprocess.CompletedProcess(argv, 0)

        real, EP._run_py = EP._run_py, fake
        try:
            rc = EP.main(["inverse-campaign", "--out", d, "--trusted-regress"])
        finally:
            EP._run_py = real
        with open(os.path.join(d, "pilot.json")) as f:
            return rc, json.load(f), calls

    def test_cmd_passes_and_uses_the_night_s_commands(self):
        rc, rec, calls = self._cmd()
        self.assertEqual((rc, rec["status"], rec["first"]), (0, "PASSED", self.F))
        w, r = calls
        self.assertTrue(w[0].endswith("e2_campaign.py"))
        self.assertEqual(w[1], "inverse")
        self.assertEqual(w[w.index("--only") + 1], self.F[:12])
        for rel in ("k1e2/inverse-set.json", "k1e2/inverse-cost-model.json", "k1e2v3/cases"):
            self.assertIn(os.path.join(CALIB, rel), w)
        self.assertEqual(r[1:2], ["start"])
        self.assertIn("--trusted-regress", r)

    def test_cmd_fails_on_a_wrong_first_or_an_rc(self):
        rc, rec, _ = self._cmd(first="2" * 40)
        self.assertEqual((rc, rec["status"]), (EP.RC_INFRA, "FAILED"))
        rc, rec, _ = self._cmd(e2_run_rc=3)
        self.assertEqual((rc, rec["status"]), (EP.RC_INFRA, "FAILED"))
        self.assertIn("rc 3", rec["why"])


class Kit(unittest.TestCase):
    def bash(self, script: str, cwd=None):
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, cwd=cwd,
                              timeout=60)

    def test_plan_b(self):
        p = self.bash("SUITE_MODULES=(test_a test_b)\n" + _shell_fn("plan_b") + "\nplan_b")
        rows = [ln.split("\t") for ln in p.stdout.splitlines()]
        self.assertEqual([r[0] for r in rows],
                         ["suite.test_a", "suite.test_b", "negatives", "gate.suite",
                          "camp.k1e2-inverse.write", "camp.k1e2-inverse.run",
                          "late.test_builds"])
        self.assertEqual({r[2] for r in rows}, {"0", "1"})        # slot 2 and 3: nothing
        self.assertEqual(dict((r[0], r[1]) for r in rows)["camp.k1e2-inverse.run"], "43200")

    def test_plan_switches_on_the_night(self):
        self.assertIn("if [[ $NIGHT == b ]]; then plan_b; return 0; fi", _shell_fn("plan"))

    def test_night_b_steps(self):
        body = _shell_fn("step_body")
        w = body[body.index("camp.k1e2-inverse.write)"):body.index("camp.k1e2-inverse.run)")]
        for s in ("e2_campaign.py inverse", "--set calib/k1e2/inverse-set.json",
                  "--cost-model calib/k1e2/inverse-cost-model.json",
                  "--cases calib/k1e2v3/cases", 'needs_gate "$S"'):
            self.assertIn(s, w)
        r = body[body.index("camp.k1e2-inverse.run)"):
                 body.index("camp.k3e2-bisect.write)")]       # round r22: the next step
        self.assertEqual(r.count("--trusted-regress"), 2)
        self.assertIn("e2_run.py resume", r)
        self.assertIn("camp.k1e2-inverse.run", KE.INFRA_STEPS)

    def test_night_of_stamp(self):
        fn = _shell_fn("night_of_stamp")
        pre = 'die() { echo "DIE $1" >&2; exit "${2:-1}"; }\n' + fn + "\n"
        with tempfile.TemporaryDirectory() as d:
            new, old, b = (os.path.join(d, x) for x in ("new", "old", "b"))
            for x in (new, old, b):
                os.makedirs(x)
            open(os.path.join(old, "plan.tsv"), "w").close()
            with open(os.path.join(b, "night"), "w") as f:
                f.write("b\n")
            p = self.bash(pre + f'NIGHT_OPT=b; NIGHT=b; night_of_stamp {new}; echo "$NIGHT"')
            self.assertEqual(p.stdout.strip(), "b")
            with open(os.path.join(new, "night")) as f:
                self.assertEqual(f.read(), "b\n")
            p = self.bash(pre + f"NIGHT_OPT=b; NIGHT=b; night_of_stamp {old}")
            self.assertEqual(p.returncode, 2)
            self.assertIn("is night a", p.stderr)
            p = self.bash(pre + f'NIGHT_OPT=""; NIGHT=a; night_of_stamp {b}; echo "$NIGHT"')
            self.assertEqual(p.stdout.strip(), "b")
            p = self.bash(pre + f'NIGHT_OPT=""; NIGHT=a; night_of_stamp {old}; echo "$NIGHT"')
            self.assertEqual(p.stdout.strip(), "a")

    def test_bad_night_option_is_refused(self):
        p = subprocess.run([SH, "status", "--night", "n"], capture_output=True, text=True,
                           timeout=60)        # r22: c is C; r29b: i is I; r29c: j is J; r29e: l is L; r29g: m is M
        self.assertEqual(p.returncode, 2)
        self.assertIn("--night must be a, b, c, d, e, f, g, h, i, j, k, l or m", p.stderr)

    def test_smoke_check_night_b_row(self):
        with tempfile.TemporaryDirectory() as sm:
            ok, lines = KE.smoke_check(sm)
            self.assertFalse(any("inverse-campaign" in ln for ln in lines))
            self.assertIn("(night a)", lines[0])
            with open(os.path.join(sm, "night"), "w") as f:
                f.write("b\n")
            ok, lines = KE.smoke_check(sm)
            row = [ln for ln in lines if "inverse-campaign" in ln]
            self.assertEqual(len(row), 1)
            self.assertTrue(row[0].startswith("FAIL"))
            self.assertIn("NOT RUN", row[0])
        doc = {"status": "PASSED", "reasons": [], "first": EP.INVERSE_SMOKE_SHA,
               "steps_used": 12, "builds_used": 0, "wall_s": 45.0}
        passed, text, _ = KE._smoke_row("inverse-campaign", doc, 0)
        self.assertTrue(passed)
        self.assertIn("FOUND at 44890442398c = F", text)
        self.assertFalse(KE._smoke_row("inverse-campaign", dict(doc, status="FAILED"), 1)[0])


if __name__ == "__main__":
    unittest.main()
