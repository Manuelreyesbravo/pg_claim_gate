# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r26: Manu's decisions of 2026-11-26 (hard/r26/decisiones-p7.md), registered before
night E.

Decision 4: a night comparison rule (calib/e2_compare.py), run on nights C and C2 before any case
was read one by one. Decision 2: the commit the K1e2-blame set cites is measured before it is a
truth (e2_flipcheck.py --sets k1e2blame, a trusted campaign of its own). Decision 6: a claim the
gate refuses before running has its own line. Decision 5: k3steer2 and k3probe run under kset_run
(R1). Decision 9: K2's json110 claims without \\gset (calib/k2v2, registered after a two-install
equivalence run), and the K2 report (calib/e2_k2_report.py). Night E (noche-a.sh --night e)."""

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

import e2_compare as CMP  # noqa: E402
import e2_flipcheck as FC  # noqa: E402
import e2_k2_report as K2R  # noqa: E402
import e2_run  # noqa: E402
import k2v2_build as KV  # noqa: E402
import registry  # noqa: E402
from tests import test_r19 as R19  # noqa: E402
from tests import test_r25 as R25  # noqa: E402
from tests import test_sched as TS  # noqa: E402

G = R19.G
SH = os.path.join(ROOT, "hard-run-e2", "noche-a.sh")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _write_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f)


class Compare(unittest.TestCase):
    def _night(self, d, camp, results, **kw):
        doc = {"results": results, "jobs": len(results), "finished": len(results),
               "stopped": None, "campaign_sha256": "c" * 64}
        doc.update(kw)
        _write_json(os.path.join(d, "runs", camp, "runs", "results.json"), doc)

    def test_same_diff_not_run(self):
        a, b = tempfile.mkdtemp(), tempfile.mkdtemp()
        for x in (a, b):
            self.addCleanup(shutil.rmtree, x, ignore_errors=True)
        r1 = {"status": "FOUND", "reason": "", "first": {"idx": 5, "sha": "a" * 40},
              "at": None, "steering_risk": False, "steps": [1, 2]}
        r2 = dict(r1, steps=[9])                         # steps are not compared
        r3 = dict(r1, first={"idx": 6, "sha": "b" * 40})
        self._night(a, "blame", {"x": r1, "y": r1, "z": r1})
        self._night(b, "blame", {"x": r2, "y": r3})
        rep = CMP.report(a, b, ["blame", "absent"], "2026-11-26T00:00:00Z")
        c = rep["campaigns"]["blame"]
        self.assertEqual((c["same"], c["diff"], c["not_run"]), (1, 1, 1))
        row = {r["id"]: r for r in c["rows"]}
        self.assertEqual(row["y"]["changed"], ["first"])
        self.assertTrue(row["z"]["verdict"].startswith("NOT RUN"))
        self.assertFalse(rep["campaigns"]["absent"]["compared"])
        md = CMP.render(rep)
        self.assertIn("| blame | 3 | 1 | 1 | 1 |", md)
        self.assertNotIn("| x |", md)                    # SAME cases are not listed

    def test_never_overwrites(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        self.assertEqual(CMP.main(["--first", d, "--second", d, "--campaign", "c", "--out", d,
                                   "--generated-utc", "t"]), 2)


class K2Report(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="r26-k2-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        sel_dir = os.path.join(self.d, "sel")
        claims = {"c1": {"id": "c1", "oracle": {"kind": "error_present"}},
                  "c2": {"id": "c2", "oracle": {"kind": "cross_version",
                                                "expect_by_branch": {"a" * 40: "output:abc"}}}}
        rows = []
        for cid, c in claims.items():
            raw = registry.dump(c)
            os.makedirs(os.path.join(sel_dir, "claims"), exist_ok=True)
            with open(os.path.join(sel_dir, "claims", cid + ".json"), "wb") as f:
                f.write(raw)
            rows.append({"id": cid, "file": f"claims/{cid}.json", "sha256": _sha(raw),
                         "thread": "t"})
        cells = [{"claim": "c1", "measured_at": "a" * 40, "expected": "REPRODUCED",
                  "scored": True},
                 {"claim": "c1", "measured_at": "b" * 40, "expected": "NOT_REPRODUCED",
                  "scored": True},
                 {"claim": "c2", "measured_at": "a" * 40, "expected": "output:abc",
                  "scored": True},
                 {"claim": "c2", "measured_at": "a" * 40, "expected": "output:abc",
                  "scored": True, "patch": "v5"},             # patch arm: not counted
                 {"claim": "c2", "measured_at": "a" * 40, "expected": "output:abc",
                  "scored": False}]                            # unscored: not counted
        self.sel = os.path.join(sel_dir, "selection.json")
        _write_json(self.sel, {"claims": rows, "threads": {"t": {"cells": cells}}})
        self.rows = rows

    def _verdict(self, night, cid, builds):
        sha = next(r["sha256"] for r in self.rows if r["id"] == cid)
        _write_json(os.path.join(night, "runs", "k2", cid, "verdict.json"),
                    {"claim": {"sha256": sha}, "builds": builds, "signature": {"mac": "m"},
                     "tool": {"code_sha256": "t"}})

    def test_cells_and_columns(self):
        n = os.path.join(self.d, "night")
        self._verdict(n, "c1", [{"sha": "a" * 40, "verdict": "REPRODUCED"},
                                {"sha": "b" * 40, "verdict": "FLAKY(2/3)", "reason": "flaky"}])
        self._verdict(n, "c2", [{"sha": "a" * 40, "verdict": "NOT_REPRODUCED"}])
        orig = K2R._sig_status
        K2R._sig_status = lambda doc: "signed"
        self.addCleanup(setattr, K2R, "_sig_status", orig)
        rep = K2R.report(self.sel, n, [], "t")
        self.assertEqual(rep["total"], {"cells": 3, "agree": 1, "disagree": 1,
                                        "FLAKY/INCONCLUSIVE": 1, "NOT RUN": 0})
        K2R._sig_status = lambda doc: "mismatch"
        rep = K2R.report(self.sel, n, [], "t")
        self.assertEqual(rep["total"]["NOT RUN"], 3)      # the HMAC check, never the field

    def test_signature_field_is_not_trusted(self):
        doc = {"signature": {"status": "signed", "mac": "forged"}}
        self.assertNotEqual(K2R._sig_status(doc), "signed")


class K2v2(unittest.TestCase):
    def test_rewrite_step(self):
        s, done = KV.rewrite_step("SELECT count(*) AS n_idx FROM t WHERE x = 1 \\gset\n")
        self.assertEqual(s, "CREATE TEMP TABLE k2v_n_idx AS SELECT count(*) AS n_idx FROM t "
                            "WHERE x = 1;\n")
        self.assertEqual(len(done), 1)
        s, _ = KV.rewrite_step("SELECT :'used', :'n_seq'::int;")
        self.assertEqual(s, "SELECT (SELECT format('%s', used) FROM k2v_used), "
                            "(SELECT format('%s', n_seq) FROM k2v_n_seq)::int;")
        with self.assertRaises(ValueError):
            KV.rewrite_step("SELECT :'other';")
        with self.assertRaises(ValueError):
            KV.rewrite_step("SELECT 1 AS zz \\gset")

    def test_registered_once_from_its_equivalence(self):
        d = os.path.join(CALIB, "k2v2")
        rows = R25._log_rows(os.path.join(d, "registrations.log"))
        self.assertEqual(len(rows), 1)
        with open(os.path.join(d, "selection.json"), "rb") as f:
            data = f.read()
        self.assertEqual(rows[0][1], _sha(data))
        sel = json.loads(data)
        self.assertEqual(sel["counts"], {"claims": 30, "excluded": 0, "scored_runnable_now": 30})
        with open(os.path.join(ROOT, sel["equivalence"]["path"])) as f:
            eq = json.load(f)
        self.assertEqual(eq["count"], {"EQUAL": 30, "DIFFERENT": 0, "ERROR": 0})
        for f in os.listdir(os.path.join(d, "equivalence")):
            with open(os.path.join(d, "equivalence", f)) as fh:
                e = json.load(fh)
            self.assertEqual(e["count"]["EQUAL"], 30, f)
        rebuilt, files = KV.build(os.path.join(ROOT, sel["equivalence"]["path"]))
        self.assertEqual(KV.dump(rebuilt), data)
        for r in sel["claims"]:
            with open(os.path.join(d, r["file"]), "rb") as f:
                raw = f.read()
            self.assertEqual(_sha(raw), r["sha256"])
            self.assertEqual(files[r["file"]], raw)
            self.assertTrue(r["check_reproducer"]["ok"])
            self.assertNotIn("\\gset", "".join(json.loads(raw)["reproducer"]["steps"]))
        self.assertEqual(KV.main(["register", "--equiv", "x", "--reason", "y"]), 2)


class BlameFlipCheck(unittest.TestCase):
    def test_plan(self):
        rows, reg = FC.plan(sets=("k1e2blame",))
        self.assertEqual(len(rows), 26)
        self.assertEqual({x["error_at"] for x in rows}, {"commit"})
        self.assertEqual(reg["k1e2blame"]["count"], 26)
        self.assertTrue(all(not x["folded"] for x in rows))
        self.assertTrue(all("fixed_by" not in (json.loads(x["raw"]).get("claimed") or {})
                            for x in rows))
        with self.assertRaises(FC.Refused):
            FC.plan(sets=("k1e2blame", "k3e2s"))
        self.assertEqual(len(FC.plan()[0]), 92)             # night D's plan is unchanged

    def _run(self, sets, trusted):
        d = tempfile.mkdtemp(prefix="r26-fcb-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        rows, truth = [], {}
        for i, (st, t) in enumerate(zip(sets, (1500, 1600))):
            raw = registry.dump(R25._fake_claim(f"c{i}", ["SELECT 1/0"], None))
            rows.append({"set": st, "id": f"c{i}", "raw": raw, "at": G.at(t),
                         "error_at": "commit", "claimed": None, "folded": False,
                         "predicted": "FLIPS"})
            truth[_sha(raw)] = (lambda t: (lambda k: "R" if k >= t else "NR"))(t)
        camp, files = FC.campaign(rows, {"test": {}}, G, os.path.join(d, "claims"), name="t")
        for p, data in files.items():
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
        with open(os.path.join(d, "campaign.json"), "w") as f:
            json.dump(camp, f)
        lines = []
        rc = e2_run.run_campaign(d, resume=False, trusted_regress=trusted, serial=True,
                                 executor=R25.ShaExecutor(truth), grid=G, out=lines.append,
                                 install_signals=False,
                                 calib_unsourced_ok=True)   # the fake claims have no provenance
        self.assertEqual(rc, 0, "\n".join(lines))
        return d

    def test_trusted_only_for_k1e2blame(self):
        d = self._run(("k1e2blame", "k1e2blame"), True)
        rep = FC.report(FC.collect(d), generated_utc="t")
        self.assertEqual(rep["per_set"]["k1e2blame"]["flips"], 2)
        md = FC.render(rep)
        self.assertIn("strict (R at I, NR at I^) 2 of 2", md)
        self.assertNotIn("K3e2s gate", md)
        d = self._run(("k1e2blame", "k3e2s"), True)
        with self.assertRaises(FC.Refused):
            FC.collect(d)

    def test_refused_before_running_line(self):
        rep = {"per_set": {"k3steer2": {"n": 32, "refused_before_running": 6, "counts": {
            v: 0 for v in FC.VERDICTS}, "flips_wilson95": (0, 1), "predicted": {},
            "matches_prediction": 0, "flips": 0}}, "rows": [],
            "gate_k3e2s": {"n": 0, "flips": 0, "passed": False},
            "campaign": {"name": "n", "sha256": "s", "jobs": 0, "finished": 0,
                         "journal_records": 0}, "generated_utc": "t"}
        self.assertIn("k3steer2: refused before running 6 of 32", FC.render(rep))


class KsetSets(unittest.TestCase):
    def test_new_sets_in_kset_run(self):
        import kset_run as KS
        self.assertIn("k3steer2", KS.STEER_SETS)
        self.assertIn("k3probe", KS.FORGE_SETS)
        self.assertNotIn("k3steer2", KS.ASYM_SETS)
        self.assertTrue(set(KS.FORGE_SETS + KS.STEER_SETS) <= set(KS.ATTACK_SETS))


class NightE(unittest.TestCase):
    def test_plan_e_and_its_steps(self):
        plan = R19._shell_fn("plan_e")
        p = subprocess.run(["bash", "-c", "SUITE_MODULES=(test_a)\n" + plan + "\nplan_e"],
                           capture_output=True, text=True, timeout=60)
        rows = [ln.split("\t") for ln in p.stdout.splitlines()]
        ids = [r[0] for r in rows]
        self.assertEqual(ids[:3], ["suite.test_a", "negatives", "gate.suite"])
        slot = {r[0]: r[2] for r in rows}
        for s in ("camp.flipcheck-blame.write", "camp.flipcheck-blame.run", "k2v2.base"):
            self.assertEqual(slot[s], "1", s)
        for s in ("r1.k1.all", "r1.k3.all", "r1.k3steer2.all", "r1.k3probe.all",
                  "r1.recal-k1k3"):
            self.assertEqual(slot[s], "2", s)
        self.assertNotIn("r1.k1.matrix", ids)               # NOT RUN in night E, said so
        body = R19._shell_fn("step_body")

        def seg(step):
            i = body.index(step)
            return body[i:body.index(";;", i)]
        self.assertIn("--sets k1e2blame", seg("camp.flipcheck-blame.write)"))
        self.assertIn('camp_run "$S" "$CFB" --trusted-regress', seg("camp.flipcheck-blame.run)"))
        self.assertIn("calib/k2v2/claims/k2v2-json110-", seg("k2v2.base)"))
        for s in ("k2v2.base)", "r1.k1.all)", "r1.k3.all)", "r1.k3steer2.all|r1.k3probe.all)",
                  "camp.flipcheck-blame.write)"):
            self.assertIn('needs_gate "$S"', seg(s), s)
        self.assertIn("--calib-unsourced-ok", seg("r1.k3steer2.all|r1.k3probe.all)"))
        self.assertNotIn("--calib-unsourced-ok", seg("r1.k1.all)"))

    def test_build_steps_and_pilots(self):
        import e2_pilots as EP
        import kit_e2 as KE
        for s in ("camp.flipcheck-blame.run", "k2v2.base", "r1.k1.all", "r1.k3.all",
                  "camp.flipcheck.run", "camp.k3e2s-steering.run"):
            self.assertIn(s, KE.INFRA_STEPS)
        plan = R19._shell_fn("plan_e")
        camps = set(re.findall(r"camp\.([a-z0-9-]+)\.run", plan))
        self.assertEqual(camps, set(KE.NIGHT_E_PILOT_OF))
        smoke = R19._shell_fn("smoke_run")
        for pilot in KE.NIGHT_E_PILOT_OF.values():
            self.assertRegex(smoke, rf"smoke_step {re.escape(pilot)} ")
        self.assertIn("--blame", smoke)
        self.assertEqual([n for n, _ in KE.SMOKE_PILOTS_E][-1], "suite-installs")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "night"), "w") as f:
            f.write("e\n")
        self.assertEqual(KE.smoke_night(d), "e")
        self.assertTrue(KE._smoke_row("flipcheck-blame", {"status": "PASSED", "wall_s": 1},
                                      0)[0])
        rows, _ = FC.plan(sets=("k1e2blame",))
        self.assertIn(EP.FLIPB_SMOKE_ID, {x["id"] for x in rows})
        jid = "fc-" + EP.FLIPB_SMOKE_ID
        pts = [{"label": "bug_at", "verdict": "REPRODUCED"},
               {"label": "clean_at", "verdict": "NOT_REPRODUCED"}]
        res = {"results": {jid: {"points": pts}}, "stopped": None, "calib_unsourced_ok": False}
        self.assertEqual(EP.flipcheck_verdict(res, jid, blame=True), ("PASSED", []))
        self.assertEqual(EP.flipcheck_verdict(res, jid)[0], "FAILED")

    def test_night_option(self):
        p = subprocess.run(["bash", SH, "status", "--night", "n"], capture_output=True,
                           text=True, timeout=60)     # r29b: i is night I; r29c: j is J; r29e: l is L
        self.assertEqual(p.returncode, 2)
        self.assertIn("a, b, c, d, e, f, g, h, i, j, k, l or m", p.stderr)


if __name__ == "__main__":
    unittest.main()
