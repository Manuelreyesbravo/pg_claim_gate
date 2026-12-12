# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r17l (e2-status.md section 31): the first night A that measured (20261118T185202Z).

  Slot 3   s2.patched-build ended INFRA: pilot.tree-b (slot 1) checked out bd65cb3c in
           rg-master-cassert between the patched build's acquire_sha and its snapshot_tree
           (slot 2, in parallel). The steps that COPY a warm tree now run in slot 3, alone,
           after slots 1 and 2 have both ended.
  Report   calib/e2_report.py twopoint: the design-e2 8.2 numbers of one campaign with the E1
           definitions, after checking every input against the others.
  Suite    pilots/base-suite recorded MEASURED (0.6 s, step rc 0) for a pg_regress that bailed
           out: psql loaded the system libpq ("undefined symbol: PQservice"). The pilot now
           sets LD_LIBRARY_PATH to the install's lib and counts only an exit 0.

The fixture tests/fixtures/r17l/k1e2-twopoint-5 is five jobs of that night, copied by
tests/fixtures/r17l/make_fixture.py (check files byte for byte). Tests marked "fails before"
fail on freeze-e2q."""
from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CALIB = os.path.join(ROOT, "calib")
for _p in (ROOT, CALIB):
    if _p not in sys.path:
        sys.path.insert(0, _p)

SH = os.path.join(ROOT, "hard-run-e2", "noche-a.sh")
FX = os.path.join(ROOT, "tests", "fixtures", "r17l", "k1e2-twopoint-5")
CLAIMS = os.path.join(CALIB, "k1e2", "cases")
REPORT = os.path.join(CALIB, "e2_report.py")


def _plan(src: str) -> list:
    m = re.search(r"(?s)\nplan\(\) \{\n(.*?)\n\}\n", src)
    return re.findall(r"printf '([^\\]+)\\t(\d+)\\t(\d)\\n'", m.group(1))


class SlotThree(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(SH) as f:
            cls.src = f.read()
        cls.plan = _plan(cls.src)

    def test_copy_steps_are_in_slot_3(self):                                 # fails before
        slots = {i: s for i, _t, s in self.plan}
        self.assertEqual(slots["pilot.reflink"], "3")
        self.assertEqual(slots["s2.patched-build"], "3")
        self.assertEqual(sorted(i for i, _t, s in self.plan if s == "3"),
                         ["pilot.reflink", "s2.patched-build"])

    def test_slot_3_runs_after_both_slots(self):                             # fails before
        body = self.src[self.src.index("\nrun_kit() {"):]
        body = body[:body.index("\n}\n")]
        self.assertIn("    run_slot 3\n", body)
        self.assertLess(body.index('wait "$LANE2_PID"'), body.index("    run_slot 3\n"))
        self.assertLess(body.index("    run_slot 1\n"), body.index("    run_slot 3\n"))
        self.assertEqual(body.count("run_slot 3"), 1)
        self.assertNotIn("( run_slot 3 )", body)

    def test_every_tree_copy_pilot_runs_in_slot_3(self):                     # fails before
        # the principle, not the two names: a pilot whose command calls snapshot_tree copies
        # a warm tree, so its night step must be in slot 3
        with open(os.path.join(CALIB, "e2_pilots.py")) as f:
            tree = ast.parse(f.read())
        copiers = set()
        for fn in tree.body:
            if isinstance(fn, ast.FunctionDef) and fn.name.startswith("cmd_"):
                if "snapshot_tree" in ast.unparse(fn):
                    copiers.add(fn.name[4:].replace("_", "-"))
        self.assertEqual(copiers, {"reflink", "patched-build"})
        steps = {}
        for m in re.finditer(r"(?m)^        ([a-z0-9.\-]+)\)\n((?:            .*\n)+)", self.src):
            steps[m.group(1)] = m.group(2)
        slots = {i: s for i, _t, s in self.plan}
        for sub in copiers:
            users = [i for i, b in steps.items() if f"e2_pilots.py {sub} " in b]
            self.assertTrue(users, sub)
            for i in users:
                self.assertEqual(slots.get(i), "3", (sub, i))

    def test_snapshot_tree_has_no_other_caller(self):
        # a new caller of snapshot_tree must be placed by the same rule: this lists them all
        found = set()
        for d in ("calib", "pg_claim_gate", "bin", "hard-run-e2"):
            for dp, dns, fns in os.walk(os.path.join(ROOT, d)):
                dns[:] = [x for x in dns if x != "__pycache__"]
                for fn in fns:
                    if fn.endswith(".py"):
                        p = os.path.join(dp, fn)
                        with open(p, errors="replace") as f:
                            if "snapshot_tree(" in f.read():
                                found.add(os.path.relpath(p, ROOT))
        self.assertEqual(found, {"calib/e2_pilots.py", "pg_claim_gate/builds.py"})

    def test_dry_run_labels_slot_3(self):                                    # fails before
        self.assertIn('3) echo "-- slot 3: alone, after slots 1 and 2 (steps that copy a warm '
                      'tree)" ;;', self.src)
        self.assertIn("for lane in 0 1 2 3; do", self.src)


class Report(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _run(self, d, out=None, *extra):
        out = out or os.path.join(self.tmp.name, "out")
        p = subprocess.run([sys.executable, "-I", "-B", REPORT, "twopoint", "--dir", d,
                            "--out", out, "--claims", CLAIMS, *extra],
                           capture_output=True, text=True, timeout=600)
        return p, out

    def _copy(self):
        d = os.path.join(self.tmp.name, "camp")
        shutil.copytree(FX, d)
        return d

    def test_numbers_of_the_fixture(self):                                   # fails before
        import k1_run
        p, out = self._run(FX)
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(os.path.join(out, "results.json")) as f:
            rep = json.load(f)
        rt = rep["rates"]
        self.assertEqual((rt["n"], rt["TP"], rt["FN"], rt["FP"], rt["TN"]), (5, 3, 1, 1, 2))
        self.assertEqual((rt["undecided_at_F^"], rt["undecided_at_F"]), (1, 2))
        self.assertEqual(rt["recall_all"], 0.6)
        self.assertEqual(rt["recall_decided"], 0.75)
        self.assertEqual(rt["precision_decided"], 0.75)
        self.assertEqual(rt["precision_all"], 0.5)
        self.assertEqual(rt["specificity_decided"], 0.6667)
        self.assertEqual(rt["recall_all_wilson95"], k1_run.wilson(3, 5))
        self.assertEqual(rep["rate_definitions"], k1_run.RATE_DEFS)
        fb = {r["case"]: r["fixed_by"] for r in rep["cases"]}
        self.assertEqual(fb, {"3b120b1e94dd": "CONFIRMED", "0f93ebb3112d": "WRONG",
                              "acaa100f9a0c": "UNTESTED", "34740b90bc12": "WRONG",
                              "d388e1d7f046": "UNTESTED"})
        self.assertEqual(rep["fixed_by"], {"CONFIRMED": 1, "UNTESTED": 2, "WRONG": 2})
        self.assertEqual(rep["steering"]["n"], 5)
        self.assertEqual({k: v["status"] for k, v in rep["slices"].items()},
                         {"a'": "NOT RUN", "b": "NOT RUN", "c": "MEASURED", "d": "NOT RUN"})
        self.assertEqual(rep["rerun_same"]["status"], "NOT RUN")
        self.assertEqual(rep["cpu"]["status"], "NOT RECORDED")
        self.assertEqual(rep["wall"]["check_runs_s"]["n"], 10)

    def test_markdown_prose_fits_100_columns(self):                          # fails before
        p, out = self._run(FX)
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(os.path.join(out, "results.md")) as f:
            md = f.read()
        for ln in md.splitlines():
            if not ln.startswith(("|", "#")):
                self.assertLessEqual(len(ln), 100, ln)
        self.assertIn("| (b) | E1-56 (ranks 0-55) | NOT RUN |", md)

    def _refused(self, d, *extra):
        p, out = self._run(d, None, *extra)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("REFUSED (nothing written)", p.stderr)
        self.assertFalse(os.path.exists(out))
        return p.stderr

    def test_a_changed_check_file_is_refused(self):                          # fails before
        d = self._copy()
        cd = os.path.join(d, "runs", "checks")
        f = os.path.join(cd, sorted(os.listdir(cd))[0])
        with open(f, "rb") as fh:
            b = fh.read()
        with open(f, "wb") as fh:
            fh.write(b.replace(b'"wall_s": ', b'"wall_s":  ', 1))
        self.assertIn("does not match its sha256", self._refused(d))

    def test_results_disagreeing_with_the_journal_is_refused(self):          # fails before
        d = self._copy()
        rp = os.path.join(d, "runs", "results.json")
        with open(rp) as f:
            res = json.load(f)
        pt = [x for x in res["results"]["tp-34740b90bc12"]["points"]
              if x["label"] == "clean_at"][0]
        pt["verdict"] = "NOT_REPRODUCED"
        with open(rp, "w") as f:
            json.dump(res, f)
        self.assertIn("results.json and the journal disagree", self._refused(d))

    def test_a_changed_campaign_is_refused(self):                            # fails before
        d = self._copy()
        cp = os.path.join(d, "campaign.json")
        with open(cp, "a") as f:
            f.write("\n")
        self.assertIn("journal start names campaign", self._refused(d))

    def test_another_selection_is_refused(self):                             # fails before
        sel = os.path.join(self.tmp.name, "selection.json")
        with open(os.path.join(CALIB, "k1e2", "selection.json")) as f:
            doc = json.load(f)
        with open(sel, "w") as f:
            json.dump(doc, f)
        self.assertIn("campaign registered from selection",
                      self._refused(FX, "--selection", sel))


class BaseSuite(unittest.TestCase):
    # the night's own record: pilots/base-suite/pilot.json of 20261118T185202Z
    NIGHT_TAIL = ["# using temp instance on port 65312 with PID 14",
                  "/home/manu/lab-pg/report-gate/inst/bd65cb3cd48a-fea428f9/bin/psql: symbol "
                  "lookup error: /home/manu/lab-pg/report-gate/inst/bd65cb3cd48a-fea428f9/bin/"
                  "psql: undefined symbol: PQservice", "Bail out!"]

    def setUp(self):
        import e2_pilots
        self.P = e2_pilots

    def test_status_counts_only_exit_0(self):                                # fails before
        self.assertEqual(self.P.base_suite_status("ok", 0), "MEASURED")
        self.assertEqual(self.P.base_suite_status("ok", 2), "SUITE_FAILED")   # the night's
        self.assertEqual(self.P.base_suite_status("ok", 1), "SUITE_FAILED")
        self.assertEqual(self.P.base_suite_status("timeout", None), "INFRA")

    def test_env_points_the_loader_at_the_install(self):                     # fails before
        inst = type("I", (), {"prefix": "/x/inst/bd65cb3cd48a-fea428f9"})()
        env = self.P.base_suite_env(inst, "/w")
        self.assertEqual(env["LD_LIBRARY_PATH"], "/x/inst/bd65cb3cd48a-fea428f9/lib")
        self.assertEqual(env["PG_REGRESS_SOCK_DIR"], "/w/sock")

    def test_the_night_record_is_not_a_wall_time(self):                     # fails before
        # replay the night: a sandbox that ended ok around a pg_regress exit 2
        rec = {}
        calls = {}

        class R:
            status, returncode, notes, mountns = "ok", 2, [], True
            output = "\n".join(self.NIGHT_TAIL)

        def fake_run(argv, **kw):
            calls.update(kw)
            return R()
        import pg_claim_gate.sandbox as sb
        from pg_claim_gate import builds as b
        meta = {"regress_dir": "/r", "prefix": "/x/inst/k", "bindir": "/x/inst/k/bin"}
        with tempfile.TemporaryDirectory() as d, \
                unittest.mock.patch.object(sb, "run", fake_run), \
                unittest.mock.patch.object(self.P, "cached_master_ref",
                                           lambda sha, b=None: {"meta": meta, "key": "k"}), \
                unittest.mock.patch.object(b, "_from_meta", lambda m, c: type(
                    "I", (), {"prefix": "/x/inst/k", "bindir": "/x/inst/k/bin",
                              "regress_dir": "/r"})()):
            a = type("A", (), {"out": d, "sha": "bd65cb3cd48a7a5ce48b26f8031ad3968efed87e",
                               "tree": None})()
            rc = self.P.cmd_base_suite(a)
            with open(os.path.join(d, "pilot.json")) as f:
                rec = json.load(f)
        self.assertNotEqual(rc, self.P.RC_OK)
        self.assertEqual(rec["status"], "SUITE_FAILED")
        self.assertEqual(calls["env"]["LD_LIBRARY_PATH"], "/x/inst/k/lib")


if __name__ == "__main__":
    unittest.main()
