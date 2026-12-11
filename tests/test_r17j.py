# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r17j (e2-status.md section 29): nights A 20261114T104324Z and 20261116T013600Z passed
every suite step, then the negatives step failed one test,
tests.test_capability_negatives.SandboxNegative.test_real_sandbox_passes, because inside it
tests.test_sandbox.NegativeControls.test_connection_storm_is_capped ran 57.998 s / 56.787 s
against its bound of 35 s (20 s wall + 5 + STOP_GRACE_S). The same test passes in the suite step
every night (26-30 s). The two runs differ in the install: capabilities.sandbox() gave the real
sandbox run a copy of ~/pg19, whose programs keep the RUNPATH of the original install, which the
sandbox's Landlock layer does not open; inside the sandbox they loaded the host's libpq.

  Harness    the real sandbox run of SandboxNegative uses the suite's own install; the copy is
             only for the plain-subprocess stand-in, which really writes into it
  Message    the storm test's bound is unchanged (P7); its message now carries the run's
             status, limit and notes, so an overrun says where the time went
  Smoke      noche-a.sh smoke runs the night's negatives step without its two slow classes
             (kit_e2.py neg-smoke-ids / neg-smoke-check) and fails on any FAIL or NOT RUN
  K1         k1_oracle records the detail of every non-ok run; statuses and the vacuity rule
             are unchanged
  Resume     noche-a.sh resume / start --stamp warn when gate.suite would re-run with late.*
             records present (G1 itself is unchanged)

Fixtures are real: tests/fixtures/r17j/stamp-20261116T013600Z holds that stamp's
state/gate.suite.rc and three unit records unedited. Tests marked "fails before" fail on
freeze-e2o."""
from __future__ import annotations

import ast
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
KIT = os.path.join(ROOT, "hard-run-e2", "kit_e2.py")
SH = os.path.join(ROOT, "hard-run-e2", "noche-a.sh")
FIX = os.path.join(ROOT, "tests", "fixtures", "r17j", "stamp-20261116T013600Z")
NEGMOD = "tests.test_capability_negatives"
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib", "negatives"))

_spec = importlib.util.spec_from_file_location("kit_e2_r17j", KIT)
KE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(KE)


def _scratch_dir() -> str:
    from tests import _scratch
    return tempfile.mkdtemp(prefix="pcg-r17j-", dir=_scratch.reflink_root())


class SandboxNegativeInstall(unittest.TestCase):
    """capabilities.sandbox(): the real sandbox run on the suite's install, the stand-in on the
    copy (the _pair call is captured; nothing runs)."""

    def setUp(self):
        import capabilities
        import variant
        self.cap, self.variant = capabilities, variant
        self.d = _scratch_dir()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.real = os.path.join(self.d, "pg", "bin")
        self.copy = os.path.join(self.d, "neg", "install-copy", "bin")
        os.makedirs(self.real)
        os.makedirs(self.copy)
        self.calls = []
        for p in (mock.patch.object(capabilities, "PGBIN", self.real),
                  mock.patch.object(capabilities, "RESULTS", os.path.join(self.d, "results")),
                  mock.patch.object(variant, "NEG_HOME", os.path.join(self.d, "neg")),
                  mock.patch.object(capabilities, "_disposable_install", lambda: self.copy)):
            p.start()
            self.addCleanup(p.stop)

    def _pair(self, plant_real=False):
        def fake(name, ids, mutant_names, env=None, current_env=None, mutant_env=None):
            self.calls.append({"env": env or {}, "current_env": current_env or {},
                               "mutant_env": mutant_env or {}})
            if plant_real:
                open(os.path.join(self.real, "pcg-planted"), "w").close()
            return {"name": name, "ids": ids, "runs": {}}
        return mock.patch.object(self.cap, "_pair", fake)

    def test_real_run_gets_the_suites_install_and_the_stand_in_the_copy(self):   # fails before
        with self._pair():
            out = self.cap.sandbox()
        (c,) = self.calls
        cur = {**c["env"], **c["current_env"]}
        mut = {**c["env"], **c["mutant_env"]}
        self.assertEqual(cur.get("PCG_TEST_PGBIN"), self.real)
        self.assertEqual(mut.get("PCG_TEST_PGBIN"), self.copy)
        self.assertNotIn("PCG_NEG_PRELOAD", cur)
        self.assertIn("PCG_NEG_PRELOAD", mut)
        self.assertEqual((out["current_pgbin"], out["mutant_pgbin"]), (self.real, self.copy))
        self.assertIs(out["planted_in_real_install"], False)

    def test_a_planted_file_in_the_real_install_refuses_before_running(self):  # fails before
        open(os.path.join(self.real, "pcg-planted"), "w").close()
        with self._pair(), self.assertRaisesRegex(RuntimeError, "pcg-planted exists"):
            self.cap.sandbox()
        self.assertEqual(self.calls, [])

    def test_a_file_planted_by_the_run_is_recorded(self):                    # fails before
        with self._pair(plant_real=True):
            out = self.cap.sandbox()
        self.assertIs(out["planted_in_real_install"], True)

    def test_the_negative_checks_the_install_it_ran_on(self):                # fails before
        with open(os.path.join(ROOT, "tests", "test_capability_negatives.py")) as f:
            tree = ast.parse(f.read())
        cls = next(n for n in tree.body if isinstance(n, ast.ClassDef)
                   and n.name == "SandboxNegative")
        names = {n.name for n in cls.body if isinstance(n, ast.FunctionDef)}
        self.assertIn("test_real_run_used_the_suites_install", names)


class StormBound(unittest.TestCase):
    """P7: the bound of test_connection_storm_is_capped is the one the nights failed on; only the
    assertion message is new."""

    def _fn(self):
        with open(os.path.join(ROOT, "tests", "test_sandbox.py")) as f:
            tree = ast.parse(f.read())
        for n in ast.walk(tree):
            if isinstance(n, ast.FunctionDef) and n.name == "test_connection_storm_is_capped":
                return n
        self.fail("test_connection_storm_is_capped not found")

    def test_the_bound_is_unchanged_and_the_message_is_new(self):           # fails before
        fn = self._fn()
        src = ast.unparse(fn)
        self.assertIn("sandbox.Limits(wall_s=20, nproc=48)", src)
        calls = [c for c in ast.walk(fn) if isinstance(c, ast.Call)
                 and isinstance(c.func, ast.Attribute) and c.func.attr == "assertLess"
                 and ast.unparse(c.args[0]) == "r.wall_s"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(ast.unparse(calls[0].args[1]), "lim.wall_s + 5 + sandbox_stop_grace()")
        self.assertEqual(len(calls[0].args), 3, "the assertion carries no run facts")

    def test_run_facts_name_status_limit_and_notes(self):                    # fails before
        from pg_claim_gate import sandbox
        from tests import test_sandbox
        r = sandbox.SandboxResult(None, "timeout", "", False, 56.787, "local", 11,
                                  ["wall clock limit 20s reached; run killed",
                                   "PID 1 did not stop in time; namespace killed"], True,
                                  {"name": "wall_s", "elapsed_s": 20.02, "phase": "run"})
        s = test_sandbox._run_facts(r)
        for want in ("status timeout", "56.787", "'elapsed_s': 20.02",
                     "PID 1 did not stop in time"):
            self.assertIn(want, s)
        self.assertLessEqual(len(s), 1000)


class K1Details(unittest.TestCase):
    """k1_oracle keeps the detail of every non-ok run; what decides is unchanged."""

    def _m(self):
        R = types.SimpleNamespace
        return R(builds=[{"sha": "a" * 40, "labels": ["fixed_by"], "verdict": "x"},
                         {"sha": "b" * 40, "labels": ["fixed_by^"], "verdict": "y"}],
                 runs={"a" * 40: [R(status="infra_error", detail="podman? no:\n" + "z" * 900),
                                  R(status="infra_error", detail=""),
                                  R(status="infra_error", detail="setup_error spool")],
                       "b" * 40: [R(status="ok", detail="fine")]})

    def test_details_of_non_ok_runs_per_label(self):                          # fails before
        import k1_oracle
        d = k1_oracle.non_ok_details(self._m())
        self.assertEqual(sorted(d), ["fixed_by"])
        self.assertEqual([r["rep"] for r in d["fixed_by"]], [0, 1, 2])
        self.assertEqual(len(d["fixed_by"][0]["detail"]), 500)
        self.assertEqual(k1_oracle.first_detail(d), "fixed_by rep 0 infra_error: podman? no:")

    def test_statuses_and_the_vacuity_rule_are_unchanged(self):
        import k1_oracle
        self.assertEqual(k1_oracle.not_evaluable(self._m()),
                         "fixed_by: no ok run (3 runs, statuses infra_error)")
        self.assertEqual(k1_oracle.vacuity_refusal(36, 12, 24),
                         "24 of 36 cases not evaluable (more than the pre-declared "
                         f"{k1_oracle.max_not_evaluable(36)}, "
                         f"{k1_oracle.MAX_NOT_EVALUABLE_FRACTION:.0%})")
        self.assertEqual(k1_oracle.vacuity_refusal(36, 35, 1), "")

    def test_a_not_evaluable_case_writes_and_prints_its_reason(self):         # fails before
        import k1_oracle
        d = _scratch_dir()
        self.addCleanup(shutil.rmtree, d, True)
        claim = b'{"case": "c1"}'
        import hashlib
        with open(os.path.join(d, "c1.json"), "wb") as f:
            f.write(claim)
        with open(os.path.join(d, "sel.json"), "w") as f:
            json.dump({"cases": [{"case": "c1", "claim_sha256":
                                  hashlib.sha256(claim).hexdigest()}]}, f)
        out = os.path.join(d, "out")
        buf = io.StringIO()
        with mock.patch.multiple(k1_oracle, SELECTION=os.path.join(d, "sel.json"), CASES=d,
                                 OUT=out, ORACLE_MUTANTS=(),
                                 options=lambda: None), \
                mock.patch.object(k1_oracle.verify, "measure", lambda c, o: self._m()), \
                redirect_stdout(buf), self.assertRaisesRegex(k1_oracle.K1Refused, "vacuity"):
            k1_oracle.run()
        with open(os.path.join(out, "c1.json")) as f:
            row = json.load(f)
        self.assertEqual(row["statuses"]["fixed_by"], ["infra_error"] * 3)
        self.assertEqual(row["non_ok_details"]["fixed_by"][2]["detail"], "setup_error spool")
        self.assertIn("NOT EVALUABLE c1: fixed_by: no ok run", buf.getvalue())
        self.assertIn("  first non-ok run: fixed_by rep 0 infra_error: podman? no:",
                      buf.getvalue())


def _rec(tests):
    return {"names": [], "tests": tests, "env": {}, "wall_s": 1, "started_utc": "x"}


class NegativesSmoke(unittest.TestCase):

    def test_ids_are_every_class_but_the_two_slow_ones(self):                # fails before
        with open(os.path.join(ROOT, "tests", "test_capability_negatives.py")) as f:
            src = f.read()
        every = set(re.findall(r"(?m)^class ([A-Z]\w+)\((?:unittest\.TestCase|_Pair)\):", src))
        ids = KE.neg_smoke_ids(ROOT)
        self.assertEqual(ids, sorted(ids))
        # round r18b (e2-status.md section 33): no class is left out any more
        self.assertEqual({i.rsplit(".", 1)[1] for i in ids}, every)
        self.assertIn(f"{NEGMOD}.SandboxNegative", ids)

    def _check(self, tests, ids=("SandboxNegative", "VerifyRulesNegative")):
        d = _scratch_dir()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "tests"))
        with open(os.path.join(d, "tests", "negatives.json"), "w") as f:
            json.dump(_rec(tests), f)
        with mock.patch.object(KE, "neg_smoke_ids",
                               lambda root: [f"{NEGMOD}.{c}" for c in ids]):
            return KE.neg_smoke_check(d, ROOT)

    def test_the_check_passes_only_a_complete_clean_record(self):            # fails before
        ok_t = [{"id": f"{NEGMOD}.SandboxNegative.test_a", "outcome": "pass"},
                {"id": f"{NEGMOD}.VerifyRulesNegative.test_b", "outcome": "pass"}]
        ok, lines = self._check(ok_t)
        self.assertTrue(ok, lines)
        self.assertRegex(lines[-1], r"^NEGATIVES SMOKE PASSED: 2 tests in 2 classes")
        bad = [dict(ok_t[0], outcome="fail", detail="AssertionError: 56.787 not less than 35.0")]
        ok, lines = self._check(bad + ok_t[1:])
        self.assertFalse(ok)
        self.assertIn(f"  FAIL      {NEGMOD}.SandboxNegative.test_a  AssertionError: 56.787",
                      "\n".join(lines))
        skip = [dict(ok_t[0], outcome="skip", detail="set PCG_NEGATIVES_HOST=1: runs hostile")]
        ok, lines = self._check(skip + ok_t[1:])
        self.assertFalse(ok)
        self.assertIn("outside the known list", "\n".join(lines))
        ok, lines = self._check(ok_t[:1])                       # a class did not run
        self.assertFalse(ok)
        self.assertIn(f"  MISSING   {NEGMOD}.VerifyRulesNegative", "\n".join(lines))
        err = [{"id": f"setUpClass ({NEGMOD}.VerifyRulesNegative)", "outcome": "error",
                "detail": "TimeoutExpired"}]
        ok, lines = self._check(ok_t[:1] + err)                 # recorded, and a FAIL
        self.assertFalse(ok)
        self.assertNotIn("MISSING", "\n".join(lines))
        slow = [{"id": f"{NEGMOD}.K1OracleNegative.test_k", "outcome": "pass"}]
        ok, lines = self._check(ok_t + slow)                    # a slow class ran: refused
        self.assertFalse(ok)
        d = _scratch_dir()
        self.addCleanup(shutil.rmtree, d, True)
        ok, lines = KE.neg_smoke_check(d, ROOT)                 # no record at all
        self.assertFalse(ok)
        self.assertIn("NEGATIVES SMOKE FAILED: no record", lines[-1])

    def test_the_nights_record_fails_the_check_with_its_test(self):          # fails before
        d = _scratch_dir()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "tests"))
        shutil.copy2(os.path.join(FIX, "tests", "negatives.json"), os.path.join(d, "tests"))
        ok, lines = KE.neg_smoke_check(d, ROOT)
        txt = "\n".join(lines)
        self.assertFalse(ok)
        self.assertIn(f"  FAIL      {NEGMOD}.SandboxNegative.test_real_sandbox_passes", txt)

    def _sm(self, d, rc, log):
        rows = ["preflight\t0\t5", "skip-audit\t0\t9"] + (
            [f"negatives\t{rc}\t900"] if rc is not None else [])
        with open(os.path.join(d, "steps.tsv"), "w") as f:
            f.write("\n".join(rows) + "\n")
        with open(os.path.join(d, "skip-audit.log"), "w") as f:
            f.write("SKIP AUDIT PASSED: FAIL 0, NOT RUN outside the known list 0, known 2\n")
        if log is not None:
            with open(os.path.join(d, "negatives.log"), "w") as f:
                f.write(log)
        return KE.smoke_check(d)

    def test_smoke_check_has_a_negatives_row(self):                           # fails before
        with tempfile.TemporaryDirectory() as d:
            ok, lines = self._sm(d, None, None)
        self.assertFalse(ok)
        self.assertIn("FAIL  negatives       NOT RUN", "\n".join(lines))
        bad = (f"  FAIL      {NEGMOD}.SandboxNegative.test_real_sandbox_passes  x\n"
               "NEGATIVES SMOKE FAILED: 30 tests in 12 classes, FAIL 1\n")
        with tempfile.TemporaryDirectory() as d:
            ok, lines = self._sm(d, 1, bad)
        txt = "\n".join(lines)
        self.assertIn("FAIL  negatives       rc 1", txt)
        self.assertIn(f"        | FAIL      {NEGMOD}.SandboxNegative", txt)
        with tempfile.TemporaryDirectory() as d:
            ok, lines = self._sm(d, 0, "NEGATIVES SMOKE PASSED: 30 tests in 12 classes\n")
        self.assertRegex("\n".join(lines), r"(?m)^PASS  negatives       NEGATIVES SMOKE PASSED")

    def test_smoke_dry_run_lists_the_nights_negatives_command(self):         # fails before
        with tempfile.TemporaryDirectory() as d:
            e = dict(os.environ, PCG_E2_RUNS=os.path.join(d, "runs"),
                     PCG_E2_SMOKE=os.path.join(d, "smoke"), PCG_HOME=os.path.join(d, "home"))
            p = subprocess.run([SH, "smoke", "--dry-run"], capture_output=True, text=True,
                               timeout=120, env=e)
        self.assertEqual(p.returncode, 0, p.stderr)
        out = p.stdout
        self.assertIn("negatives (timeout 2400s)", out)
        self.assertLess(out.index("skip-audit (timeout"), out.index("negatives (timeout"))
        self.assertLess(out.index("negatives (timeout"), out.index("rebuild-digest (timeout"))
        line = next(ln for ln in out.splitlines() if "PCG_NEGATIVES_HOST=1" in ln)
        self.assertRegex(line, r"env PCG_NEGATIVES_HOST=1 PCG_NEGATIVES_K1=1 PCG_NEG_HOME=\S+ "
                               r"python3 -I -B -u \S+/kit_e2\.py unit \S+/negatives\.json ")
        for c in KE.neg_smoke_ids(ROOT):
            self.assertIn(" " + c, line)
        # round r18b: the two classes the smoke test used to leave out are on the line
        self.assertIn(f" {NEGMOD}.K1OracleNegative", line)
        self.assertIn(f" {NEGMOD}.OracleRulesNegative", line)

    def _tree(self, d, body):
        root = os.path.join(d, "root")
        for rel in ("hard-run-e2/noche-a.sh", "hard-run-e2/kit_e2.py", "hard-run/kit.py",
                    "tests/__init__.py"):
            os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
            shutil.copy2(os.path.join(ROOT, rel), os.path.join(root, rel))
        with open(os.path.join(root, "tests", "test_capability_negatives.py"), "w") as f:
            f.write(body)
        return root

    FAKE = ("import json, os, unittest\n"
            "class SandboxNegative(unittest.TestCase):\n"
            "    def test_a(self):\n"
            "        with open(os.environ['R17J_OUT'], 'w') as f:\n"
            "            json.dump({k: os.environ.get(k) for k in ('PCG_NEGATIVES_HOST',\n"
            "                       'PCG_NEGATIVES_K1', 'PCG_NEG_HOME')}, f)\n"
            "        self.assertTrue(%s)\n"
            "class K1OracleNegative(unittest.TestCase):\n"
            "    def test_k(self):\n"
            "        open(os.environ['R17J_OUT'] + '.k1', 'w').close()\n")

    def _negsmoke(self, good):
        d = _scratch_dir()
        self.addCleanup(shutil.rmtree, d, True)
        root = self._tree(d, self.FAKE % ("True" if good else "False"))
        env = dict(os.environ, R17J_OUT=os.path.join(d, "env.json"))
        p = subprocess.run([os.path.join(root, "hard-run-e2", "noche-a.sh"), "_negsmoke",
                            os.path.join(d, "sm")], capture_output=True, text=True, timeout=300,
                           env=env)
        return d, p

    def test_negsmoke_runs_the_nights_step_and_classifies_it(self):          # fails before
        d, p = self._negsmoke(True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("NEGATIVES SMOKE PASSED: 2 tests in 2 classes", p.stdout)   # round r18b
        with open(os.path.join(d, "env.json")) as f:
            env = json.load(f)
        self.assertEqual(env, {"PCG_NEGATIVES_HOST": "1", "PCG_NEGATIVES_K1": "1",
                               "PCG_NEG_HOME": os.path.join(d, "sm", "neg")})
        self.assertTrue(os.path.exists(os.path.join(d, "env.json.k1")))    # r18b: K1 class runs
        self.assertTrue(os.path.isfile(os.path.join(d, "sm", "state", "negatives.log")))
        d, p = self._negsmoke(False)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn(f"  FAIL      {NEGMOD}.SandboxNegative.test_a", p.stdout)


class ResumeWarning(unittest.TestCase):

    def _stamp(self, d, rc, late=True):
        os.makedirs(os.path.join(d, "state"))
        os.makedirs(os.path.join(d, "tests"))
        if rc is not None:
            with open(os.path.join(d, "state", "gate.suite.rc"), "w") as f:
                f.write(f"{rc}\n")
        if late:
            shutil.copy2(os.path.join(FIX, "tests", "late.test_builds.json"),
                         os.path.join(d, "tests"))
        return d

    def test_the_nights_stamp_warns(self):                                    # fails before
        lines = KE.resume_warning(FIX)
        self.assertEqual(len(lines), 2, lines)
        self.assertIn("late.test_builds.json", lines[0])
        self.assertIn("state/gate.suite.rc 1", lines[0])
        self.assertIn("noche-a.sh start", lines[1])

    def test_when_it_warns(self):                                             # fails before
        for rc, late, redo, want in ((None, True, "", True), (0, True, "", False),
                                     (0, True, "gate.*", True), (1, False, "", False),
                                     (0, True, "pilot.*", False)):
            with tempfile.TemporaryDirectory() as d:
                got = KE.resume_warning(self._stamp(os.path.join(d, "s"), rc, late), redo)
            self.assertEqual(bool(got), want, (rc, late, redo, got))

    def test_the_kit_says_it_before_the_preflight(self):                      # fails before
        with open(SH) as f:
            sh = f.read()
        body = sh[sh.index("run_kit() {"):]
        self.assertLess(body.index("resume-warn"), body.index('preflight "$S"'))
        start = sh[sh.index("    start)"):]
        self.assertLess(start.index("resume-warn"), start.index("preflight "))
        p = subprocess.run([sys.executable, "-I", "-B", KIT, "resume-warn", FIX],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0)
        self.assertIn("WARNING: this resume re-runs gate.suite", p.stdout)


class Docs(unittest.TestCase):

    def test_status_manu_and_readme_document_round_r17j(self):                # fails before
        with open(os.path.join(ROOT, "e2-status.md")) as f:
            st = f.read()
        if not os.path.exists(os.path.join(ROOT, "hard-run-e2", "MANU-e2.md")):
            self.skipTest("NOT RUN: the operator notes are not in the public export")
        with open(os.path.join(ROOT, "hard-run-e2", "MANU-e2.md")) as f:
            manu = f.read()
        with open(os.path.join(ROOT, "hard-run-e2", "README.md")) as f:
            readme = f.read()
        self.assertIn("## 29. Round r17j", st)
        self.assertIn("Ronda 17j", manu)
        self.assertIn("freeze-e2p", manu)
        self.assertIn("neg-smoke-check", readme)


if __name__ == "__main__":
    unittest.main()
