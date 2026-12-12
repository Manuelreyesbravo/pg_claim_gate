# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round 16d (hardening-e1.md section 21.7).

  K1VariantOracles  V1 (verify-r16c seal): the K1 oracle negative loads each oracle mutant's
                    oracles.py by path. Loaded through the real k1_oracle._load_oracles (the real
                    variant.make_variant and swaps), every relative import in oracles.py resolves
                    and the real k1_oracle.run() judges all registered K1 cases on decided
                    --trusted-regress runs (verify.measure stubbed: no builds, no sandbox).
  StableDigest      V2 (verify-r16c seal): verify.observed_sha256 normalizes the window-end
                    sentinel's token as it does the anchors' tokens.
  LostSentinel      N1 (verify-r16c verdict): a lost connection with the postmaster alive still
                    ends the steps window with the sentinel; missing -> log_incomplete; a
                    crashing postmaster (gone after the wait) is skipped.
  Documented        N2 (cli help), hardening 21.7, the contract.
  DirectRunner      real pg19 (~/pg19, or PCG_TEST_PGBIN) through runner_inner.py directly: one
                    claim twice gives one observed digest; pg_terminate_backend(pg_backend_pid())
                    still gets the steps sentinel.

Tests marked "fails before" fail on the round-16c trees (hard/r16d/logs/before-test_r16d-*.log)."""
from __future__ import annotations

import ast
import contextlib
import importlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import cli, oracles, run, runner_inner, verify  # noqa: E402
from pg_claim_gate.run import RunResult, StepResult  # noqa: E402
from tests import test_r16b, test_r16c  # noqa: E402


def _k1():
    for p in (os.path.join(ROOT, "calib"), os.path.join(ROOT, "calib", "negatives")):
        if p not in sys.path:
            sys.path.insert(0, p)
    import k1_oracle
    import mutants
    import variant
    return k1_oracle, mutants, variant


def _decided_run(claim: dict, bug: bool) -> RunResult:
    """A regress run of the claim's steps as the K1 negative's runs are (superuser, regress,
    --trusted-regress, no calibration flag): each judged block prints its expected text, or
    that text plus one line when bug."""
    rep = claim["reproducer"]
    blocks = {b["step"]: b["expected"] for b in claim["oracle"].get("blocks", [])}
    steps = [StepResult(i, t, blocks.get(i, "") + ("bug\n" if bug else ""), [], False)
             for i, t in enumerate(rep.get("steps") or [])]
    return RunResult("ok", "", steps=steps, mode="regress", superuser=True,
                     trusted_regress=True, csv_records=[], hba_lockdown=True)


def _relative_imports(path: str) -> list[tuple[str, str]]:
    """(module, name) of every relative import in path ("" module: from . import name)."""
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read())
    return [(n.module or "", a.name) for n in ast.walk(tree)
            if isinstance(n, ast.ImportFrom) and n.level == 1 for a in n.names]


class K1VariantOracles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k1, cls.mutants, cls.variant = _k1()
        cls.tmp = tempfile.mkdtemp(prefix="pcg-r16d-")
        # only pg_claim_gate is read from a variant (k1_oracle._load_oracles), and an oracle
        # mutant swaps only oracles.py (test_swaps_touch_oracles_only): the copy is kept small
        cls.patches = [mock.patch.object(cls.variant, "VARIANTS", os.path.join(cls.tmp, "v")),
                       mock.patch.object(cls.variant, "COPY", ["pg_claim_gate"]),
                       mock.patch.object(cls.k1, "OUT", os.path.join(cls.tmp, "out"))]
        for p in cls.patches:
            p.start()
        cls.mods = {}
        for n in cls.k1.ORACLE_MUTANTS:
            cls.variant.make_variant(n, cls.mutants.MUTANTS[n]["swaps"])
            cls.mods[n] = cls.k1._load_oracles(n)

    @classmethod
    def tearDownClass(cls):
        for p in cls.patches:
            p.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_swaps_touch_oracles_only(self):
        for n in self.k1.ORACLE_MUTANTS:
            self.assertEqual(list(self.mutants.MUTANTS[n]["swaps"]),
                             ["pg_claim_gate/oracles.py"], n)
            self.assertIn("pg_claim_gate", self.variant.COPY)
            src = os.path.join(self.variant.VARIANTS, n, "pg_claim_gate", "oracles.py")
            with open(src, encoding="utf-8") as f:
                self.assertIn("# MUTANT", f.read(), n)
            self.assertEqual(os.path.realpath(self.mods[n].__file__), os.path.realpath(src))

    def test_every_relative_import_resolves(self):
        # fails before (V1): a module loaded by path has no parent package
        rel = _relative_imports(oracles.__file__)
        self.assertGreaterEqual({m or n for m, n in rel}, {"verdict", "psqlguard", "verify"})
        for n, mod in self.mods.items():
            self.assertEqual(mod.__package__, "pg_claim_gate", n)
            for m, name in rel:
                got = importlib.import_module("." + (m or name), mod.__package__)
                self.assertTrue(m == "" or hasattr(got, name), (n, m, name))

    def test_call_time_imports_run(self):
        # fails before (V1 and V3): each call-time relative import of oracles.py, reached
        claim = test_r16c._regress_claim(True)
        for n, mod in self.mods.items():
            r = test_r16c._regress_run()
            self.assertIs(mod.harness_chose_sql(claim, r), oracles.harness_chose_sql(claim, r), n)
            with mock.patch("pg_claim_gate.verdict.provenance_level", return_value="full"):
                self.assertIs(mod.harness_chose_sql(claim, r), True, n)
            self.assertIn("select", mod._sql_text("select 1"), n)
            c = dict(claim, oracle={"kind": "cross_version", "signature": "x",
                                    "reference": "master"})
            out = mod.cross_version(c, {"master": [test_r16c._regress_run()],
                                        "REL_18_STABLE": [test_r16c._regress_run()]})
            self.assertIn("per_branch", out, n)

    def test_k1_oracle_run_judges_every_case(self):
        # fails before (V1): k1_oracle.run() raised ImportError on the first decided case
        k1 = self.k1

        def measure(claim, opts):
            self.assertIs(opts.trusted_regress, True)
            self.assertIs(opts.calib_unsourced_ok, False)
            m = verify.Measured()
            for i, (lab, bug) in enumerate((("fixed_by^", True), ("fixed_by", False))):
                runs = [_decided_run(claim, bug) for _ in range(3)]
                v, why = verify.build_verdict([oracles.evaluate(claim, r) for r in runs])
                m.builds.append({"sha": f"s{i}", "labels": [lab], "install": {"prefix": "x"},
                                 "build_error_class": "", "verdict": v, "reason": why})
                m.runs[f"s{i}"] = runs
            return m
        with mock.patch.object(k1.verify, "measure", measure), \
                contextlib.redirect_stdout(io.StringIO()):
            s = k1.run()
        with open(k1.SELECTION) as f:
            n = len(json.load(f)["cases"])
        self.assertEqual(n, 36)
        self.assertEqual((s["selected"], s["evaluated"], s["not_evaluable"]), (n, n, []))
        self.assertEqual(s["current_matches_measure"], n)
        with open(os.path.join(k1.OUT, "summary.json")) as f:
            rows = json.load(f)["rows"]
        for r in rows:
            for k in ["current"] + k1.ORACLE_MUTANTS:
                self.assertIn(r[k]["F^"], ("REPRODUCED", "NOT_REPRODUCED"), (r["case"], k))
                self.assertIn(r[k]["F"], ("REPRODUCED", "NOT_REPRODUCED"), (r["case"], k))
        # every case is decided by the package module: F^ shows the bug, F does not
        cur = s["numbers"]["current"]
        self.assertEqual((cur["TP"], cur["TN"]), (n, n), cur)


class StableDigest(unittest.TestCase):
    LOG = ("LOG:  statement: /* pcg-a-{a}-s0 */;\nLOG:  statement: select 1;\n"
           "LOG:  statement: SELECT 'pcg-end-{e}-steps';\n")

    def digest(self, a, e, extra=""):
        return verify.observed_sha256(RunResult("ok", "", log_steps=self.LOG.format(a=a, e=e)
                                                + extra))

    def test_sentinel_token_is_normalized(self):
        # fails before (V2): the sentinel's fresh token changed the digest of every rep
        self.assertEqual(self.digest("1" * 16, "2" * 16), self.digest("3" * 16, "4" * 16))
        self.assertTrue(verify._ANCHOR_RE.search("SELECT 'pcg-end-" + "f" * 16 + "-setup';"))

    def test_other_text_still_counts(self):
        self.assertNotEqual(self.digest("1" * 16, "2" * 16),
                            self.digest("1" * 16, "2" * 16, "LOG:  statement: select 2;\n"))
        # the label is kept, only the token goes
        self.assertNotEqual(self.digest("1" * 16, "2" * 16),
                            verify.observed_sha256(RunResult("ok", "", log_steps=self.LOG.format(
                                a="1" * 16, e="2" * 16).replace("-steps'", "-setup'"))))


class _GonePM:
    """A postmaster that exits during the runner's wait after a lost connection."""
    pid = 4243

    def __init__(self):
        self.waits, self.dead = [], False

    def poll(self):
        return 0 if self.dead else None

    def wait(self, timeout=None):
        self.waits.append(timeout)
        self.dead = True
        return 0


class _StuckPM(test_r16c._AlivePM):
    def __init__(self):
        self.waits = []

    def wait(self, timeout=None):
        self.waits.append(timeout)
        raise subprocess.TimeoutExpired("postgres", timeout)


class LostSentinel(unittest.TestCase):
    """A real Runner and its log files (test_r16c._runner), a fake psql."""

    def setUp(self):
        self.d = test_r16c._shm()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.rn = test_r16c._runner(self.d)
        self.sent = []

    def fake_psql(self, logs: bool):
        def psql(args, script, tag, timeout, user="postgres", pgoptions=None):
            self.sent.append((tag, user, script))
            if logs:                         # what the collector writes for the statement
                for p in (self.rn.log, self.rn.csv):
                    with open(p, "ab") as f:
                        f.write(b"LOG:  statement: " + script.strip().encode() + b"\n")
            return "", 0, False
        return psql

    def test_lost_with_the_postmaster_alive_sends_it(self):
        # fails before (N1): a lost connection skipped the sentinel whatever the postmaster did
        self.rn.pm = _StuckPM()
        self.rn.psql = self.fake_psql(True)
        self.assertTrue(self.rn.log_sentinel("steps", True))
        self.assertEqual(self.rn.res["log_sentinels"], {"steps": "seen"})
        self.assertEqual([t[0] for t in self.sent], ["end-steps"])
        self.assertEqual(self.rn.pm.waits, [10])
        # settle_log does not wait for the postmaster a second time
        self.rn.settle_log(True)
        self.assertEqual(self.rn.pm.waits, [10])

    def test_lost_and_missing_is_log_incomplete(self):
        # fails before (N1)
        self.rn.pm = _StuckPM()
        self.rn.psql = self.fake_psql(False)
        with mock.patch.object(runner_inner, "LOG_END_WAIT_S", 0.3):
            self.assertFalse(self.rn.log_sentinel("steps", True))
        self.assertEqual(self.rn.res["log_sentinels"], {"steps": "missing"})
        self.assertIn("steps end sentinel not in", self.rn.res["log_incomplete"][0])

    def test_lost_and_psql_refused_is_log_incomplete(self):
        # fails before (N1): the sentinel session could not run at all
        self.rn.pm = _StuckPM()

        def psql(args, script, tag, timeout, user="postgres", pgoptions=None):
            self.sent.append(tag)
            return "", 2, False
        self.rn.psql = psql
        self.assertFalse(self.rn.log_sentinel("steps", True))
        self.assertEqual(self.sent, ["end-steps"])
        self.assertIn("psql rc 2", self.rn.res["log_incomplete"][0])

    def test_crash_is_skipped(self):
        # the postmaster exits during the wait (restart_after_crash = off): skipped, as before
        self.rn.pm = _GonePM()
        self.rn.psql = self.fake_psql(False)
        self.assertTrue(self.rn.log_sentinel("steps", True))
        self.assertEqual(self.sent, [])
        self.assertEqual(self.rn.res["log_sentinels"], {"steps": "skipped: postmaster gone"})
        self.assertNotIn("log_incomplete", self.rn.res)

    def test_postmaster_exiting_while_sent_is_skipped(self):
        # a crash that takes longer than the wait: the sentinel fails, the postmaster is gone
        self.rn.pm = _StuckPM()

        def psql(args, script, tag, timeout, user="postgres", pgoptions=None):
            self.sent.append(tag)
            self.rn.pm.poll = lambda: 0
            return "", 2, False
        self.rn.psql = psql
        self.assertTrue(self.rn.log_sentinel("steps", True))
        self.assertEqual(self.rn.res["log_sentinels"], {"steps": "skipped: postmaster gone"})
        self.assertNotIn("log_incomplete", self.rn.res)

    def test_not_lost_keeps_the_16c_rule(self):
        # no lost connection: no wait for the postmaster; a missing sentinel is log_incomplete
        self.rn.pm = _StuckPM()
        self.rn.psql = self.fake_psql(False)
        with mock.patch.object(runner_inner, "LOG_END_WAIT_S", 0.3):
            self.assertFalse(self.rn.log_sentinel("setup"))
        self.assertEqual(self.rn.pm.waits, [])
        self.rn.pm = None
        self.assertTrue(self.rn.log_sentinel("steps"))
        self.assertEqual(self.rn.res["log_sentinels"]["steps"], "skipped: postmaster gone")


class Documented(unittest.TestCase):
    def test_cli_help_states_the_superuser_effect(self):
        # fails before (N2): the help said "(no other effect)"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), self.assertRaises(SystemExit):
            cli.main(["check", "--help"])
        h = re.sub(r"-\s+", "-", " ".join(buf.getvalue().split()))   # argparse wraps at '-'
        self.assertNotIn("no other effect", h)
        self.assertIn("superuser-untrusted rule", h)
        self.assertIn("--trusted-regress", h)

    def test_section_21_7(self):
        with open(os.path.join(ROOT, "hardening-e1.md")) as f:
            h = f.read()
        sec = h.split("\n### 21.7", 1)
        self.assertEqual(len(sec), 2, "hardening-e1.md has no section 21.7")
        for s in ("_load_oracles", "pcg-end-", "pg_terminate_backend", "harness_chose_sql",
                  "test_resume_after_poweroff"):
            self.assertIn(s, sec[1], s)
        with open(os.path.join(ROOT, "contract.md")) as f:
            self.assertIn("v0.1.15", f.read())


def direct_as_run(c) -> RunResult:
    """test_r16b.direct with the run directory named as run.run_claim names it (pcg-run-r<rep>-,
    which verify.observed_sha256 normalizes), on the same private cluster and runner."""
    real = tempfile.mkdtemp

    def mkdtemp(prefix=None, dir=None, **kw):
        return real(prefix="pcg-run-r0-" if prefix == "pcg-r16b-" else prefix, dir=dir, **kw)
    with mock.patch.object(test_r16b.tempfile, "mkdtemp", mkdtemp):
        return test_r16b.direct(c)[0]


@unittest.skipUnless(not test_r16b._direct_ok(), test_r16b._direct_ok() or "x")
class DirectRunner(unittest.TestCase):
    def test_one_claim_twice_one_digest(self):
        # fails before (V2): the steps sentinel's token differs between the two runs. The claim
        # of test_verify.Integration.test_observed_digest_tells_outputs_apart (outside only).
        c = test_r16b.claim(["select 1;"], {"kind": "error_absent"})
        r1, r2 = direct_as_run(c), direct_as_run(c)
        for r in (r1, r2):
            self.assertEqual(r.status, "ok", r.detail)
            self.assertEqual(r.evidence.get("log_sentinels"), {"setup": "seen", "steps": "seen"})
            self.assertIn("pcg-end-", r.log_steps)
        self.assertNotEqual(r1.log_steps, r2.log_steps)
        self.assertEqual(verify.observed_sha256(r1), verify.observed_sha256(r2))
        r3 = direct_as_run(test_r16b.claim(["select 2;"], {"kind": "error_absent"}))
        self.assertNotEqual(verify.observed_sha256(r1), verify.observed_sha256(r3))

    def test_terminated_session_still_gets_the_sentinel(self):
        # fails before (N1, verify-r16c verdict V3 probe A): "skipped: connection lost ..."
        c = test_r16b.claim(["select 1/0;", "select pg_terminate_backend(pg_backend_pid());"],
                            {"kind": "error_present", "sqlstate": "22012", "step": 0})
        r, _ = test_r16b.direct(c)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertTrue(r.steps[1].lost_connection)
        self.assertEqual(r.evidence.get("log_sentinels"), {"setup": "seen", "steps": "seen"})
        self.assertIs(oracles.evaluate(c, r).fired, True)

    def test_terminated_after_suppressing_is_log_incomplete(self):
        # fails before (N1): the lost connection hid a steps window that was never proven
        c = test_r16b.claim(["select 1/0;", "alter role postgres reset log_statement;",
                             "select pg_terminate_backend(pg_backend_pid());"],
                            {"kind": "error_present", "sqlstate": "22012", "step": 0},
                            superuser=True)
        r, _ = test_r16b.direct(c)
        self.assertEqual(r.status, run.LOG_INCOMPLETE, r.detail)
        self.assertEqual(r.evidence["log_sentinels"], {"setup": "seen", "steps": "missing"})
        self.assertEqual(oracles.evaluate(c, r).reason, "log incomplete")


if __name__ == "__main__":
    unittest.main()
