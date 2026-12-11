# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r18 (e2-status.md section 32; hard/r18/design-v3.md): claim layout v3 and pg_regress
fidelity, after night A's false positive tp-34740b90bc12 (two judged EXPLAIN plans needed an
index create_index.sql makes; layout v2 ran test_setup.sql only).

  Prefix   reproducer.prefix {"schedule": "parallel_schedule", "before": <the claim's test>}:
           the runner replays every earlier group of the build's own schedule as pg_regress
           runs it (one psql per test, groups in batches of 20), psql the only program.
  Psql     regress sessions add -v HIDE_TABLEAM=on -v HIDE_TOAST_COMPRESSION=on, as
           pg_regress_main.c has run every test from 2023-01 to 2026-11.
  PGTZ     the PGTZ literal of the install's own pg_regress (PST8PDT before b8ea0f675f3,
           2024-09-14; America/Los_Angeles after), never a constant.
  Extract  calib/k1_build.claim_prefix; verdict.CLAIM_LAYOUTS has v3, so a v3 claim is
           provenance "full" only when it is exactly the harness's own extraction.

Tests marked "fails before" fail on freeze-e2r. Live runs of the replay need the real sandbox:
hard/r18/pilot.py, run outside the jail."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ROOT, os.path.join(ROOT, "calib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from pg_claim_gate import run, runner_inner, verdict  # noqa: E402
SpecError = run.SpecError

FP_SHA = "34740b90bc123d645a3a71231b765b778bdcf049"


def _claim(before="subselect", path="src/test/regress/sql/subselect.sql", **rep):
    r = {"kind": "sql", "mode": "regress", "setup": [], "setup_policy": "record",
         "steps": ["SELECT 1;\n"], "prefix": {"schedule": "parallel_schedule", "before": before}}
    r.update(rep)
    return {"schema": "pg_claim_gate/claim/v0", "id": "t", "reproducer": r,
            "oracle": {"kind": "output", "match": "correct", "compare": "regress", "blocks": []},
            "notes": json.dumps({"test_file": path, "claim_layout": "v3"})}


class _Inst:
    def __init__(self, rd):
        self.regress_dir, self.bindir, self.flavor, self.prefix = rd, "/x/bin", "cassert", "/x"


class Psql(unittest.TestCase):
    def test_regress_sessions_carry_the_pg_regress_variables(self):          # fails before
        a = runner_inner.regress_psql_args("regression")
        self.assertEqual(a, ["-X", "-a", "-q", "-d", "regression", "-v", "HIDE_TABLEAM=on",
                             "-v", "HIDE_TOAST_COMPRESSION=on"])
        with open(runner_inner.__file__) as f:
            src = f.read()
        # setup and the steps both use it; no regress session keeps the old bare argv
        self.assertEqual(src.count('return ["-X", "-a", "-q", "-d", self.db]'), 0)
        self.assertEqual(src.count('args = ["-X", "-a", "-q", "-d", self.db]'), 0)
        self.assertGreaterEqual(src.count("regress_psql_args(self.db)"), 3)


class ServerConf(unittest.TestCase):
    def test_regress_runs_get_pg_regress_server(self):                         # fails before
        with open(runner_inner.__file__) as f:
            src = f.read()
        self.assertEqual(runner_inner.REGRESS_CONF, ["max_prepared_transactions = 2"])
        self.assertIn('*(REGRESS_CONF if self.mode == "regress" else ["autovacuum = off"])', src)
        self.assertNotIn('"autovacuum = off", "restart_after_crash', src)

    def test_prefix_psql_may_write_results_only(self):                         # fails before
        with open(runner_inner.__file__) as f:
            src = f.read()
        body = src[src.index("    def prefix_replay(self)"):src.index("    def setup(self)")]
        self.assertIn('results = os.path.join(self.builddir, "results")', body)
        self.assertIn("exec_lockdown(\n                                                  "
                      "self.exec_allowed, [results])", body)
        steps = src[src.index("    def psql(self, args"):src.index("    def judged(")]
        self.assertIn("exec_lockdown(self.exec_allowed))", steps)      # steps: nothing


class Pgtz(unittest.TestCase):
    def _rd(self, data: bytes):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "pg_regress"), "wb") as f:
            f.write(data)
        return d

    def test_literal_of_the_install(self):                                     # fails before
        self.assertEqual(run.regress_pgtz(self._rd(b"x\0America/Los_Angeles\0y")),
                         "America/Los_Angeles")
        self.assertEqual(run.regress_pgtz(self._rd(b"x\0PST8PDT\0y")), "PST8PDT")
        self.assertIsNone(run.regress_pgtz(None))

    def test_both_or_neither_is_refused(self):                                 # fails before
        for data in (b"none here", b"America/Los_Angeles\0PST8PDT\0"):
            with self.assertRaises(SpecError):
                run.regress_pgtz(self._rd(data))

    def test_runner_takes_the_spec_value(self):                                # fails before
        with open(runner_inner.__file__) as f:
            src = f.read()
        self.assertIn('PGTZ=self.s.get("pgtz") or "America/Los_Angeles"', src)


class PrefixSpec(unittest.TestCase):
    def setUp(self):
        self.rd = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.rd)
        os.makedirs(os.path.join(self.rd, "sql"))
        with open(os.path.join(self.rd, "parallel_schedule"), "w") as f:
            f.write("# c\ntest: test_setup\n\ntest: a b c\n# x\ntest: subselect d\ntest: e\n")
        for t in ("test_setup", "a", "b", "c", "subselect", "d", "e"):
            open(os.path.join(self.rd, "sql", t + ".sql"), "w").close()

    def test_groups_strictly_before_the_test(self):                            # fails before
        p = run.prefix_spec(_claim(), _Inst(self.rd), True)
        self.assertEqual(p["groups"], [["test_setup"], ["a", "b", "c"]])
        self.assertEqual(p["before"], "subselect")
        self.assertEqual(p["max_concurrent"], 20)

    def test_refusals(self):                                                   # fails before
        cases = [
            (_claim(), True, "untrusted"),
            (_claim(before="a"), False, "another test than the claim's own"),
            (_claim(before="nope", path="src/test/regress/sql/nope.sql"), False, "not in schedule"),
            (_claim(path="contrib/x/sql/subselect.sql"), False, "not a core test path"),
        ]
        for claim, untrusted, why in cases:
            with self.subTest(why), self.assertRaises(SpecError):
                run.prefix_spec(claim, _Inst(self.rd), not untrusted)
        bad = _claim()
        bad["reproducer"]["prefix"]["extra"] = 1
        with self.assertRaises(SpecError):
            run.prefix_spec(bad, _Inst(self.rd), True)
        os.unlink(os.path.join(self.rd, "sql", "b.sql"))
        with self.assertRaises(SpecError):
            run.prefix_spec(_claim(), _Inst(self.rd), True)

    def test_build_spec_carries_prefix_and_pgtz(self):                         # fails before
        with open(os.path.join(self.rd, "pg_regress"), "wb") as f:
            f.write(b"\0PST8PDT\0")
        spec = run.build_spec(_claim(), _Inst(self.rd), "n", trusted_regress=True)
        self.assertEqual(spec["prefix"]["groups"], [["test_setup"], ["a", "b", "c"]])
        self.assertEqual(spec["pgtz"], "PST8PDT")
        self.assertIsNone(run.build_spec(_claim(), _Inst(self.rd), "n",
                                         trusted_regress=True) and None)

    def test_precheck_without_install(self):                                   # fails before
        p = run.prefix_spec(_claim(), run.LocalInstall("/nonexistent/bin"), True, True)
        self.assertIsNone(p["groups"])


class Compare(unittest.TestCase):
    def setUp(self):
        self.rd = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.rd)
        os.makedirs(os.path.join(self.rd, "expected"))
        with open(os.path.join(self.rd, "expected", "t.out"), "wb") as f:
            f.write(b"a\n b\n")
        with open(os.path.join(self.rd, "expected", "t_0.out"), "wb") as f:
            f.write(b"zero\n")

    def _out(self, data):
        p = os.path.join(self.rd, "got.out")
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_exact_and_alternatives_like_pg_regress(self):                     # fails before
        m = runner_inner.prefix_output_matches
        self.assertTrue(m(self.rd, "t", self._out(b"a\n b\n")))
        self.assertTrue(m(self.rd, "t", self._out(b"zero\n")))         # _0 counts (0..9)
        self.assertFalse(m(self.rd, "t", self._out(b"a\nb\n")))        # no diff -w on Linux
        self.assertFalse(m(self.rd, "t", os.path.join(self.rd, "missing.out")))


@unittest.skipUnless(os.path.isdir(os.path.join(os.path.expanduser(
    os.environ.get("PCG_PG_ORIGIN", "~/Proyectos/postgresql")), ".git")) or os.path.isfile(
    os.path.join(os.path.expanduser(os.environ.get("PCG_PG_ORIGIN", "~/Proyectos/postgresql")),
                 "HEAD")), "no PostgreSQL origin tree")
class Extract(unittest.TestCase):
    def test_v3_of_the_false_positive(self):                                   # fails before
        import k1_build as kb
        from pg_claim_gate import builds
        src = builds._origin()
        a = kb.analyse(src, FP_SHA)
        files, prefix, ne = kb.claim_prefix(src, a)
        self.assertEqual((files, prefix, ne),
                         ([], {"schedule": "parallel_schedule", "before": "subselect"}, None))
        claim = kb.make_claim(src, a, "x", files, layout="v3", prefix=prefix)
        self.assertEqual(json.loads(claim["notes"])["claim_layout"], "v3")
        self.assertEqual(verdict.provenance_level(claim), "full")
        with open(os.path.join(ROOT, "calib", "k1e2", "cases", "34740b90bc12.json")) as f:
            v2 = json.load(f)
        self.assertEqual(claim["reproducer"]["steps"], v2["reproducer"]["steps"])
        self.assertEqual(claim["oracle"], v2["oracle"])
        claim["reproducer"]["prefix"]["before"] = "create_index"
        self.assertEqual(verdict.provenance_level(claim), "partial")


class RegistrationV3(unittest.TestCase):
    D = os.path.join(ROOT, "calib", "k1e2v3")

    def test_registered_claims_are_the_files(self):                           # fails before
        import hashlib
        with open(os.path.join(self.D, "registration.json"), "rb") as f:
            raw = f.read()
        reg = json.loads(raw)
        with open(os.path.join(self.D, "registrations.log")) as f:
            last = [ln for ln in f if ln.strip() and not ln.startswith("#")][-1].split("\t")
        self.assertEqual(last[1], hashlib.sha256(raw).hexdigest())
        with open(os.path.join(ROOT, "calib", "k1e2", "registrations.log")) as f:
            sel_last = [ln for ln in f if ln.strip() and not ln.startswith("#")][-1].split("\t")
        self.assertEqual(reg["selection"]["sha256"], sel_last[1])
        self.assertEqual(reg["counts"], {"rows": 128, "claims": 128, "with_prefix": 98,
                                         "not_expressible": 0})
        files = sorted(os.listdir(os.path.join(self.D, "cases")))
        self.assertEqual(files, sorted(r["sha12"] + ".json" for r in reg["claims"]))
        for r in reg["claims"]:
            with open(os.path.join(self.D, "cases", r["sha12"] + ".json"), "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), r["sha256"], r["sha12"])

    def test_v3_claims_differ_from_v2_only_in_setup_and_prefix(self):         # fails before
        for name in sorted(os.listdir(os.path.join(self.D, "cases"))):
            with open(os.path.join(self.D, "cases", name)) as f:
                v3 = json.load(f)
            with open(os.path.join(ROOT, "calib", "k1e2", "cases", name)) as f:
                v2 = json.load(f)
            self.assertEqual(v3["oracle"], v2["oracle"], name)
            for k in set(v3["reproducer"]) | set(v2["reproducer"]):
                if k not in ("setup", "prefix"):
                    self.assertEqual(v3["reproducer"].get(k), v2["reproducer"].get(k), (name, k))
            self.assertEqual(json.loads(v3["notes"])["claim_layout"], "v3")

    def test_the_night_campaign_uses_them(self):                              # fails before
        with open(os.path.join(ROOT, "hard-run-e2", "noche-a.sh")) as f:
            sh = f.read()
        self.assertIn("--cases calib/k1e2v3/cases --range 0:128 --name k1e2v3-twopoint-0-128",
                      sh)


class ReportSlices(unittest.TestCase):
    def test_rows_map_to_whole_slices(self):                                   # fails before
        import e2_report
        self.assertEqual(e2_report._slices_of("core_contrib[0:128]"), ["b", "c"])
        self.assertEqual(e2_report._slices_of("core_contrib[56:128]"), ["c"])
        self.assertEqual(e2_report._slices_of("core_contrib[0:56]"), ["b"])
        self.assertEqual(e2_report._slices_of("core_contrib[10:128]"), ["c"])
        self.assertEqual(e2_report._slices_of("x"), [])


if __name__ == "__main__":
    unittest.main()
