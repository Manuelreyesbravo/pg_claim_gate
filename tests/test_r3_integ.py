# SPDX-License-Identifier: Apache-2.0
"""Hardening round 3, integrator: cross-package checks.
Run: python3 -m unittest tests.test_r3_integ

Each test fails on the round-2 freeze (hard/pre-r3) or on the round-3 package fixes, and passes
now; see hardening-e1.md section 7."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.environ.get("PCG_TEST_PKG_ROOT",
                      os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import run, sandbox  # noqa: E402

# generated files the suite and the contract read: they must ship with the tree
GENERATED = ("calib/recal/report-k1k3.md", "calib/recal/report-new.md",
             "calib/k3steer/static.json", "calib/k3forge/static.json",
             "calib/k1/results.json", "calib/k3/results.json",
             "pg_claim_gate/data/steering_catalog.json", "pg_claim_gate/data/steering_build.py")


def ignored(paths):
    """Paths the tree's allowlist .gitignore would leave untracked (git check-ignore in a
    scratch repository holding only that .gitignore)."""
    git = shutil.which("git")
    if git is None:
        raise unittest.SkipTest("NOT RUN: git not installed")
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(os.path.join(ROOT, ".gitignore"), os.path.join(d, ".gitignore"))
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                   HOME=d)
        subprocess.run([git, "init", "-q", d], check=True, env=env, capture_output=True)
        p = subprocess.run([git, "-C", d, "check-ignore", "--stdin"], input="\n".join(paths),
                           capture_output=True, text=True, env=env)
        return sorted(x for x in p.stdout.splitlines() if x)


class ShippedFiles(unittest.TestCase):
    """Attack finding (round 3): the allowlist .gitignore left the generated recal reports and
    static scans untracked, so a tree built from git would lack them."""

    def test_generated_calibration_files_are_tracked(self):
        self.assertEqual(ignored(GENERATED), [])

    def test_fixtures_and_data_are_tracked(self):
        paths = []
        for top in ("tests/fixtures", "pg_claim_gate/data", "calib/cases"):
            for root, _dirs, files in os.walk(os.path.join(ROOT, top)):
                if "__pycache__" in root:
                    continue
                paths += [os.path.relpath(os.path.join(root, f), ROOT) for f in files]
        self.assertTrue(paths)
        self.assertEqual(ignored(paths), [])



class _Stop(Exception):
    pass


def captured_sandbox_call(claim, flavor):
    """kwargs run.run_claim passes to sandbox.run (the call is stopped there)."""
    seen = {}

    def fake(argv, **kw):
        seen.update(kw, argv=argv)
        raise _Stop()
    old = run.sandbox.run
    run.sandbox.run = fake
    try:
        inst = run.LocalInstall("/nonexistent/pcg-inst/bin", flavor=flavor)
        try:
            run.run_claim(claim, inst)
        except _Stop:
            pass
    finally:
        run.sandbox.run = old
    return seen


def claim(steps, **orc):
    return {"reproducer": {"kind": "sql", "steps": steps}, "oracle": orc}


class RunnerHostSide(unittest.TestCase):
    def test_san_runs_bind_back_the_symbolizers(self):
        # sandbox package: the program dirs are empty inside, so the sanitizer runtime's
        # symbolizer (runner_inner.exec_allowlist names it) must be passed as bins
        kw = captured_sandbox_call(claim(["select 1;"], kind="error_present", sqlstate="22012"),
                                   "san")
        self.assertIn("argv", kw)
        self.assertIn("llvm-symbolizer", list(kw.get("bins") or ()))
        self.assertIn("addr2line", list(kw.get("bins") or ()))
        kw = captured_sandbox_call(claim(["select 1;"], kind="error_present", sqlstate="22012"),
                                   "cassert")
        self.assertNotIn("llvm-symbolizer", list(kw.get("bins") or ()))

    def test_differential_query_refused_on_the_host(self):
        # guard package X21: the live case that swallowed the end markers on hard/pre-r3
        # (atk/x21_live.pre.log) is refused before any sandbox starts
        c = claim(["create table t(a int);", "select a from t where a > 10 /*\n-- */"],
                  kind="differential", settings_a={"enable_seqscan": "on"},
                  settings_b={"enable_seqscan": "off"}, q1=1)
        with self.assertRaises(run.SpecError) as cm:
            run.build_spec(c, run.LocalInstall("/nonexistent/bin"), "n0")
        self.assertIn("comment", str(cm.exception))
        c2 = claim(["select 1;", "select 1) r) s; select (1"], kind="differential", q1=0, q2=1)
        with self.assertRaises(run.SpecError):
            run.build_spec(c2, run.LocalInstall("/nonexistent/bin"), "n0")
        ok = claim(["create table t(a int);", "select a from t where a > 10;"],
                   kind="differential", settings_a={"enable_seqscan": "on"},
                   settings_b={"enable_seqscan": "off"}, q1=1)
        self.assertEqual(run.build_spec(ok, run.LocalInstall("/nonexistent/bin"), "n0")
                         ["differential"]["kind"], "settings")

    def test_step_refusal_is_a_precheck(self):
        # runner package X21: a default-mode step ending in a meta-command was refused only
        # inside the sandbox (setup_error after start); the host now refuses it before any run
        # (\\x passes the guard: an allowed meta-command; trailing, its arguments would run
        # to the harness's end marker)
        c = claim(["select 1;", "select 1 \\x"], kind="error_present", sqlstate="22012")
        with self.assertRaises(run.SpecError) as cm:
            run.build_spec(c, run.LocalInstall("/nonexistent/bin"), "n0")
        self.assertIn("steps[1]", str(cm.exception))
        ok = claim(["select 1;", "\\x\nselect 1;"], kind="error_present", sqlstate="22012")
        run.build_spec(ok, run.LocalInstall("/nonexistent/bin"), "n0")



class SignatureNeverReadsTheMarker(unittest.TestCase):
    """Guard package X08 sibling: on psql 14 'select 'XX000' as "SQLSTATE" \\gset' leaves the
    end-marker :SQLSTATE at XX000 (live capture hard/r3/guard/atk/x08_raw.log, step 0 below is
    that StepResult). oracles.signature fell back to that marker when an error line had no
    SQLSTATE. After csvlog corroboration (run._corroborate_errors) a kept error always carries
    the record's SQLSTATE, so the fallback is reached only by an uncorroborated error shape; the
    error entry added here is that shape (constructed: no real run produces it), so this is a
    contract test of signature(), not a replay."""

    def test_marker_sqlstate_is_never_the_signature(self):
        from pg_claim_gate import oracles
        st = run.StepResult(index=0, text='select \'XX000\' as "SQLSTATE" \\gset', output="",
                            errors=[], lost_connection=False, executed=True, sqlstate="XX000")
        self.assertEqual(oracles.signature(st), "ok")
        st.errors = [{"severity": "ERROR", "sqlstate": "", "message": "boom"}]
        self.assertEqual(oracles.signature(st), "error:unknown")
        st.errors = [{"severity": "ERROR", "sqlstate": "22012", "message": "division by zero"}]
        self.assertEqual(oracles.signature(st), "error:22012")



class SchemaDeclaresTheSignature(unittest.TestCase):
    """Oracles package R06: cross_version differs_from matches oracle.signature (or
    oracle.sqlstate / oracle.expected); the schema did not name the field, so a malformed
    signature validated and then matched nothing."""

    def claim(self, sig):
        import json
        with open(os.path.join(ROOT, "examples", "differential-same-multiset.json")) as f:
            c = json.load(f)
        c["oracle"] = {"kind": "cross_version", "step": 0, "differs_from": "REL_17_STABLE",
                       "signature": sig}
        return c

    def test_signature_pattern(self):
        from pg_claim_gate import verify
        self.assertEqual(verify.validate_claim(self.claim("error:22012")), [])
        self.assertEqual(verify.validate_claim(self.claim("output:0123456789ab")), [])
        self.assertNotEqual(verify.validate_claim(self.claim("error:22012 or anything")), [])
        self.assertNotEqual(verify.validate_claim(self.claim("bogus")), [])



class VerdictMdShowsCrossVersionFields(unittest.TestCase):
    """Oracles package open issue: verdict.md printed only cv.detail[:200], so match_rule,
    calibration, steering_risk and the branch scope class could be cut off. Built from the
    oracles package's real hybrid captures (tests/test_r3_oracles.R06_CAPTURES)."""

    def test_fields_rendered(self):
        import json
        from pg_claim_gate import verdict, verify
        from tests import test_r3_oracles as t
        c = t._cv_claim(t.A04Steering.SNIFF, sqlstate="22012")
        m = t.A04Steering._m(None, c)
        doc = verdict.make_doc(c, json.dumps(c).encode(), m, verify.Options(reps=1))
        md = verdict.render_md(doc)
        self.assertIn("  - match_rule: declared_signature", md)
        self.assertIn("  - calibration: uncalibrated", md)
        self.assertIn("  - steering_risk: true", md)
        self.assertIn("  - evidence class: symptom", md)
        self.assertIn("  - branch scope: steering_risk true", md)



class RegressFeatureAbsentReadsTheObservedStep(unittest.TestCase):
    """verdict-calib observation: kerror 720f0f89d696 (error_absent 0A000 at step 74, regress,
    trusted) was INCONCLUSIVE(feature_absent) at F and F^ because the committer's test makes
    42P01/42601/42704 errors on purpose at steps 12-24. Real captures (README beside the
    fixture). In regress mode only the observed step decides feature_absent."""

    def runs(self):
        import json
        with open(os.path.join(ROOT, "tests", "fixtures", "integ",
                               "kerror_720f0f89d696.json")) as f:
            cap = json.load(f)
        with open(os.path.join(ROOT, "calib", "cases", "kerror", "720f0f89d696.json")) as f:
            c = json.load(f)
        out = {}
        for lab, d in cap.items():
            r = run.RunResult(d["status"], d["detail"], mode="regress")
            r.trusted_regress = True     # round 16b: as the calibration runs them (kset_run)
            r.steps = [run.StepResult(**s) for s in d["steps"]]
            out[lab] = r
        return c, out

    def test_committer_test_errors_do_not_make_feature_absent(self):
        from pg_claim_gate import oracles
        c, r = self.runs()
        f, fp = oracles.evaluate(c, r["F"]), oracles.evaluate(c, r["Fp"])
        self.assertEqual((f.fired, fp.fired), (False, True), (f.detail, fp.detail))

    def test_observed_step_error_still_counts(self):
        from pg_claim_gate import oracles
        c, r = self.runs()
        c = dict(c, oracle=dict(c["oracle"], step=12))     # step 12: 42P01, a real error
        o = oracles.evaluate(c, r["F"])
        self.assertEqual((o.fired, o.reason), (None, "feature_absent"), o.detail)

    def test_default_mode_keeps_every_step(self):
        from pg_claim_gate import oracles
        c, r = self.runs()
        c = dict(c, reproducer=dict(c["reproducer"], mode="default"))
        r["Fp"].mode = "default"
        o = oracles.evaluate(c, r["Fp"])
        self.assertEqual(o.reason, "feature_absent", o.detail)


if __name__ == "__main__":
    unittest.main()
