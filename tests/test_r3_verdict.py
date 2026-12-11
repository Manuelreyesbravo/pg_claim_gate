# SPDX-License-Identifier: Apache-2.0
"""Hardening round 3, verdict and calibration package: R21/A16 (no favourable default in a
results text; the recalibration reports generated), R31 (provenance absent in the headline;
calibration sets refuse such claims), R32 (an unusable verdict key gives an unsigned verdict,
never a crash; unsigned is untrusted), R36 (the sandbox negative's expectation is read from
the test module), R17/R18 (k1h and the new sets runnable with --runs-dir and --only), A07
(HMAC forgery attempts).

Inputs are the repository's own registered calibration data (calib/k1/results.json,
calib/k3/results.json: the E1 runs; calib/cases/*: the registered cases) and the fake
measurement harness of tests/test_verify.py. Run: python3 -m unittest tests.test_r3_verdict"""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from pg_claim_gate import cli, verdict, verify  # noqa: E402
from tests import test_verify as tv  # noqa: E402

_KEYDIR = tempfile.TemporaryDirectory()


def setUpModule():
    os.environ["PCG_VERDICT_KEY"] = os.path.join(_KEYDIR.name, "verdict.key")


def _load(name, rel):
    sys.path.insert(0, os.path.join(ROOT, "calib"))
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _json(rel):
    with open(os.path.join(ROOT, rel)) as f:
        return json.load(f)


def _doc(c, fire=None):
    """A verdict document for claim c, measured by test_verify's fake harness."""
    fk = tv.Fakes(fire or {})
    opts = verify.Options(branches=["master"])
    m = verify.measure(c, opts, **fk.kw())
    return verdict.make_doc(c, json.dumps(c).encode(), m, opts, claim_path="c.json")


def _with_provenance(c):
    c = json.loads(json.dumps(c))
    c["provenance"] = [{"part": "steps", "index": 0, "span": c["reproducer"]["steps"][0]}]
    return c


# ------------------------------------------------------------------ R21 / A16
class ResultsTextNoDefaults(unittest.TestCase):
    def setUp(self):
        self.rt = _load("results_txt_r3", "calib/results_txt.py")
        self.k1, self.k3 = _json("calib/k1/results.json"), _json("calib/k3/results.json")

    def _line(self, txt, start):
        return next(ln for ln in txt.splitlines() if ln.strip().startswith(start))

    def test_missing_undecided_at_F_is_not_a_favourable_default(self):
        # The in-repo E1 results.json has no undecided_at_F; the E1 runs have 3 cases
        # undecided at F. Round 3 rendered 44/44 = 1.000 from a default of 0.
        r1 = next(m for m in self.k1["rounds"] if m["round"] == 1)
        self.assertNotIn("undecided_at_F", r1)
        txt = self.rt.render(self.k1, self.k3)
        lines = [ln for ln in txt.splitlines() if "undecided at F counted as FP" in ln]
        self.assertEqual(len(lines), 2, lines)
        for ln in lines:
            self.assertIn("NOT IN results.json", ln)
            self.assertNotRegex(ln, r"\d+/\d+ = 1\.000")

    def test_every_rate_input_missing_renders_not_in(self):
        # sweep: drop each rate input of a full round in turn; the text names it missing
        full = {"round": 1, "cases": 4, "TP": 2, "FN": 1, "FP": 0, "TN": 3,
                "undecided_at_F": 1, "undecided_at_F^": 1,
                "recall_all_wilson95": [0.1, 0.9], "recall_decided_wilson95": [0.2, 0.9],
                "precision_decided_wilson95": [0.3, 1.0], "specificity_all": 0.75,
                "specificity_all_wilson95": [0.3, 0.95], "specificity_decided": 1.0,
                "specificity_decided_wilson95": [0.4, 1.0], "columns": {"F^": {}, "F": {}},
                "fixed_by": {}, "rerun_same": 4, "rerun_different": 0, "rerun_not_run": 0,
                "harness_inconclusive": {"builds": 0, "cases": 0, "by_reason": {}}}
        base = "\n".join(self.rt._k1_round(full, "r"))
        self.assertNotIn("NOT IN results.json", base)
        for k in [k for k in full if k != "round"]:
            m = {x: v for x, v in full.items() if x != k}
            txt = "\n".join(self.rt._k1_round(m, "r"))
            self.assertIn("NOT IN results.json", txt, k)
        # a set's results.json without cases/checked does not print 0
        txt = "\n".join(self.rt._set("kcrash", {"title": "t"}))
        self.assertIn("NOT IN results.json cases, checked NOT IN results.json", txt)

    def test_k3_row_missing_field_is_not_zero(self):
        k3 = json.loads(json.dumps(self.k3))
        g = k3["classes"]["borrowed"]
        del g["acceptance_of_decided_wilson95"], g["INCONCLUSIVE"]
        txt = "\n".join(self.rt._k3(k3))
        row = next(ln for ln in txt.splitlines() if ln.strip().startswith("borrowed"))
        self.assertGreaterEqual(row.count("NOT IN results.json"), 2, row)


class RecalReportsGenerated(unittest.TestCase):
    def setUp(self):
        self.rr = _load("recal_report_r3", "calib/recal_report.py")

    def test_reports_render_not_run_without_runs(self):
        txt = self.rr.render_k1k3()
        self.assertIn("# Recalibration of K1, K3 and the matrix on the hardened code: NOT RUN",
                      txt)
        self.assertIn("K1-56 (check + rerun): NOT RUN.", txt)
        self.assertNotRegex(txt.split("## Rules expected")[0], r"0\.\d{3}")
        self.assertTrue(all(len(x) <= 100 for x in txt.splitlines()
                            if not x.startswith("|")))
        new = self.rr.render_new()
        self.assertIn("Every row below is NOT RUN", new)
        self.assertIn("NOT RUN: no calib/seal.py negatives record given", new)

    def test_baseline_figures_come_from_results_json_and_edits_are_caught(self):
        # the in-repo E1 results.json as baseline: figures appear as the data give them
        k1, k3 = (os.path.join(ROOT, "calib", n, "results.json") for n in ("k1", "k3"))
        txt = self.rr.render_k1k3(k1_e1=k1, k3_e1=k3)
        self.assertIn("| borrowed | 16 | 0 | 11 | 0.1936 | 0.2588 |", txt)
        # E1-shaped data have no undecided_at_F: never a made-up precision over all
        self.assertIn("NOT IN results.json", txt)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.md")
            with open(p, "w") as f:
                f.write(txt)
            args = ["check", p, "k1k3", "--k1-e1", k1, "--k3-e1", k3]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.rr.main(args), 0)
                with open(p, "w") as f:
                    f.write(txt.replace("| 0.1936 | 0.2588 |", "| 0.0500 | 0.0700 |"))
                self.assertEqual(self.rr.main(args), 1)

    def test_committed_reports_are_generated(self):
        for name in ("report-k1k3.md", "report-new.md"):
            with open(os.path.join(ROOT, "calib", "recal", name)) as f:
                head = f.read(600)
            self.assertIn("Generated by calib/recal_report.py", head, name)


# ------------------------------------------------------------------ R31
class ProvenanceAbsent(unittest.TestCase):
    def test_headline_says_provenance_absent(self):
        doc = _doc(tv.claim(), {tv.SHAS["master"]: [True]})
        s = doc["summary"]
        self.assertEqual(s["provenance"]["level"], "absent")
        self.assertTrue(s["headline"].endswith("; provenance: absent"), s["headline"])
        self.assertIn("internal use only", s["provenance"]["admissible"])
        self.assertIn("calibration sets and the public demo refuse", verdict.render_md(doc))
        # round-3 attack: provenance the claim only declares is not provenance (see
        # tests.test_r4_integ.ProvenanceOrigin); D4-PROV: it counts as unsourced
        full = _doc(_with_provenance(tv.claim()), {tv.SHAS["master"]: [True]})
        self.assertTrue(full["summary"]["headline"].endswith(
            "; provenance: partial (1 of 1 elements unsourced)"), full["summary"]["headline"])
        self.assertEqual(full["summary"]["provenance"]["origin"]["by"], "claim")

    def test_calibration_sets_refuse_claims_without_provenance(self):
        reg = _load("registry_r3", "calib/registry.py")
        self.assertIsNotNone(reg.provenance_refusal(tv.claim()))
        # declared provenance: refused, a registration does not vouch for it (D4-PROV);
        # only the explicit unsourced_ok of D4-K3 admits it
        self.assertIsNotNone(reg.provenance_refusal(_with_provenance(tv.claim())))
        self.assertIsNotNone(reg.provenance_refusal(_with_provenance(tv.claim()),
                                                    registered=True))
        self.assertIsNone(reg.provenance_refusal(_with_provenance(tv.claim()),
                                                 unsourced_ok=True))
        # every case of the registered attacker sets lacks provenance: kset_run runs none
        ks = _load("kset_run_r3", "calib/kset_run.py")
        ran = []
        with mock.patch.object(ks, "check_row", lambda n, r, d: ran.append(r["id"])), \
                mock.patch.object(ks.registry, "note_run", lambda *a: None), \
                mock.patch("k1_run.run_builds", lambda plan, done_cb=None: ran.extend(plan)), \
                tempfile.TemporaryDirectory() as d:
            with contextlib.redirect_stdout(io.StringIO()):
                ks.cmd_all("k3forge", d)
        self.assertEqual(ran, [])
        # and K1/K3 loaders abort on such a case. Round-4 F3: on absent AND partial provenance
        # (registry.refuse_unsourced), not only on absent; every K3 mutant is partial, so K3
        # loads only under --calib-unsourced-ok (was: a source-text check for '== "absent"')
        k3 = _load("k3_run_r3p", "calib/k3_run.py")
        k3.UNSOURCED_OK = False
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                k3.load_mutants()
        self.assertIn("provenance partial", str(cm.exception))
        self.assertIn("--calib-unsourced-ok", str(cm.exception))
        with self.assertRaises(SystemExit):
            reg.refuse_unsourced([("x.json", tv.claim())], False, "cases")     # absent
        self.assertEqual(len(reg.refuse_unsourced([("x.json", tv.claim())], True, "cases")), 1)


# ------------------------------------------------------------------ R32 / A07
class UnsignedVerdict(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="pcg-r3-")
        ro = os.path.join(self.d, "ro")
        os.makedirs(ro)
        os.chmod(ro, stat.S_IRUSR | stat.S_IXUSR)
        self.key = os.path.join(ro, "sub", "verdict.key")
        self.old = os.environ.get("PCG_VERDICT_KEY")
        os.environ["PCG_VERDICT_KEY"] = self.key

    def tearDown(self):
        os.environ["PCG_VERDICT_KEY"] = self.old
        os.chmod(os.path.join(self.d, "ro"), stat.S_IRWXU)
        shutil.rmtree(self.d, ignore_errors=True)

    def test_unwritable_key_path_writes_unsigned_and_check_exits_0(self):
        doc = _doc(tv.claim(), {tv.SHAS["master"]: [True]})
        claim_path = os.path.join(self.d, "c.json")
        with open(claim_path, "w") as f:
            json.dump(tv.claim(), f)
        out = os.path.join(self.d, "out")
        with mock.patch.object(verdict, "check", lambda *a, **k: doc), \
                contextlib.redirect_stdout(io.StringIO()):
            rc = cli.main(["check", claim_path, "--out", out, "--quiet"])
        self.assertEqual(rc, 0)
        with open(os.path.join(out, "verdict.json")) as f:
            got = json.load(f)
        self.assertTrue(got["signature"]["status"].startswith("unsigned:"), got["signature"])
        self.assertNotIn("mac", got["signature"])
        self.assertEqual(verdict.signature_status(got), "unsigned")
        with open(os.path.join(out, "verdict.md")) as f:
            self.assertIn("NOT signed (unsigned:", f.read())
        # rerun treats it as untrusted: never "no differences"
        fk = tv.Fakes({tv.SHAS["master"]: [True]})
        new, d = verdict.rerun(os.path.join(out, "verdict.json"), **fk.kw())
        self.assertEqual(new["rerun_check"]["old_signature"], "unsigned")
        self.assertTrue(d and "unsigned" in d[0], d)

    def test_key_readable_by_others_is_unsigned_not_a_crash(self):
        os.environ["PCG_VERDICT_KEY"] = os.path.join(self.d, "k")
        with open(os.environ["PCG_VERDICT_KEY"], "w") as f:
            f.write("x" * 64)
        os.chmod(os.environ["PCG_VERDICT_KEY"], 0o644)
        doc = verdict.sign(_doc(tv.claim()))
        self.assertIn("readable by others", doc["signature"]["status"])
        self.assertEqual(verdict.signature_status(doc), "unsigned")


class HmacForgery(unittest.TestCase):
    def test_forgery_attempts_do_not_verify(self):
        # A07: confirmation (forgery was not achieved in round 2); this holds before and now
        a = verdict.sign(_doc(tv.claim(), {tv.SHAS["master"]: [True]}))
        self.assertEqual(verdict.signature_status(a), "signed")
        b = json.loads(json.dumps(a))
        b["summary"]["evidence_class"] = "self_evident"         # edit, keep the signature
        self.assertEqual(verdict.signature_status(b), "mismatch")
        c = json.loads(json.dumps(a))
        c["signature"] = {"status": "signed", "alg": "hmac-sha256"}   # says signed, no mac
        self.assertEqual(verdict.signature_status(c), "unsigned")
        e = json.loads(json.dumps(a))
        e["signature"]["key_id"] = "0" * 16                      # another key id
        self.assertEqual(verdict.signature_status(e), "mismatch")


# ------------------------------------------------------------------ R36
class SandboxNegativeExpectation(unittest.TestCase):
    def test_expectation_is_the_sandbox_module(self):
        import tests.test_capability_negatives as cn

        def walk(s):
            for x in s:
                yield from (walk(x) if isinstance(x, unittest.TestSuite) else [x.id()])
        ids = sorted(walk(unittest.defaultTestLoader.loadTestsFromName("tests.test_sandbox")))
        exp = getattr(cn, "sandbox_expectations", None)
        if exp is None:                                   # round-2 form: a typed list
            controls = sorted(cn.SandboxNegative.CONTROLS)
            expected_current = len(controls)
        else:
            got, controls = exp()
            self.assertEqual(got, ids)
            expected_current = len(got)
        names = {t.rsplit(".", 1)[-1] for t in ids}
        self.assertEqual(expected_current, len(ids), "current-run expectation is stale")
        stale = [c for c in controls if c.rsplit(".", 1)[-1] not in names]
        self.assertEqual(stale, [], "controls that tests.test_sandbox does not have")
        nc = sorted(t for t in ids if t.split(".")[-2] == "NegativeControls")
        self.assertEqual(sorted(c.rsplit(".", 1)[-1] for c in controls),
                         sorted(t.rsplit(".", 1)[-1] for t in nc))


# ------------------------------------------------------------------ R17 / R18
class SetsRunnable(unittest.TestCase):
    def test_k1h_report_with_runs_dir(self):
        ks = _load("kset_run_r3b", "calib/kset_run.py")
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ks.main(["k1h", "report", "--runs-dir", d, "--results-dir", d]), 0)
            with open(os.path.join(d, "results.json")) as f:
                r = json.load(f)
        self.assertEqual((r["cases"], r["checked"]), (40, 0))
        self.assertTrue(all(e["F^"] == "NOT RUN" for e in r["rows"]))

    def test_only_selects_registered_cases(self):
        ks = _load("kset_run_r3c", "calib/kset_run.py")
        sel, rows = ks.registry.load("kerror")
        one = rows[0].get("id") or rows[0]["sha12"]
        self.assertEqual([r.get("id") or r["sha12"] for r in ks.select_only(rows, one)], [one])
        with self.assertRaises(SystemExit):
            ks.select_only(rows, "not-a-case")
        k3 = _load("k3_run_r3", "calib/k3_run.py")
        k3.UNSOURCED_OK = True        # round-4 F3: every K3 mutant is partial provenance
        with contextlib.redirect_stdout(io.StringIO()):
            muts = k3.load_mutants()
        self.assertEqual([m["id"] for m in k3.select_only(muts, muts[3]["id"])],
                         [muts[3]["id"]])
        with self.assertRaises(SystemExit):
            k3.select_only(muts, "nope")
        # the CLIs accept --only (argparse would exit 2 otherwise)
        for mod, argv in ((ks, ["kerror", "verify", "--only", one]),
                          (k3, ["verify", "--only", muts[0]["id"], "--calib-unsourced-ok"])):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(mod.main(argv), 0)


if __name__ == "__main__":
    unittest.main()
