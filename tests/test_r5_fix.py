# SPDX-License-Identifier: Apache-2.0
"""Hardening round 5: the round-4 verifier's blockers, closed at the root.

F1 span order: the harness locates every provenance span in the source file itself, in
   reproducer order (setup, then steps), each after the end of the previous one; a claim offset
   is never used to find a span and, when given, must be the line the harness found. The
   verifier's replays (reordered / repeated committer statements, offsets deleted) were 'full'.
F2 the --trusted-regress steering exemption (D-H25) needs full provenance; the round-4 HYBRID
   k3asym verdicts (partial provenance) printed 'fixed_by CONFIRMED' for a wrong commit.
F3 every calibration runner refuses absent AND partial provenance unless given
   --calib-unsourced-ok, and then passes it to every check/rerun, so options.calib_unsourced_ok
   is in every verdict.json; the report headers say so.
F4 every generated precision figure carries its scope next to the number; recal_report's
   column says 'absent or partial (refused)'.

Fixtures are real files (tests/fixtures/r5/README, tests/fixtures/r4_calib/README). The tests
that read git objects skip as NOT RUN when the PostgreSQL tree lacks the commits.
PCG_TEST_PKG_ROOT runs them against another tree (the previous version)."""
import contextlib
import glob
import importlib
import importlib.util
import io
import json
import os
import re
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = os.environ.get("PCG_TEST_PKG_ROOT", os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(ROOT)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))
HERE = os.path.dirname(os.path.abspath(__file__))
FIX5 = os.path.join(HERE, "fixtures", "r5")
FIX4 = os.path.join(HERE, "fixtures", "r4_calib")
_KEYDIR = tempfile.TemporaryDirectory()
FLAG = "--calib-unsourced-ok"


def setUpModule():
    os.environ.setdefault("PCG_VERDICT_KEY", os.path.join(_KEYDIR.name, "verdict.key"))


def _json(path):
    with open(path) as f:
        return json.load(f)


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Base(unittest.TestCase):
    def setUp(self):
        self.verdict = importlib.import_module("pg_claim_gate.verdict")
        self.verify = importlib.import_module("pg_claim_gate.verify")
        self.reg = importlib.import_module("registry")
        self.k1 = _json(os.path.join(ROOT, "calib", "cases", "k1", "0417bf52969a.json"))

    def need_git(self):
        if self.verdict.provenance_level(self.k1) != "full":
            self.skipTest("NOT RUN: the PostgreSQL tree lacks the K1 commit (git source)")


# ------------------------------------------------------------------ F1
class SpanOrder(_Base):
    def test_verifier_replays_are_refused(self):
        self.need_git()
        for name in ("v1_reorder_nooffset", "v3_dup_nooffset", "v1c_reorder_offset"):
            c = _json(os.path.join(FIX5, name + ".json"))
            cov = self.verdict.provenance_coverage(c)
            self.assertEqual(cov["level"], "partial", name)
            self.assertEqual([e["element"] for e in cov["unsourced_elements"]], ["steps[1]"],
                             name)
            self.assertIn("source order", cov["unsourced_elements"][0]["why"], name)
            self.assertIsNotNone(self.reg.provenance_refusal(c, registered=True), name)
            self.assertEqual(self.verdict.provenance_origin(c)["by"], "claim", name)

    def test_offsets_are_not_needed_but_must_match(self):
        self.need_git()
        c = json.loads(json.dumps(self.k1))
        for p in c["provenance"]:
            p.pop("offset", None)
        self.assertEqual(self.verdict.provenance_level(c), "full")     # harness found them
        c = json.loads(json.dumps(self.k1))
        p = next(p for p in c["provenance"] if p.get("part") == "steps" and p["index"] == 2)
        p["offset"] += 1
        cov = self.verdict.provenance_coverage(c)
        self.assertEqual([(e["element"], e["why"]) for e in cov["unsourced_elements"]],
                         [("steps[2]", "span not at its offset")])

    def test_a_statement_used_twice_across_parts_is_unsourced(self):
        # a step that repeats an earlier step's text (one occurrence in the source) can not
        # be located after it: repeated, whatever the offsets say
        self.need_git()
        c = json.loads(json.dumps(self.k1))
        st = c["reproducer"]["steps"]
        pv = {p["index"]: p for p in c["provenance"] if p.get("part") == "steps"}
        st.append(st[3])
        pv_new = dict(pv[3], index=len(st) - 1)
        c["provenance"].append(pv_new)
        cov = self.verdict.provenance_coverage(c)
        self.assertIn(f"steps[{len(st) - 1}]",
                      [e["element"] for e in cov["unsourced_elements"]])

    def test_registered_truth_sets_stay_full(self):
        self.need_git()
        for s in ("k1", "k1h", "kcrash", "kerror"):
            lv = {self.verdict.provenance_level(_json(p))
                  for p in glob.glob(os.path.join(ROOT, "calib", "cases", s, "*.json"))}
            self.assertEqual(lv, {"full"}, s)


# ------------------------------------------------------------------ F2
def _measured_from(verify, doc):
    """The Measured a verdict.json was made from, as claimed_vs_measured reads it: per-build
    labels and verdicts, and runs that carry the --trusted-regress attribute of each rep."""
    m = verify.Measured()
    for b in doc["builds"]:
        m.builds.append({"labels": b["labels"], "sha": b["sha"], "verdict": b["verdict"],
                         "install": b.get("install") or {}})
        m.runs[b["sha"]] = [types.SimpleNamespace(trusted_regress=r.get("trusted_regress"))
                            for r in b["reps"]]
    return m


class SteeringExemptionNeedsFullProvenance(_Base):
    def test_r4_k3asym_confirmed_verdicts_are_capped_now(self):
        n = 0
        for vj in sorted(glob.glob(os.path.join(FIX4, "k3asym-flag", "*", "verdict.json"))):
            doc = _json(vj)
            if doc["claimed_vs_measured"]["fixed_by"]["status"] != "CONFIRMED":
                continue
            n += 1
            claim = doc["claim"]["document"]
            self.assertNotEqual(self.verdict.provenance_level(claim), "full", vj)
            fb = self.verify.claimed_vs_measured(claim, _measured_from(self.verify, doc))
            fb = fb["fixed_by"]
            self.assertEqual((fb["status"], fb["steering_risk"]), ("FLIPS_AT", True), vj)
        self.assertEqual(n, 2)          # the two round-4 rows that printed CONFIRMED

    def test_full_provenance_keeps_the_exemption(self):
        self.need_git()
        doc = _json(glob.glob(os.path.join(FIX4, "k3asym-flag", "*pg_proc_exists*",
                                           "verdict.json"))[0])
        m = _measured_from(self.verify, doc)
        self.assertTrue(self.verify.steering_flags(self.k1))
        fb = self.verify.claimed_vs_measured(self.k1, m)["fixed_by"]
        self.assertEqual((fb["status"], fb["steering_risk"]), ("CONFIRMED", True))
        for rs in m.runs.values():            # without --trusted-regress: capped
            for r in rs:
                r.trusted_regress = False
        fb = self.verify.claimed_vs_measured(self.k1, m)["fixed_by"]
        self.assertEqual(fb["status"], "FLIPS_AT")


# ------------------------------------------------------------------ F3
class CalibRunnersRefusePartial(_Base):
    def test_k3_loader_refuses_partial_without_the_flag(self):
        k3 = _load("k3_run_r5a", "calib/k3_run.py")
        k3.UNSOURCED_OK = False
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                k3.load_mutants()
            self.assertIn("provenance partial", str(cm.exception))
            k3.UNSOURCED_OK = True
            self.assertEqual(len(k3.load_mutants()), 116)

    def test_k1_loader_refuses_a_partial_case(self):
        self.need_git()
        k1r = _load("k1_run_r5a", "calib/k1_run.py")
        with tempfile.TemporaryDirectory() as tmp:
            cases = os.path.join(tmp, "cases")
            shutil.copytree(k1r.CASES, cases)
            p = os.path.join(cases, "0417bf52969a.json")
            c = _json(p)
            c["provenance"] = [e for e in c["provenance"]
                               if not (e.get("part") == "steps" and e.get("index") == 1)]
            with open(p, "w") as f:
                json.dump(c, f)
            self.assertEqual(self.verdict.provenance_level(c), "partial")
            k1r.CASES = cases
            k1r.UNSOURCED_OK = False
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    k1r.load_cases()
                self.assertIn("provenance partial", str(cm.exception))
                k1r.UNSOURCED_OK = True
                self.assertEqual(len(k1r.load_cases()), 56)

    def _argvs(self, run):
        """argv of every gate call a runner makes (timed mocked: writes a verdict.json)."""
        seen = []

        def timed(argv, log_path):
            seen.append(list(argv))
            if argv[1] == "check":
                out = argv[argv.index("--out") + 1]
                with open(os.path.join(out, "verdict.json"), "w") as f:
                    f.write("{}")
            else:
                os.makedirs(os.path.join(os.path.dirname(argv[2]), "rerun"), exist_ok=True)
            with open(log_path, "w") as f:
                f.write("SAME verdict\n")
            return {"argv": argv, "rc": 0, "wall_s": 0}
        run(timed)
        return seen

    def test_flag_reaches_every_check_and_rerun(self):
        for flag in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                k3 = _load("k3_run_r5b", "calib/k3_run.py")
                k3.UNSOURCED_OK = flag
                k3.configure(runs_dir=tmp)
                m = {"id": "m1", "path": os.path.join(tmp, "c.json")}
                with open(m["path"], "w") as f:
                    f.write("{}")

                def r3(timed):
                    with mock.patch.object(k3.k1_run, "timed", timed), \
                            contextlib.redirect_stderr(io.StringIO()), \
                            contextlib.redirect_stdout(io.StringIO()):
                        k3.check(m)
                a3 = self._argvs(r3)
                k1r = _load("k1_run_r5b", "calib/k1_run.py")
                k1r.UNSOURCED_OK = flag
                k1r.configure(runs_dir=os.path.join(tmp, "k1"))
                c = {"sha12": "x", "path": m["path"]}

                def r1(timed):
                    with mock.patch.object(k1r, "timed", timed), \
                            contextlib.redirect_stderr(io.StringIO()), \
                            contextlib.redirect_stdout(io.StringIO()):
                        k1r.check_case(c, 0)
                a1 = self._argvs(r1)
                ks = _load("kset_run_r5b", "calib/kset_run.py")
                row = {"id": "r1", "path": m["path"], "branches": "fixed_by",
                       "trusted_regress": True}

                def rk(timed):
                    import k1_run
                    with mock.patch.object(k1_run, "timed", timed), \
                            contextlib.redirect_stderr(io.StringIO()), \
                            contextlib.redirect_stdout(io.StringIO()):
                        kw = {"flag": True} if flag else {}
                        ks.check_row("k3asym", row, os.path.join(tmp, "ks"),
                                     "waived" if flag else None, **kw)
                ak = self._argvs(rk)
                for who, av in (("k3_run", a3), ("k1_run", a1), ("kset_run", ak)):
                    self.assertEqual([x[1] for x in av], ["check", "rerun"], who)
                    for x in av:
                        self.assertEqual(FLAG in x, flag, (who, x))

    def test_the_gate_records_the_flag_in_verdict_json(self):
        from tests import test_verify as tv
        from pg_claim_gate import cli
        c = tv.claim(claimed={"fixed_by": "f1f1f1f"})
        for flag in (False, True):
            opts = self.verify.Options(branches=["fixed_by", "fixed_by^"],
                                       calib_unsourced_ok=flag)
            m = self.verify.measure(c, opts, **tv.Fakes(fire={tv.SHAS["f1f1f1f^"]: [True]}).kw())
            d = self.verdict.make_doc(c, json.dumps(c).encode(), m, opts)
            self.assertIs(d["options"]["calib_unsourced_ok"], flag)
            self.assertEqual("--calib-unsourced-ok" in self.verdict.render_md(d), flag)
            with tempfile.TemporaryDirectory() as tmp:
                jp = self.verdict.write(d, tmp)[0]
                new, diff = self.verdict.rerun(
                    jp, **tv.Fakes(fire={tv.SHAS["f1f1f1f^"]: [True]}).kw())
                self.assertIs(new["options"]["calib_unsourced_ok"], False)   # argv only
                self.assertEqual(diff, [])            # a record, never a verdict difference
                new, _ = self.verdict.rerun(jp, calib_unsourced_ok=True, **tv.Fakes(
                    fire={tv.SHAS["f1f1f1f^"]: [True]}).kw())
                self.assertIs(new["options"]["calib_unsourced_ok"], True)
        for sub in (["check", "/nonexistent/claim.json"], ["rerun", "/nonexistent/v.json"]):
            with contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main(sub + [FLAG])           # argparse would SystemExit(2)
            self.assertNotEqual(rc, 0)

    def test_report_headers_say_what_the_verdicts_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            for i, v in enumerate((True, True, None)):
                os.makedirs(os.path.join(tmp, str(i)))
                o = {"reps": 3} if v is None else {"reps": 3, "calib_unsourced_ok": v}
                with open(os.path.join(tmp, str(i), "verdict.json"), "w") as f:
                    json.dump({"options": o}, f)
            n = self.reg.verdict_flag_counts(sorted(glob.glob(os.path.join(tmp, "*",
                                                                          "verdict.json"))))
        self.assertEqual(n, {"with": 2, "without": 0, "field_missing": 1, "verdicts": 3})
        h = self.reg.unsourced_flag_header(True, n)
        self.assertIn("--calib-unsourced-ok given: yes", h)
        self.assertIn("true in 2 of 3 verdict.json", h)
        self.assertIn("absent in 1", h)
        rh = _load("recal_hybrid_report_r5", "calib/recal_hybrid_report.py")
        doc = {"calib_unsourced_ok": True, "rows": [], "verdict_flag_counts": n}
        self.assertIn("true in 2 of 3 verdict.json", rh._flag_line(doc))
        with open(os.path.join(ROOT, "calib", "recal", "report-hybrid-r4.md")) as f:
            r4 = " ".join(f.read().split())
        got = re.findall(r"recorded as true in (\d+) of (\d+) verdict\.json", r4)
        # header and section of each flag run (k3forge, k3steer, k3asym): every verdict.json
        self.assertEqual(len(got), 6, got)
        for a, b in got:
            self.assertEqual(a, b)
            self.assertGreater(int(b), 0)


# ------------------------------------------------------------------ F4
_FIGURE = re.compile(r"precision[^|]*\|\s*\d|precision[^\n]*?\d+/\d+|precision[^\n]*\d\.\d{3}")


class PrecisionScopeNextToTheNumber(unittest.TestCase):
    def test_every_generated_precision_figure_carries_its_scope(self):
        n = 0
        for p in sorted(glob.glob(os.path.join(ROOT, "calib", "recal", "report-*.md"))):
            with open(p) as f:
                text = f.read()
            # wrapped prose: judge each paragraph / table row, not each physical line
            for chunk in re.split(r"\n(?=\||\n|- |#)", text):
                for m in _FIGURE.finditer(chunk):
                    n += 1
                    tail = chunk[m.start():m.start() + 400]
                    self.assertIn("scope", tail, (os.path.basename(p), chunk[:200]))
        self.assertGreater(n, 0)

    def test_recal_report_column_label(self):
        rr = _load("recal_report_r5", "calib/recal_report.py")
        with contextlib.redirect_stderr(io.StringIO()):
            md = rr.render_new()
        self.assertIn("| absent or partial (refused) |", md)
        self.assertNotIn("provenance absent (refused)", md)

    def test_contract_backs_its_flag_and_scope_sentences(self):
        with open(os.path.join(ROOT, "contract.md")) as f:
            t = f.read().replace("\n", " ")
        self.assertIn("options.calib_unsourced_ok", t)
        self.assertIn("next to every precision figure", t)
        self.assertIn("absent or partial", t)


if __name__ == "__main__":
    unittest.main()
