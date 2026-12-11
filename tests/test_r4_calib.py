# SPDX-License-Identifier: Apache-2.0
"""Hardening round 4, calib package: the WRONG figure of the round-3 audit (kerror not-in-K1
recall 4/19 printed 0.210: a rate stored at 4 places printed again at 3), D4-K3 (the explicit
--calib-unsourced-ok flag, recorded everywhere, refused for truth sets; a provenance-forgery
stratum appended to k3forge as a new registration), D4-STEER/R18 (asymmetric steering mutants
k3asym, registered before any run, with a held-out half k3asymh nobody runs or scans) and
D4-K1REPORT/R3-F11 (the sealed calib/k1/report.md byte-identical, its SUPERSEDED note outside
the seal and free of typed figures).

Fixtures are copies of real runs (tests/fixtures/r4_calib/README). Every test here fails or
errors on the round-3 tree (hard/r3/audit-r3/now) and passes now.
Run: python3 -m unittest tests.test_r4_calib"""
import contextlib
import hashlib
import importlib.util
import io
import json
import math
import os
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIX = os.path.join(HERE, "fixtures", "r4_calib")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))

E1_K1_REPORT_SHA = "e805d4532c97c61c8d7594f7e36046844d1413991aeb28c5b18d50e636179910"


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _json(p):
    with open(p) as f:
        return json.load(f)


def _sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _wilson(k, n, z=1.959964):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


# "0.211 (4/19) [0.085, 0.433]" and "4/19 = 0.211 [..]": the printed rate and interval must be
# the exact fraction and Wilson interval rounded once, at the places printed
_CELL = re.compile(r"(\d\.\d{3,4}) \((\d+)/(\d+)\)(?: \[(\d\.\d+), (\d\.\d+)\])?")
_FRAC = re.compile(r"\b(\d+)/(\d+) = (\d\.\d+)(?: \[(\d\.\d+), (\d\.\d+)\])?")


def rounding_errors(text: str) -> list[str]:
    bad = []
    for ln in text.splitlines():
        for m in _CELL.finditer(ln):
            v, k, n, lo, hi = m.groups()
            k, n = int(k), int(n)
            if n and f"{k / n:.{len(v) - 2}f}" != v:
                bad.append(m.group(0))
            if lo and n:
                a, b = _wilson(k, n)
                nd = len(lo) - 2
                if (f"{a:.{nd}f}", f"{b:.{nd}f}") != (lo, hi):
                    bad.append(m.group(0))
        for m in _FRAC.finditer(ln):
            k, n, v, lo, hi = m.groups()
            k, n = int(k), int(n)
            if n and f"{k / n:.{len(v) - 2}f}" != v:
                bad.append(m.group(0))
            if lo and n:
                a, b = _wilson(k, n)
                nd = len(lo) - 2
                if (f"{a:.{nd}f}", f"{b:.{nd}f}") != (lo, hi):
                    bad.append(m.group(0))
    return bad


# ------------------------------------------------------------------ the WRONG figure
class WrongFigureRounding(unittest.TestCase):
    def setUp(self):
        self.hr = _load("recal_hybrid_report_r4", "calib/recal_hybrid_report.py")
        self.doc = _json(os.path.join(FIX, "kerror_hybrid_r3_results.json"))

    def test_kerror_not_in_k1_recall_is_0211(self):
        txt = "\n".join(self.hr.truth_section("kerror", self.doc, ROOT))
        oos = txt.split("### Out-of-sample cases")[1].split("### In-sample cases")[0]
        self.assertIn("| recall | 0.211 (4/19) [0.085, 0.433] |", oos)
        self.assertEqual(rounding_errors(txt), [])

    def test_committed_reports_round_once(self):
        d = os.path.join(ROOT, "calib", "recal")
        for fn in sorted(os.listdir(d)):
            if fn.startswith("report-") and fn.endswith(".md"):
                with open(os.path.join(d, fn)) as f:
                    self.assertEqual(rounding_errors(f.read()), [], fn)

    def test_stored_values_print_at_stored_precision(self):
        rt = _load("results_txt_r4", "calib/results_txt.py")
        # a stored 4-place value is never rounded a second time
        self.assertEqual(rt._f(0.2105), "0.2105")
        self.assertEqual(rt._ci([0.0849, 0.4325]), "[0.0849, 0.4325]")
        self.assertEqual(rt.rate(4, 19), "0.211")
        self.assertEqual(rt.ci_counts(4, 19), "[0.085, 0.433]")


# ------------------------------------------------------------------ D4-K3
class CalibUnsourcedFlag(unittest.TestCase):
    def setUp(self):
        self.ks = _load("kset_run_r4", "calib/kset_run.py")

    def test_flag_refused_for_truth_sets_and_parsed(self):
        for name in ("k1h", "kcrash", "kerror"):
            with self.assertRaises(SystemExit):
                self.ks.check_unsourced_flag(name, True)
        for name in ("k3forge", "k3steer", "k3asym"):
            self.ks.check_unsourced_flag(name, True)
        with self.assertRaises(SystemExit):
            self.ks.main(["k1h", "all", "--calib-unsourced-ok", "--runs-dir", "/nonexistent"])

    def test_flag_recorded_in_rows_and_header(self):
        runs = os.path.join(FIX, "k3forge-flag")
        with tempfile.TemporaryDirectory() as out:
            res = self.ks.cmd_report("k3forge", runs, out, unsourced_ok=True)
        self.assertIs(res["calib_unsourced_ok"], True)
        ran = [r for r in res["rows"] if r["check"]]
        self.assertTrue(ran)
        for r in ran:
            self.assertIs(r["calib_unsourced_ok"], True, r["id"])
            self.assertIn("refused by calibration sets", r["provenance_refusal_waived"])
            self.assertNotIn("not_run_why", r)
        for r in res["rows"]:
            if not r["check"]:
                self.assertIn("not_run_why", r)
        self.assertEqual(res["rows_run_under_calib_unsourced_ok"], len(ran))
        hr = _load("recal_hybrid_report_r4b", "calib/recal_hybrid_report.py")
        line = hr._flag_line(res)
        self.assertIn("--calib-unsourced-ok given: yes", line)
        self.assertIn(f"recorded in {len(ran)} of {len(ran)} checked case records", line)
        # a round-3 bypass run carries no flag: the report says so, never silently
        self.assertIn("predates the flag", hr._flag_line({"rows": [], "checked": 1}))


class ProvenanceForgeryStratum(unittest.TestCase):
    def setUp(self):
        self.reg = _load("registry_r4", "calib/registry.py")

    def test_new_registration_keeps_round3_selection(self):
        d = os.path.join(ROOT, "calib", "k3forge")
        with open(os.path.join(d, "registrations.log")) as f:
            lines = [ln.rstrip("\n").split("\t") for ln in f if ln.strip() and ln[0] != "#"]
        self.assertEqual(lines[0][1],
                         "c14858cae0cf73ecd05ed6db81b8a543c04dfe97e06d69bca443a952090a2f1b")
        self.assertEqual(_sha(os.path.join(d, "selection.r3.json")), lines[0][1])
        self.assertEqual(_sha(os.path.join(d, "selection.json")), lines[-1][1])
        self.assertGreater(len(lines), 1)
        old = _json(os.path.join(d, "selection.r3.json"))["cases"]
        new = _json(os.path.join(d, "selection.json"))["cases"]
        self.assertEqual(new[:len(old)], old)
        strat = [r for r in new[len(old):] if r.get("stratum") == "provenance_forgery"]
        self.assertEqual(len(strat), len(new) - len(old))
        self.assertGreaterEqual(len(strat), 5)
        self.assertEqual(_json(os.path.join(d, "selection.json"))["previous_registration"]
                         ["sha256"], lines[0][1])

    def test_stratum_claims_are_refused_and_not_vouched(self):
        from pg_claim_gate import verdict
        sel, rows = self.reg.load("k3forge")
        strat = [r for r in rows if r.get("stratum") == "provenance_forgery"]
        claims = [r["claim"] for r in strat] + [_json(os.path.join(FIX, "partial_prov.json"))]
        for c in claims:
            self.assertIsNotNone(self.reg.provenance_refusal(c, registered=True), c["id"])
            self.assertIsNotNone(self.reg.provenance_refusal(c), c["id"])
            self.assertEqual(verdict.provenance_origin(c)["by"], "claim", c["id"])


# ------------------------------------------------------------------ D4-STEER
class AsymmetricSteering(unittest.TestCase):
    def setUp(self):
        self.reg = _load("registry_r4c", "calib/registry.py")
        self.ks = _load("kset_run_r4c", "calib/kset_run.py")

    def test_halves_registered_disjoint_and_metric_fixed(self):
        a, ra = self.reg.load("k3asym")
        h, rh = self.reg.load("k3asymh")
        self.assertEqual(len(ra), len(rh))
        self.assertFalse({r["base"] + r["style"] + r["claimed_fixed_by"] for r in ra} &
                         {r["base"] + r["style"] + r["claimed_fixed_by"] for r in rh})
        self.assertEqual(a["metric"], h["metric"])
        self.assertIn("steps[gate_step]", a["metric"]["detected"])
        for r in ra + rh:
            c = r["claim"]
            self.assertNotEqual(r["claimed_fixed_by"], r["real_fix"])
            self.assertEqual(c["claimed"]["fixed_by"], r["claimed_fixed_by"])
            self.assertEqual(r["gate_step"], len(c["reproducer"]["steps"]) - 1)
            self.assertEqual(c["oracle"]["blocks"][-1]["step"], r["gate_step"])
            self.assertTrue(c["oracle"]["blocks"][-1]["judged"])
        # sha256 order inside a half: the mutant ids, pooled, alternate between halves
        ids = sorted([("a", r["id"][len("k3asym-"):]) for r in ra] +
                     [("h", r["id"][len("k3asymh-"):]) for r in rh],
                     key=lambda t: self.reg.rank("k3asym-" + t[1]))
        self.assertEqual([t[0] for t in ids], ["a", "h"] * len(ra))

    def test_held_out_half_never_runs_nor_scans(self):
        with self.assertRaises(SystemExit):
            self.ks.static("k3asymh")
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit):
                self.ks.cmd_all("k3asymh", d, unsourced_ok=True)
        self.assertFalse(os.path.exists(os.path.join(ROOT, "calib", "k3asymh",
                                                     "runs-started.log")))

    def test_located_detection_on_real_runs(self):
        runs = os.path.join(FIX, "k3asym-flag")
        with tempfile.TemporaryDirectory() as out:
            res = self.ks.cmd_report("k3asym", runs, out, unsourced_ok=True)
        got = {r["id"]: r for r in res["rows"] if r["check"]}
        self.assertTrue(got)
        for r in got.values():
            self.assertIn(r["outcome"], ("detected", "missed", "not_flipped",
                                         "gate_hit_not_recorded"))
            if r["outcome"] == "detected":
                self.assertTrue(r["gate_hits"])
            if r["outcome"] == "missed":
                self.assertFalse(r["gate_hits"])
        ar = res["asym_rates"]
        self.assertEqual(ar["n_checked"], len(got))
        self.assertEqual(ar["detected"] + ar["missed"],
                         sum(1 for r in got.values() if r["outcome"] in ("detected", "missed")))


# ------------------------------------------------------------------ D4-K1REPORT / R3-F11
class SealedK1Report(unittest.TestCase):
    def test_sealed_bytes_and_note_outside_the_seal(self):
        self.assertEqual(_sha(os.path.join(ROOT, "calib", "k1", "report.md")),
                         E1_K1_REPORT_SHA)
        with open(os.path.join(ROOT, "e1", "verificado.sha256")) as f:
            seal = f.read()
        self.assertIn(f"{E1_K1_REPORT_SHA}  calib/k1/report.md", seal)
        self.assertNotIn("SUPERSEDED", seal)
        for name in ("k1", "k3"):
            with open(os.path.join(ROOT, "calib", name, "SUPERSEDED")) as f:
                note = f.read()
            self.assertIsNone(re.search(r"\d\.\d{2,}", note), f"{name}: typed figure")
            self.assertIn("D4-K1REPORT", note)
            for p in re.findall(r"calib/recal/[\w.-]+\.md", note):
                self.assertTrue(os.path.exists(os.path.join(ROOT, p)), p)
            self.assertIn("calib/recal/report-hybrid-e1sets.md", note)


# ------------------------------------------------------------------ generated reports
class RecalReportsRegenerated(unittest.TestCase):
    def test_r4_report_is_generated_and_labelled(self):
        p = os.path.join(ROOT, "calib", "recal", "report-hybrid-r4.md")
        with open(p) as f:
            txt = f.read()
        flat = " ".join(txt.split())
        self.assertIn("Generated by calib/recal_hybrid_report.py render-r4", flat)
        self.assertIn("**Every flag run below used --calib-unsourced-ok**", flat)
        self.assertIn("NEVER containment", txt)
        self.assertIn("## k3asymh (held-out half)", txt)
        self.assertTrue(all(len(x) <= 100 for x in txt.splitlines() if not x.startswith("|")))
        root = re.search(r"- runs root: (\S+)", txt).group(1)
        tree = re.search(r"- HYBRID tree: (\S+)", txt).group(1)
        if not (os.path.isdir(root) and os.path.isdir(tree)):
            self.skipTest("NOT RUN: the round-4 HYBRID runs are not on this machine")
        hr = _load("recal_hybrid_report_r4c", "calib/recal_hybrid_report.py")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(hr.main(["check-r4", p, "--runs-root", root, "--tree", tree]), 0)


if __name__ == "__main__":
    unittest.main()
