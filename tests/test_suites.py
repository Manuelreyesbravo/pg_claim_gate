# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Tests for pg_claim_gate.suites (design-e2 6.6). Selection runs on real diffs and the real
base layouts (tests/fixtures/patches); classification on the per-rep outcomes of the real K1
runs; the install-role tests read two cached installs (never executed)."""
from __future__ import annotations

import json
import os
import unittest

from pg_claim_gate import builds
from pg_claim_gate import patches as P
from pg_claim_gate import suites as S

HERE = os.path.dirname(os.path.abspath(__file__))
FX = os.path.join(HERE, "fixtures", "patches")
INST = os.path.expanduser("~/lab-pg/report-gate/inst")
# K1 case 81f72115cf18 (partition_info): base = F^, patched = F, both cached
BASE_KEY, PATCHED_KEY, TEST = "b65f1ad9b127-fea428f9", "81f72115cf18-fea428f9", "partition_info"


def _fx(name):
    with open(os.path.join(FX, name), "rb") as f:
        return f.read()


def _entry(file):
    with open(os.path.join(FX, "index.json")) as f:
        return next(d for d in json.load(f)["diffs"] if d["file"] == file)


def _sel(file):
    e = _entry(file)
    a = P.admit(P.Patch("p", "master", None, "diff", "upstream", (_fx(file),)))
    f = a.files
    lay = S.Layout.from_lines(_fx(f"layout/{e['parent'][:12]}.txt").decode())
    return S.select(f.touched, f.added, f.deleted, f.renamed, layout=lay), f


def _pairs(sel):
    return {(s.dir, s.kind) for s in sel}


class Select(unittest.TestCase):

    def test_select_common_port_fe_utils(self):
        for file in ("extra/426551c8cf49.diff", "extra/13db0dbad601.diff",
                     "extra/481052c77540.diff"):
            sel, f = _sel(file)
            self.assertTrue(f.touched[0].startswith(("src/common/", "src/fe_utils/",
                                                     "src/port/")), f.touched)
            self.assertIn(("src/test/regress", "regress"), _pairs(sel), file)

    def test_select_isolation_for_lmgr(self):
        sel, f = _sel("extra/afd63e0ad23e.diff")
        self.assertTrue(all(p.startswith("src/backend/storage/lmgr/") for p in f.touched))
        self.assertEqual(_pairs(sel), {("src/test/isolation", "isolation"),
                                       ("src/test/regress", "regress")})

    def test_tap_not_run_listed(self):
        sel, f = _sel("extra/65dfe9d167e9.diff")
        pairs = _pairs(sel)
        # the deleted dir and the rename target both select their TAP suites
        self.assertIn(("src/test/libpq_encryption", "tap"), pairs)
        self.assertIn(("src/interfaces/libpq", "tap"), pairs)
        run, not_run = S.plan(sel)
        self.assertEqual({(r["dir"], r["why"]) for r in not_run},
                         {("src/test/libpq_encryption", "no_loopback_profile"),
                          ("src/interfaces/libpq", "no_loopback_profile")})
        self.assertFalse(any(s.kind == "tap" for s in run))
        self.assertEqual(S.coverage(f.touched, f.added, f.deleted, f.renamed), S.PARTIAL)
        self.assertIn(("src/test/regress", "regress"), pairs)     # build files touched

    def test_doc_only_selects_nothing_and_patch_tests_group(self):
        lay = S.Layout.from_lines(_fx("layout/31f89191ff7b.txt").decode())
        self.assertEqual(S.select(["doc/src/sgml/func.sgml"], layout=lay), [])
        self.assertEqual(S.coverage(["doc/src/sgml/func.sgml"]), "none (doc only)")
        sel = S.select(["src/test/regress/sql/zz_new.sql"],
                       added=["src/test/regress/sql/zz_new.sql",
                              "src/test/regress/expected/zz_new.out"], layout=lay)
        grp = [s for s in sel if s.reason == "patch_tests"]
        self.assertEqual([(s.dir, s.kind, s.tests) for s in grp],
                         [("src/test/regress", "regress", ("zz_new",))])


def _reps():
    with open(os.path.join(FX, "k1_reps.json")) as f:
        return json.load(f)["cases"]


def _runs(cases, side):
    """One run dict per rep index: test id -> pass|fail, from the real 'fired' flags."""
    n = max(len(c["sides"][side]["fired"]) for c in cases)
    out = []
    for k in range(n):
        out.append({f"{c['sha12']}:{os.path.basename(c['test_file'])}":
                    ("fail" if c["sides"][side]["fired"][k] else "pass") for c in cases})
    return out


class Classify(unittest.TestCase):

    def test_classes_new_failure_vs_flaky(self):
        cases = _reps()
        self.assertEqual(len(cases), 44)
        fb, f = _runs(cases, "F^"), _runs(cases, "F")
        # the real direction: base F^ fails every rep, patched F passes every rep
        c = S.classify(fb, f)
        self.assertEqual(len(c["fixed_by_patch"]), 44)
        self.assertEqual(c["new_failures"], [])
        # sides swapped (base F, patched F^): every test passes on base, fails patched
        c = S.classify(f, fb)
        self.assertEqual(len(c["new_failures"]), 44)
        it = {"reproducer": {"base_verdict": "REPRODUCED", "patched_verdict": "NOT_REPRODUCED"},
              "apply": {"ok": True}, "build": {"ok": True, "class": "ok"},
              "tests": {"selection": [], "not_run": [], **c}}
        self.assertEqual(P.patch_verdict(it), "BREAKS(tests)")
        # both sides F^: fails everywhere = preexisting, never BREAKS
        c = S.classify(fb, fb)
        self.assertEqual((len(c["preexisting"]), c["new_failures"]), (44, []))
        # no real run had mixed reps (26307 build rows scanned): a side whose runs disagree
        # is composed from the real reps of one test, F^ reps then an F rep
        t = next(iter(f[0]))
        mixed = [{t: fb[0][t]}, {t: fb[1][t]}, {t: f[0][t]}]
        c = S.classify([{t: f[k][t]} for k in range(3)], mixed)
        self.assertEqual(c["new_failures"], [])
        self.assertEqual(c["flaky"], [{"test": t, "base": "0/3", "patched": "2/3"}])
        # a suite that ran (an empty selection is never FIXES for a non-doc patch: r4/e2 lens)
        ran = [{"dir": "src/test/regress", "kind": "regress", "reason": "core area"}]
        it["tests"] = {"selection": ran, "not_run": [], **c}
        self.assertEqual(P.patch_verdict(it), "FIXES")       # flaky is listed, not BREAKS
        self.assertTrue(S.needs_rerun(fb[:1], f[:1]))
        self.assertFalse(S.needs_rerun(fb, f))
        # a test whose expected file the patch changed is never a pass
        c = S.classify(f, f, changed=[t])
        self.assertEqual(c["expected_changed_by_patch"], [t])
        self.assertNotIn(t, c["passed"])


def _inst(key):
    m = builds._load_meta(os.path.join(INST, key))
    if not m:
        raise unittest.SkipTest(f"cached install {key} not present")
    return builds._from_meta(m, cached=True)


class Roles(unittest.TestCase):

    def test_client_is_base_install(self):
        base, pat = _inst(BASE_KEY), _inst(PATCHED_KEY)
        lay = S.run_layout(base, pat)
        self.assertEqual(lay["server_bindir"], pat.bindir)
        self.assertEqual(lay["client_bindir"], base.bindir)
        self.assertEqual(lay["client_libdir"], os.path.join(base.prefix, "lib"))
        self.assertEqual(lay["regress_dir"], base.regress_dir)
        self.assertTrue(lay["regress_libdir"].startswith(pat.prefix + os.sep))
        for k in ("client_bindir", "client_libdir", "regress_dir"):
            self.assertFalse(lay[k].startswith(pat.prefix + os.sep), k)

    def test_judge_uses_base_expected(self):
        base, pat = _inst(BASE_KEY), _inst(PATCHED_KEY)
        exp_b = os.path.join(base.regress_dir, "expected", f"{TEST}.out")
        exp_p = os.path.join(pat.regress_dir, "expected", f"{TEST}.out")
        with open(exp_b, "rb") as fb, open(exp_p, "rb") as fp:
            b_out, p_out = fb.read(), fp.read()
        self.assertNotEqual(b_out, p_out)        # the fix changed this expected file
        self.assertEqual(S.judge(b_out, TEST, base=base, patched=pat),
                         ("pass", exp_b))
        verdict, file = S.judge(p_out, TEST, base=base, patched=pat)
        self.assertEqual(verdict, "fail")
        self.assertTrue(file.startswith(base.regress_dir + os.sep))
        # every alternative considered comes from the base
        for p in S.expected_files(base.regress_dir, TEST):
            self.assertTrue(p.startswith(base.regress_dir + os.sep))


if __name__ == "__main__":
    unittest.main()
