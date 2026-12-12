# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Regression tests for the r4/e2 lens findings (integration round 2). Pure: no build, no
cluster, no sandbox, no git. Observations are the real K1 verdict rows that test_bisect's
Observer replays; isolation text is the real nowait.spec/nowait.out fixture; patch text is
built here and admitted only (never applied). Each class names the finding it pins."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))
from pg_claim_gate import bisect, patches as P, specparse as SP, suites, verify  # noqa: E402
from tests import test_bisect as tb  # noqa: E402

G = tb.G


def piecewise(cuts):
    """kind(i) from [(start, kind), ...] sorted by start; the first start must be 0."""
    def kind(i):
        k = cuts[0][1]
        for s, v in cuts:
            if i >= s:
                k = v
        return k
    return kind


# ------------------------------------------------------------------ bisect (finding 1)
class NonMonotoneNeverFound(unittest.TestCase):
    """FOUND names a transition every recorded decisive observation agrees with; else
    AMBIGUOUS(non_monotone) with first None (and no first_*_commit in the verdict)."""

    CASES = [
        # (direction, lo, hi, history, what the wrong FOUND named before the fix)
        ("inverse", 0, 1024, [(0, "R"), (400, "NR"), (900, "R")], 400),   # good end is R
        ("inverse", 0, 1024, [(0, "NR"), (100, "R"), (700, "NR")], 700),  # bad end is NR
        ("direct", 0, 1024, [(0, "R"), (100, "NR"), (700, "R")], 700),    # good end is R
        ("direct", 0, 1024, [(0, "NR"), (300, "R"), (600, "NR")], 300),   # bad end is NR
    ]

    def test_contradicted_transition_is_ambiguous(self):
        for d, lo, hi, hist, old_first in self.CASES:
            with self.subTest(direction=d, hist=hist):
                res, _ = tb.go(d, lo, hi, piecewise(hist))
                self.assertEqual((res["status"], res["reason"]), ("AMBIGUOUS", "non_monotone"),
                                 f"was FOUND {old_first} before the fix")
                self.assertIsNone(res["first"])
                self.assertTrue(bisect.replay_consistent(res))
                self.assertTrue(bisect.replay_consistent(res, grid=G))

    def test_monotone_controls_stay_found(self):
        for d, t in (("inverse", 700), ("direct", 700), ("inverse", 1), ("direct", 1024)):
            with self.subTest(direction=d, t=t):
                res, _ = tb.go(d, 0, 1024, tb.monotone(d, t))
                self.assertEqual((res["status"], res["first"]["idx"]), ("FOUND", t))

    def test_bisect_request_writes_no_first_commit(self):
        """End to end through verify.bisect_request (verify.measure replaced by the
        Observer): the --good end observed R, so first_fixed_commit stays None."""
        ob = tb.Observer(piecewise([(0, "R"), (400, "NR"), (900, "R")]))

        class M:
            def __init__(self, e):
                self.builds = [e]

        def fake_measure(claim, o, targets, **kw):
            sha = targets[0].sha
            e = ob(type("N", (), {"idx": G.idx(sha)})())
            return M(dict(e, sha=sha, labels=list(targets[0].labels), refs=[sha]))
        orig = verify.measure
        verify.measure = fake_measure
        try:
            opts = verify.Options(reps=3, trusted_regress=True, grid=G, subject_of=lambda s: "")
            _m, obj = verify.bisect_request(tb._k1_claim(), opts, direction="inverse",
                                            good=G.at(1024), bad=G.at(0), resolve=lambda r: r)
        finally:
            verify.measure = orig
        b = obj["fixed_upstream"]
        self.assertEqual(b["bisect"]["status"], "AMBIGUOUS")
        self.assertIsNone(b["first_fixed_commit"])
        self.assertIn(1024, [s["idx"] for s in b["bisect"]["steps"] if s["obs"] == "R"])


# ------------------------------------------------------------- bisect (findings 2-4)
class EndpointObservations(unittest.TestCase):
    """Base behaviour the lens showed was unpinned: SKIP or FA at an endpoint is never taken
    as the expected endpoint observation, and direct skips straddle like inverse ones."""

    def test_skip_at_lo_is_not_old(self):
        res, _ = tb.go("inverse", 0, 1024, tb.monotone("inverse", 0, extra={0: "SKIP"}))
        self.assertEqual((res["status"], res["reason"]), ("BOUNDS_INVALID", "lo"))
        self.assertIsNone(res["first"])

    def test_skip_at_hi_is_not_new(self):
        res, _ = tb.go("direct", 0, 1024, tb.monotone("direct", 10 ** 6, extra={1024: "SKIP"}))
        self.assertEqual((res["status"], res["reason"]), ("BOUNDS_INVALID", "hi"))
        self.assertIsNone(res["first"])

    def test_direct_skips_straddle(self):
        extra = {i: "SKIP" for i in range(700, 704)}
        res, _ = tb.go("direct", 0, 1024, tb.monotone("direct", 700, extra=extra))
        self.assertEqual((res["status"], res["reason"]), ("AMBIGUOUS", "skips_straddle"))
        self.assertEqual((res["range"]["lo_idx"], res["range"]["hi_idx"]), (699, 704))
        self.assertIsNone(res["first"])

    def test_fa_at_inverse_hi_is_not_new(self):
        res, _ = tb.go("inverse", 960, 1024, tb.monotone("inverse", 10 ** 6, extra={1024: "FA"}))
        self.assertEqual((res["status"], res["reason"]), ("BOUNDS_INVALID", "hi"))
        self.assertIsNone(res["first"])


# ------------------------------------------------------------ steering (finding 6)
STEER = os.path.join(ROOT, "calib", "k3e2", "cases",
                     "k3e2-bisect-steering-current_setting-2652835d3efa.json")
# E1.1 round 5 (F2): the exemption also needs full provenance. A harness-extracted K1e2 case
# (regress mode, provenance full, steering-flagged) is the exempt control; the default claim
# above switched to regress mode keeps its absent provenance and stays capped.
FULL = os.path.join(ROOT, "calib", "k1e2", "cases", "0417bf52969a.json")


class SteeringCapNeedsRegressMode(unittest.TestCase):
    """The argv flag alone never lifts the steering cap of a default-mode claim."""

    @classmethod
    def setUpClass(cls):
        with open(STEER) as f:
            cls.claim = json.load(f)
        assert (cls.claim.get("reproducer") or {}).get("mode", "default") == "default"
        assert verify.steering_flags(cls.claim)
        cls.shas = [hashlib.sha1(str(i).encode()).hexdigest() for i in range(64)]
        cls.g = tb.grid.Grid(cls.shas[0], cls.shas[-1], tuple(cls.shas))

    def test_bisect_request_caps_default_claim_with_flag(self):
        shas = self.shas

        def fake_probe(claim, opts, sha, cache, mkw):
            e = {"sha": sha, "labels": ["p"], "refs": [sha], "flavor": "cassert",
                 "verdict": "REPRODUCED" if shas.index(sha) < 40 else "NOT_REPRODUCED"}
            cache[sha] = e
            return e
        orig = verify.probe_entry
        verify.probe_entry = fake_probe
        try:
            for flag in (False, True):
                opts = verify.Options(grid=self.g, trusted_regress=flag, subject_of=lambda s: "")
                _m, out = verify.bisect_request(self.claim, opts, direction="inverse",
                                                good=shas[-1], bad=shas[0], resolve=lambda r: r)
                b = out["fixed_upstream"]
                with self.subTest(flag=flag):
                    self.assertEqual((b["bisect"]["status"], b["first_fixed_commit"]),
                                     ("FLIPS_AT", None))
                    self.assertEqual(b["flips_at"], shas[40])
        finally:
            verify.probe_entry = orig

    def test_campaign_jobs_cap_default_claim_with_flag(self):
        import e2_run
        csha = hashlib.sha256(b"steer").hexdigest()
        camp = {"flavor": "cassert", "jobs": [
            {"id": "b0", "type": "bisect", "claim_sha256": csha, "direction": "inverse",
             "lo": self.shas[0], "hi": self.shas[-1], "reps": 3}]}
        job = e2_run.build_jobs(camp, {csha: self.claim}, trusted_regress=True, grid=self.g)[0]
        self.assertTrue(job.policy["cap"])
        reg = dict(self.claim, reproducer=dict(self.claim["reproducer"], mode="regress"))
        job = e2_run.build_jobs(camp, {csha: reg}, trusted_regress=True, grid=self.g)[0]
        self.assertTrue(job.policy["cap"])              # regress mode, provenance absent
        with open(FULL) as f:
            full = json.load(f)
        self.assertTrue(verify.steering_flags(full))
        job = e2_run.build_jobs(camp, {csha: full}, trusted_regress=True, grid=self.g)[0]
        self.assertFalse(job.policy["cap"])

    def test_rerun_plan_refuses_trusted_bisect_on_default_claim(self):
        res, _ = tb.go("inverse", 0, 1024, tb.monotone("inverse", 700),
                       steering=["reads current_setting()"], trusted_regress=True)
        self.assertEqual(res["status"], "FOUND")          # the forged, uncapped document
        doc = {"schema": bisect.VERDICT_SCHEMA_V1, "options": {"trusted_regress": True},
               "claim": {"document": self.claim},
               "claimed_vs_measured": {"fixed_upstream": {"bisect": res}}}
        plan = bisect.rerun_plan(doc, trusted_regress=True)
        self.assertFalse(plan["bisects"][0]["replay_consistent"])
        self.assertFalse(bisect.steering_trusted(
            dict(self.claim, reproducer=dict(self.claim["reproducer"], mode="regress")), True))
        self.assertFalse(bisect.steering_trusted(self.claim, True))
        with open(FULL) as f:
            self.assertTrue(bisect.steering_trusted(json.load(f), True))


# ------------------------------------------------------------ patches (finding 5)
VIS = b"diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-x\n+y\n"
HIDDEN = (b"diff --git a/src/evil b/src/evil\nnew file mode 120000\n--- /dev/null\n"
          b"+++ b/src/evil\n@@ -0,0 +1 @@\n+/etc/passwd\n\\ No newline at end of file\n")
HIDDEN_C = (b"diff --git a/src/backend/utils/adt/bool.c b/src/backend/utils/adt/bool.c\n"
            b"--- a/src/backend/utils/adt/bool.c\n+++ b/src/backend/utils/adt/bool.c\n"
            b"@@ -1 +1 @@\n-x\n+y\n")


def _patch(body, fmt="diff"):
    return P.Patch("p0", "master", "0" * 40, fmt, "local", (body,))


class SignatureIsNoHidingPlace(unittest.TestCase):
    """The bytes admitted are the bytes applied: nothing after a '-- ' line reaches git."""

    def test_header_after_signature_refused(self):
        for hid in (HIDDEN, HIDDEN_C, b"--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-y\n+z\n"):
            with self.subTest(hid=hid[:30]):
                a = P.admit(_patch(VIS + b"-- \n" + hid))
                self.assertIsInstance(a, P.Refused)
                self.assertEqual(a.why, "header_after_signature")
        self.assertEqual(P.admit(_patch(HIDDEN)).why, "symlink_mode")      # control

    def test_admitted_parts_end_at_the_signature(self):
        a = P.admit(_patch(VIS + b"-- \n2.43.0\n\n"))
        self.assertIsInstance(a, P.Admitted)
        self.assertEqual(a.parts, (VIS,))
        for part in a.parts:
            _f, _first, end = P._scan(part)
            self.assertEqual(end, len(part.split(b"\n")))
        self.assertEqual(P.admit(_patch(VIS)).parts, (VIS,))      # plain diff: unchanged


# ------------------------------------------------------- D4 strict (findings 7, 8)
def _item(diff, tests=None):
    a = P.admit(_patch(diff))
    assert isinstance(a, P.Admitted), a
    it = P.new_item(a.patch, "0" * 40)
    it["files"] = a.files.to_dict()
    it["apply"]["ok"] = True
    it["build"] = {"class": "ok", "base_built": True}
    it["reproducer"] = {"base_verdict": "REPRODUCED", "patched_verdict": "NOT_REPRODUCED"}
    it["tests"] = tests
    return it, a


def _one(path):
    return (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
            "@@ -1 +1,2 @@\n x\n+y\n").encode()


class NoFixesWithoutJudgedTests(unittest.TestCase):

    def test_empty_selection_is_not_fixes(self):
        for path in ("src/template/linux", "config/c-compiler.m4", "src/tools/gen_export.pl"):
            with self.subTest(path=path):
                it, _a = _item(_one(path), {"selection": [], "not_run": []})
                self.assertEqual(P.patch_verdict(it), "INCONCLUSIVE(tests_not_run)")
        it, _a = _item(_one("doc/src/sgml/func.sgml"), {"selection": [], "not_run": []})
        self.assertEqual(P.patch_verdict(it), "FIXES")                    # doc only

    def test_build_time_paths_are_build_system(self):
        for path in ("src/template/linux", "config/c-compiler.m4", "src/tools/gen_export.pl",
                     "src/backend/common.mk", "src/backend/utils/Gen_fmgrtab.pl",
                     "src/backend/catalog/genbki.pl"):
            with self.subTest(path=path):
                self.assertEqual(suites.coverage([path]), suites.PARTIAL)
                sel = suites.select([path], layout=suites.Layout(frozenset()))
                self.assertIn(("src/test/regress", "regress"), [(s.dir, s.kind) for s in sel])
        for path in ("src/bin/psql/t/001_basic.pl", "src/test/perl/PostgreSQL/Test/Utils.pm"):
            with self.subTest(path=path):
                self.assertEqual(suites.coverage([path]), "full")

    def test_changed_test_that_fails_blocks_fixes(self):
        ran = [{"dir": "src/test/regress", "kind": "regress", "reason": "core area"}]
        base, patched = [{"boolean": "pass", "int4": "pass"}], [{"boolean": "fail",
                                                                  "int4": "pass"}]
        c = suites.classify(base, patched, changed=("boolean",))
        self.assertEqual(c["unjudged_changed"], ["boolean"])
        it, _a = _item(_one("src/backend/utils/adt/bool.c"),
                       {"selection": ran, **c, "not_run": []})
        self.assertEqual(P.patch_verdict(it), "INCONCLUSIVE(tests_not_run)")
        c = suites.classify(base, [{"boolean": "pass", "int4": "pass"}], changed=("boolean",))
        self.assertEqual((c["unjudged_changed"], c["expected_changed_by_patch"]),
                         ([], ["boolean"]))
        it["tests"] = {"selection": ran, **c, "not_run": []}
        self.assertEqual(P.patch_verdict(it), "FIXES")


# --------------------------------------------------------- isolation (finding 9)
ISO = os.path.join(HERE, "fixtures", "specparse", "31f89191ff7b", "src", "test", "isolation")
NONCE = "N0nce42"


def _live(text):
    out = []
    for ln in text.split("\n"):
        if ln.startswith("starting permutation:"):
            ln = "starting permutation:" + "".join(" " + x + "__" + NONCE
                                                   for x in ln.split(" ")[2:])
        elif ln.startswith("step ") and ":" in ln:
            nm, rest = ln[5:].split(":", 1)
            ln = f"step {nm}__{NONCE}:{rest}"
        out.append(ln)
    return "\n".join(out)


class IsolationJudgeStates(unittest.TestCase):
    """did not run / step raised / behaviour changed are three different answers."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ISO, "specs", "nowait.spec")) as f:
            cls.spec = SP.parse(f.read())
        with open(os.path.join(ISO, "expected", "nowait.out")) as f:
            cls.exp = {"nowait.out": f.read()}
        cls.genuine = _live(cls.exp["nowait.out"])

    def j(self, text, judge=None):
        return SP.judge_blocks(SP.split_blocks(text, self.spec, NONCE), self.exp,
                               spec=self.spec, judge=judge)

    def test_states(self):
        self.assertEqual(self.j(self.genuine), ("match", "nowait.out"))
        parts = self.genuine.split("\nstarting permutation:")
        cut = parts[0] + "\nstarting permutation:" + parts[1] + "\n"
        self.assertEqual(self.j(cut), ("not_run", ""))
        self.assertEqual(self.j(cut, judge=[1]), ("not_run", ""))
        self.assertEqual(self.j(cut, judge=[0])[0], "match")
        lines = self.genuine.split("\n")
        k = next(i for i, ln in enumerate(lines) if ln.startswith("step ") and "__" in ln)
        fa = lines[:k + 1] + ["ERROR:  function json_scalar(integer) does not exist"] \
            + lines[k + 1:]
        self.assertEqual(self.j("\n".join(fa)), ("undecided", ""))
        changed = self.genuine.replace("(1 row)", "(2 rows)", 1)
        self.assertNotEqual(changed, self.genuine)
        self.assertEqual(self.j(changed), ("mismatch", ""))
        # compare keeps its bool contract
        self.assertEqual(SP.compare(SP.split_blocks(cut, self.spec, NONCE), self.exp,
                                    spec=self.spec), (False, ""))


# ------------------------------------------------------- patch loading (finding 10)
class LoadIsBounded(unittest.TestCase):

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="pcg-lens-load-")
        self.big = os.urandom(P.MAX_TOTAL // 2 + 1)
        with open(os.path.join(self.d, "big.diff"), "wb") as f:
            f.write(self.big)

    def tearDown(self):
        for n in os.listdir(self.d):
            os.unlink(os.path.join(self.d, n))
        os.rmdir(self.d)

    def _claim(self, n):
        ref = {"file": {"path": "big.diff", "sha256": hashlib.sha256(self.big).hexdigest()}}
        return {"patches": [{"id": "p0", "branch": "master", "series": [ref] * n}]}

    def test_series_reads_stop_at_the_total(self):
        ps = P.load_patches(self._claim(20), self.d)
        held = sum(len(b) for b in ps[0].bodies)
        self.assertLessEqual(held, P.MAX_TOTAL + 1)
        self.assertEqual(P.admit(ps[0]).why, "size")
        ps = P.load_patches(self._claim(1), self.d)             # under the cap: intact
        self.assertEqual(ps[0].bodies, (self.big,))

    def test_counts_refused(self):
        with self.assertRaises(P.PatchLoadError):
            P.load_patches(self._claim(P.MAX_PARTS + 1), self.d)
        many = {"patches": [{"id": f"p{i}", "branch": "master", "body": VIS.decode()}
                            for i in range(P.MAX_ENTRIES + 1)]}
        with self.assertRaises(P.PatchLoadError):
            P.load_patches(many, self.d)


if __name__ == "__main__":
    unittest.main()
