# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Tests of the E2 night-A kit (hard-run-e2). Run from the tree root:

    python3 -m unittest -v hard-run-e2/test_kit_e2.py

Nothing here builds, runs a claim or touches host state: the E1 summaries are written by the
E1 kit's own generator (hard-run/kit.py summary) over stamps made in a tmp dir from real inputs
(results.json files of real HYBRID runs, the jail's real preflight.tsv, per-test records of a
real kit.py unit run); the shell tests run dry-run and a gated _step with tmp run bases."""
from __future__ import annotations

import io
import contextlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIX = os.path.join(HERE, "fixtures")
SH = os.path.join(HERE, "noche-a.sh")

import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("kit_e2", os.path.join(HERE, "kit_e2.py"))
KE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(KE)
E1 = KE._e1kit()
E1.MANIFEST_NAME = "hard-run/tree.sha256"          # the E1 generator as the E1 kit runs it

E1_PLAN = ["suite.test_grid", "negatives", "expect.blocked", "calib.k1.all", "reports.seal-check"]
PASS_PREFLIGHT = ("PASS\thost_nice\tthis shell at nice 0\nPASS\tuserns_uid_map\tuid_map written\n"
                  "PASS\tsandbox_selfrun\tSTATUS ok MOUNTNS True\n"
                  "PASS\texec_guard\tin the sandbox: memfd_create ENOSYS; execveat EPERM\n"
                  "INFO\tmemfd_noexec\thost 0; sandbox pid ns 0 (both read only)\n"
                  "INFO\tpodman\toff\n")
# Manu's real outside runs of 2026-11-06 (round-7 kits), copied into the tree by round 8
R8_OUT = os.path.join(ROOT, "tests", "fixtures", "r8", "outside")


def _quiet(fn, *a):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a)


class _E1Stamp(unittest.TestCase):
    """A stamp of the E1 kit, summarised by the E1 kit's own summary()."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = os.path.join(self.tmp.name, "afuera-runs")
        self.e1root = os.path.join(self.tmp.name, "e1")
        os.makedirs(os.path.join(self.e1root, "hard-run"))
        with open(os.path.join(self.e1root, "hard-run", "tree.sha256"), "w") as f:
            f.write("# manifest\n" + "0" * 64 + "  x\n")
        self.want = KE._sha_file(os.path.join(self.e1root, "hard-run", "tree.sha256"))

    def tearDown(self):
        self.tmp.cleanup()

    def stamp(self, name="20261107T010000Z", *, rcs=None, preflight=PASS_PREFLIGHT,
              finished=True, results=True, manifest=None, extra_test=None,
              extra_step="extra"):
        s = os.path.join(self.base, name)
        os.makedirs(os.path.join(s, "state"))
        os.makedirs(os.path.join(s, "tests"))
        shutil.copy(manifest or os.path.join(self.e1root, "hard-run", "tree.sha256"),
                    os.path.join(s, "tree.sha256"))
        with open(os.path.join(s, "tree-check.txt"), "w") as f:
            f.write("TREE OK\n")
        with open(os.path.join(s, "preflight.tsv"), "w") as f:
            f.write(preflight)
        with open(os.path.join(s, "plan.tsv"), "w") as f:
            f.write("".join(f"{x}\t60\n" for x in E1_PLAN))
        for x in E1_PLAN:
            with open(os.path.join(s, "state", x + ".rc"), "w") as f:
                f.write(str((rcs or {}).get(x, 0)) + "\n")
        _quiet(E1.unit, os.path.join(s, "tests", "suite.test_grid.json"),
               ["tests.test_grid"])                    # a real per-test record (pure module)
        if extra_test:
            p = os.path.join(s, "tests", extra_step + ".json")
            with open(p, "w") as f:
                json.dump({"tests": [extra_test]}, f)
        with open(os.path.join(s, "expect.json"), "w") as f:
            json.dump({"rows": [{"id": "tests.test_sandbox.HostContainment", "status": "PASS",
                                 "why": "9 tests passed"}]}, f)
        os.makedirs(os.path.join(s, "neg"))
        with open(os.path.join(s, "neg", "negatives.seal.json"), "w") as f:
            json.dump({"status": {"sandbox": "pass"}}, f)
        if results:
            shutil.copytree(os.path.join(FIX, "e1-results"), os.path.join(s, "runs"))
        rep = os.path.join(s, "reports")
        os.makedirs(rep)
        for n in ("report-k1k3.md", "report-new.md", "results.txt"):
            open(os.path.join(rep, n), "w").close()
            with open(os.path.join(rep, n + ".check"), "w") as f:
                f.write("SAME\n")
        with open(os.path.join(rep, "seal-check.txt"), "w") as f:
            f.write("SEALABLE\n")
        if finished:
            open(os.path.join(s, "FINISHED"), "w").close()
        _quiet(E1.summary, s)
        return s

    def gate(self, stamp=None):
        out = os.path.join(self.tmp.name, "gate.json")
        rc = _quiet(KE.e1gate, out, self.base, self.e1root, stamp)
        with open(out) as f:
            return rc, json.load(f)


class E1Gate(_E1Stamp):

    def test_passed_e1_run_opens_the_gate(self):
        self.stamp()
        rc, g = self.gate()
        self.assertEqual(rc, 0, g["why"])
        self.assertEqual(g["stamp"], "20261107T010000Z")

    def test_a_failed_step_refuses(self):
        self.stamp(rcs={"calib.k1.all": 124})
        rc, g = self.gate()
        self.assertEqual(rc, 1)
        self.assertTrue(any("FAIL" in w for w in g["why"]), g["why"])

    def test_the_jails_real_preflight_refuses(self):
        with open(os.path.join(FIX, "jail-preflight.tsv")) as f:
            self.stamp(preflight=f.read())
        rc, g = self.gate()
        self.assertEqual(rc, 1)
        self.assertTrue(any("preflight.userns_uid_map" in w for w in g["why"]), g["why"])
        self.assertTrue(any("preflight.host_nice" in w for w in g["why"]), g["why"])

    def test_unfinished_or_missing_results_refuse(self):
        self.stamp(finished=False)
        self.assertEqual(self.gate()[0], 1)

    def test_no_results_is_not_run_and_refuses(self):
        self.stamp(results=False)
        rc, g = self.gate()
        self.assertEqual(rc, 1)
        self.assertTrue(any(w.startswith("NOT RUN calib") for w in g["why"]), g["why"])

    def test_run_on_another_e1_tree_refuses(self):
        other = os.path.join(self.tmp.name, "other.sha256")
        with open(other, "w") as f:
            f.write("# another tree\n")
        self.stamp(manifest=other)
        rc, g = self.gate()
        self.assertEqual(rc, 1)
        self.assertTrue(any("tree manifest" in w for w in g["why"]), g["why"])

    def test_podman_not_run_is_allowed_and_nothing_is_a_warning(self):
        self.stamp(extra_test={"id": "tests.test_r3_sandbox.PodmanLive.test_x",
                               "outcome": "skip", "detail": "opt-in: set PCG_TEST_PODMAN=1"})
        rc, g = self.gate()
        self.assertEqual(rc, 0, g["why"])
        self.assertEqual(g["warn"], [])

    def test_round7_memfd_fail_now_refuses(self):
        # round 7 turned an accepted memfd_noexec_pidns FAIL into a warning; the real line of
        # Manu's outside run (2026-11-06) now refuses like any other preflight FAIL
        with open(os.path.join(R8_OUT, "e1-preflight-20261106T160744Z", "preflight.tsv")) as f:
            line = [ln for ln in f.read().splitlines() if "\tmemfd_noexec_pidns\t" in ln][0]
        self.stamp(preflight=PASS_PREFLIGHT + line + "\n")
        rc, g = self.gate()
        self.assertEqual(rc, 1)
        self.assertEqual(g["warn"], [])
        self.assertTrue(any("preflight.memfd_noexec_pidns" in w for w in g["why"]), g["why"])

    def test_outside_round7_preflight_refuses_and_names_the_missing_probe(self):
        # the whole real tsv of the failed outside start: FAILs listed, and no exec_guard PASS
        with open(os.path.join(R8_OUT, "e1-start-20261106T160745Z", "preflight.tsv")) as f:
            self.stamp(preflight=f.read())
        rc, g = self.gate()
        self.assertEqual(rc, 1)
        why = " | ".join(g["why"])
        for item in ("host_nice", "memfd_noexec_pidns", "sandbox_selfrun"):
            self.assertIn(f"FAIL preflight.{item}", why)
        self.assertIn("no PASS line for preflight.exec_guard", why)

    def test_exec_guard_is_required(self):
        pf = PASS_PREFLIGHT.replace("PASS\texec_guard", "INFO\texec_guard")
        self.stamp(preflight=pf)
        rc, g = self.gate()
        self.assertEqual(rc, 1)
        self.assertIn("no PASS line for preflight.exec_guard (an E1 run from before round 8?)",
                      g["why"])

    def test_newest_passing_stamp_is_used_and_explicit_stamp_is_honoured(self):
        self.stamp("20261107T010000Z")
        self.stamp("20261108T010000Z", rcs={"negatives": 1})
        rc, g = self.gate()
        self.assertEqual((rc, g["stamp"]), (0, "20261107T010000Z"))
        rc, g = self.gate("20261108T010000Z")
        self.assertEqual(rc, 1)

    def test_no_stamp_at_all_refuses(self):
        rc, g = self.gate()
        self.assertEqual(rc, 1)

    # round r17e2: the E1 kit's own known NOT RUN list (the sealed E1 stamp 20261108T004325Z
    # has the HYBRID-only x20 skip, which the podman-only rule refused)
    X20 = "tests.test_r3_runner.HybridLive.test_x20_native_code_positive_control_hybrid"
    X20_WHY = "the HYBRID expectations (native code loads) need the E1 sandbox"

    def test_e1_known_not_run_in_a_sealable_run_passes(self):           # fails before
        s = self.stamp(extra_test={"id": self.X20, "outcome": "skip", "detail": self.X20_WHY},
                       extra_step="suite.test_r3_runner")
        # the fake stamp's negatives step has no test record (SEALABLE: no); give it a real one
        _quiet(E1.unit, os.path.join(s, "tests", "negatives.json"), ["tests.test_grid"])
        _quiet(E1.summary, s)
        with open(os.path.join(s, "summary.txt")) as f:
            txt = f.read()
        self.assertRegex(txt, r"(?m)^NOT RUN  " + re.escape(self.X20) + r"  .*\(known NOT RUN: ")
        self.assertRegex(txt, r"(?m)^SEALABLE: yes$")
        rc, g = self.gate()
        self.assertEqual(rc, 0, g["why"])

    def test_undeclared_not_run_still_refuses(self):
        other = self.X20.replace("test_x20_native_code_positive_control_hybrid", "test_other")
        self.stamp(extra_test={"id": other, "outcome": "skip", "detail": self.X20_WHY},
                   extra_step="suite.test_r3_runner")
        rc, g = self.gate()
        self.assertEqual(rc, 1)
        self.assertTrue(any(w.startswith("NOT RUN " + other) for w in g["why"]), g["why"])

    def test_known_not_run_needs_the_declared_step_and_a_sealable_run(self):
        # the same skip under another step is not the E1 kit's declaration
        self.stamp(extra_test={"id": self.X20, "outcome": "skip", "detail": self.X20_WHY})
        self.assertEqual(self.gate()[0], 1)
        # a declared skip in a run the E1 kit did not call SEALABLE refuses (pure, on the text)
        line = (f"NOT RUN  {self.X20}  {self.X20_WHY}  (known NOT RUN: "
                f"{KE.e1_known_not_run()[self.X20]})")
        body = ("tree manifest: /x sha256 " + "a" * 64 + " (1 files)\n" + line + "\n"
                "PASS     preflight.sandbox_selfrun  ok\nPASS     preflight.exec_guard  ok\n"
                "TOTAL  PASS 3  FAIL 0  NOT RUN 1\n")
        self.assertTrue(KE.e1_gate_text(body + "SEALABLE: yes\n", True, "a" * 64)["pass"])
        r = KE.e1_gate_text(body + "SEALABLE: no\n", True, "a" * 64)
        self.assertFalse(r["pass"])
        self.assertTrue(any(w.startswith("NOT RUN " + self.X20) for w in r["why"]), r["why"])

    @unittest.skipUnless(os.path.isfile(os.path.join(
        os.path.expanduser("~/lab-pg/report-gate/hard/afuera-runs/20261108T004325Z"),
        "summary.txt")), "the sealed E1 stamp is not on this machine")
    def test_the_sealed_e1_stamp_passes(self):                           # fails before
        d = os.path.expanduser("~/lab-pg/report-gate/hard/afuera-runs/20261108T004325Z")
        with open(os.path.join(d, "summary.txt")) as f:
            txt = f.read()
        want = KE._sha_file(os.path.join(ROOT, "hard-run", "tree.sha256"))
        r = KE.e1_gate_text(txt, os.path.exists(os.path.join(d, "FINISHED")), want)
        self.assertTrue(r["pass"], r["why"])


class TestGate(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.s = self.tmp.name
        os.makedirs(os.path.join(self.s, "tests"))
        with open(os.path.join(self.s, "plan.tsv"), "w") as f:
            f.write("suite.test_grid\t60\nnegatives\t60\ngate.suite\t60\n")
        _quiet(E1.unit, os.path.join(self.s, "tests", "suite.test_grid.json"), ["tests.test_grid"])
        # round 13 (NEW-E2-B): G1 also reads each test step's rc; a passing stamp has rc 0
        os.makedirs(os.path.join(self.s, "state"))
        for sid in ("suite.test_grid", "negatives", "gate.suite"):
            with open(os.path.join(self.s, "state", sid + ".rc"), "w") as f:
                f.write("0\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_record_file_keeps_the_gate_closed(self):
        self.assertEqual(_quiet(KE.testgate, self.s), 1)

    def test_all_recorded_and_passing_opens_it(self):
        shutil.copy(os.path.join(self.s, "tests", "suite.test_grid.json"),
                    os.path.join(self.s, "tests", "negatives.json"))
        self.assertEqual(_quiet(KE.testgate, self.s), 0)

    def test_a_sandbox_refused_skip_is_fail(self):
        with open(os.path.join(self.s, "tests", "negatives.json"), "w") as f:
            json.dump({"tests": [{"id": "tests.x.Y.z", "outcome": "skip",
                                  "detail": "sandbox refused: setup_error"}]}, f)
        self.assertEqual(_quiet(KE.testgate, self.s), 1)


# Manu's real outside E1 stamp of 2026-11-06 (round 9 fixture): real kit.py unit records
R9_TESTS = os.path.join(ROOT, "tests", "fixtures", "r9", "outside-20261106T172218Z", "tests")


def _real_skips() -> list:
    """[(step, record)] of the skips in the real outside records (kit.py unit output)."""
    out = []
    for step in ("suite.test_r3_sandbox", "suite.test_r3_runner", "suite.test_builds"):
        with open(os.path.join(R9_TESTS, step + ".json")) as fh:
            out += [(step, r) for r in json.load(fh)["tests"] if r["outcome"] == "skip"]
    return out


class Round11Kit(unittest.TestCase):
    """Round 11 (hard/r11/fix-r11-e2.md, item 2): == warnings in the night-A summary, and the
    E1 kit's round-11 D11-SKIP / D11-RECORD rules applied to G1 (testgate) and to the summary's
    closing G1 verdict. Every test fails on freeze-e2d except test_control_clean_stamp_opens."""

    @classmethod
    def setUpClass(cls):
        import sys
        if ROOT not in sys.path:
            sys.path.insert(0, ROOT)
        from tests import _kitwarn
        saved = list(_kitwarn.WARNINGS)
        _kitwarn.WARNINGS[:] = []
        with contextlib.redirect_stderr(io.StringIO()):
            _kitwarn.warn("tests.test_k1_build.K.test_selection_is_reproducible",
                          "k1 selection metadata drift",
                          "algorithm.claim_layout registered v1 rebuilt v2")
            _kitwarn.warn("tests.test_capability_negatives.K1OracleNegative.test_x",
                          "KNOWN_WEAK k1 negative oracle_no_rstrip", "0/36 cases changed this run")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.warned = os.path.join(cls.tmp.name, "warned.json")
        cls.plain = os.path.join(cls.tmp.name, "plain.json")
        try:
            with contextlib.redirect_stderr(io.StringIO()):     # the real generator, twice
                _quiet(E1.unit, cls.warned, ["tests.test_grid"])
                _kitwarn.WARNINGS[:] = []
                _quiet(E1.unit, cls.plain, ["tests.test_grid"])
        finally:
            _kitwarn.WARNINGS[:] = saved
        cls.skips = _real_skips()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.s = self.d.name
        for sub in ("tests", "state"):
            os.makedirs(os.path.join(self.s, sub))
        self.steps = []
        for sid in ("suite.test_grid", "negatives"):
            self.step(sid)
        shutil.copy(self.plain, os.path.join(self.s, "tests", "suite.test_grid.json"))
        shutil.copy(self.plain, os.path.join(self.s, "tests", "negatives.json"))

    def tearDown(self):
        self.d.cleanup()

    def step(self, sid, records=None):
        """Add a plan step with rc 0 and, when given, its unit record file."""
        if sid not in self.steps:
            self.steps.append(sid)
        with open(os.path.join(self.s, "plan.tsv"), "w") as f:
            f.write("".join(f"{x}\t60\t0\n" for x in self.steps))
        with open(os.path.join(self.s, "state", sid + ".rc"), "w") as f:
            f.write("0\n")
        if records is not None:
            with open(os.path.join(self.s, "tests", sid + ".json"), "w") as f:
                f.write(records if isinstance(records, str) else json.dumps(records))

    def summary(self) -> str:
        self.assertEqual(_quiet(KE.summary, self.s), 0)
        with open(os.path.join(self.s, "summary.txt")) as f:
            return f.read()

    def test_control_clean_stamp_opens(self):
        self.assertEqual(_quiet(KE.testgate, self.s), 0)
        txt = self.summary()
        self.assertRegex(txt, r"(?m)^TOTAL\s+PASS \d+\s+FAIL 0\s")
        self.assertNotRegex(txt, r"(?m)^G1 .*closed")

    def test_summary_lists_named_warnings_never_pass(self):
        shutil.copy(self.warned, os.path.join(self.s, "tests", "negatives.json"))
        txt = self.summary()
        self.assertIn("\n== warnings (named by passing tests; never a failure, never hidden)\n",
                      txt)
        self.assertRegex(txt, r"(?m)^WARN     k1_selection_metadata_drift  algorithm\."
                              r"claim_layout registered v1 rebuilt v2 \[tests\.test_k1_build")
        self.assertRegex(txt, r"(?m)^KNOWN_WEAK k1_negative_oracle_no_rstrip  0/36")
        self.assertNotRegex(txt, r"(?m)^PASS\s+\S*no_rstrip")
        self.assertIn("\nWARNINGS 2 (listed under == warnings; not counted above)\n", txt)
        self.assertRegex(txt, r"(?m)^TOTAL\s+PASS \d+\s+FAIL 0\s")   # warnings never fail
        self.assertIn("\nG1 (suite gate, recomputed from the records): open\n", txt)
        self.assertEqual(_quiet(KE.testgate, self.s), 0)

    def test_declared_skips_stay_known_and_the_master_tip_skips_are_known_too(self):
        # round r17f (Manu, 2026-11-10): the two master-tip skips are declared as the E1 kit does
        self.assertEqual(len(self.skips), 4, self.skips)   # podman, HYBRID, 2 master tip
        by = {}
        for sid, r in self.skips:
            by.setdefault(sid, []).append(r)
        for sid, recs in by.items():
            self.step(sid, {"tests": recs})
        txt = self.summary()
        self.assertRegex(txt, r"(?m)^NOT RUN  tests\.test_r3_sandbox\.PodmanLive\.\S+  .*"
                              r"\(known NOT RUN: podman is never enabled at night A")
        self.assertRegex(txt, r"(?m)^NOT RUN  tests\.test_r3_runner\.HybridLive\.test_x20_\S+  "
                              r".*\(known NOT RUN: HYBRID-only")
        self.assertEqual(len(re.findall(r"(?m)^NOT RUN  tests\.test_builds\.\S+  no complete "
                                        r"install of master's tip  \(known NOT RUN: no install of "
                                        r"master's tip yet; late\.test_builds runs it after the "
                                        r"matrix\)$", txt)), 2)
        self.assertNotIn("NOT in the known NOT RUN list", txt)
        self.assertIn("\nG1 (suite gate, recomputed from the records): open\n", txt)
        self.assertEqual(_quiet(KE.testgate, self.s), 0)

    def test_hidden_refusals_and_misplaced_skips_close_g1(self):
        sid, pod = next((s, r) for s, r in self.skips
                        if r["id"].endswith("PodmanLive.test_podman_contains_and_caps"))
        self.assertEqual(KE.known_not_run(sid, pod)[:30], "podman is never enabled at nig")
        cases = [  # (step, id, detail): values edited, record format unchanged
            (sid, pod["id"], "NOT RUN: unshare(USER|NET) refused here"),     # JAIL_RE misses it
            (sid, pod["id"], "opt-in: sandbox refused: setup_error"),        # 'opt-in' hid it
            (sid, "tests.test_sandbox.NegativeControls.test_x", pod["detail"]),   # other id
            ("negatives", pod["id"], pod["detail"]),                         # other step
        ]
        for step, tid, why in cases:
            with self.subTest(step=step, detail=why):
                rec = dict(pod, id=tid, detail=why)
                self.assertEqual(E1.verdict_of(rec)[0], "NOT RUN")    # what kit.py says
                self.assertIsNone(KE.known_not_run(step, rec))
                self.step(step, {"tests": [rec]})
                self.assertEqual(_quiet(KE.testgate, self.s), 1)
                self.assertIn("(NOT in the known NOT RUN list: blocks G1)", self.summary())
                shutil.copy(self.plain, os.path.join(self.s, "tests", step + ".json"))

    def test_rc0_without_a_usable_record_closes_g1(self):
        # a JSON non-object record ("[1]") is left out: hard-run/kit.py load_warnings (and
        # load_units) raise AttributeError on it (E1 code; fix-r11-e2.md, open issues)
        p = os.path.join(self.s, "tests", "negatives.json")
        for data, why in ((None, "no test record file"),
                          ("{not json", "test record unreadable (JSONDecodeError)"),
                          ('{"tests": []}', "test record holds 0 tests")):
            with self.subTest(why=why):
                os.unlink(p)
                if data is not None:
                    self.step("negatives", data)
                txt = self.summary()
                self.assertIn(f"PASS     step negatives  rc 0; {why}: blocks G1\n", txt)
                self.assertIn("G1 (suite gate, recomputed from the records): closed\n  - 1 test "
                              "step(s) without a readable test record or with 0 tests "
                              f"(D11-RECORD; first: negatives: {why})", txt)
                self.assertEqual(_quiet(KE.testgate, self.s), 1)
                shutil.copy(self.plain, p)


class Round12Kit(unittest.TestCase):
    """Round 12 (hard/r12/fix-r12.md): the E1 kit's F4 / F5 rules in G1. F4 (also NEW-E2-A of
    verify-r11-e2): valid JSON that is not a record of test objects is unreadable and closes G1,
    never a crash; F5: a record covering fewer tests than its step log ran closes G1. Records and
    the step log are written by the real generator (kit.py unit on tests.test_grid). Every test
    fails on hard/r11/e2/tree except the control."""
    tearDownClass = classmethod(Round11Kit.tearDownClass.__func__)
    setUp = Round11Kit.setUp
    tearDown = Round11Kit.tearDown
    step = Round11Kit.step
    summary = Round11Kit.summary

    @classmethod
    def setUpClass(cls):
        Round11Kit.setUpClass.__func__(cls)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            E1.unit(os.path.join(cls.tmp.name, "logged.json"), ["tests.test_grid"])
        cls.log_text = buf.getvalue()

    def test_non_object_records_close_g1_and_never_crash(self):
        p = os.path.join(self.s, "tests", "negatives.json")
        for data in ("[1]", '{"tests": [1]}', '{"tests": [{"id": "x"}]}', '"x"'):
            with self.subTest(data=data):
                os.unlink(p)
                self.step("negatives", data)
                txt = self.summary()
                self.assertIn("PASS     step negatives  rc 0; test record unreadable (", txt)
                self.assertIn("G1 (suite gate, recomputed from the records): closed", txt)
                self.assertEqual(_quiet(KE.testgate, self.s), 1)
                shutil.copy(self.plain, p)

    def test_control_record_and_step_log_agree(self):
        self.assertRegex(self.log_text, r"\nRan \d+ tests in ")
        with open(os.path.join(self.s, "state", "suite.test_grid.log"), "w") as f:
            f.write(self.log_text)
        self.assertEqual(_quiet(KE.testgate, self.s), 0)

    def test_record_shorter_than_its_step_log_closes_g1(self):
        with open(os.path.join(self.s, "state", "suite.test_grid.log"), "w") as f:
            f.write(self.log_text)
        p = os.path.join(self.s, "tests", "suite.test_grid.json")
        with open(p) as f:
            d = json.load(f)
        n = len(d["tests"])
        d["tests"] = d["tests"][1:]
        with open(p, "w") as f:
            json.dump(d, f)
        txt = self.summary()
        self.assertIn("test record(s) with fewer tests than the step log ran (F5; first: "
                      f"suite.test_grid: record {n - 1} tests, step log ran {n})", txt)
        self.assertEqual(_quiet(KE.testgate, self.s), 1)


class Round13Kit(unittest.TestCase):
    """Round 13 (hard/r13/fix-r13.md): NEW-E2-B, G1 reads each test step's rc next to its
    record; NEW-E2-C, the declared podman skip reason is anchored at both ends. Every test fails
    on hard/r12/e2/tree except the control."""
    setUpClass = classmethod(Round11Kit.setUpClass.__func__)
    tearDownClass = classmethod(Round11Kit.tearDownClass.__func__)
    setUp = Round11Kit.setUp
    tearDown = Round11Kit.tearDown
    step = Round11Kit.step
    summary = Round11Kit.summary

    def test_control_rc0_opens(self):
        self.assertEqual(_quiet(KE.testgate, self.s), 0)

    def test_nonzero_rc_next_to_a_readable_record_closes_g1(self):
        for rc in ("1", "124", "137"):
            with self.subTest(rc=rc):
                with open(os.path.join(self.s, "state", "suite.test_grid.rc"), "w") as f:
                    f.write(rc + "\n")
                self.assertIsNone(KE.record_problem(self.s, "suite.test_grid"))
                self.assertEqual(_quiet(KE.testgate, self.s), 1)
                txt = self.summary()
                self.assertIn(f"FAIL     step suite.test_grid  rc {rc}", txt)
                self.assertIn("did not end with rc 0 (NEW-E2-B; first: suite.test_grid rc "
                              f"{rc})", txt)
        os.unlink(os.path.join(self.s, "state", "suite.test_grid.rc"))
        self.assertEqual(_quiet(KE.testgate, self.s), 1)          # no rc at all

    def test_podman_reason_is_anchored_at_both_ends(self):
        sid = "suite.test_r3_sandbox"
        tid = "tests.test_r3_sandbox.PodmanLive.test_podman_contains_and_caps"
        real = ("BLOCKED_OUTSIDE_JAIL (NOT RUN): podman live test is opt-in "
                "(PCG_TEST_PODMAN=1 and PCG_IMAGE=<image>); never run podman from a jail")
        rec = {"id": tid, "outcome": "skip", "detail": real}
        self.assertTrue(KE.known_not_run(sid, rec))
        for tail in ("; sandbox refused: unshare(USER|NET) refused", " (opt-in: sandbox refused)"):
            with self.subTest(tail=tail):
                self.assertIsNone(KE.known_not_run(sid, dict(rec, detail=real + tail)))


class Shell(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = dict(os.environ, PCG_E2_RUNS=os.path.join(self.tmp.name, "e2"),
                        PCG_AFUERA_RUNS=os.path.join(self.tmp.name, "e1"),
                        PCG_E1_ROOT=os.path.join(self.tmp.name, "noe1"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_dry_run_lists_every_step_in_order_and_writes_nothing(self):
        p = subprocess.run(["bash", SH, "--dry-run"], cwd=ROOT, env=self.env,
                           capture_output=True, text=True, timeout=600)
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])
        out = p.stdout
        self.assertIn("Nothing was run.", out)
        self.assertIn("E1 GATE: REFUSED", out)
        self.assertIn('"rebuild_digest"', out)          # the pilots' choices were computed
        # round r6/e2: slot 0 first, then slot 1 and slot 2 (listed in that order; they run
        # in parallel); round r17l: then slot 3 (alone, after both)
        order = ["suite.test_r5_e2", "negatives", "gate.suite",
                 "pilot.rebuild-digest", "pilot.tree-b", "pilot.inverse-bisect",
                 "pilot.isolation", "camp.k1e2-twopoint.write", "camp.k1e2-twopoint.run",
                 "s2.base-suite", "k2.base", "pilot.reflink", "s2.patched-build"]
        pos = [out.index(" " + x + " (timeout") for x in order]
        self.assertEqual(pos, sorted(pos))
        self.assertIn("--trusted-regress", out[out.index("camp.k1e2-twopoint.run"):])
        self.assertNotIn("--trusted-regress", out[out.index("k2.base"):])
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "e2")))

    def test_preflight_round8_items(self):
        # round 8: the E2 preflight runs the E1 kit's in-sandbox items (selfcheck.py). In the
        # jail both FAIL for jail reasons and the details are kept; memfd_noexec is INFO
        jail = subprocess.run(["unshare", "--user", "--map-root-user", "true"],
                              capture_output=True, timeout=30).returncode != 0
        env = dict(self.env, PCG_PSTATE=os.path.join(self.tmp.name, "pstate"),
                   PCG_VERDICT_KEY=os.path.join(self.tmp.name, "k", "verdict.key"))
        p = subprocess.run(["bash", SH, "preflight"], cwd=ROOT, env=env, capture_output=True,
                           text=True, timeout=600)
        out = p.stdout
        self.assertNotIn("memfd_noexec_pidns", out)
        self.assertRegex(out, r"INFO\s+memfd_noexec\s+host ")
        base = os.path.join(self.tmp.name, "e2")
        d = os.path.join(base, [x for x in os.listdir(base) if x.startswith("preflight-")][0])
        with open(os.path.join(d, "pf", "sandbox_selfrun.txt")) as f:
            self.assertRegex(f.read(), r"(?m)^LIMIT ")
        for f in ("sandbox_selfrun.json", "exec_guard.json", "exec_guard.txt"):
            self.assertTrue(os.path.exists(os.path.join(d, "pf", f)), f)
        if jail:
            self.assertEqual(p.returncode, 3, out)
            for item in ("sandbox_selfrun", "exec_guard"):
                self.assertRegex(out, rf"FAIL\s+{item}\s+STATUS setup_error")

    def test_memfd_override_is_gone(self):
        p = subprocess.run(["bash", SH, "preflight", "--allow-memfd-noexec-unset"], cwd=ROOT,
                           env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("removed in round 8", p.stderr)

    def test_two_compile_slots_run_in_parallel(self):
        # design-e2 13 night A: slot 1 (trusted builds) and slot 2 in parallel, after slot 0
        # (the suite gate); round r17l: the patched build and the reflink pilot copy the warm
        # tree, so they run in slot 3, alone after both
        p = subprocess.run(["bash", SH, "--dry-run"], cwd=ROOT, env=self.env,
                           capture_output=True, text=True, timeout=600)
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])
        out = p.stdout
        for sid, slot in (("gate.suite", 0), ("pilot.isolation", 1),
                          ("camp.k1e2-twopoint.run", 1), ("pilot.reflink", 3),
                          ("s2.patched-build", 3), ("s2.base-suite", 2), ("k2.base", 2)):
            self.assertRegex(out, rf" {re.escape(sid)} \(timeout \d+s, slot {slot}\)")
        self.assertIn("slot 1 (trusted builds; runs IN PARALLEL with slot 2)", out)
        self.assertIn("calib/e2_pilots.py patched-build", out)
        self.assertIn("calib/e2_pilots.py base-suite", out)
        self.assertIn("calib/e2_pilots.py isolation", out)
        with open(SH) as f:
            sh = f.read()
        self.assertIn("( run_slot 2 ) &", sh)
        self.assertLess(sh.index("( run_slot 2 ) &"), sh.index("    run_slot 1\n"))

    def test_building_steps_are_gated_on_the_suite(self):
        s = os.path.join(self.tmp.name, "stamp")
        os.makedirs(os.path.join(s, "state"))
        for step in ("pilot.reflink", "camp.k1e2-twopoint.run", "k2.base", "s2.patched-build",
                     "s2.base-suite", "pilot.isolation"):
            p = subprocess.run(["bash", SH, "_step", s, step], cwd=ROOT, env=self.env,
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 6, (step, p.stdout, p.stderr))
            self.assertIn("GATED", p.stdout)
        self.assertEqual(sorted(os.listdir(s)), ["state"])

    def test_shellcheck_clean(self):
        sc = shutil.which("shellcheck")
        if not sc:
            self.skipTest("shellcheck not installed")
        p = subprocess.run([sc, "-x", SH], capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout[-3000:])


class Manifest(unittest.TestCase):

    def test_manifest_rules_skip_the_canary_and_itself(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "hard-run-e2"))
            os.makedirs(os.path.join(d, "tests", ".canary"))
            for rel in ("a.py", "tests/.canary/x", "hard-run-e2/tree.sha256"):
                with open(os.path.join(d, rel), "w") as f:
                    f.write("x")
            self.assertEqual(KE.K.tree_files(d), ["a.py"])
            man = os.path.join(d, "hard-run-e2", "tree.sha256")
            self.assertEqual(_quiet(KE.K.manifest_write, d, man), 0)
            self.assertEqual(KE.K.manifest_diff(d, man), [])
            with open(os.path.join(d, "b.py"), "w") as f:
                f.write("y")
            self.assertEqual(KE.K.manifest_diff(d, man), ["new      b.py"])

    def test_the_shipped_manifest_matches_this_tree(self):
        man = os.path.join(HERE, "tree.sha256")
        if not os.path.exists(man):
            self.skipTest("no shipped manifest yet")
        self.assertEqual(KE.K.manifest_diff(ROOT, man), [])


if __name__ == "__main__":
    unittest.main()
