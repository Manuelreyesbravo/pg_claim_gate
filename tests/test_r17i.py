# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r17i (e2-status.md section 28): night A 20261110T160405Z passed its preflight and every
suite step (rc 0), then gate.suite closed G1 on two lines nobody had seen in a round:

  1. tests.test_r17h.SnapshotRelinks skipped, 'use a btrfs TMPDIR': the test took its reflink
     directory from TMPDIR; the kit runs its steps with TMPDIR on tmpfs, and the round had run
     the test only with a btrfs TMPDIR. A NOT RUN skip outside KNOWN_NOT_RUN closes G1.
  2. setUpClass of tests.test_capability_negatives.OracleRulesNegative: TimeoutExpired after 840 s
     (calib/negatives/variant.py's per-run budget) on a host ~2.6x slower than earlier that night.

Fixed here, without touching G1 (KNOWN_NOT_RUN, g1_check's rules, testgate) or any oracle:

  Root      every test that needs a reflink directory gets it from tests/_scratch (never
            TMPDIR); test_r17f's /dev/shm-threshold skip is gone (the same check runs on a stable
            file system instead); the negatives' per-run budget is 3600 s
  Audit     noche-a.sh skip-audit / smoke: the round's test modules run through the night's own
            step path under the kit's environment, classified as G1 would (kit_e2.py
            audit-modules, skip-scan, skip-audit, unit-one); the smoke test fails on any FAIL or
            unknown skip
  Count     the summary's G1 line counts the records of G1's inputs, not late.test_builds

Fixtures are real: tests/fixtures/r17i/stamp-20261110T160405Z holds that stamp's plan.tsv,
gate.suite.log and six unit records unedited. Tests marked "fails before" fail on freeze-e2n."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
KIT = os.path.join(ROOT, "hard-run-e2", "kit_e2.py")
SH = os.path.join(ROOT, "hard-run-e2", "noche-a.sh")
FIX = os.path.join(ROOT, "tests", "fixtures", "r17i", "stamp-20261110T160405Z")
R17H_ID = "tests.test_r17h.SnapshotRelinks.test_the_snapshot_has_no_link_into_the_warm_tree"
sys.path.insert(0, ROOT)
from tests import _scratch  # noqa: E402

_spec = importlib.util.spec_from_file_location("kit_e2_r17i", KIT)
KE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(KE)


def _tmpfs_dir() -> str:
    """A scratch directory on tmpfs, as the kit's TMPDIR is (/tmp, /dev/shm)."""
    return tempfile.mkdtemp(prefix="pcg-r17i-tmpfs-", dir="/dev/shm")


def _unit(names, env_extra, out):
    """kit_e2.py unit OUT NAME..., the night's suite step command, in this tree."""
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", **env_extra)
    p = subprocess.run([sys.executable, "-I", "-B", KIT, "unit", out, *names], cwd=ROOT,
                       env=env, capture_output=True, text=True, timeout=600)
    with open(out) as f:
        return p, json.load(f)["tests"]


class RootCause(unittest.TestCase):
    """The kit's TMPDIR (tmpfs) no longer decides whether a test runs."""

    def test_r17h_snapshot_test_runs_with_tmpdir_on_tmpfs(self):           # fails before
        t = _tmpfs_dir()
        try:
            p, recs = _unit([R17H_ID], {"TMPDIR": t}, os.path.join(t, "o.json"))
        finally:
            shutil.rmtree(t, ignore_errors=True)
        self.assertEqual([(r["id"], r["outcome"]) for r in recs], [(R17H_ID, "pass")],
                         p.stdout[-2000:] + p.stderr[-2000:])

    def test_snapshot_tree_copy_path_runs_with_tmpdir_on_tmpfs(self):      # fails before
        from tests import test_builds_e2
        t = _tmpfs_dir()
        try:
            with mock.patch.object(tempfile, "tempdir", t):
                tc = test_builds_e2.SnapshotTree("test_snapshot_tree_checks_head")
                tc.setUp()
                try:
                    self.assertTrue(test_builds_e2._reflink_ok(tc.home), tc.home)
                    self.assertFalse(os.path.realpath(tc.home).startswith("/dev/shm/"))
                finally:
                    tc.tearDown()
        finally:
            shutil.rmtree(t, ignore_errors=True)

    def test_r17f_threshold_check_never_skips(self):                       # fails before
        from tests import test_r17f
        real = os.statvfs
        edge = KE.shm_need(test_r17f.MEM) + KE.SHM_MARGIN

        class Near:
            f_frsize, f_blocks, f_bfree, f_bavail = 1, 10 * edge, 10 * edge - edge, 9 * edge

        def fake(path):
            return Near() if os.path.realpath(path) == "/dev/shm" else real(path)
        res = unittest.TestResult()
        with mock.patch("os.statvfs", side_effect=fake):
            unittest.defaultTestLoader.loadTestsFromName(
                "tests.test_r17f.ShmCheck.test_commands_agree_with_the_functions_on_this_host"
            ).run(res)
        self.assertEqual((res.testsRun, res.skipped, res.failures, res.errors), (1, [], [], []))

    def test_snapshot_refusal_without_reflink_is_still_tested(self):
        # test_builds_e2.SnapshotTree now takes the copy path on the kit's hosts; the refusal on
        # a file system without reflink (tmpfs) is checked here deterministically
        from pg_claim_gate import builds
        t = _tmpfs_dir()
        try:
            tree = os.path.join(t, "arboles", "rg-master-cassert")
            os.makedirs(os.path.join(tree, "src"))
            genv = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, HOME=t,
                        GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@invalid", GIT_COMMITTER_NAME="t",
                        GIT_COMMITTER_EMAIL="t@invalid")

            def g(*a):
                return subprocess.run(["git", "-C", tree, *a], check=True, capture_output=True,
                                      text=True, env=genv).stdout.strip()
            g("init", "-q")
            with open(os.path.join(tree, "src", "a.c"), "w") as f:
                f.write("int a;\n")
            g("add", "-A")
            g("commit", "-q", "-m", "one")
            real = subprocess.run

            def no_reflink(argv, *a, **kw):
                if "--reflink=always" in argv:
                    return subprocess.CompletedProcess(argv, 1, b"", b"cp: failed to clone")
                return real(argv, *a, **kw)
            dest = os.path.join(t, "ptrees", "k1")
            with mock.patch.dict(os.environ, {"PCG_HOME": t}), \
                    mock.patch("pg_claim_gate.builds.subprocess.run", side_effect=no_reflink):
                with self.assertRaises(builds.BuildInfraError) as cm:
                    builds.snapshot_tree(g("rev-parse", "HEAD"), dest, tree="rg-master-cassert")
            self.assertIn("reflink", str(cm.exception))
            self.assertFalse(os.path.lexists(dest))
        finally:
            shutil.rmtree(t, ignore_errors=True)

    def test_negatives_run_budget_is_sized_for_a_loaded_host(self):        # fails before
        spec = importlib.util.spec_from_file_location(
            "pcg_r17i_variant", os.path.join(ROOT, "calib", "negatives", "variant.py"))
        v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(v)
        import inspect
        self.assertGreaterEqual(v.RUN_TIMEOUT_S, 3600)
        self.assertEqual(inspect.signature(v.run_unittest).parameters["timeout_s"].default,
                         v.RUN_TIMEOUT_S)
        # the night's line: 840 s for 36 of the 65 tests of tests.test_oracles
        with open(os.path.join(FIX, "tests", "negatives.json")) as f:
            neg = json.load(f)["tests"]
        bad = [r for r in neg if r["outcome"] not in ("pass", "skip")]
        self.assertEqual(len(bad), 1)
        self.assertIn("timed out after 840 seconds", bad[0]["detail"])


class NoTmpdirSkips(unittest.TestCase):
    """Prevent the class: no skip in the suite may depend on where TMPDIR points."""

    FILES = sorted([os.path.join(ROOT, "tests", f) for f in os.listdir(os.path.join(ROOT, "tests"))
                    if f.startswith("test_") and f.endswith(".py")]
                   + [os.path.join(ROOT, "hard-run-e2", "test_kit_e2.py")])

    def test_no_skip_reason_names_tmpdir_or_btrfs(self):                    # fails before
        # ('tmpfs' alone is not flagged: the sandbox's own tmpfs and /dev/shm are host facts)
        bad = []
        for p in self.FILES:
            if os.path.basename(p) == "test_r17i.py":
                continue
            with open(p) as f:
                src = f.read()
            for m in re.finditer(r"\b(skipTest|SkipTest|skipUnless|skipIf)\(", src):
                depth, i = 1, m.end()
                while depth and i < len(src):          # the whole call, nested parens included
                    depth += {"(": 1, ")": -1}.get(src[i], 0)
                    i += 1
                call = src[m.start():i]
                if re.search(r"TMPDIR|btrfs", call):
                    bad.append(f"{os.path.relpath(p, ROOT)}: {call[:120]!r}")
        self.assertEqual(bad, [])

    def test_reflink_needs_go_through_the_scratch_helper(self):
        # a test that probes reflink to pick a directory takes that directory from tests/_scratch
        for rel in ("tests/test_r17h.py", "tests/test_builds_e2.py", "tests/test_patches.py",
                    "tests/test_capability_negatives.py"):
            with open(os.path.join(ROOT, rel)) as f:
                self.assertIn("reflink_root()", f.read(), rel)

    def test_scratch_reflink_root_ignores_a_tmpfs_tmpdir(self):
        t = _tmpfs_dir()
        try:
            with mock.patch.object(tempfile, "tempdir", t), \
                    mock.patch.dict(os.environ, {"PCG_REFLINK_TMP": "", "PCG_PATCH_TMP": ""}):
                r = _scratch.reflink_root()
        finally:
            shutil.rmtree(t, ignore_errors=True)
        self.assertIsNotNone(r)
        self.assertNotEqual(os.path.realpath(r), os.path.realpath(t))


class Audit(unittest.TestCase):
    """kit_e2.py audit-modules / skip-scan / skip-audit on real records and synthetic trees."""

    def _audit_dir(self, d, files):
        os.makedirs(os.path.join(d, "tests"))
        for f in files:
            shutil.copy(os.path.join(FIX, "tests", f), os.path.join(d, "tests", f))
        return d

    def test_the_nights_r17h_record_fails_the_audit_with_its_id(self):     # fails before
        with tempfile.TemporaryDirectory() as d:
            ok, lines = KE.skip_audit(self._audit_dir(d, ["suite.test_r17h.json"]))
        txt = "\n".join(lines)
        self.assertFalse(ok)
        self.assertRegex(txt, r"(?m)^  NOT RUN   " + re.escape(R17H_ID)
                         + r"  NOT RUN: no reflink copy.*btrfs TMPDIR.*outside the known list")
        self.assertIn("SKIP AUDIT FAILED: FAIL 0, NOT RUN outside the known list 1", txt)

    def test_known_skips_pass_and_the_negatives_timeout_fails(self):      # fails before
        with tempfile.TemporaryDirectory() as d:
            self._audit_dir(d, ["suite.test_builds.json", "suite.test_r3_runner.json",
                                "suite.test_r3_sandbox.json"])
            ok, lines = KE.skip_audit(d)
            self.assertTrue(ok, lines)
            self.assertIn("known 4", lines[-1])
            shutil.copy(os.path.join(FIX, "tests", "negatives.json"),
                        os.path.join(d, "tests", "negatives.json"))
            ok, lines = KE.skip_audit(d)
        self.assertFalse(ok)
        self.assertTrue(any(ln.startswith("  FAIL      setUpClass (tests.test_capability_"
                                          "negatives.OracleRulesNegative)") for ln in lines))

    def test_jail_mode_lists_jail_skips_apart(self):                      # fails before
        why = "BLOCKED_OUTSIDE_JAIL (NOT RUN): the sandbox refused (uid_map)"
        rec = {"tests": [{"id": "tests.test_sandbox.X.test_a", "outcome": "skip", "wall_s": 0,
                          "detail": why}]}
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "tests"))
            with open(os.path.join(d, "tests", "suite.test_sandbox.json"), "w") as f:
                json.dump(rec, f)
            self.assertFalse(KE.skip_audit(d)[0])
            ok, lines = KE.skip_audit(d, jail=True)
        self.assertTrue(ok)
        self.assertTrue(any(ln.startswith("  jail-only tests.test_sandbox.X.test_a")
                            for ln in lines))

    def test_static_records_count_only_for_modules_that_did_not_run(self):  # fails before
        with tempfile.TemporaryDirectory() as d:
            self._audit_dir(d, [])
            os.makedirs(os.path.join(d, "static"))
            skip = {"names": [], "tests": [{"id": "tests.test_zz.A.test_b", "outcome": "skip",
                                            "detail": "no thing here", "wall_s": 0}]}
            with open(os.path.join(d, "static", "suite.test_zz.json"), "w") as f:
                json.dump(skip, f)
            self.assertFalse(KE.skip_audit(d)[0])
            with open(os.path.join(d, "tests", "suite.test_zz.json"), "w") as f:
                json.dump({"names": [], "tests": [{"id": "tests.test_zz.A.test_b",
                                                   "outcome": "pass", "wall_s": 0}]}, f)
            self.assertTrue(KE.skip_audit(d)[0])

    def test_audit_modules_from_the_last_stamp_that_ran_the_suite(self):  # fails before
        with tempfile.TemporaryDirectory() as d:
            root, runs = os.path.join(d, "root"), os.path.join(d, "runs")
            os.makedirs(os.path.join(root, "tests"))
            files = {"test_a.py": "x = 1\n", "test_b.py": "from tests import _h\n",
                     "test_c.py": "c = 1\n", "test_r17q.py": "q = 1\n", "_h.py": "h = 1\n",
                     "test_capability_negatives.py": "n = 1\n"}
            for n, t in files.items():
                with open(os.path.join(root, "tests", n), "w") as f:
                    f.write(t)
            self.assertEqual(KE.audit_modules(root, runs)[0],
                             ["test_a", "test_b", "test_c", "test_r17q"])
            st = os.path.join(runs, "20261110T160405Z")
            os.makedirs(os.path.join(st, "tests"))
            with open(os.path.join(st, "tests", "suite.test_a.json"), "w") as f:
                f.write("{}")
            with open(os.path.join(st, "tree.sha256"), "w") as f:
                for n in files:
                    f.write(f"{KE._sha_file(os.path.join(root, 'tests', n))}  tests/{n}\n")
            os.makedirs(os.path.join(runs, "20261111T000000Z"))       # newer, no suite ran
            self.assertEqual(KE.audit_modules(root, runs)[0], ["test_r17q"])
            with open(os.path.join(root, "tests", "test_c.py"), "a") as f:
                f.write("# changed\n")
            with open(os.path.join(root, "tests", "_h.py"), "a") as f:
                f.write("# changed\n")
            with open(os.path.join(root, "tests", "test_d.py"), "w") as f:
                f.write("d = 1\n")
            mods, note = KE.audit_modules(root, runs)
        self.assertEqual(mods, ["test_b", "test_c", "test_d", "test_r17q"])
        self.assertIn("since stamp 20261110T160405Z", note)

    def test_skip_scan_records_decorator_skips_without_running(self):     # fails before
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "tests"))
            open(os.path.join(d, "tests", "__init__.py"), "w").close()
            with open(os.path.join(d, "tests", "test_zz.py"), "w") as f:
                f.write("import os, unittest\n"
                        "@unittest.skipUnless(os.environ.get('ZZ') == '1', 'set ZZ=1')\n"
                        "class A(unittest.TestCase):\n"
                        "    def test_a(self):\n        open('ran', 'w').close()\n"
                        "class B(unittest.TestCase):\n"
                        "    @unittest.skipIf(True, 'never here')\n"
                        "    def test_b(self):\n        pass\n"
                        "    def test_c(self):\n        open('ran', 'w').close()\n")
            p = subprocess.run([sys.executable, "-I", "-B", KIT, "skip-scan",
                                os.path.join(d, "out"), "test_zz"], cwd=d, capture_output=True,
                               text=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(os.path.join(d, "out", "suite.test_zz.json")) as f:
                rec = json.load(f)
            self.assertFalse(os.path.exists(os.path.join(d, "ran")))
        self.assertEqual(rec["scanned"], 3)
        self.assertEqual(sorted((r["id"], r["detail"]) for r in rec["tests"]),
                         [("tests.test_zz.A.test_a", "set ZZ=1"),
                          ("tests.test_zz.B.test_b", "never here")])


class Bytecode(unittest.TestCase):

    def test_oracle_child_writes_no_bytecode_into_the_package(self):      # fails before
        # round r17h saw pg_claim_gate/__pycache__ appear during a suite run: the child that
        # tests.test_oracles.HardeningE1 starts (_in_child) imported the package without -B, so
        # any run without PYTHONDONTWRITEBYTECODE wrote bytecode into the tree (the kit exports
        # it, a plain `python3 -B -m unittest` does not pass it on)
        root = tempfile.mkdtemp(prefix="pcg-r17i-bc-", dir=_scratch.reflink_root())
        self.addCleanup(shutil.rmtree, root, True)
        t = os.path.join(root, "t")
        subprocess.run(["cp", "-r", "--reflink=auto", ROOT, t], check=True)
        for dp, dn, _fn in os.walk(t):
            for n in [n for n in dn if n == "__pycache__"]:
                shutil.rmtree(os.path.join(dp, n))
        env = {k: v for k, v in os.environ.items() if k != "PYTHONDONTWRITEBYTECODE"}
        p = subprocess.run([sys.executable, "-B", "-E", "-s", "-m", "unittest",
                            "tests.test_oracles.HardeningE1.test_catastrophic_regex_bounded"],
                           cwd=t, env=env, capture_output=True, text=True, timeout=300)
        self.assertEqual(p.returncode, 0, p.stderr[-1500:])
        left = [dp for dp, dn, _fn in os.walk(t) if "__pycache__" in dn]
        self.assertEqual(left, [])


class SummaryCount(unittest.TestCase):

    def _stamp(self, d):
        shutil.copytree(FIX, d, dirs_exist_ok=True)
        return d

    def test_summary_g1_line_counts_g1_inputs_only(self):                  # fails before
        with tempfile.TemporaryDirectory() as d:
            self._stamp(d)
            allr = KE.g1_check(d)                        # what testgate reads: unchanged
            inp = KE.g1_check(d, inputs_only=True)
            KE.summary(d)
            with open(os.path.join(d, "summary.txt")) as f:
                summ = f.read()
        self.assertEqual(len(allr["unknown"]), 3)        # the r17h skip + 2 late CachedInstall
        self.assertEqual([u[1] for u in inp["unknown"]], [R17H_ID])
        self.assertIn("1 NOT RUN skip(s) outside the known list (D11-SKIP; first: "
                      + R17H_ID, summ)
        self.assertIn("a gate.suite re-run, as on resume, also reads the late.* records", summ)
        # the late lines are still listed, as before
        self.assertIn("(late step, runs after G1; not a G1 input unless the gate is re-run)", summ)

    def test_testgate_is_unchanged_on_the_nights_records(self):
        # the gate.suite log of the night read 1 FAIL and 1 unknown skip from these records
        # (late.test_builds did not exist yet when it ran)
        with tempfile.TemporaryDirectory() as d:
            self._stamp(d)
            os.unlink(os.path.join(d, "tests", "late.test_builds.json"))
            g = KE.g1_check(d)
        self.assertEqual([f[0] for f in g["fails"]],
                         ["setUpClass (tests.test_capability_negatives.OracleRulesNegative)"])
        self.assertEqual([u[1] for u in g["unknown"]], [R17H_ID])
        with open(os.path.join(FIX, "state", "gate.suite.log")) as f:
            self.assertIn("NOT RUN 5 (1 outside the known list)", f.read())


FAKE_BAD = '''import os, subprocess, tempfile, unittest
class T(unittest.TestCase):
    def test_needs_reflink(self):
        with tempfile.TemporaryDirectory() as d:   # the round-17h mistake: TMPDIR decides
            a = os.path.join(d, "a")
            open(a, "w").close()
            if subprocess.run(["cp", "--reflink=always", a, a + "2"],
                              capture_output=True).returncode:
                self.skipTest("NOT RUN: no reflink copy in this directory (use a btrfs TMPDIR)")
    def test_env(self):
        with open(os.environ["R17I_OUT"], "w") as f:
            f.write(tempfile.gettempdir() + "\\n" + os.environ.get("PCG_REQUIRE_SANDBOX", "-"))
'''
FAKE_GOOD = '''import os, subprocess, tempfile, unittest
from tests import _scratch
class T(unittest.TestCase):
    def test_needs_reflink(self):
        root = _scratch.reflink_root()
        if root is None:
            self.skipTest(_scratch.NOT_RUN_REFLINK)
        with tempfile.TemporaryDirectory(dir=root) as d:
            a = os.path.join(d, "a")
            open(a, "w").close()
            subprocess.run(["cp", "--reflink=always", a, a + "2"], check=True)
'''


class SkipAuditCommand(unittest.TestCase):
    """noche-a.sh skip-audit end to end on a minimal tree: the night's step path, this env."""

    def _tree(self, d, body):
        root = os.path.join(d, "root")
        for rel in ("hard-run-e2/noche-a.sh", "hard-run-e2/kit_e2.py", "hard-run/kit.py",
                    "tests/__init__.py", "tests/_scratch.py"):
            os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
            shutil.copy2(os.path.join(ROOT, rel), os.path.join(root, rel))
        with open(os.path.join(root, "tests", "test_r17zz.py"), "w") as f:
            f.write(body)
        return root

    def _run(self, d, root, out):
        home = tempfile.mkdtemp(prefix="pcg-r17i-home-", dir=_scratch.reflink_root())
        self.addCleanup(shutil.rmtree, home, True)
        env = dict(os.environ, TMPDIR=d, PCG_E2_RUNS=os.path.join(d, "runs"),
                   PCG_E2_SMOKE=os.path.join(d, "smoke"), PCG_HOME=home,
                   R17I_OUT=os.path.join(d, "env.txt"), PCG_REFLINK_TMP="", PCG_PATCH_TMP="")
        env.pop("PCG_REQUIRE_SANDBOX", None)
        return subprocess.run([os.path.join(root, "hard-run-e2", "noche-a.sh"), "skip-audit",
                               "--out", out], capture_output=True, text=True, timeout=300,
                              env=env)

    def test_a_tmpdir_dependent_skip_fails_the_audit_under_the_kit_env(self):  # fails before
        d = _tmpfs_dir()
        self.addCleanup(shutil.rmtree, d, True)
        root = self._tree(d, FAKE_BAD)
        p = self._run(d, root, os.path.join(d, "a1"))
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertRegex(p.stdout, r"(?m)^  NOT RUN   tests\.test_r17zz\.T\.test_needs_reflink  "
                                   r"NOT RUN: no reflink copy .*btrfs TMPDIR")
        self.assertIn("SKIP AUDIT FAILED", p.stdout)
        with open(os.path.join(d, "env.txt")) as f:
            tmp, req = f.read().split("\n")
        self.assertEqual((tmp, req), (d, "1"))           # this TMPDIR; setup_env's variables
        with open(os.path.join(d, "a1", "tests", "suite.test_r17zz.json")) as f:
            rec = json.load(f)
        self.assertEqual(rec["env"].get("PCG_K1_REBUILD"), "1")
        self.assertTrue(os.path.isfile(os.path.join(d, "a1", "state", "suite.test_r17zz.log")))

    def test_the_fixed_test_passes_the_audit(self):                       # fails before
        d = _tmpfs_dir()
        self.addCleanup(shutil.rmtree, d, True)
        root = self._tree(d, FAKE_GOOD)
        p = self._run(d, root, os.path.join(d, "a2"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("SKIP AUDIT PASSED: FAIL 0, NOT RUN outside the known list 0", p.stdout)


class SmokeAudit(unittest.TestCase):

    def test_smoke_runs_the_audit_after_the_preflight(self):              # fails before
        with tempfile.TemporaryDirectory() as d:
            e = dict(os.environ, PCG_E2_RUNS=os.path.join(d, "runs"),
                     PCG_E2_SMOKE=os.path.join(d, "smoke"), PCG_HOME=os.path.join(d, "home"))
            p = subprocess.run([SH, "smoke", "--dry-run"], capture_output=True, text=True,
                               timeout=120, env=e)
        self.assertEqual(p.returncode, 0, p.stderr)
        out = p.stdout
        self.assertIn("skip-audit (timeout 1500s)", out)
        self.assertRegex(out, r"noche-a\.sh _audit '?<name>|noche-a\.sh _audit ")
        self.assertLess(out.index("preflight (all the night's items"), out.index("skip-audit"))
        self.assertLess(out.index("skip-audit"), out.index("rebuild-digest (timeout"))

    def _sm(self, d, audit_rc, audit_log):
        good = {"k1-export": {"status": "PASSED", "reasons": [], "runs": [{}], "wall_s": 1},
                "rebuild-digest": {"status": "SAME", "wall_s": 1, "sha": "a" * 40},
                "patched-build": {"status": "BUILT", "removed": True, "wall_s": 1},
                "base-suite": None}
        os.makedirs(os.path.join(d, "pilots", "patched-build"))
        os.makedirs(os.path.join(d, "pilots", "base-suite"))
        good["base-suite"] = {"status": "MEASURED", "returncode": 0, "wall_s": 1,
                              "summary_lines": ["# All 1 tests passed."]}
        for name, rel in KE.SMOKE_PILOTS:
            with open(os.path.join(d, "pilots", rel), "w") as f:
                json.dump(good[name], f)
        rows = ["preflight\t0\t5"] + ([f"skip-audit\t{audit_rc}\t9"] if audit_rc is not None
                                      else []) + [f"{n}\t0\t9" for n, _ in KE.SMOKE_PILOTS]
        rows.append("negatives\t0\t9")                    # round r17j: a passed negatives row
        with open(os.path.join(d, "negatives.log"), "w") as f:
            f.write("NEGATIVES SMOKE PASSED: 1 tests in 1 classes\n")
        with open(os.path.join(d, "steps.tsv"), "w") as f:
            f.write("\n".join(rows) + "\n")
        if audit_log is not None:
            with open(os.path.join(d, "skip-audit.log"), "w") as f:
                f.write(audit_log)
        return KE.smoke_check(d)

    def test_smoke_check_needs_a_passed_audit(self):                      # fails before
        with tempfile.TemporaryDirectory() as d:
            ok, lines = self._sm(d, None, None)
        self.assertFalse(ok)
        self.assertIn("FAIL  skip-audit      NOT RUN", "\n".join(lines))
        bad = ("skip audit x\n  NOT RUN   " + R17H_ID + "  NOT RUN: no reflink copy\n"
               "SKIP AUDIT FAILED: FAIL 0, NOT RUN outside the known list 1, known 0\n")
        with tempfile.TemporaryDirectory() as d:
            ok, lines = self._sm(d, 1, bad)
        txt = "\n".join(lines)
        self.assertFalse(ok)
        self.assertIn("FAIL  skip-audit      rc 1", txt)
        self.assertIn("        | NOT RUN   " + R17H_ID, txt)
        with tempfile.TemporaryDirectory() as d:
            ok, lines = self._sm(d, 0, "SKIP AUDIT PASSED: FAIL 0, NOT RUN outside the known "
                                       "list 0, known 2\n")
        self.assertTrue(ok, lines)
        self.assertEqual([ln.split()[0] for ln in lines[1:]], ["PASS"] * 7)   # r17j/k: + 2 rows


class Docs(unittest.TestCase):

    def test_status_and_manu_document_round_r17i(self):                    # fails before
        with open(os.path.join(ROOT, "e2-status.md")) as f:
            st = f.read()
        if not os.path.exists(os.path.join(ROOT, "hard-run-e2", "MANU-e2.md")):
            self.skipTest("NOT RUN: the operator notes are not in the public export")
        with open(os.path.join(ROOT, "hard-run-e2", "MANU-e2.md")) as f:
            manu = f.read()
        self.assertIn("## 28. Round r17i", st)
        self.assertIn("Ronda 17i", manu)
        self.assertIn("freeze-e2o", manu)
        self.assertIn("skip-audit", manu)


if __name__ == "__main__":
    unittest.main()
