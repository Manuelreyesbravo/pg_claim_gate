# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r17h (e2-status.md section 27): why s2.patched-build ended `make install` rc 2 on night A
20261110T044639Z, and a smoke test to run before the next night.

Root cause: PostgreSQL's build makes src/include/storage/lwlocknames.h an ABSOLUTE symlink into
the warm tree it was built in; `cp -a` (snapshot_tree) keeps it, so inside the build sandbox
(Landlock: only the ptree, the tmp prefix and the toolchain are readable) `make install` stopped
with 'install: cannot open ./storage/lwlocknames.h for reading: Permission denied'. buildbox
discarded that text, so the record said only rc 2. (Outside the sandbox the same link silently
reads the BASE tree's header.) Fixed here:

  Relink     builds._relink_abs_symlinks / snapshot_tree: absolute links into the warm tree become
             relative links inside the snapshot; a link into another warm tree is refused
  Tails      buildbox.main keeps the last 4 KiB of the failing step's output; the pilot records
             `fail` and prints the cause; the probe keeps `log_tail`; kit.log gets the cause
  PilotRc    a patched build that fails is rc 1 (it was rc 0, "a measurement")
  Smoke      noche-a.sh smoke: preflight, one real warm build, the patched build, a base suite,
             SMOKE PASSED / SMOKE FAILED; kit_e2.py smoke-check / fail-lines

Fixtures are real: tests/fixtures/r17h/stamp-20261110T044639Z holds that stamp's patched-build
pilot record and build.out unedited. Tests marked "fails before" fail on freeze-e2m."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
KIT = os.path.join(ROOT, "hard-run-e2", "kit_e2.py")
SH = os.path.join(ROOT, "hard-run-e2", "noche-a.sh")
FIX = os.path.join(ROOT, "tests", "fixtures", "r17h")
PB = os.path.join(FIX, "stamp-20261110T044639Z", "pilots", "patched-build")
sys.path.insert(0, ROOT)
from pg_claim_gate import buildbox, builds  # noqa: E402
from calib import e2_pilots  # noqa: E402
from tests import _scratch  # noqa: E402

_spec = importlib.util.spec_from_file_location("kit_e2_r17h", KIT)
KE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(KE)


def _func(src: str, name: str) -> str:
    a = src.index(f"\n{name}() {{") + 1
    return src[a:src.index("\n}\n", a) + 3]


_REAL_RUN = subprocess.run


def _cp_run(argv, *a, **kw):
    """snapshot_tree's `cp -a --reflink=always`, minus the SELinux context copy that fails in the
    agent jail ('failed to restore the default file creation context'); outside it is `-a`."""
    if argv[:3] == ["cp", "-a", "--reflink=always"]:
        argv = ["cp", "-r", "--preserve=mode,timestamps,links", "--reflink=always", *argv[3:]]
    return _REAL_RUN(argv, *a, **kw)


def _reflinks(d: str) -> bool:
    a, b = os.path.join(d, ".rl-a"), os.path.join(d, ".rl-b")
    with open(a, "w") as f:
        f.write("x")
    ok = _REAL_RUN(["cp", "--reflink=always", a, b], capture_output=True).returncode == 0
    for p in (a, b):
        if os.path.exists(p):
            os.unlink(p)
    return ok


class Relink(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.realpath(self.tmp.name)
        self.env = mock.patch.dict(os.environ, {"PCG_HOME": self.home})
        self.env.start()
        self.old = os.path.join(self.home, "arboles", "rg-master-cassert")
        self.new = os.path.join(self.home, "ptrees", "k1.tmp-x")
        for d in (self.old, self.new):
            os.makedirs(os.path.join(d, "src", "include", "storage"))
            os.makedirs(os.path.join(d, "src", "backend", "storage", "lmgr"))
            with open(os.path.join(d, "src", "backend", "storage", "lmgr", "lwl.h"), "w") as f:
                f.write("generated\n")

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def _link(self, target):
        p = os.path.join(self.new, "src", "include", "storage", "lwl.h")
        os.symlink(target, p)
        return p

    def test_absolute_link_into_the_warm_tree_becomes_relative(self):    # fails before
        link = self._link(os.path.join(self.old, "src/backend/storage/lmgr/lwl.h"))
        n = builds._relink_abs_symlinks(self.new, [self.old])
        self.assertEqual(n, 1)
        self.assertEqual(os.readlink(link), "../../backend/storage/lmgr/lwl.h")
        self.assertEqual(os.path.realpath(link),
                         os.path.join(self.new, "src/backend/storage/lmgr/lwl.h"))
        moved = self.new + ".moved"
        os.rename(self.new, moved)                       # the snapshot is renamed into place
        self.assertTrue(os.path.isfile(os.path.join(moved, "src/include/storage/lwl.h")))

    def test_other_links_are_left_alone(self):                           # fails before
        rel = self._link("../../backend/storage/lmgr/lwl.h")
        self.assertEqual(builds._relink_abs_symlinks(self.new, [self.old]), 0)
        self.assertEqual(os.readlink(rel), "../../backend/storage/lmgr/lwl.h")
        os.unlink(rel)
        self._link("/usr/bin/env")                       # absolute, but not into any warm tree
        self.assertEqual(builds._relink_abs_symlinks(self.new, [self.old]), 0)
        self.assertEqual(os.readlink(os.path.join(self.new, "src/include/storage/lwl.h")),
                         "/usr/bin/env")

    def test_a_link_into_another_warm_tree_is_refused(self):             # fails before
        other = os.path.join(self.home, "arboles", "rg-REL_18_STABLE-cassert")
        self._link(os.path.join(other, "src/backend/storage/lmgr/lwl.h"))
        with self.assertRaises(builds.BuildInfraError) as cm:
            builds._relink_abs_symlinks(self.new, [self.old])
        self.assertIn("another warm tree", str(cm.exception))


class SnapshotRelinks(unittest.TestCase):
    """snapshot_tree end to end on a synthetic git repository (as test_builds_e2.SnapshotTree)."""

    def test_the_snapshot_has_no_link_into_the_warm_tree(self):          # fails before
        # round r17i: the reflink-capable directory comes from tests/_scratch (PCG_HOME on the
        # kit's hosts), never from TMPDIR: the kit runs with TMPDIR on tmpfs, and this skip
        # ("use a btrfs TMPDIR") closed G1 on night A 20261110T160405Z
        root = _scratch.reflink_root()
        if root is None:
            self.skipTest(_scratch.NOT_RUN_REFLINK)
        with tempfile.TemporaryDirectory(prefix="pcg-r17h-", dir=root) as d:
            home = os.path.realpath(d)
            self.assertTrue(_reflinks(home), home)
            tree = os.path.join(home, "arboles", "rg-master-cassert")
            os.makedirs(os.path.join(tree, "src", "include", "storage"))
            os.makedirs(os.path.join(tree, "src", "backend", "storage", "lmgr"))
            genv = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        HOME=home, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@invalid",
                        GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@invalid")

            def g(*a):
                return subprocess.run(["git", "-C", tree, *a], check=True, capture_output=True,
                                      text=True, env=genv).stdout.strip()
            g("init", "-q")
            with open(os.path.join(tree, ".gitignore"), "w") as f:
                f.write("lwlocknames.h\n")
            with open(os.path.join(tree, "src", "a.c"), "w") as f:
                f.write("int a;\n")
            g("add", "-A")
            g("commit", "-q", "-m", "one")
            head = g("rev-parse", "HEAD")
            gen = os.path.join(tree, "src", "backend", "storage", "lmgr", "lwlocknames.h")
            with open(gen, "w") as f:                       # the generated header
                f.write("#define A 1\n")
            os.symlink(gen, os.path.join(tree, "src", "include", "storage", "lwlocknames.h"))
            dest = os.path.join(home, "ptrees", "k1")
            with mock.patch.dict(os.environ, {"PCG_HOME": home}), \
                    mock.patch("pg_claim_gate.builds.subprocess.run", side_effect=_cp_run):
                builds.snapshot_tree(head, dest, tree="rg-master-cassert")
            link = os.path.join(dest, "src", "include", "storage", "lwlocknames.h")
            self.assertFalse(os.path.isabs(os.readlink(link)), os.readlink(link))
            self.assertEqual(os.path.realpath(link), os.path.join(
                dest, "src", "backend", "storage", "lmgr", "lwlocknames.h"))
            with open(link) as f:
                self.assertEqual(f.read(), "#define A 1\n")
            # the warm tree itself is untouched
            self.assertEqual(os.readlink(os.path.join(tree, "src", "include", "storage",
                                                      "lwlocknames.h")), gen)


class _Res:
    def __init__(self, rc, output="", status="ok", truncated=False):
        self.returncode, self.output, self.status = rc, output, status
        self.truncated, self.mountns, self.notes = truncated, True, ["mountns=true"]


class BuildboxTail(unittest.TestCase):

    def _run(self, results):
        spec = {"schema": buildbox.SCHEMA, "steps": [["make", "-j8", "-C", "/x"],
                                                     ["make", "-C", "/x", "install"],
                                                     ["true"]],
                "scratch": "/s", "ro": [], "ptree": "/x", "prefix": "/p", "env": {}}
        with tempfile.TemporaryDirectory() as d:
            sp = os.path.join(d, "spec.json")
            with open(sp, "w") as f:
                json.dump(spec, f)
            out = io.StringIO()
            with mock.patch("pg_claim_gate.sandbox.run", side_effect=results), \
                    contextlib.redirect_stdout(out):
                rc = buildbox.main([sp])
        return rc, [json.loads(ln) for ln in out.getvalue().splitlines()]

    def test_the_failing_step_keeps_the_tail_of_its_output(self):         # fails before
        text = "line\n" * 2000 + "install: cannot open './storage/lwlocknames.h' for reading: " \
            "Permission denied\nmake: *** [GNUmakefile:11: install-src-recurse] Error 2\n"
        rc, recs = self._run([_Res(0, "fine"), _Res(2, text)])
        self.assertEqual(rc, 1)
        self.assertEqual(len(recs), 2)                       # stops at the failure
        self.assertNotIn("output_tail", recs[0])             # ok steps stay small
        tail = recs[1]["output_tail"]
        self.assertLessEqual(len(tail.encode()), buildbox.TAIL_BYTES)
        self.assertIn("lwlocknames.h' for reading: Permission denied", tail)
        self.assertTrue(tail.rstrip().endswith("Error 2"))
        self.assertIn("make -C /x install", recs[1]["cmd"])
        self.assertEqual(recs[1]["returncode"], 2)

    def test_a_sandbox_failure_keeps_its_text_too(self):                 # fails before
        rc, recs = self._run([_Res(None, "@@pcg-sandbox setup_error spool: boom",
                                   status="setup_error")])
        self.assertEqual(rc, 1)
        self.assertIn("setup_error spool: boom", recs[0]["output_tail"])

    def test_all_ok_has_no_tails(self):
        rc, recs = self._run([_Res(0), _Res(0), _Res(0)])
        self.assertEqual(rc, 0)
        self.assertTrue(all("output_tail" not in r for r in recs))

    def test_output_tail_is_bounded(self):                               # fails before
        self.assertEqual(len(buildbox.output_tail("x" * 100000).encode()), 4096)
        self.assertEqual(buildbox.output_tail(""), "")
        self.assertEqual(buildbox.output_tail(None), "")
        self.assertEqual(buildbox.output_tail("abc"), "abc")


class PilotCause(unittest.TestCase):

    def _real_steps(self):
        with open(os.path.join(PB, "pilot.json")) as f:
            return json.load(f)["steps"]

    def test_failure_of_names_the_step_and_its_text(self):               # fails before
        steps = self._real_steps()                           # the real night A record: no text
        f = e2_pilots.failure_of(steps, b"", None)
        self.assertEqual(f["returncode"], 2)
        self.assertIn("make -C", f["cmd"])
        self.assertEqual(f["tail"], "")                      # that run kept none: the point
        steps[-1]["output_tail"] = "install: cannot open ...: Permission denied\n"
        steps[-1]["cmd"] = "make -C /p install prefix=/q CC=cc"
        f = e2_pilots.failure_of(steps, b"", None)
        self.assertEqual(f["cmd"], "make -C /p install prefix=/q CC=cc")
        self.assertIn("Permission denied", f["tail"])

    def test_failure_of_other_shapes(self):                              # fails before
        f = e2_pilots.failure_of([], b"compila: no slot\n", None)
        self.assertEqual(f["cmd"], "(no step ran)")
        self.assertIn("no slot", f["tail"])
        f = e2_pilots.failure_of([{"step": ["make"], "status": "ok", "returncode": 0}], b"",
                                 ["bin/x: setuid"])
        self.assertEqual(f["cmd"], "validate_install")
        self.assertIn("setuid", f["tail"])

    def _pilot(self, run_rc, output_tail, problems=None):
        """cmd_patched_build with every host-side collaborator replaced."""
        from pg_claim_gate import patches
        step = {"step": ["make", "-C", "/p"], "cmd": "make -C /p install", "status": "ok",
                "returncode": run_rc, "output_tail": output_tail}
        proc = subprocess.CompletedProcess([], 1 if run_rc else 0,
                                           (json.dumps(step) + "\n").encode(), b"")

        class Base:
            prefix, flags_digest, flags, contrib = "/inst/k", "dd", ["x"], ["amcheck"]

        class Acq:
            def __enter__(self_):
                return Base()

            def __exit__(self_, *a):
                return False
        with tempfile.TemporaryDirectory() as d:
            a = mock.Mock(out=os.path.join(d, "o"), tree="rg-master-cassert", timeout=60)
            buf = io.StringIO()
            with mock.patch.object(builds, "_tree_head", return_value="a" * 40), \
                    mock.patch.object(builds, "acquire_sha", return_value=Acq()), \
                    mock.patch.object(builds, "snapshot_tree"), \
                    mock.patch.object(e2_pilots, "revert_patch", return_value=b"diff"), \
                    mock.patch.object(patches, "apply_to_tree",
                                      return_value=mock.Mock(tree="t" * 40, rejected=[])), \
                    mock.patch.object(patches, "untrusted_key", return_value="kk"), \
                    mock.patch.object(patches, "untrusted_dir", return_value=d + "/u"), \
                    mock.patch.object(buildbox, "overlay", return_value=[]), \
                    mock.patch.object(buildbox, "build_spec", return_value={"steps": []}), \
                    mock.patch.object(buildbox, "run_under_compila", return_value=proc), \
                    mock.patch.object(buildbox, "validate_install",
                                      return_value=problems or []), \
                    mock.patch.object(builds, "_p", side_effect=lambda *p: os.path.join(d, *p)), \
                    contextlib.redirect_stdout(buf):
                rc = e2_pilots.cmd_patched_build(a)
            with open(os.path.join(d, "o", "pilot.json")) as f:
                rec = json.load(f)
        return rc, rec, buf.getvalue()

    def test_a_failed_patched_build_fails_the_step_and_says_why(self):   # fails before
        rc, rec, out = self._pilot(2, "install: cannot open './storage/lwlocknames.h'\n"
                                      "make: *** Error 2\n")
        self.assertEqual(rc, e2_pilots.RC_INFRA)             # was RC_OK: PASS with no cause
        self.assertEqual(rec["status"], "BUILD_FAILED")
        self.assertEqual(rec["fail"]["returncode"], 2)
        self.assertIn("lwlocknames.h", rec["fail"]["tail"])
        self.assertIn("patched-build: BUILD_FAILED at make -C /p install", out)
        self.assertIn("lwlocknames.h", out)

    def test_a_good_patched_build_is_rc_0(self):
        rc, rec, out = self._pilot(0, "")
        self.assertEqual(rc, e2_pilots.RC_OK)
        self.assertEqual(rec["status"], "BUILT")
        self.assertNotIn("fail", rec)

    def test_the_probe_keeps_the_log_tail(self):                         # fails before
        err = builds.BuildError("make", "gcc: error: boom\nmake: *** Error 1", "/l.log", "a" * 40)
        meta = {"lane": "master", "flavor": "cassert", "contrib": ["amcheck"],
                "regress_dir": "/r", "install_digest": "d"}
        with mock.patch.object(e2_pilots, "cached_master_ref",
                               return_value={"key": "k", "prefix": "/p", "meta": meta}), \
                mock.patch.object(builds, "install_digest", return_value="d"), \
                mock.patch.object(builds, "probe_install", side_effect=err):
            rec = e2_pilots._probe_one("a" * 40, "rg-master-cassert", builds)
        self.assertEqual(rec["status"], "BUILD_FAILED")
        self.assertIn("gcc: error: boom", rec["log_tail"])


def _stamp(d, probe_rec=None, steps=()):
    os.makedirs(os.path.join(d, "pilots"), exist_ok=True)
    os.makedirs(os.path.join(d, "state"), exist_ok=True)
    return d


class KitCauses(unittest.TestCase):

    def test_fail_lines_from_the_pilot_record(self):                     # fails before
        with tempfile.TemporaryDirectory() as d:
            _stamp(d)
            os.makedirs(os.path.join(d, "pilots", "patched-build"))
            rec = {"probe": "patched-build", "status": "BUILD_FAILED",
                   "fail": {"cmd": "make -C /p install", "status": "ok", "returncode": 2,
                            "tail": "a\nb\nc\ninstall: cannot open x: Permission denied\n"}}
            with open(os.path.join(d, "pilots", "patched-build", "pilot.json"), "w") as f:
                json.dump(rec, f)
            lines = KE.fail_lines(d, "s2.patched-build", "1")
        self.assertEqual(lines[0], "patched-build BUILD_FAILED at make -C /p install "
                                   "(rc 2, sandbox ok)")
        self.assertIn("| install: cannot open x: Permission denied", lines)

    def test_fail_lines_rows_of_tree_b_and_the_step_log(self):           # fails before
        with tempfile.TemporaryDirectory() as d:
            _stamp(d)
            with open(os.path.join(d, "pilots", "tree-b.json"), "w") as f:
                json.dump({"probe": "tree-b", "rows": [
                    {"status": "SAME"},
                    {"status": "BUILD_FAILED", "why": "build failed at make\nmore",
                     "log_tail": "x\nmake: *** Error 1\n"}]}, f)
            lines = KE.fail_lines(d, "pilot.tree-b")
            self.assertEqual(lines[0], "tree-b BUILD_FAILED: build failed at make")
            self.assertEqual(lines[1:], ["| x", "| make: *** Error 1"])
            with open(os.path.join(d, "state", "pilot.isolation.log"), "w") as f:
                f.write("one\ntwo\nthree\n")
            lines = KE.fail_lines(d, "pilot.isolation", "1")
            self.assertEqual(lines, ["step log pilot.isolation (rc 1), last lines:",
                                     "| one", "| two", "| three"])
            self.assertEqual(KE.fail_lines(d, "pilot.nothing", "1"), [])

    def test_the_real_night_a_record_is_a_failed_row(self):              # fails before
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(os.path.join(FIX, "stamp-20261110T044639Z", "pilots"),
                            os.path.join(d, "pilots"))
            lines = KE.fail_lines(d, "s2.patched-build", "0")
        self.assertEqual(lines, ["patched-build BUILD_FAILED"])

    def test_fail_lines_cli(self):                                       # fails before
        with tempfile.TemporaryDirectory() as d:
            _stamp(d)
            with open(os.path.join(d, "state", "k2.base.log"), "w") as f:
                f.write("boom\n")
            p = subprocess.run([sys.executable, "-I", "-B", KIT, "fail-lines", d, "k2.base",
                                "1"], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0)
        self.assertIn("| boom", p.stdout)


GOOD = {
    # round r17k: the smoke test's k1-export row (a passed one here; tests/test_r17k.py checks
    # the failing ones)
    "k1-export": {"probe": "k1-export", "status": "PASSED", "reasons": [], "wall_s": 300.0,
                  "runs": [{"status": "ok", "export_s": 0.2}] * 12, "export_max_s": 0.2,
                  "bound_s": 6.0},
    "rebuild-digest": {"probe": "rebuild-digest", "status": "SAME", "wall_s": 41.2,
                       "sha": "d0a4f66217c8ced61c6e55486d8291edd1931eb1"},
    "patched-build": {"probe": "patched-build", "status": "BUILT", "removed": True,
                      "wall_s": 20.1, "snapshot_s": 0.4, "build_wall_s": 15.0},
    "base-suite": {"probe": "base-suite", "status": "MEASURED", "returncode": 0,
                   "sandbox_status": "ok", "wall_s": 13.5,
                   "summary_lines": ["1..239", "# All 239 tests passed."]},
}
PATHS = {"k1-export": "k1-export.json",
         "rebuild-digest": "rebuild-digest.json",
         "patched-build": os.path.join("patched-build", "pilot.json"),
         "base-suite": os.path.join("base-suite", "pilot.json")}


def _smoke_dir(d, recs, rcs=None, preflight=0):
    rcs = rcs or {}
    rows = [f"preflight\t{preflight}\t12"]
    # round r17i: the smoke test's skip audit row (a passed audit here; tests/test_r17i.py
    # SmokeAudit checks the failing ones)
    rows.append("skip-audit\t0\t20")
    with open(os.path.join(d, "skip-audit.log"), "w") as f:
        f.write("SKIP AUDIT PASSED: FAIL 0, NOT RUN outside the known list 0, known 4\n")
    # round r17j: the smoke test's negatives row (a passed one here; tests/test_r17j.py checks
    # the failing ones)
    rows.append("negatives\t0\t900")
    with open(os.path.join(d, "negatives.log"), "w") as f:
        f.write("NEGATIVES SMOKE PASSED: 30 tests in 12 classes, FAIL 0, NOT RUN outside the "
                "known list 0, known 0, classes not run 0\n")
    for name, rel in PATHS.items():
        if name in recs:
            p = os.path.join(d, "pilots", rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                json.dump(recs[name], f)
        if name in rcs or name in recs:
            rows.append(f"{name}\t{rcs.get(name, 0)}\t30")
    with open(os.path.join(d, "steps.tsv"), "w") as f:
        f.write("\n".join(rows) + "\n")
    return d


class SmokeCheck(unittest.TestCase):

    def test_all_good_passes(self):                                      # fails before
        with tempfile.TemporaryDirectory() as d:
            ok, lines = KE.smoke_check(_smoke_dir(d, GOOD))
        self.assertTrue(ok)
        self.assertEqual([ln.split()[0] for ln in lines[1:]], ["PASS"] * 7)   # r17i/j/k: + 3 rows
        self.assertIn("# All 239 tests passed.", "\n".join(lines))

    def test_the_real_night_a_failure_is_a_fail_with_its_step(self):     # fails before
        with open(os.path.join(PB, "pilot.json")) as f:
            real = json.load(f)
        real["steps"][-1]["output_tail"] = "install: cannot open ...: Permission denied\n"
        real["fail"] = e2_pilots.failure_of(real["steps"], b"", None)
        recs = dict(GOOD, **{"patched-build": real})
        with tempfile.TemporaryDirectory() as d:
            ok, lines = KE.smoke_check(_smoke_dir(d, recs, {"patched-build": 1}))
        txt = "\n".join(lines)
        self.assertFalse(ok)
        self.assertRegex(txt, r"(?m)^FAIL  patched-build\s+BUILD_FAILED at make -C ")
        self.assertIn("| install: cannot open", txt.replace("        ", ""))
        self.assertRegex(txt, r"(?m)^PASS  rebuild-digest")

    def test_missing_records_and_timeouts(self):                         # fails before
        with tempfile.TemporaryDirectory() as d:
            _smoke_dir(d, {"rebuild-digest": GOOD["rebuild-digest"]})
            ok, lines = KE.smoke_check(d)
        txt = "\n".join(lines)
        self.assertFalse(ok)
        self.assertRegex(txt, r"FAIL  patched-build\s+NOT RUN \(the smoke test stopped")
        with tempfile.TemporaryDirectory() as d:
            _smoke_dir(d, {}, {"rebuild-digest": 124})
            ok, lines = KE.smoke_check(d)
        self.assertRegex("\n".join(lines), r"FAIL  rebuild-digest\s+TIMED OUT")
        with tempfile.TemporaryDirectory() as d:        # a record but a non-zero step rc
            _smoke_dir(d, GOOD, {"base-suite": 1})
            ok, lines = KE.smoke_check(d)
        self.assertFalse(ok)

    def test_preflight_failure_and_different_digest(self):               # fails before
        with tempfile.TemporaryDirectory() as d:
            ok, lines = KE.smoke_check(_smoke_dir(d, GOOD, preflight=3))
        self.assertFalse(ok)
        self.assertRegex(lines[1], r"^FAIL  preflight")
        diff = dict(GOOD["rebuild-digest"], status="DIFFERENT",
                    compare={"counts": {"changed": 2}})
        with tempfile.TemporaryDirectory() as d:        # a measurement, not a smoke failure
            ok, lines = KE.smoke_check(_smoke_dir(d, dict(GOOD, **{"rebuild-digest": diff})))
        self.assertTrue(ok)
        self.assertIn("a measurement, not a smoke failure", "\n".join(lines))

    def test_failed_suite_and_infra_probe_show_causes(self):             # fails before
        suite = dict(GOOD["base-suite"], returncode=1,
                     summary_lines=["not ok 12 - foo", "# 1 of 239 tests failed."])
        probe = {"probe": "rebuild-digest", "status": "INFRA", "why": "BuildInfraError: x\nmore",
                 "log_tail": "stage said: no\n"}
        recs = dict(GOOD, **{"base-suite": suite, "rebuild-digest": probe})
        with tempfile.TemporaryDirectory() as d:
            ok, lines = KE.smoke_check(_smoke_dir(d, recs, {"rebuild-digest": 1}))
        txt = "\n".join(lines)
        self.assertFalse(ok)
        self.assertIn("BuildInfraError: x", txt)
        self.assertIn("stage said: no", txt)
        self.assertIn("1 of 239 tests failed", txt)

    def test_cli_exit_codes(self):                                       # fails before
        for recs, want in ((GOOD, 0), ({}, 1)):
            with tempfile.TemporaryDirectory() as d:
                _smoke_dir(d, recs)
                p = subprocess.run([sys.executable, "-I", "-B", KIT, "smoke-check", d],
                                   capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, want, p.stdout)


class SmokeScript(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(SH) as f:
            cls.src = f.read()
        cls.fns = "\n".join(_func(cls.src, n) for n in (
            "q", "smoke_names", "smoke_snapshot", "smoke_cleanup", "smoke_step"))

    def _bash(self, script, **env):
        e = dict(os.environ, **env)
        return subprocess.run(["bash", "-c", "set -euo pipefail\n" + script], capture_output=True,
                              text=True, timeout=120, env=e)

    def test_dry_run_lists_the_smoke_test_and_writes_nothing(self):      # fails before
        with tempfile.TemporaryDirectory() as d:
            e = dict(os.environ, PCG_E2_RUNS=os.path.join(d, "runs"),
                     PCG_E2_SMOKE=os.path.join(d, "smoke"), PCG_HOME=os.path.join(d, "home"))
            p = subprocess.run([SH, "smoke", "--dry-run"], capture_output=True, text=True,
                               timeout=120, env=e)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(os.listdir(d), [])
        out = p.stdout
        self.assertIn("== smoke test (nothing is run", out)
        for name in ("rebuild-digest (timeout 900s)", "patched-build (timeout 600s)",
                     "base-suite (timeout 300s)"):
            self.assertIn(name, out)
        self.assertIn("calib/e2_pilots.py rebuild-digest", out)
        self.assertIn("calib/e2_pilots.py patched-build", out)
        self.assertIn("calib/e2_pilots.py base-suite", out)
        self.assertIn("preflight (all the night's items", out)

    def test_dry_run_of_the_night_points_at_the_smoke_test(self):        # fails before
        p = subprocess.run([SH, "dry-run", "--only", "late.*"], capture_output=True, text=True,
                           timeout=120)
        self.assertIn("Before the night: 'noche-a.sh smoke'", p.stdout)
        self.assertTrue(p.stdout.rstrip().endswith("Nothing was run."))

    def test_help_lists_smoke(self):                                     # fails before
        p = subprocess.run([SH, "help"], capture_output=True, text=True, timeout=60)
        self.assertRegex(p.stdout, r"(?m)^\s+hard-run-e2/noche-a.sh smoke \[opts\]")

    def test_smoke_never_runs_beside_a_night(self):                      # fails before
        with tempfile.TemporaryDirectory() as d:
            runs = os.path.join(d, "runs")
            os.makedirs(runs)
            holder = subprocess.Popen([sys.executable, "-I", "-B", "-c", (
                "import fcntl, sys, time\nf = open(sys.argv[1], 'a')\n"
                "fcntl.flock(f, fcntl.LOCK_EX)\nprint('held', flush=True)\ntime.sleep(60)\n"),
                os.path.join(runs, ".kit.lock")], stdout=subprocess.PIPE, text=True)
            try:
                self.assertEqual(holder.stdout.readline().strip(), "held")
                e = dict(os.environ, PCG_E2_RUNS=runs, PCG_E2_SMOKE=os.path.join(d, "smoke"),
                         PCG_HOME=os.path.join(d, "home"))
                p = subprocess.run([SH, "smoke"], capture_output=True, text=True, timeout=120,
                                   env=e)
            finally:
                holder.kill()
                holder.wait()
            self.assertEqual(p.returncode, 1)
            self.assertIn("kit.lock is held: the smoke test never runs beside a night", p.stderr)
            self.assertFalse(os.path.exists(os.path.join(d, "smoke")))

    def test_smoke_steps_have_deadlines_and_a_cap(self):                 # fails before
        with tempfile.TemporaryDirectory() as d:
            sm = os.path.join(d, "sm")
            os.makedirs(sm)
            r = self._bash(f"""{self.fns}
say() {{ echo "SAY $*"; }}
DRY=0; SM={sm}; ROOT={d}; SMOKE_CAP_S=40; SECONDS=0
: > $SM/steps.tsv
smoke_step a 20 true
smoke_step b 20 bash -c 'echo boom >&2; exit 3'
smoke_step c 15 sleep 30
SECONDS=35
smoke_step d 20 true
cat $SM/steps.tsv
""")
            rows = [ln.split("\t") for ln in r.stdout.splitlines() if "\t" in ln]
            with open(os.path.join(sm, "b.log")) as f:
                log_b = f.read()
        self.assertEqual([(x[0], x[1]) for x in rows],
                         [("a", "0"), ("b", "3"), ("c", "124"), ("d", "124")], r.stderr)
        self.assertIn("boom", log_b)
        self.assertIn("smoke: d NOT RUN: the 40s cap is used up", r.stdout)

    def test_smoke_removes_its_scratch_and_only_its_own(self):           # fails before
        with tempfile.TemporaryDirectory() as d:
            home, sm, shm = (os.path.join(d, n) for n in ("home", "sm", "shm"))
            for rel in ("home/ptrees/pold", "home/inst-untrusted/old.tmp",
                        "home/inst-probe/tree/oldkey", "sm/pilots/patched-build/work",
                        "sm/pf/stage", "shm/keep"):
                os.makedirs(os.path.join(d, rel))
            r = self._bash(f"""{self.fns}
say() {{ echo "SAY $*"; }}
PCG_HOME={home}; SM={sm}; SMOKE_SHM={shm}
smoke_snapshot before
mkdir -p {home}/ptrees/pnew {home}/ptrees/pnew.scratch {home}/inst-untrusted/new.tmp \\
    {home}/inst-probe/tree/newkey {shm}/pcg-leak {shm}/foreign
smoke_cleanup
""")
            left = {s: sorted(os.listdir(os.path.join(home, s))) for s in
                    ("ptrees", "inst-untrusted")}
            probe = sorted(os.listdir(os.path.join(home, "inst-probe", "tree")))
            shm_left = sorted(os.listdir(shm))
            work = os.path.exists(os.path.join(sm, "pilots", "patched-build", "work"))
            stage = os.path.exists(os.path.join(sm, "pf", "stage"))
            flag = os.path.exists(os.path.join(sm, "shm-left"))
        self.assertEqual(left, {"ptrees": ["pold"], "inst-untrusted": ["old.tmp"]}, r.stderr)
        self.assertEqual(probe, ["oldkey"])
        self.assertEqual(shm_left, ["foreign", "keep"])      # pcg* removed, foreign ones kept
        self.assertFalse(work or stage)
        self.assertTrue(flag)
        self.assertIn("removed /", r.stdout)
        self.assertIn("WARN new in", r.stdout)

    def test_build_fail_log_prints_the_cause_in_kit_log(self):           # fails before
        with tempfile.TemporaryDirectory() as d:
            _stamp(d)
            os.makedirs(os.path.join(d, "pilots", "patched-build"))
            with open(os.path.join(d, "pilots", "patched-build", "pilot.json"), "w") as f:
                json.dump({"probe": "patched-build", "status": "BUILD_FAILED",
                           "fail": {"cmd": "make install", "status": "ok", "returncode": 2,
                                    "tail": "install: cannot open: Permission denied"}}, f)
            r = self._bash(f"""{_func(self.src, "build_fail_log")}
say() {{ echo "SAY $*"; }}
PY=({sys.executable} -I -B); KIT={KIT}; S={d}
build_fail_log 2 s2.patched-build 1
""")
        self.assertIn("SAY slot 2: step s2.patched-build failed (rc 1)", r.stdout)
        self.assertIn("SAY   patched-build BUILD_FAILED at make install (rc 2, sandbox ok)",
                      r.stdout)
        self.assertIn("SAY   | install: cannot open: Permission denied", r.stdout)

    def test_run_step_calls_it_for_failed_build_steps_only(self):        # fails before
        body = _func(self.src, "run_step")
        self.assertIn('build_fail_log "$slot" "$id" "$rc"', body)
        self.assertRegex(body, r"rc != 0 && rc != 7 && rc != 5 && rc != 6")
        self.assertIn("infra-steps", body)

    def test_smoke_state_is_outside_the_nights(self):                    # fails before
        body = _func(self.src, "smoke_run")
        self.assertIn('flock -n 9', body)
        self.assertIn("manifest_or_die", body)
        self.assertIn('trap smoke_cleanup EXIT', body)
        self.assertNotIn("plan.tsv", body)
        self.assertNotIn("FINISHED", body)
        self.assertNotIn('"$RUNS_BASE/$', body)              # no stamp directory under the nights
        self.assertIn('SMOKE_BASE=${PCG_E2_SMOKE:-$(dirname -- "$RUNS_BASE")/e2-smoke}', self.src)
        self.assertIn("SMOKE PASSED", body)
        self.assertIn("SMOKE FAILED", body)
        self.assertIn("a smoke test, not a night result", body)


class Docs(unittest.TestCase):

    def test_manu_note_and_status_section(self):                         # fails before
        if not os.path.exists(os.path.join(ROOT, "hard-run-e2", "MANU-e2.md")):
            self.skipTest("NOT RUN: the operator notes are not in the public export")
        with open(os.path.join(ROOT, "hard-run-e2", "MANU-e2.md")) as f:
            manu = f.read()
        with open(os.path.join(ROOT, "e2-status.md")) as f:
            status = f.read()
        self.assertIn("Ronda 17h", manu)
        self.assertIn("noche-a.sh smoke", manu)
        self.assertIn("SMOKE PASSED", manu)
        self.assertIn("## 27. Round r17h", status)
        self.assertIn("lwlocknames.h", status)
        for ln in status.splitlines()[-120:]:
            self.assertLessEqual(len(ln), 100, ln)


if __name__ == "__main__":
    unittest.main()
