# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r30a: the false DOES_NOT_BUILD of the Hou pilot (master, 11-12).

A1: master removed contrib/spi/refint (5e90e0914cf, 2026-07-08). build_spec installed
refint.so unconditionally, so every patched build on a base after that commit failed the
install step and the item was DOES_NOT_BUILD. Now a spi module is installed only when the
patched tree has its source.
A2: the output of a patched build that is not ok is kept as inst-untrusted/<key>.failed.build.log
on the real path (no out_dir). Before, the pilot's verdict held only its sha256."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from pg_claim_gate import buildbox as B
from pg_claim_gate import patches as P
from tests import test_r29e as T
from tests.test_buildbox import _base


class A1SpiModulesFollowTheTree(unittest.TestCase):

    def _steps(self, modules):
        root = tempfile.mkdtemp(prefix="pcg-a1-")
        self.addCleanup(shutil.rmtree, root, True)
        spi = os.path.join(root, "ptree", "contrib", "spi")
        os.makedirs(spi)
        for m in modules:
            open(os.path.join(spi, f"{m}.c"), "w").close()
        base = _base()
        with mock.patch.dict(os.environ, {"PCG_HOME": root}):
            tmp = P.untrusted_dir("p" + "a" * 11) + ".tmp"
            spec = B.build_spec(base, os.path.join(root, "ptree"), tmp, base.flags,
                                scratch=os.path.join(root, "s"))
        return spec, [" ".join(s) for s in spec["steps"]]

    def _installs(self, spec, steps, m):
        want = os.path.join(spec["prefix"], B.REGRESS_LIB, f"{m}.so")
        return any(s.startswith("install -D -m 755 ") and s.endswith(want) for s in steps)

    def test_master_after_refint_removal_installs_autoinc_only(self):
        # abb53b680008 (Hou's base): contrib/spi has autoinc.c, insert_username.c,
        # moddatetime.c and no refint.c
        spec, steps = self._steps(["autoinc", "insert_username", "moddatetime"])
        self.assertTrue(self._installs(spec, steps, "autoinc"), steps)
        self.assertFalse(self._installs(spec, steps, "refint"), steps)
        self.assertFalse(any("refint" in s for s in steps), steps)

    def test_stable_branch_still_installs_both(self):
        spec, steps = self._steps(["autoinc", "refint", "moddatetime"])
        for m in ("autoinc", "refint"):
            self.assertTrue(self._installs(spec, steps, m), (m, steps))


def _failing_run(spec_path, timeout_s):
    st = json.loads(T._ok_step("install -D -m"))
    st.update(returncode=1, output_tail="install: cannot stat 'contrib/spi/refint.so'")
    return subprocess.CompletedProcess([], 1, (json.dumps(st) + "\n").encode(), b"err")


class A2FailedLogIsKept(unittest.TestCase):
    # the W3 fixture (fake snapshot and compila), without re-running W3's own tests
    setUp = T.W3PatchedBuild.setUp
    snap = T.W3PatchedBuild.snap
    run_ok = T.W3PatchedBuild.run_ok
    _pb = T.W3PatchedBuild._pb

    def test_failed_build_log_is_kept_without_out_dir(self):
        out = self._pb(run=_failing_run)
        self.assertEqual(out["build"]["class"], "build_failed")
        path = B.failed_log_path(self.key)
        self.assertTrue(os.path.isfile(path), path)
        with open(path, "rb") as f:
            kept = f.read()
        self.assertEqual(kept, out["log"])
        self.assertIn(b"refint.so", kept)
        self.assertIsNone(P.load_untrusted(self.key))        # still nothing finalized

    def test_ok_build_leaves_no_failed_log(self):
        out = self._pb()
        self.assertEqual(out["build"]["class"], "ok")
        self.assertFalse(os.path.lexists(B.failed_log_path(self.key)))
