# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Tests for pg_claim_gate.buildbox (design-e2 6.3, 6.8): spec only, no build runs. The
validate_install tests work on a shutil copy of one cached install; nothing in it is ever
executed."""
from __future__ import annotations

import json
import os
import shlex
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from pg_claim_gate import buildbox as B
from pg_claim_gate import builds
from tests import _scratch

INST = os.path.expanduser("~/lab-pg/report-gate/inst")
KEY = "31f89191ff7b-fea428f9"


def _base():
    m = builds._load_meta(os.path.join(INST, KEY))
    if not m:
        raise unittest.SkipTest(f"cached install {KEY} not present")
    return builds._from_meta(m, cached=True)


class Spec(unittest.TestCase):

    def setUp(self):
        # round 13: its own PCG_HOME outside $HOME, whatever TMPDIR is (the E2 suite gate)
        root = _scratch.outside_home_root()
        if root is None:
            self.skipTest(_scratch.NOT_RUN_NONHOME)
        self.home = tempfile.mkdtemp(prefix="pcg-bb-", dir=root)
        self.addCleanup(shutil.rmtree, self.home, True)
        p = mock.patch.dict(os.environ, {"PCG_HOME": self.home})
        p.start()
        self.addCleanup(p.stop)
        self.base = _base()
        self.ptree = os.path.join(self.home, "ptrees", "pk")
        self.tmp = os.path.join(self.home, "inst-untrusted", "pk.tmp")
        self.scratch = os.path.join(self.home, "scratch", "pk")

    def _spec(self, **kw):
        return B.build_spec(self.base, self.ptree, self.tmp, self.base.flags,
                            scratch=self.scratch, contrib=["amcheck", "pg_visibility"], **kw)

    def test_no_home_paths_in_build_profile(self):
        spec = self._spec()
        self.assertEqual(spec["rw"], [self.ptree, self.tmp, self.scratch])
        self.assertEqual(spec["ro"], ["/usr", "/etc", "/lib", "/lib64"])
        text = json.dumps(spec)
        home = os.path.expanduser("~")
        self.assertFalse(self.home.startswith(home + os.sep))
        self.assertNotIn(home + os.sep, text)           # no lane tree, origin, ccache, ~/.ssh
        for p in (builds._p("ccache"), builds._p("arboles"), builds._p("inst"),
                  builds._origin(), self.base.prefix):
            self.assertNotIn(p + "/", text.replace(self.tmp, "").replace(self.ptree, "")
                             .replace(self.scratch, "") + "/")
        self.assertEqual(spec["env"]["HOME"], self.scratch)
        self.assertEqual(spec["net"], "none")

    def test_ccache_disabled(self):
        spec = self._spec()
        self.assertEqual(spec["env"].get("CCACHE_DISABLE"), "1")
        self.assertEqual(spec["ccache_mode"], "disabled")
        for k in ("CCACHE_DIR", "CARRILES_CCACHE_DIR", "CC", "CCACHE_BASEDIR"):
            self.assertNotIn(k, spec["env"])
        self.assertFalse(any("ccache" in a for st in spec["steps"] for a in st))

    def test_flags_and_prefix_from_base_only(self):
        with self.assertRaises(ValueError):
            B.build_spec(self.base, self.ptree, self.tmp, self.base.flags + ["CFLAGS=-O0"],
                         scratch=self.scratch)
        with self.assertRaises(ValueError):
            B.build_spec(self.base, self.ptree, builds._p("inst", "x.tmp"), self.base.flags,
                         scratch=self.scratch)
        spec = self._spec(recheck=True)
        q = shlex.quote(self.ptree)
        self.assertEqual(spec["steps"][0], ["sh", "-c", f"cd {q} && ./config.status --recheck"])
        self.assertEqual(spec["steps"][1], ["sh", "-c", f"cd {q} && ./config.status"])
        self.assertEqual(spec["flags_digest"], self.base.flags_digest)

    def test_infra_marker_text_is_does_not_build(self):
        ok_host = {"sandbox_status": "exited"}
        for m in builds._INFRA_MARKERS:
            log = b"gcc -c x.c\nmake[2]: *** [x.o] Error 1\n" + m + b"\n"
            self.assertEqual(B.classify_build(2, log, ok_host), "build_failed", m)
            # the trusted-path classifier would call the same text the machine's fault
            with tempfile.NamedTemporaryFile("wb", delete=False) as f:
                f.write(log)
            try:
                self.assertTrue(builds._infra_reason(f.name, 0, 2), m)
            finally:
                os.unlink(f.name)
        self.assertEqual(B.classify_build(None, b"", {"sandbox_status": "timeout"}), "timeout")
        self.assertEqual(B.classify_build(2, b"", {"sandbox_status": "exited", "enospc": True}),
                         "resource")
        self.assertEqual(B.classify_build(None, b"", {"sandbox_status": "setup_error"}), "infra")
        self.assertEqual(B.classify_build(0, b"", {"sandbox_status": "ok"}), "ok")
        self.assertEqual(B.classify_build(0, b"", {"sandbox_status": "ok", "signal_sent": 9}),
                         "infra")

    def test_no_log_text_in_verdict(self):
        spec = self._spec()
        log = (b"secret-line-from-a-patched-Makefile\n" + builds._INFRA_MARKERS[0] + b"\n")
        sec = B.build_section(spec, 2, log, {"sandbox_status": "exited"}, install_key="pk",
                              install_digest=None, base_built=True,
                              sandbox_info={"backend": "local", "landlock_abi": 10,
                                            "mountns": True, "limits": {}, "output": "x"},
                              wall_s=1.0)
        text = json.dumps(sec)
        self.assertNotIn("secret-line", text)
        self.assertNotIn(builds._INFRA_MARKERS[0].decode(), text)
        self.assertNotIn("output", sec["sandbox"])
        self.assertEqual(sec["class"], "build_failed")
        self.assertEqual(len(sec["log_sha256"]), 64)


def _mini(root):
    for d in ("bin", "lib", "share", "include"):
        os.makedirs(os.path.join(root, d))
    for name in ("postgres", "initdb"):
        p = os.path.join(root, "bin", name)
        with open(p, "wb") as f:
            f.write(b"\x7fELF")
        os.chmod(p, 0o755)


class ValidatePure(unittest.TestCase):

    def test_forged_pcg_install_json_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, "pk.tmp")
            _mini(root)
            self.assertEqual(B.validate_install(root), [])
            for rel in (builds._JSON, os.path.join("lib", builds._JSON)):
                with open(os.path.join(root, rel), "w") as f:
                    json.dump({"schema": builds.SCHEMA, "trust": "trusted"}, f)
                self.assertTrue(any("forged" in p for p in B.validate_install(root)), rel)
                os.unlink(os.path.join(root, rel))
            self.assertEqual(B.validate_install(root), [])


class ValidateCached(unittest.TestCase):
    """A copy of inst/31f89191ff7b-fea428f9 without what only the host adds (regress/,
    .pcg-install.json, .pcg-last-used): what a patched build would hand back."""

    @classmethod
    def setUpClass(cls):
        src = os.path.join(INST, KEY)
        if not os.path.isfile(os.path.join(src, builds._JSON)):
            raise unittest.SkipTest(f"cached install {KEY} not present")
        cls._d = tempfile.mkdtemp(prefix="pcg-val-")
        cls.root = os.path.join(cls._d, "pk.tmp")
        cls.digest0 = builds.install_digest(src)
        shutil.copytree(src, cls.root, symlinks=True,
                        ignore=lambda d, names: [n for n in names if d == src and n in (
                            "regress", builds._JSON, builds._USED)])
        cls.src = src

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls._d, ignore_errors=True)

    def test_validate_install_refuses_forged_json(self):
        self.assertEqual(B.validate_install(self.root), [])
        shutil.copy2(os.path.join(self.src, builds._JSON), os.path.join(self.root,
                                                                        builds._JSON))
        try:
            probs = B.validate_install(self.root)
            self.assertEqual(sorted(probs), [
                f"{builds._JSON}: install metadata written by the build (forged)",
                f"{builds._JSON}: unexpected top-level entry"])
        finally:
            os.unlink(os.path.join(self.root, builds._JSON))
        self.assertEqual(B.validate_install(self.root), [])
        self.assertEqual(builds.install_digest(self.src), self.digest0)   # source untouched

    def test_validate_install_exec_bits(self):
        r = self.root
        share = os.path.join(r, "share", "postgresql", "postgresql.conf.sample")
        psql = os.path.join(r, "bin", "psql")
        mode_share, mode_psql = os.stat(share).st_mode, os.stat(psql).st_mode
        undo = []
        try:
            os.chmod(share, mode_share | 0o111)
            undo.append(lambda: os.chmod(share, mode_share))
            real_lstat = os.lstat
            try:
                os.chmod(psql, mode_psql | stat.S_ISUID)
                undo.append(lambda: os.chmod(psql, mode_psql))
                lstat = real_lstat
            except PermissionError:
                # the outer jail refuses chmod u+s; present the bit through lstat instead
                def lstat(path, *a, **k):
                    st = real_lstat(path, *a, **k)
                    if path == psql:
                        return os.stat_result((st.st_mode | stat.S_ISUID,) + tuple(st)[1:])
                    return st
            abs_l = os.path.join(r, "lib", "libevil.so")
            os.symlink("/usr/lib64/libc.so.6", abs_l)
            undo.append(lambda: os.unlink(abs_l))
            up_l = os.path.join(r, "lib", "libup.so")
            os.symlink("../../../../etc/passwd", up_l)
            undo.append(lambda: os.unlink(up_l))
            fifo = os.path.join(r, "share", "fifo")
            os.mkfifo(fifo)
            undo.append(lambda: os.unlink(fifo))
            outside = os.path.join(self._d, "outside")
            with open(outside, "w") as f:
                f.write("x")
            hl = os.path.join(r, "share", "hl")
            os.link(outside, hl)
            undo.append(lambda: os.unlink(hl))
            extra = os.path.join(r, "regress")
            os.mkdir(extra)
            undo.append(lambda: os.rmdir(extra))
            with mock.patch.object(B.os, "lstat", lstat):
                probs = B.validate_install(r)
            want = {"share/postgresql/postgresql.conf.sample: exec bit outside bin/ and lib/",
                    "bin/psql: setuid/setgid/sticky bit",
                    "lib/libevil.so: symlink leaves its directory ('/usr/lib64/libc.so.6')",
                    "lib/libup.so: symlink leaves its directory ('../../../../etc/passwd')",
                    "share/fifo: special file",
                    "share/hl: hard link to a file outside the prefix (2 links, 1 inside)",
                    "regress: unexpected top-level entry"}
            self.assertEqual(set(probs), want)
        finally:
            for u in reversed(undo):
                u()
        self.assertEqual(B.validate_install(r), [])
        # the real install's own symlinks (lib/libpq.so -> libpq.so.5.20) are accepted
        self.assertTrue(os.path.islink(os.path.join(r, "lib", "libpq.so")))


if __name__ == "__main__":
    unittest.main()
