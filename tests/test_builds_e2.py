# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""E2 build layer (design-e2 section 3, e2-status 3.1/5.1): acquire_sha, keep-lists under D2,
the negative build cache, Install.isolationtester / pg_major, the patches refusal, the tree
pool and snapshot_tree.

Pure tests run on a tmp PCG_HOME with resolve/flags_for/lane_of/_build monkeypatched: nothing
builds, nothing touches the origin, the lane trees or the real inst/. The two cached-install
tests only read ~/lab-pg/report-gate/inst/31f89191ff7b-fea428f9 (never executed, never
touched). snapshot_tree runs on a synthetic git repo in a tmp PCG_HOME made in the directory
tests/_scratch.reflink_root() names (round r17i: never TMPDIR, which is tmpfs for the kit), so the
copy path runs on the kit's hosts; the refusal on a file system without reflink is
tests/test_r17i.py SnapshotRefusal (deterministic)."""
from __future__ import annotations

import contextlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from pg_claim_gate import builds as b
from tests import _scratch

SHA_A = "a1" * 20
FLAGS_A = ["--prefix=<pcg-const-prefix:cassert>", "--enable-cassert"]
DIGEST_A = b.flags_digest(FLAGS_A)
KEY_A = b.install_key(SHA_A, DIGEST_A)
REAL_INST = os.path.expanduser("~/lab-pg/report-gate/inst/31f89191ff7b-fea428f9")
GIT = shutil.which("git")


def _fake_install(home, name, used, nbytes, complete=True, sha=None):
    d = os.path.join(home, "inst", name)
    os.makedirs(os.path.join(d, "bin"), exist_ok=True)
    with open(os.path.join(d, "bin", "postgres"), "wb") as f:
        f.write(b"x" * 10)
    if complete:
        meta = {"schema": b.SCHEMA, "install_bytes": nbytes}
        if sha:
            meta["sha"] = sha
        with open(os.path.join(d, b._JSON), "w") as f:
            json.dump(meta, f)
        open(os.path.join(d, b._USED), "w").close()
        os.utime(os.path.join(d, b._USED), (used, used))
    return d


def _hit_install(home, sha=SHA_A, flags=FLAGS_A, contrib=("amcheck", "pg_visibility")):
    """A complete fake install that _hit() accepts for (sha, flags, contrib)."""
    digest = b.flags_digest(flags)
    key = b.install_key(sha, digest)
    d = _fake_install(home, key, time.time() - 1000, 100)
    meta = {"schema": b.SCHEMA, "sha": sha, "flavor": "cassert", "flags": flags,
            "flags_digest": digest, "prefix": d, "bindir": os.path.join(d, "bin"),
            "regress_dir": os.path.join(d, "regress"), "contrib": list(contrib),
            "install_digest": "x" * 64, "build_log": "/dev/null", "install_bytes": 100}
    with open(os.path.join(d, b._JSON), "w") as f:
        json.dump(meta, f)
    return key, d


def _acquire_sha_or_e1(sha):
    """builds.acquire_sha, or on the E1.1 code (no acquire_sha) what its callers do:
    ensure_install, then hold(). The fallback lets the test show the E1.1 window."""
    if hasattr(b, "acquire_sha"):
        return b.acquire_sha(sha)

    @contextlib.contextmanager
    def e1():
        inst = b.ensure_install(sha)
        with b.hold(inst):
            yield inst
    return e1()


class _Home(unittest.TestCase):
    """tmp PCG_HOME; resolve is the identity and flags_for gives FLAGS_A."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self.patches = [mock.patch.dict(os.environ, {"PCG_HOME": self.home}),
                        mock.patch.object(b, "resolve", side_effect=lambda r: r),
                        mock.patch.object(b, "flags_for", return_value=(FLAGS_A, "c23"))]
        for x in self.patches:
            x.start()

    def tearDown(self):
        for x in reversed(self.patches):
            x.stop()
        self.tmp.cleanup()

    def _lock_free(self, key):
        try:
            with b._Flock(b._p("locks", f"inst-{key}.lock"), blocking=False):
                return True
        except TimeoutError:
            return False


class AcquireSha(_Home):

    def test_acquire_sha_holds_before_return(self):
        """lru_gc (in a thread) runs at the moment the cache hit is decided: on E1.1 it evicts
        the install before hold() takes the lock; acquire_sha already holds it."""
        key, d = _hit_install(self.home)
        gc_removed = []
        real_touch = b._touch

        def touch_then_gc(path):
            real_touch(path)
            th = threading.Thread(target=lambda: gc_removed.extend(b.lru_gc(cap_bytes=0)))
            th.start()
            th.join()
        with mock.patch.object(b, "_touch", side_effect=touch_then_gc):
            with _acquire_sha_or_e1(SHA_A) as inst:
                self.assertEqual(gc_removed, [])
                self.assertTrue(os.path.isfile(os.path.join(d, b._JSON)))
                self.assertEqual(inst.prefix, d)
                self.assertTrue(inst.cached)
                self.assertEqual(b.lru_gc(cap_bytes=0), [])
        self.assertEqual(b.lru_gc(cap_bytes=0), [d])         # released on exit

    def test_acquire_sha_lock_inside_block_only_and_released_on_raise(self):
        _hit_install(self.home)
        with b.acquire_sha(SHA_A):
            self.assertFalse(self._lock_free(KEY_A))
            with b.hold(mock.Mock(prefix=os.path.join(self.home, "inst", KEY_A))):
                pass                                          # readers still share
        self.assertTrue(self._lock_free(KEY_A))
        with self.assertRaises(RuntimeError):
            with b.acquire_sha(SHA_A):
                raise RuntimeError("caller failed")
        self.assertTrue(self._lock_free(KEY_A))

    def test_acquire_sha_miss_builds_then_rechecks_under_lock(self):
        calls = []

        def fake_miss(sha, flavor, flags, rule, dg, k, inst, contrib, regress_assets,
                      deadline, t0, negative_cache):
            calls.append(k)
            self.assertTrue(self._lock_free(k))          # not held while building
            _hit_install(self.home)
            return mock.Mock()
        with mock.patch.object(b, "_miss", side_effect=fake_miss):
            with b.acquire_sha(SHA_A) as inst:
                self.assertEqual(calls, [KEY_A])
                self.assertFalse(inst.cached)
                self.assertFalse(self._lock_free(KEY_A))
        self.assertTrue(self._lock_free(KEY_A))

    def test_acquire_sha_install_that_keeps_vanishing_is_infra(self):
        with mock.patch.object(b, "_miss", return_value=mock.Mock()) as em:
            with self.assertRaises(b.BuildInfraError) as cm:
                with b.acquire_sha(SHA_A):
                    self.fail("must not yield")
        self.assertEqual(em.call_count, b.ACQUIRE_ATTEMPTS)
        self.assertNotIsInstance(cm.exception, b.BuildError)
        self.assertTrue(self._lock_free(KEY_A))

    def test_acquire_sha_extensions_and_bad_contrib(self):
        _hit_install(self.home, contrib=("amcheck", "cube", "earthdistance", "pg_visibility"))
        with b.acquire_sha(SHA_A, extensions=["earthdistance"]) as inst:
            self.assertIn("cube", inst.contrib)
        with self.assertRaises(ValueError):
            with b.acquire_sha(SHA_A, contrib=["../x"]):
                pass


class Patches(_Home):

    def test_ensure_install_refuses_patches(self):
        for value in ([{"body": "x"}], None, ()):
            with self.assertRaises(ValueError) as cm:
                b.ensure_install(SHA_A, patches=value)
            self.assertIn("patched trees never go through ensure_install", str(cm.exception))
            with self.assertRaises(ValueError):
                with b.acquire_sha(SHA_A, patches=value):
                    self.fail("must not yield")
        b.resolve.assert_not_called()                   # refused before anything else
        self.assertFalse(os.path.isdir(os.path.join(self.home, "locks")))
        with self.assertRaises(TypeError):              # other unknown keywords stay TypeError
            b.ensure_install(SHA_A, pathces=[])


class KeepLists(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self.env = mock.patch.dict(os.environ, {"PCG_HOME": self.home})
        self.env.start()
        now = time.time()
        self.a = _fake_install(self.home, "aaaaaaaaaaaa-11111111", now - 400, 100)
        self.b = _fake_install(self.home, "bbbbbbbbbbbb-22222222", now - 300, 100)
        self.c = _fake_install(self.home, "cccccccccccc-33333333", now - 200, 100,
                               sha="c" * 40)
        self.d = _fake_install(self.home, "dddddddddddd-44444444", now - 100, 100)
        os.makedirs(os.path.join(self.home, "keep"))

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def _list(self, name, text):
        with open(os.path.join(self.home, "keep", name), "w") as f:
            f.write(text)

    def test_lru_gc_skips_keep_list(self):
        self._list("k1.list", "# E1 K1 installs\naaaaaaaaaaaa-11111111\n\n")
        self._list("k3.list", "c" * 40 + "   # a whole sha, any flavor\n")
        self._list("notes.txt", "bbbbbbbbbbbb-22222222\n")          # not a .list: ignored
        removed = b.lru_gc(cap_bytes=0)
        self.assertEqual(sorted(removed), sorted([self.b, self.d]))
        self.assertTrue(os.path.isdir(self.a) and os.path.isdir(self.c))

    def test_kept_bytes_count_against_cap(self):
        """D2: 400 bytes, cap 250, kept 200. Counting the kept bytes, both unkept installs go;
        a separate kept budget would leave 200 <= 250 and remove nothing."""
        self._list("k.list", "aaaaaaaaaaaa-11111111\nbbbbbbbbbbbb-22222222\n")
        self.assertEqual(sorted(b.lru_gc(cap_bytes=250)), sorted([self.c, self.d]))
        self.assertTrue(os.path.isdir(self.a) and os.path.isdir(self.b))

    def test_keep_argument(self):
        self.assertEqual(b.lru_gc(cap_bytes=0, keep=["aaaaaaaaaaaa-11111111", "b" * 40,
                                                     "not a key", "c" * 12]),
                         [self.c, self.d])

    def test_unreadable_keep_list_evicts_nothing(self):
        os.makedirs(os.path.join(self.home, "keep", "broken.list"))   # open() fails
        self.assertEqual(b.lru_gc(cap_bytes=0), [])
        self.assertTrue(all(os.path.isdir(x) for x in (self.a, self.b, self.c, self.d)))
        shutil.rmtree(os.path.join(self.home, "keep"))
        with open(os.path.join(self.home, "keep"), "w") as f:          # not a directory
            f.write("aaaaaaaaaaaa-11111111\n")
        self.assertEqual(b.lru_gc(cap_bytes=0), [])

    def test_keep_keys_parse(self):
        self._list("a.list", "\n".join([
            "aaaaaaaaaaaa-11111111  # trailing comment",
            "# bbbbbbbbbbbb-22222222 commented out",
            "AAAAAAAAAAAA-11111111",                       # not lowercase hex
            "c" * 40, "d" * 39, "../etc/passwd", "", ""]))
        self._list("b.list", "dddddddddddd-44444444\n")
        self._list("c.txt", "eeeeeeeeeeee-55555555\n")
        self.assertEqual(b.keep_keys(), {"aaaaaaaaaaaa-11111111", "c" * 40,
                                         "dddddddddddd-44444444"})
        self.assertEqual(b.keep_dir(), os.path.join(self.home, "keep"))
        self.assertEqual(b.keep_keys(os.path.join(self.home, "nowhere")), set())


class NegativeCache(_Home):
    """_build is replaced by a fake that writes the markers the real build script echoes
    ('@@stage make', '@@stage contrib <m>') and raises what the real stages raise."""

    TC_A = {"cc": "cc (GCC) A", "ccache": "ccache A", "flex": "flex A", "bison": "bison A",
            "perl": "perl A"}

    def setUp(self):
        super().setUp()
        os.makedirs(os.path.join(self.home, "logs"))
        self.versions = dict(self.TC_A)
        self.raise_next = None
        self.builds = 0
        for x in (mock.patch.object(b, "_toolchain_versions", lambda: self.versions),
                  mock.patch.object(b, "_ensure_state", lambda env, deadline=None: None),
                  mock.patch.object(b, "lane_of", lambda sha, deadline=None: "master"),
                  mock.patch.object(b, "_ccache_stats", lambda env: {}),
                  mock.patch.object(b, "lru_gc", lambda *a, **k: []),
                  mock.patch.object(b, "_build", side_effect=self._fake_build)):
            x.start()
            self.patches.append(x)

    def _fake_build(self, sha, flavor, flags, rule, digest, key, inst, lane, tree_name, log,
                    contrib, regress_assets, env, deadline, t0, stats0):
        self.builds += 1
        exc, substage = self.raise_next
        with open(log, "a") as f:
            f.write(f"\n== stage build\n@@stage {substage}\n")
        e = exc(log, sha)
        if isinstance(e, b.BuildError):
            # round r21: the real _build tags every BuildError with clean; these tests model
            # the sha's own failure in a clean attempt (the warm-tree retry: tests/test_r21.py)
            e.clean = True
        raise e

    def _neg_files(self):
        d = os.path.join(self.home, "logs", "neg")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def _fail(self, **kw):
        try:
            b.ensure_install(SHA_A, **kw)
        except b.BuildError as e:
            return e
        self.fail("no BuildError")

    def test_negative_cache_hit_no_rebuild(self):
        self.raise_next = (lambda log, sha: b.BuildError("build", "make failed", log, sha),
                           "make")
        first = self._fail()
        self.assertFalse(first.cached)
        self.assertEqual(self.builds, 1)
        tc8 = b.toolchain_digest()
        self.assertEqual(self._neg_files(), [f"{KEY_A}-{tc8}.json"])
        with open(b.neg_path(SHA_A, DIGEST_A, tc8)) as f:
            rec = json.load(f)
        self.assertEqual({k: rec[k] for k in ("stage", "substage", "scope", "toolchain")},
                         {"stage": "build", "substage": "make", "scope": "any",
                          "toolchain": tc8})
        self.assertRegex(rec["log_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(rec["utc"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        for kw in ({}, {"contrib": ()}, {"regress_assets": False}):    # core failure: any
            again = self._fail(**kw)
            self.assertTrue(again.cached)
            self.assertEqual(again.stage, "build")
            self.assertIn(f"does not build with toolchain {tc8}", str(again))
            self.assertNotIn("broken", str(again))
        with self.assertRaises(b.BuildError) as cm:
            with b.acquire_sha(SHA_A):
                pass
        self.assertTrue(cm.exception.cached)
        self.assertEqual(self.builds, 1)                    # nothing was rebuilt
        self.assertFalse(self._fail(negative_cache=False).cached)     # rerun rebuilds
        self.assertEqual(self.builds, 2)

    def test_negative_cache_contrib_failure_answers_supersets_only(self):
        self.raise_next = (lambda log, sha: b.BuildError("build", "x", log, sha),
                           "contrib pg_visibility")
        self.assertFalse(self._fail().cached)
        self.assertTrue(self._fail(contrib=("amcheck", "pg_visibility", "bloom")).cached)
        self.assertEqual(self.builds, 1)
        self.assertFalse(self._fail(contrib=("amcheck",)).cached)   # smaller: rebuilt
        self.assertEqual(self.builds, 2)

    def test_negative_cache_keyed_by_toolchain(self):
        self.raise_next = (lambda log, sha: b.BuildError("configure", "x", log, sha), "make")
        self.assertFalse(self._fail().cached)
        tc_a = b.toolchain_digest()
        self.assertTrue(self._fail().cached)
        self.versions = dict(self.TC_A, cc="cc (GCC) B")          # a compiler update
        tc_b = b.toolchain_digest()
        self.assertNotEqual(tc_a, tc_b)
        self.assertRegex(tc_b, r"^[0-9a-f]{8}$")
        self.assertFalse(self._fail().cached)                      # rebuilt under B
        self.assertEqual(self.builds, 2)
        self.assertEqual(self._neg_files(), sorted([f"{KEY_A}-{tc_a}.json",
                                                    f"{KEY_A}-{tc_b}.json"]))
        self.versions = None                                       # a probe failed
        self.assertEqual(b.toolchain_digest(), "")
        self.assertFalse(self._fail().cached)                      # not read
        self.assertEqual(self.builds, 3)
        self.assertEqual(len(self._neg_files()), 2)                # not written

    def test_negcache_never_stores_infra(self):
        # control: a BuildError of the sha is stored, so an empty logs/neg below means
        # "refused to store", not "cannot store"
        self.raise_next = (lambda log, sha: b.BuildError("build", "x", log, sha), "make")
        self._fail()
        self.assertEqual(len(self._neg_files()), 1)
        shutil.rmtree(os.path.join(self.home, "logs", "neg"))
        infra = [
            lambda log, sha: b.BuildInfraError("build", "", log, sha,
                                               b._INFRA_MARKERS[0].decode()),
            lambda log, sha: b.BuildTimeout("build", "timeout", log, sha),
            lambda log, sha: OSError(28, "No space left on device"),
        ]
        for n, exc in enumerate(infra, start=2):
            self.raise_next = (exc, "make")
            with self.assertRaises(b.BuildInfraError):
                b.ensure_install(SHA_A)
            self.assertEqual(self._neg_files(), [])
            self.assertEqual(self.builds, n)
        self.raise_next = (lambda log, sha: b.BuildError("smoke", "x", log, sha), "make")
        self.assertFalse(self._fail().cached)
        self.assertEqual(self._neg_files(), [])                    # smoke: not the sha alone

    def test_success_clears_a_stale_record(self):
        self.raise_next = (lambda log, sha: b.BuildError("build", "x", log, sha), "make")
        self._fail()
        self.assertEqual(len(self._neg_files()), 1)
        with mock.patch.object(b, "_build", return_value="BUILT"):
            self.assertEqual(b.ensure_install(SHA_A, negative_cache=False), "BUILT")
        self.assertEqual(self._neg_files(), [])

    def test_neg_path_shape(self):
        self.assertEqual(b.neg_path(SHA_A, DIGEST_A, "0123abcd"),
                         os.path.join(self.home, "logs", "neg", f"{KEY_A}-0123abcd.json"))
        for bad in (("../x", DIGEST_A, "0123abcd"), (SHA_A, "../", "0123abcd"),
                    (SHA_A, DIGEST_A, "../../x")):
            with self.assertRaises(ValueError):
                b.neg_path(*bad)


class _Grid:
    def __init__(self, shas):
        self.shas = list(shas)
        self.idx = {s: i for i, s in enumerate(self.shas)}

    def at(self, i):
        return self.shas[i]


class TreePool(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"PCG_HOME": self.tmp.name})
        self.env.start()
        self.grid = _Grid([f"{i:040x}" for i in range(200)])
        self.heads = {"rg-master-cassert": self.grid.at(10),
                      "rg-master-cassert-b": self.grid.at(95)}
        self.th = mock.patch.object(b, "_tree_head", lambda n: self.heads.get(n))
        self.th.start()

    def tearDown(self):
        self.th.stop()
        self.env.stop()
        self.tmp.cleanup()

    def test_tree_pool_prefers_nearest_head(self):
        target = self.grid.at(100)
        with mock.patch.object(b, "TREE_POOL_B_ENABLED", True):
            self.assertEqual(b.pick_tree(target, self.grid), "rg-master-cassert-b")
            self.assertEqual(b.pick_tree(self.grid.at(20), self.grid), "rg-master-cassert")
            with b._Flock(b._tree_lock("rg-master-cassert-b")):        # B busy: A is free
                self.assertEqual(b.pick_tree(target, self.grid), "rg-master-cassert")
                with b._Flock(b._tree_lock("rg-master-cassert")):      # all busy: nearest
                    self.assertEqual(b.pick_tree(target, self.grid), "rg-master-cassert-b")
            self.heads["rg-master-cassert-b"] = None                   # B not created yet
            self.assertEqual(b.pick_tree(target, self.grid), "rg-master-cassert")
            self.heads["rg-master-cassert"] = "f" * 40                 # outside the grid
            self.assertEqual(b.pick_tree(target, self.grid), "rg-master-cassert")  # tie
            grid_fn = mock.Mock(idx=self.grid.idx.__getitem__)         # idx as a method
            self.heads["rg-master-cassert-b"] = self.grid.at(99)
            self.assertEqual(b.pick_tree(target, grid_fn), "rg-master-cassert-b")
            with self.assertRaises(ValueError):
                b.pick_tree("e" * 40, self.grid)
        self.assertEqual(b.pick_tree(target, self.grid), "rg-master-cassert")  # gate closed
        self.assertEqual(b._tree_lock("rg-master-cassert"),
                         os.path.join(self.tmp.name, "locks", "lane-master-cassert.lock"))


def _reflink_ok(d):
    a, c = os.path.join(d, ".probe-a"), os.path.join(d, ".probe-b")
    with open(a, "w") as f:
        f.write("x")
    r = subprocess.run(["cp", "--reflink=always", a, c], capture_output=True)
    for p in (a, c):
        if os.path.exists(p):
            os.unlink(p)
    return r.returncode == 0


@unittest.skipUnless(GIT, "no git")
class SnapshotTree(unittest.TestCase):

    def setUp(self):
        # round r17i: a reflink-capable directory whatever TMPDIR is (None: the system tmp dir,
        # where the refusal branch below runs)
        self.tmp = tempfile.TemporaryDirectory(prefix="pcg-snap-", dir=_scratch.reflink_root())
        self.home = self.tmp.name
        self.env = mock.patch.dict(os.environ, {"PCG_HOME": self.home})
        self.env.start()
        self.tree = os.path.join(self.home, "arboles", "rg-master-cassert")
        os.makedirs(os.path.join(self.tree, "src"))
        self.genv = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                         HOME=self.home, GIT_AUTHOR_NAME="pcg-test",
                         GIT_AUTHOR_EMAIL="pcg-test@invalid", GIT_COMMITTER_NAME="pcg-test",
                         GIT_COMMITTER_EMAIL="pcg-test@invalid")
        self._g("init", "-q")
        with open(os.path.join(self.tree, ".gitignore"), "w") as f:
            f.write("*.o\n")
        with open(os.path.join(self.tree, "src", "a.c"), "w") as f:
            f.write("int a;\n")
        self._g("add", "-A")
        self._g("commit", "-q", "-m", "one")
        self.c1 = self._g("rev-parse", "HEAD")
        with open(os.path.join(self.tree, "src", "a.c"), "w") as f:
            f.write("int a = 2;\n")
        self._g("commit", "-q", "-am", "two")
        self.c2 = self._g("rev-parse", "HEAD")
        with open(os.path.join(self.tree, "src", "a.o"), "wb") as f:   # a warm object
            f.write(b"\x7fELF")

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def _g(self, *args):
        return subprocess.run([GIT, "-C", self.tree, *args], check=True, capture_output=True,
                              text=True, env=self.genv).stdout.strip()

    def _siblings(self, dest):
        return sorted(n for n in os.listdir(os.path.dirname(dest))
                      if n.startswith(os.path.basename(dest)))

    def test_snapshot_tree_checks_head(self):
        dest = os.path.join(self.home, "ptrees", "k1")
        with self.assertRaises(b.BuildInfraError) as cm:
            b.snapshot_tree(self.c1, dest, tree="rg-master-cassert")
        self.assertIn(f"at {self.c2}, wanted {self.c1}", str(cm.exception))
        self.assertFalse(os.path.lexists(dest))
        self.assertEqual(self._siblings(dest), [])
        with open(os.path.join(self.tree, "src", "a.c"), "a") as f:     # tracked, modified
            f.write("/* local edit */\n")
        with self.assertRaises(b.BuildInfraError) as cm:
            b.snapshot_tree(self.c2, dest, tree="rg-master-cassert")
        self.assertIn("modified tracked files", str(cm.exception))
        self.assertFalse(os.path.lexists(dest))
        self._g("checkout", "-q", "--", "src/a.c")
        with self.assertRaises(ValueError):
            b.snapshot_tree(self.c2[:12], dest, tree="rg-master-cassert")
        with self.assertRaises(ValueError):
            b.snapshot_tree(self.c2, os.path.join(self.tree, "inner"), tree="rg-master-cassert")
        if _reflink_ok(self.home):
            self.assertEqual(b.snapshot_tree(self.c2, dest, tree="rg-master-cassert"), dest)
            self.assertFalse(os.path.lexists(os.path.join(dest, ".git")))
            with open(os.path.join(dest, "src", "a.c")) as f:
                self.assertEqual(f.read(), "int a = 2;\n")
            self.assertTrue(os.path.isfile(os.path.join(dest, "src", "a.o")))
            self.assertEqual(self._siblings(dest), ["k1"])
            with self.assertRaises(ValueError):                         # never overwritten
                b.snapshot_tree(self.c2, dest, tree="rg-master-cassert")
        else:          # tmpfs and others: refused, never a silent full copy
            with self.assertRaises(b.BuildInfraError) as cm:
                b.snapshot_tree(self.c2, dest, tree="rg-master-cassert")
            self.assertIn("reflink", str(cm.exception))
            self.assertFalse(os.path.lexists(dest))
            self.assertEqual(self._siblings(dest), [])
        self.assertTrue(b._lock_free(b._tree_lock("rg-master-cassert")))   # released


@unittest.skipUnless(os.path.isfile(os.path.join(REAL_INST, ".pcg-install.json")),
                     "no cached install 31f89191ff7b-fea428f9")
class CachedInstallReadOnly(unittest.TestCase):
    """Reads the cached install through _load_meta/_from_meta only; executes nothing."""

    def _no_exec(self):
        boom = AssertionError("an install file was executed")
        return [mock.patch.object(subprocess, "run", side_effect=boom),
                mock.patch.object(subprocess, "Popen", side_effect=boom),
                mock.patch.object(os, "execv", side_effect=boom),
                mock.patch.object(os, "execve", side_effect=boom)]

    def test_isolationtester_path_from_meta(self):
        meta = b._load_meta(REAL_INST)
        with contextlib.ExitStack() as st:
            for p in self._no_exec():
                st.enter_context(p)
            inst = b._from_meta(meta, cached=True)
            path = inst.isolationtester
            major = inst.pg_major
        self.assertEqual(path, os.path.join(REAL_INST, "lib", "postgresql", "pgxs", "src",
                                            "test", "isolation", "isolationtester"))
        st_ = os.lstat(path)
        self.assertTrue(stat.S_ISREG(st_.st_mode))                    # not a symlink
        self.assertTrue(os.access(path, os.X_OK))
        self.assertEqual(meta["server_version"], "postgres (PostgreSQL) 20devel")
        self.assertEqual(major, 20)
        self.assertIsNone(b.Install(sha="", flavor="", flags=[], flags_digest="", prefix="/x",
                                    bindir="", regress_dir=None, contrib=[],
                                    install_digest="", build_log="").pg_major)

    def test_install_digest_unchanged_by_reading(self):
        meta = b._load_meta(REAL_INST)
        before = b.install_digest(REAL_INST)
        inst = b._from_meta(meta, cached=True)
        _ = (inst.isolationtester, inst.pg_major, b.to_dict(inst))
        with open(inst.isolationtester, "rb") as f:
            f.read(4096)
        after = b.install_digest(REAL_INST)
        self.assertEqual(before, after)
        self.assertEqual(after, meta["install_digest"])


if __name__ == "__main__":
    unittest.main()
