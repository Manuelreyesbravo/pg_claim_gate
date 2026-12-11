# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Tests for pg_claim_gate.builds.

Git facts are checked against the real PostgreSQL origin (PCG_PG_ORIGIN); the integration test
uses whatever install of master's tip already exists under the real PCG_HOME (it never builds:
builds are measured separately because one can take minutes)."""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from pg_claim_gate import builds as b

ORIGIN = os.path.expanduser(os.environ.get("PCG_PG_ORIGIN", "~/Proyectos/postgresql"))
HAVE_ORIGIN = os.path.isdir(os.path.join(ORIGIN, ".git")) or os.path.isfile(
    os.path.join(ORIGIN, "HEAD"))

# The C23 fixes (2024-11-25): configure at each parent still has the C99 stdbool.h check.
C23_FIXES = {"master": "bc5a4dfcf7", "REL_14_STABLE": "e0874080c4",
             "REL_15_STABLE": "94817d9d94", "REL_16_STABLE": "0f6d902308",
             "REL_17_STABLE": "0813a5e691"}


@unittest.skipUnless(HAVE_ORIGIN, "no PostgreSQL origin repository")
class GitFacts(unittest.TestCase):

    def test_resolve_branch_uses_origin_ref(self):
        want = subprocess.run(["git", "-C", ORIGIN, "rev-parse", "origin/master"],
                              capture_output=True, text=True).stdout.strip()
        self.assertEqual(b.resolve("master"), want)
        self.assertRegex(b.resolve("REL_17_STABLE"), r"^[0-9a-f]{40}$")

    def test_resolve_short_sha_and_rejects(self):
        self.assertEqual(b.resolve("bc5a4dfcf7"), "bc5a4dfcf7390145dc3ba3c1c18c5ce561b778cd")
        for bad in ("", "-h", "no_such_ref_xyz", "master master", "REL_99_STABLE"):
            with self.assertRaises(ValueError, msg=bad):
                b.resolve(bad)

    def test_gnu17_rule_flips_exactly_at_each_c23_fix(self):
        for lane, fix in C23_FIXES.items():
            sha = b.resolve(fix)
            parent = b.resolve(fix + "^")
            self.assertTrue(b.needs_gnu17(parent), f"{lane} parent of {fix}")
            self.assertFalse(b.needs_gnu17(sha), f"{lane} {fix}")
            flags, rule = b.flags_for(parent, "cassert")
            self.assertIn("-std=gnu17", flags[-1])
            self.assertTrue(rule.startswith("gnu17"))
            flags, rule = b.flags_for(sha, "cassert")
            self.assertNotIn("-std=gnu17", " ".join(flags))
            self.assertEqual(rule, "default-std")

    def test_tips_do_not_need_gnu17(self):
        for ref in ("master", "REL_14_STABLE", "REL_19_STABLE"):
            self.assertFalse(b.needs_gnu17(b.resolve(ref)), ref)

    def test_lane_of(self):
        self.assertEqual(b.lane_of(b.resolve("bc5a4dfcf7")), "master")
        for lane, fix in C23_FIXES.items():
            self.assertEqual(b.lane_of(b.resolve(fix)), lane, fix)
        self.assertEqual(b.lane_of(b.resolve("REL_19_STABLE")), "REL_19_STABLE")


class Flags(unittest.TestCase):

    def _flags(self, flavor, gnu17=False):
        with mock.patch.object(b, "needs_gnu17", return_value=gnu17):
            return b.flags_for("0" * 40, flavor)

    def test_cassert_flags(self):
        flags, _ = self._flags("cassert")
        self.assertTrue(flags[0].startswith("--prefix="))
        for f in ("--enable-cassert", "--enable-debug", "--enable-depend",
                  "--enable-tap-tests", "--without-icu", "CFLAGS=-O2 -g"):
            self.assertIn(f, flags)

    def test_san_flags_and_digests_differ(self):
        fc, _ = self._flags("cassert")
        fs, _ = self._flags("san")
        self.assertIn("LDFLAGS=-fsanitize=address,undefined", fs)
        self.assertIn("-fsanitize=address,undefined", fs[-1])
        fg, _ = self._flags("cassert", gnu17=True)
        digests = {b.flags_digest(x) for x in (fc, fs, fg)}
        self.assertEqual(len(digests), 3)
        self.assertEqual(b.flags_digest(fc), b.flags_digest(list(fc)))

    def test_unknown_flavor(self):
        with self.assertRaises(ValueError):
            b.flags_for("0" * 40, "perf")

    def test_install_key(self):
        self.assertEqual(b.install_key("a" * 40, "b" * 64), "a" * 12 + "-" + "b" * 8)

    def test_layout_guard(self):
        with self.assertRaises(ValueError):
            b._check_layout_safe("/x/postgres-installs/inst")
        with self.assertRaises(ValueError):
            b._check_layout_safe("/x/PGSQL/inst")
        b._check_layout_safe(os.path.expanduser("~/lab-pg/report-gate/inst"))


def _write(path, data):
    with open(path, "wb") as f:
        f.write(data)


class Digest(unittest.TestCase):

    def test_install_digest_scope_and_symlinks(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(f"{d}/bin")
            os.makedirs(f"{d}/lib/postgresql")
            os.makedirs(f"{d}/share")
            _write(f"{d}/bin/postgres", b"\x7fELF one")
            _write(f"{d}/lib/libpq.so.5.19", b"lib")
            os.symlink("libpq.so.5.19", f"{d}/lib/libpq.so")
            _write(f"{d}/share/x.sql", b"a")
            d1 = b.install_digest(d)
            self.assertEqual(d1, b.install_digest(d))
            _write(f"{d}/share/x.sql", b"b")                  # outside bin/ and lib/
            self.assertEqual(d1, b.install_digest(d))
            os.makedirs(f"{d}/lib/pkgconfig")
            _write(f"{d}/lib/libpq.a", b"!<arch> mtime 1")     # static archive: excluded
            _write(f"{d}/lib/pkgconfig/libpq.pc", b"prefix=/a")
            self.assertEqual(d1, b.install_digest(d))
            os.unlink(f"{d}/lib/libpq.so")
            os.symlink("libpq.so.5.20", f"{d}/lib/libpq.so")   # link target counts
            d2 = b.install_digest(d)
            self.assertNotEqual(d1, d2)
            _write(f"{d}/bin/postgres", b"\x7fELF two")
            self.assertNotEqual(d2, b.install_digest(d))


def _fake_install(home, name, used, nbytes, complete=True):
    d = os.path.join(home, "inst", name)
    os.makedirs(os.path.join(d, "bin"), exist_ok=True)
    with open(os.path.join(d, "bin", "postgres"), "wb") as f:
        f.write(b"x" * 10)
    if complete:
        with open(os.path.join(d, b._JSON), "w") as f:
            json.dump({"schema": b.SCHEMA, "install_bytes": nbytes}, f)
        open(os.path.join(d, b._USED), "w").close()
        os.utime(os.path.join(d, b._USED), (used, used))
    return d


class Gc(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self.env = mock.patch.dict(os.environ, {"PCG_HOME": self.home})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_lru_order_and_cap(self):
        now = time.time()
        old = _fake_install(self.home, "aaaaaaaaaaaa-11111111", now - 300, 100)
        mid = _fake_install(self.home, "bbbbbbbbbbbb-22222222", now - 200, 100)
        new = _fake_install(self.home, "cccccccccccc-33333333", now - 100, 100)
        removed = b.lru_gc(cap_bytes=250)
        self.assertEqual(removed, [old])
        self.assertTrue(os.path.isdir(mid) and os.path.isdir(new))
        self.assertEqual(b.lru_gc(cap_bytes=10 << 30), [])

    def test_incomplete_first_and_locked_skipped(self):
        now = time.time()
        inc = _fake_install(self.home, "dddddddddddd-44444444", 0, 0, complete=False)
        old = _fake_install(self.home, "eeeeeeeeeeee-55555555", now - 300, 100)
        new = _fake_install(self.home, "ffffffffffff-66666666", now - 100, 100)
        with b._Flock(os.path.join(self.home, "locks", "inst-eeeeeeeeeeee-55555555.lock")):
            removed = b.lru_gc(cap_bytes=50)
        self.assertEqual(removed, [inc, new])
        self.assertTrue(os.path.isdir(old))


class CacheRules(unittest.TestCase):

    META = {"schema": b.SCHEMA, "sha": "a" * 40, "flags_digest": "f" * 64,
            "contrib": ["amcheck"], "contrib_missing": ["pg_visibility"],
            "regress_dir": "/x/regress"}

    def test_hit_rules(self):
        m = dict(self.META)
        self.assertFalse(b._hit(None, "a" * 40, "f" * 64, [], False))   # no json: incomplete
        self.assertTrue(b._hit(m, "a" * 40, "f" * 64, ["amcheck", "pg_visibility"], True))
        self.assertFalse(b._hit(m, "b" * 40, "f" * 64, [], False))
        self.assertFalse(b._hit(m, "a" * 40, "e" * 64, [], False))
        self.assertFalse(b._hit(m, "a" * 40, "f" * 64, ["bloom"], False))
        m["regress_dir"] = None
        self.assertFalse(b._hit(m, "a" * 40, "f" * 64, [], True))
        self.assertTrue(b._hit(m, "a" * 40, "f" * 64, [], False))

    def test_bad_contrib_rejected_before_any_build(self):
        with mock.patch.object(b, "flags_for") as ff, mock.patch.object(b, "_build") as bb:
            with self.assertRaises(ValueError):
                b.ensure_install("a" * 40, contrib=("amcheck; rm -rf ~",))
            ff.assert_not_called()
            bb.assert_not_called()

    def test_stage_timeout_kills_group(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "log")
            t = time.monotonic()
            with self.assertRaises(b.BuildTimeout) as cm:
                b._run_logged(["bash", "-c", "sleep 30 & sleep 30; wait"], log,
                              time.monotonic() + 2.5, dict(os.environ), "build", "a" * 40)
            self.assertLess(time.monotonic() - t, 10)
            self.assertEqual(cm.exception.stage, "build")
            self.assertIn("timeout", cm.exception.log_tail)
            self.assertNotIsInstance(cm.exception, b.BuildError)   # not a bisect skip

    def test_stage_failure_is_builderror_with_tail(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "log")
            with self.assertRaises(b.BuildError) as cm:
                b._run_logged(["bash", "-c", "echo c.h:123: error: two or more >&2; exit 2"],
                              log, time.monotonic() + 30, dict(os.environ), "build", "a" * 40)
            self.assertIn("c.h:123: error", cm.exception.log_tail)
            self.assertEqual(cm.exception.log_path, log)


def _procs_with_cmd(cmd: list[bytes]) -> list[str]:
    left = []
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            with open(f"/proc/{p}/cmdline", "rb") as f:
                if f.read().split(b"\0")[:len(cmd)] == cmd:
                    left.append(p)
        except OSError:
            continue
    return left


class Stages(unittest.TestCase):
    """_run_logged: sweeping by tag, and the sha-vs-machine split of failures."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.tmp.name, "log")

    def tearDown(self):
        self.tmp.cleanup()

    def run_stage(self, script, budget=30, **kw):
        return b._run_logged(["bash", "-c", script], self.log, time.monotonic() + budget,
                             dict(os.environ), "build", "a" * 40, **kw)

    def test_timeout_sweeps_a_setsid_session(self):
        # the build lane's RAM-cap wrapper runs the command under setsid: a killpg of our
        # child's group does not reach it; the PCG_RUN_TAG sweep must
        d = "471.5"
        with self.assertRaises(b.BuildTimeout):
            self.run_stage(f"setsid bash -c 'sleep {d} & sleep {d}; wait' & wait", budget=2.5)
        self.assertEqual(_procs_with_cmd([b"sleep", d.encode()]), [])

    def test_success_sweeps_leftovers(self):
        d = "471.75"
        self.run_stage(f"setsid sleep {d} >/dev/null 2>&1 < /dev/null & sleep 0.3; exit 0")
        self.assertEqual(_procs_with_cmd([b"sleep", d.encode()]), [])

    def test_signal_exit_is_infra(self):
        with self.assertRaises(b.BuildInfraError) as cm:
            self.run_stage("kill -KILL $$")
        self.assertNotIsInstance(cm.exception, b.BuildError)
        self.assertIn("signal", cm.exception.reason)
        with self.assertRaises(b.BuildInfraError):
            self.run_stage("exit 137")

    def test_machine_markers_are_infra(self):
        for line in ("[carriles] tope de RAM superado: 17000 MB > 16G -- la sesion entera",
                     "/usr/bin/ld: final link failed: No space left on device",
                     "gcc: fatal error: Killed signal terminated program cc1"):
            with self.assertRaises(b.BuildInfraError, msg=line) as cm:
                self.run_stage(f"echo {shlex.quote(line)} >&2; exit 2")
            self.assertNotIsInstance(cm.exception, b.BuildError)

    def test_marker_from_an_earlier_stage_does_not_count(self):
        with open(self.log, "w") as f:
            f.write("old stage: No space left on device\n")
        with self.assertRaises(b.BuildError):
            self.run_stage("echo 'c.h:1: error: expected ;' >&2; exit 2")

    def test_infra_stage_flag(self):
        with self.assertRaises(b.BuildInfraError) as cm:
            self.run_stage("exit 1", infra=True)
        self.assertNotIsInstance(cm.exception, b.BuildError)


class Reconfigure(unittest.TestCase):
    """A tree with config.status but no stamp (a configure that failed or timed out after
    revlib removed the stamp) must be cleaned before make."""

    def _script_for(self, had_config, before, after, blob="a" * 40):
        with tempfile.TemporaryDirectory() as home, \
                mock.patch.dict(os.environ, {"PCG_HOME": home}):
            # round r17g: _build now refuses a revlib.sh that is not there (it used to be
            # mocked away with _run_logged, which hid a missing revlib.sh from these tests)
            revlib = os.path.join(home, "revlib.sh")
            open(revlib, "w").close()
            os.environ["PCG_REVLIB"] = revlib
            tree = os.path.join(home, "arboles", "rg-master-cassert")
            os.makedirs(os.path.join(tree, "src"))
            if had_config:
                open(os.path.join(tree, "config.status"), "w").close()
            if blob is not None:    # round r21: the configure the tree was configured with
                with open(os.path.join(home, "arboles", ".rg-master-cassert.pcg-configure-blob"),
                          "w") as f:
                    f.write(blob + "\n")
            stamp = os.path.join(tree, ".rev-configure")
            if before is not None:
                with open(stamp, "w") as f:
                    f.write(before)
            seen = {}

            def fake(argv, log, deadline, env, stage, sha, times=None, infra=False,
                     make_race_retry=False):
                if stage == "tree":
                    return tree + "\n"
                if stage == "configure":
                    with open(stamp, "w") as f:
                        f.write(after)
                    return ""
                seen["script"] = argv[-1]
                raise RuntimeError("stop")
            with mock.patch.object(b, "_run_logged", side_effect=fake), \
                    mock.patch.object(b, "_git", return_value="a" * 40), \
                    self.assertRaises(RuntimeError):
                b._build("a" * 40, "cassert", ["--prefix=x"], "default-std", "d" * 64, "k",
                         os.path.join(home, "inst", "k"), "master", "rg-master-cassert",
                         os.path.join(home, "log"), [], False, {}, time.monotonic() + 60,
                         time.monotonic(), {})
            return seen["script"]

    def test_clean_rules(self):
        self.assertIn("make -s clean", self._script_for(True, None, "h2"))   # stamp lost
        self.assertIn("make -s clean", self._script_for(True, "h1", "h2"))   # flags changed
        self.assertNotIn("make -s clean", self._script_for(True, "h1", "h1"))
        self.assertNotIn("make -s clean", self._script_for(False, None, "h1"))  # fresh tree
        # round r21: configure is an input too (_git, mocked, says HEAD's is "a" * 40)
        self.assertIn("make -s clean", self._script_for(True, "h1", "h1", blob=None))
        self.assertIn("make -s clean", self._script_for(True, "h1", "h1", blob="b" * 40))

    def test_clean_survives_failed_build(self):
        """R26: configure changes the stamp, then the build stage dies (BuildTimeout in the
        compila slot wait) before its queued clean ran. The next call sees an unchanged stamp
        but must still clean; once a build stage succeeds, later calls do not clean again."""
        with tempfile.TemporaryDirectory() as home, \
                mock.patch.dict(os.environ, {"PCG_HOME": home}):
            revlib = os.path.join(home, "revlib.sh")        # round r17g: see _script_for
            open(revlib, "w").close()
            os.environ["PCG_REVLIB"] = revlib
            tree = os.path.join(home, "arboles", "rg-master-cassert")
            os.makedirs(os.path.join(tree, "src"))
            open(os.path.join(tree, "config.status"), "w").close()
            stamp = os.path.join(tree, ".rev-configure")
            with open(stamp, "w") as f:
                f.write("h1")
            scripts = []

            def call(new_stamp, build_outcome):
                def fake(argv, log, deadline, env, stage, sha, times=None, infra=False,
                         make_race_retry=False):
                    if stage == "tree":       # rev_arbol: checkout + git clean -fdq that
                        for n in os.listdir(tree):  # spares .rev-configure and ignored files
                            if n not in ("src", "config.status", ".rev-configure"):
                                os.unlink(os.path.join(tree, n))
                        return tree + "\n"
                    if stage == "configure":
                        if _read_text(stamp) != new_stamp:      # rev_configurar's early return
                            with open(stamp, "w") as f:
                                f.write(new_stamp)
                        return ""
                    scripts.append(argv[-1])
                    if build_outcome == "timeout":
                        raise b.BuildTimeout("build", "waiting for a compila slot", log, sha)
                    return "@@t-start 0.0\n"
                with mock.patch.object(b, "_run_logged", side_effect=fake), \
                        mock.patch.object(b, "_git", return_value="a" * 40), \
                        self.assertRaises((b.BuildTimeout, b.BuildError)):
                    b._build("a" * 40, "cassert", ["--prefix=x"], "default-std", "d" * 64, "k",
                             os.path.join(home, "inst", "k"), "master", "rg-master-cassert",
                             os.path.join(home, "log"), [], False, {}, time.monotonic() + 60,
                             time.monotonic(), {})

            call("h2", "timeout")             # flags flip, build stage dies before the clean
            self.assertIn("make -s clean", scripts[-1])
            call("h2", "timeout")             # same flags: stamp unchanged, clean still owed
            self.assertIn("make -s clean", scripts[-1])
            call("h2", "ok")                  # build stage succeeds (smoke then fails: no bins)
            self.assertIn("make -s clean", scripts[-1])
            call("h2", "ok")                  # the debt is paid: no further clean
            self.assertNotIn("make -s clean", scripts[-1])
            self.assertEqual([n for n in os.listdir(os.path.dirname(tree))
                              if n.endswith("needs-clean")], [])


def _read_text(path):
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return None


class HoldAndKeys(unittest.TestCase):

    def test_held_install_survives_gc_and_blocks_exclusive(self):
        with tempfile.TemporaryDirectory() as home, \
                mock.patch.dict(os.environ, {"PCG_HOME": home}):
            d = _fake_install(home, "abababababab-12121212", 0, 100)
            inst = mock.Mock(prefix=d)
            with b.hold(inst):
                self.assertEqual(b.lru_gc(cap_bytes=0), [])
                with self.assertRaises(b.BuildTimeout):
                    with b._Flock(b._p("locks", "inst-abababababab-12121212.lock"),
                                  time.monotonic() + 0.5):
                        pass
                with b.hold(inst):                       # readers share
                    pass
            self.assertEqual(b.lru_gc(cap_bytes=0), [d])

    def test_key_does_not_depend_on_home(self):
        keys = set()
        for home in ("/srv/a", "/home/someone/else"):
            with mock.patch.dict(os.environ, {"PCG_HOME": home}), \
                    mock.patch.object(b, "needs_gnu17", return_value=False):
                flags, _ = b.flags_for("0" * 40, "cassert")
                self.assertNotIn(home, " ".join(flags))
                keys.add(b.install_key("0" * 40, b.flags_digest(flags)))
        self.assertEqual(len(keys), 1)


@unittest.skipUnless(HAVE_ORIGIN, "no PostgreSQL origin repository")
class ExtensionsInterface(unittest.TestCase):
    """Cross-package interface: ensure_install(..., extensions=) builds the contrib set a claim
    needs (names mapped to contrib directories, dependencies added, core/PL names skipped);
    acquire() is the context manager around an install's use."""

    def test_extensions_map_to_contrib(self):
        seen = {}

        def hit(meta, sha, digest, contrib, regress_assets):
            seen["contrib"] = list(contrib)
            return True
        with mock.patch.object(b, "resolve", lambda s: "a" * 40), \
                mock.patch.object(b, "flags_for", lambda sha, fl: (["--x"], "r")), \
                mock.patch.object(b, "_load_meta", lambda d: {}), \
                mock.patch.object(b, "_hit", hit), \
                mock.patch.object(b, "_touch", lambda d: None), \
                mock.patch.object(b, "_from_meta", lambda m, cached: "INST"):
            self.assertEqual(b.ensure_install("a" * 40, extensions=["earthdistance", "plpgsql",
                                                                    "hstore_plperlu"]), "INST")
        self.assertEqual(seen["contrib"], ["amcheck", "cube", "earthdistance", "hstore",
                                           "hstore_plperl", "pg_visibility"])
        self.assertEqual(b.contrib_dirs(["plpgsql", "Bad-Name", "pageinspect"]),
                         ["pageinspect"])

    def test_acquire_is_the_install_lock(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"PCG_HOME": d}):
            inst = b.Install(sha="a" * 40, flavor="cassert", flags=[], flags_digest="f" * 8,
                             prefix=os.path.join(d, "inst", "k"), bindir="", regress_dir=None,
                             contrib=[], install_digest="", build_log="")
            with b.acquire(inst, timeout_s=1):
                pass


class PublishedRefs(unittest.TestCase):

    def test_unpublished_refs_refused(self):
        for bad in ("HEAD", "@", "FETCH_HEAD", "master@{1}", "refs/heads/master",
                    "origin/master:configure", "master..REL_17_STABLE", "master^{tree}"):
            with self.assertRaises(ValueError, msg=bad):
                b.resolve(bad)

    def test_published_forms_accepted(self):
        tip = b.resolve("master")
        self.assertEqual(b.resolve("origin/master"), tip)
        self.assertEqual(b.resolve("refs/remotes/origin/master"), tip)
        self.assertRegex(b.resolve("origin/master~1"), r"^[0-9a-f]{40}$")
        self.assertRegex(b.resolve("REL_17_0"), r"^[0-9a-f]{40}$")       # a tag

    def test_missing_full_sha_is_bad_input_not_build_failure(self):
        with mock.patch.object(b, "flags_for") as ff:
            with self.assertRaises(ValueError):
                b.ensure_install("deadbeef" * 5)
            ff.assert_not_called()


def _existing_master_install():
    if not HAVE_ORIGIN:
        return None
    try:
        sha = b.resolve("master")
        flags, _ = b.flags_for(sha, "cassert")
    except ValueError:
        return None
    digest = b.flags_digest(flags)
    d = os.path.join(b._p("inst"), b.install_key(sha, digest))
    # a complete json is not enough: ensure_install would BUILD on a key that misses for the
    # default contrib/regress request, so the class runs only when the hit is certain
    meta = b._load_meta(d)
    return sha if b._hit(meta, sha, digest, ("amcheck", "pg_visibility"), True) else None


@unittest.skipUnless(_existing_master_install(), "no complete install of master's tip")
class CachedInstall(unittest.TestCase):

    def test_second_call_is_cached_and_fast(self):
        sha = _existing_master_install()
        t = time.monotonic()
        i = b.ensure_install(sha)
        dt = time.monotonic() - t
        self.assertTrue(i.cached)
        self.assertLess(dt, 1.0)
        self.assertEqual(i.sha, sha)
        self.assertTrue(os.path.isfile(os.path.join(i.bindir, "postgres")))
        self.assertTrue(os.path.isfile(os.path.join(i.regress_dir, "regress.so")))
        for sub in ("sql", "expected", "data"):
            self.assertTrue(os.path.isdir(os.path.join(i.regress_dir, sub)), sub)
        for m in ("amcheck", "pg_visibility"):
            self.assertIn(m, i.contrib)
            self.assertTrue(os.path.isfile(os.path.join(i.prefix, "lib", "postgresql",
                                                        m + ".so")), m)
        self.assertEqual(b.install_digest(i.prefix), i.install_digest)

    def test_ref_is_resolved(self):
        i = b.ensure_install("master")
        self.assertTrue(i.cached)


if __name__ == "__main__":
    unittest.main()
