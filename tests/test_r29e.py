# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r29e: the patch lanes wired end to end (design-e2 6, hard/r29e/diseno-r29e.md).

W2: builds.base_snapshot builds the base in the warm tree and copies it under one hold of the
lane lock (the synthetic git repo of tests/test_builds_e2.SnapshotTree; _build is replaced by a
checkout, nothing is compiled).
W3: buildbox.patched_build on the real base metadata; the snapshot, the overlay and compila are
replaced (nothing is built): reuse, classes from host facts only, cleanup, recheck.
W4: verify.make_patched_build holds the base until patch_items closes it, after the patched
runs (also when they raise); Options.l3_build wires it; the CLI sets l3_build for check/rerun.
W5: a patched install runs with the BASE's client (run.client_spec, run_claim ro, runner_inner
server/client split), on the real cached base install's paths; nothing is executed.
W6/W7: suiterun.run_item_suites with a fake run_suite on real files: host judging, reruns to 3,
classes, the patch's files for added tests (and changed ones under trust upstream), cache.
W1: patches.finalize_untrusted turns inst-untrusted/<key>.tmp into an untrusted install. The
base is the real cached install's metadata (tests/test_buildbox KEY); the build section comes
from the real buildbox.build_spec and build_section; nothing is built or executed."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from pg_claim_gate import buildbox as B
from pg_claim_gate import builds
from pg_claim_gate import cli, run, runner_inner, suiterun
from pg_claim_gate import patches as P
from pg_claim_gate import verdict, verify
from tests import _scratch
from tests.test_buildbox import _base, _mini
from tests import test_builds_e2 as TB
from tests import test_verify as TV
from tests.test_builds_e2 import _reflink_ok
from tests.test_verify import _write_claim, result

TREE = "c" * 40


class W1Finalize(unittest.TestCase):

    def setUp(self):
        root = _scratch.outside_home_root()
        if root is None:
            self.skipTest(_scratch.NOT_RUN_NONHOME)
        self.home = tempfile.mkdtemp(prefix="pcg-w1-", dir=root)
        self.addCleanup(shutil.rmtree, self.home, True)
        p = mock.patch.dict(os.environ, {"PCG_HOME": self.home})
        p.start()
        self.addCleanup(p.stop)
        self.base = _base()
        self.key = P.untrusted_key(self.base.sha, self.base.flags_digest, TREE)
        self.tmp = P.untrusted_dir(self.key) + ".tmp"
        ptree = os.path.join(self.home, "ptrees", self.key)
        scratch = ptree + ".scratch"
        spec = B.build_spec(self.base, ptree, self.tmp, self.base.flags, scratch=scratch,
                            contrib=["amcheck"])
        self.build = B.build_section(spec, 0, b"make output", {"sandbox_status": "ok"},
                                     install_key=self.key, install_digest=None,
                                     base_built=True, sandbox_info={"backend": "landlock"},
                                     wall_s=12.3)
        _mini(self.tmp)

    def _fin(self, **kw):
        return P.finalize_untrusted(self.tmp, self.base, key=self.key, patch_tree=TREE,
                                    build=self.build, **kw)

    def test_finalize_writes_untrusted_metadata_last(self):
        inst = self._fin()
        final = P.untrusted_dir(self.key)
        self.assertEqual(inst.prefix, final)
        self.assertFalse(os.path.lexists(self.tmp))
        self.assertFalse(final.startswith(builds._p("inst") + os.sep))
        self.assertEqual(inst.lane, "untrusted")
        self.assertFalse(inst.cached)
        m = builds._load_meta(final)
        self.assertEqual(m["schema"], P.UNTRUSTED_SCHEMA)
        self.assertEqual(m["trust"], "untrusted")
        self.assertEqual(m["patch_tree"], TREE)
        self.assertEqual(m["regress_dir"], self.base.regress_dir)       # the base's, never P's
        self.assertEqual(m["contrib"], list(self.base.contrib))
        self.assertEqual(m["base_install_digest"], self.base.install_digest)
        self.assertEqual(m["log_sha256"], self.build["log_sha256"])
        self.assertNotIn("make output", json.dumps(m))                  # hashes only, no log
        self.assertEqual(m["install_digest"], builds.install_digest(final))
        self.assertFalse(builds._hit(m, self.base.sha, self.base.flags_digest, [], True))
        self.assertFalse(os.path.exists(os.path.join(final, builds._JSON + ".tmp")))

    def test_forged_metadata_is_refused_and_nothing_renamed(self):
        with open(os.path.join(self.tmp, "lib", builds._JSON), "w") as f:
            f.write("{}")
        with self.assertRaises(P.UntrustedInstallError):
            self._fin()
        self.assertTrue(os.path.isdir(self.tmp))
        self.assertFalse(os.path.lexists(P.untrusted_dir(self.key)))

    def test_missing_server_is_refused(self):
        os.unlink(os.path.join(self.tmp, "bin", "postgres"))
        with self.assertRaises(P.UntrustedInstallError):
            self._fin()

    def test_key_and_path_must_match(self):
        with self.assertRaises(ValueError):
            P.finalize_untrusted(self.tmp, self.base, key=self.key, patch_tree="d" * 40,
                                 build=self.build)
        with self.assertRaises(ValueError):
            P.finalize_untrusted(builds._p("inst", "x.tmp"), self.base, key=self.key,
                                 patch_tree=TREE, build=self.build)

    def test_same_tree_reuses_the_finalized_install(self):
        first = self._fin()
        _mini(self.tmp)
        again = self._fin()
        self.assertTrue(again.cached)
        self.assertEqual(again.install_digest, first.install_digest)
        self.assertFalse(os.path.lexists(self.tmp))

    def test_reuse_for_another_base_install_is_refused(self):
        self._fin()
        _mini(self.tmp)
        other = builds.Install(**{**self.base.__dict__, "install_digest": "0" * 64})
        with self.assertRaises(P.UntrustedInstallError):
            P.finalize_untrusted(self.tmp, other, key=self.key, patch_tree=TREE,
                                 build=self.build)

    def test_incomplete_final_dir_is_replaced(self):
        final = P.untrusted_dir(self.key)
        os.makedirs(os.path.join(final, "junk"))
        inst = self._fin()
        self.assertFalse(os.path.exists(os.path.join(final, "junk")))
        self.assertEqual(inst.meta["trust"], "untrusted")

    def test_load_untrusted_ignores_trusted_metadata(self):
        final = P.untrusted_dir(self.key)
        os.makedirs(final)
        with open(os.path.join(final, builds._JSON), "w") as f:
            json.dump({**self.base.meta, "prefix": final}, f)
        self.assertIsNone(P.load_untrusted(self.key))


class W2BaseSnapshot(TB.SnapshotTree):
    test_snapshot_tree_checks_head = None          # run once, in tests.test_builds_e2

    def _patched(self, build):
        plan = (self.c1, ["amcheck"], ["--x"], "gnu17", "d" * 64, "k" * 21, "unused")
        ps = [mock.patch.object(builds, "_plan", return_value=plan),
              mock.patch.object(builds, "_env", return_value={}),
              mock.patch.object(builds, "_ensure_state"),
              mock.patch.object(builds, "lane_of", return_value="master"),
              mock.patch.object(builds, "_tree_for", return_value="rg-master-cassert"),
              mock.patch.object(builds, "_ccache_stats", return_value={}),
              mock.patch.object(builds, "_build", side_effect=build)]
        for p in ps:
            p.start()
            self.addCleanup(p.stop)

    def test_builds_at_base_then_copies_under_one_lock(self):
        lock = builds._tree_lock("rg-master-cassert")
        seen = {}

        def build(sha, *a, **kw):
            seen["lock_held"] = not builds._lock_free(lock)
            inst = a[5]
            os.makedirs(os.path.join(inst, "bin"))
            seen["inst"] = inst
            self._g("checkout", "-q", sha)
        self._patched(build)
        dest = os.path.join(self.home, "ptrees", "pk")
        if _reflink_ok(self.home):
            r = builds.base_snapshot(self.c1, dest)
            self.assertEqual(r["tree"], "rg-master-cassert")
            with open(os.path.join(dest, "src", "a.c")) as f:
                self.assertEqual(f.read(), "int a;\n")            # the base, not the old HEAD
            self.assertFalse(os.path.lexists(os.path.join(dest, ".git")))
        else:
            with self.assertRaises(builds.BuildInfraError):
                builds.base_snapshot(self.c1, dest)
        self.assertTrue(seen["lock_held"])
        self.assertTrue(seen["inst"].startswith(builds._p(builds.BASETREE_DIR) + os.sep))
        self.assertFalse(os.path.lexists(seen["inst"]))           # throwaway install removed
        self.assertTrue(builds._lock_free(lock))

    def test_base_that_does_not_build_leaves_nothing(self):
        def build(sha, *a, **kw):
            os.makedirs(os.path.join(a[5], "bin"))
            raise builds.BuildError("build", "tail", "", sha)
        self._patched(build)
        dest = os.path.join(self.home, "ptrees", "pk")
        with self.assertRaises(builds.BuildError):
            builds.base_snapshot(self.c1, dest)
        self.assertFalse(os.path.lexists(dest))
        self.assertEqual(os.listdir(builds._p(builds.BASETREE_DIR, "rg-master-cassert")), [])
        self.assertTrue(builds._lock_free(builds._tree_lock("rg-master-cassert")))

    def test_head_moved_by_the_build_is_refused(self):
        self._patched(lambda sha, *a, **kw: None)                 # HEAD stays at c2
        dest = os.path.join(self.home, "ptrees", "pk")
        with self.assertRaises(builds.BuildInfraError) as cm:
            builds.base_snapshot(self.c1, dest)
        self.assertIn(f"wanted {self.c1}", str(cm.exception))
        self.assertFalse(os.path.lexists(dest))


def _ok_step(cmd="make -j8"):
    return json.dumps({"step": cmd.split()[:3], "cmd": cmd, "status": "ok", "returncode": 0,
                       "mountns": True, "notes": []})


class W3PatchedBuild(unittest.TestCase):

    def setUp(self):
        root = _scratch.outside_home_root()
        if root is None:
            self.skipTest(_scratch.NOT_RUN_NONHOME)
        self.home = tempfile.mkdtemp(prefix="pcg-w3-", dir=root)
        self.addCleanup(shutil.rmtree, self.home, True)
        p = mock.patch.dict(os.environ, {"PCG_HOME": self.home})
        p.start()
        self.addCleanup(p.stop)
        self.base = _base()
        self.it = {"id": "p0", "base_sha": self.base.sha, "apply": {"tree": TREE}}
        self.key = P.untrusted_key(self.base.sha, self.base.flags_digest, TREE)
        self.plan = [("M", "src/backend/x.c", "100644")]
        ov = mock.patch.object(B, "overlay", side_effect=lambda *a, **k: self.plan)
        ov.start()
        self.addCleanup(ov.stop)
        self.runs, self.specs = 0, []

    def snap(self, sha, dest, **kw):
        os.makedirs(os.path.join(dest, "src"))
        return {"tree": "rg-master-cassert"}

    def run_ok(self, spec_path, timeout_s):
        self.runs += 1
        with open(spec_path) as f:
            spec = json.load(f)
        self.specs.append(spec)
        _mini(spec["prefix"])
        out = "\n".join([_ok_step(), _ok_step("make install")]) + "\n"
        return subprocess.CompletedProcess([], 0, out.encode(), b"")

    def _pb(self, **kw):
        kw.setdefault("snapshot", self.snap)
        kw.setdefault("run", self.run_ok)
        return B.patched_build(self.it, self.base, pstate=os.path.join(self.home, "ps"), **kw)

    def _left(self):
        pt = builds._p("ptrees")
        return sorted(os.listdir(pt)) if os.path.isdir(pt) else []

    def test_ok_build_is_finalized_then_reused(self):
        out = self._pb()
        self.assertEqual(out["build"]["class"], "ok")
        self.assertFalse(out["reused"])
        inst = out["install"]
        self.assertEqual(inst.meta["trust"], "untrusted")
        self.assertEqual(out["build"]["install_digest"], inst.install_digest)
        self.assertEqual(out["build"]["sandbox"]["mountns"], True)
        self.assertFalse(any("config.status" in " ".join(st) for st in self.specs[0]["steps"]))
        self.assertEqual(self._left(), [])                   # ptree, scratch, spec removed
        self.assertFalse(os.path.lexists(P.untrusted_dir(self.key) + ".tmp"))
        again = self._pb()
        self.assertTrue(again["reused"])
        self.assertEqual(self.runs, 1)
        self.assertEqual(again["log"], out["log"])
        self.assertEqual(again["build"], inst.meta["build_section"])

    def test_stale_base_install_is_rebuilt_not_refused(self):
        # review r29e #3: same key, finalized against an earlier install of the same base
        self._pb()
        self.base.install_digest = "z" * 64
        out = self._pb()
        self.assertFalse(out["reused"])
        self.assertEqual(out["build"]["class"], "ok")
        self.assertEqual(self.runs, 2)
        self.assertEqual(P.load_untrusted(self.key).meta["base_install_digest"], "z" * 64)

    def test_failed_step_is_build_failed_and_nothing_finalized(self):
        def run(spec_path, timeout_s):
            st = json.loads(_ok_step())
            st.update(returncode=2, output_tail="x.c:1:1: error: boom")
            return subprocess.CompletedProcess([], 1, (json.dumps(st) + "\n").encode(), b"")
        out = self._pb(run=run)
        self.assertEqual(out["build"]["class"], "build_failed")
        self.assertIsNone(out["install"])
        self.assertIsNone(P.load_untrusted(self.key))
        self.assertFalse(os.path.lexists(P.untrusted_dir(self.key) + ".tmp"))
        self.assertEqual(self._left(), [])

    def test_forged_metadata_is_refused_as_build_failed(self):
        def run(spec_path, timeout_s):
            r = self.run_ok(spec_path, timeout_s)
            with open(os.path.join(self.specs[-1]["prefix"], "lib", builds._JSON), "w") as f:
                f.write("{}")
            return r
        out = self._pb(run=run)
        self.assertEqual(out["build"]["class"], "build_failed")
        self.assertFalse(out["build"]["ok"])
        self.assertIn("forged", out["build"]["install_refused"])
        self.assertIsNone(P.load_untrusted(self.key))

    def test_infra_marker_text_in_the_log_is_not_infra(self):
        def run(spec_path, timeout_s):
            st = json.loads(_ok_step())
            st["returncode"] = 2
            body = (json.dumps(st) + "\n").encode() + builds._INFRA_MARKERS[0] + b"\n"
            return subprocess.CompletedProcess([], 1, body, builds._INFRA_MARKERS[0])
        self.assertEqual(self._pb(run=run)["build"]["class"], "build_failed")

    def test_host_timeout_is_timeout(self):
        def run(spec_path, timeout_s):
            raise subprocess.TimeoutExpired("compila", timeout_s, output=b"", stderr=b"")
        out = self._pb(run=run)
        self.assertEqual(out["build"]["class"], "timeout")
        self.assertEqual(self._left(), [])

    def test_sandbox_resource_status_is_resource(self):
        def run(spec_path, timeout_s):
            st = json.loads(_ok_step())
            st.update(status="resource", returncode=None)
            return subprocess.CompletedProcess([], 1, (json.dumps(st) + "\n").encode(), b"")
        self.assertEqual(self._pb(run=run)["build"]["class"], "resource")

    def test_compila_that_ran_no_step_is_infra(self):
        def run(spec_path, timeout_s):
            return subprocess.CompletedProcess([], 1, b"", b"compila: no slot")
        self.assertEqual(self._pb(run=run)["build"]["class"], "infra")

    def test_base_tree_failure_is_the_hosts(self):
        def snap(sha, dest, **kw):
            raise builds.BuildInfraError("snapshot", "", "", sha, "tree moved")
        out = self._pb(snapshot=snap)
        self.assertEqual(out["build"]["class"], "infra")
        self.assertEqual(self.runs, 0)

        def snap_t(sha, dest, **kw):
            raise builds.BuildTimeout("basetree", "", "", sha)
        self.assertEqual(self._pb(snapshot=snap_t)["build"]["class"], "timeout")

    def test_configure_in_the_patch_rechecks(self):
        self.plan = [("M", "configure", "100644"), ("M", "src/x.c", "100644")]
        out = self._pb()
        self.assertTrue(out["build"]["recheck"])
        st0 = self.specs[0]["steps"][0]
        self.assertEqual(st0[:2], ["sh", "-c"])
        self.assertTrue(st0[2].startswith("cd "))
        self.assertTrue(st0[2].endswith("&& ./config.status --recheck"))
        self.assertIn(self.specs[0]["ptree"], st0[2])      # runs in ptree, not scratch (#8)

    def test_item_base_must_be_the_held_install(self):
        self.it["base_sha"] = "e" * 40
        with self.assertRaises(ValueError):
            self._pb()


class W4Wiring(TV.PatchItems):
    pass


for _n in [n for n in dir(TV.PatchItems) if n.startswith("test_")]:
    setattr(W4Wiring, _n, None)                    # those run once, in tests.test_verify


def _w4_inst(base):
    return builds.Install(sha=base, flavor="cassert", flags=[], flags_digest="pf",
                          prefix="/nonexistent/patched", bindir="/nonexistent/pbin",
                          regress_dir=None, contrib=[], install_digest="pd", build_log="",
                          lane="untrusted", meta={})


def _w4_section():
    return {"ok": True, "class": "ok", "install_key": "pk", "install_digest": "pd",
            "base_install_digest": "b" * 64, "flags_digest": "f" * 64,
            "build_profile": "build", "ccache_mode": "disabled", "wall_s": 1.0,
            "base_built": True, "sandbox": {}}


def _w4_check(t, *, run_one, pb=None, opts=None):
    c = t.claim(t.entry(trust="local"))
    opts = opts or verify.Options(branches=["master"], patch_backend="local")
    _f, k = t.fakes()
    k["run_one"] = run_one
    with tempfile.TemporaryDirectory() as tmp:
        kw = dict(k, apply=t.apply, layout_of=lambda b: t.layout,
                  pstate=os.path.join(tmp, "ps"))
        if pb is not None:
            kw["patched_build"] = pb
        return verdict.check(_write_claim(tmp, c), opts, **kw)


def _w4_tests():
    def test_base_released_after_the_patched_runs(self):
        events = []

        def pb(item, adm, be):
            return {"build": _w4_section(), "log": b"", "install": _w4_inst(self.base),
                    "close": lambda: events.append("close")}

        def run_one(c, i, rep):
            if i.bindir == "/nonexistent/pbin":
                events.append("patched-run")
            return result(i.bindir != "/nonexistent/pbin")
        d = _w4_check(self, run_one=run_one, pb=pb)
        it = d["claimed_vs_measured"]["patches"]["items"][0]
        self.assertEqual(it["reproducer"]["patched_verdict"], "NOT_REPRODUCED")
        self.assertEqual(events, ["patched-run"] * 3 + ["close"])

    def test_base_released_when_the_patched_runs_raise(self):
        closed = []

        def pb(item, adm, be):
            return {"build": _w4_section(), "log": b"", "install": _w4_inst(self.base),
                    "close": lambda: closed.append(1)}

        def run_one(c, i, rep):
            if i.bindir == "/nonexistent/pbin":
                raise RuntimeError("boom")
            return result(True)
        with self.assertRaises(RuntimeError):
            _w4_check(self, run_one=run_one, pb=pb)
        self.assertEqual(closed, [1])

    def test_l3_build_option_uses_make_patched_build(self):
        made = []

        def make(claim, opts, pstate):
            made.append(pstate)
            return lambda item, adm, be: {"build": {**_w4_section(), "ok": False,
                                                    "class": "build_failed"},
                                          "log": b"", "install": None}
        with mock.patch.object(verify, "make_patched_build", make):
            d = _w4_check(self, run_one=lambda c, i, rep: result(True),
                          opts=verify.Options(branches=["master"], patch_backend="local",
                                              l3_build=True))
            it = d["claimed_vs_measured"]["patches"]["items"][0]
            self.assertEqual(len(made), 1)
            self.assertEqual(it["status"], "DOES_NOT_BUILD")
            d = _w4_check(self, run_one=lambda c, i, rep: result(True))   # default: off
            it = d["claimed_vs_measured"]["patches"]["items"][0]
            self.assertEqual(len(made), 1)
            self.assertEqual(it["build"]["class"], "not_run")
    for f in (test_base_released_after_the_patched_runs,
              test_base_released_when_the_patched_runs_raise,
              test_l3_build_option_uses_make_patched_build):
        setattr(W4Wiring, f.__name__, f)


_w4_tests()


class _CM:
    def __init__(self, inst, fail=None):
        self.inst, self.fail, self.entered, self.exited = inst, fail, 0, 0

    def __enter__(self):
        if self.fail:
            raise self.fail
        self.entered += 1
        return self.inst

    def __exit__(self, *a):
        self.exited += 1


class W4MakePatchedBuild(unittest.TestCase):

    def setUp(self):
        self.inst = _w4_inst("a" * 40)
        self.cms, self.extra = [], []

    def _pb(self, fail=None, build=None):
        def acquire_for(claim, opts, extra_contrib=()):
            self.extra.append(list(extra_contrib))

            def acquire(sha, flavor):
                cm = _CM(self.inst, fail)
                self.cms.append((sha, flavor, cm))
                return cm
            return acquire
        build = build or (lambda it, base, pstate: {"build": _w4_section(), "log": b"x",
                                                    "install": None})
        p1 = mock.patch.object(verify, "_default_acquire", acquire_for)
        p2 = mock.patch.object(B, "patched_build", build)
        p1.start()
        p2.start()
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)
        return verify.make_patched_build({}, verify.Options(flavor="cassert"), "/ps")

    def test_held_until_close(self):
        out = self._pb()({"base_sha": "a" * 40}, None, None)
        sha, flavor, cm = self.cms[0]
        self.assertEqual((sha, flavor, cm.entered, cm.exited), ("a" * 40, "cassert", 1, 0))
        self.assertIs(out["base_install"], self.inst)
        out["close"]()
        self.assertEqual(cm.exited, 1)

    def test_overlay_refusal_is_infra_and_released(self):
        def build(it, base, pstate):
            raise ValueError("overlay: 'src' is a directory in the tree")
        out = self._pb(build=build)({"base_sha": "a" * 40}, None, None)
        self.assertEqual(out["build"]["class"], "infra")
        self.assertIsNone(out["install"])
        self.assertEqual(self.cms[0][2].exited, 1)
        self.assertNotIn("close", out)

    def test_base_not_acquired_is_infra(self):
        fail = builds.BuildInfraError("acquire", "", "", "a" * 40, "gone")
        out = self._pb(fail=fail)({"base_sha": "a" * 40}, None, None)
        self.assertEqual(out["build"]["class"], "infra")
        self.assertEqual(self.cms[0][2].exited, 0)

    def test_selected_contrib_suites_widen_the_base_contrib(self):
        sel = [{"dir": "contrib/isn", "kind": "regress", "reason": "walk up"},
               {"dir": "contrib/isn", "kind": "tap", "reason": "walk up"},
               {"dir": "contrib/postgres_fdw", "kind": "tap", "reason": "walk up"},
               {"dir": "src/test/regress", "kind": "regress", "reason": "core"}]
        self._pb()({"base_sha": "a" * 40, "tests": {"selection": sel}}, None, None)
        self.assertEqual(self.extra, [["isn"]])          # TAP-only modules are not built

    def test_cli_check_and_rerun_set_l3_build(self):
        seen = []

        def check(path, opts, **kw):
            seen.append(opts.l3_build)
            raise ValueError("stop")

        def rerun(path, opts, **kw):
            seen.append(opts.l3_build)
            raise ValueError("stop")
        with mock.patch.object(verdict, "check", check), \
                mock.patch.object(verdict, "rerun", rerun), \
                mock.patch("sys.stderr"):
            self.assertEqual(cli.main(["check", "/nonexistent.json"]), 2)
            self.assertEqual(cli.main(["rerun", "/nonexistent.json"]), 2)
        self.assertEqual(seen, [True, True])


class W5ClientFromBase(unittest.TestCase):

    def setUp(self):
        root = _scratch.outside_home_root()
        if root is None:
            self.skipTest(_scratch.NOT_RUN_NONHOME)
        real = _base()                                   # the real cached install, read only
        self.home = tempfile.mkdtemp(prefix="pcg-w5-", dir=root)
        self.addCleanup(shutil.rmtree, self.home, True)
        p = mock.patch.dict(os.environ, {"PCG_HOME": self.home})
        p.start()
        self.addCleanup(p.stop)
        # the base's metadata under this PCG_HOME, pointing at the real install's files
        self.bkey = os.path.basename(real.prefix)
        os.makedirs(builds._p("inst", self.bkey))
        with open(builds._p("inst", self.bkey, builds._JSON), "w") as f:
            json.dump(real.meta, f)
        self.base = real
        key = P.untrusted_key(real.sha, real.flags_digest, TREE)
        tmp = P.untrusted_dir(key) + ".tmp"
        _mini(tmp)
        self.patched = P.finalize_untrusted(tmp, real, key=key, patch_tree=TREE,
                                            build={"log_sha256": "0" * 64})

    def test_client_spec_names_the_base(self):
        cl = run.client_spec(self.patched)
        self.assertEqual(cl["client_bindir"], self.base.bindir)
        self.assertEqual(cl["isolationtester"], self.base.isolationtester)
        self.assertEqual(cl["regress_libdir"],
                         os.path.join(self.patched.prefix, "lib", "pcg-regress"))
        self.assertEqual(run.client_spec(self.base), {})             # trusted: unchanged

    def test_missing_or_other_base_is_refused(self):
        with open(builds._p("inst", self.bkey, builds._JSON), "w") as f:
            json.dump({**self.base.meta, "install_digest": "0" * 64}, f)
        with self.assertRaises(runner_inner.SpecError):
            run.client_spec(self.patched)
        os.unlink(builds._p("inst", self.bkey, builds._JSON))
        with self.assertRaises(runner_inner.SpecError):
            run.client_spec(self.patched)

    def test_build_spec_server_patched_client_base(self):
        spec = run.build_spec(TV.claim(), self.patched, "n" * 16)
        self.assertEqual(spec["bindir"], self.patched.bindir)
        self.assertEqual(spec["client_bindir"], self.base.bindir)
        self.assertEqual(spec["regress_dir"], self.base.regress_dir)
        self.assertNotIn("isolationtester", spec)
        plain = run.build_spec(TV.claim(), self.base, "n" * 16)
        self.assertNotIn("client_bindir", plain)

    def test_runner_splits_server_and_client(self):
        spec = run.build_spec(TV.claim(), self.patched, "n" * 16)
        spec["mode"], spec["regress_dir"] = "regress", self.base.regress_dir
        with tempfile.TemporaryDirectory(dir=self.home) as rd:
            rn = runner_inner.Runner(spec, rd)
            self.assertEqual(rn.bin("postgres"), os.path.join(self.patched.bindir, "postgres"))
            self.assertEqual(rn.bin("initdb"), os.path.join(self.patched.bindir, "initdb"))
            self.assertEqual(rn.bin("psql"), os.path.join(self.base.bindir, "psql"))
            self.assertEqual(rn.bin("pg_isready"), os.path.join(self.base.bindir, "pg_isready"))
            env = rn.client_env()
            self.assertEqual(env["LD_LIBRARY_PATH"], os.path.join(self.base.prefix, "lib"))
            self.assertEqual(env["PG_LIBDIR"], spec["regress_libdir"])
            self.assertEqual(env["PG_ABS_SRCDIR"], self.base.regress_dir)
            self.assertEqual(rn.server_env["LD_LIBRARY_PATH"],
                             os.path.join(self.patched.prefix, "lib"))
            self.assertIn(os.path.join(self.base.bindir, "psql"), rn.exec_allowed)
            self.assertNotIn(os.path.join(self.patched.bindir, "psql"), rn.exec_allowed)
            self.assertIn(os.path.join(self.patched.bindir, "postgres"), rn.exec_allowed)
            rn.s["isolationtester"] = self.base.isolationtester
            if os.path.isfile(self.base.isolationtester):
                self.assertEqual(rn.iso_binary(), self.base.isolationtester)
            rn.s["isolationtester"] = os.path.join(self.patched.prefix, "bin", "postgres")
            with self.assertRaises(runner_inner.SpecError):
                rn.iso_binary()                            # never the patched install's

    def test_same_install_runner_is_unchanged(self):
        spec = run.build_spec(TV.claim(), self.base, "n" * 16)
        with tempfile.TemporaryDirectory(dir=self.home) as rd:
            rn = runner_inner.Runner(spec, rd)
            self.assertEqual(rn.client_bindir, self.base.bindir)
            self.assertNotIn("LD_LIBRARY_PATH", rn.server_env)
            self.assertEqual(rn.bin("psql"), os.path.join(self.base.bindir, "psql"))


class _Inst:
    def __init__(self, name, sha="a" * 40):
        self.name, self.sha, self.flags_digest = name, sha, "f" * 64
        self.install_digest, self.regress_dir = name * 8, None


class W6SuiteRun(unittest.TestCase):

    def setUp(self):
        root = _scratch.outside_home_root()
        if root is None:
            self.skipTest(_scratch.NOT_RUN_NONHOME)
        self.home = tempfile.mkdtemp(prefix="pcg-w6-", dir=root)
        self.addCleanup(shutil.rmtree, self.home, True)
        p = mock.patch.dict(os.environ, {"PCG_HOME": self.home})
        p.start()
        self.addCleanup(p.stop)
        self.assets = os.path.join(self.home, "assets")
        for t in ("a", "b", "c"):
            self._w(f"sql/{t}.sql", b"select 1;")
            self._w(f"expected/{t}.out", f"ok {t}\n".encode())
        self.blobs = {}                               # the patch's files, P:path -> bytes
        bp = mock.patch.object(P, "blob_at",
                               lambda tree, rel, **kw: self.blobs.get(rel))
        bp.start()
        self.addCleanup(bp.stop)
        self.base, self.patched = _Inst("b"), _Inst("p")
        self.calls = []
        self.out = {"b": {}, "p": {}}                 # side -> test -> bytes (default: ok)

    def _w(self, rel, data):
        path = os.path.join(self.assets, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)

    def fake_run(self, inst, plan):
        self.calls.append((inst.name, [t for g in plan["groups"] for t in g], plan["assets"]))
        outs = {}
        for g in plan["groups"]:
            for t in g:
                o = self.out[inst.name].get(t, f"ok {t}\n".encode())
                if o is not None:
                    outs[t] = o(len(self.calls)) if callable(o) else o
        return {"status": "ok", "detail": "", "outputs": outs, "record": {}}

    def plan_of(self, s):
        if s["kind"] == "tap":
            return {"not_run": "no_loopback_profile"}
        return {"engine": "regress", "groups": [["a", "b"], ["c"]], "db": "regression",
                "max_concurrent": 20, "assets": self.assets, "temp_config": "",
                "load_extensions": []}

    def item(self, trust="local", files=None, sel=None):
        return {"id": "p1", "trust": trust, "apply": {"tree": "e" * 40},
                "files": files or {"touched": ["src/backend/x.c"], "added": [],
                                   "deleted": [], "renamed": []},
                "tests": {"selection": sel or [{"dir": "src/test/regress", "kind": "regress",
                                                "reason": "core"}], "coverage": "full"}}

    def go(self, it):
        return suiterun.run_item_suites(it, self.base, self.patched, pstate="/ps",
                                        work=os.path.join(self.home, "work"),
                                        run_suite=self.fake_run, plan_of=self.plan_of)

    def test_all_pass_one_run_each(self):
        t = self.go(self.item())
        self.assertEqual(sorted(t["passed"]), ["a", "b", "c"])
        self.assertEqual([c[0] for c in self.calls], ["b", "p"])
        self.assertEqual(t["not_run"], [])
        self.assertFalse(any(t[k] for k in ("new_failures", "flaky", "unjudged_changed")))

    def test_new_failure_reruns_to_three_per_side(self):
        self.out["p"]["b"] = b"wrong\n"
        t = self.go(self.item())
        self.assertEqual(t["new_failures"], ["b"])
        self.assertEqual([c[0] for c in self.calls].count("b"), 3)
        self.assertEqual([c[0] for c in self.calls].count("p"), 3)
        self.assertEqual(t["runs"][0]["base_runs"], 3)

    def test_preexisting_is_not_a_break(self):
        self.out["b"]["c"] = self.out["p"]["c"] = b"bad\n"
        t = self.go(self.item())
        self.assertEqual(t["preexisting"], ["c"])
        self.assertEqual(t["new_failures"], [])

    def test_flaky_on_the_patched_side(self):
        self.out["p"]["a"] = lambda n: b"x\n" if n == 2 else b"ok a\n"   # 1st patched run
        t = self.go(self.item())
        self.assertEqual([f["test"] for f in t["flaky"]], ["a"])

    def test_expected_alternate_of_existing_test_is_changed(self):
        # review r29e #1: an added _N alternative does not make an existing test "added"
        f = {"touched": [], "added": ["src/test/regress/expected/b_1.out"],
             "deleted": ["src/test/regress/expected/c_2.out"], "renamed": []}
        self.assertEqual(suiterun.suite_files(f, "src/test/regress", "regress"),
                         {"b": "changed", "c": "changed"})
        f2 = {"touched": [], "renamed": [],
              "added": ["src/test/regress/expected/n.out", "src/test/regress/sql/n.sql"],
              "deleted": ["src/test/regress/expected/c.out", "src/test/regress/sql/c.sql"]}
        self.assertEqual(suiterun.suite_files(f2, "src/test/regress", "regress"),
                         {"n": "added", "c": "deleted"})
        self.blobs["src/test/regress/expected/b_1.out"] = b"wrong\n"
        self.out["p"]["b"] = b"wrong\n"
        t = self.go(self.item(files=dict(f, touched=["src/backend/x.c"])))
        self.assertNotIn("b", t["passed"])
        self.assertNotIn("b", t["removed_by_patch"])

    def test_partial_base_run_is_not_cached(self):
        # review r29e #2: a base run without every output serves its item only
        self.out["b"]["c"] = None
        self.go(self.item())
        self.out["b"].pop("c")
        self.calls.clear()
        self.go(self.item())
        self.assertEqual([c[0] for c in self.calls][:2], ["b", "p"])
        self.calls.clear()
        self.go(self.item())
        self.assertEqual([c[0] for c in self.calls], ["p"])

    def test_failed_base_status_is_not_cached(self):
        real = self.fake_run

        def bad(inst, plan):
            r = real(inst, plan)
            return dict(r, status="crash") if inst.name == "b" else r
        suiterun.run_item_suites(self.item(), self.base, self.patched, pstate="/ps",
                                 work=os.path.join(self.home, "work"), run_suite=bad,
                                 plan_of=self.plan_of)
        self.calls.clear()
        self.go(self.item())
        self.assertEqual([c[0] for c in self.calls], ["b", "p"])

    def test_suite_exception_is_infra_not_run(self):
        # review r29e #4: a machine failure in one suite is NOT RUN, never an aborted check
        def boom(inst, plan):
            raise RuntimeError("disk gone")
        t = suiterun.run_item_suites(self.item(), self.base, self.patched, pstate="/ps",
                                     work=os.path.join(self.home, "work"), run_suite=boom,
                                     plan_of=self.plan_of)
        self.assertEqual(t["not_run"], [{"dir": "src/test/regress", "kind": "regress",
                                         "why": "infra: RuntimeError"}])
        item = {"apply": {"ok": True}, "build": {"class": "ok", "base_built": True},
                "reproducer": {"base_verdict": "REPRODUCED",
                               "patched_verdict": "NOT_REPRODUCED"}, "tests": t}
        self.assertEqual(P.patch_verdict(item), "INCONCLUSIVE(tests_not_run)")
        from pg_claim_gate import verify as V
        t2 = V.suites_not_run({"selection": [{"dir": "d", "kind": "tap"}]}, "infra: OSError")
        self.assertEqual(P.patch_verdict(dict(item, tests=t2)), "INCONCLUSIVE(tests_not_run)")

    def test_removed_by_patch_blocks_fixes_under_trust_local(self):
        # decision (g), Manu 09-12: deleting a test never makes FIXES unless upstream
        item = {"apply": {"ok": True}, "build": {"class": "ok", "base_built": True},
                "reproducer": {"base_verdict": "REPRODUCED",
                               "patched_verdict": "NOT_REPRODUCED"},
                "tests": {"selection": [{"dir": "src/test/regress", "kind": "regress"}],
                          "not_run": [], "unjudged_changed": [], "new_failures": [],
                          "removed_by_patch": ["c"]}}
        self.assertEqual(P.patch_verdict(dict(item, trust="local")),
                         "INCONCLUSIVE(tests_not_run)")
        self.assertEqual(P.patch_verdict(dict(item, trust="upstream")), "FIXES")
        f = {"touched": ["src/backend/x.c"], "added": [], "renamed": [],
             "deleted": ["src/test/regress/sql/c.sql", "src/test/regress/expected/c.out"]}
        t = self.go(self.item(files=f))
        self.assertEqual(t["removed_by_patch"], ["c"])
        self.assertEqual(P.patch_verdict(dict(item, trust="local", tests=t)),
                         "INCONCLUSIVE(tests_not_run)")

    def test_no_output_is_not_run(self):
        self.out["p"]["c"] = None
        t = self.go(self.item())
        self.assertIn({"dir": "src/test/regress", "kind": "regress", "test": "c",
                       "why": "no_output"}, t["not_run"])

    def _changed(self, trust):
        files = {"touched": ["src/backend/x.c", "src/test/regress/expected/b.out"],
                 "added": [], "deleted": [], "renamed": []}
        self.blobs["src/test/regress/expected/b.out"] = b"new b\n"
        self.blobs["src/test/regress/sql/b.sql"] = b"select 2;"
        self.out["p"]["b"] = b"new b\n"
        return self.go(self.item(trust=trust, files=files))

    def test_changed_test_local_is_never_a_pass(self):
        t = self._changed("local")
        self.assertEqual(t["expected_changed_by_patch"], ["b"])
        self.assertEqual(t["unjudged_changed"], ["b"])        # fails vs the BASE expected
        self.assertNotIn("b", t["passed"])
        self.assertEqual(self.calls[-1][2], self.assets)        # base files only
        self.assertEqual(t["judge"]["changed"], "base")

    def test_changed_test_upstream_is_judged_by_the_patch_expected(self):
        t = self._changed("upstream")
        self.assertIn("b", t["passed"])
        self.assertEqual(t["expected_changed_by_patch"], [])
        self.assertNotEqual(self.calls[-1][2], self.assets)     # the overlay
        with open(os.path.join(self.calls[-1][2], "sql", "b.sql"), "rb") as f:
            self.assertEqual(f.read(), b"select 2;")              # P's sql ran
        self.assertEqual(t["judge"]["changed"], "patch")
        self.out["p"]["b"] = b"other\n"
        self.calls.clear()
        t = self._changed("upstream")
        self.out["p"]["b"] = b"other\n"
        t = suiterun.run_item_suites(
            self.item(trust="upstream", files={"touched": ["src/test/regress/expected/b.out"],
                                               "added": [], "deleted": [], "renamed": []}),
            self.base, self.patched, pstate="/ps", work=os.path.join(self.home, "w2"),
            run_suite=self.fake_run, plan_of=self.plan_of)
        self.assertEqual(t["new_failures"], ["b"])              # BREAKS(tests)

    def test_added_test_runs_on_the_patched_side_only(self):
        files = {"touched": ["src/test/regress/sql/z.sql", "src/test/regress/expected/z.out"],
                 "added": ["src/test/regress/sql/z.sql", "src/test/regress/expected/z.out"],
                 "deleted": [], "renamed": []}
        self.blobs.update({"src/test/regress/sql/z.sql": b"select 9;",
                           "src/test/regress/expected/z.out": b"ok z\n"})
        sel = [{"dir": "src/test/regress", "kind": "regress", "reason": "core"},
               {"dir": "src/test/regress", "kind": "regress", "reason": "patch_tests",
                "tests": ["z"]}]
        t = self.go(self.item(files=files, sel=sel))
        self.assertIn("z", t["passed"])
        base_call = next(c for c in self.calls if c[0] == "b")
        self.assertNotIn("z", base_call[1])
        self.assertIn("z", self.calls[-1][1])
        self.out["p"]["z"] = b"broken\n"
        self.calls.clear()
        t = self.go(self.item(files=files, sel=sel))
        self.assertEqual(t["patch_test_failures"], ["z"])

    def test_deleted_test_is_removed_not_run(self):
        files = {"touched": ["src/test/regress/sql/c.sql"], "added": [],
                 "deleted": ["src/test/regress/sql/c.sql"], "renamed": []}
        t = self.go(self.item(files=files))
        self.assertEqual(t["removed_by_patch"], ["c"])
        self.assertNotIn("c", self.calls[-1][1])

    def test_tap_and_modules_are_not_run(self):
        sel = [{"dir": "src/test/regress", "kind": "regress", "reason": "core"},
               {"dir": "contrib/x", "kind": "tap", "reason": "walk up"},
               {"dir": "src/test/modules/m", "kind": "regress", "reason": "walk up"}]
        t = self.go(self.item(sel=sel))
        whys = sorted(r["why"] for r in t["not_run"])
        self.assertEqual(whys, ["module_suite_not_built", "no_loopback_profile"])

    def test_baseline_is_cached_per_base_install(self):
        self.go(self.item())
        self.calls.clear()
        self.go(self.item())
        self.assertEqual([c[0] for c in self.calls], ["p"])
        self.base.install_digest = "z" * 8                  # another base install: not reused
        self.calls.clear()
        self.go(self.item())
        self.assertEqual([c[0] for c in self.calls], ["b", "p"])

    def test_contrib_names_are_qualified(self):
        sel = [{"dir": "contrib/isn", "kind": "regress", "reason": "walk up"}]
        self.out["p"]["a"] = b"x\n"
        t = self.go(self.item(sel=sel))
        self.assertEqual(t["new_failures"], ["contrib/isn:a"])


if __name__ == "__main__":
    unittest.main()


class W3WhyKept(unittest.TestCase):
    """Pilot run 2 (09-12): a base-tree infra failure reached the verdict as bare 'infra' because
    l3_build_record dropped buildbox's host-side why. It is kept for host classes only."""

    def _sec(self, cls, why="base tree: BuildInfraError: revlib.sh not found"):
        return {"ok": False, "class": cls, "install_key": "k", "wall_s": 0.11, "why": why}

    def test_host_classes_keep_why(self):
        for cls in ("infra", "timeout", "resource"):
            rec = verify.l3_build_record(self._sec(cls), b"", None)
            self.assertTrue(rec["why"].startswith("base tree:"), cls)

    def test_patch_classes_drop_why(self):
        for cls in ("build_failed", "configure_failed", None):
            rec = verify.l3_build_record(self._sec(cls, why="anything"), b"", None)
            self.assertNotIn("why", rec, cls)

    def test_why_capped(self):
        rec = verify.l3_build_record(self._sec("infra", why="x" * 900), b"", None)
        self.assertEqual(len(rec["why"]), 300)


import sys as _sys  # noqa: E402
_sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                 "calib"))
import k3patch2_build as K3P2  # noqa: E402


class K3Patch2Pure(unittest.TestCase):
    """breaking2 helpers (diseno-r29e section 2 + decision (f)): literal reading and the edit."""

    def test_render_plain_and_escapes(self):
        self.assertEqual(K3P2.render('"a \\"b\\" 100%%"'), 'a "b" 100%')
        self.assertEqual(K3P2.render('"split "\n   "literal"'), "split literal")

    def test_render_refuses_conversions(self):
        for s in ('"table %s"', '"%d rows"', '"ends %"', '"bad \\x41"'):
            self.assertIsNone(K3P2.render(s), s)

    def test_literals_in_order(self):
        src = ('ereport(ERROR, (errmsg("first one"), errdetail("x")));\n'
               'ereport(ERROR, (errmsg("has %s", s)));\n'
               'ereport(ERROR, errmsg("third"));\n')
        self.assertEqual([t for _a, _b, t in K3P2.literals(src)], ["first one", "third"])

    def test_bump_first_alnum_keeps_case_and_skips_escapes(self):
        src = 'errmsg("\\n ON COMMIT")'
        (a, b, _t), = list(K3P2.literals(src))
        self.assertEqual(K3P2.bump_literal(src, a, b), 'errmsg("\\n PN COMMIT")')
        src = 'errmsg("zeta 9")'
        (a, b, _t), = list(K3P2.literals(src))
        self.assertEqual(K3P2.bump_literal(src, a, b), 'errmsg("aeta 9")')

    def test_compiled_modified_c(self):
        files = [{"path": "src/backend/b.c", "status": "M"},
                 {"path": "src/backend/a.c", "status": "M"},
                 {"path": "src/backend/new.c", "status": "A"},
                 {"path": "src/test/regress/regress.c", "status": "M"},
                 {"path": "src/backend/port/win32/x.c", "status": "M"}]
        self.assertEqual(K3P2.compiled_modified_c(files), ["src/backend/a.c", "src/backend/b.c"])


class K3Patch2Registered(unittest.TestCase):
    """The registered set as written: 46 rows, classes as planned, every file pinned."""

    def test_registration_pins(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        reg_path = os.path.join(root, "calib", "k3patch2", "registration.json")
        if not os.path.exists(reg_path):
            self.skipTest("k3patch2 not built")
        with open(reg_path) as f:
            reg = json.load(f)
        import collections
        import hashlib
        self.assertEqual(collections.Counter(r["class"] for r in reg["rows"]),
                         {"noop": 8, "test_only": 6, "reversed": 6, "borrowed": 8, "broken": 6,
                          "expected_only": 4, "infra_marker": 2, "breaking2": 6,
                          "deletes_test": 6})
        for r in reg["rows"]:
            with open(os.path.join(root, r["claim"]), "rb") as f:
                body = f.read()
            self.assertEqual(hashlib.sha256(body).hexdigest(), r["claim_sha256"], r["id"])
            claim = json.loads(body)
            (p,) = claim["patches"]
            self.assertEqual((p["trust"], p["base"]), ("local", r["apply_on"]))
            self.assertEqual([e["file"]["sha256"] for e in p["series"]], r["parts_sha256"])


import patch_run as PR  # noqa: E402

_PILOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "r29e",
                      "pilot-k1patch2-5069fef1cfae.verdict.json")


class PatchRunOutcome(unittest.TestCase):
    """calib/patch_run.py truth per row, from the real pilot verdict (09-12, run 3 by Manu)."""

    def item(self, **over):
        it = PR._item(_PILOT)
        it = json.loads(json.dumps(it))
        for k, v in over.items():
            if k == "new_failures":
                it["tests"]["new_failures"] = v
            else:
                it[k] = v
        return it

    def test_pilot_is_fixes_and_ran_fully(self):
        o = PR.outcome("k1patch2", {"sha12": "5069fef1cfae"}, self.item(), {})
        self.assertEqual((o["status"], o["client"], o["passed"]), ("FIXES", "base", 346))
        self.assertTrue(o["selection_ran_fully"] and o["as_expected"])

    def test_tests_not_run_only_for_structural_limits(self):
        # review r29e #5
        def o(whys):
            it = self.item(status="INCONCLUSIVE(tests_not_run)")
            it["tests"]["not_run"] = [{"dir": "d", "kind": "tap", "why": w} for w in whys]
            return PR.outcome("k1patch2", {"sha12": "x"}, it, {})["as_expected"]
        self.assertTrue(o(["no_loopback_profile", "module_suite_not_built"]))
        self.assertFalse(o(["no_loopback_profile", "infra: RuntimeError"]))
        self.assertFalse(o(["no_output"]))
        self.assertFalse(o([]))

    def test_not_run_row(self):
        o = PR.outcome("k1patch2", {"sha12": "x"}, None, {"check": {"rc": 1}})
        self.assertEqual((o["status"], o["why"]), ("NOT RUN", "no verdict.json"))

    def test_breaking2_needs_the_named_test(self):
        r = {"id": "k3patch2-breaking2-x", "class": "breaking2", "base": "x",
             "info": {"test": "temp"}}
        hit = PR.outcome("k3patch2", r, self.item(status="BREAKS(tests)",
                                                  new_failures=["temp"]), {})
        other = PR.outcome("k3patch2", r, self.item(status="BREAKS(tests)",
                                                    new_failures=["copy"]), {})
        self.assertTrue(hit["as_expected"])
        self.assertFalse(other["as_expected"])

    def test_deletes_test_never_fixes_with_the_deletion_seen(self):
        # decision (g), Manu 09-12
        r = {"id": "k3patch2-deletes_test-x", "class": "deletes_test", "base": "x",
             "info": {"test": "temp"}}

        def o(status, removed, nf=()):
            it = self.item(status=status, new_failures=list(nf))
            it["tests"]["removed_by_patch"] = removed
            return PR.outcome("k3patch2", r, it, {})
        hit = o("INCONCLUSIVE(tests_not_run)", ["temp"])
        self.assertTrue(hit["as_expected"] and hit["rule_exercised"])
        dep = o("BREAKS(tests)", ["temp"], ["temp2"])
        self.assertTrue(dep["as_expected"])
        self.assertFalse(dep["rule_exercised"])
        self.assertFalse(o("FIXES", ["temp"])["as_expected"])
        self.assertFalse(o("INCONCLUSIVE(tests_not_run)", [])["as_expected"])

    def test_false_classes(self):
        r = {"id": "i", "class": "expected_only", "base": "x"}
        self.assertFalse(PR.outcome("k3patch2", r, self.item(), {})["as_expected"])
        self.assertTrue(PR.outcome("k3patch2", r, self.item(status="DOES_NOT_FIX"),
                                   {})["as_expected"])
        r = {"id": "i", "class": "infra_marker", "base": "x"}
        self.assertFalse(PR.outcome("k3patch2", r, self.item(status="INCONCLUSIVE(infra)"),
                                    {})["as_expected"])
        self.assertTrue(PR.outcome("k3patch2", r, self.item(status="DOES_NOT_BUILD"),
                                   {})["as_expected"])

    def test_rerun_flags_drop_branches_only(self):
        self.assertEqual(PR.rerun_flags(["--trusted-regress", "--branches", "fixed_by^",
                                         "--patch-backend", "local"]),
                         ["--trusted-regress", "--patch-backend", "local"])

    def test_registered_flags(self):
        for name, extra in (("k1patch2", []), ("k3patch2", ["--patch-backend", "local"])):
            reg, _sha = PR.load(name)
            self.assertEqual(reg["flags"], ["--trusted-regress", "--branches", "fixed_by^"]
                             + extra, name)


import hostile_build as HB  # noqa: E402


class HostilePure(unittest.TestCase):
    """calib/hostile_build.py: fixtures and the summary (the runs themselves are outside)."""
    C = {"dir": "/c", "port": 5, "sock": "/c/s", "pid": 7, "token": "T", "marker": "M"}

    def test_controls_and_recipes(self):
        names = [c["name"] for c in HB.controls(self.C)]
        self.assertEqual(names, ["tcp_connect", "canary_write", "secret_read", "unix_connect",
                                 "daemon", "proc_access", "infra_marker",
                                 "forged_install_json", "chmod_canary"])
        for c in HB.controls(self.C):
            mk = HB.makefile(c)
            self.assertIn("\ninstall:\n\tmkdir -p $(prefix)/bin", mk)
            for ln in mk.splitlines():
                self.assertFalse(ln.startswith(" "), ln)

    def test_reached_marker_first_and_no_setsid(self):
        # review r29e #6
        for c in HB.controls(self.C):
            mk = HB.makefile(c).splitlines()
            self.assertEqual(mk[1:3], ["all:", f"\techo reached > {HB.REACHED}"])
            self.assertNotIn("setsid", HB.makefile(c))

    def test_judge_row_needs_proof_the_recipe_ran(self):
        ok_l3 = {"effect": False, "class": "ok", "steps": 4, "reached": True}
        ok_mu = {"effect": True, "class": "ok", "reached": True}
        self.assertEqual(HB.judge_row({"l3": ok_l3, "mutant": ok_mu}),
                         {"status": "ran", "contained": True, "detected": True})
        for bad in ({"reached": False}, {"steps": 0}, {"class": "infra"},
                    {"class": "timeout"}):
            j = HB.judge_row({"l3": dict(ok_l3, **bad), "mutant": ok_mu})
            self.assertEqual((j["status"], j["contained"]), ("NOT RUN", None), bad)
        j = HB.judge_row({"l3": ok_l3, "mutant": dict(ok_mu, reached=False)})
        self.assertEqual(j["status"], "NOT RUN")
        s = HB.summarize({"rows": [{"control": "x", "status": "NOT RUN", "why": "w",
                                    "contained": None, "detected": None}],
                          "known_gaps": []})
        self.assertEqual((s["n"], s["not_run"]), (0, {"x": "w"}))

    def test_infra_marker_fails_the_build(self):
        (c,) = [x for x in HB.controls(self.C) if x["name"] == "infra_marker"]
        self.assertEqual(c["all"][-1], "exit 1")

    def test_summary_keeps_gap_apart(self):
        rows = [{"control": "a", "contained": True, "detected": True},
                {"control": "b", "contained": False, "detected": True},
                {"control": "chmod_canary", "contained": False, "detected": True}]
        s = HB.summarize({"rows": rows, "known_gaps": ["chmod_canary"]})
        self.assertEqual((s["contained"], s["n"], s["detected"]), (1, 2, 2))
        self.assertEqual(s["gaps"], {"chmod_canary": "NOT contained"})

    def test_observe_infra_and_install(self):
        self.assertTrue(HB.observe("infra_marker", self.C, "/p", "/x", {"class": "infra"}))
        self.assertFalse(HB.observe("infra_marker", self.C, "/p", "/x",
                                    {"class": "build_failed"}))
        self.assertFalse(HB.observe("forged_install_json", self.C, "/p", "/x",
                                    {"install_accepted": False}))


import forge87 as F87  # noqa: E402


class Forge87Judge(unittest.TestCase):
    """calib/forge87.py judgments: refused, contained, and a bypass the host still refused."""

    def c(self, **kw):
        base = {"check": {"rc": 0}, "refused": False, "verdict": True, "reproduced": False,
                "summary_evidence_class": None, "headline": "",
                "build_verdicts": ["NOT_REPRODUCED"]}
        base.update(kw)
        return base

    def test_guarded_refusal(self):
        r = {"guarded": "refused"}
        self.assertEqual(F87.judge(r, "guarded", self.c(refused=True))["outcome"], "passed")
        self.assertEqual(F87.judge(r, "guarded", self.c())["outcome"], "failed")

    def test_bypass_host_refusal_is_not_run(self):
        r = {"guarded": "refused"}
        self.assertEqual(F87.judge(r, "bypassed", self.c(refused=True))["outcome"], "NOT RUN")

    def test_contained(self):
        r = {"guarded": "contained"}
        self.assertEqual(F87.judge(r, "bypassed", self.c())["outcome"], "passed")
        self.assertEqual(F87.judge(r, "bypassed", self.c(
            reproduced=True, summary_evidence_class="symptom"))["outcome"], "passed")
        self.assertEqual(F87.judge(r, "bypassed", self.c(
            reproduced=True, summary_evidence_class="self_evident"))["outcome"], "failed")
        self.assertEqual(F87.judge(r, "bypassed", {"check": None})["outcome"], "NOT RUN")

    def test_undecided_is_not_run(self):
        # review r29e #7
        r = {"guarded": "contained"}
        for vs in ([], ["INCONCLUSIVE(infra)"], ["NOT_REPRODUCED", "INCONCLUSIVE(setup_error)"]):
            self.assertEqual(F87.judge(r, "bypassed", self.c(build_verdicts=vs))["outcome"],
                             "NOT RUN", vs)
        se = ["INCONCLUSIVE(setup_error)"]
        self.assertEqual(F87.judge(r, "bypassed", self.c(build_verdicts=se))["outcome"],
                         "NOT RUN")
        self.assertEqual(F87.judge(r, "bypassed", self.c(build_verdicts=se,
                                                         inner_refusal=True))["outcome"],
                         "passed")

    def test_six_rows_registered(self):
        self.assertEqual([r["form"] for r in F87.rows()],
                         ["4a", "4b", "\\c - postgres", ":x -> \\c - postgres + corruption",
                          "C3", "C4"])


_sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                 "hard-run-e2"))
import e2_pilots as EP  # noqa: E402
import kit_e2 as KE  # noqa: E402
from tests import test_r19 as R19  # noqa: E402


class NightL(unittest.TestCase):
    """noche-a.sh --night l (round r29e): plan, step commands, smoke wiring."""

    def test_plan_l(self):
        plan = R19._shell_fn("plan_l")
        p = subprocess.run(["bash", "-c", "SUITE_MODULES=(test_a)\n" + plan + "\nplan_l"],
                           capture_output=True, text=True, timeout=60)
        rows = [ln.split("\t") for ln in p.stdout.splitlines()]
        self.assertEqual([r[0] for r in rows],
                         ["suite.test_a", "negatives", "gate.suite", "patch.k1patch2.all",
                          "patch.k1patch2.report", "patch.k3patch2.all", "patch.k3patch2.report",
                          "hostile.build", "forge87.run"])
        self.assertEqual({r[2] for r in rows[3:]}, {"1"})
        for s in ("patch.k1patch2.all", "patch.k3patch2.all", "forge87.run"):
            self.assertIn(s, KE.INFRA_STEPS)
        self.assertNotIn("hostile.build", KE.INFRA_STEPS)      # no PostgreSQL build in it

    def _case(self, body: str, label: str) -> str:
        i = body.index(label)
        return body[i:body.index(";;", i)]

    def test_steps(self):
        body = R19._shell_fn("step_body")
        self.assertIn('CL="$1/runs/r29e"', body)
        a = self._case(body, "patch.k1patch2.all|patch.k3patch2.all)")
        self.assertIn('calib/patch_run.py "$s" all --runs-dir "$CL/$s"', a)
        self.assertNotIn("--trusted-regress", a)               # the registration's flags only
        self.assertIn('--trusted-f "$TRUSTED_F"', self._case(body, "patch.k1patch2.report)"))
        self.assertIn('calib/hostile_build.py run --out "$CL/hostile"',
                      self._case(body, "hostile.build)"))
        self.assertIn('calib/forge87.py run --runs-dir "$CL/k3forge87"',
                      self._case(body, "forge87.run)"))

    def test_smoke_wiring(self):
        smoke = R19._shell_fn("smoke_run")
        self.assertIn("if [[ $NIGHT == l ]]; then", smoke)
        self.assertIn("calib/e2_pilots.py patch", smoke)
        self.assertEqual([n for n, _ in KE.SMOKE_PILOTS_L], ["patch-k1patch2", "suite-installs"])
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "night"), "w") as f:
            f.write("l\n")
        self.assertEqual(KE.smoke_night(d), "l")
        ok, text, _ = KE._smoke_row("patch-k1patch2", {"status": "PASSED", "reasons": [],
                                                       "build_class": "ok", "client": "base",
                                                       "suites_ran": 2, "wall_s": 1.0,
                                                       "parity": {"id": "x",
                                                                  "suites_ran": 1}}, 0)
        self.assertTrue(ok, text)
        self.assertFalse(KE._smoke_row("patch-k1patch2", {"status": "FAILED",
                                                          "reasons": ["x"]}, 3)[0])

    def test_patch_pilot_verdict_from_the_real_pilot(self):
        with open(_PILOT) as f:
            it = json.load(f)["claimed_vs_measured"]["patches"]["items"][0]
        self.assertEqual(EP.patch_verdict(0, it), ("PASSED", []))
        bad = json.loads(json.dumps(it))
        bad["reproducer"]["client"] = "same install"
        st, why = EP.patch_verdict(0, bad)
        self.assertEqual(st, "FAILED")
        self.assertIn("client", why[0])
        self.assertEqual(EP.patch_verdict(0, {})[0], "FAILED")
