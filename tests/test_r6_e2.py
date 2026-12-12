# SPDX-License-Identifier: PostgreSQL
"""Round r6/e2: the round-6 sync (SYNC-R6-1), WP3 M2 (run_isolation) and WP4 (Profile.BUILD).

SYNC-R6-1 round 6 made 'full' provenance mean "the reproducer IS the harness's extraction".
   E2 registers two claim layouts (v1: calib/k1 and the E1 sets; v2: calib/k1e2, setup =
   the schedule dependencies). The extraction follows notes.claim_layout, and the v2 setup
   files are recomputed by the harness, never taken from the claim.
M2 runner_inner.run_isolation (design-e2 5.2): isolationtester inside the sandbox, the spec on
   stdin only, the output back byte for byte; blocks are cut on the host only (run._parse,
   specparse); classification from exit code, own clock and postmaster only.
WP4 Profile.BUILD gets its toolchain (bins + /usr/libexec/gcc bound back), exec in the ptree,
   an rw-disk watchdog; buildbox overrides the lane trees' home-directory CC and runs under
   compila. Containment of the BUILD profile is BLOCKED_OUTSIDE_JAIL here (test written).

Fixtures: tests/fixtures/r6e2/README. PCG_TEST_PKG_ROOT runs these against another tree."""
import copy
import glob
import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = os.path.abspath(os.environ.get("PCG_TEST_PKG_ROOT",
                                      os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))
HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures", "r6e2")
SPECFIX = os.path.join(HERE, "fixtures", "specparse", "31f89191ff7b", "src", "test",
                       "isolation")
_KEYDIR = tempfile.TemporaryDirectory()


def setUpModule():
    os.environ.setdefault("PCG_VERDICT_KEY", os.path.join(_KEYDIR.name, "verdict.key"))


def _json(path):
    with open(path) as f:
        return json.load(f)


def _rd(path, mode="r"):
    with open(path, mode) as f:
        return f.read()


def _mod(name):
    return importlib.import_module(name)


# ------------------------------------------------------------------ SYNC-R6-1
class ClaimLayouts(unittest.TestCase):
    V2 = os.path.join(ROOT, "calib", "k1e2", "cases", "0417bf52969a.json")
    V1 = os.path.join(ROOT, "calib", "cases", "k1", "0417bf52969a.json")

    def setUp(self):
        self.verdict = _mod("pg_claim_gate.verdict")
        if not os.path.exists(self.V2):
            self.skipTest("NOT RUN: no calib/k1e2 in this tree")
        self.v2 = _json(self.V2)
        cov = self.verdict.provenance_coverage(_json(self.V1))
        if cov["level"] != "full" and any("not readable" in e["why"]
                                          for e in cov["unsourced_elements"]):
            self.skipTest("NOT RUN: the PostgreSQL tree lacks the K1 commit")

    def _notes(self, c, **kw):
        n = json.loads(c["notes"])
        n.update(kw)
        c["notes"] = json.dumps(n, sort_keys=True)
        return c

    def test_every_k1e2_layout_v2_case_is_its_own_extraction(self):
        n = 0
        for p in sorted(glob.glob(os.path.join(ROOT, "calib", "k1e2", "cases", "*.json"))):
            c = _json(p)
            self.assertIsNone(self.verdict.extraction_difference(c), p)
            self.assertEqual(self.verdict.provenance_level(c), "full", p)
            n += 1
        self.assertEqual(n, 128)

    def test_v2_setup_files_come_from_the_harness_not_the_claim(self):
        self.assertEqual(len(self.v2["reproducer"]["setup"]), 2)
        # a forged file list in the notes changes nothing (the harness recomputes it) ...
        c = self._notes(copy.deepcopy(self.v2), setup_files=["src/test/regress/sql/numa.sql"])
        self.assertEqual(self.verdict.provenance_level(c), "full")
        # ... and a claim that drops a schedule dependency, notes and provenance in step, is
        # partial: setup[1] is the extraction's, omitted
        c = copy.deepcopy(self.v2)
        c["reproducer"]["setup"] = c["reproducer"]["setup"][:1]
        c["provenance"] = [e for e in c["provenance"]
                           if not (e.get("part") == "setup" and e.get("index") == 1)]
        c = self._notes(c, setup_files=["src/test/regress/sql/test_setup.sql"])
        cov = self.verdict.provenance_coverage(c)
        self.assertEqual(cov["level"], "partial", cov)
        self.assertEqual(cov["unsourced_elements"][0]["element"], "setup[1]")
        self.assertIn("omitted", cov["unsourced_elements"][0]["why"])

    def test_an_unregistered_layout_has_no_extraction(self):
        # round r18 registered v3 (calib/k1e2v3): the unregistered example is now v9
        c = self._notes(copy.deepcopy(self.v2), claim_layout="v9")
        d = self.verdict.extraction_difference(c)
        self.assertEqual(d["element"], "source")
        self.assertIn("not a registered layout", d["why"])
        self.assertEqual(self.verdict.provenance_level(c), "partial")
        # and a v2 claim declaring v3 is compared with the v3 extraction (no free pass)
        c3 = self._notes(copy.deepcopy(self.v2), claim_layout="v3")
        self.assertIsNotNone(self.verdict.extraction_difference(c3))
        self.assertEqual(self.verdict.provenance_level(c3), "partial")

    def test_layout_is_not_a_free_pass(self):
        # the E1 K1 claim (layout v1, one setup file) declaring v2 is compared with the v2
        # extraction, which has the schedule dependency it lacks
        c = self._notes(_json(self.V1), claim_layout="v2")
        d = self.verdict.extraction_difference(c)
        self.assertEqual(d["element"], "setup[1]")
        self.assertEqual(self.verdict.provenance_level(_json(self.V1)), "full")


# ------------------------------------------------------------------ M2: host side, pure
def _iso_claim(name, mode="regress", **orc):
    rep = {"kind": "isolation", "spec": _rd(os.path.join(SPECFIX, "specs", name + ".spec"))}
    if mode == "regress":
        rep["mode"] = "regress"
    o = {"kind": "output", "match": "correct",
         "compare": "regress" if mode == "regress" else "exact",
         "expected_files": {f: _rd(os.path.join(SPECFIX, "expected", f))
                            for f in os.listdir(os.path.join(SPECFIX, "expected"))
                            if re.fullmatch(re.escape(name) + r"(_\d+)?\.out", f)}}
    o.update(orc)
    return {"schema": "pg_claim_gate/claim/v0", "id": "t", "source": {"kind": "git"},
            "disclosed_ai": "no", "title": "t", "reproducer": rep, "oracle": o,
            "notes": json.dumps({"spec_file": f"src/test/isolation/specs/{name}.spec"})}


class _Inst:
    def __init__(self, prefix):
        self.prefix = prefix
        self.bindir = os.path.join(prefix, "bin")
        self.regress_dir = None
        self.flavor = "cassert"


class IsolationSpec(unittest.TestCase):
    def setUp(self):
        self.run = _mod("pg_claim_gate.run")

    def test_build_spec_accepts_isolation_and_renders_the_nonce(self):
        nonce = "0123456789abcdef"
        inst = _Inst("/nonexistent/inst")
        spec = self.run.build_spec(_iso_claim("simple-write-skew"), inst, nonce,
                                   trusted_regress=True)
        self.assertEqual(spec["kind"], "isolation")
        self.assertEqual((spec["steps"], spec["setup"]), ([], []))
        self.assertIn(f"rwx1__{nonce}", spec["spec"])
        self.assertTrue(spec["isolationtester"].startswith(inst.prefix + os.sep))
        self.assertEqual(spec["iso_test"], "simple-write-skew")
        self.assertTrue(spec["trusted_regress"])

    def test_regress_isolation_still_needs_the_flag(self):
        with self.assertRaises(self.run.SpecError):
            self.run.build_spec(_iso_claim("simple-write-skew"), _Inst("/x"), "n0")

    def test_error_and_differential_oracles_are_refused_for_isolation(self):
        for kind in ("error_present", "error_absent", "differential", "cross_version"):
            c = _iso_claim("simple-write-skew", mode="default", kind=kind, sqlstate="40001")
            with self.assertRaises(self.run.SpecError) as cm:
                self.run.build_spec(c, _Inst("/x"), "n0")
            self.assertIn("isolation", str(cm.exception))

    def test_default_mode_spec_check_applies(self):
        c = _iso_claim("simple-write-skew", mode="default")
        c["reproducer"]["spec"] = c["reproducer"]["spec"].replace(
            "COMMIT;", "SELECT injection_points_attach('x', 'error'); COMMIT;", 1)
        with self.assertRaises(self.run.SpecError):
            self.run.build_spec(c, _Inst("/x"), "n0")


class RunnerIsolation(unittest.TestCase):
    """runner_inner.Runner.run_isolation with the process replaced (no cluster)."""

    def setUp(self):
        self.ri = _mod("pg_claim_gate.runner_inner")
        if not hasattr(self.ri.Runner, "run_isolation"):
            self.fail("runner_inner has no run_isolation (WP3 M2 absent)")
        self.tmp = tempfile.mkdtemp(prefix="pcg-r6e2-")
        self.prefix = os.path.join(self.tmp, "inst")
        iso = os.path.join(self.prefix, "lib", "postgresql", "pgxs", "src", "test", "isolation")
        os.makedirs(iso)
        os.makedirs(os.path.join(self.prefix, "bin"))
        self.iso = os.path.join(iso, "isolationtester")
        with open(self.iso, "w") as f:
            f.write("not run\n")
        self.raw = _rd(os.path.join(FIX, "iso", "simple-write-skew-regress", "steps.out"), "rb")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def runner(self, mode="regress", **kw):
        spec = {"nonce": "abc", "bindir": os.path.join(self.prefix, "bin"), "mode": mode,
                "kind": "isolation", "spec": "SPEC TEXT", "isolationtester": self.iso,
                "timeout_s": 10, "iso_test": "simple-write-skew", "trusted_regress": True}
        spec.update(kw)
        rd = os.path.join(self.tmp, "run")
        os.makedirs(rd, exist_ok=True)
        r = self.ri.Runner(spec, rd)
        r.res["server_version"] = "20devel"
        # round 16c: log_sentinel is part of the log machinery stubbed here (hardening 21.2)
        for name in ("settle_log", "note_pm_exit", "session_facts", "log_sentinel"):
            setattr(r, name, lambda *a, **k: None)
        r.log_size = r.csv_size = lambda: 0
        r.log_intact = lambda: True
        r.pm_alive = lambda: True
        return r

    def test_timeout_env_matches_specparse(self):
        sp = _mod("pg_claim_gate.specparse")
        for major in range(14, 21):
            for t in (1, 7, 60, 61.5, 600):
                self.assertEqual(self.ri.iso_timeout_env(major, t), sp.timeout_env(major, t))
        with self.assertRaises(ValueError):
            self.ri.iso_timeout_env(13, 60)

    def test_spec_on_stdin_never_argv_and_env_per_major(self):
        seen = {}

        class FakeP:
            returncode = 0

            def __init__(self, argv, **kw):
                seen.update(argv=argv, **kw)

            def communicate(self, data=None, timeout=None):
                seen.update(stdin=data, timeout=timeout)
                return b"", None
        r = self.runner()
        with mock.patch.object(self.ri.subprocess, "Popen", FakeP):
            r.run_isolation()
        self.assertEqual(seen["argv"], [self.iso, "dbname=isolation_regression"])
        self.assertEqual(seen["stdin"], b"SPEC TEXT")
        self.assertNotIn("SPEC", " ".join(seen["argv"]))
        self.assertEqual(seen["stderr"], self.ri.subprocess.STDOUT)
        self.assertIsNotNone(seen["preexec_fn"])
        env = seen["env"]
        self.assertEqual(env["PG_TEST_TIMEOUT_DEFAULT"], "5")
        self.assertNotIn("PGISOLATIONTIMEOUT", env)
        self.assertEqual(env["PGAPPNAME"], "isolation/simple-write-skew")
        self.assertEqual(env["PGUSER"], "postgres")
        self.assertNotIn("PGDATABASE", env)
        self.assertEqual(seen["timeout"], 2 * 10 + self.ri.ISO_DEADLINE_SLACK_S)
        self.assertIn(self.iso, self.ri.iso_allowlist(r.bindir, "cassert", self.iso))
        self.assertNotIn(self.iso, r.exec_allowed)           # the server never gets it
        r = self.runner(mode="default", trusted_regress=False)
        r.res["server_version"] = "15.8"
        with mock.patch.object(self.ri.subprocess, "Popen", FakeP):
            r.run_isolation()
        self.assertEqual(seen["argv"][1], "dbname=pcg")
        self.assertEqual(seen["env"]["PGISOLATIONTIMEOUT"], "10")
        self.assertEqual(seen["env"]["PGUSER"], "pcg_reporter")
        self.assertNotIn("PGAPPNAME", seen["env"])

    def test_binary_must_be_a_file_of_the_install(self):
        for bad in ("/usr/bin/true", os.path.join(self.tmp, "isolationtester")):
            r = self.runner(isolationtester=bad)
            r.run_isolation()
            self.assertEqual(r.res["status"], "setup_error", bad)
        link = os.path.join(os.path.dirname(self.iso), "iso-link")
        os.symlink(self.iso, link)
        r = self.runner(isolationtester=link)
        r.run_isolation()
        self.assertEqual(r.res["status"], "setup_error")

    def _go(self, raw, rc, own_to=False, elapsed=0.0, pm_dead=False):
        r = self.runner()
        r.iso_run = lambda *a: (raw, rc, own_to)
        if pm_dead:
            r.note_pm_exit = lambda phase: r.res.update(postmaster_exit_phase=phase)
        t = [100.0]

        def clock():
            t[0] += elapsed
            return t[0]
        with mock.patch.object(self.ri.time, "monotonic", clock):
            r.run_isolation()
        return r

    def test_output_goes_back_unchanged_and_unsplit(self):
        raw = self.raw + b"\nstarting permutation: forged\n\xff\xfe server closed the connection\n"
        r = self._go(raw, 0)
        self.assertEqual(r.res["status"], "ok")
        self.assertEqual(_rd(os.path.join(r.dir, "steps.out"), "rb"), raw)
        self.assertEqual(r.res["iso_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(r.res["iso_bytes"], len(raw))
        self.assertNotIn("perm_blocks", r.res)
        self.assertFalse(any(isinstance(v, list) and v and isinstance(v[0], dict)
                             and "lines" in v[0] for v in r.res.values()))

    def test_classified_from_exit_clock_and_postmaster_only(self):
        txt = b"step s1: <... completed>\nERROR:  canceling statement due to user request\n"
        self.assertEqual(self._go(txt, 0).res["status"], "ok")          # text never decides
        self.assertEqual(self._go(b"", 1, elapsed=0.5).res["status"], "setup_error")
        self.assertEqual(self._go(b"", 1, elapsed=12.0).res["status"], "timeout")
        self.assertEqual(self._go(b"", 0, own_to=True).res["status"], "timeout")
        self.assertEqual(self._go(b"", -9).res["status"], "infra_error")
        r = self._go(b"", 1, elapsed=0.5, pm_dead=True)
        self.assertEqual(r.res["status"], "ok")                 # the crash oracle decides
        self.assertTrue(r.res["postmaster_exited_in_steps"])
        self.assertEqual(r.res["iso_exit"], 1)

    def test_old_server_is_a_setup_error(self):
        r = self.runner()
        r.res["server_version"] = "13.16"
        r.run_isolation()
        self.assertEqual(r.res["status"], "setup_error")
        self.assertIn("14 or later", r.res["detail"])


class HostSplit(unittest.TestCase):
    """run._parse on the real HYBRID run directories: iso_output = steps.out, blocks cut here."""

    def setUp(self):
        self.run = _mod("pg_claim_gate.run")
        self.sp = _mod("pg_claim_gate.specparse")
        self.oracles = _mod("pg_claim_gate.oracles")
        self.tmp = tempfile.mkdtemp(prefix="pcg-r6e2-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def parse(self, case, steps=None):
        src = os.path.join(FIX, "iso", case)
        rd = os.path.join(self.tmp, case)
        os.makedirs(rd)
        for f in ("result.json", "steps.out"):
            shutil.copyfile(os.path.join(src, f), os.path.join(rd, f))
        if steps is not None:
            with open(os.path.join(rd, "steps.out"), "wb") as f:
                f.write(steps)
        claim = _json(os.path.join(src, "claim.json"))
        raw = _rd(os.path.join(src, "steps.out"), "rb")
        nonce = re.search(rb"__([0-9a-f]{16})", raw).group(1).decode()
        spec = {"nonce": nonce, "mode": claim["reproducer"].get("mode", "default"),
                "kind": "isolation", "flavor": "cassert", "trusted_regress": True}
        sb = types.SimpleNamespace(status="ok", notes=[],
                                   output=f"@@pcg-result {os.path.join(rd, 'result.json')}\n")
        iso = self.sp.parse(claim["reproducer"]["spec"])
        r = self.run._parse(sb, rd, spec, iso_spec=iso)
        # round 16c (hardening-e1.md 21.3): these captured claims carry no provenance, so
        # --trusted-regress alone would hold them; they are judged as a calibration runner's
        # recorded --calib-unsourced-ok runs them
        r.calib_unsourced_ok = True
        return claim, raw, r

    def test_iso_output_is_steps_out_and_blocks_are_cut_on_the_host(self):
        # blocks = the preamble (index -1) plus one per permutation run
        for case, nblocks in (("simple-write-skew-regress", 6),
                              ("simple-write-skew-default", 6), ("nowait-4-regress", 1)):
            claim, raw, r = self.parse(case)
            self.assertEqual(r.kind, "isolation")
            self.assertEqual(r.iso_output.encode(), raw)
            self.assertEqual(r.iso_exit, 0)
            self.assertEqual(len([b for b in r.perm_blocks if b.index >= 0]), nblocks, case)
            state, fname = self.sp.judge_blocks(r.perm_blocks,
                                                claim["oracle"]["expected_files"],
                                                spec=self.sp.parse(claim["reproducer"]["spec"]))
            self.assertEqual(state, "match", case)
            o = self.oracles.evaluate(claim, r)
            self.assertIs(o.fired, False, (case, o.detail))
            self.assertIn(fname, o.detail)

    def test_a_tampered_steps_out_is_refused(self):
        _c, raw, _r = self.parse("simple-write-skew-regress")
        with self.assertRaises(self.run.UnsafeArtifact):
            self.parse("nowait-4-regress", steps=raw)

    def test_isolation_oracle_fires_on_a_different_block_only(self):
        claim, raw, r = self.parse("simple-write-skew-regress")
        c = copy.deepcopy(claim)
        f = sorted(c["oracle"]["expected_files"])[0]
        c["oracle"]["expected_files"] = {f: c["oracle"]["expected_files"][f].replace(
            "UPDATE test SET t = 'apple' WHERE t = 'pear';\n", "UPDATE test SET t = 'apple' "
            "WHERE t = 'pear';\nERROR:  invented\n", 1)}
        o = self.oracles.evaluate(c, r)
        self.assertIs(o.fired, True, o.detail)
        c = copy.deepcopy(claim)
        c["reproducer"]["judge_permutations"] = [0]
        self.assertIs(self.oracles.evaluate(c, r).fired, False)
        cut = copy.deepcopy(r)
        cut.perm_blocks = [b for b in r.perm_blocks if b.index < 3]
        self.assertIsNone(self.oracles.evaluate(claim, cut).fired)          # not_run

    def test_crash_needs_isolationtester_exit_1(self):
        claim = _iso_claim("simple-write-skew", kind="crash")
        r = types.SimpleNamespace(kind="isolation", iso_exit=0, evidence={}, status="ok",
                                  steps=[], superuser=False, trusted_regress=True)
        with mock.patch.object(self.oracles, "crash_origin", lambda r: (True, "", "pm exit")):
            self.assertIs(self.oracles._crash(claim, r, "self_evident").fired, False)
            r.iso_exit = 1
            self.assertIs(self.oracles._crash(claim, r, "self_evident").fired, True)


# ------------------------------------------------------------------ WP4: Profile.BUILD
class BuildProfilePure(unittest.TestCase):
    def setUp(self):
        self.sb = _mod("pg_claim_gate.sandbox")
        self.bb = _mod("pg_claim_gate.buildbox")

    def test_build_profile_carries_its_toolchain(self):
        B = self.sb.Profile.BUILD
        self.assertFalse(B.noexec_work)
        for name in ("make", "cc", "gcc", "as", "ld", "perl", "flex", "bison", "sed", "sh"):
            self.assertIn(name, B.bins)
        self.assertIn("/usr/libexec/gcc", B.bin_trees)
        self.assertEqual(self.sb.Profile.RUN.bins, ())
        self.assertIsNone(self.sb.Profile.RUN.limits.rw_disk_bytes)
        self.assertGreater(B.limits.rw_disk_bytes, 0)

    def test_bin_plan_binds_the_gcc_tree_back(self):
        if not glob.glob("/usr/libexec/gcc/*/*/cc1"):
            self.skipTest("NOT RUN: no gcc cc1 under /usr/libexec/gcc on this host")
        bins = self.sb.resolve_bins([*self.sb.DEFAULT_BINS, *self.sb.Profile.BUILD.bins])
        plan = self.sb.bin_plan(bins, None, self.sb.resolve_trees(
            self.sb.Profile.BUILD.bin_trees))
        self.assertEqual(plan["trees"], ["/usr/libexec/gcc"])
        kept = {os.path.basename(p) for p in [*plan["files"], *plan["links"]]}
        for name in ("make", "gcc", "cc", "as", "ld", "ld.bfd", "perl"):
            self.assertIn(name, kept)
        with self.assertRaises(ValueError):
            self.sb.bin_plan(bins, None, ["/usr"])               # would rebind /usr/bin
        spec = {"workdir": "/w", "ro": [], "rw": [], "unix": [], "limits": {}, "env": {},
                "bins": bins, "bin_dirs": self.sb.BIN_DIRS, "bin_trees": plan["trees"],
                "noexec": False}
        if hasattr(self.sb, "_podman_cmd"):
            cmd = self.sb._podman_cmd(spec, limits=self.sb.Limits(), image="img")
            self.assertIn("/usr/libexec/gcc:/usr/libexec/gcc:ro", cmd)

    def _base(self, tmp):
        unt = os.path.join(tmp, "inst-untrusted")
        os.makedirs(unt)
        b = types.SimpleNamespace(flags=["--enable-cassert"], sha="a" * 40,
                                  install_digest="d" * 64, prefix=os.path.join(tmp, "inst", "k"))
        return b, os.path.join(unt, "pkey.tmp")

    def test_every_make_step_overrides_the_home_cc(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"PCG_HOME": tmp}):
            b, pre = self._base(tmp)
            s = self.bb.build_spec(b, "/p/tree", pre, b.flags, scratch="/p/s",
                                   contrib=("amcheck",))
            makes = [st for st in s["steps"] if st[0] == "make"]
            self.assertTrue(makes)
            for st in makes:
                self.assertIn("CC=cc", st)
            self.assertEqual(s["cc"], "cc")
            self.assertIn("make", s["bins"])
            with self.assertRaises(ValueError):
                self.bb.build_spec(b, "/p/tree", pre, b.flags, scratch="/p/s",
                                   cc="/home/x/ccache cc")

    def test_compila_argv_is_the_launcher_pattern(self):
        argv = self.bb.compila_argv(ROOT, "/abs/SPEC.json")
        # round 14: -B with -I (-I ignores PYTHONDONTWRITEBYTECODE; NEW-R13-3)
        self.assertEqual(argv[:8], ["compila", "-n", "pcg-patch", "--", "python3", "-I", "-B",
                                    "-c"])
        self.assertEqual(argv[-2:], [ROOT, "/abs/SPEC.json"])
        self.assertIn("sys.path.insert(0, sys.argv.pop(1))", argv[8])
        self.assertIn("from pg_claim_gate.buildbox import main", argv[8])
        with self.assertRaises(ValueError):
            self.bb.compila_argv(ROOT, "SPEC.json")
        # the -c program, run on a stub tree, reaches buildbox.main with argv [SPEC]
        with tempfile.TemporaryDirectory() as t:
            os.makedirs(os.path.join(t, "pg_claim_gate"))
            open(os.path.join(t, "pg_claim_gate", "__init__.py"), "w").close()
            with open(os.path.join(t, "pg_claim_gate", "buildbox.py"), "w") as f:
                f.write("import sys\ndef main(argv=None):\n"
                        "    print('ARGV', sys.argv[1:])\n    return 7\n")
            p = subprocess.run(argv[4:8] + [argv[8], t, "/abs/SPEC.json"],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 7, p.stderr)
            self.assertIn("ARGV ['/abs/SPEC.json']", p.stdout)

    def test_main_runs_each_step_in_the_build_profile(self):
        seen = []

        def fake_run(step, **kw):
            seen.append((step, kw))
            return types.SimpleNamespace(status="ok", returncode=0, notes=[], mountns=True)
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"PCG_HOME": tmp}), \
                mock.patch.object(self.sb, "run", fake_run):
            b, pre = self._base(tmp)
            s = self.bb.build_spec(b, os.path.join(tmp, "pt"), pre, b.flags,
                                   scratch=os.path.join(tmp, "sc"))
            sp = os.path.join(tmp, "spec.json")
            with open(sp, "w") as f:
                json.dump(s, f)
            with mock.patch("sys.stdout"):
                self.assertEqual(self.bb.main([sp]), 0)
        self.assertEqual(len(seen), len(s["steps"]))
        for step, kw in seen:
            self.assertIs(kw["profile"], self.sb.Profile.BUILD)
            self.assertEqual(kw["rw"], [s["ptree"], s["prefix"]])

    def test_overlay_plan_refuses_what_it_cannot_write_safely(self):
        def rec(st, path, mode="100644"):
            return f":100644 {mode} {'0' * 40} {'1' * 40} {st}".encode() + b"\0" + path + b"\0"
        ok = rec("M", b"src/a.c") + rec("A", b"src/b.sh", "100755") + rec("D", b"doc/x", "000000")
        self.assertEqual(self.bb.overlay_plan(ok), [("M", "src/a.c", "100644"),
                                                    ("A", "src/b.sh", "100755"),
                                                    ("D", "doc/x", "")])
        for bad in (rec("A", b"src/l", "120000"), rec("A", b"../x"), rec("A", b".git/hooks/x"),
                    rec("T", b"src/a.c"), rec("A", b"sub", "160000")):
            with self.assertRaises(ValueError, msg=bad):
                self.bb.overlay_plan(bad)


class BuildOverlayGit(unittest.TestCase):
    """buildbox.overlay on real origin objects (read-only origin; objects through pstate)."""

    F = "31f89191ff7b22b6c69ae5f3c6ab48c5d8bb0f2b"

    def test_overlay_of_a_real_commit_gives_its_files(self):
        builds = _mod("pg_claim_gate.builds")
        bb = _mod("pg_claim_gate.buildbox")
        patches = _mod("pg_claim_gate.patches")
        origin = builds._origin()
        try:
            parent = builds._git("rev-parse", "--verify", f"{self.F}^")
        except Exception:                               # noqa: BLE001
            self.skipTest("NOT RUN: the PostgreSQL tree lacks the commit")
        pstate = os.environ.get("PCG_PSTATE") or tempfile.mkdtemp(prefix="pcg-pstate-")
        tree_f = patches.tree_of(self.F)
        with tempfile.TemporaryDirectory() as pt:
            raw = subprocess.run(["git", "-C", origin, "diff-tree", "-r", "-z", "--no-renames",
                                  "--raw", parent, self.F], capture_output=True, check=True,
                                 timeout=60).stdout
            plan = bb.overlay_plan(raw)
            self.assertTrue(plan)
            for st, rel, _m in plan:                  # the snapshot side: F^'s files
                if st != "A":
                    os.makedirs(os.path.join(pt, os.path.dirname(rel)), exist_ok=True)
                    with open(os.path.join(pt, rel), "wb") as f:
                        f.write(subprocess.run(["git", "-C", origin, "show", f"{parent}:{rel}"],
                                               capture_output=True, check=True).stdout)
            got = bb.overlay(pt, parent, tree_f, pstate=pstate, origin=origin)
            self.assertEqual(got, plan)
            for st, rel, _m in plan:
                p = os.path.join(pt, rel)
                if st == "D":
                    self.assertFalse(os.path.lexists(p))
                else:
                    want = subprocess.run(["git", "-C", origin, "show", f"{self.F}:{rel}"],
                                          capture_output=True, check=True).stdout
                    self.assertEqual(_rd(p, "rb"), want, rel)
            # a symlink planted in the tree is never followed
            st, rel, _m = next(x for x in plan if x[0] != "D")
            os.unlink(os.path.join(pt, rel))
            outside = os.path.join(pt, "..", "outside-" + os.path.basename(pt))
            os.symlink(outside, os.path.join(pt, rel))
            bb.overlay(pt, parent, tree_f, pstate=pstate, origin=origin,
                       plan=[(st, rel, _m)])
            self.assertFalse(os.path.islink(os.path.join(pt, rel)))
            self.assertFalse(os.path.lexists(outside))


class BuildLayer(unittest.TestCase):
    """The Landlock layer of Profile.BUILD on its own (runs in the jail): exec in the ptree,
    the toolchain under /usr, nothing under the home directory; the mount layer and the whole
    sandbox are BLOCKED_OUTSIDE_JAIL here (BuildProfileContainment)."""

    def setUp(self):
        self.sb = _mod("pg_claim_gate.sandbox")
        self.bb = _mod("pg_claim_gate.buildbox")
        if self.sb.landlock_abi() < 9:
            self.skipTest("NOT RUN: Landlock ABI < 9")
        if not shutil.which("cc", path="/usr/bin") or not shutil.which("make", path="/usr/bin"):
            self.skipTest("NOT RUN: no cc/make in /usr/bin")
        self.tmp = tempfile.mkdtemp(prefix="pcg-bl-", dir=os.environ.get("PCG_PATCH_TMP"))
        self.pt = os.path.join(self.tmp, "ptree")
        self.pre = os.path.join(self.tmp, "prefix")
        os.makedirs(self.pt)
        os.makedirs(self.pre)
        with open(os.path.join(self.pt, "hello.c"), "w") as f:
            f.write('#include <stdio.h>\nint main(void){puts("HELLO_BUILT");return 0;}\n')
        # the lane trees' CC (Makefile.global) is a ccache wrapper under the home directory:
        # the one builds.py finds (compila's), when it lives there
        ccache = _mod("pg_claim_gate.builds")._ccache_bin() or ""
        home = os.path.expanduser("~") + os.sep
        self.home_cc = os.path.realpath(ccache).startswith(home) and os.access(ccache, os.X_OK)
        home_cc = f"{ccache} cc"
        with open(os.path.join(self.pt, "Makefile"), "w") as f:
            f.write(f"CC = {home_cc}\nhello: hello.c\n\t$(CC) -o hello hello.c\n"
                    "run: hello\n\t./hello\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _child(self, rw_exec, cmds):
        rfd, wfd = os.pipe()
        pid = os.fork()
        if pid == 0:
            out = []
            try:
                self.sb.apply_landlock([*self.sb.DEFAULT_RO, *self.bb.RO],
                                       [self.pt, self.pre], rw_exec=rw_exec)
                env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": self.pt,
                       "TMPDIR": self.pre}        # buildbox: TMPDIR = the scratch dir
                for c in cmds:
                    try:
                        p = subprocess.run(c, cwd=self.pt, env=env, capture_output=True,
                                           timeout=120)
                        txt = (p.stdout.decode()[-80:] + " " + p.stderr.decode()[-160:])
                        out.append(f"RC={p.returncode} " + " | ".join(txt.split()))
                    except OSError as e:
                        out.append(f"OSERR={e.errno}")
            except BaseException as e:      # noqa: BLE001
                out.append(f"CHILD_ERROR {e!r}")
            os.write(wfd, "\n".join(out).encode()[:16000])
            os._exit(0)
        os.close(wfd)
        os.waitpid(pid, 0)
        res = os.read(rfd, 16384).decode()
        os.close(rfd)
        return res.split("\n")

    def test_build_layer_compiles_and_execs_in_the_ptree(self):
        res = self._child(True, [["make", "CC=cc", "run"]])
        self.assertTrue(res[0].startswith("RC=0"), res)
        self.assertIn("HELLO_BUILT", res[0])

    def test_run_layer_refuses_exec_in_the_ptree(self):
        res = self._child(False, [["make", "CC=cc", "hello"], ["./hello"]])
        self.assertTrue(res[0].startswith("RC=0"), res)          # compiling is not exec
        self.assertEqual(res[1], "OSERR=13", res)

    def test_without_the_cc_override_the_home_wrapper_is_refused(self):
        if not self.home_cc:
            self.skipTest("NOT RUN: no ccache wrapper under the home directory on this host")
        res = self._child(True, [["make", "hello"]])
        self.assertFalse(res[0].startswith("RC=0"), res)
        self.assertFalse(os.path.exists(os.path.join(self.pt, "hello")))

    def test_rw_watchdog_stops_growth_on_host_disk(self):
        d = os.path.join(self.tmp, "grow")
        os.makedirs(d)
        body = ("import os,time\nfor i in range(80):\n"
                f"    open(os.path.join({d!r}, str(i)), 'wb').write(b'x' * (256 << 10))\n"
                "    time.sleep(0.1)\nprint('DONE')\n")
        p = subprocess.Popen([sys.executable, "-c", body], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, start_new_session=True)
        with mock.patch.object(self.sb, "RW_DOG_S", 0.5):
            r = self.sb._supervise(p, self.sb.Limits(wall_s=60, rw_disk_bytes=2 << 20),
                                   backend="local", t0=time.monotonic(), rw_watch=[d])
        self.assertEqual(r.status, "resource", r.notes)
        self.assertTrue(any("rw paths grew" in n for n in r.notes), r.notes)
        self.assertNotIn("DONE", r.output)


class BuildProfileContainment(unittest.TestCase):
    """The whole BUILD sandbox (namespaces, mount layer with the toolchain bound back,
    Landlock, seccomp). BLOCKED_OUTSIDE_JAIL in the agent jail; with PCG_REQUIRE_SANDBOX=1
    (the night kit) a refusing sandbox fails."""

    def setUp(self):
        self.sb = _mod("pg_claim_gate.sandbox")
        self.bb = _mod("pg_claim_gate.buildbox")
        self.tmp = tempfile.mkdtemp(prefix="pcg-bc-", dir=os.environ.get("PCG_PATCH_TMP"))
        self.pt = os.path.join(self.tmp, "ptree")
        self.other = os.path.join(self.tmp, "not-rw")
        os.makedirs(self.pt)
        os.makedirs(self.other)
        with open(os.path.join(self.pt, "hello.c"), "w") as f:
            f.write('#include <stdio.h>\nint main(void){puts("HELLO_BUILT");return 0;}\n')
        work = os.path.join(self.tmp, "work")
        r = self.sb.run(["/bin/sh", "-c", "echo LAYER_OK"], workdir=work,
                        profile=self.sb.Profile.BUILD, limits=self.sb.Limits(wall_s=60))
        if r.status != "ok" or "LAYER_OK" not in r.output:
            why = f"{r.status}: {r.output.strip()[-160:]}"
            if os.environ.get("PCG_REQUIRE_SANDBOX") == "1":
                self.fail(f"the BUILD sandbox refused with PCG_REQUIRE_SANDBOX=1 ({why})")
            self.skipTest(f"BLOCKED_OUTSIDE_JAIL (NOT RUN): the sandbox refused here ({why})")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_build_profile_compiles_execs_and_stays_contained(self):
        script = (f"cd {self.pt} && cc -o hello hello.c && ./hello; "
                  "for p in curl ssh git python3 make gcc; do command -v $p >/dev/null "
                  "&& echo HAVE_$p || echo NO_$p; done; "
                  "ls /usr/libexec | tr '\\n' ' '; echo; "
                  f"(echo x > {self.other}/f) 2>/dev/null && echo WROTE_OUTSIDE || echo NO_WRITE; "
                  "(ls $HOME_REAL/.ssh) >/dev/null 2>&1 && echo READ_HOME || echo NO_HOME")
        r = self.sb.run(["/bin/sh", "-c", script], workdir=os.path.join(self.tmp, "w2"),
                        ro=list(self.bb.RO), rw=[self.pt], profile=self.sb.Profile.BUILD,
                        env={"PATH": "/usr/bin:/bin", "HOME_REAL": os.path.expanduser("~")},
                        limits=self.sb.Limits(wall_s=300, nproc=512, as_bytes=None,
                                              rw_disk_bytes=1 << 30))
        out = r.output
        self.assertEqual(r.status, "ok", out[-2000:])
        self.assertIn("HELLO_BUILT", out)
        for want in ("HAVE_make", "HAVE_gcc", "NO_curl", "NO_ssh", "NO_git", "NO_WRITE",
                     "NO_HOME"):
            self.assertIn(want, out)
        self.assertNotIn("WROTE_OUTSIDE", out)
        self.assertFalse(os.path.exists(os.path.join(self.other, "f")))


if __name__ == "__main__":
    unittest.main()
