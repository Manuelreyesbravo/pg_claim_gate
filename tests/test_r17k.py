# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r17k (e2-status.md section 30): the K1 oracle negative lost runs with "runner wrote no
result" (night stamps 20261114T104324Z 24/36 not evaluable, 20261116T013600Z 1/36,
20261117T060457Z 10/36). hard/diag-k1 caught one: the sandbox's note "work directory export did
not finish in time; namespace killed", rc -9, wall 61.6 s. Cause (hard/r17k/cause.md): the host
loop of sandbox._supervise slept 20 ms whenever no pipe had data, so PID 1's export crossed the
64 KiB pipe one pipe-full per wake-up (2-9 MB/s), and run.py exported the whole run directory,
the PostgreSQL data directory (~70 MB) included, which the host never reads.

  Poll       the host waits in poll() on its pipes; the export pipe is widened to 1 MiB
  Skip       run.run_claim keeps data/ inside the sandbox (sandbox.run export_skip)
  Grace      EXPORT_GRACE_S (60 s) is unchanged: a backstop, no longer the bound a run meets
  Measured   SandboxResult.export_s; RunResult.sandbox["export_s"]
  Detail     a lost result carries the sandbox's status, rc, export_s, limit and notes, before
             the runner's output (readers cut details at 500 characters)
  Smoke      noche-a.sh smoke step k1-export: real K1 runs in the real sandbox, FAILED on any
             infra_error run or an export over 0.10 x EXPORT_GRACE_S (e2_pilots.py k1-export)

Tests marked "fails before" fail on freeze-e2p. Live tests need the real sandbox (NOT RUN in the
agent jail, run by the night and the smoke test with PCG_REQUIRE_SANDBOX=1)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import types
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
KIT = os.path.join(ROOT, "hard-run-e2", "kit_e2.py")
SH = os.path.join(ROOT, "hard-run-e2", "noche-a.sh")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "calib"))
sys.path.insert(0, os.path.join(ROOT, "calib", "negatives"))

from pg_claim_gate import run, sandbox  # noqa: E402

_spec = importlib.util.spec_from_file_location("kit_e2_r17k", KIT)
KE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(KE)

ROUTINE = ["mountns=true", "landlock_abi=11", "unix sockets: landlock (ABI>=9) + mount layer",
           "seccomp: no keyctl/add_key/request_key; sched/prio/prlimit on self only; no F_SETOWN"]
CUT = ["work directory export did not finish in time; namespace killed",
       "work directory not exported: file cut short"]


def _fake_pid1(code: str, workdir: str | None, wall_s: float = 120.0):
    """Drive sandbox._supervise with a stand-in PID 1 (a Python child that has the status and
    export pipes as fds ST and EX, and this tree's sandbox module as `sandbox`). The pipes keep
    the kernel's default size. Returns (SandboxResult, seconds in _supervise)."""
    st_r, st_w = os.pipe()
    ex_r, ex_w = os.pipe()
    child = (f"import os, sys, time\nsys.path.insert(0, {ROOT!r})\n"
             "from pg_claim_gate import sandbox\n"
             f"ST, EX = {st_w}, {ex_w}\n" + textwrap.dedent(code))
    t0 = time.monotonic()
    p = subprocess.Popen([sys.executable, "-I", "-B", "-c", child], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, pass_fds=(st_w, ex_w), start_new_session=True)
    os.close(st_w)
    os.close(ex_w)
    # backend "podman": the loop, the pipes and the export are the same; the local backend's
    # tmpfs watchdog (which needs the real PID 1's mount namespace) is left out
    r = sandbox._supervise(p, sandbox.Limits(wall_s=wall_s), backend="podman", t0=t0,
                           workdir=workdir, status_fd=st_r, export_fd=ex_r)
    return r, time.monotonic() - t0


SETUP_AND_EXIT = """\
sandbox._say(ST, setup="ok", mountns=True)
sandbox._say(ST, landlock=11, uid=0)
sandbox._say(ST, exit=0, stopped=False, disk_full=False, disk_hwm={})
"""


class ExportStall(unittest.TestCase):
    """The stall, in process: PID 1 blocks on a full pipe the host does not drain at once."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="pcg-r17k-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.src, self.work = os.path.join(self.d, "src"), os.path.join(self.d, "work")
        os.makedirs(os.path.join(self.src, "base"))
        os.makedirs(self.work)
        self.blob = os.urandom(16 << 20)
        for i in range(4):                                    # 64 MiB, the size of a run dir
            with open(os.path.join(self.src, "base", f"f{i}"), "wb") as f:
                f.write(self.blob)
        with open(os.path.join(self.src, "result.json"), "w") as f:
            f.write("{}\n")

    def test_a_full_pipe_is_drained_at_once(self):                               # fails before
        # freeze-e2p: 6.8-30 s for these 64 MiB (hard/r17k/logs/export-stall-before.log); the
        # pipe is the kernel's default 64 KiB here, so this is the poll() change alone
        r, secs = _fake_pid1(SETUP_AND_EXIT + f"sandbox._export(EX, {self.src!r}, cap=1 << 30, "
                                              "fsize=1 << 30)\n", self.work)
        self.assertLess(secs, 4.0, r.notes)
        self.assertEqual(r.status, "ok", (r.output, r.notes))
        self.assertIn("work directory exported (6 entries)", r.notes)
        self.assertIsNotNone(r.export_s)
        self.assertLess(r.export_s, 4.0)
        self.assertTrue(any(n.startswith("work directory export: 671") for n in r.notes),
                        r.notes)
        with open(os.path.join(self.work, "base", "f3"), "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).digest(),
                             hashlib.sha256(self.blob).digest())

    def test_the_grace_is_a_backstop_that_says_so(self):
        self.assertEqual(sandbox.EXPORT_GRACE_S, 60.0)          # unchanged (P7)
        with mock.patch.object(sandbox, "EXPORT_GRACE_S", 1.0):
            r, secs = _fake_pid1(SETUP_AND_EXIT + textwrap.dedent("""\
                sandbox._write_all(EX, b'{"t": "f", "p": "result.json", "n": 10}\\n')
                time.sleep(60)
                """), self.work)
        self.assertLess(secs, 20.0)
        self.assertIn(CUT[0], r.notes)
        self.assertTrue(any(n.startswith("work directory not exported") for n in r.notes))
        self.assertGreaterEqual(r.export_s, 1.0)
        self.assertLess(r.export_s, 20.0)
        self.assertEqual(os.listdir(self.work), [])             # the host copy is left as it was

    def test_closed_pipes_do_not_spin(self):
        u0 = resource.getrusage(resource.RUSAGE_SELF)
        r, secs = _fake_pid1("os.close(ST)\nos.close(EX)\nos.close(1)\nos.close(2)\n"
                             "time.sleep(1.5)\nos._exit(0)\n", None)
        u1 = resource.getrusage(resource.RUSAGE_SELF)
        cpu = (u1.ru_utime + u1.ru_stime) - (u0.ru_utime + u0.ru_stime)
        self.assertGreaterEqual(secs, 1.4)
        self.assertLess(cpu, 0.75, f"{cpu:.2f}s of CPU in {secs:.2f}s")
        self.assertIsNone(r.export_s)                           # no exit record: not measured

    def test_the_export_pipe_is_widened(self):
        a, b = os.pipe()
        try:
            got = sandbox._widen_pipe(b)
        finally:
            os.close(a)
            os.close(b)
        # best effort: over fs.pipe-user-pages-soft the kernel gives an unprivileged user 8 KiB
        # pipes and refuses F_SETPIPE_SZ (EPERM; the agent jail, 2026-11-17); the size is known
        self.assertIsInstance(got, int)
        self.assertGreaterEqual(got, 4096)
        self.assertEqual(sandbox.EXPORT_PIPE_BYTES, 1 << 20)


class ExportSkip(unittest.TestCase):

    def test_only_top_level_names_are_pruned(self):                              # fails before
        with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
            src, dst = os.path.join(d, "src"), os.path.join(d, "dst")
            for rel in ("data/base", "log/data", "data2"):
                os.makedirs(os.path.join(src, rel))
            for rel in ("data/base/1", "data/PG_VERSION", "log/data/x", "log/server.log",
                        "result.json", "data2/y"):
                with open(os.path.join(src, rel), "w") as f:
                    f.write(rel)
            os.makedirs(dst)
            with tempfile.TemporaryFile() as spool:
                end = sandbox._export(spool.fileno(), src, cap=1 << 20, fsize=1 << 20,
                                      skip=("data",))
                spool.seek(0)
                sandbox._extract(spool, dst, cap=1 << 20)
            got = sorted(os.path.relpath(os.path.join(t, n), dst)
                         for t, ds, fs in os.walk(dst) for n in ds + fs)
        self.assertEqual(end["pruned"], ["data"])
        self.assertEqual(got, ["data2", "data2/y", "log", "log/data", "log/data/x",
                               "log/server.log", "result.json"])

    def test_without_skip_everything_travels(self):
        with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
            os.makedirs(os.path.join(d, "data"))
            with open(os.path.join(d, "data", "f"), "w") as f:
                f.write("x")
            with tempfile.TemporaryFile() as spool:
                end = sandbox._export(spool.fileno(), d, cap=1 << 20, fsize=1 << 20)
        self.assertEqual((end["files"], end["pruned"]), (1, []))

    def test_run_refuses_a_name_that_is_not_one_component(self):                 # fails before
        with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
            for bad in ("a/b", "..", ".", "", "x\0"):
                with self.assertRaises(ValueError, msg=repr(bad)):
                    sandbox.run(["/bin/true"], workdir=d, export_skip=(bad,))
            self.assertEqual(os.listdir(d), [])                 # refused before anything ran

    def test_pid1_passes_the_spec_skip_to_the_export(self):                      # fails before
        import inspect
        src = inspect.getsource(sandbox._inner)
        self.assertIn('skip=tuple(spec.get("export_skip") or ())', src)

    def test_run_claim_keeps_the_data_directory_inside(self):                    # fails before
        from tests import test_r3_integ as R3
        kw = R3.captured_sandbox_call(R3.claim(["select 1;"]), "cassert")
        self.assertEqual(kw.get("export_skip"), ("data",))
        self.assertEqual(run.EXPORT_SKIP, ("data",))


class LostResultDetail(unittest.TestCase):

    def _sb(self, **kw):
        return sandbox.SandboxResult(-9, "ok", kw.pop("out"), False, 61.6, "local", 11,
                                     ROUTINE + CUT, True, None, {"pid1_hwm": 76156928},
                                     **kw)

    def test_a_lost_result_carries_the_sandbox_facts_first(self):               # fails before
        with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
            out = "x" * 3000 + f"\n@@pcg-result {d}/result.json\n"
            r = run._parse(self._sb(out=out, export_s=60.02), d, {"mode": "default"})
        self.assertEqual(r.status, "infra_error")
        head = r.detail[:500]
        self.assertTrue(head.startswith("runner wrote no result (sandbox ok, rc -9, "
                                        "export_s 60.02, limit None; notes: "), head)
        for n in CUT:
            self.assertIn(n, head)
        for n in ROUTINE:
            self.assertNotIn(n, r.detail)
        self.assertTrue(r.detail.endswith(f"@@pcg-result {d}/result.json\n"))

    def test_the_limit_is_in_the_facts(self):
        sb = types.SimpleNamespace(status="timeout", returncode=None, export_s=None,
                                   limit={"name": "wall_s", "configured": 120.0}, notes=[])
        self.assertEqual(run.sandbox_facts(sb), 'sandbox timeout, rc None, export_s None, '
                                                'limit {"configured": 120.0, "name": "wall_s"}')

    def test_run_claim_records_export_s(self):                                   # fails before
        from tests import test_r3_integ as R3

        def fake(argv, *, workdir, **kw):
            return sandbox.SandboxResult(0, "ok", "", False, 1.0, "local", 11, list(CUT),
                                         True, None, None, 0.25)
        with mock.patch.object(run.sandbox, "run", fake):
            r = run.run_claim(R3.claim(["select 1;"]),
                              run.LocalInstall("/nonexistent/pcg-inst/bin"))
        self.assertEqual(r.sandbox["export_s"], 0.25)
        self.assertIn("export_s 0.25", r.detail)
        self.assertIn(CUT[0], r.detail)


class LiveExport(unittest.TestCase):
    """The real sandbox (NOT RUN in the agent jail; PCG_REQUIRE_SANDBOX=1 makes a refusal FAIL)."""

    def setUp(self):
        from tests import test_sandbox as TS
        TS.require_layer(self)

    def _go(self, skip):
        work = tempfile.mkdtemp(prefix="pcg-r17k-live-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, work, True)
        with open(os.path.join(work, "body.py"), "w") as f:
            f.write("import os\nos.makedirs('data/base')\nos.makedirs('log')\n"
                    "open('data/base/big', 'wb').write(os.urandom(48 << 20))\n"
                    "open('log/server.log', 'w').write('LOG')\nprint('BODY_OK')\n")
        r = sandbox.run([sys.executable, "-I", "-B", "body.py"], workdir=work,
                        limits=sandbox.Limits(wall_s=60), export_skip=skip)
        return r, work

    def test_the_data_directory_stays_inside_and_the_export_is_fast(self):
        r, work = self._go(("data",))
        self.assertEqual(r.status, "ok", (r.output, r.notes))
        self.assertIn("BODY_OK", r.output)
        self.assertFalse(os.path.exists(os.path.join(work, "data")))
        with open(os.path.join(work, "log", "server.log")) as f:
            self.assertEqual(f.read(), "LOG")
        self.assertLess(r.export_s, 6.0, r.notes)

    def test_48_mib_without_skip_crosses_well_inside_the_bound(self):
        r, work = self._go(())
        self.assertEqual(r.status, "ok", (r.output, r.notes))
        self.assertEqual(os.path.getsize(os.path.join(work, "data", "base", "big")), 48 << 20)
        self.assertLess(r.export_s, 6.0, r.notes)


class K1ExportProbe(unittest.TestCase):

    def setUp(self):
        import e2_pilots
        self.P = e2_pilots

    def _run(self, i, **kw):
        return dict({"case": "c", "label": "fixed_by", "rep": i, "status": "ok",
                     "export_s": 0.2, "detail": ""}, **kw)

    def test_pre_declared_numbers(self):                                         # fails before
        self.assertEqual((self.P.K1_EXPORT_CASES, self.P.K1_EXPORT_MAX_FRACTION), (2, 0.10))

    def test_verdict(self):                                                      # fails before
        v = self.P.k1_export_verdict
        self.assertEqual(v([self._run(0), self._run(1)], 6.0), ("PASSED", []))
        self.assertEqual(v([], 6.0)[0], "FAILED")
        st, why = v([self._run(0, status="infra_error", detail="runner wrote no result (x)")],
                    6.0)
        self.assertEqual(st, "FAILED")
        self.assertIn("infra_error: runner wrote no result", why[0])
        self.assertEqual(v([self._run(0, export_s=6.5)], 6.0)[0], "FAILED")
        self.assertEqual(v([self._run(0, export_s=None)], 6.0)[0], "FAILED")
        self.assertEqual(v([self._run(0)], 6.0, [{"case": "c", "label": "fixed_by^"}])[0],
                         "FAILED")
        self.assertEqual(v([self._run(0, status="timeout")], 6.0)[0], "PASSED")

    def _measure(self, status="ok", export_s=0.3):
        def measure(claim, opts):
            self.assertEqual(opts.reps, 3)
            rr = [types.SimpleNamespace(status=status, wall_s=10.0, detail="d",
                                        sandbox={"export_s": export_s, "notes": CUT + ROUTINE})
                  for _ in range(3)]
            return types.SimpleNamespace(builds=[{"sha": "a", "labels": ["fixed_by"]},
                                                 {"sha": "b", "labels": ["fixed_by^"]}],
                                         runs={"a": rr, "b": rr})
        return measure

    def test_the_probe_runs_the_first_two_registered_cases(self):                # fails before
        import k1_oracle
        with open(k1_oracle.SELECTION) as f:
            first = [c["case"] for c in json.load(f)["cases"][:2]]
        for kw, want_rc, want in (({}, 0, "PASSED"), ({"export_s": 7.0}, 1, "FAILED"),
                                  ({"status": "infra_error"}, 1, "FAILED")):
            with tempfile.TemporaryDirectory() as d, \
                    mock.patch("pg_claim_gate.verify.measure", self._measure(**kw)):
                out = os.path.join(d, "k1-export.json")
                rc = self.P.main(["k1-export", "--out", out])
                with open(out) as f:
                    rec = json.load(f)
            self.assertEqual((rc, rec["status"]), (want_rc, want), rec.get("why"))
            self.assertEqual(rec["cases"], first)
            self.assertEqual(len(rec["runs"]), 12)
            self.assertEqual(rec["bound_s"], 6.0)
            self.assertEqual(rec["runs"][0]["notes"], CUT)

    def test_smoke_check_row(self):                                              # fails before
        good = {"status": "PASSED", "reasons": [], "runs": [{}] * 12, "export_max_s": 0.31,
                "bound_s": 6.0, "wall_s": 280.0}
        ok, text, cause = KE._smoke_row("k1-export", good, 0)
        self.assertTrue(ok)
        self.assertIn("12 K1 runs, slowest export 0.31s (bound 6.0s)", text)
        bad = dict(good, status="FAILED", reasons=["c fixed_by rep 2: infra_error: runner"],
                   why="c fixed_by rep 2: infra_error: runner")
        ok, text, cause = KE._smoke_row("k1-export", bad, 1)
        self.assertFalse(ok)
        self.assertIn("c fixed_by rep 2: infra_error: runner", cause)
        self.assertEqual(KE.SMOKE_PILOTS[0], ("k1-export", "k1-export.json"))

    def test_smoke_dry_run_lists_the_step_after_the_negatives(self):             # fails before
        with tempfile.TemporaryDirectory() as d:
            e = dict(os.environ, PCG_E2_RUNS=os.path.join(d, "runs"),
                     PCG_E2_SMOKE=os.path.join(d, "smoke"), PCG_HOME=os.path.join(d, "home"))
            p = subprocess.run([SH, "smoke", "--dry-run"], capture_output=True, text=True,
                               timeout=120, env=e)
        self.assertEqual(p.returncode, 0, p.stderr)
        out = p.stdout
        self.assertIn("k1-export (timeout 1200s)", out)
        self.assertLess(out.index("negatives (timeout"), out.index("k1-export (timeout"))
        self.assertLess(out.index("k1-export (timeout"), out.index("rebuild-digest (timeout"))
        self.assertRegex(out, r"calib/e2_pilots\.py k1-export --out \S+/pilots/k1-export\.json "
                              r"--cases 2")
        self.assertIn("<= 7200s", out)


class Docs(unittest.TestCase):

    def test_status_and_manu_document_round_r17k(self):                          # fails before
        with open(os.path.join(ROOT, "e2-status.md")) as f:
            st = f.read()
        if not os.path.exists(os.path.join(ROOT, "hard-run-e2", "MANU-e2.md")):
            self.skipTest("NOT RUN: the operator notes are not in the public export")
        with open(os.path.join(ROOT, "hard-run-e2", "MANU-e2.md")) as f:
            manu = f.read()
        self.assertIn("## 30. Round r17k", st)
        self.assertIn("Ronda 17k", manu)
        self.assertIn("freeze-e2q", manu)
        self.assertIn("k1-export", manu)


if __name__ == "__main__":
    unittest.main()
