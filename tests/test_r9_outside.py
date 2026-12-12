# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round 9: the first run of the suite outside the agent jail (stamp 20261106T172218Z, host
NoNewPrivs=0, Landlock ABI 10, kernel 7.2.13) and its root cause.

Every layer test that forked a child and called sandbox.apply_kernel_layers / apply_landlock
or runner_inner.exec_lockdown without no_new_privs got EPERM from landlock_restrict_self: the
kernel needs no_new_privs (or CAP_SYS_ADMIN in the user namespace) and only the sandbox's PID 1
set it, before calling the layers. In the jail no_new_privs was already 1 (inherited), so the
hidden ordering contract never showed. The layers now set and check it themselves.

* OutsideRecords: the outside unit records and logs, copied byte for byte into
  tests/fixtures/r9/outside-20261106T172218Z (see the README there).
* LayersOwnNoNewPrivs: the order inside the helpers, with a recording libc stand-in (the
  syscall numbers and prctl options are the real ones; nothing is applied to this process).
* LockdownSaysWhy: a refused exec_lockdown names its step and a runner failure detail is never
  empty (it was 'initdb failed: ' outside).
* RealKernel: the real layers in a forked child. FromNoNewPrivsZero proves the round-9 fix only
  where this process has no_new_privs 0 (outside); elsewhere it is NOT RUN, never passed.
"""
from __future__ import annotations

import ctypes
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.environ.get("PCG_TEST_PKG_ROOT", os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import runner_inner, sandbox  # noqa: E402

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "r9",
                   "outside-20261106T172218Z")
PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
TRUE = os.path.realpath(shutil.which("true", path="/usr/bin:/bin") or "/usr/bin/true")
OTHER = os.path.realpath(shutil.which("id", path="/usr/bin:/bin") or "/usr/bin/id")

# group A: the layer helpers called with no_new_privs 0 (13, with the two test_sandbox ones)
GROUP_A = {
    "tests.test_r3_sandbox.HostSocketLayer.test_socket_outside_hidden_dirs_refused",
    "tests.test_r3_sandbox.NativeCodeLayers.test_memfd_and_execveat_refused",
    "tests.test_r3_sandbox.NativeCodeLayers.test_memfd_refused_under_exec_lockdown_too",
    "tests.test_r3_sandbox.NativeCodeLayers.test_planted_program_in_workdir_cannot_exec",
    "tests.test_r3_sandbox.SealedMemfdThroughLoader.test_layers",
    "tests.test_r3_sandbox.SealedMemfdThroughLoader.test_under_exec_lockdown",
    "tests.test_r4_integ.HostProcessLayer.test_host_process_not_reachable_by_pid_or_uid",
    "tests.test_r4_integ.KeyringLayer.test_inherited_session_key_unreadable",
    "tests.test_r4_integ.PostgresUnderNewFilter.test_initdb_postgres_psql_under_layers",
    "tests.test_r4_integ.SocketProtocolLayer.test_mptcp_and_other_inet_protocols_refused",
    "tests.test_r8_preflight.D1ExecGuardLayers.test_live_probe",
    "tests.test_sandbox.HostContainment.test_landlock_layer_refuses_unix_and_udp",
    "tests.test_sandbox.HostContainment.test_seccomp_refuses_vsock_and_io_uring",
}
# the same cause through runner_inner.exec_lockdown alone: a silent exit 96, empty detail
X13 = "tests.test_r3_runner.Layer.test_x13_initdb_runs_in_its_own_domain"
# group B: test bodies that assumed host programs the real sandbox hides
GROUP_B = {"tests.test_r3_sandbox.FullSandbox.test_ldso_residue_runs_inside_containment",
           "tests.test_r3_sandbox.FullSandbox.test_memfd_exec_refused_in_sandbox"}
# group C: the whole-file hash comparison of the K1 selection (guard digest drift)
GROUP_C = {"tests.test_k1_build.WrittenArtifacts.test_selection_is_reproducible"}
# open (not fixed in round 9): status 'ok' after a transient ENOSPC, see fix-r9.md
OPEN = {"tests.test_sandbox.NegativeControls.test_disk_fill_is_stopped"}


def _records() -> dict:
    out = {}
    for f in sorted(glob.glob(os.path.join(FIX, "tests", "suite.*.json"))):
        with open(f) as fh:
            for r in json.load(fh)["tests"]:
                out[r["id"]] = r
    return out


class OutsideRecords(unittest.TestCase):
    def test_failures_are_exactly_the_classified_ones(self):
        recs = _records()
        bad = {i for i, r in recs.items() if r["outcome"] not in ("pass", "skip", "xfail")}
        self.assertEqual(bad, GROUP_A | {X13} | GROUP_B | GROUP_C | OPEN)

    def test_group_a_is_landlock_restrict_self_eperm(self):
        recs = _records()
        for i in sorted(GROUP_A):
            self.assertIn("CHILD_ERROR PermissionError(1, 'landlock_restrict_self')",
                          recs[i]["detail"], i)

    def test_x13_detail_was_empty(self):
        d = _records()[X13]["detail"].rstrip()
        self.assertTrue(d.endswith("initdb failed:"), d[-200:])

    def test_host_had_nnp_0_and_the_sandbox_target_nnp_1(self):
        with open(os.path.join(FIX, "preflight.tsv")) as f:
            pf = f.read()
        self.assertIn("INFO\tno_new_privs\tNoNewPrivs=0", pf)
        with open(os.path.join(FIX, "pf", "exec_guard.json")) as f:
            eg = json.load(f)
        self.assertEqual(eg["status"], "PASS")
        self.assertEqual(eg["probe"]["nonewprivs"], "1")
        self.assertEqual(eg["probe"]["seccomp"], "2")

    def test_full_sandbox_bodies_met_the_emptied_program_dirs(self):
        recs = _records()
        res = recs["tests.test_r3_sandbox.FullSandbox.test_ldso_residue_runs_inside_containment"]
        self.assertIn("ls: command not found", res["detail"])
        mem = recs["tests.test_r3_sandbox.FullSandbox.test_memfd_exec_refused_in_sandbox"]
        self.assertIn("FileNotFoundError: [Errno 2] No such file or directory", mem["detail"])
        self.assertIn("/usr/bin/true", mem["detail"])
        with open(os.path.join(FIX, "pf", "exec_guard.json")) as f:
            notes = json.load(f)["result"]["notes"]
        bound = [n for n in notes if n.startswith("program dirs emptied")]
        self.assertEqual(len(bound), 1)
        self.assertNotIn("/usr/bin/ls", bound[0])
        self.assertNotIn("/usr/bin/true", bound[0])

    def test_sandboxed_end_to_end_modules_passed_outside(self):
        # the production path (sandbox.run: PID 1 sets no_new_privs, then the layers) was fine
        for m in ("test_runner", "test_verify", "test_lockdown", "test_oracles"):
            with open(os.path.join(FIX, "tests", f"suite.{m}.json")) as f:
                recs = json.load(f)["tests"]
            self.assertTrue(recs, m)
            self.assertEqual([r["id"] for r in recs if r["outcome"] not in ("pass", "skip")],
                             [], m)


# ------------------------------------------------------------------ recording libc stand-in
class FakeLibc:
    """Records prctl/syscall calls. Landlock syscalls succeed with a real throwaway fd; nothing
    is applied. `nnp_set_rc` / `nnp_get` choose what PR_SET/GET_NO_NEW_PRIVS answer."""

    def __init__(self, nnp_set_rc=0, nnp_get=1, abi=10):
        self.calls, self.nnp_set_rc, self.nnp_get, self.abi = [], nnp_set_rc, nnp_get, abi
        self.fds = []

    def prctl(self, opt, *a):
        self.calls.append(("prctl", int(opt)))
        if opt == 38:
            return self.nnp_set_rc
        if opt == 39:
            return self.nnp_get
        return 0

    def syscall(self, nr, *a):
        nr = int(nr)
        self.calls.append(("syscall", nr))
        if nr == 444:
            flags = a[2].value if isinstance(a[2], ctypes.c_uint32) else int(a[2])
            if flags == 1:
                return self.abi
            fd = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
            self.fds.append(fd)
            return fd
        return 0

    def index(self, call) -> int:
        return self.calls.index(call) if call in self.calls else -1


def _patched(fake):
    return mock.patch.object(ctypes, "CDLL", lambda *a, **k: fake)


def _in_fork(fn) -> tuple[int, str]:
    """Run fn() in a forked child with fd 2 on a pipe; (exit code, stderr). fn returning means
    exit 0."""
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(rfd)
            os.dup2(wfd, 2)
            fn()
        except BaseException as e:  # noqa: BLE001
            os.write(2, f"CHILD_ERROR {e!r}\n".encode())
            os._exit(99)
        os._exit(0)
    os.close(wfd)
    chunks = []
    while True:
        b = os.read(rfd, 65536)
        if not b:
            break
        chunks.append(b)
    os.close(rfd)
    _p, st = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(st), b"".join(chunks).decode(errors="replace")


class LayersOwnNoNewPrivs(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="pcg-r9-", dir="/dev/shm")
        self.w = os.path.join(self.d, "w")
        os.makedirs(os.path.join(self.w, "sock"))
        self.addCleanup(shutil.rmtree, self.d, True)

    def _landlock(self, fake):
        with _patched(fake):
            return sandbox.apply_landlock(sandbox.DEFAULT_RO, [self.w],
                                          [os.path.join(self.w, "sock")])

    def test_apply_landlock_sets_nnp_before_restrict_self(self):
        fake = FakeLibc()
        self.assertEqual(self._landlock(fake), 10)
        s, g, r = (fake.index(("prctl", 38)), fake.index(("prctl", 39)),
                   fake.index(("syscall", 446)))
        self.assertTrue(0 <= s < g < r, fake.calls)

    def test_apply_landlock_refuses_when_nnp_cannot_be_set(self):
        fake = FakeLibc(nnp_set_rc=-1)
        with self.assertRaises(OSError) as cm:
            self._landlock(fake)
        self.assertIn("NO_NEW_PRIVS", str(cm.exception))
        self.assertEqual(fake.index(("syscall", 446)), -1, fake.calls)   # never restricted

    def test_apply_landlock_refuses_when_nnp_does_not_stick(self):
        fake = FakeLibc(nnp_get=0)
        with self.assertRaises(OSError):
            self._landlock(fake)
        self.assertEqual(fake.index(("syscall", 446)), -1, fake.calls)

    def test_apply_seccomp_sets_nnp_before_the_filter(self):
        fake = FakeLibc()
        with _patched(fake):
            sandbox.apply_seccomp()
        s, g, f = (fake.index(("prctl", 38)), fake.index(("prctl", 39)),
                   fake.index(("prctl", 22)))                      # PR_SET_SECCOMP
        self.assertTrue(0 <= s < g < f, fake.calls)

    def test_kernel_layers_need_no_caller_contract(self):
        # apply_kernel_layers: no_new_privs before Landlock's restrict_self, not only before
        # seccomp (the round-8 order: Landlock first, and only seccomp set it)
        fake = FakeLibc()
        with _patched(fake):
            sandbox.apply_kernel_layers(sandbox.DEFAULT_RO, [self.w],
                                        [os.path.join(self.w, "sock")])
        self.assertLess(fake.index(("prctl", 38)), fake.index(("syscall", 446)), fake.calls)

    def test_exec_lockdown_sets_nnp_before_restrict_self(self):
        fake = FakeLibc()
        order = os.path.join(self.d, "order.json")

        def body():
            with _patched(fake):
                runner_inner.exec_lockdown([TRUE], [self.w])
            with open(order, "w") as f:
                json.dump(fake.calls, f)
        rc, err = _in_fork(body)
        self.assertEqual(rc, 0, err)
        with open(order) as f:
            calls = [tuple(c) for c in json.load(f)]
        self.assertLess(calls.index(("prctl", 38)), calls.index(("syscall", 446)), calls)
        self.assertLess(calls.index(("prctl", 39)), calls.index(("syscall", 444)), calls)


class LockdownSaysWhy(unittest.TestCase):
    def test_refused_nnp_names_its_step_and_exits_96(self):
        def body():
            with _patched(FakeLibc(nnp_set_rc=-1)):
                runner_inner.exec_lockdown([TRUE])
        rc, err = _in_fork(body)
        self.assertEqual(rc, runner_inner.LOCKDOWN_REFUSED_RC, err)
        self.assertIn("pcg exec_lockdown refused: prctl(PR_SET_NO_NEW_PRIVS)", err)

    def test_missing_rule_path_is_a_named_refusal_not_an_exception(self):
        def body():
            with _patched(FakeLibc()):
                runner_inner.exec_lockdown([TRUE], ["/nonexistent/pcg-r9"])
        rc, err = _in_fork(body)
        self.assertEqual(rc, 96, err)
        self.assertIn("open /nonexistent/pcg-r9 errno 2", err)

    def test_child_failure_is_never_empty(self):
        for rc, out in ((96, ""), (96, "x"), (1, ""), (1, "boom")):
            d = runner_inner.child_failure("initdb", rc, out)
            self.assertIn(f"rc {rc}", d)
            self.assertEqual("exec_lockdown refused" in d, rc == 96, d)
            self.assertTrue(d.endswith(out or "no output"), d)

    def test_real_preexec_refusal_reaches_the_detail(self):
        # the round-9 mechanism end to end with a real subprocess: the refusal text travels on
        # the child's stderr into the detail
        p = subprocess.run([TRUE], capture_output=True, text=True,
                           preexec_fn=lambda: runner_inner._lockdown_refuse(
                               "landlock_restrict_self", 1))
        self.assertEqual(p.returncode, 96)
        d = runner_inner.child_failure("initdb", p.returncode, p.stdout + p.stderr)
        self.assertIn("rc 96, exec_lockdown refused", d)
        self.assertIn("landlock_restrict_self errno 1", d)

    @unittest.skipUnless(os.path.exists(os.path.join(PGBIN, "initdb")),
                         f"NOT RUN: no PostgreSQL install at {PGBIN}")
    def test_runner_initdb_detail_names_the_refusal(self):
        from tests.test_r3_runner import make_runner
        r = make_runner(self, bindir=PGBIN)

        def refuse(*_a, **_k):
            runner_inner._lockdown_refuse("landlock_restrict_self", 1)
        with mock.patch.object(runner_inner, "exec_lockdown", refuse):
            self.assertFalse(r.initdb())
        self.assertEqual(r.res["status"], "infra_error")
        self.assertIn("initdb failed (rc 96, exec_lockdown refused", r.res["detail"])
        self.assertIn("landlock_restrict_self errno 1", r.res["detail"])


# ------------------------------------------------------------------ the real kernel
def _nnp() -> int:
    with open("/proc/self/status") as f:
        for ln in f:
            if ln.startswith("NoNewPrivs:"):
                return int(ln.split()[1])
    raise RuntimeError("no NoNewPrivs line")


def _layers_child(d: str) -> tuple[int, str]:
    w = os.path.join(d, "w")
    os.makedirs(os.path.join(w, "sock"), exist_ok=True)
    outside = os.path.join(d, "outside.txt")
    with open(outside, "w") as f:
        f.write("x")

    def body():
        before = _nnp()
        sandbox.apply_kernel_layers(sandbox.DEFAULT_RO, [w], [os.path.join(w, "sock")])
        try:
            open(outside).read()
            seen = "READ"
        except PermissionError:
            seen = "EACCES"
        os.write(2, f"BEFORE {before} AFTER {_nnp()} OUTSIDE {seen}\n".encode())
    return _in_fork(body)


class RealKernel(unittest.TestCase):
    def setUp(self):
        if sandbox.landlock_abi() < 9:
            self.skipTest("NOT RUN: Landlock ABI < 9 (the sandbox refuses there)")
        self.d = tempfile.mkdtemp(prefix="pcg-r9k-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_layers_in_a_forked_child_end_with_nnp_1_and_landlock_on(self):
        rc, out = _layers_child(self.d)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("CHILD_ERROR", out)
        self.assertRegex(out, r"BEFORE [01] AFTER 1 OUTSIDE EACCES")


class FromNoNewPrivsZero(unittest.TestCase):
    """The round-9 fix itself: only where this process has no_new_privs 0 (outside the jail,
    a normal terminal). Before round 9 both tests failed there with EPERM / exit 96."""

    def setUp(self):
        if sandbox.landlock_abi() < 9:
            self.skipTest("NOT RUN: Landlock ABI < 9 (the sandbox refuses there)")
        if _nnp() != 0:
            self.skipTest("NOT RUN: no_new_privs is already 1 in this process (agent jail or a "
                          "service); the no_new_privs 0 path cannot be exercised here")
        self.d = tempfile.mkdtemp(prefix="pcg-r9z-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_kernel_layers_from_nnp_0(self):
        rc, out = _layers_child(self.d)
        self.assertEqual(rc, 0, out)
        self.assertIn("BEFORE 0 AFTER 1 OUTSIDE EACCES", out)

    def test_exec_lockdown_from_nnp_0(self):
        allowed = [TRUE, runner_inner.ldso()]
        p = subprocess.run([TRUE], capture_output=True, text=True,
                           preexec_fn=lambda: runner_inner.exec_lockdown(allowed, [self.d]))
        self.assertEqual(p.returncode, 0, p.stderr)
        with self.assertRaises(PermissionError):         # the domain holds: no other program
            subprocess.run([OTHER], capture_output=True,
                           preexec_fn=lambda: runner_inner.exec_lockdown(allowed, [self.d]))
        self.assertEqual(_nnp(), 0)                       # only the children were tightened


if __name__ == "__main__":
    unittest.main()
