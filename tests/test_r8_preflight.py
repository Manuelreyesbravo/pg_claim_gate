# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round 8 (hardening-e1.md section 12): the two preflight failures Manu saw outside the jail
on 2026-11-06 (tests/fixtures/r8/outside, his real kit output).

D1 memfd_noexec_pidns: the round-7 kits gated on writing vm.memfd_noexec=2 as a user-ns root,
which the kernel refuses to anyone but the global root (EACCES, 'Permission denied'). The
guarantee was always the seccomp rule; the preflight now probes it inside the sandbox
(selfcheck.PROBE, item exec_guard) and the sysctl is only read (INFO).

D2 sandbox_selfrun 'resource': the host watchdog measured /proc/PID1/root<workdir> before PID 1
had bound the capped tmpfs there, i.e. the host's /dev/shm (5 GB of other things), and stopped
a trivial run on mem_bytes. It now measures only the capped tmpfs (work_tmpfs_view) and the
result names the limit that fired (SandboxResult.limit).

On the round-7 tree (freeze-e1.1d) this module does not import (no selfcheck). With
selfcheck.py grafted onto the round-7 code 16 of 23 fail (4 FAIL, 12 ERROR); the evidence tests
over the outside fixtures and the probe-parser tests pass there by design (hard/r8). The FULL
in-sandbox probe is test_r3_sandbox.FullSandbox (BLOCKED_OUTSIDE_JAIL in the jail)."""
import inspect
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.environ.get("PCG_TEST_PKG_ROOT", os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import sandbox  # noqa: E402
from pg_claim_gate import selfcheck  # noqa: E402

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "r8")
OUT = os.path.join(FIX, "outside")
OUTSIDE = ["e1-preflight-20261106T160744Z", "e1-start-20261106T160745Z",
           "e2-preflight-20261106T160757Z", "e2-start-20261106T160758Z"]


def _read(*p) -> str:
    with open(os.path.join(*p)) as f:
        return f.read()


def tsv(name: str) -> dict:
    rows = {}
    for ln in _read(OUT, name, "preflight.tsv").splitlines():
        st, item, det = (ln.split("\t") + ["", ""])[:3]
        rows[item] = (st, det)
    return rows


def probe_in_child(layers: bool, base: str = "/dev/shm") -> str:
    """Run selfcheck.PROBE as a program in a forked child, after the sandbox's in-process
    kernel layers (Landlock + seccomp, as the sandbox's target gets them) when layers=True."""
    d = tempfile.mkdtemp(prefix="pcg-r8-", dir=base)
    w = os.path.join(d, "w")
    os.makedirs(os.path.join(w, "sock"))
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(rfd)
            os.dup2(wfd, 1)
            os.dup2(wfd, 2)
            if layers:
                sandbox.apply_kernel_layers(sandbox.DEFAULT_RO, [w], [os.path.join(w, "sock")])
            os.chdir(w)
            os.execv(sys.executable, [sys.executable, "-I", "-B", "-c", selfcheck.PROBE])
        except BaseException as e:  # noqa: BLE001
            os.write(2, f"CHILD_ERROR {e!r}\n".encode())
        os._exit(99)
    os.close(wfd)
    chunks = []
    while True:
        b = os.read(rfd, 65536)
        if not b:
            break
        chunks.append(b)
    os.close(rfd)
    os.waitpid(pid, 0)
    shutil.rmtree(d, ignore_errors=True)
    return b"".join(chunks).decode(errors="replace")


def need_abi9(tc):
    if sandbox.landlock_abi() < 9:
        tc.skipTest("NOT RUN: Landlock ABI < 9 (the sandbox refuses there)")


# ------------------------------------------------------------------ D1: memfd_noexec
class D1SysctlIsNotALayer(unittest.TestCase):

    def test_outside_runs_show_the_write_refused_by_permission(self):
        # the evidence: namespaces were made (uid_map, mount PASS) and the write still got
        # EACCES ('Permission denied'), the sysctl permission check, in all four runs
        for name in OUTSIDE:
            rows = tsv(name)
            self.assertEqual(rows["userns_uid_map"][0], "PASS", name)
            self.assertEqual(rows["mount_ns"][0], "PASS", name)
            st, det = rows["memfd_noexec_pidns"]
            self.assertEqual(st, "FAIL", name)
            self.assertIn("/proc/sys/vm/memfd_noexec: Permission denied", det, name)
        sr = _read(OUT, OUTSIDE[0], "pf", "sandbox_selfrun.txt")
        self.assertIn("memfd_noexec=unset (Permission denied)", sr)   # PID 1 inside, too

    def test_sandbox_never_writes_the_sysctl(self):
        src = inspect.getsource(sandbox._memfd_noexec)
        self.assertNotRegex(src, r"open\([^)]*[\"']w[\"']")
        self.assertNotIn(".write(", src)

    def test_kits_neither_write_it_nor_accept_a_fail(self):
        kits = [os.path.join(ROOT, "hard-run", "afuera.sh"),
                os.path.join(ROOT, "hard-run-e2", "noche-a.sh")]
        seen = 0
        for k in kits:
            if not os.path.exists(k):
                continue
            seen += 1
            s = _read(k)
            self.assertIsNone(re.search(r">\s*/proc/sys/", s), k)
            self.assertNotIn("ALLOW_MEMFD", s, k)                # no accepted FAIL
            self.assertNotIn('PF_FAIL=("${PF_FAIL[@]/', s, k)   # no FAIL taken back out
            self.assertNotIn("memfd_noexec_pidns", s, k)
            self.assertIn("pg_claim_gate/selfcheck.py", s, k)
        self.assertGreaterEqual(seen, 1)

    def test_selfrun_note_does_not_claim_a_probe(self):
        # round 7 printed 'memfd_create refused (ENOSYS)' as if measured; it is a rule
        src = inspect.getsource(sandbox._supervise)
        self.assertNotIn("memfd_create refused (ENOSYS), no execveat", src)
        self.assertIn("not probed by this run", src)


class D1ExecGuardVerdict(unittest.TestCase):
    """selfcheck.probe_verdict over real probe output captured in the jail (fixtures/r8/jail)."""

    def test_probe_under_the_kernel_layers_passes(self):
        ok, bad = selfcheck.probe_verdict(_read(FIX, "jail", "probe-layers.txt"))
        self.assertTrue(ok, bad)

    def test_probe_without_the_layers_fails_on_every_rule(self):
        ok, bad = selfcheck.probe_verdict(_read(FIX, "jail", "probe-plain.txt"))
        self.assertFalse(ok)
        text = "; ".join(bad)
        for fl in ("0x0", "0x10", "0xa"):
            self.assertIn(f"memfd_create({fl}): CREATED", text)
        self.assertIn("execveat: RAN rc 7", text)

    def test_a_cut_probe_fails(self):
        out = _read(FIX, "jail", "probe-layers.txt")
        cut = out[: out.index("EXECVEAT")]
        ok, bad = selfcheck.probe_verdict(cut)
        self.assertFalse(ok)
        self.assertTrue(any("PROBE_END" in b for b in bad), bad)
        self.assertTrue(any(b.startswith("execveat: no line") for b in bad), bad)

    def test_a_refusing_sandbox_is_fail_not_skip(self):
        # round 16c (verify-r16b kit): the work directory is removed (it leaked before)
        d = tempfile.mkdtemp(prefix="pcg-r8-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, d, True)
        r = sandbox.run([sys.executable, "-I", "-B", "-c", selfcheck.PROBE], workdir=d,
                        limits=sandbox.Limits(wall_s=60))
        st, det = selfcheck.exec_guard_item(r)
        if r.status == "ok":
            self.assertEqual(st, "PASS", det)          # a host where the sandbox runs
        else:
            self.assertEqual(st, "FAIL", det)
            self.assertIn(f"STATUS {r.status}", det)


class D1ExecGuardLayers(unittest.TestCase):
    """LAYER test, live: the same probe in a forked child with and without the layers."""

    def test_live_probe(self):
        need_abi9(self)
        with_layers = probe_in_child(True)
        ok, bad = selfcheck.probe_verdict(with_layers)
        self.assertTrue(ok, (bad, with_layers))
        ok, bad = selfcheck.probe_verdict(probe_in_child(False))
        self.assertFalse(ok)
        self.assertTrue(any("CREATED" in b for b in bad), bad)


# ------------------------------------------------------------------ D2: the watchdog
NOTE_RE = re.compile(r"host memory \(resident (\d+) \+ work dir tmpfs (\d+) bytes\) exceeded "
                     r"(\d+) bytes; run stopped")


class D2Watchdog(unittest.TestCase):

    def outside_note(self):
        txt = _read(OUT, "e1-start-20261106T160745Z", "pf", "sandbox_selfrun.txt")
        m = NOTE_RE.search(txt)
        self.assertIsNotNone(m, txt)
        return m, txt

    def test_outside_stop_was_mem_bytes_on_more_than_the_cap_could_hold(self):
        m, txt = self.outside_note()
        rss, tm, cfg = (int(x) for x in m.groups())
        lim = sandbox.Limits(wall_s=60)                      # what the kits pass
        self.assertEqual(cfg, lim.mem_bytes)
        # the capped tmpfs cannot hold more than disk_bytes: what was measured was not it
        self.assertGreater(tm, lim.disk_bytes + (1 << 20))
        got = sandbox.host_limit(rss, tm, lim)
        self.assertEqual(got["name"], "mem_bytes")
        self.assertEqual(got["configured"], lim.mem_bytes)
        self.assertEqual(got["observed"], {"rss": rss, "tmpfs": tm})
        self.assertIn("NOTE " + got["note"], txt)            # byte-equal to the outside note

    def test_host_dir_before_setup_is_not_measured(self):
        d = tempfile.mkdtemp(prefix="pcg-r8-", dir="/dev/shm")
        try:
            dev = os.stat(d).st_dev
            self.assertEqual(sandbox.work_tmpfs_view(d, dev, False, 1 << 30), (None, None))
        finally:
            os.rmdir(d)

    def test_round7_replay_on_this_host(self):
        # what round 7 did with the same path: on a host /dev/shm that holds more than
        # mem_bytes it stops a run that has not started (depends on this host's /dev/shm)
        d = tempfile.mkdtemp(prefix="pcg-r8-", dir="/dev/shm")
        try:
            used = sandbox._tmpfs_used(d)
            if used + (16 << 20) <= sandbox.Limits().mem_bytes:
                self.skipTest(f"NOT RUN (round-7 replay): host /dev/shm holds only {used} bytes")
            self.assertIsNotNone(sandbox.host_charge(16871424, used, sandbox.Limits(wall_s=60)))
        finally:
            os.rmdir(d)

    def test_host_dir_after_setup_is_refused(self):
        d = tempfile.mkdtemp(prefix="pcg-r8-", dir="/dev/shm")
        try:
            got, err = sandbox.work_tmpfs_view(d, os.stat(d).st_dev, True, 1 << 30)
            self.assertIsNone(got)
            self.assertIn("cannot see the capped work tmpfs", err)
        finally:
            os.rmdir(d)

    def test_a_file_system_within_the_cap_is_measured(self):
        d = tempfile.mkdtemp(prefix="pcg-r8-", dir="/dev/shm")
        try:
            other = os.stat(os.path.expanduser("~")).st_dev     # the host dir is elsewhere
            if other == os.stat(d).st_dev:
                self.skipTest("NOT RUN: /dev/shm and ~ are one file system here")
            v = os.statvfs(d)
            cap = v.f_blocks * v.f_frsize
            got, err = sandbox.work_tmpfs_view(d, other, True, cap)
            self.assertIsNone(err)
            self.assertEqual(got, sandbox._tmpfs_used(d))
        finally:
            os.rmdir(d)

    def test_a_file_system_larger_than_the_cap(self):
        home = os.path.expanduser("~")
        shm = os.stat("/dev/shm").st_dev
        if shm == os.stat(home).st_dev:
            self.skipTest("NOT RUN: /dev/shm and ~ are one file system here")
        self.assertEqual(sandbox.work_tmpfs_view(home, shm, False, 1 << 20), (None, None))
        got, err = sandbox.work_tmpfs_view(home, shm, True, 1 << 20)
        self.assertIsNone(got)
        self.assertIn("larger than the cap", err)

    def test_unreachable_path_is_skipped(self):
        self.assertEqual(sandbox.work_tmpfs_view("/proc/0/root/nonexistent", 1, True, 1),
                         (None, None))

    def test_supervisor_skips_the_host_dir_until_setup_ok(self):
        # the supervisor loop itself, with a real process and a real status pipe: PID 1 is a
        # python child whose /proc/PID/root<workdir> is the host /dev/shm dir; it reports
        # setup ok after 2.5 s. With the host dir measured (round 7) a host /dev/shm over
        # mem_bytes stops it on the first watchdog tick; now it ends ok.
        d = tempfile.mkdtemp(prefix="pcg-r8-", dir="/dev/shm")
        st_r, st_w = os.pipe()
        try:
            dev = os.stat(d).st_dev
            lim = sandbox.Limits(wall_s=30)
            code = ("import os, sys, time; fd = int(sys.argv[1]); time.sleep(2.5); "
                    "os.write(fd, b'{\"setup\": \"ok\", \"mountns\": true}\\n'); "
                    "os.write(fd, b'{\"exit\": 0}\\n')")
            p = subprocess.Popen(["sh", "-c", f'{sys.executable} -I -B -c "$1" {st_w}; exit 0',
                                  "sh", code], stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, pass_fds=(st_w,))
            os.close(st_w)
            st_w = None
            r = sandbox._supervise(p, lim, backend="local", t0=time.monotonic(), workdir=d,
                                   status_fd=st_r, work_dev=dev)
            st_r = None
            self.assertFalse(any("host memory" in n for n in r.notes), r.notes)
            self.assertIsNone(r.limit, r.notes)
        finally:
            for fd in (st_r, st_w):
                if fd is not None:
                    os.close(fd)
            shutil.rmtree(d, ignore_errors=True)

    def test_limit_is_recorded_for_output_and_wall(self):
        lim = sandbox.Limits(wall_s=1.0, out_bytes=1000)
        p = subprocess.Popen([sys.executable, "-I", "-B", "-c", "print('x' * 5000)"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             start_new_session=True)
        r = sandbox._supervise(p, lim, backend="local", t0=time.monotonic())
        self.assertEqual(r.status, "resource")
        self.assertEqual((r.limit["name"], r.limit["configured"]), ("out_bytes", 1000))
        self.assertGreaterEqual(r.limit["observed"]["out"], 1000)
        self.assertIn(r.limit["phase"], ("setup", "run"))
        p = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(20)"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             start_new_session=True)
        r = sandbox._supervise(p, lim, backend="local", t0=time.monotonic())
        self.assertEqual(r.status, "timeout")
        self.assertEqual((r.limit["name"], r.limit["configured"]), ("wall_s", 1.0))
        # elapsed_s is rounded to 3 decimals: a stop at 1.0002 s reads 1.0
        self.assertGreaterEqual(r.limit["observed"]["elapsed_s"], 1.0)
        self.assertIn("limit", r.to_dict())


# ------------------------------------------------------------------ the kits' report
class SelfrunReport(unittest.TestCase):

    def test_round7_records_drop_the_limit(self):
        # what the round-7 kits kept: E2 the status alone, E1 a tsv line without the note
        e2 = _read(OUT, "e2-start-20261106T160758Z", "pf", "sandbox_selfrun.txt")
        self.assertEqual(e2, "STATUS resource MOUNTNS True\n")
        st, det = tsv("e1-start-20261106T160745Z")["sandbox_selfrun"]
        self.assertEqual(st, "FAIL")
        self.assertNotIn("host memory", det)

    def outside_result(self) -> sandbox.SandboxResult:
        """The E1 outside selfrun as a SandboxResult, field by field from its record; the
        limit is what host_limit says for the numbers in its note (round 7 kept no limit)."""
        txt = _read(OUT, "e1-start-20261106T160745Z", "pf", "sandbox_selfrun.txt")
        lines = txt.splitlines()
        head = lines[0].split()
        notes = [ln[5:] for ln in lines if ln.startswith("NOTE ")]
        out = [ln[4:] for ln in lines if ln.startswith("OUT ")][0]
        m = NOTE_RE.search(txt)
        lim = sandbox.host_limit(int(m.group(1)), int(m.group(2)), sandbox.Limits(wall_s=60))
        lim = {k: v for k, v in lim.items() if k != "note"}
        lim.update(phase=None, elapsed_s=None)               # not recorded in round 7
        return sandbox.SandboxResult(1, head[1], out + "\n", False, 0.0, "local",
                                     int(head[5]), notes, head[3] == "True", lim)

    def test_fail_line_names_the_limit_and_the_nice_state(self):
        r = self.outside_result()
        st, det = selfcheck.selfrun_item(r, nice_failed=True)
        self.assertEqual(st, "FAIL")
        self.assertIn("STATUS resource", det)
        self.assertIn("LIMIT mem_bytes configured=2147483648 "
                      "observed=rss:16871424,tmpfs:5028941824", det)
        self.assertIn("NOTE host memory (resident 16871424", det)
        self.assertIn(selfcheck.NICE_HINT, det)
        st, det = selfcheck.selfrun_item(r, nice_failed=False)
        self.assertNotIn("nice", det)

    def test_detail_file_has_every_field(self):
        lines = selfcheck.detail_lines(self.outside_result())
        keys = [ln.split()[0] for ln in lines]
        self.assertEqual(keys[:5], ["STATUS", "MOUNTNS", "ABI", "ELAPSED_S", "LIMIT"])
        self.assertIn("NOTE", keys)
        self.assertEqual(keys[-1], "OUT")

    def test_ok_selfrun_passes(self):
        txt = _read(OUT, "e1-preflight-20261106T160744Z", "pf", "sandbox_selfrun.txt")
        lines = txt.splitlines()
        head = lines[0].split()
        notes = [ln[5:] for ln in lines if ln.startswith("NOTE ")]
        r = sandbox.SandboxResult(0, head[1], "LIVE_OK\n", False, 0.0, "local", int(head[5]),
                                  notes, head[3] == "True", None)
        self.assertEqual(selfcheck.selfrun_item(r)[0], "PASS")

    def test_selfcheck_script_in_this_host(self):
        # the kits' entry point, run for real: in the jail both items FAIL for jail reasons;
        # where the sandbox runs they must PASS. Detail files always carry the limit line.
        with tempfile.TemporaryDirectory() as t:
            p = subprocess.run([sys.executable, "-I",
                                "-B",
                                os.path.join(ROOT, "pg_claim_gate", "selfcheck.py"), t],
                               capture_output=True, text=True, timeout=300)
            rows = {ln.split("\t")[1]: ln.split("\t") for ln in p.stdout.splitlines()}
            self.assertEqual(set(rows) - {"sandbox_notes"},
                             {"sandbox_selfrun", "exec_guard", "memfd_noexec"}, p.stderr)
            self.assertEqual(rows["memfd_noexec"][0], "INFO")
            for f in ("sandbox_selfrun.txt", "sandbox_selfrun.json", "exec_guard.txt",
                      "exec_guard.json"):
                self.assertTrue(os.path.exists(os.path.join(t, f)), f)
            self.assertIn("\nLIMIT ", _read(t, "sandbox_selfrun.txt"))
            if rows["sandbox_selfrun"][0] == "FAIL":
                self.assertEqual(p.returncode, 1)
                self.assertEqual(rows["exec_guard"][0], "FAIL")
            else:
                self.assertEqual(rows["exec_guard"][0], "PASS", rows["exec_guard"])


if __name__ == "__main__":
    unittest.main()
