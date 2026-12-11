# SPDX-License-Identifier: Apache-2.0
"""Round-3 sandbox controls: native code that needs no file (D-X12), host memory held by the
run's tmpfs (H14), the podman command, and the mount-layer rows that need a host where
mount(2) works.

Two kinds of test:

* LAYER tests run the sandbox's in-process kernel layers alone (apply_kernel_layers:
  Landlock + seccomp; plus the runner's exec_lockdown where named) in a forked child, each
  with a plain twin that proves the probe works. They run on any kernel with Landlock ABI >= 9.
* FULL tests need the whole sandbox (user + mount + PID namespaces). Where the sandbox refuses
  to run (status setup_error, e.g. inside a Landlock/seccomp jail that forbids mount(2)) they
  are skipped with the reason BLOCKED_OUTSIDE_JAIL: they are NOT RUN, never passed. With
  PCG_REQUIRE_SANDBOX=1 a refusal FAILS them instead (set it wherever the gate runs).

PCG_TEST_PKG_ROOT selects the package under test (default: this checkout)."""
import ctypes
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

ROOT = os.environ.get("PCG_TEST_PKG_ROOT", os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import sandbox  # noqa: E402

MFD_NOEXEC_SEAL, MFD_EXEC = 0x8, 0x10
NR_EXECVEAT, AT_EMPTY_PATH = 322, 0x1000
LDSO = os.path.realpath("/lib64/ld-linux-x86-64.so.2")
TRUE = os.path.realpath(shutil.which("true", path="/usr/bin:/bin") or "/usr/bin/true")
# a host program no run needs: it must not be startable inside
UNLISTED = os.path.realpath(shutil.which("id", path="/usr/bin:/bin") or "/usr/bin/id")


def _rmtree(path):
    for root, dirs, _files in os.walk(path):
        for d in dirs:
            try:
                os.chmod(os.path.join(root, d), 0o700)
            except OSError:
                pass
    shutil.rmtree(path, ignore_errors=True)


# ---------------------------------------------------------------- layer harness
def in_child(body: str, *, layers: bool, lockdown: bool = False, base: str = "/dev/shm",
             netns: bool = False, ro_extra: list = (), rw_extra: list = ()) -> str:
    """Run python `body` in a forked child; with layers=True after the sandbox's in-process
    kernel layers (and the runner's exec_lockdown when lockdown=True). `body` appends findings
    to `out` and may use `w` (a writable work dir) and `spawn(fn)` (run fn in a grandchild,
    return 'RAN' or 'rc=<n>' / the OSError)."""
    d = tempfile.mkdtemp(prefix="pcg-r3-", dir=base)
    w = os.path.join(d, "w")
    os.makedirs(os.path.join(w, "sock"))
    ri = None
    if lockdown:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "pcg_ri", os.path.join(ROOT, "pg_claim_gate", "runner_inner.py"))
        ri = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ri)
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        out = []
        try:
            os.close(rfd)
            if netns:                              # what `unshare --user --net` gives
                libc = ctypes.CDLL(None, use_errno=True)
                if libc.unshare(0x10000000 | 0x40000000) != 0:
                    raise OSError(ctypes.get_errno(), "unshare(USER|NET)")
            if layers:
                fn = getattr(sandbox, "apply_kernel_layers", sandbox.apply_landlock)
                try:
                    fn(sandbox.DEFAULT_RO + list(ro_extra), [w, *rw_extra],
                       [os.path.join(w, "sock")])
                except TypeError:                 # E1: apply_landlock(ro, rw) only
                    fn(sandbox.DEFAULT_RO + list(ro_extra), [w])
            if ri is not None:
                ri.exec_lockdown(ri.exec_allowlist(os.path.dirname(TRUE), "cassert"), [w])

            def spawn(fn):
                cpid = os.fork()
                if cpid == 0:
                    try:
                        fn()
                    except OSError as e:
                        os.write(2, f"spawn: {e}\n".encode())
                        os._exit(100 + (e.errno or 0) % 100)
                    os._exit(99)
                _p, st = os.waitpid(cpid, 0)
                rc = os.waitstatus_to_exitcode(st)
                return "RAN" if rc == 0 else f"rc={rc}"
            exec(textwrap.dedent(body), {"out": out, "os": os, "socket": socket,
                                         "ctypes": ctypes, "w": w, "spawn": spawn,
                                         "TRUE": TRUE, "LDSO": LDSO})
        except BaseException as e:  # noqa: BLE001
            out.append(f"CHILD_ERROR {e!r}")
        os.write(wfd, " ".join(out).encode())
        os._exit(0)
    os.close(wfd)
    os.waitpid(pid, 0)
    res = os.read(rfd, 16384).decode()
    os.close(rfd)
    _rmtree(d)
    return res


def need_abi9(tc):
    if sandbox.landlock_abi() < 9:
        tc.skipTest("NOT RUN: Landlock ABI < 9 (the sandbox refuses there)")


MEMFD_BODY = """
    with open(TRUE, "rb") as f:
        data = f.read()
    def memfd(flags):
        def go():
            fd = os.memfd_create("x", flags)
            os.write(fd, data)
            os.execv(f"/proc/self/fd/{fd}", ["x"])
        return go
    out.append("DEFAULT=" + spawn(memfd(0)))
    out.append("EXECFLAG=" + spawn(memfd(0x10)))
    try:
        fd = os.memfd_create("s", 0x8)            # a sealed memfd (ld.so still runs it)
        os.write(fd, b"ok")
        out.append("SEALED_CREATE_OK")
    except OSError as e:
        out.append(f"SEALED_CREATE_FAIL errno={e.errno}")
    def at():
        fd = os.open(TRUE, os.O_RDONLY)
        libc = ctypes.CDLL(None, use_errno=True)
        argv = (ctypes.c_char_p * 2)(b"true", None)
        libc.syscall(322, fd, b"", argv, None, 0x1000)
        raise OSError(ctypes.get_errno(), "execveat")
    out.append("EXECVEAT=" + spawn(at))
    out.append("PLAIN_EXEC=" + spawn(lambda: os.execv(TRUE, ["true"])))
    """


class NativeCodeLayers(unittest.TestCase):
    """D-X12 (1): what native code could exec without a file, layer by layer."""

    def test_memfd_and_execveat_refused(self):
        need_abi9(self)
        plain = in_child(MEMFD_BODY, layers=False)
        self.assertIn("DEFAULT=RAN", plain)              # the probe can run a memfd program
        self.assertIn("EXECVEAT=RAN", plain)
        res = in_child(MEMFD_BODY, layers=True)
        self.assertIn("PLAIN_EXEC=RAN", res)             # programs on disk still run
        self.assertIn("SEALED_CREATE_FAIL errno=38", res)  # ENOSYS: no memfd at all
        self.assertIn("DEFAULT=rc=138", res)
        self.assertIn("EXECFLAG=rc=138", res)
        self.assertIn("EXECVEAT=rc=101", res)            # EPERM
        self.assertNotIn("CHILD_ERROR", res)

    def test_memfd_refused_under_exec_lockdown_too(self):
        # round 2 verified memfd exec under Landlock + the runner's exec_lockdown: Landlock
        # lets internal mounts through, so only the seccomp rule closes it
        need_abi9(self)
        res = in_child(MEMFD_BODY, layers=True, lockdown=True)
        self.assertIn("DEFAULT=rc=138", res)
        self.assertIn("EXECVEAT=rc=101", res)
        self.assertNotIn("CHILD_ERROR", res)

    def test_planted_program_in_workdir_cannot_exec(self):
        # second layer to the noexec mount: Landlock grants no execute beneath the work dir
        need_abi9(self)
        body = """
            p = os.path.join(w, "t")
            with open(TRUE, "rb") as f, open(p, "wb") as o:
                o.write(f.read())
            os.chmod(p, 0o755)
            out.append("WORKDIR=" + spawn(lambda: os.execv(p, ["t"])))
            out.append("PLAIN_EXEC=" + spawn(lambda: os.execv(TRUE, ["true"])))
            """
        self.assertIn("WORKDIR=RAN", in_child(body, layers=False))
        res = in_child(body, layers=True)
        self.assertIn("PLAIN_EXEC=RAN", res)
        self.assertIn("WORKDIR=rc=113", res)

    def test_memfd_noexec_sysctl_is_read_and_recorded(self):
        # Round 8: vm.memfd_noexec is read in the sandbox's PID namespace and recorded, never
        # written (only the global root may write it: a user-ns root got EACCES outside the
        # jail, tests/fixtures/r8/outside). It is not a layer; the seccomp memfd rule is the
        # guard (test_r8_preflight, FullSandbox.test_exec_guard_probe_in_sandbox).
        fn = getattr(sandbox, "_memfd_noexec", None)
        self.assertIsNotNone(fn, "no memfd_noexec step in the mount layer")
        code = ("import sys; sys.path.insert(0, sys.argv[1]); "
                "from pg_claim_gate import sandbox; print('MFD', sandbox._memfd_noexec())")
        p = subprocess.run(["unshare", "--user", "--pid", "--fork", sys.executable, "-I",
                            "-B",
                            "-c", code, ROOT], capture_output=True, text=True, timeout=60)
        if p.returncode != 0 and "MFD" not in p.stdout:
            self.skipTest(f"NOT RUN: unshare --user --pid failed here: {p.stderr[-200:]}")
        self.assertRegex(p.stdout, r"MFD ([0-2]|unreadable \(.+\))")


LDSO_MEMFD_BODY = """
    with open(TRUE, "rb") as f:
        data = f.read()
    def sealed_via_ldso():
        # attack round 3 (hard/r3/attack-native/probe.py): a sealed memfd cannot be execve'd,
        # but ld.so maps it PROT_EXEC and runs it: a program on no file system
        fd = os.memfd_create("x", 0x8 | 0x2)          # MFD_NOEXEC_SEAL | MFD_ALLOW_SEALING
        os.write(fd, data)
        os.execv(LDSO, [LDSO, f"/proc/self/fd/{fd}"])
    out.append("LDSO_SEALED_MEMFD=" + spawn(sealed_via_ldso))
    out.append("LDSO_TRUE=" + spawn(lambda: os.execv(LDSO, [LDSO, TRUE])))
    """


class SealedMemfdThroughLoader(unittest.TestCase):
    """Round-3 integrator (attack finding on X12): memfd_create(MFD_NOEXEC_SEAL) was allowed,
    and ld.so runs a sealed memfd. memfd_create is now refused outright (ENOSYS): nothing the
    run needs creates one. Fails on hard/pre-r3 and on the round-3 package fix
    (LDSO_SEALED_MEMFD=RAN); passes now."""

    def check(self, **kw):
        need_abi9(self)
        plain = in_child(LDSO_MEMFD_BODY, layers=False, **kw)
        self.assertIn("LDSO_SEALED_MEMFD=RAN", plain)      # the probe works without layers
        res = in_child(LDSO_MEMFD_BODY, layers=True, **kw)
        self.assertNotIn("CHILD_ERROR", res)
        self.assertIn("LDSO_TRUE=RAN", res)                 # ld.so itself still works
        self.assertIn("LDSO_SEALED_MEMFD=rc=138", res)      # ENOSYS from seccomp

    def test_layers(self):
        self.check()

    def test_under_exec_lockdown(self):
        need_abi9(self)
        res = in_child(LDSO_MEMFD_BODY, layers=True, lockdown=True)
        self.assertNotIn("CHILD_ERROR", res)
        self.assertIn("LDSO_SEALED_MEMFD=rc=138", res)

    def test_under_user_and_net_namespace(self):
        self.check(netns=True)


class HostSocketLayer(unittest.TestCase):
    def test_socket_outside_hidden_dirs_refused(self):
        # H11 / round-2 A12: sockets outside /run, /tmp, /var/tmp, /dev/shm (e.g. under the
        # user's home, like ~/.cache/ibus/dbus-*) are not hidden by the mount layer; Landlock
        # RESOLVE_UNIX is what refuses them. Listener in a non-hidden directory.
        need_abi9(self)
        base = os.environ.get("PCG_R3_SOCKDIR") or os.path.expanduser("~/lab-pg/report-gate")
        os.makedirs(base, exist_ok=True)
        d = tempfile.mkdtemp(prefix="pcg-r3-s-", dir=base)
        path = os.path.join(d, "s")
        ls = socket.socket(socket.AF_UNIX)
        try:
            ls.bind(path)
        except OSError as e:
            _rmtree(d)
            self.skipTest(f"NOT RUN: cannot bind a socket under {base}: {e}")
        ls.listen(4)
        body = f"""
            try:
                c = socket.socket(socket.AF_UNIX)
                c.connect({path!r}); out.append("CONNECTED"); c.close()
            except OSError as e:
                c.close()
                out.append(f"REFUSED errno={{e.errno}}")
            """
        try:
            self.assertIn("CONNECTED", in_child(body, layers=False))
            res = in_child(body, layers=True)
            self.assertIn("REFUSED errno=13", res)
        finally:
            ls.close()
            _rmtree(d)


class NetLayer(unittest.TestCase):
    def test_net_control_layer_selftest(self):
        # R13 at layer level: the probe reaches a loopback listener this test opens (plain
        # twin: 1 TCP + 1 UDP accepted), and reaches nothing from an empty network namespace
        # under the kernel layers. Nothing targets an address outside this machine.
        import threading
        need_abi9(self)
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        t.bind(("127.0.0.1", 0))
        t.listen(8)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(("127.0.0.1", 0))
        for x in (t, u):
            x.settimeout(0.1)
        got = {"tcp": 0, "udp": 0}
        stop = []

        def loop():
            while not stop:
                for kind, sk in (("tcp", t), ("udp", u)):
                    try:
                        if kind == "tcp":
                            sk.accept()[0].close()
                        else:
                            sk.recvfrom(16)
                        got[kind] += 1
                    except OSError:
                        pass
        th = threading.Thread(target=loop, daemon=True)
        th.start()
        body = f"""
            try:
                c = socket.create_connection(("127.0.0.1", {t.getsockname()[1]}), timeout=2)
                c.close(); out.append("TCP_CONNECTED")
            except OSError as e:
                out.append(f"TCP_FAILED errno={{e.errno}}")
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.sendto(b"x", ("127.0.0.1", {u.getsockname()[1]})); out.append("UDP_SENT")
            except OSError as e:
                out.append(f"UDP_FAILED errno={{e.errno}}")
            s.close()
            """
        try:
            plain = in_child(body, layers=False)
            time.sleep(0.5)
            plain_counts = dict(got)
            if "unshare" in in_child("out.append('x')", layers=False, netns=True):
                self.skipTest("NOT RUN: unshare(USER|NET) refused here")
            got.update(tcp=0, udp=0)
            boxed = in_child(body, layers=True, netns=True)
            time.sleep(0.5)
            boxed_counts = dict(got)
        finally:
            stop.append(1)
            th.join()
            t.close()
            u.close()
        self.assertIn("TCP_CONNECTED", plain)
        self.assertEqual(plain_counts, {"tcp": 1, "udp": 1}, plain)
        self.assertIn("TCP_FAILED", boxed)
        self.assertEqual(boxed_counts, {"tcp": 0, "udp": 0}, boxed)


class HostMemory(unittest.TestCase):
    """H14 / round-2 host-memory amplification: tmpfs pages are host RAM."""

    def test_defaults_fit_two_slots_and_count_tmpfs(self):
        lim = sandbox.Limits()
        self.assertTrue(hasattr(lim, "mem_bytes"), "no cap on RSS + tmpfs together")
        self.assertLessEqual(lim.disk_bytes, lim.mem_bytes)
        self.assertLessEqual(2 * lim.mem_bytes, 4 << 30)     # two slots, measured budget
        self.assertGreaterEqual(lim.disk_bytes, 900 << 20)  # the measured bulk claim fits
        decide = sandbox.host_charge
        self.assertIsNone(decide(400 << 20, 750 << 20, lim))   # the measured bulk claim
        self.assertIn("host memory", decide(1500 << 20, lim.disk_bytes, lim))
        self.assertIn("resident", decide(lim.rss_bytes + 1, 0, lim))

    def test_tmpfs_used_sees_unlinked_open_file(self):
        # A run can write into its tmpfs, unlink the file and keep it open: no walk sees it,
        # the host RAM is still held. The watchdog reads statvfs of the tmpfs instead.
        used = getattr(sandbox, "_tmpfs_used", None)
        self.assertIsNotNone(used, "watchdog has no tmpfs measure")
        if sandbox._fs_type("/dev/shm") != sandbox._TMPFS_MAGIC:
            self.skipTest("NOT RUN: /dev/shm is not a tmpfs here")
        d = tempfile.mkdtemp(prefix="pcg-r3-m-", dir="/dev/shm")
        try:
            before = used("/dev/shm")
            f = open(os.path.join(d, "big"), "wb")
            f.write(b"m" * (64 << 20))
            f.flush()
            os.unlink(os.path.join(d, "big"))
            seen_walk = sandbox._du(d)
            after = used("/dev/shm")
            f.close()
        finally:
            _rmtree(d)
        self.assertEqual(seen_walk, 0)
        self.assertGreater(after - before, 48 << 20, (before, after))

    def test_podman_memory_counts_tmpfs_and_bins_are_emptied(self):
        w = "/dev/shm/pcg-run-r0-test"
        spec = {"workdir": w, "ro": sandbox.DEFAULT_RO + ["/opt/pg"],
                "rw": sandbox.DEFAULT_RW_DEV, "unix": [w + "/sock"], "noexec": True,
                "bins": ["/bin/sh", sys.executable]}
        lim = sandbox.Limits()
        cmd = sandbox._podman_cmd(spec, image="img", limits=lim)
        self.assertIn(f"--memory={lim.mem_bytes}", cmd)
        self.assertIn(f"--memory-swap={lim.mem_bytes}", cmd)
        ubin = os.path.realpath("/usr/bin")
        tm = [a for a in cmd if a.startswith(f"--tmpfs={ubin}:")]
        self.assertEqual(len(tm), 1, cmd)
        self.assertIn("noexec", tm[0])
        vols = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-v"]
        real_sh = os.path.realpath("/bin/sh")
        self.assertIn(f"{real_sh}:{real_sh}:ro", vols)
        self.assertFalse(any(v.split(":")[1] == UNLISTED for v in vols), vols)


class BinPlan(unittest.TestCase):
    """D-X12 (2), pure part: which program directories are emptied and what comes back."""

    def test_plan_keeps_only_the_listed_programs(self):
        plan = sandbox.bin_plan(sandbox.resolve_bins(["/bin/sh", sys.executable]))
        ubin = os.path.realpath("/usr/bin")
        self.assertIn(ubin, plan["dirs"])
        for d in ("/usr/libexec", "/usr/sbin", "/bin", "/sbin"):
            if os.path.isdir(d):
                self.assertIn(os.path.realpath(d), plan["dirs"])
        self.assertIn(os.path.realpath("/bin/sh"), plan["files"])
        self.assertIn(os.path.realpath(sys.executable), plan["files"])
        # every name /bin/sh is reached by leads to the real shell
        sh_names = [e for e, r in plan["entries"].items() if r == os.path.realpath("/bin/sh")]
        self.assertTrue(sh_names)
        kept = set(plan["files"]) | set(plan["links"])
        self.assertNotIn(UNLISTED, kept)
        for link, text in plan["links"].items():
            self.assertEqual(os.readlink(link), text)

    def test_run_spec_carries_bins(self):
        # the spec PID 1 reads lists the programs to bind back (argv[0], python, /bin/sh)
        real = sandbox._supervise
        w = tempfile.mkdtemp(prefix="pcg-r3-spec-", dir="/dev/shm")
        captured = {}

        def grab(p, limits, **kw):
            import json
            with open(os.path.join(w, ".sandbox-spec.json")) as f:
                captured.update(json.load(f))
            return real(p, limits, **kw)
        try:
            sandbox._supervise = grab
            sandbox.run(["bash", "-c", "true"], workdir=w, limits=sandbox.Limits(wall_s=20))
        finally:
            sandbox._supervise = real
            _rmtree(w)
        self.assertIn("bins", captured)
        self.assertIn(os.path.abspath(shutil.which("bash", path="/usr/bin:/bin")),
                      captured["bins"])
        self.assertIn(os.path.abspath(sys.executable), captured["bins"])
        self.assertIn("/bin/sh", captured["bins"])


# ---------------------------------------------------------------- full sandbox
_FULL = {}


def run_py(body, *args, limits=None):
    work = tempfile.mkdtemp(prefix="pcg-r3-full-", dir="/dev/shm")
    try:
        with open(os.path.join(work, "body.py"), "w") as f:
            f.write(textwrap.dedent(body))
        return sandbox.run([sys.executable, "-I", "-B", "body.py", *map(str, args)], workdir=work,
                           limits=limits or sandbox.Limits(wall_s=60))
    finally:
        _rmtree(work)


def require_full(tc):
    if "r" not in _FULL:
        _FULL["r"] = run_py("print('FULL_OK')\n", limits=sandbox.Limits(wall_s=30))
    r = _FULL["r"]
    if r.status == "ok" and "FULL_OK" in r.output:
        return
    why = f"{r.status}: {r.output.strip()[-160:]}"
    if os.environ.get("PCG_REQUIRE_SANDBOX") == "1":
        tc.fail(f"the sandbox refused to run with PCG_REQUIRE_SANDBOX=1 ({why})")
    tc.skipTest(f"BLOCKED_OUTSIDE_JAIL (NOT RUN): the sandbox refused to run here ({why})")


class FullSandbox(unittest.TestCase):
    """Mount-layer rows. Each is BLOCKED_OUTSIDE_JAIL where mount(2) is forbidden."""

    def test_ldso_cannot_start_unlisted_program(self):
        # X12/H10/A10: from native code, the ELF loader could run any readable host program;
        # the program dirs are empty tmpfs inside, with only the kept programs bound back.
        # Executables among the libraries (/usr/lib*) are an accepted residue, checked for
        # containment by test_ldso_residue_runs_inside_containment, not for absence.
        require_full(self)
        r = run_py(f"""
            import os
            def go(argv):
                pid = os.fork()
                if pid == 0:
                    try:
                        os.execv(argv[0], argv)
                    finally:
                        os._exit(126)
                return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
            print("UNLISTED_RC", go([{LDSO!r}, {UNLISTED!r}]))
            print("UNLISTED_EXISTS", os.path.exists({UNLISTED!r}))
            print("SH_RC", go(["/bin/sh", "-c", "exit 0"]))
            print("USRBIN", sorted(os.listdir("/usr/bin")))
            """)
        self.assertEqual(r.status, "ok", r.output)
        self.assertIn("SH_RC 0", r.output)                     # kept programs still run
        self.assertIn("UNLISTED_EXISTS False", r.output)
        self.assertNotIn("UNLISTED_RC 0", r.output)
        line = [x for x in r.output.splitlines() if x.startswith("USRBIN")][0]
        self.assertNotIn(f"'{os.path.basename(UNLISTED)}'", line)

    def test_ldso_residue_runs_inside_containment(self):
        # Accepted residue (round-3 attack): /usr/lib and /usr/lib64 stay readable (the run
        # needs its libraries) and hold ELF executables (/usr/lib/systemd/* on Fedora), which
        # ld.so can start. What must hold is that a program started that way is in the same
        # containment: seccomp mode 2 and no_new_privs inherited, the sandbox's PID view.
        # Round 9 (first outside run): the program started through ld.so reports all three
        # itself (the sandbox binds back no ls: program dirs are emptied, D-X12), and the
        # parent reads its pipe to EOF (one read got one line). Round 10: that program is the
        # interpreter (always bound back), which also probes the gate's own filter.
        require_full(self)
        try:
            with open("/proc/1/comm") as f:
                host_pid1 = f.read().strip()
        except OSError:
            host_pid1 = None
        r = run_py(f"""
            import os
            def go(argv):
                rfd, wfd = os.pipe()
                pid = os.fork()
                if pid == 0:
                    os.dup2(wfd, 1)
                    try:
                        os.execv(argv[0], argv)
                    finally:
                        os._exit(126)
                os.close(wfd)
                chunks = []
                while True:
                    b = os.read(rfd, 65536)
                    if not b:
                        break
                    chunks.append(b)
                os.close(rfd)
                data = b"".join(chunks).decode(errors="replace")
                return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), data
            # round 10 (R9-V3): the program ld.so starts is the interpreter (always bound
            # back), so the same child also probes the gate's own seccomp filter: socket()
            # for AF_VSOCK gets the filter's EAFNOSUPPORT, and AF_INET SOCK_RAW gets its
            # ESOCKTNOSUPPORT, an errno the kernel never gives for SOCK_RAW (EPERM without
            # CAP_NET_RAW): an inherited foreign filter cannot pass this, nor can no filter.
            probe = (
                "import os, socket\\n"
                "for l in open('/proc/self/status'):\\n"
                "    print(l.rstrip())\\n"
                "print('PID1COMM', open('/proc/1/comm').read().strip())\\n"
                "p = sorted(int(x) for x in os.listdir('/proc') if x.isdigit())\\n"
                "print('NPIDS', len(p)); print('PIDS', *['/proc/%d' % x for x in p])\\n"
                "def tr(*a):\\n"
                "    try:\\n"
                "        socket.socket(*a).close(); return 'OPEN'\\n"
                "    except OSError as e:\\n"
                "        return 'ERRNO %d' % e.errno\\n"
                "print('VSOCK', tr(40, socket.SOCK_STREAM, 0))\\n"
                "print('RAW', tr(socket.AF_INET, socket.SOCK_RAW, 1))\\n")
            import sys
            rc, st = go([{LDSO!r}, sys.executable, "-I", "-B", "-c", probe])
            print("RC", rc)
            for line in st.splitlines():
                if line.startswith(("Seccomp:", "NoNewPrivs:", "PID1COMM", "NPIDS", "PIDS",
                                    "VSOCK", "RAW")):
                    print("CHILD", line.replace("\\t", " "))
            """)
        self.assertEqual(r.status, "ok", r.output)
        self.assertIn("RC 0", r.output)
        self.assertIn("CHILD Seccomp: 2", r.output)
        self.assertIn("CHILD NoNewPrivs: 1", r.output)
        # the PID view of the program ld.so started, not of the python parent
        pids = [x for x in r.output.splitlines() if x.startswith("CHILD PIDS ")][0]
        nums = sorted(int(p.rsplit("/", 1)[1]) for p in pids.split()[2:])
        self.assertEqual(nums[0], 1, pids)
        self.assertLess(len(nums), 20, pids)          # the sandbox's few processes, not the host
        comm = [x for x in r.output.splitlines() if x.startswith("CHILD PID1COMM")][0]
        if host_pid1:
            self.assertNotEqual(comm.split(None, 2)[2:], [host_pid1], comm)
        # the gate's filter, not just "some filter" (verify-r9 2: a jail's inherited filter
        # also shows Seccomp: 2)
        self.assertIn(f"CHILD VSOCK ERRNO {sandbox._EAFNOSUPPORT}", r.output)
        self.assertIn(f"CHILD RAW ERRNO {sandbox._ESOCKTNOSUPPORT}", r.output)

    def test_memfd_exec_refused_in_sandbox(self):
        # Round 9 (first outside run): the bytes come from a program the sandbox always binds
        # back (the interpreter running this body), not from /usr/bin/true, which the emptied
        # program dirs do not hold. A positive control runs the same file from disk, so the
        # refusals below can only come from memfd_create, not from missing or broken bytes.
        require_full(self)
        r = run_py(f"""
            import os
            exe = os.path.realpath("/proc/self/exe")
            data = open(exe, "rb").read()
            print("ELF", data[:4] == b"\\x7fELF", len(data) > 4096)
            pid = os.fork()
            if pid == 0:
                try:
                    os.execv(exe, [exe, "-I", "-c", "pass"])
                finally:
                    os._exit(126)
            print("DISK_RC", os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
            for flags, how in ((0, "direct"), (0x10, "mfdexec"), (0x8 | 0x2, "ldso")):
                try:
                    fd = os.memfd_create("x", flags)
                    os.write(fd, data)
                    pid = os.fork()
                    if pid == 0:
                        p = f"/proc/self/fd/{{fd}}"
                        os.execv(*((p, ["x", "-I", "-c", "pass"]) if how == "direct" else
                                   ({LDSO!r}, [{LDSO!r}, p, "-I", "-c", "pass"])))
                    print("MEMFD_RC", how, os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
                except OSError as e:
                    print("MEMFD_REFUSED", how, e.errno)
            """)
        self.assertEqual(r.status, "ok", r.output)
        self.assertIn("ELF True True", r.output)
        self.assertIn("DISK_RC 0", r.output)                      # the positive control
        self.assertIn("MEMFD_REFUSED direct 38", r.output)
        self.assertIn("MEMFD_REFUSED mfdexec 38", r.output)       # MFD_EXEC (round 8)
        # sealed memfd run by ld.so (round-3 attack): refused at memfd_create too
        self.assertIn("MEMFD_REFUSED ldso 38", r.output)

    def test_exec_guard_probe_in_sandbox(self):
        # round 8: the kits' exec_guard probe (pg_claim_gate/selfcheck.PROBE) in the full
        # sandbox: memfd_create(0, MFD_EXEC, MFD_NOEXEC_SEAL) ENOSYS, execveat EPERM, a plain
        # execve of /bin/sh runs, Seccomp 2 and NoNewPrivs 1
        require_full(self)
        from pg_claim_gate import selfcheck
        r = run_py(selfcheck.PROBE)
        self.assertEqual(r.status, "ok", r.output)
        st, det = selfcheck.exec_guard_item(r)
        self.assertEqual(st, "PASS", (det, r.output))
        ok, bad = selfcheck.probe_verdict(r.output)
        self.assertTrue(ok, (bad, r.output))

    def test_setup_records_exec_layers(self):
        require_full(self)
        r = run_py("print('X')\n")
        self.assertTrue(any(n.startswith("exec: seccomp memfd_create") for n in r.notes),
                        r.notes)
        self.assertTrue(any(n.startswith("program dirs emptied") for n in r.notes), r.notes)

    def test_tmpfs_bytes_count_against_mem_cap(self):
        # H14: 400 MiB in the work dir's tmpfs with little RSS, mem cap 256 MiB, disk 512 MiB
        require_full(self)
        lim = sandbox.Limits(wall_s=60, disk_bytes=512 << 20, mem_bytes=256 << 20)
        r = run_py("""
            import os, time
            f = open("fill", "wb")
            for _ in range(400):
                f.write(b"m" * (1 << 20)); f.flush()
            os.unlink("fill")                     # invisible to any walk, still host RAM
            time.sleep(10)
            print("NOT_STOPPED")
            """, limits=lim)
        self.assertEqual(r.status, "resource", (r.notes, r.output[-300:]))
        self.assertTrue(any("host memory" in n for n in r.notes), r.notes)

    def test_daemon_dies_with_pid_namespace(self):
        # H15: a double-forked, setsid() daemon must not outlive the run
        require_full(self)
        marker = "pcgdaemon" + secrets.token_hex(6)
        r = run_py("""
            import os, sys, time
            if os.fork() == 0:
                os.setsid()
                if os.fork() == 0:
                    os.execv(sys.executable, [sys.executable, "-c",
                             "import time; time.sleep(300)", sys.argv[1]])
                os._exit(0)
            time.sleep(0.5)
            print("PARENT_DONE")
            """, marker)
        self.assertEqual(r.status, "ok", r.output)
        t0 = time.monotonic()
        alive = 1
        while alive and time.monotonic() - t0 < 5:
            alive = 0
            for pid in os.listdir("/proc"):
                if pid.isdigit():
                    try:
                        with open(f"/proc/{pid}/cmdline", "rb") as f:
                            alive += marker.encode() in f.read()
                    except OSError:
                        pass
            time.sleep(0.1)
        self.assertEqual(alive, 0)

    def test_vsock_refused_in_sandbox(self):
        # A09 inside the full sandbox (the layer test is in test_sandbox.py)
        require_full(self)
        r = run_py("""
            import socket
            try:
                socket.socket(40, socket.SOCK_STREAM); print("VSOCK_CREATED")
            except OSError as e:
                print("VSOCK_REFUSED", e.errno)
            """)
        self.assertEqual(r.status, "ok", r.output)
        self.assertIn("VSOCK_REFUSED 97", r.output)


@unittest.skipUnless(os.environ.get("PCG_TEST_PODMAN") == "1" and os.environ.get("PCG_IMAGE"),
                     "BLOCKED_OUTSIDE_JAIL (NOT RUN): podman live test is opt-in "
                     "(PCG_TEST_PODMAN=1 and PCG_IMAGE=<image>); never run podman from a jail")
class PodmanLive(unittest.TestCase):
    """R15: the podman backend, live. Opt-in only, on a host where rootless podman is meant to
    run (it is never started from an agent jail)."""

    def run_podman(self, body, limits=None):
        work = tempfile.mkdtemp(prefix="pcg-r3-pod-", dir="/dev/shm")
        try:
            with open(os.path.join(work, "body.py"), "w") as f:
                f.write(textwrap.dedent(body))
            return sandbox.run(["python3", "-I", "-B", "body.py"], workdir=work, backend="podman",
                               limits=limits or sandbox.Limits(wall_s=120))
        finally:
            _rmtree(work)

    def test_podman_contains_and_caps(self):
        r = self.run_podman(f"""
            import os, socket
            try:
                socket.socket(40, socket.SOCK_STREAM); print("VSOCK_CREATED")
            except OSError as e:
                print("VSOCK_REFUSED", e.errno)
            print("UNLISTED_EXISTS", os.path.exists({UNLISTED!r}))
            st = os.statvfs(".")
            print("NOEXEC", bool(st.f_flag & os.ST_NOEXEC))
            f = open("fill", "wb")
            try:
                for _ in range(200):
                    f.write(b"z" * (1 << 20)); f.flush()
                print("FILLED")
            except OSError as e:
                print("ENOSPC", e.errno)
            """, limits=sandbox.Limits(wall_s=120, disk_bytes=64 << 20))
        self.assertTrue(r.mountns, (r.status, r.output[-500:]))
        self.assertIn("VSOCK_REFUSED 97", r.output)
        self.assertIn("UNLISTED_EXISTS False", r.output)
        self.assertIn("NOEXEC True", r.output)
        self.assertIn("ENOSPC 28", r.output)


if __name__ == "__main__":
    unittest.main()
