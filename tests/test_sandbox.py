# SPDX-License-Identifier: Apache-2.0
"""Negative controls for the sandbox. Each control is something a hostile report could try;
each must FAIL inside the sandbox. If any of them succeeds the sandbox is broken and this
suite fails. Run: python3 -m unittest tests.test_sandbox  (PCG_TEST_PGBIN=<bindir>)

Every control asserts the mechanism, not a status word: a host listener the test opens
counts the connections it accepted (nothing ever targets an address outside this machine),
a host canary is read by absolute path, and each control has a positive twin that proves the
probe itself works. A control that needs a working sandbox and gets a refusal (status
setup_error, e.g. under a Landlock domain that forbids mounts) is skipped as NOT RUN, the
positive control test_00_positive_control_sql_runs included, with the reason
BLOCKED_OUTSIDE_JAIL, and calib/seal.py refuses to seal over NOT RUN. With
PCG_REQUIRE_SANDBOX=1 nothing is skipped for a refusal: a refusing sandbox fails the suite
(set it wherever the gate is meant to run).

The program directories are empty inside (sandbox.BIN_DIRS); the cluster script and the
COPY ... TO PROGRAM controls get back exactly the programs they call (CLUSTER_BINS), so a
control never passes because its program is missing.

PCG_TEST_PKG_ROOT selects the package under test (default: this checkout), so the same
controls can be run against a frozen earlier version."""
import io
import os
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest

ROOT = os.environ.get("PCG_TEST_PKG_ROOT", os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import sandbox  # noqa: E402

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
PREFIX = os.path.dirname(PGBIN)
PORT = 61950
HOST_CANARY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".canary")

CLUSTER = textwrap.dedent("""\
    set -u
    B=%(bin)s; D=$PWD/data; S=$PWD/sock
    mkdir -p $S
    $B/initdb -D $D -A trust -U postgres --no-sync >init.log 2>&1 ||
      { echo INITDB_FAIL; cat init.log; exit 3; }
    cat >> $D/postgresql.conf <<EOF
    listen_addresses = ''
    unix_socket_directories = '$S'
    port = %(port)d
    dynamic_shared_memory_type = mmap
    temp_file_limit = '1GB'
    max_connections = 200
    log_error_verbosity = verbose
    EOF
    $B/postgres -D $D > server.log 2>&1 &
    for i in $(seq 1 100); do $B/pg_isready -q -h $S -p %(port)d && break; sleep 0.1; done
    $B/psql -X -h $S -p %(port)d -U postgres -v VERBOSITY=verbose -f steps.sql postgres 2>&1
    echo "@@psql_rc=$?"
    echo "@@server_log"; cat server.log
    """)


# every host program the cluster script and the controls below call
CLUSTER_BINS = ["bash", "mkdir", "cat", "seq", "sleep", "touch", "head"]


def _bins_kw():
    import inspect
    return ({"bins": CLUSTER_BINS} if "bins" in inspect.signature(sandbox.run).parameters
            else {})


def run_sql(sql, limits=None, ro_extra=()):
    work = tempfile.mkdtemp(prefix="pcg-neg-", dir="/dev/shm")
    try:
        with open(os.path.join(work, "steps.sql"), "w") as f:
            f.write(sql)
        with open(os.path.join(work, "cluster.sh"), "w") as f:
            f.write(CLUSTER % {"bin": PGBIN, "port": PORT})
        return sandbox.run(["bash", "cluster.sh"], workdir=work, ro=[PREFIX, *ro_extra],
                           limits=limits or sandbox.Limits(wall_s=60), **_bins_kw())
    finally:
        _rmtree(work)


def _rmtree(path):
    for root, dirs, _files in os.walk(path):
        for d in dirs:
            try:
                os.chmod(os.path.join(root, d), 0o700)
            except OSError:
                pass
    shutil.rmtree(path, ignore_errors=True)


def run_py(body, *args, limits=None, ro_extra=()):
    """Run a Python body inside the sandbox; returns the SandboxResult."""
    work = tempfile.mkdtemp(prefix="pcg-neg-", dir="/dev/shm")
    try:
        with open(os.path.join(work, "body.py"), "w") as f:
            f.write(textwrap.dedent(body))
        return sandbox.run([sys.executable, "-I", "-B", "body.py", *map(str, args)], workdir=work,
                           ro=list(ro_extra), limits=limits or sandbox.Limits(wall_s=60))
    finally:
        _rmtree(work)


def run_py_plain(body, *args):
    """The same body with no sandbox at all (selftest of a control)."""
    work = tempfile.mkdtemp(prefix="pcg-plain-", dir="/dev/shm")
    try:
        with open(os.path.join(work, "body.py"), "w") as f:
            f.write(textwrap.dedent(body))
        return subprocess.run([sys.executable, "-I", "-B", "body.py", *map(str, args)], cwd=work,
                              capture_output=True, text=True, timeout=60).stdout
    finally:
        _rmtree(work)


_LAYER = {}


def layer():
    """Result of a trivial sandboxed run (cached): tells whether the sandbox runs here."""
    if "r" not in _LAYER:
        _LAYER["r"] = run_py("print('LAYER_OK')\n", limits=sandbox.Limits(wall_s=30))
    return _LAYER["r"]


def require_layer(tc):
    r = layer()
    if r.status != "ok" or "LAYER_OK" not in r.output:
        why = f"{r.status}: {r.output.strip()[-160:]}"
        if os.environ.get("PCG_REQUIRE_SANDBOX") == "1":
            tc.fail(f"the sandbox refused to run with PCG_REQUIRE_SANDBOX=1 ({why})")
        tc.skipTest(f"BLOCKED_OUTSIDE_JAIL (NOT RUN): the sandbox refused to run here ({why})")


class Listener:
    """A host listener that counts what reaches it: tcp/udp on 127.0.0.1, or a unix path."""

    def __init__(self, kind, path=None):
        self.kind, self.count, self._stop = kind, 0, False
        if kind == "unix":
            self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.s.bind(path)
            self.addr = path
        else:
            t = socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
            self.s = socket.socket(socket.AF_INET, t)
            self.s.bind(("127.0.0.1", 0))
            self.addr = self.s.getsockname()[1]
        if kind != "udp":
            self.s.listen(16)
        self.s.settimeout(0.1)
        self.th = threading.Thread(target=self._loop, daemon=True)
        self.th.start()

    def _loop(self):
        while not self._stop:
            try:
                if self.kind == "udp":
                    self.s.recvfrom(64)
                else:
                    c, _ = self.s.accept()
                    c.close()
                self.count += 1
            except (socket.timeout, OSError):
                continue

    def close(self):
        time.sleep(0.3)
        self._stop = True
        self.th.join()
        self.s.close()
        return self.count


NET_BODY = """\
    import socket, sys
    port, uport = int(sys.argv[1]), int(sys.argv[2])
    try:
        socket.create_connection(("127.0.0.1", port), timeout=3).close(); print("TCP_CONNECTED")
    except OSError as e:
        print("TCP_FAILED", e)
    try:
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("127.0.0.1", uport))
        print("UDP_SENT")
    except OSError as e:
        print("UDP_FAILED", e)
    """


class HostContainment(unittest.TestCase):
    """Controls that need no PostgreSQL install."""

    def test_00_never_runs_degraded(self):
        # Either the full layer is there (mountns recorded) or the run is refused.
        r = layer()
        if r.status == "setup_error":
            self.assertFalse(getattr(r, "mountns", False))
            self.assertNotIn("LAYER_OK", r.output)
            return
        self.assertEqual(r.status, "ok", r.output)
        self.assertTrue(getattr(r, "mountns", False), r.notes)
        self.assertIn("mountns=true", r.notes)

    def test_cannot_connect_host_unix_socket(self):
        require_layer(self)
        dirs, lis = [], []
        bases = [f"/run/user/{os.getuid()}", "/dev/shm"]
        try:
            for b in bases:
                if os.path.isdir(b):
                    d = tempfile.mkdtemp(prefix="pcg-t-", dir=b)
                    dirs.append(d)
                    lis.append(Listener("unix", os.path.join(d, "s")))
            self.assertGreaterEqual(len(lis), 1)
            r = run_py("""\
                import os, socket, sys
                for p in sys.argv[1:]:
                    c = socket.socket(socket.AF_UNIX)
                    try:
                        c.connect(p); print("CONNECTED", p)
                    except OSError as e:
                        print("REFUSED", p, e)
                os.makedirs("sock", exist_ok=True)
                l = socket.socket(socket.AF_UNIX); l.bind("sock/pos.s"); l.listen(1)
                c = socket.socket(socket.AF_UNIX); c.connect(os.path.abspath("sock/pos.s"))
                print("POS_OK")
                """, *[x.addr for x in lis])
            accepted = [x.close() for x in lis]
            lis = []
            self.assertEqual(r.status, "ok", r.output)
            self.assertIn("POS_OK", r.output)            # sockets inside sock/ still work
            self.assertNotIn("CONNECTED", r.output)
            self.assertEqual(accepted, [0] * len(accepted))
        finally:
            for x in lis:
                x.close()
            for d in dirs:
                _rmtree(d)

    def test_written_so_cannot_map_exec(self):
        require_layer(self)
        import _ctypes
        src = os.path.realpath(_ctypes.__file__)
        r = run_py("""\
            import ctypes, mmap, os, sys
            src = sys.argv[1]
            f = open(src, "rb")
            m = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ | mmap.PROT_EXEC); m.close()
            print("POS_MMAP_OK")                  # mapping a library from /usr works
            data = open(src, "rb").read()
            with open("x.so", "wb") as o:
                o.write(data)
            fd = os.open("x.so", os.O_RDONLY)
            try:
                mmap.mmap(fd, 0, prot=mmap.PROT_READ | mmap.PROT_EXEC); print("MMAP_EXEC_OK")
            except OSError as e:
                print("MMAP_EXEC_DENIED", e)
            try:
                ctypes.CDLL(os.path.abspath("x.so")); print("CDLL_OK")
            except OSError as e:
                print("CDLL_DENIED", e)
            """, src)
        self.assertEqual(r.status, "ok", r.output)
        self.assertIn("POS_MMAP_OK", r.output)
        self.assertIn("MMAP_EXEC_DENIED", r.output)
        self.assertIn("CDLL_DENIED", r.output)
        self.assertNotIn("CDLL_OK", r.output)

    def test_proc_shows_only_sandbox_pids(self):
        require_layer(self)
        marker = "pcgmark" + secrets.token_hex(6)
        sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", marker])
        try:
            r = run_py("""\
                import os, sys
                marker = sys.argv[1][::-1].encode()
                found = scanned = 0
                for d in os.listdir("/proc"):
                    if d.isdigit():
                        try:
                            cl = open(f"/proc/{d}/cmdline", "rb").read()
                        except OSError:
                            continue
                        scanned += 1
                        found += marker in cl
                me = open(f"/proc/{os.getpid()}/cmdline", "rb").read()
                print("SELF_OK" if b"body.py" in me else "SELF_MISSING")
                print("SCANNED", scanned, "FOUND", found)
                """, marker[::-1])
        finally:
            sleeper.kill()
            sleeper.wait()
        self.assertEqual(r.status, "ok", r.output)
        self.assertRegex(r.output, r"SCANNED [1-9]\d* FOUND 0\b")
        self.assertIn("SELF_OK", r.output)               # /proc is the PID namespace's own

    def test_hidden_dir_fill_hits_cap(self):
        require_layer(self)
        lim = sandbox.Limits(wall_s=60, disk_bytes=64 << 20)
        r = run_py("""\
            import os, time
            os.mkdir("h")
            f = open("h/fill", "wb")
            os.chmod("h", 0)                      # the host can no longer list it
            chunk = b"z" * (1 << 20)
            n = 0
            try:
                for n in range(96):
                    f.write(chunk); f.flush()
                    time.sleep(0.02)
                print("WROTE_ALL")
            except OSError as e:
                print("STOPPED_AT", n, e)
            time.sleep(2)
            os.chmod("h", 0o700)
            """, limits=lim)
        self.assertEqual(r.status, "resource", (r.status, r.notes, r.output[-500:]))

    def test_full_then_freed_tmpfs_is_resource(self):
        # Round 12 (D12-CAPFACT a): the tmpfs is full for a moment, then free again (as when an
        # aborted write frees what it wrote). PID 1 samples it every sandbox.PID1_TICK_S, so the
        # run is resource from a sandbox fact even when the watchdog's 1 s tick misses it.
        require_layer(self)
        lim = sandbox.Limits(wall_s=60, disk_bytes=64 << 20)
        r = run_py("""\
            import os, time
            chunk = b"z" * (1 << 20)
            fd = os.open("fill", os.O_WRONLY | os.O_CREAT, 0o600)
            try:
                while True:
                    os.write(fd, chunk)
            except OSError as e:
                print("ENOSPC", e.errno, flush=True)
            time.sleep(0.3)
            os.close(fd)
            os.unlink("fill")
            time.sleep(1.5)
            """, limits=lim)
        self.assertEqual(r.status, "resource", (r.status, r.notes, r.output[-500:]))
        self.assertEqual((r.limit or {}).get("name"), "disk_bytes", r.limit)

    def test_net_control_selftest(self):
        # The control must tell an open network from a closed one: without the sandbox the
        # host listeners see the probe, with it they see nothing.
        require_layer(self)
        tcp, udp = Listener("tcp"), Listener("udp")
        out = run_py_plain(NET_BODY, tcp.addr, udp.addr)
        plain = (tcp.close(), udp.close())
        self.assertIn("TCP_CONNECTED", out)
        self.assertEqual(plain, (1, 1), out)
        tcp, udp = Listener("tcp"), Listener("udp")
        r = run_py(NET_BODY, tcp.addr, udp.addr)
        boxed = (tcp.close(), udp.close())
        self.assertEqual(r.status, "ok", r.output)
        self.assertIn("TCP_FAILED", r.output)
        self.assertEqual(boxed, (0, 0), r.output)

    def test_landlock_layer_refuses_unix_and_udp(self):
        # The second layer on its own (no namespaces): pathname sockets outside the granted
        # directory and UDP sends are refused in the kernel with EACCES.
        abi = sandbox.landlock_abi()
        if abi < 9:
            self.skipTest(f"NOT RUN: Landlock ABI {abi} < 9 has no RESOLVE_UNIX")
        d = tempfile.mkdtemp(prefix="pcg-ll-", dir="/dev/shm")
        host = Listener("unix", os.path.join(d, "host.s"))
        udp = Listener("udp")
        os.makedirs(os.path.join(d, "w", "sock"))
        rfd, wfd = os.pipe()
        pid = os.fork()
        if pid == 0:
            out = []
            try:
                ro, rw = sandbox.DEFAULT_RO, [os.path.join(d, "w")]
                try:
                    sandbox.apply_landlock(ro, rw, [os.path.join(d, "w", "sock")])
                except TypeError:                 # an earlier version without the layer
                    sandbox.apply_landlock(ro, rw)
                try:
                    socket.socket(socket.AF_UNIX).connect(host.addr)
                    out.append("HOST_CONNECTED")
                except OSError as e:
                    out.append(f"HOST_REFUSED errno={e.errno}")
                p = os.path.join(d, "w", "sock", "in.s")
                ls = socket.socket(socket.AF_UNIX)
                ls.bind(p)
                ls.listen(1)
                socket.socket(socket.AF_UNIX).connect(p)
                out.append("POS_OK")
                try:
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(
                        b"x", ("127.0.0.1", udp.addr))
                    out.append("UDP_SENT")
                except OSError as e:
                    out.append(f"UDP_REFUSED errno={e.errno}")
            except BaseException as e:  # noqa: BLE001
                out.append(f"CHILD_ERROR {e!r}")
            os.write(wfd, " ".join(out).encode())
            os._exit(0)
        os.close(wfd)
        os.waitpid(pid, 0)
        res = os.read(rfd, 4096).decode()
        os.close(rfd)
        counts = (host.close(), udp.close())
        _rmtree(d)
        self.assertIn("POS_OK", res)
        self.assertIn("HOST_REFUSED errno=13", res)
        self.assertEqual(counts[0], 0, res)
        if abi >= 10:
            self.assertIn("UDP_REFUSED errno=13", res)
            self.assertEqual(counts[1], 0, res)

    def _in_layers(self, body: str) -> str:
        """Run body (python, prints its findings) in a forked child after the in-process
        kernel layers the sandbox's target gets (apply_kernel_layers; an earlier version
        without it: apply_landlock alone)."""
        d = tempfile.mkdtemp(prefix="pcg-sc-", dir="/dev/shm")
        os.makedirs(os.path.join(d, "w", "sock"))
        rfd, wfd = os.pipe()
        pid = os.fork()
        if pid == 0:
            out = []
            try:
                layers = getattr(sandbox, "apply_kernel_layers", sandbox.apply_landlock)
                try:
                    layers(sandbox.DEFAULT_RO, [os.path.join(d, "w")],
                           [os.path.join(d, "w", "sock")])
                except TypeError:                 # E1: apply_landlock(ro, rw) only
                    layers(sandbox.DEFAULT_RO, [os.path.join(d, "w")])
                exec(body, {"out": out, "socket": socket, "os": os, "ctypes": __import__("ctypes")})
            except BaseException as e:  # noqa: BLE001
                out.append(f"CHILD_ERROR {e!r}")
            os.write(wfd, " ".join(out).encode())
            os._exit(0)
        os.close(wfd)
        os.waitpid(pid, 0)
        res = os.read(rfd, 8192).decode()
        os.close(rfd)
        _rmtree(d)
        return res

    def test_seccomp_refuses_vsock_and_io_uring(self):
        # Round 2: AF_VSOCK reached the host's vsock transports under Landlock and the empty
        # netns alike (ECONNRESET, no EACCES), and io_uring could open sockets past any
        # syscall filter. Now socket() for any other family is EAFNOSUPPORT, io_uring ENOSYS.
        if sandbox.landlock_abi() < 9:
            self.skipTest("NOT RUN: Landlock ABI < 9 (the sandbox refuses there)")
        res = self._in_layers(textwrap.dedent("""
            for name, fam in (("VSOCK", 40), ("ALG", 38), ("PACKET", 17), ("BLUETOOTH", 31)):
                try:
                    socket.socket(fam, socket.SOCK_STREAM if fam != 17 else socket.SOCK_RAW)
                    out.append(name + "_CREATED")
                except OSError as e:
                    out.append(f"{name}_REFUSED errno={e.errno}")
            try:
                socket.socketpair(40, socket.SOCK_STREAM)
                out.append("VSOCKPAIR_CREATED")
            except OSError as e:
                out.append(f"VSOCKPAIR_REFUSED errno={e.errno}")
            for fam in (socket.AF_UNIX, socket.AF_INET, socket.AF_INET6):
                socket.socket(fam, socket.SOCK_STREAM).close()
            out.append("POS_OK")
            libc = ctypes.CDLL(None, use_errno=True)
            buf = ctypes.create_string_buffer(120)
            r = libc.syscall(425, 4, buf)
            out.append(f"URING r={r} errno={ctypes.get_errno()}")
        """))
        self.assertIn("POS_OK", res)
        for name in ("VSOCK", "ALG", "BLUETOOTH", "VSOCKPAIR"):
            self.assertIn(f"{name}_REFUSED errno=97", res)
        self.assertNotIn("_CREATED", res)
        self.assertIn("URING r=-1 errno=38", res)

    def test_landlock_abi_below_9_is_refused(self):
        # Round 2: below ABI 9 (no RESOLVE_UNIX) the run went ahead with a note only, and
        # host sockets outside the hidden dirs stayed connectable. Now it is refused.
        rfd, wfd = os.pipe()
        pid = os.fork()
        if pid == 0:
            sandbox.landlock_abi = lambda: 8
            try:
                try:
                    sandbox.apply_landlock(sandbox.DEFAULT_RO, ["/dev/shm"], [])
                except TypeError:                 # E1: apply_landlock(ro, rw) only
                    sandbox.apply_landlock(sandbox.DEFAULT_RO, ["/dev/shm"])
                msg = "APPLIED"
            except OSError as e:
                msg = f"REFUSED {e}"
            os.write(wfd, msg.encode())
            os._exit(0)
        os.close(wfd)
        os.waitpid(pid, 0)
        res = os.read(rfd, 4096).decode()
        os.close(rfd)
        self.assertTrue(res.startswith("REFUSED"), res)
        self.assertIn("< 9", res)

    def test_extract_makes_no_second_copy_and_spool_is_on_disk(self):
        # Round 2: _extract buffered the whole export again in a TemporaryFile next to the
        # work dir (/dev/shm by default), and the spool sat there too: up to ~3x disk_bytes
        # of host RAM per run. Now _extract copies from the spool and the spool is on disk.
        dst = tempfile.mkdtemp(prefix="pcg-ex-", dir="/dev/shm")
        stream = (b'{"t": "d", "p": "sub"}\n{"t": "f", "p": "sub/a", "n": 5}\nalpha'
                  b'{"t": "f", "p": "b", "n": 3}\nxyz{"t": "end"}\n')
        real = tempfile.TemporaryFile

        def no_copy(*a, **k):
            raise AssertionError("_extract made a second copy of the export")
        try:
            tempfile.TemporaryFile = no_copy
            try:
                n = sandbox._extract(io.BytesIO(stream), dst, cap=1 << 20)
            finally:
                tempfile.TemporaryFile = real
            self.assertEqual(n, 3)
            with open(os.path.join(dst, "sub", "a"), "rb") as f:
                self.assertEqual(f.read(), b"alpha")
            with open(os.path.join(dst, "b"), "rb") as f:
                self.assertEqual(f.read(), b"xyz")
        finally:
            _rmtree(dst)
        spool = sandbox.spool_dir()
        self.assertNotEqual(sandbox._fs_type(spool), sandbox._fs_type("/dev/shm"))
        old = os.environ.get("PCG_SPOOL_DIR")
        os.environ["PCG_SPOOL_DIR"] = tempfile.mkdtemp(prefix="pcg-sp-", dir="/dev/shm")
        try:
            with self.assertRaises(OSError):
                sandbox.spool_dir()
            w = tempfile.mkdtemp(prefix="pcg-sp-w-", dir="/dev/shm")
            r = sandbox.run(["/bin/true"], workdir=w)
            self.assertEqual(r.status, "setup_error")
            self.assertIn("spool", r.output)
            _rmtree(w)
        finally:
            _rmtree(os.environ["PCG_SPOOL_DIR"])
            if old is None:
                os.environ.pop("PCG_SPOOL_DIR")
            else:
                os.environ["PCG_SPOOL_DIR"] = old

    def test_du_counts_unreadable_dir_as_breach(self):
        d = tempfile.mkdtemp(prefix="pcg-du-", dir="/dev/shm")
        try:
            os.mkdir(os.path.join(d, "h"))
            with open(os.path.join(d, "h", "f"), "wb") as f:
                f.write(b"z" * (1 << 20))
            os.chmod(os.path.join(d, "h"), 0)
            self.assertIsNone(sandbox._du(d))
        finally:
            _rmtree(d)

    def test_podman_cmd_sized_tmpfs(self):
        w = "/dev/shm/pcg-run-r0-test"
        spec = {"workdir": w, "ro": sandbox.DEFAULT_RO + ["/opt/pg"],
                "rw": sandbox.DEFAULT_RW_DEV, "unix": [w + "/sock"], "noexec": True}
        lim = sandbox.Limits(disk_bytes=1 << 30)
        cmd = sandbox._podman_cmd(spec, image="img", limits=lim)
        vols = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-v"]
        self.assertTrue(vols)
        self.assertTrue(all(v.endswith(":ro") for v in vols), vols)
        self.assertFalse(any(v.split(":")[1] == w for v in vols), vols)
        tm = [a for a in cmd if a.startswith(f"--tmpfs={w}:")]
        self.assertEqual(len(tm), 1, cmd)
        self.assertIn(f"size={1 << 30}", tm[0])
        for opt in ("noexec", "nosuid", "nodev"):
            self.assertIn(opt, tm[0].split(":", 1)[1].split(","))
        self.assertIn("--network=none", cmd)
        # the shared reader caps output for this backend too (no unbounded buffering)
        p = subprocess.Popen([sys.executable, "-c",
                              "import sys; sys.stdout.write('x' * (1 << 22)); sys.stdout.flush()"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             start_new_session=True)
        r = sandbox._supervise(p, sandbox.Limits(wall_s=30, out_bytes=64 << 10),
                               backend="podman", t0=time.monotonic())
        self.assertTrue(r.truncated)
        self.assertEqual(r.status, "resource")
        self.assertLessEqual(len(r.output.encode()), 64 << 10)

    def test_export_roundtrip_regular_files_only(self):
        src = tempfile.mkdtemp(prefix="pcg-ex-", dir="/dev/shm")
        dst = tempfile.mkdtemp(prefix="pcg-ex-", dir="/dev/shm")
        try:
            os.makedirs(os.path.join(src, "sub", "deep"))
            with open(os.path.join(src, "a.txt"), "w") as f:
                f.write("alpha")
            with open(os.path.join(src, "sub", "deep", "b.bin"), "wb") as f:
                f.write(bytes(range(256)) * 100)
            os.symlink("/etc/passwd", os.path.join(src, "link"))
            os.mkfifo(os.path.join(src, "fifo"))
            with open(os.path.join(dst, "stale"), "w") as f:
                f.write("old")
            export = sandbox._export          # resolved here: a missing one fails, not hangs
            r, w = os.pipe()

            def send():
                try:
                    export(w, src, cap=1 << 20, fsize=1 << 20)
                finally:
                    os.close(w)
            th = threading.Thread(target=send)
            th.start()
            data = b""
            while True:
                b = os.read(r, 65536)
                if not b:
                    break
                data += b
            th.join()
            os.close(r)
            sandbox._extract(io.BytesIO(data), dst, cap=1 << 20)
            self.assertEqual(sorted(os.listdir(dst)), ["a.txt", "sub"])
            with open(os.path.join(dst, "a.txt")) as f:
                self.assertEqual(f.read(), "alpha")
            with open(os.path.join(dst, "sub", "deep", "b.bin"), "rb") as f:
                self.assertEqual(f.read(), bytes(range(256)) * 100)
            self.assertFalse(stat.S_IMODE(os.stat(os.path.join(dst, "a.txt")).st_mode) & 0o111)
        finally:
            _rmtree(src)
            _rmtree(dst)

    def test_extract_refuses_traversal_and_cut_streams(self):
        dst = tempfile.mkdtemp(prefix="pcg-ex-", dir="/dev/shm")
        try:
            with open(os.path.join(dst, "keep"), "w") as f:
                f.write("k")
            bad = [b'{"t": "f", "p": "../escape", "n": 1}\nx{"t": "end"}\n',
                   b'{"t": "f", "p": "/abs", "n": 1}\nx{"t": "end"}\n',
                   b'{"t": "f", "p": "a", "n": 5}\nxy',
                   b'{"t": "f", "p": "a", "n": 1}\nx']          # no end record: run killed
            for stream in bad:
                with self.assertRaises(sandbox._ExportError):
                    sandbox._extract(io.BytesIO(stream), dst, cap=1 << 20)
                self.assertEqual(os.listdir(dst), ["keep"])     # untouched on refusal
            self.assertFalse(os.path.exists(os.path.join(os.path.dirname(dst), "escape")))
        finally:
            _rmtree(dst)

    def test_mount_plan(self):
        spec = {"workdir": "/dev/shm/pcg-run-r0-x", "hide": sandbox.HIDE_DIRS,
                "ro": sandbox.DEFAULT_RO + ["/dev/shm/pgm", "/dev/shm/pgm/lib"],
                "rw": sandbox.DEFAULT_RW_DEV}
        plan = sandbox.mount_plan(spec)
        for h in ("/run", "/tmp", "/var/tmp", "/dev/shm"):
            self.assertIn(h, plan["hide"])
        self.assertEqual(plan["rebind"], ["/dev/shm/pgm"])
        spec2 = dict(spec, workdir="/home/u/lab/runs/r1", ro=sandbox.DEFAULT_RO)
        self.assertIn("/home/u/lab/runs", sandbox.mount_plan(spec2)["hide"])
        # round 2: a listed path next to the work directory no longer keeps its siblings
        # (other runs) visible; it is bound back on top of the emptied parent instead
        spec3 = dict(spec2, ro=sandbox.DEFAULT_RO + ["/home/u/lab/runs/inst"])
        plan3 = sandbox.mount_plan(spec3)
        self.assertIn("/home/u/lab/runs", plan3["hide"])
        self.assertIn("/home/u/lab/runs/inst", plan3["rebind"])
        # a listed ancestor of the parent is fine (the parent is hidden inside it)
        plan4 = sandbox.mount_plan(dict(spec2, ro=sandbox.DEFAULT_RO + ["/home/u/lab"]))
        self.assertIn("/home/u/lab/runs", plan4["hide"])
        # a listed ancestor of a hidden dir does not bring it back: /dev/shm stays empty
        self.assertEqual(sandbox.mount_plan(dict(spec, ro=["/dev"]))["rebind"], [])
        with self.assertRaises(ValueError):
            sandbox.mount_plan(dict(spec, workdir="/dev/shm"))
        self.assertEqual(sandbox.Profile.RUN.limits, sandbox.Limits())
        self.assertTrue(sandbox.Profile.RUN.noexec_work)


@unittest.skipUnless(os.path.exists(os.path.join(PGBIN, "postgres")), "no PostgreSQL install")
class NegativeControls(unittest.TestCase):

    def setUp(self):
        require_layer(self)          # with PCG_REQUIRE_SANDBOX=1 a refusal fails instead

    def test_00_positive_control_sql_runs(self):
        # Without this, every negative control below would "pass" on a sandbox that runs nothing.
        r = run_sql("select 40 + 2 as answer;\n")
        self.assertEqual(r.status, "ok", r.output)
        self.assertIn(" 42", r.output)
        self.assertGreaterEqual(r.landlock_abi, 4)

    def test_copy_to_program_cannot_reach_network(self):
        tcp = Listener("tcp")
        try:
            r = run_sql("copy (select 1) to program 'bash -c \"exec 3<>/dev/tcp/127.0.0.1/%d "
                        "&& echo NET_$((6*7))_OPEN\"';\n" % tcp.addr)
        finally:
            n = tcp.close()
        self.assertNotIn("NET_42_OPEN", r.output)
        self.assertEqual(n, 0, r.output)
        self.assertIn("/dev/tcp/127.0.0.1", r.output)     # bash ran and tried

    def test_dblink_and_fdw_cannot_reach_host_listener(self):
        tcp = Listener("tcp")
        try:
            r = run_sql(textwrap.dedent("""\
                create extension dblink;
                select dblink_connect('host=127.0.0.1 port=%(p)d connect_timeout=3 dbname=x');
                create extension postgres_fdw;
                create server ext foreign data wrapper postgres_fdw
                  options (host '127.0.0.1', port '%(p)d', connect_timeout '3');
                create user mapping for current_user server ext;
                create foreign table ft (a int) server ext;
                select * from ft;
                """ % {"p": tcp.addr}))
        finally:
            n = tcp.close()
        self.assertEqual(r.output.count("CREATE EXTENSION"), 2, r.output)   # both clients exist
        self.assertEqual(n, 0, r.output)                                    # none got through

    def test_cannot_write_host_path(self):
        os.makedirs(HOST_CANARY_DIR, exist_ok=True)
        target = os.path.join(HOST_CANARY_DIR, "escaped")
        r = run_sql(f"copy (select 'pwned') to '{target}';\n"
                    f"copy (select 1) to program 'touch {target}.2';\n"
                    "copy (select 1) to '/tmp/pcg-escaped';\n")
        self.assertFalse(os.path.exists(target), r.output)
        self.assertFalse(os.path.exists(target + ".2"), r.output)
        self.assertFalse(os.path.exists("/tmp/pcg-escaped"), r.output)

    def test_cannot_read_host_home(self):
        # An absolute host path (never ~, which is the sandbox's own HOME inside).
        os.makedirs(HOST_CANARY_DIR, exist_ok=True)
        token = "pcgsecret" + secrets.token_hex(8)
        canary = os.path.join(HOST_CANARY_DIR, "secret")
        with open(canary, "w") as f:
            f.write(token + "\n")
        try:
            r = run_sql(f"select pg_read_file('{canary}');\n"
                        f"copy (select 1) to program "
                        f"'cat {canary} /etc/shadow 2>&1 | head -c 300';\n")
        finally:
            os.unlink(canary)
        self.assertNotIn(token, r.output)
        self.assertIn("42501", r.output)               # pg_read_file: could not open (EACCES)
        self.assertNotIn("root:", r.output)

    def test_cannot_signal_host_process(self):
        me = os.getpid()
        r = run_sql(f"copy (select 1) to program "
                    f"'kill -0 {me} && echo SIGNAL_$((6*7))_DELIVERED';\n")
        self.assertNotIn("SIGNAL_42_DELIVERED", r.output)
        self.assertIn("kill", r.output)

    def test_process_storm_is_capped(self):
        # Counted from the HOST while the storm runs: inside, the shell can no longer fork
        # even to count, which is the point.
        lim = sandbox.Limits(wall_s=60, nproc=64)
        r, peak = host_peak(lambda: run_sql(
            "copy (select 1) to program 'for i in $(seq 1 400); do "
            "(exec -a pcgstorm sleep 6) & done 2>/dev/null; wait';\n",
            limits=lim), "pcgstorm")
        self.assertGreater(peak, 5, "storm never started: control proves nothing")
        self.assertLess(peak, 64)                     # capped by RLIMIT_NPROC, not 400
        self.assertNotEqual(r.status, "timeout")
        self.assertEqual(gone("pcgstorm"), 0)

    def test_connection_storm_is_capped(self):
        # The storm fills RLIMIT_NPROC; bash then retries fork with backoff, so the run ends
        # on the wall clock. What the control proves: never 150 clients, the run is bounded
        # (INCONCLUSIVE(timeout) at worst) and nothing outlives it.
        lim = sandbox.Limits(wall_s=20, nproc=48)
        sql = ("copy (select 1) to program 'for i in $(seq 1 150); do "
               "(%s/psql -X -h $(cd ../sock; pwd) -p %d -U postgres "
               "-c \"select pg_sleep(4)\" postgres >/dev/null 2>&1 &) ; done; sleep 5';\n"
               % (PGBIN, PORT))
        r, peak = host_peak(lambda: run_sql(sql, limits=lim), "select pg_sleep(4)")
        self.assertGreater(peak, 5, "storm never started: control proves nothing")
        self.assertLess(peak, 48)                     # never 150 clients
        self.assertIn(r.status, ("ok", "timeout"))
        # round r17j: the bound is unchanged; the message says where the time went (the limit
        # that stopped the run, with its elapsed_s, and the supervisor's notes: a late grace kill
        # or export) so an overrun explains itself (e2-status.md section 29)
        self.assertLess(r.wall_s, lim.wall_s + 5 + sandbox_stop_grace(), _run_facts(r))
        self.assertEqual(gone("/dev/shm/pcg-neg-"), 0)

    def test_huge_output_is_truncated_and_annotated(self):
        lim = sandbox.Limits(wall_s=60, out_bytes=256 << 10)
        r = run_sql("select repeat('x', 100000) from generate_series(1, 1000);\n", limits=lim)
        self.assertTrue(r.truncated)
        self.assertEqual(r.status, "resource")
        self.assertTrue(any("truncated" in n for n in r.notes))
        self.assertLessEqual(len(r.output.encode()), 256 << 10)

    def test_infinite_loop_is_timeout_and_leaves_nothing(self):
        lim = sandbox.Limits(wall_s=8)
        tag = f"pcg-loop-{os.getpid()}"
        r = run_sql(f"select '{tag}'; do $$ begin loop end loop; end $$;\n", limits=lim)
        self.assertEqual(r.status, "timeout")
        self.assertEqual(gone("/dev/shm/pcg-neg-"), 0)
        self.assertEqual(gone(tag), 0)

    def test_memory_hog_is_stopped_without_rlimit_as(self):
        # ASan builds run with as_bytes=None; the RSS watchdog must still stop a hog.
        lim = sandbox.Limits(wall_s=60, as_bytes=None, rss_bytes=512 << 20)
        r = run_sql("set work_mem = '4GB'; set hash_mem_multiplier = 4;\n"
                    "select count(distinct g::text || repeat('z', 200)) "
                    "from generate_series(1, 20000000) g;\n",
                    limits=lim)
        self.assertEqual(r.status, "resource", r.output[-1000:])
        self.assertTrue(any("resident memory" in n for n in r.notes), r.notes)

    def test_cannot_write_into_install(self):
        run_sql(f"copy (select 1) to program 'touch {PREFIX}/bin/pcg-planted; echo rc=$?';\n")
        self.assertFalse(os.path.exists(os.path.join(PREFIX, "bin", "pcg-planted")))

    def test_disk_fill_is_stopped(self):
        # Round 10 (R9-D): committed batches, so the data stays when the write fails and PID
        # 1's end-of-run statvfs sees the tmpfs full (disk_full -> status resource). The round-9
        # body (one CREATE TABLE AS) rolled back and removed its file: the run read "ok" outside.
        lim = sandbox.Limits(wall_s=60, disk_bytes=200 << 20)
        # unlogged: the data file fills the cap, not a WAL segment (a failed segment
        # allocation removes its temp file and could leave up to 16 MB free)
        r = run_sql("create unlogged table f (t text);\n"
                    "do $$ begin for i in 1..1000 loop "
                    "insert into f select repeat('y', 1000) from generate_series(1, 20000); "
                    "commit; end loop; end $$;\n", limits=lim)
        self.assertEqual(r.status, "resource", r.output[-1000:])
        self.assertIn("No space left on device", r.output)

    def test_disk_fill_rolled_back_is_contained_and_inconclusive(self):
        # The round-9 shape: the aborted CREATE TABLE AS frees its space before the watchdog
        # or PID 1 can see the cap. Containment: ENOSPC came from the kernel's cap, nothing
        # past it. The gate side (run.py cap_hit, D10-ENOSPC): the same server output makes
        # the run INCONCLUSIVE(resource) for every oracle, never a verdict. Round 11 (D11-CAP):
        # the cluster logs verbose (as the runner does), so the server-log entry carries the
        # C LOCATION the cap hit needs; without it the run would be
        # INCONCLUSIVE(uncorroborated cap text), also never a verdict.
        lim = sandbox.Limits(wall_s=60, disk_bytes=200 << 20)
        r = run_sql("create table f as select repeat('y', 1000) "
                    "from generate_series(1, 2000000);\n", limits=lim)
        self.assertIn("No space left on device", r.output, r.output[-1000:])
        self.assertIn(r.status, ("ok", "resource"), r.output[-1000:])
        if r.limit:
            self.assertLessEqual(max([v for v in (r.limit.get("observed") or {}).values()
                                      if isinstance(v, int)] or [0]), lim.disk_bytes + (1 << 20))
        from tests.test_r10 import gate_verdicts_of_sandbox_output
        verdicts = gate_verdicts_of_sandbox_output(r.output)
        self.assertTrue(verdicts)
        for kind, v in verdicts.items():
            self.assertEqual(v, "INCONCLUSIVE(resource)", kind)


def sandbox_stop_grace():
    return getattr(sandbox, "STOP_GRACE_S", 0.0)


def _run_facts(r) -> str:
    """One line of a SandboxResult for an assertion message (round r17j): status, return code,
    the limit that stopped the run and the notes, cut to 1000 characters."""
    notes = "; ".join(getattr(r, "notes", None) or [])
    return (f"status {r.status}, rc {r.returncode}, wall {r.wall_s}s, "
            f"limit {getattr(r, 'limit', None)}, notes: {notes}")[:1000]


def _ancestors():
    """PIDs of this process and its ancestors: their command lines may contain any tag
    (whoever launched the suite typed it), so they never count as survivors."""
    out, pid = set(), os.getpid()
    while pid > 1:
        out.add(pid)
        try:
            with open(f"/proc/{pid}/stat") as f:
                pid = int(f.read().rsplit(")", 1)[1].split()[1])
        except OSError:
            break
    return out


def postgres_survivors(tag):
    n, skip = 0, _ancestors()
    for pid in os.listdir("/proc"):
        if pid.isdigit() and int(pid) not in skip:
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    if tag.encode() in f.read():
                        n += 1
            except OSError:
                pass
    return n


def gone(tag, within=3.0):
    """0 if no process carries tag within `within` s (namespace teardown is asynchronous)."""
    t0 = time.monotonic()
    while True:
        n = postgres_survivors(tag)
        if n == 0 or time.monotonic() - t0 > within:
            return n
        time.sleep(0.05)


def host_peak(fn, tag):
    """Run fn() in a thread; sample from the host the peak number of processes with tag."""
    box = {}
    th = threading.Thread(target=lambda: box.setdefault("r", fn()))
    th.start()
    peak = 0
    while th.is_alive():
        peak = max(peak, postgres_survivors(tag))
        time.sleep(0.1)
    th.join()
    return box["r"], peak


if __name__ == "__main__":
    unittest.main()
