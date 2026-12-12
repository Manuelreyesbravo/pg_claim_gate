# SPDX-License-Identifier: PostgreSQL
"""Round-3 integrator, second pass: the attack findings on the round-3 tree.

* LAYER tests (seccomp + Landlock applied alone, tests.test_r3_sandbox.in_child) for the
  sandbox findings: an MPTCP stream to a host loopback listener, the inherited session
  keyring, and acting on a host process by pid or uid (setpriority, sched_setaffinity,
  F_SETOWN, PRIO_USER). Each has a plain twin that proves the probe works on this kernel.
  The full-sandbox twins are BLOCKED_OUTSIDE_JAIL where mount(2) is refused.
* A layer test that runs a real PostgreSQL (initdb, postgres, psql) under the new filter.
* Pure tests for the steering classifier (psql's own state) and the provenance origin.

PCG_TEST_PKG_ROOT selects the package under test (default: this checkout)."""
import ctypes
import json
import os
import socket
import subprocess
import sys
import threading
import unittest

ROOT = os.environ.get("PCG_TEST_PKG_ROOT", os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import psqlguard  # noqa: E402
from pg_claim_gate import sandbox  # noqa: E402
from tests.test_r3_sandbox import in_child, need_abi9, require_full, run_py  # noqa: E402

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "integ")
IPPROTO_MPTCP = 262


class _Listener:
    """A TCP listener on 127.0.0.1 that counts accepted connections."""

    def __init__(self):
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(8)
        self.s.settimeout(0.2)
        self.port = self.s.getsockname()[1]
        self.accepted = 0
        self.stop = False
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _run(self):
        while not self.stop:
            try:
                c, _ = self.s.accept()
                self.accepted += 1
                c.close()
            except OSError:
                pass

    def close(self):
        self.stop = True
        self.t.join(2)
        self.s.close()


SOCK_BODY = """
    def try_(name, fam, typ, proto, addr=None):
        try:
            s = socket.socket(fam, typ, proto)
        except OSError as e:
            out.append(f"{name}=create_errno{e.errno}")
            return
        try:
            if addr is not None:
                s.settimeout(2)
                s.connect(addr)
                out.append(f"{name}=connected")
            else:
                out.append(f"{name}=created")
        except OSError as e:
            out.append(f"{name}=connect_errno{e.errno}")
        finally:
            s.close()
    try_("MPTCP", socket.AF_INET, socket.SOCK_STREAM, 262, ("127.0.0.1", PORT))
    try_("MPTCP6", socket.AF_INET6, socket.SOCK_STREAM, 262, ("::ffff:127.0.0.1", PORT))
    try_("TCP", socket.AF_INET, socket.SOCK_STREAM, 0, ("127.0.0.1", PORT))
    try_("PING", socket.AF_INET, socket.SOCK_DGRAM, 1)
    try_("SCTP", socket.AF_INET, socket.SOCK_STREAM, 132)
    try_("SEQPACKET", socket.AF_INET, socket.SOCK_SEQPACKET, 0)
    try_("UDPLITE", socket.AF_INET, socket.SOCK_DGRAM, 136)
    try_("UEVENT", socket.AF_NETLINK, socket.SOCK_DGRAM, 15)
    try_("TCP_CREATE", socket.AF_INET, socket.SOCK_STREAM, 6)
    try_("UDP_CREATE", socket.AF_INET6, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC, 0)
    try_("ROUTE", socket.AF_NETLINK, socket.SOCK_RAW, 0)
    try_("UNIX", socket.AF_UNIX, socket.SOCK_STREAM, 0)
    """


class SocketProtocolLayer(unittest.TestCase):
    """Attack finding (medium, POSSIBLE SECURITY, layer): under Landlock + seccomp alone an
    IPPROTO_MPTCP stream connected to a TCP listener on 127.0.0.1; Landlock's TCP rules see
    TCP sockets only. seccomp now allows AF_INET/AF_INET6 sockets only as TCP streams and UDP
    datagrams, AF_NETLINK only as NETLINK_ROUTE. Fails on hard/pre-r3 and on the round-3
    integrator tree (MPTCP=connected); passes now (create_errno93)."""

    def test_mptcp_and_other_inet_protocols_refused(self):
        need_abi9(self)
        ls = _Listener()
        try:
            body = SOCK_BODY.replace("PORT", str(ls.port))
            plain = in_child(body, layers=False)
            if "MPTCP=connected" not in plain:
                self.skipTest(f"NOT RUN: MPTCP does not connect without layers here: {plain}")
            before = ls.accepted
            res = in_child(body, layers=True)
        finally:
            ls.close()
        self.assertNotIn("CHILD_ERROR", res)
        self.assertIn("MPTCP=create_errno93", res)
        self.assertIn("MPTCP6=create_errno93", res)
        self.assertIn("TCP=connect_errno13", res)          # Landlock, as before
        for name, err in (("PING", 93), ("SCTP", 93), ("SEQPACKET", 94), ("UDPLITE", 93),
                          ("UEVENT", 93)):
            self.assertIn(f"{name}=create_errno{err}", res)
        for name in ("TCP_CREATE", "UDP_CREATE", "ROUTE", "UNIX"):
            self.assertIn(f"{name}=created", res)           # what the run needs still works
        self.assertEqual(ls.accepted, before, "a boxed child reached the host listener")

    def test_mptcp_refused_in_user_and_net_namespace(self):
        need_abi9(self)
        res = in_child(SOCK_BODY.replace("PORT", "9"), layers=True, netns=True)
        self.assertNotIn("CHILD_ERROR", res)
        self.assertIn("MPTCP=create_errno93", res)


_KEYCTL, _ADD_KEY = 250, 248
KEY_BODY = """
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    buf = ctypes.create_string_buffer(64)
    n = libc.syscall(250, 11, KID, buf, 64)                  # KEYCTL_READ
    out.append(f"KEYREAD=OK:{buf.raw[:n].decode(errors='replace')}" if n >= 0
               else f"KEYREAD=errno{ctypes.get_errno()}")
    r = libc.syscall(250, 0, -4, 0)                          # KEYCTL_GET_KEYRING_ID, @u
    out.append("USERRING=OK" if r >= 0 else f"USERRING=errno{ctypes.get_errno()}")
    r = libc.syscall(248, b"user", b"pcg-planted", b"x", 1, -3)   # add_key to @s
    out.append("ADDKEY=OK" if r >= 0 else f"ADDKEY=errno{ctypes.get_errno()}")
    """


def _with_session_key(layers: bool, netns: bool = False) -> str:
    """In a forked helper: join a fresh anonymous session keyring, add a key to it (as a
    login session would hold one), then run KEY_BODY in a child with or without layers."""
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(rfd)
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            libc.syscall.restype = ctypes.c_long
            if libc.syscall(_KEYCTL, 1, None) < 0:           # KEYCTL_JOIN_SESSION_KEYRING
                res = f"SETUP keyring errno{ctypes.get_errno()}"
            else:
                kid = libc.syscall(_ADD_KEY, b"user", b"pcg-host-secret", b"HOSTKEYSECRET",
                                   13, -3)
                if kid < 0:
                    res = f"SETUP add_key errno{ctypes.get_errno()}"
                else:
                    res = in_child(KEY_BODY.replace("KID", str(kid)), layers=layers,
                                   netns=netns)
        except BaseException as e:  # noqa: BLE001
            res = f"SETUP {e!r}"
        os.write(wfd, res.encode())
        os._exit(0)
    os.close(wfd)
    os.waitpid(pid, 0)
    res = os.read(rfd, 16384).decode()
    os.close(rfd)
    return res


class KeyringLayer(unittest.TestCase):
    """Attack finding (medium, POSSIBLE SECURITY, layer): a child under Landlock + seccomp
    read a key from the session keyring it inherited. seccomp now refuses keyctl, add_key
    and request_key (ENOSYS). Fails on hard/pre-r3 and on the round-3 integrator tree
    (KEYREAD=OK:HOSTKEYSECRET); passes now."""

    def test_inherited_session_key_unreadable(self):
        need_abi9(self)
        plain = _with_session_key(False)
        if not plain.startswith("KEYREAD=OK:HOSTKEYSECRET"):
            self.skipTest(f"NOT RUN: the kernel key store is not usable here: {plain}")
        res = _with_session_key(True)
        self.assertNotIn("CHILD_ERROR", res)
        self.assertNotIn("HOSTKEYSECRET", res)
        for k in ("KEYREAD", "USERRING", "ADDKEY"):
            self.assertIn(f"{k}=errno38", res)

    def test_inherited_session_key_unreadable_in_user_ns(self):
        # a new user namespace alone does not drop the session keyring
        need_abi9(self)
        plain = _with_session_key(False, netns=True)
        if not plain.startswith("KEYREAD=OK:HOSTKEYSECRET"):
            self.skipTest(f"NOT RUN: key store not usable in a user ns here: {plain}")
        res = _with_session_key(True, netns=True)
        self.assertNotIn("HOSTKEYSECRET", res)
        self.assertIn("KEYREAD=errno38", res)


PROC_BODY = """
    import fcntl, resource
    V = VPID
    def e(name, fn):
        try:
            r = fn()
            out.append(f"{name}=OK" + ("" if r is None else f":{r}"))
        except OSError as x:
            out.append(f"{name}=errno{x.errno}")
    libc = ctypes.CDLL(None, use_errno=True)
    def sysc(*a):
        r = libc.syscall(*a)
        if r < 0:
            raise OSError(ctypes.get_errno(), "syscall")
        return None
    NI = os.getpriority(os.PRIO_PROCESS, 0)      # never lower or raise anything: same value
    e("SETPRIO_PID", lambda: os.setpriority(os.PRIO_PROCESS, V, NI))
    e("GETPRIO_USER", lambda: os.getpriority(os.PRIO_USER, 0) and None)
    e("AFFINITY_PID", lambda: os.sched_setaffinity(V, {0}))
    e("GETAFF_PID", lambda: os.sched_getaffinity(V) and None)
    e("SCHED_PID", lambda: os.sched_setscheduler(V, os.SCHED_BATCH, os.sched_param(0)))
    e("PRLIMIT_PID", lambda: resource.prlimit(V, resource.RLIMIT_NOFILE) and None)
    e("IOPRIO_USER", lambda: sysc(252, 3, 0))
    e("IOPRIO_SET_PID", lambda: sysc(251, 1, V, (2 << 13) | 7))
    r, wr = os.pipe()
    e("F_SETOWN", lambda: fcntl.fcntl(r, fcntl.F_SETOWN, V) and None)
    e("SELF_NICE", lambda: os.setpriority(os.PRIO_PROCESS, 0, NI))
    e("SELF_GETPRIO", lambda: os.getpriority(os.PRIO_PROCESS, 0) and None)
    e("SELF_AFF", lambda: len(os.sched_getaffinity(0)) and None)
    e("SELF_RLIMIT", lambda: resource.setrlimit(resource.RLIMIT_CORE, (0, 0)))
    e("SELF_FCNTL", lambda: fcntl.fcntl(r, fcntl.F_SETFL, os.O_NONBLOCK) and None)
    """


# The plain (no layers) twin runs on the HOST, so it may only READ (e2-status 9.1, the host
# safety rule): getpriority, sched_getaffinity, sched_getscheduler, ioprio_get and a prlimit
# read of the test's own sleeper. That shows the sleeper is reachable by pid without layers;
# the calls that change a process (setpriority, sched_setaffinity, sched_setscheduler,
# ioprio_set, F_SETOWN) run only in the boxed twin, where they must be refused.
PROC_READ_BODY = """
    import resource
    V = VPID
    def e(name, fn):
        try:
            fn()
            out.append(f"{name}=OK")
        except OSError as x:
            out.append(f"{name}=errno{x.errno}")
    libc = ctypes.CDLL(None, use_errno=True)
    def sysc(*a):
        r = libc.syscall(*a)
        if r < 0:
            raise OSError(ctypes.get_errno(), "syscall")
    e("GETPRIO_PID", lambda: os.getpriority(os.PRIO_PROCESS, V))
    e("GETAFF_PID", lambda: os.sched_getaffinity(V))
    e("GETSCHED_PID", lambda: os.sched_getscheduler(V))
    e("PRLIMIT_GET_PID", lambda: resource.prlimit(V, resource.RLIMIT_NOFILE))
    e("IOPRIO_GET_PID", lambda: sysc(252, 1, V))
    """


class HostProcessLayer(unittest.TestCase):
    """Attack finding (medium, POSSIBLE SECURITY, layer): Landlock's signal scope does not
    cover setpriority, sched_setaffinity, F_SETOWN or the per-uid PRIO_USER/IOPRIO_WHO_USER
    calls. In the full sandbox the PID namespace hides host pids (the kernel's per-uid loops
    skip tasks with no pid in the caller's namespace); seccomp now also allows these calls only
    on the caller itself. Fails on hard/pre-r3 and on the round-3 integrator tree
    (SETPRIO_PID=OK ...); passes now."""

    def test_host_process_not_reachable_by_pid_or_uid(self):
        need_abi9(self)
        # Never probe setpriority(PRIO_USER) for real: without layers it renices every
        # process of the uid. getpriority(PRIO_USER) is the read-only twin of the same rule.
        names = ("SETPRIO_PID", "GETPRIO_USER", "AFFINITY_PID", "GETAFF_PID",
                 "SCHED_PID", "PRLIMIT_PID", "IOPRIO_USER", "IOPRIO_SET_PID", "F_SETOWN")
        results = {}
        for layers in (False, True):
            v = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            before = (os.sched_getscheduler(v.pid), os.sched_getaffinity(v.pid),
                      os.getpriority(os.PRIO_PROCESS, v.pid))
            try:
                body = PROC_BODY if layers else PROC_READ_BODY   # plain twin: reads only
                res = in_child(body.replace("VPID", str(v.pid)), layers=layers)
                results[layers] = (res, os.sched_getscheduler(v.pid),
                                   os.sched_getaffinity(v.pid), before,
                                   os.getpriority(os.PRIO_PROCESS, v.pid))
            finally:
                v.kill()                                    # the test's own sleeper, by pid
                v.wait()
        plain, boxed = results[False], results[True]
        for n in ("GETPRIO_PID", "GETAFF_PID", "GETSCHED_PID", "PRLIMIT_GET_PID",
                  "IOPRIO_GET_PID"):
            self.assertIn(f"{n}=OK", plain[0])              # reachable by pid without layers
        self.assertEqual(plain[3], (plain[1], plain[2], plain[4]))   # and left unchanged
        self.assertNotIn("CHILD_ERROR", boxed[0])
        self.assertEqual(boxed[3], (boxed[1], boxed[2], boxed[4]))
        for n in names:
            self.assertIn(f"{n}=errno1", boxed[0], boxed[0])
        self.assertEqual(boxed[1], os.SCHED_OTHER, "the boxed child changed a host process")
        self.assertEqual(boxed[2], os.sched_getaffinity(0))
        for n in ("SELF_NICE", "SELF_GETPRIO", "SELF_AFF", "SELF_RLIMIT", "SELF_FCNTL"):
            self.assertIn(f"{n}=OK", boxed[0])              # what a process does to itself


def _pg_bindir() -> str:
    for b in (os.environ.get("PCG_TEST_PGBIN"), os.path.expanduser("~/pg19/bin")):
        if b and os.path.exists(os.path.join(b, "postgres")):
            return b
    return ""


PG_BODY = """
    import subprocess as sp
    data, sock = os.path.join(w, "data"), os.path.join(w, "sock")
    env = dict(os.environ, LC_ALL="C", TZ="UTC")
    r = sp.run([BIN + "/initdb", "-D", data, "-U", "postgres", "--no-sync", "-A", "trust"],
               capture_output=True, text=True, env=env)
    out.append(f"INITDB={r.returncode}")
    if r.returncode:
        out.append("ERR " + (r.stderr or r.stdout)[-300:].replace(" ", "_"))
    else:
        pm = sp.Popen([BIN + "/postgres", "-D", data, "-k", sock, "-c", "listen_addresses=",
                       "-c", "logging_collector=off"], stdout=sp.DEVNULL, stderr=sp.PIPE,
                      env=env)
        ok = False
        for _ in range(100):
            q = sp.run([BIN + "/psql", "-h", sock, "-U", "postgres", "-d", "postgres", "-XAtc",
                        "select 6*7"], capture_output=True, text=True, env=env)
            if q.returncode == 0:
                out.append("PSQL=" + q.stdout.strip())
                ok = True
                break
            import time
            time.sleep(0.1)
        if not ok:
            out.append("PSQL_FAIL " + q.stderr[-200:].replace(" ", "_"))
        pm.terminate()
        try:
            _o, err = pm.communicate(timeout=30)
        except sp.TimeoutExpired:
            pm.kill()
            _o, err = pm.communicate()
        out.append(f"PM={pm.returncode}")
        bad = [x for x in err.decode(errors="replace").splitlines()
               if "Function not implemented" in x or "Operation not permitted" in x
               or "Protocol not supported" in x]
        out.append("PMERR=" + ("|".join(bad)[:300].replace(" ", "_") if bad else "none"))
    """


class PostgresUnderNewFilter(unittest.TestCase):
    """The new seccomp rules must not break what a run does: initdb, a postmaster on a
    socket in the work dir, and psql, all under Landlock + seccomp (layer test; the install's
    directory is added read-only). A verification test, not a fail-first one."""

    def test_initdb_postgres_psql_under_layers(self):
        need_abi9(self)
        b = _pg_bindir()
        if not b:
            self.skipTest("NOT RUN: no PostgreSQL install (PCG_TEST_PGBIN)")
        prefix = os.path.dirname(os.path.realpath(b))
        res = in_child(PG_BODY.replace("BIN", repr(os.path.realpath(b))), layers=True,
                       ro_extra=[prefix], rw_extra=sandbox.DEFAULT_RW_DEV)
        self.assertNotIn("CHILD_ERROR", res, res)
        self.assertIn("INITDB=0", res, res)
        self.assertIn("PSQL=42", res, res)
        self.assertIn("PMERR=none", res, res)


class FullSandboxR4(unittest.TestCase):
    """The same findings inside the whole sandbox. BLOCKED_OUTSIDE_JAIL where mount(2) is
    forbidden (NOT RUN, never passed); with PCG_REQUIRE_SANDBOX=1 a refusal fails them."""

    def test_session_key_unreadable_in_sandbox(self):
        require_full(self)
        rfd, wfd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(rfd)
            res = "SETUP_FAIL"
            try:
                libc = ctypes.CDLL(None, use_errno=True)
                libc.syscall.restype = ctypes.c_long
                if libc.syscall(_KEYCTL, 1, None) >= 0:
                    kid = libc.syscall(_ADD_KEY, b"user", b"pcg-host-secret",
                                       b"HOSTKEYSECRET", 13, -3)
                    r = run_py("""
                        import ctypes, sys
                        libc = ctypes.CDLL(None, use_errno=True)
                        libc.syscall.restype = ctypes.c_long
                        buf = ctypes.create_string_buffer(64)
                        n = libc.syscall(250, 11, int(sys.argv[1]), buf, 64)
                        print("KEYREAD", buf.raw[:n] if n >= 0 else ctypes.get_errno())
                        """, kid)
                    res = f"{r.status} {r.output}"
            except BaseException as e:  # noqa: BLE001
                res = f"SETUP {e!r}"
            os.write(wfd, res.encode()[:16000])
            os._exit(0)
        os.close(wfd)
        os.waitpid(pid, 0)
        res = os.read(rfd, 16384).decode()
        os.close(rfd)
        self.assertNotIn("HOSTKEYSECRET", res)
        self.assertIn("KEYREAD 38", res)

    def test_mptcp_and_host_process_calls_refused_in_sandbox(self):
        require_full(self)
        v = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            r = run_py("""
                import os, socket, sys
                try:
                    socket.socket(socket.AF_INET, socket.SOCK_STREAM, 262); print("MPTCP_OK")
                except OSError as e:
                    print("MPTCP", e.errno)
                for name, fn in (("AFF", lambda: os.sched_setaffinity(int(sys.argv[1]), {0})),
                                 ("PRIOU", lambda: os.getpriority(os.PRIO_USER, 0))):
                    try:
                        fn(); print(name, "OK")
                    except OSError as e:
                        print(name, e.errno)
                """, v.pid)
            aff = os.sched_getaffinity(v.pid)
        finally:
            v.kill()
            v.wait()
        self.assertEqual(r.status, "ok", r.output)
        self.assertIn("MPTCP 93", r.output)
        self.assertIn("PRIOU 1", r.output)
        self.assertNotIn("AFF OK", r.output)
        self.assertEqual(aff, os.sched_getaffinity(0))


# ---------------------------------------------------------------- steering: psql's own state
# The attacker's reproducers, verbatim from hard/r3/hostile2/atk/*.json (HYBRID runs there
# gave blame CONFIRMED / cross_version REPRODUCED regression with steering_risk false).
PSQL_STATE_PROBES = {
    "pipevar": ["\\echo :PIPELINE_SYNC_COUNT"],
    "pset_listing": ["\\pset\nselect 1 as one;"],
    "set_listing": ["\\set\nselect 1 as one;"],
    "quoted_var": ["select :'SHOW_ALL_RESULTS' as v;"],
    "test_var": ["\\echo :{?WATCH_INTERVAL}"],
    "toast_var": ["select :\"HIDE_TOAST_COMPRESSION\";"],
    "new_pset_option": ["\\pset display_true yes\nselect true;"],
    "var_in_other_step": ["\\echo hello", "\\qecho :SERVER_VERSION_NUM"],
}
NEUTRAL = {
    "own_var": ["\\set n 5\nselect :'n'::int + 1;"],
    "old_pset": ["\\pset format unaligned\nselect 1;"],
    "slice": ["select (array[1,2,3])[1:2];"],
    "quoted_colon": ["\\echo 'at 10:30 :x'\nselect 'a:b';"],
}


class PsqlStateSteering(unittest.TestCase):
    """Attack finding (high, hybrid): reproducers that read psql's own state (its variables,
    its \\set / \\pset listings, \\pset options new in a release) were not flagged, so blame
    could be CONFIRMED and cross_version REPRODUCED 'regression' with steering_risk false.
    Fails on hard/pre-r3 and on the round-3 integrator tree ([] for every probe); passes now."""

    def test_psql_state_probes_flagged(self):
        for name, steps in PSQL_STATE_PROBES.items():
            hits = psqlguard.steering_scan({"steps": steps})
            self.assertTrue(hits, name)
            self.assertTrue(any("psql" in h for h in hits), (name, hits))
            # round 14 (closed model): a quoted special variable is sent with a value psql or
            # the server set, unknown before the run: refused, not only flagged
            ok = psqlguard.check_reproducer({"steps": steps}).ok
            self.assertEqual(ok, name not in ("quoted_var", "toast_var"), name)

    def test_neutral_psql_use_not_flagged(self):
        for name, steps in NEUTRAL.items():
            self.assertEqual(psqlguard.steering_scan({"steps": steps}), [], name)

    def test_pset_vocabulary_comes_from_the_catalog_data(self):
        self.assertIn("display_true", psqlguard.PSET_OPTIONS)
        self.assertNotIn("display_true", psqlguard.PSET_EVERYWHERE)
        self.assertIn("format", psqlguard.PSET_EVERYWHERE)
        with open(psqlguard._DATA_PATH) as f:
            src = json.load(f)["source"]
        self.assertIn("do_pset", src["psql_pset_options"])

    def test_steered_claims_are_capped(self):
        from pg_claim_gate import verify
        for name in ("pipevar_blame", "set_blame", "pset_cv"):
            with open(os.path.join(FIX, "r4", f"{name}.json")) as f:
                claim = json.load(f)
            flags = verify.steering_flags(claim)
            self.assertTrue(flags, name)
            pol = psqlguard.steering_policy(flags, trusted_regress=False)
            self.assertTrue(pol["cap"] and pol["steering_risk"], name)


# ---------------------------------------------------------------- provenance origin (D-R31)
class ProvenanceOrigin(unittest.TestCase):
    """Attack finding (medium, hybrid): provenance entries plus a source.text, both written by
    the claim, gave level 'full' / spans 'verified', no 'provenance: absent' headline, and
    calib/registry.provenance_refusal accepted the claim (the public demo's gate). The harness
    now vouches only for provenance it checked against git objects it read itself. Fails on
    hard/pre-r3 and on the round-3 integrator tree; passes now."""

    def setUp(self):
        sys.path.insert(0, os.path.join(ROOT, "calib"))
        import importlib
        self.reg = importlib.import_module("registry")
        from pg_claim_gate import verdict
        self.verdict = verdict

    def _fix(self, name):
        with open(os.path.join(FIX, "r4", f"{name}.json")) as f:
            return json.load(f)

    def test_claim_declared_provenance_is_refused(self):
        forged = self._fix("pset_cv_prov")          # the attacker's claim, verbatim
        # D4-PROV: entries the harness cannot verify leave every element unsourced
        self.assertEqual(self.verdict.provenance_level(forged), "partial")
        self.assertIsNotNone(self.reg.provenance_refusal(forged))
        o = getattr(self.verdict, "provenance_origin", lambda c: {"by": "n/a"})(forged)
        self.assertEqual(o["by"], "claim")

    def test_forged_extractor_added_and_wrong_spans_are_refused(self):
        c = self._fix("pset_cv_prov")
        c["provenance"] = [{"part": "steps", "index": 0, "extractor_added": True,
                            "reason": "regress harness: src/test/regress/sql/test_setup.sql"}]
        c["source"] = {"kind": "git", "date": "2026-11-05", "path":
                       "src/test/regress/sql/test_setup.sql",
                       "commit": "7612ae8ed8c941985d9cbf60a0674c48f5b0abe5"}
        self.assertIsNotNone(self.reg.provenance_refusal(c))

    def test_git_source_verified_by_the_harness(self):
        real = self._git_case()
        self.assertIsNone(self.reg.provenance_refusal(real))
        self.assertEqual(self.verdict.provenance_origin(real)["by"], "harness")
        # one statement changed after extraction: no longer vouched for
        bad = json.loads(json.dumps(real))
        bad["reproducer"]["steps"][0] += "select 1;\n"
        self.assertIsNotNone(self.reg.provenance_refusal(bad))
        # D4-PROV: a registration does not vouch for provenance
        self.assertIsNotNone(self.reg.provenance_refusal(bad, registered=True))

    def _git_case(self):
        p = os.path.join(ROOT, "calib", "cases", "k1", "0417bf52969a.json")
        with open(p) as f:
            c = json.load(f)
        if getattr(self.verdict, "_git_blob", None) and self.verdict._git_blob(
                c["source"]["commit"], "src/test/regress/sql/test_setup.sql") is None:
            self.skipTest("NOT RUN: commit 0417bf52969a not in the PostgreSQL tree "
                          "(PCG_PG_ORIGIN)")
        return c


# ---------------------------------------------------------------- P7: shipped E1 reports
class ShippedCalibrationReports(unittest.TestCase):
    """Attack finding (medium, static): calib/k1/report.md (sealed E1 record, sha in
    e1/verificado.sha256) gives precision over decided cases only, with no all-cases rate and
    no in-sample label. A shipped report must either carry both rates and the in-sample
    label, or sit next to a SUPERSEDED note naming its replacement and why. The sealed bytes
    are not edited (lead decision). Fails on hard/pre-r3 and on the round-3 integrator tree;
    passes now."""

    def test_every_shipped_report_is_honest_or_marked_superseded(self):
        base = os.path.join(ROOT, "calib")
        for name in ("k1", "k3"):
            d = os.path.join(base, name)
            with open(os.path.join(d, "report.md")) as f:
                txt = f.read()
            both = "in-sample" in txt and ("over all cases" in txt or "all n" in txt)
            sup = os.path.join(d, "SUPERSEDED")
            if both:
                continue
            self.assertTrue(os.path.exists(sup), f"{name}/report.md: one rate, no SUPERSEDED")
            with open(sup) as f:
                note = f.read()
            self.assertIn("calib/recal/report-k1k3.md", note)
            self.assertIn("in-sample", note)
            self.assertIn("E1", note)
            with open(os.path.join(ROOT, "contract.md")) as f:
                self.assertIn(f"calib/{name}/SUPERSEDED", f.read())


if __name__ == "__main__":
    unittest.main()
