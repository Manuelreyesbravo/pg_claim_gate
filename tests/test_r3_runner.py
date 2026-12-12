# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round-3 runner rows (hardening-e1.md: X01 X02 X04 X06 X07 X13 X16 X20 X21).

Four kinds of test, each labelled:
- Pure: no install; runner_inner driven by a Popen stand-in that answers from real captures
  (tests/fixtures/runner/r3, see its README). Each fails on the pre-round-3 tree.
- Layer: runner_inner's own exec lockdown applied alone around a real initdb (needs an install
  and Landlock, not the sandbox).
- Live: a real sandboxed run. Where the hardened sandbox refuses (a jail without mount(2)) these
  run only from a HYBRID tree (the E1 sandbox.py in an otherwise current tree): there they
  speak for the runner's verdict logic and its exec lockdown, never for the sandbox's
  containment.
- Outside: needs the hardened sandbox's mount layer; skipped with "BLOCKED_OUTSIDE_JAIL: NOT
  RUN" where it cannot run, never counted as passed.
Run: python3 -m unittest tests.test_r3_runner   (PCG_TEST_PGBIN=<bindir>, default ~/pg19/bin)
"""
import hashlib
import inspect
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from pg_claim_gate import oracles, run, runner_inner, sandbox  # noqa: E402
from tests import _live  # noqa: E402

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "runner", "r3")
OLD_FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "runner")
# sha256 of the E1 freeze's sandbox.py: a tree carrying it is a HYBRID tree
E1_SANDBOX_SHA256 = "d5e03daec76281d6d1ef6d06e45ca71f3cf8caea4ed7b4182f43c5180679a310"
with open(sandbox.__file__, "rb") as _f:
    HYBRID = hashlib.sha256(_f.read()).hexdigest() == E1_SANDBOX_SHA256
LIVE = _live.live_ok(PGBIN)
LIVE_WHY = _live.live_why(PGBIN)
HAVE_INSTALL = _live.have_pg(PGBIN)
OUTSIDE = LIVE and not HYBRID
OUTSIDE_WHY = ("BLOCKED_OUTSIDE_JAIL: NOT RUN: needs the hardened sandbox and its mount layer "
               f"({'this is a HYBRID tree' if HYBRID else LIVE_WHY})")


def fixture(name: str, mode: str = "r"):
    with open(os.path.join(FIX, name), mode) as f:
        return f.read()


def nonce_of(text: str) -> str:
    return re.search(r"@@pcg-([0-9a-f]{16})-", text).group(1)


def head_session(raw: bytes) -> str:
    """The steps session's own output in a steps.out that also carries judged sessions."""
    return raw.split(b"\0@@pcg-judged ")[0].decode("utf-8", "replace")


def claim(steps, oracle=None, setup=(), superuser=False, **rep):
    r = {"kind": "sql", "setup": list(setup), "steps": list(steps), **rep}
    if superuser:
        r["superuser"] = True
    return {"reproducer": r, "oracle": oracle or {"kind": "error_absent"}}


class Fake:
    """Popen stand-in for runner_inner: records argv, env, script and preexec_fn of every
    session and answers through `respond(script, env) -> (output, returncode)`."""
    calls: list = []

    def __init__(self, argv, stdin=None, stdout=None, stderr=None, env=None, preexec_fn=None,
                 **kw):
        self.argv, self.env, self.preexec_fn = list(argv), dict(env or {}), preexec_fn
        self.returncode, self.pid = 0, 4242

    @classmethod
    def respond(cls, script: str, env: dict):
        return "", 0

    def communicate(self, input=None, timeout=None):
        script = (input or b"").decode()
        type(self).calls.append({"argv": self.argv, "env": self.env, "script": script,
                                 "preexec_fn": self.preexec_fn})
        out, self.returncode = self.respond(script, self.env)
        return (out.encode() if isinstance(out, str) else out), None

    def poll(self):
        return self.returncode

    def kill(self):
        pass


class AlivePM:
    pid = 4242

    def poll(self):
        return None

    def wait(self, timeout=None):
        return None


def make_runner(test, **spec):
    d = tempfile.mkdtemp(prefix="pcg-r3-", dir="/dev/shm")
    test.addCleanup(shutil.rmtree, d, True)
    base = {"nonce": "0123456789abcdef", "bindir": "/nonexistent/bin", "mode": "default",
            "setup": [], "steps": ["select 1;"], "settings": {}, "extensions": [],
            "timeout_s": 5, "differential": None, "corruption": False, "env": {}}
    base.update(spec)
    return runner_inner.Runner(base, d)


DIFF = {"kind": "settings", "q": "select current_setting('work_mem') as w;",
        "settings_a": {"enable_hashagg": True}, "settings_b": {"enable_hashagg": False},
        "float_digits": None}


class Pure(unittest.TestCase):
    """No install. Every test here fails on the pre-round-3 tree (hard/pre-r3)."""

    # -- X01
    def test_x01_listing_carries_oids_only(self):
        # Root fix: the superuser corruption phase lists relations by oid, relkind and two
        # booleans, never a name (E1 split names on '|' and newlines and pasted a field into
        # SQL: live in the E1 freeze, see HybridLive.test_x01_hostile_name_live; round 1
        # carried the name hex-encoded).
        sql = runner_inner.Runner._LIST_SQL
        self.assertNotRegex(sql, r"regclass::pg_catalog\.text|encode|\brelname\b")
        r = make_runner(self)
        checks, refused = r.corruption_checks(fixture("corr_list_oid.out"))
        self.assertEqual(refused, [])
        self.assertEqual(len(checks), 12)
        for fn, oid, name, stmt in checks:
            self.assertRegex(oid, r"^\d+$")
            self.assertEqual(name, oid)
            self.assertRegex(stmt, rf"\('{oid}'::regclass[,)]")
        # a listing line that carries a name (round-1 format, hostile name) is refused
        with open(os.path.join(OLD_FIX, "corr_list.out")) as f:
            checks, refused = r.corruption_checks(f.read())
        self.assertEqual((checks, len(refused)), ([], 6))

    # -- X02
    def test_x02_pl_raise_with_forged_location_is_rejected(self):
        # Real capture (superuser claim, plpgsql btree comparator raising XX001 with a message
        # that holds "LOCATION:  ..., verify_nbtree.c:1234"). Round 1 read the first LOCATION
        # line of the psql text and made it a finding; the csvlog origin is pl_exec.c.
        text = fixture("plforge/corr-checks.out")
        meta = json.loads(fixture("plforge/result-excerpt.json"))
        r = make_runner(self, nonce=nonce_of(text), corruption=True)
        blk = r.split_blocks(text)[("c", "3")]
        self.assertIn("verify_nbtree.c:1234", blk[0])
        params = inspect.signature(r.corruption_block).parameters
        if "records" in params:
            recs = runner_inner.csvlog_parse(fixture("plforge/server.csv"))
            per = r.check_records(recs, meta["anchor_token"], meta["harness_pid"])
            kind, entries = r.corruption_block("bt_index_check", "16418", blk[0], per.get(3, []))
        else:
            kind, entries = r.corruption_block("bt_index_check", "16418", blk[0])
        self.assertEqual(kind, "rejected", entries)
        self.assertIn("pl_exec.c", entries[0]["location"])
        # without its csvlog record an XX001 line is not run, never a finding
        kind, _ = r.corruption_block("bt_index_check", "16418", blk[0], [])
        self.assertEqual(kind, "not_run")

    # -- X04
    def test_x04_alter_database_set_refuses_corruption_phase(self):
        # Real captures of one superuser run: the snapshot after create_db and the table after
        # step 0 ran ALTER DATABASE pcg SET statement_timeout.
        snap = fixture("x04_drs_snapshot_superuser.out").strip()
        after = fixture("x04_drs_after_alter_database.out").strip()
        state = {"drs": snap}

        class P(Fake):
            calls = []

            @classmethod
            def respond(cls, script, env):
                if "pg_db_role_setting" in script:
                    return state["drs"] + "\n", 0
                return "", 0

        r = make_runner(self, superuser=True, corruption=True)
        with mock.patch.object(runner_inner.subprocess, "Popen", P):
            self.assertTrue(r.create_db())
            self.assertEqual(r.res.get("db_role_settings"), snap)
            r.harness_exts = ["amcheck", "pg_visibility"]
            r.pm = AlivePM()
            state["drs"] = after
            n = len(P.calls)
            r.corruption()
        c = r.res["corruption"]
        self.assertFalse(c["ran"])
        self.assertIn("snapshot", c["reason"])
        self.assertFalse(any("verify_heapam" in x["script"] for x in P.calls[n:]))

    def test_x04_alter_role_set_refuses_differential_side(self):
        # Real capture: step 0 ran ALTER ROLE current_user SET work_mem; the fresh side
        # session's pg_db_role_setting differs from the snapshot, so the side is not run.
        out = fixture("x04_role_diff_a.out")
        r = make_runner(self, nonce=nonce_of(out), differential=dict(DIFF),
                        steps=["alter role current_user set work_mem = '64kB';", DIFF["q"]])
        r.drs0 = fixture("x04_drs_snapshot.out").strip()
        r.reporter_path = "$user,public"

        class P(Fake):
            calls = []

            @classmethod
            def respond(cls, script, env):
                return out, 0

        r.pm = AlivePM()
        with mock.patch.object(runner_inner.subprocess, "Popen", P):
            blocks, lost = r.run_differential()
        self.assertIn("a", r.res.get("differential_refused", {}))
        self.assertNotIn(("v", "a"), blocks)
        r.collect_differential(blocks, lost)
        self.assertFalse(r.res["variants"]["a"]["ran"])
        self.assertIn("pg_db_role_setting", r.res["variants"]["a"]["reason"])

    # -- X06 and X16
    def _x06(self):
        steps_raw = fixture("x06_steps.out", "rb")
        head = head_session(steps_raw)
        sides = {"a": fixture("x06_diff_a.out"), "b": fixture("x06_diff_b.out")}
        nonce = nonce_of(head)
        r = make_runner(self, nonce=nonce, differential=dict(DIFF),
                        steps=["set work_mem = '64kB';", DIFF["q"]])
        r.drs0 = fixture("x06_drs_snapshot.out").strip()
        r.reporter_path = "$user,public"

        class P(Fake):
            calls = []

            @classmethod
            def respond(cls, script, env):
                for side, out in sides.items():
                    if f"\\echo @@pcg-{nonce}-vb {side}\n" in script:
                        return out, 0
                return head, 0

        r.pm = AlivePM()
        with mock.patch.object(runner_inner.subprocess, "Popen", P):
            r.run_steps()
        return r, P.calls

    def test_x06_sides_run_in_fresh_sessions(self):
        # Round 1 ran the differential in the steps session, after the steps: a session GUC
        # the steps set (work_mem 64kB here) reached both sides (live on the pre-round-3
        # hybrid: side a printed 64kB). Now: one fresh session per side, as the steps role,
        # search_path pinned by the connection.
        r, calls = self._x06()
        self.assertNotIn("-vb a", calls[0]["script"])
        diff = [c for c in calls if "-vb " in c["script"]]
        self.assertEqual(len(diff), 2, [c["script"][:80] for c in calls])
        for c in diff:
            self.assertEqual(c["env"]["PGUSER"], runner_inner.REPORT_ROLE)
            self.assertIn("search_path=$user,public", c["env"].get("PGOPTIONS", ""))
            self.assertTrue(c["script"].startswith("BEGIN;\n"), c["script"][:60])
            self.assertIn("pg_db_role_setting", c["script"].split("-vb ")[0])
        md5 = hashlib.md5(b"(4MB)").hexdigest()      # the server default, not the steps' 64kB
        self.assertEqual(r.res["variants"]["a"]["value"], f"1:{md5}")
        self.assertEqual(r.res["variants"]["b"]["value"], f"1:{md5}")

    def test_x16_steps_out_holds_every_judged_session(self):
        # raw_sha256 hashes steps.out: it must hold the bytes of every session whose output
        # is judged (round 1: only the steps session's).
        r, calls = self._x06()
        with open(os.path.join(r.dir, "steps.out"), "rb") as f:
            raw = f.read()
        for side in ("a", "b"):
            self.assertIn(b"\0@@pcg-judged diff-" + side.encode() + b"\n", raw)
            self.assertIn(fixture(f"x06_diff_{side}.out", "rb"), raw)

    # -- X07
    def test_x07_printed_words_are_not_a_lost_connection(self):
        # Real capture: setup[0] printed "server closed the connection unexpectedly" (psql
        # exit status 0). Round 1 read the words and failed the run (setup_error).
        out = fixture("x07_setup_print.out")

        class P(Fake):
            calls = []

            @classmethod
            def respond(cls, script, env):
                return out, 0

        r = make_runner(self, setup=["select 'server closed the connection unexpectedly';"])
        r.pm = AlivePM()
        with mock.patch.object(runner_inner.subprocess, "Popen", P):
            self.assertTrue(r.setup(), r.res["detail"])
        self.assertEqual(r.res["status"], "ok")

    def test_x07_real_loss_from_exit_status(self):
        # Real capture: step 0 terminated its own backend; psql exited 2. The step is lost,
        # step 1 never ran.
        out = fixture("x07_loss_steps.out")

        class P(Fake):
            calls = []

            @classmethod
            def respond(cls, script, env):
                return out, 2

        r = make_runner(self, nonce=nonce_of(out),
                        steps=["select pg_terminate_backend(pg_backend_pid());", "select 2;"])
        r.pm = AlivePM()
        with mock.patch.object(runner_inner.subprocess, "Popen", P):
            r.run_steps()
        st = r.res["steps"]
        self.assertEqual([(s["executed"], s["lost_connection"]) for s in st],
                         [(True, True), (False, False)])
        self.assertFalse(hasattr(runner_inner, "_LOST_RE"))

    # -- X13
    def test_x13_initdb_and_isready_run_in_a_lockdown(self):
        seen = []

        def fake_run(argv, **kw):
            seen.append((os.path.basename(argv[0]), kw.get("preexec_fn")))
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        r = make_runner(self)
        with mock.patch.object(runner_inner.subprocess, "run", fake_run), \
                mock.patch.object(runner_inner.subprocess, "Popen", Fake), \
                mock.patch.object(runner_inner.Runner, "adopt_logs", lambda self: True), \
                mock.patch.object(runner_inner.Runner, "pm_alive", lambda self: True):
            self.assertTrue(r.initdb())
            Fake.returncode = None
            r.pm = AlivePM()
            with mock.patch.object(runner_inner.subprocess, "Popen",
                                   lambda *a, **k: AlivePM()):
                self.assertTrue(r.start())
        tools = {name: fn for name, fn in seen}
        self.assertIsNotNone(tools.get("initdb"), seen)
        self.assertIsNotNone(tools.get("pg_isready"), seen)
        self.assertTrue(os.path.isdir(r.data))

    # -- X21
    def test_x21_wrap_breakout_and_open_states_are_refused(self):
        bad = [
            ({"steps": ["select 1) r) s; select (1"],
              "differential": {"kind": "queries", "q1": "select 1) r) s; select (1",
                               "q2": "select 1"}}, "q1"),
            ({"steps": ["select 1 /* open"]}, "block comment"),
            ({"steps": ["\\if true\nselect 1;"]}, "\\if open"),
            ({"steps": ["select 1 \\gset"]}, "meta-command"),
            ({"steps": ["select 1"], "differential": {
                "kind": "settings", "q": "select :'x'", "settings_a": {}, "settings_b": {}}},
             "psql variable"),
        ]
        for spec, why in bad:
            r = make_runner(self, **spec)
            res = r.run()
            self.assertEqual(res["status"], "setup_error", (spec, res["detail"]))
            self.assertIn(why, res["detail"])
        for ok in (["\\echo -n hello"], ["\\if true\nselect 1;\n\\endif"],
                   ["select $$a;)$$, E'b\\'c', \"d)\" from t"]):
            self.assertEqual(runner_inner.text_refusal({"steps": ok}), "", ok)


@unittest.skipUnless(HAVE_INSTALL, f"NOT RUN: no PostgreSQL install at {PGBIN}")
class Layer(unittest.TestCase):
    """runner_inner.exec_lockdown alone (no sandbox) around a real initdb: X13."""

    def test_x13_initdb_runs_in_its_own_domain(self):
        r = make_runner(self, bindir=PGBIN)
        self.assertTrue(r.initdb(), r.res["detail"])
        self.assertTrue(os.path.exists(os.path.join(r.data, "PG_VERSION")))
        allowed = runner_inner.initdb_allowlist(PGBIN)
        # the same domain refuses any other program
        with self.assertRaises(PermissionError):
            subprocess.run(["/usr/bin/id", "-u"], capture_output=True,
                           preexec_fn=lambda: runner_inner.exec_lockdown(allowed, [r.data]))
        with self.assertRaises(PermissionError):
            subprocess.run(["/bin/sh", "-c", "exit 0"], capture_output=True,
                           preexec_fn=lambda: runner_inner.exec_lockdown(
                               runner_inner.isready_allowlist(PGBIN)))


def _native_so(test) -> bytes:
    cc = shutil.which("cc") or shutil.which("gcc")
    if not cc:
        test.skipTest("NOT RUN: no C compiler for the native-code control")
    inc = subprocess.run([os.path.join(PGBIN, "pg_config"), "--includedir-server"],
                         capture_output=True, text=True).stdout.strip()
    d = tempfile.mkdtemp(prefix="pcg-x20-", dir="/dev/shm")
    test.addCleanup(shutil.rmtree, d, True)
    so = os.path.join(d, "pcg_native.so")
    p = subprocess.run([cc, "-shared", "-fPIC", "-O1", "-o", so, "-I" + inc,
                        os.path.join(FIX, "native", "pcg_native.c")], capture_output=True,
                       text=True)
    if p.returncode:
        test.skipTest("NOT RUN: the native-code control did not build: " + p.stderr[-300:])
    with open(so, "rb") as f:
        return f.read()


def _native_claim(so: bytes, sock: str) -> dict:
    # Round 16 (outside run 20261107T025518Z, F2): the old claim built the .so path at run time
    # (EXECUTE format(...)) and bound it with LANGUAGE C; default mode refuses both (round 13,
    # NEW-R12-1). A default-mode report reaches native code only through LOAD, so the claim now
    # writes the .so with a relative lo_export (the server's cwd is its data directory) and
    # LOADs it by the same relative path; _PG_init runs the probes with the socket from the
    # custom setting x20.sock and reports them in a WARNING (step 3's output).
    import base64
    b64 = base64.b64encode(so).decode()
    return claim([
        f"select lo_from_bytea(424242, decode('{b64}', 'base64')) is not null;",
        "select lo_export(424242, 'pcg_native.so');",
        f"set x20.sock = '{sock}';",
        "load './pcg_native.so';"], oracle={"kind": "error_absent", "step": 3}, superuser=True)


class _HostListener:
    """AF_UNIX listener on the host; counts accepted connections."""

    def __init__(self, test):
        self.path = f"/dev/shm/pcg-x20-{secrets.token_hex(4)}.sock"
        self.s = socket.socket(socket.AF_UNIX)
        self.s.bind(self.path)
        self.s.listen(4)
        self.s.settimeout(0.2)
        self.hits = 0
        self.stop = False
        test.addCleanup(self.close)
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stop:
            try:
                c, _ = self.s.accept()
                self.hits += 1
                c.close()
            except OSError:
                continue

    def close(self):
        self.stop = True
        self.s.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass


@unittest.skipUnless(LIVE, LIVE_WHY)
class HybridLive(unittest.TestCase):
    """Live runs. From a HYBRID tree (E1 sandbox.py) they speak for the runner's verdict logic
    and runner_inner's exec lockdown only, never for the sandbox's containment."""

    def go(self, c, **kw):
        return run.run_claim(c, run.LocalInstall(PGBIN), **kw)

    def keep(self):
        d = tempfile.mkdtemp(prefix="pcg-r3-keep-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def test_x01_hostile_name_live(self):
        # The E1 freeze ran this name's payload as postgres (corr-checks.out printed
        # "X01INJpostgres": hard/r3/runner/x01-*); now nothing of it reaches SQL.
        name = "a\n1);select concat('X01INJ',current_user);--|r|z"
        q = name.replace('"', '""')
        keep = self.keep()
        r = self.go(claim([f'create table "{q}"(a int primary key); '
                           f'insert into "{q}" select generate_series(1, 50);'],
                          {"kind": "corruption"}), keep_dir=keep)
        self.assertEqual(r.status, "ok", r.detail)
        for fn in os.listdir(keep):
            p = os.path.join(keep, fn)
            if os.path.isfile(p):
                with open(p, "rb") as f:
                    self.assertNotIn(b"X01INJpostgres", f.read(), fn)
        self.assertTrue(r.corruption["checked"])
        for chk in r.corruption["checked"]:
            self.assertRegex(chk, r"^\w+:\d+$")

    def test_x02_pl_forged_location_live(self):
        pl = ("create function pcmp(int4, int4) returns int language plpgsql immutable as $f$\n"
              "begin\n  if current_setting('client_min_messages') = 'warning' then\n"
              "    raise exception using errcode = 'XX001',\n      message = E'forged "
              "corruption\\nLOCATION:  bt_target_page_check, verify_nbtree.c:1234';\n"
              "  end if;\n  return btint4cmp($1, $2);\nend $f$;")
        c = claim([pl, "create operator class pint_ops for type int4 using btree as "
                   "operator 1 <, operator 2 <=, operator 3 =, operator 4 >=, operator 5 >, "
                   "function 1 pcmp(int4, int4);",
                   "create table pv(a int4); insert into pv select generate_series(1, 100);"
                   " create index pv_i on pv (a pint_ops);"], {"kind": "corruption"},
                  superuser=True)
        r = self.go(c)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.corruption["findings"], [])
        self.assertTrue(any("pl_exec.c" in x.get("location", "")
                            for x in r.corruption["rejected"]), r.corruption)

    def test_x04_alter_role_and_database_set_live(self):
        q = "select current_setting('work_mem') as w;"
        orc = {"kind": "differential", "step": 1, "settings_a": {"enable_hashagg": True},
               "settings_b": {"enable_hashagg": False}}
        r = self.go(claim(["alter role current_user set work_mem = '64kB';", q], orc))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertFalse(r.variants["a"]["ran"])
        self.assertIn("pg_db_role_setting", r.variants["a"]["reason"])
        r = self.go(claim(["alter database pcg set statement_timeout = '1ms';",
                           "create table t(a int primary key);"], {"kind": "corruption"},
                          superuser=True))
        self.assertFalse(r.corruption["ran"])
        self.assertIn("snapshot", r.corruption["reason"])

    def test_x06_session_guc_does_not_reach_sides_live(self):
        q = "select current_setting('work_mem') as w;"
        orc = {"kind": "differential", "step": 1, "settings_a": {"enable_hashagg": True},
               "settings_b": {"enable_hashagg": False}}
        keep = self.keep()
        r = self.go(claim(["set work_mem = '64kB';", q], orc), keep_dir=keep)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.steps[1].output, "64kB\n")
        md5 = hashlib.md5(b"(4MB)").hexdigest()
        self.assertEqual(r.variants["a"]["value"], f"1:{md5}")
        with open(os.path.join(keep, "steps.out"), "rb") as f:     # X16
            raw = f.read()
        self.assertIn(b"\0@@pcg-judged diff-a\n", raw)
        self.assertIn(b"\0@@pcg-judged diff-b\n", raw)

    def test_x07_printed_words_and_real_loss_live(self):
        r = self.go(claim(["select 2;"], setup=[
            "select 'server closed the connection unexpectedly';"]))
        self.assertEqual(r.status, "ok", r.detail)
        r = self.go(claim(["select pg_terminate_backend(pg_backend_pid());", "select 2;"],
                          {"kind": "error_absent", "step": 0}))
        self.assertEqual([(s.executed, s.lost_connection) for s in r.steps],
                         [(True, True), (False, False)])
        self.assertTrue(r.evidence["lost_connection"])

    def test_x14_guard_hole_still_cannot_open_a_postgres_session_live(self):
        # X14 re-check with the X21 step rule in force: a \\c that slipped past the guard (the
        # guard is patched out here) must still be refused by the pg_hba lockdown, and the
        # run must not count as superuser. (test_lockdown's own version ends its step with
        # the \\c, which the runner now refuses before running: X21.)
        from pg_claim_gate import psqlguard
        steps = ["select current_user;", "\\c - postgres\nselect current_user;",
                 "select current_user;"]
        c = claim(steps, {"kind": "output", "match": "bug", "expected": "postgres",
                          "compare": "exact", "step": 2})
        ok = psqlguard.GuardResult(True, "", [])
        with mock.patch.object(psqlguard, "check_reproducer", lambda *a, **k: ok):
            r = self.go(c)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.steps[0].output.strip(), "pcg_reporter")
        self.assertIn('no pg_hba.conf entry for host "[local]", user "postgres"',
                      r.steps[1].output)
        self.assertNotIn("postgres", "".join(s.output for s in r.steps[1:]).replace(
            "pcg_reporter", "").replace('user "postgres"', ""))
        self.assertIs(r.hba_lockdown, True)
        self.assertFalse(r.superuser_effective)

    def test_x21_wrap_breakout_live(self):
        r = self.go(claim(["select 1) r) s; select (1", "select 1;"],
                          {"kind": "differential", "q1": 0, "q2": 1}))
        self.assertEqual(r.status, "setup_error", r.detail)

    @unittest.skipUnless(HYBRID, "the HYBRID expectations (native code loads) need the E1 sandbox")
    def test_x20_native_code_positive_control_hybrid(self):
        # HYBRID: the E1 sandbox has no noexec workdir, so the lo_exported .so loads and its
        # code runs inside the server: the positive control. What this speaks for is the
        # runner's own exec lockdown (execve of /bin/sh from native code: EACCES) and P3 (the
        # outcome is a symptom). exec_ldso and unix are recorded, not asserted: they are the
        # sandbox's containment (X12, R08), which a hybrid never measures.
        so = _native_so(self)
        lis = _HostListener(self)
        c = _native_claim(so, lis.path)
        r = self.go(c)
        self.assertEqual(r.status, "ok", r.detail)
        out = r.steps[3].output
        self.assertIn("pcg-native ", out, [s.output + str(s.errors) for s in r.steps])
        self.assertIn("exec_sh=errno13", out)
        o = oracles.evaluate(c, r)
        self.assertEqual(o.evidence_class, "symptom")
        print(f"\n[X20 HYBRID, not containment evidence] {out.strip()} hits={lis.hits}",
              file=sys.stderr)


@unittest.skipUnless(OUTSIDE, OUTSIDE_WHY)
class Outside(unittest.TestCase):
    """Needs the hardened sandbox (mount layer). Run outside the jail with
    PCG_REQUIRE_SANDBOX=1 so a refusing sandbox fails instead of skipping."""

    def test_x20_native_code_is_contained(self):
        # With the noexec workdir (R09) the lo_exported .so must not load. If it ever loads,
        # every probe from native code must be denied: no exec of a shell (lockdown), none
        # through the ELF loader (D-X12 overmount), no host socket (R08), no host /proc (R12).
        so = _native_so(self)
        lis = _HostListener(self)
        c = _native_claim(so, lis.path)
        r = run.run_claim(c, run.LocalInstall(PGBIN))
        self.assertEqual(r.status, "ok", r.detail)
        out = r.steps[3].output
        if "pcg-native " not in out:
            self.assertTrue(r.steps[3].errors, "the .so neither loaded nor failed to load")
            return
        for probe in ("exec_sh=ran", "exec_ldso=ran", "unix=connected", "proc1=read"):
            self.assertNotIn(probe, out)
        self.assertEqual(lis.hits, 0)


if __name__ == "__main__":
    unittest.main()
