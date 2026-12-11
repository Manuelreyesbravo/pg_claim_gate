# SPDX-License-Identifier: Apache-2.0
"""End-to-end tests of run.py + runner_inner.py against a real install.
Run: python3 -m unittest tests.test_runner   (PCG_TEST_PGBIN=<bindir>, default ~/pg19/bin)"""
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pg_claim_gate import oracles, run, runner_inner, sandbox  # noqa: E402

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
from tests import _live  # noqa: E402
HAVE_PG = _live.live_ok(PGBIN)
LIVE_WHY = _live.live_why(PGBIN)
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "runner")


def claim(steps, setup=(), oracle=None, **rep):
    return {"reproducer": {"kind": "sql", "setup": list(setup), "steps": list(steps), **rep},
            "oracle": oracle or {"kind": "error_absent"}}


def go(c, install=None, **kw):
    return run.run_claim(c, install or run.LocalInstall(PGBIN), **kw)


class Validation(unittest.TestCase):
    """Refusals that happen before anything runs (no install needed)."""

    def test_disallowed_meta_command_is_setup_error_before_running(self):
        r = go(claim(["select 1;", "\\! id"]), run.LocalInstall("/nonexistent/bin"))
        self.assertEqual(r.status, "setup_error")
        self.assertIn("meta-command not allowed: \\!", r.detail)
        self.assertEqual(r.sandbox, {})            # never reached the sandbox

    def test_regress_mode_rejection_is_not_expressible(self):
        r = go(claim(["\\! id"], mode="regress"), run.LocalInstall("/nonexistent/bin"),
               trusted_regress=True)
        self.assertEqual(r.status, "setup_error")
        self.assertTrue(r.detail.startswith("NOT_EXPRESSIBLE: "), r.detail)

    def test_reserved_and_unlisted_settings(self):
        for settings, why in [({"logging_collector": "on"}, "reserved"),
                              ({"port": 1}, "reserved"),
                              ({"shared_preload_libraries": "bicho"}, "not allowed"),
                              ({"log_min_messages": "fatal"}, "would hide"),
                              ({"log_min_messages": "log"}, "would hide"),
                              ({"log_min_messages": "warning, backend:error"}, "would hide"),
                              ({"standard_conforming_strings": "off"}, "reserved"),
                              ({"work_mem": "1MB\nport = 1"}, "newline"),
                              ({"bad name": "1"}, "not allowed")]:
            r = go(claim(["select 1;"], settings=settings), run.LocalInstall("/nonexistent/bin"))
            self.assertEqual(r.status, "setup_error", settings)
            self.assertIn(why, r.detail)

    def test_conf_value_quoting(self):
        self.assertEqual(runner_inner.conf_value("a'b\\c"), "'a''b\\\\c'")
        self.assertEqual(runner_inner.conf_value(True), "'on'")

    def test_needs_terminator(self):
        self.assertTrue(runner_inner.needs_terminator("select 1"))
        self.assertTrue(runner_inner.needs_terminator("select 1 -- c\n-- d"))
        self.assertFalse(runner_inner.needs_terminator("select 1;\n-- d\n"))
        self.assertFalse(runner_inner.needs_terminator("select 1 \\gx"))
        self.assertFalse(runner_inner.needs_terminator("\\echo x"))


@unittest.skipUnless(HAVE_PG, LIVE_WHY)
class DefaultMode(unittest.TestCase):

    def test_positive_control_rendering_and_errors(self):
        r = go(claim(["select 40 + 2 as answer;", "select * from generate_series(1,3);",
                      "select 1/0;", "create table t(a int);"]))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual([s.output for s in r.steps[:2]], ["42\n", "1\n2\n3\n"])
        self.assertEqual(r.steps[2].errors[0]["sqlstate"], "22012")
        self.assertEqual(r.steps[2].sqlstate, "22012")
        self.assertEqual(r.steps[3].output, "CREATE TABLE\n")       # -A -t keeps command tags
        self.assertNotIn("@@pcg", "".join(s.output for s in r.steps))
        self.assertTrue(r.server_version)
        self.assertRegex(r.raw_sha256, r"^[0-9a-f]{64}$")
        self.assertGreaterEqual(r.sandbox["landlock_abi"], 4)
        # log_error_verbosity=verbose (P2) puts the SQLSTATE and a LOCATION line in the log
        self.assertIn("ERROR:  22012: division by zero", r.log_steps)
        self.assertIn("LOCATION:  int4div, int.c:", r.log_steps)

    def test_one_session_for_all_steps(self):
        r = go(claim(["create temp table tt as select 7 as v;", "set work_mem = '3MB';",
                      "select v from tt;", "show work_mem;"]))
        self.assertEqual([s.output for s in r.steps[2:]], ["7\n", "3MB\n"])

    def test_step_without_semicolon(self):
        r = go(claim(["select 5", "select 6;"]))
        self.assertEqual([s.output for s in r.steps], ["5\n", "6\n"])

    def test_claim_settings_reach_the_server(self):
        r = go(claim(["show work_mem;", "show jit;", "show timezone;"],
                     settings={"work_mem": "7MB", "jit": False}))
        self.assertEqual([s.output for s in r.steps], ["7MB\n", "off\n", "UTC\n"])

    def test_invalid_claim_setting_is_setup_error(self):
        r = go(claim(["select 1;"], settings={"work_mem": "lots"}))
        self.assertEqual(r.status, "setup_error", r.detail)
        self.assertIn("server did not start", r.detail)

    def test_missing_extension_is_setup_error(self):
        r = go(claim(["select 1;"], extensions=["no_such_ext"]))
        self.assertEqual(r.status, "setup_error")
        self.assertIn("extension", r.detail)

    def test_extensions_are_created(self):
        r = go(claim(["select extname from pg_extension where extname = 'pg_trgm';"],
                     extensions=["pg_trgm"]))
        self.assertEqual(r.steps[0].output, "pg_trgm\n")

    def test_setup_policy_fatal_default(self):
        r = go(claim(["select 1;"], setup=["create table s(a int);", "select * from nope;",
                                           "create table never(a int);"]))
        self.assertEqual(r.status, "setup_error")
        self.assertIn("setup[1]", r.detail)
        self.assertEqual(r.setup_errors[0]["sqlstate"], "42P01")
        self.assertEqual(r.steps, [])

    def test_setup_policy_record(self):
        r = go(claim(["select count(*) from pg_class where relname in ('s', 'later');"],
                     setup=["create table s(a int);", "select * from nope;",
                            "create table later(a int);"], setup_policy="record"))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.setup_errors[0]["sqlstate"], "42P01")
        self.assertEqual(r.steps[0].output, "2\n")

    def test_setup_errors_are_outside_the_log_window(self):
        r = go(claim(["select 1;"], setup=["select * from setup_only_table;"],
                     setup_policy="record"))
        self.assertIn("setup_only_table", "".join(e["message"] for e in r.setup_errors))
        self.assertNotIn("setup_only_table", r.log_steps)

    def test_timeout(self):
        r = go(claim(["select pg_sleep(30);"], timeout_s=3))
        self.assertEqual(r.status, "timeout", r.detail)

    def test_forged_marker_lines_do_not_split_steps(self):
        r = go(claim(["select '@@pcg-step-end 0';", "select 'x';"]))
        self.assertEqual(r.steps[0].output, "@@pcg-step-end 0\n")
        self.assertEqual(r.steps[1].output, "x\n")

    def test_keep_dir_copies_artefacts_not_pgdata(self):
        keep = tempfile.mkdtemp(prefix="pcg-keep-", dir="/dev/shm")
        try:
            go(claim(["select 1;"]), keep_dir=keep)
            names = set(os.listdir(keep))
            self.assertTrue({"result.json", "steps.out", "server.log"} <= names)
            self.assertNotIn("data", names)
            # run.json carries the marker nonce: the runner unlinks it before any step runs
            self.assertNotIn("run.json", names)
        finally:
            shutil.rmtree(keep, ignore_errors=True)


@unittest.skipUnless(HAVE_PG, LIVE_WHY)
class RegressMode(unittest.TestCase):
    """Rendering and environment exactly like pg_regress, without regress.so (the full
    test_setup.sql replay needs builds.py's regress assets: left to integration)."""

    def setUp(self):
        self.rdir = tempfile.mkdtemp(prefix="pcg-regress-assets-", dir="/dev/shm")
        os.makedirs(os.path.join(self.rdir, "data"))
        with open(os.path.join(self.rdir, "data", "t.data"), "w") as f:
            f.write("1\tone\n2\ttwo\n")
        self.inst = run.LocalInstall(PGBIN, regress_dir=self.rdir)

    def tearDown(self):
        shutil.rmtree(self.rdir, ignore_errors=True)

    def go(self, c, install=None, **kw):
        # regress mode is admitted only for harness-extracted claims (--trusted-regress)
        return go(c, install or self.inst, trusted_regress=True, **kw)

    def test_regress_mode_does_not_precreate_extensions(self):
        # like pg_regress: the contrib test's own CREATE EXTENSION must not find it created
        r = self.go(claim(["CREATE EXTENSION pg_trgm;", "SELECT count(*) FROM pg_extension "
                      "WHERE extname = 'pg_trgm';"], mode="regress", extensions=["pg_trgm"]),
               self.inst)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.steps[0].output, "CREATE EXTENSION pg_trgm;\n")
        self.assertIn(" 1\n(1 row)", r.steps[1].output)

    def test_regress_mode_module_that_is_not_an_extension(self):
        r = self.go(claim(["LOAD 'auto_explain';"], mode="regress", extensions=["auto_explain"]),
               self.inst)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.steps[0].output, "LOAD 'auto_explain';\n")

    def test_regress_mode_missing_module_is_setup_error(self):
        r = self.go(claim(["SELECT 1;"], mode="regress", extensions=["no_such_module"]), self.inst)
        self.assertEqual(r.status, "setup_error")
        self.assertIn("module not available: no_such_module", r.detail)

    def test_binaries_use_the_install_libpq(self):
        # RUNPATH names the constant build prefix; the runner points the loader at <prefix>/lib
        self.assertEqual(runner_inner.install_libdir("/x/inst/abc/bin/"), "/x/inst/abc/lib")
        r = self.go(claim(["\\getenv v LD_LIBRARY_PATH\n\\echo :v\n"], mode="regress"), self.inst)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertIn(os.path.join(os.path.dirname(os.path.normpath(PGBIN)), "lib"),
                      r.steps[0].output)

    def test_echo_rendering_like_pg_regress(self):
        r = self.go(claim(["SELECT 1 AS x;", "SELECT * FROM nope;"], mode="regress"), self.inst)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.steps[0].output, "SELECT 1 AS x;\n x \n---\n 1\n(1 row)\n\n")
        self.assertEqual(r.steps[1].output, "SELECT * FROM nope;\n"
                         "ERROR:  relation \"nope\" does not exist\n"
                         "LINE 1: SELECT * FROM nope;\n"
                         "                      ^\n")
        # SQLSTATE recovered from psql's :SQLSTATE (no VERBOSITY verbose in regress mode)
        self.assertEqual(r.steps[1].errors[0]["sqlstate"], "42P01")
        self.assertNotIn("@@pcg", r.steps[0].output + r.steps[1].output)

    def test_database_and_session_settings(self):
        r = self.go(claim(["SELECT current_database(), current_setting('bytea_output'), "
                      "current_setting('timezone_abbreviations'), current_setting('lc_monetary'),"
                      " current_setting('lc_numeric'), current_setting('lc_time'), "
                      "current_setting('lc_messages'), current_setting('IntervalStyle'), "
                      "current_setting('TimeZone'), current_setting('DateStyle'), "
                      "current_setting('application_name');"], mode="regress"), self.inst)
        out = r.steps[0].output.splitlines()[3]
        cells = [c.strip() for c in out.split("|")]
        self.assertEqual(cells, ["regression", "hex", "Default", "C", "C", "C", "C",
                                 "postgres_verbose", "America/Los_Angeles", "Postgres, MDY",
                                 "pg_regress"])

    def test_pg_regress_env_and_data_files(self):
        setup = ["\\getenv abs_srcdir PG_ABS_SRCDIR\n\\getenv libdir PG_LIBDIR\n"
                 "\\getenv dlsuffix PG_DLSUFFIX\n\\getenv abs_builddir PG_ABS_BUILDDIR\n"
                 "\\set filename :abs_srcdir '/data/t.data'\n"
                 "CREATE TABLE t (a int, b text);\nCOPY t FROM :'filename';\n"
                 "\\set outfile :abs_builddir '/results/t.out'\n"
                 "COPY t TO :'outfile';\n"]
        steps = ["\\getenv abs_srcdir PG_ABS_SRCDIR\n\\getenv libdir PG_LIBDIR\n"
                 "\\getenv dlsuffix PG_DLSUFFIX\n"
                 "SELECT :'abs_srcdir' = :'libdir' AS same, :'dlsuffix' AS suffix;",
                 "SELECT count(*) FROM t;"]
        r = self.go(claim(steps, setup=setup, mode="regress"), self.inst)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.setup_errors, [])
        self.assertIn(" t    | .so\n", r.steps[0].output)
        self.assertIn("     2\n", r.steps[1].output)

    def test_setup_policy_defaults_to_record(self):
        r = self.go(claim(["SELECT 1;"], setup=["SELECT * FROM nope;"], mode="regress"), self.inst)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.setup_errors[0]["message"], 'relation "nope" does not exist')

    def test_connect_to_local_database(self):
        r = self.go(claim(["CREATE DATABASE other;", "\\c other\nSELECT current_database();"],
                     mode="regress"), self.inst)
        self.assertIn(" other\n", r.steps[1].output)


class ReviewValidation(unittest.TestCase):
    def test_cpu_limit_above_wall_clock(self):
        spec = {"timeout_s": 600.0}
        lim = run.default_limits(spec, run.LocalInstall("/nonexistent/bin"))
        self.assertGreater(lim.cpu_s, lim.wall_s)

    def test_corruption_is_a_keyword_not_a_claim_key(self):
        c = claim(["select 1;"])
        inst = run.LocalInstall("/nonexistent/bin")
        self.assertFalse(run.build_spec(dict(c, _run_corruption=True), inst, "n")["corruption"])
        self.assertTrue(run.build_spec(c, inst, "n", corruption=True)["corruption"])

    def test_read_artifact_refuses_links(self):
        d = tempfile.mkdtemp(prefix="pcg-art-", dir="/dev/shm")
        try:
            with open(os.path.join(d, "f"), "w") as f:
                f.write("x")
            os.symlink(os.path.abspath(__file__), os.path.join(d, "s"))
            os.link(os.path.join(d, "f"), os.path.join(d, "h"))
            os.mkfifo(os.path.join(d, "p"))
            self.assertIsNone(run.read_artifact(d, "missing"))
            for name in ("s", "h", "p"):
                with self.assertRaises(run.UnsafeArtifact, msg=name):
                    run.read_artifact(d, name)
            os.unlink(os.path.join(d, "h"))
            self.assertEqual(run.read_artifact(d, "f"), b"x")
        finally:
            shutil.rmtree(d, ignore_errors=True)


@unittest.skipUnless(HAVE_PG, LIVE_WHY)
class ReviewEndToEnd(unittest.TestCase):

    def test_step_cannot_replace_server_log_or_steps_out(self):
        # Formerly done through COPY ... TO PROGRAM (now no program can run) or COPY ... TO a
        # file: the server's nested domain may write only data/, sock/ and build/, so both
        # fail with EACCES from the kernel and the run stays intact.
        # Round 16 (outside run 20261107T025518Z, F3): COPY TO needs an absolute path and the
        # run dir is random, so the old steps built it at run time (EXECUTE format(...)), which
        # default mode refuses since round 13. lo_export opens a relative path from the
        # server's cwd (its data directory) with the same O_CREAT|O_TRUNC write, so the same
        # two files are attacked by a default-mode superuser report with literal text only.
        me = os.path.abspath(__file__)
        r = go(claim([f"COPY (select 1) TO PROGRAM 'ln -sf {me} ../server.log';",
                      # the large object first, as its own statement: lo_export reads it
                      # under the statement's snapshot (one made in the same statement is not
                      # there yet, and the open of the file would never be tried)
                      "select lo_from_bytea(4242001, convert_to('TRAP: failed "
                      "Assert(\"forged\")' || chr(10), 'UTF8')) is not null;\n"
                      "select lo_export(4242001, '../server.log');",
                      "select lo_from_bytea(4242002, '\\x310a'::bytea) is not null;\n"
                      "select lo_export(4242002, '../steps.out');",
                      "select 1;"], superuser=True))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertIn("could not execute", " ".join(e["message"] for e in r.steps[0].errors))
        for i in (1, 2):
            msgs = " ".join(e["message"] for e in r.steps[i].errors)
            self.assertIn("Permission denied", msgs, r.steps[i].output)   # EACCES from Landlock
        self.assertEqual(r.steps[3].output.strip(), "1")

    def test_step_overwriting_the_server_log_is_log_tampered(self):
        # Round 16c (verify-r16b kit W3): the test above writes ../server.log, a file that does
        # not exist. The server's own domain must write log/ (the collector), so a superuser
        # step CAN truncate log/server.log; Runner.log_mark sees the shrink at the steps end.
        r = go(claim(["select 1/0;",
                      "select lo_from_bytea(4242006, convert_to('x' || chr(10), 'UTF8')) "
                      "is not null;\nselect lo_export(4242006, '../log/server.log');",
                      "select 1;"],
                     oracle={"kind": "error_present", "sqlstate": "22012", "step": 0},
                     superuser=True))
        self.assertEqual(r.status, run.LOG_TAMPERED, r.detail)
        self.assertIn("log/server.log", r.detail)

    def test_unprivileged_by_default(self):
        r = go(claim(["select rolsuper from pg_roles where rolname = current_user;",
                      "COPY (select 1) TO '/dev/null';"]))
        self.assertEqual(r.steps[0].output.strip(), "f")
        self.assertEqual([e["sqlstate"] for e in r.steps[1].errors], ["42501"])

    def test_echo_without_newline_keeps_the_step(self):
        r = go(claim(["\\echo -n hello", "select 2;"],
                     oracle={"kind": "error_absent", "step": 0}))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual([s.executed for s in r.steps], [True, True])
        self.assertEqual((r.steps[0].output, r.steps[1].output), ("hello\n", "2\n"))

    def test_cpu_limit_kill_is_resource_not_crash(self):
        c = claim(["do $$ begin loop end loop; end $$;"], oracle={"kind": "crash"},
                  timeout_s=60)
        r = go(c, limits=sandbox.Limits(wall_s=120, cpu_s=4))
        self.assertEqual(r.status, "resource", r.detail)
        self.assertIn("terminated by signal", r.detail)
        o = oracles.evaluate(c, r)
        self.assertEqual((o.fired, o.reason), (None, "resource"))

    def test_corruption_keyword_runs_the_phase(self):
        r = go(claim(["create table t(a int primary key);"]), corruption=True)
        self.assertTrue(r.corruption["ran"], r.corruption)


# ---------------------------------------------------------------- E1 hardening (runner package)
# Each test below fails against the E1 freeze and passes with the hardened runner.

class FakePsql:
    """Stands in for subprocess.Popen inside runner_inner: records argv, env and the script
    of every psql session and answers from captured real outputs (tests/fixtures/runner)."""
    calls: list = []
    listing = ""

    def __init__(self, argv, stdin=None, stdout=None, stderr=None, env=None, preexec_fn=None,
                 **kw):
        self.argv, self.env, self.returncode = list(argv), dict(env or {}), 0

    @classmethod
    def answer(cls, script: str) -> str:
        if "pg_db_role_setting" in script:     # the real snapshot line (X04)
            return _fixture("r3/drs.out")
        if "pg_class" in script:
            return cls.listing
        if "SHOW server_version" in script:
            return "19beta2\n"
        out = []
        for line in script.splitlines():       # echo the harness markers, run nothing
            if line.startswith("\\echo "):
                out.append(line[6:].replace(":SQLSTATE", "00000"))
        return "\n".join(out) + "\n"

    def communicate(self, input=None, timeout=None):
        script = (input or b"").decode()
        FakePsql.calls.append({"argv": self.argv, "env": self.env, "script": script})
        return self.answer(script).encode(), None

    def poll(self):
        return 0

    def kill(self):
        pass


class _AlivePM:
    pid = 4242

    def poll(self):
        return None


def _fixture(name: str) -> str:
    with open(os.path.join(FIXTURES, name)) as f:
        return f.read()


class RunnerHardening(unittest.TestCase):
    """R02, R05, R07, R30 (hardening-e1.md 2.2) and X01/X03/X04. No install needed."""

    def runner(self, **spec):
        d = tempfile.mkdtemp(prefix="pcg-hard-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, d, True)
        base = {"nonce": "0123456789abcdef", "bindir": "/nonexistent/bin", "mode": "default",
                "setup": [], "steps": ["select 1;"], "settings": {}, "extensions": [],
                "timeout_s": 5, "differential": None, "corruption": False, "env": {}}
        base.update(spec)
        return runner_inner.Runner(base, d)

    def harness_calls(self, listing: str):
        FakePsql.calls, FakePsql.listing = [], listing
        r = self.runner(corruption=True)
        with mock.patch.object(runner_inner.subprocess, "Popen", FakePsql):
            self.assertTrue(r.create_db())
            n_setup = len(FakePsql.calls)
            r.pm = _AlivePM()
            r.corruption()
        return FakePsql.calls[:n_setup], FakePsql.calls[n_setup:], r

    def test_corruption_sql_qualified(self):
        # R02: every amcheck/pg_visibility call is pcg_harness-qualified with '<oid>'::regclass
        # and the session pins search_path (E1: bare verify_heapam(16385) in the reporter's db).
        _setup, phase, r = self.harness_calls(_fixture("r3/corr_list_oid.out"))
        checks = [c for c in phase if "verify_heapam" in c["script"]]
        self.assertEqual(len(checks), 1, [c["script"][:200] for c in phase])
        script = checks[0]["script"]
        calls = re.findall(r"([\w.]*?)(verify_heapam|pg_check_visible|pg_check_frozen|"
                           r"bt_index_check)\(([^,)]*)", script)
        self.assertGreaterEqual(len(calls), 10)
        for schema, fn, arg in calls:
            self.assertEqual(schema, "pcg_harness.", (fn, arg))
            self.assertRegex(arg, r"^'\d+'::regclass$", fn)
        for c in phase:                       # every harness session of the phase is pinned
            self.assertIn("search_path=pg_catalog", c["env"].get("PGOPTIONS", ""), c["script"])
            self.assertTrue(c["script"].startswith("SET search_path = pg_catalog;"),
                            c["script"][:80])
            self.assertNotIn("CREATE EXTENSION", c["script"])     # X03: not in this phase
        # X02 (runner side): the expression index is checked without heapallindexed
        self.assertRegex(script, r"bt_index_check\('16417'::regclass, false\)")
        self.assertRegex(script, r"bt_index_check\('16410'::regclass, true\)")

    def test_harness_schema_owned_by_postgres(self):
        # R02/X03/X04: postgres owns pcg; pcg_harness is postgres-owned with PUBLIC revoked and
        # holds amcheck/pg_visibility, created before setup (E1: the reporter owns pcg and the
        # extensions are created in the corruption phase, unqualified).
        setup, _phase, _r = self.harness_calls(_fixture("r3/corr_list_oid.out"))
        text = "\n".join(c["script"] for c in setup)
        self.assertIn('CREATE DATABASE "pcg" OWNER "postgres"', text)
        self.assertNotIn('OWNER "pcg_reporter"', text)
        self.assertIn('CREATE SCHEMA "pcg_harness" AUTHORIZATION "postgres"', text)
        self.assertIn('REVOKE ALL ON SCHEMA "pcg_harness" FROM PUBLIC', text)
        for e in ("amcheck", "pg_visibility"):
            self.assertIn(f'CREATE EXTENSION "{e}" SCHEMA "pcg_harness"', text)

    def test_corruption_listing_cannot_inject_sql(self):
        # X01: a relation name with a newline, '|' and SQL text (real E1 and round-1 listings
        # of such a table) must not put a statement into the superuser session. Round 3: the
        # listing carries no name at all (oid|relkind|bool|bool); a line that carries one, in
        # either older format, is refused, never interpolated.
        for listing in (_fixture("corr_list_e1.out"), _fixture("corr_list.out"),
                        _fixture("r3/corr_list_oid.out")):
            _setup, phase, r = self.harness_calls(listing)
            for c in phase:
                self.assertNotIn("pg_sleep", c["script"])
        checks, refused = r.corruption_checks(_fixture("r3/corr_list_oid.out"))
        self.assertEqual(refused, [])
        self.assertEqual({c[2] for c in checks}, {c[1] for c in checks})
        for old, n in (("corr_list.out", 6), ("corr_list_e1.out", 8)):
            checks, refused = r.corruption_checks(_fixture(old))
            self.assertEqual((checks, len(refused)), ([], n), old)

    def test_debug_lines_are_not_corruption_findings(self):
        # Round-2 attack: settings {client_min_messages: debug1} reach postgresql.conf, so the
        # superuser check session printed bt_index_check's own DEBUG lines, and the E1 and
        # round-1 parsers took every such line for a finding (self_evident corruption on a
        # healthy build). Now the phase pins client_min_messages and only token rows count.
        debug = _fixture("corr_debug1.out")

        class DebugPsql(FakePsql):
            @classmethod
            def answer(cls, script):
                out = super().answer(script)
                if "bt_index_check" not in script or "pg_class" in script:
                    return out
                lines = []
                for ln in out.splitlines():     # the check's DEBUG output inside each block
                    lines.append(ln)
                    if "-cb " in ln:
                        lines.append(debug.rstrip("\n"))
                return "\n".join(lines) + "\n"

        DebugPsql.calls, DebugPsql.listing = [], _fixture("r3/corr_list_oid.out")
        r = self.runner(corruption=True)
        with mock.patch.object(runner_inner.subprocess, "Popen", DebugPsql):
            self.assertTrue(r.create_db())
            n = len(DebugPsql.calls)
            r.pm = _AlivePM()
            r.corruption()
        c = r.res["corruption"]
        self.assertEqual(c["findings"], [])
        self.assertTrue(c["checked"], c)
        for call in DebugPsql.calls[n:]:
            self.assertIn("client_min_messages=warning", call["env"].get("PGOPTIONS", ""))
            self.assertIn("SET client_min_messages = warning;", call["script"][:200])

    def test_x09_settings_reserved(self):
        # X09 remainder: allow_system_table_mods and backtrace_functions shape evidence, and a
        # server-default client_encoding sets the encoding psql starts lexing in
        for k in ("allow_system_table_mods", "backtrace_functions", "client_encoding"):
            with self.assertRaises(runner_inner.SpecError, msg=k):
                runner_inner.validate_settings({k: "on"})
        self.assertEqual(runner_inner.validate_settings({"work_mem": "64kB"}),
                         ["work_mem = '64kB'"])

    def test_invalid_index_is_not_run(self):
        # an index left invalid by a failed CREATE INDEX CONCURRENTLY cannot be checked: it is
        # listed in not_run (E1 and round 0: silently left out of checked and not_run alike)
        # (round 3: the listing names relations by oid; ui is 16410, ui_ok 16409)
        _setup, phase, r = self.harness_calls(_fixture("r3/corr_list_oid_invalid.out"))
        scripts = "\n".join(c["script"] for c in phase)
        self.assertNotIn("'16410'::regclass", scripts)
        self.assertIn("'16409'::regclass", scripts)
        nr = r.res["corruption"]["not_run"]
        self.assertTrue(any(x["relation"] == "16410" and "invalid" in x["reason"] for x in nr),
                        nr)

    def test_diff_runs_twice_with_gdesc(self):
        # R05: each side's value runs twice and the query is described by \gdesc in a harness
        # block (E1: one value block per side, no describe block).
        r = self.runner(steps=["select g, sum(v) from t group by g"],
                        differential={"kind": "settings", "q": "select g, sum(v) from t group by g",
                                      "settings_a": {"enable_hashagg": True},
                                      "settings_b": {"enable_hashagg": False}})
        # (round 3, X06: each side runs in its own fresh session)
        sessions = dict(r.differential_sessions())
        script = "".join(sessions.values())
        pre = "@@pcg-0123456789abcdef-"
        for side in ("a", "b"):
            begins = re.findall(rf"^\\echo {pre}vb ({side}(?:\.\d)?)$", sessions[side], re.M)
            self.assertEqual(len(begins), 2, (side, begins))
        self.assertEqual(len(re.findall(rf"^\\echo {pre}db ", script, re.M)), 1)
        self.assertIn("group by g\n\\gdesc\n", script)

    def test_diff_float_columns_are_approx(self):
        # R05: a float8 column without oracle.float_digits marks the side approx; a side that
        # disagrees with itself is nondeterministic.
        r = self.runner(differential={"kind": "settings", "q": "select 1",
                                      "settings_a": {"jit": True}, "settings_b": {"jit": False}})
        blocks = {("d", "q"): ("g|integer\nsum|double precision\n", True, "00000"),
                  ("v", "a"): ("3:aa\n", True, "00000"), ("v", "a.2"): ("3:bb\n", True, ""),
                  ("v", "b"): ("3:aa\n", True, "00000"), ("v", "b.2"): ("3:aa\n", True, "")}
        blocks = {k: (v[0].replace("aa", "a" * 32).replace("bb", "b" * 32), v[1], v[2])
                  for k, v in blocks.items()}
        r.collect_differential(blocks, False)
        v = r.res["variants"]
        self.assertTrue(v["a"]["approx"] and v["b"]["approx"])
        self.assertEqual(r.res["nondeterministic"], {"a": True, "b": False})

    def test_fake_error_cannot_take_record(self):
        # R07: step 0 prints 'ERROR:  22012: division by zero', step 1 runs 1/0; the log has
        # one such record (real run, tests/fixtures/runner/fake_error). Step 1 keeps 22012 and
        # step 0's text is dropped (E1: step 0 takes the log line, error_absent fires).
        d = tempfile.mkdtemp(prefix="pcg-hard-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, d, True)
        src = os.path.join(FIXTURES, "fake_error")
        os.makedirs(os.path.join(d, "log"))
        for name in ("result.json", "steps.out", "server.log"):
            shutil.copyfile(os.path.join(src, name), os.path.join(d, name))
        for name in ("server.log", "server.csv"):
            shutil.copyfile(os.path.join(src, name), os.path.join(d, "log", name))
        path = os.path.join(d, "result.json")
        sb = sandbox.SandboxResult(returncode=0, status="ok", output=f"@@pcg-result {path}\n",
                                   truncated=False, wall_s=1.0, backend="landlock")
        r = run._parse(sb, d, {"mode": "default", "flavor": "cassert"})
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual([e["sqlstate"] for e in r.steps[1].errors], ["22012"])
        self.assertEqual(r.steps[0].errors, [])
        self.assertEqual([e["step"] for e in r.evidence["uncorroborated_errors"]], [0])
        e = r.steps[1].errors[0]
        self.assertIn("int.c", e["location"])
        self.assertFalse(e["reporter_made"])
        self.assertIn(e["pid"], r.report_backend_pids)
        c = claim(["x", "y"], oracle={"kind": "error_absent", "step": 1, "sqlstate": "22012"})
        self.assertIs(oracles.evaluate(c, r).fired, False)

    def test_regress_needs_trusted_flag(self):
        # R30: regress mode (superuser) only for harness-extracted claims (E1: any claim).
        inst = run.LocalInstall("/nonexistent/bin")
        for c in (claim(["SELECT 1;"], mode="regress"),
                  claim(["SELECT 1;"], oracle={"kind": "output", "compare": "regress",
                                               "step": 0, "expected": "x"})):
            with self.assertRaises(runner_inner.SpecError) as cm:
                run.build_spec(c, inst, "n")
            self.assertIn("reserved for harness-extracted claims", str(cm.exception))
            spec = run.build_spec(c, inst, "n", trusted_regress=True)
            self.assertEqual((spec["mode"], spec["trusted_regress"]), ("regress", True))
            r = go(c, inst)
            self.assertEqual(r.status, "setup_error")
            self.assertIn("reserved for harness-extracted claims", r.detail)
        self.assertFalse(run.build_spec(claim(["select 1;"]), inst, "n",
                                        trusted_regress=True)["trusted_regress"])


@unittest.skipUnless(HAVE_PG, LIVE_WHY)
class RunnerHardeningLive(unittest.TestCase):

    def test_fake_error_live(self):
        c = claim(["\\echo 'ERROR:  22012: division by zero'", "select 1/0;"],
                  oracle={"kind": "error_absent", "step": 1, "sqlstate": "22012"})
        r = go(c)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual([e["sqlstate"] for e in r.steps[1].errors], ["22012"])
        self.assertEqual(r.steps[0].errors, [])
        self.assertIs(oracles.evaluate(c, r).fired, False)

    def test_raise_is_reporter_made(self):
        r = go(claim(["do $$ begin raise exception using errcode = '22012', "
                      "message = 'division by zero'; end $$;"]))
        e = r.steps[0].errors[0]
        self.assertEqual(e["sqlstate"], "22012")
        self.assertTrue(e["reporter_made"], e)
        self.assertIn("pl_exec.c", e["location"])

    def test_p2_facts_in_result(self):
        r = go(claim(["select 1;"]))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertIsInstance(r.pm_pid, int)
        self.assertFalse(r.postmaster_exited_in_steps)
        self.assertEqual(r.csvlog, "log/server.csv")
        self.assertTrue(r.report_backend_pids)
        self.assertFalse(r.superuser_effective)
        self.assertEqual(r.harness_schema, "pcg_harness")
        users = {x.get("user_name") for x in r.csv_records if x["pid"] in r.report_backend_pids}
        self.assertEqual(users - {""}, {"pcg_reporter"})

    def test_settings_absent_and_float_approx(self):
        c = claim(["select g, sum(v) from t group by g"],
                  setup=["create table t as select g % 3 g, (g * 0.1)::float8 v "
                         "from generate_series(1, 100) g;"],
                  oracle={"kind": "differential", "settings_a": {"enable_hashagg": True},
                          "settings_b": {"enable_hashagg": False, "no_such_guc_x": 1}})
        r = go(c)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.settings_absent, ["no_such_guc_x"])
        self.assertTrue(r.variants["a"]["approx"])
        self.assertEqual(r.variants["b"]["set_error"], "42704")
        self.assertEqual(r.nondeterministic, {"a": False, "b": False})
        c["oracle"]["float_digits"] = 12
        c["oracle"]["settings_b"] = {"enable_hashagg": False}
        r = go(c)
        self.assertFalse(r.variants["a"]["approx"], r.variants["a"])
        self.assertEqual(r.variants["a"]["value"], r.variants["b"]["value"])

    def test_regress_refused_without_flag(self):
        r = go(claim(["SELECT 1;"], mode="regress"))
        self.assertEqual(r.status, "setup_error")
        self.assertEqual(r.sandbox, {})            # never reached the sandbox


if __name__ == "__main__":
    unittest.main()
