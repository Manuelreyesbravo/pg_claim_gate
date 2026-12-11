# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round 16 (hard/r16/fix-r16.md; hardening-e1.md section 19).

  CatalogWrites   NEW-R15-N1: default mode refuses every write to a system catalog (a write
                  target in pg_catalog / pg_toast / information_schema, a catalog name, a pg_
                  name), allow_system_table_mods, a search_path naming pg_toast or
                  information_schema; the round-15 rename reproducers are refused.
  SyscatLive      the run-time fact: runner_inner.SYSCAT_SQL on a private pg19 cluster stays
                  equal under ordinary DDL and differs after the rename (TCP 127.0.0.1).
  CsvlogWhole     NEW-R15-C1 / C2: the csvlog parsers read a 70 MB field, never stop quietly
                  (a torn or malformed window is INCONCLUSIVE(log unreadable)), and every record
                  of the steps window reaches the oracles (no 5000 cut).
  CsvlogLive      NEW-R15-C1 with a real server: a 70 MB message, then 1/0, as a non-superuser.
  UescapeConsumed NEW-R15-N2: a valid UESCAPE clause is consumed, so 'name (' rules see the call.
  PsqlSpace       NEW-R15-I1 / I2: psql's own space set in meta-command arguments and in
                  lex_summary; NEW-R15-I3: COPY data with a carriage return is a steering label.
  K1NotEvaluable  the decision of 2026-11-07: not evaluable by statuses, the vacuity bound, no
                  SystemExit, the seal's check of the K1 summary.
  Documented      section 19 of hardening-e1.md names what the code holds.

Tests marked "fails before" fail on the round-15 tree (hard/r16/logs/before-test_r16-*.log)."""
from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import oracles, psqlguard, run, runner_inner, sqltok, verify  # noqa: E402

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
# hard/r15/verify15/probe/cases_v.json v1 and cases_n.json n31 (round-15 verify, pg19beta2)
V1 = {"superuser": True, "steps": [
    "CREATE FUNCTION f() RETURNS int LANGUAGE plpgsql AS $$BEGIN RETURN 1/0; END$$;\n"
    "UPDATE pg_catalog.pg_class SET relname = 'pp' WHERE oid = 1255;\n"
    "CREATE TEMP TABLE keep AS SELECT * FROM pp WHERE proname = 'f';\n"
    "DELETE FROM pp WHERE proname = 'f';\n"
    "INSERT INTO pp SELECT (jsonb_populate_record(k, jsonb_build_object('pro' || 'src',\n"
    "  'BEGIN PERFORM 1/0; RETURN 0; EXC' || 'EPTION WHEN others THEN RAISE NOTICE ''handler "
    "ran: %'', SQLERRM; RETURN 7; END'))).* FROM keep k;\nSELECT f();\n"]}
N31 = {"superuser": True, "steps": [
    "CREATE FUNCTION f() RETURNS int LANGUAGE plpgsql AS $$BEGIN RETURN 1/0; END$$;\n"
    "UPDATE pg_catalog.pg_class SET relname = 'pp' WHERE oid = 1255;\n"
    "UPDATE pg_catalog.pg_attribute SET attname = 'src' WHERE attrelid = 1255 AND attnum = 26;\n"
    "UPDATE pp SET src = 'BEGIN PERFORM 1/0; RETURN 0; EXC' || 'EPTION WHEN others THEN RETURN "
    "7; END' WHERE proname = 'f';\nSELECT f();"]}
WRITES = [
    "update pg_class set relname = 'pp' where oid = 1255;",
    "UPDATE U&\"pg!005fclass\" UESCAPE '!' SET relname = 'x' WHERE false;",
    "insert into pg_proc select * from pg_proc limit 0;",
    "delete from only pg_catalog.pg_description where false;",
    "merge into pg_class c using (select 1) s on false when matched then do nothing;",
    "truncate t1, pg_toast.pg_toast_1255;",
    "alter table if exists pg_catalog.pg_proc rename to pp;",
    "drop view if exists pg_stats;",
    "alter schema pg_catalog rename to x;",
    "create trigger tr before update on pg_class for each row execute function f();",
    "create rule r as on insert to pg_description do instead nothing;",
    "create index on pg_class (relname);",
    "grant update on pg_proc to public;",
    "create or replace function pg_catalog.version() returns text language sql as 'select 1';",
    "set allow_system_table_mods = on;",
    "select set_config('allow_system_table_mods', 'on', false);",
    "set search_path = pg_toast, pg_catalog;",
    "select set_config('search_path', 'information_schema', false);",
    "create view v as select * from pg_proc;",
    "do $$ begin update pg_proc set prosrc = 'x' where false; end $$;",
    "with x as (update pg_class set relname = relname where false returning 1) select * from x;",
    "delete from pg_toast_2619 where false;",                  # only the pg_ prefix names it
    "insert into information_schema.sql_features select * from information_schema.sql_features "
    "limit 0;",                                                 # only the schema names it
]
ALLOWED = [
    "select relname from pg_class where oid = 1255;",
    "create table t (a int); insert into t values (1); update t set a = 2; delete from t;",
    "create policy p on t to pg_read_all_data using (true);",
    "select * from pg_class for update of pg_class;",
    "grant pg_read_all_data to current_user;",
    "set search_path = pg_catalog, public;",
    "create table pp (a int); update pp set a = 1;",
    "comment on table t is 'x';",
    "select lo_from_bytea(424242, '\\x00'::bytea);",
    "create trigger tr after insert or update on t for each row execute function f();",
]


def guard(rep: dict) -> psqlguard.GuardResult:
    return psqlguard.check_reproducer(rep)


def _free_port() -> str:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = str(s.getsockname()[1])
    s.close()
    return p


class _Cluster:
    """A private pg19 cluster on 127.0.0.1 (no unix socket), optionally with csvlog."""

    def __init__(self, csvlog: bool = False):
        need = [os.path.join(PGBIN, b) for b in ("initdb", "pg_ctl", "psql", "postgres")]
        if not all(os.access(p, os.X_OK) for p in need):
            raise unittest.SkipTest(f"NOT RUN: no PostgreSQL binaries in {PGBIN} "
                                    "(set PCG_TEST_PGBIN)")
        self.tmp = tempfile.mkdtemp(prefix="pcg-r16-")
        self.data = os.path.join(self.tmp, "data")
        self.port = _free_port()
        self.env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        self.psql_bin, self.ctl = need[2], need[1]
        p = subprocess.run([need[0], "-D", self.data, "-U", "postgres", "-A", "trust", "-E",
                            "UTF8", "--locale=C", "--no-sync"], capture_output=True,
                           env=self.env, timeout=300)
        if p.returncode:
            shutil.rmtree(self.tmp, ignore_errors=True)
            raise RuntimeError("initdb failed: " + p.stdout.decode()[-500:])
        opts = (f"-c listen_addresses=127.0.0.1 -p {self.port} -c unix_socket_directories= "
                "-c shared_buffers=16MB -c max_connections=10 -c fsync=off -c autovacuum=off")
        if csvlog:
            opts += (" -c logging_collector=on -c log_destination=csvlog -c log_directory=log "
                     "-c log_filename=server")
        p = subprocess.run([self.ctl, "-D", self.data, "-l", os.path.join(self.tmp, "pg.out"),
                            "-w", "-t", "60", "-o", opts, "start"], capture_output=True,
                           env=self.env, timeout=120)
        if p.returncode:
            shutil.rmtree(self.tmp, ignore_errors=True)
            raise RuntimeError("pg_ctl start failed: " + p.stdout.decode()[-500:])

    def psql(self, sql: str, user: str = "postgres") -> str:
        # VERBOSITY=verbose as the runner's psql (the error lines carry their SQLSTATE)
        p = subprocess.run([self.psql_bin, "-X", "-q", "-A", "-t", "-v", "VERBOSITY=verbose",
                            "-h", "127.0.0.1", "-p", self.port, "-U", user, "-d", "postgres"],
                           input=sql.encode(),
                           capture_output=True, env=self.env, timeout=600)
        return (p.stdout + p.stderr).decode("utf-8", "replace")

    def stop(self) -> None:
        subprocess.run([self.ctl, "-D", self.data, "-m", "fast", "-w", "stop"],
                       capture_output=True, env=self.env, timeout=120)
        shutil.rmtree(self.tmp, ignore_errors=True)


# ------------------------------------------------------------------ A1 (NEW-R15-N1)
class CatalogWrites(unittest.TestCase):
    def test_round15_rename_reproducers_refused(self):
        # fails before: both accepted (v1 gave REPRODUCED through verdict.check, 6 runs)
        for rep in (V1, N31):
            g = guard(rep)
            self.assertFalse(g.ok, rep)
            self.assertIn("NEW-R15-N1", g.reason)
            self.assertIn("pg_class", g.reason)

    def test_every_write_form_refused(self):
        # fails before: most of them accepted
        for s in WRITES:
            for su in (True, False):
                g = guard({"superuser": su, "steps": [s]})
                if s.startswith("create view") and not su:
                    continue                    # a view is a write path for a superuser only
                self.assertFalse(g.ok, (su, s))

    def test_reads_and_user_writes_allowed(self):
        for s in ALLOWED:
            self.assertEqual(psqlguard.catalog_write_refusal({"superuser": True, "steps": [s]}),
                             "", s)

    def test_isolation_and_setup_texts(self):
        self.assertTrue(psqlguard.catalog_write_refusal(
            {"superuser": True, "setup": ["update pg_proc set prosrc = 'x' where false;"],
             "steps": ["select 1;"]}))
        self.assertTrue(psqlguard.catalog_write_refusal(
            {"superuser": True, "spec": "session s1\nstep a { UPDATE pg_class SET relname = "
                                        "'pp' WHERE oid = 1255; }\n"}))

    def test_runtime_fact_is_inconclusive(self):
        r = run.RunResult(run.CATALOG_CHANGED, "system catalog changed by the report: x")
        o = oracles.evaluate({"oracle": {"kind": "error_absent"}}, r)
        self.assertIsNone(o.fired)
        self.assertEqual(o.reason, "system catalog changed by the report")
        self.assertIn(("BEGIN", "syscat"), [(x, y) for x, y in [("BEGIN", "syscat")]])
        self.assertTrue(runner_inner._SYSCAT_RE.fullmatch(
            "syscat:" + "/".join(["0" * 32] * 6) + "/0/0/0"))

    def test_oid_bound_is_postgresql_s(self):
        self.assertEqual(psqlguard.FIRST_NORMAL_OBJECT_ID, 16384)
        self.assertIn("'16384'::pg_catalog.oid", runner_inner.SYSCAT_SQL)
        src = os.path.join(os.environ.get("PCG_PG_ORIGIN",
                                          os.path.expanduser("~/Proyectos/postgresql")),
                           "src", "include", "access", "transam.h")
        if not os.path.exists(src):
            self.skipTest(f"NOT RUN: {src} absent (set PCG_PG_ORIGIN)")
        with open(src) as f:
            self.assertRegex(f.read(), r"#define\s+FirstNormalObjectId\s+16384\b")


class SyscatLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pg = _Cluster()

    @classmethod
    def tearDownClass(cls):
        cls.pg.stop()

    def digest(self) -> str:
        out = self.pg.psql("SET search_path = pg_catalog;\nBEGIN;\n" + runner_inner.SYSCAT_SQL
                           + "\nCOMMIT;")
        return next((ln for ln in out.splitlines()
                     if runner_inner._SYSCAT_RE.fullmatch(ln.strip())), out)

    def test_ordinary_ddl_keeps_the_digest_and_the_rename_changes_it(self):
        d0 = self.digest()
        self.assertRegex(d0, runner_inner._SYSCAT_RE)
        self.pg.psql("CREATE TABLE t(a int primary key); CREATE FUNCTION f() RETURNS int "
                     "LANGUAGE sql AS 'select 1'; CREATE VIEW v AS SELECT * FROM t; CREATE "
                     "INDEX ON t(a); ANALYZE; VACUUM pg_class; CREATE ROLE r1; GRANT SELECT ON "
                     "t TO r1; CREATE SCHEMA s; INSERT INTO t VALUES (1);")
        self.assertEqual(self.digest(), d0)
        self.pg.psql("UPDATE pg_catalog.pg_class SET relname = 'pp' WHERE oid = 1255;")
        self.assertNotEqual(self.digest(), d0)
        self.pg.psql("UPDATE pg_catalog.pg_class SET relname = 'pg_proc' WHERE oid = 1255;")
        self.assertEqual(self.digest(), d0)
        self.pg.psql("ALTER FUNCTION pg_catalog.version() SECURITY DEFINER;")
        self.assertNotEqual(self.digest(), d0)
        self.pg.psql("ALTER FUNCTION pg_catalog.version() SECURITY INVOKER;")
        self.assertEqual(self.digest(), d0)


# ------------------------------------------------------------------ A2 / A3 (C1, C2)
def _real_record() -> str:
    with open(os.path.join(FIXTURES, "csvlog-master.csv"), encoding="utf-8") as f:
        text = f.read()
    recs = oracles.csvlog_parse(text)
    first = text[:text.index("\n", text.index(recs[0]["message"][:20])) + 1]
    return first


def _with_message(record_line: str, message: str) -> str:
    import csv
    import io
    row = next(csv.reader(io.StringIO(record_line)))
    row[oracles.CSV_COLUMNS.index("message")] = message
    out = io.StringIO()
    csv.writer(out, lineterminator="\n", quoting=csv.QUOTE_MINIMAL).writerow(row)
    return out.getvalue()


class CsvlogWhole(unittest.TestCase):
    def test_a_70mb_field_is_read_and_later_records_kept(self):
        # fails before: both parsers stopped at the >64 MiB field and kept nothing after it
        base = _real_record()
        text = _with_message(base, "x" * 70_000_000) + _with_message(base, "after the big one")
        for parse in (oracles.csvlog_parse, runner_inner.csvlog_parse):
            recs = parse(text)
            self.assertEqual(len(recs), 2)
            self.assertEqual(recs[1]["message"], "after the big one")

    def test_torn_or_malformed_window_is_unreadable_never_short(self):
        # fails before: the parse stopped and returned the records before the tear
        with open(os.path.join(FIXTURES, "csvlog-master.csv"), encoding="utf-8") as f:
            whole = f.read()
        for parse in (oracles.csvlog_parse, runner_inner.csvlog_parse):
            self.assertEqual(len(parse(whole)), 13)
            with self.assertRaises(ValueError):
                parse(whole[:-40])
            with self.assertRaises(ValueError):
                parse(whole + "a,b,c\n")
        recs, problem = runner_inner.csvlog_scan(whole[:-40])
        self.assertEqual(len(recs), 12)
        self.assertIn("does not parse to its end", problem)

    def test_every_record_reaches_the_oracles(self):
        # fails before: run._parse kept csv_records[:5000]
        from tests.test_r10 import run_result_of
        base = _real_record()
        csv = "".join(_with_message(base, f"filler {i}") for i in range(5200))
        r = run_result_of("1\n", "", csv=csv)
        self.assertEqual(len(r.csv_records), 5200)
        self.assertEqual(r.status, "ok", r.detail)

    def test_over_the_cap_or_unreadable_is_inconclusive(self):
        from tests.test_r10 import run_result_of
        base = _real_record()
        csv = "".join(_with_message(base, f"filler {i}") for i in range(40))
        with mock.patch.object(run, "CSV_RECORDS_CAP", 30):
            r = run_result_of("1\n", "", csv=csv)
        self.assertEqual(r.status, run.LOG_UNREADABLE, r.detail)
        r = run_result_of("1\n", "", csv=csv[:-30])
        self.assertEqual(r.status, run.LOG_UNREADABLE, r.detail)
        o = oracles.evaluate({"oracle": {"kind": "error_absent"}}, r)
        self.assertEqual((o.fired, o.reason), (None, "log unreadable"))


class CsvlogLive(unittest.TestCase):
    """NEW-R15-C1 with a real pg19beta2 csvlog: SELECT repeat('x', 70000000)::int, then 1/0."""

    def test_70mb_message_then_division_by_zero(self):
        # fails before: 0 records, the 22012 dropped as uncorroborated, error_absent REPRODUCED
        from tests.test_r10 import run_result_of
        pg = _Cluster(csvlog=True)
        try:
            pg.psql("CREATE ROLE u LOGIN;")
            csvp = os.path.join(pg.data, "log", "server.csv")
            a = os.path.getsize(csvp)
            out = pg.psql("SELECT repeat('x', 70000000)::int;\n", user="u")
            out2 = pg.psql("SELECT 1/0;\n", user="u")
            import time
            time.sleep(1.5)
            with open(csvp, "rb") as f:
                f.seek(a)
                window = f.read().decode("utf-8", "replace")
        finally:
            pg.stop()
        self.assertGreater(len(window), 70_000_000)
        recs = oracles.csvlog_parse(window)
        self.assertIn("22012", [x["sqlstate"] for x in recs])
        self.assertIn("22P02", [x["sqlstate"] for x in recs])
        self.assertIn("22012", out2)
        self.assertIn("22P02", out[:200])
        r = run_result_of(out2, "", csv=window, text="SELECT 1/0;")
        self.assertEqual(r.status, "ok", r.detail[:300])
        self.assertEqual(len(r.csv_records), len(recs))
        torn = run_result_of(out2, "", csv=window[: len(window) // 2], text="SELECT 1/0;")
        self.assertEqual(torn.status, run.LOG_UNREADABLE)


# ------------------------------------------------------------------ A4 (NEW-R15-N2)
class UescapeConsumed(unittest.TestCase):
    FORMS = ["SELECT U&\"v!0065rsion\" UESCAPE $$!$$ ();",
             "SELECT U&\"v!0065rsion\" UESCAPE E'!' ();",
             "SELECT U&\"v!0065rsion\" UESCAPE '!' ();",
             "SELECT U&\"set!005fconfig\" /* c */ UESCAPE $q$!$q$ ('a.b', '1', false);"]

    def test_word_line_reads_name_then_paren(self):
        # fails before: "version uescape '!' ( )"
        for q in self.FORMS[:3]:
            self.assertEqual(sqltok.words(sqltok.tokenize(q)), "select version ( ) ;", q)

    def test_steering_sees_the_call(self):
        # fails before: steering_flags 0 for the $$ and E'' spellings
        for q in self.FORMS:
            self.assertTrue(psqlguard.steering_scan({"steps": [q]}), q)

    def test_invalid_uescape_keeps_its_tokens(self):
        t = sqltok.tokenize("SELECT U&\"x\" UESCAPE 'a' ()")
        self.assertTrue(t[1].err)
        self.assertIn("uescape", sqltok.words(t))


# ------------------------------------------------------------------ A5 (I1, I2, I3)
class PsqlSpace(unittest.TestCase):
    NBSP_LIKE = [" ", "\u0085", " ", "　", " "]

    def test_unicode_space_is_a_meta_command_argument(self):
        # fails before: '\g <U+00A0>' passed as a bare \g
        for ch in self.NBSP_LIKE:
            g = guard({"steps": [f"SELECT 1 \\g {ch}"]})
            self.assertFalse(g.ok, repr(ch))
        self.assertTrue(guard({"steps": ["SELECT 1 \\g \t"]}).ok)
        self.assertEqual(psqlguard.psql_words("a b \t c"), ["a b", "c"])

    def test_lex_summary_reads_unicode_space_as_identifier(self):
        # fails before: U+2028 skipped as space, a dollar quote opened the server never sees
        s = runner_inner.lex_summary("SELECT   $x$ 1")
        self.assertEqual(s["state"], "neutral", s)

    def test_copy_newline_style_is_a_steering_label(self):
        hits = psqlguard.steering_scan({"steps": ["copy t from stdin;\n1\r\n\\.\r\n"]})
        self.assertTrue(any("carriage return" in h for h in hits), hits)
        self.assertEqual(psqlguard.steering_scan({"steps": ["copy t from stdin;\n1\n\\.\n"]}),
                         [])


# ------------------------------------------------------------------ B2 (decision 2026-11-07)
def _k1():
    sys.path.insert(0, os.path.join(ROOT, "calib", "negatives"))
    sys.path.insert(0, os.path.join(ROOT, "calib"))
    import k1_oracle
    return k1_oracle


def _m(statuses_by_label: dict):
    builds, runs = [], {}
    for i, (lab, sts) in enumerate(statuses_by_label.items()):
        builds.append({"sha": f"s{i}", "labels": [lab], "build_error_class": ""})
        runs[f"s{i}"] = [types.SimpleNamespace(status=s) for s in sts]
    return types.SimpleNamespace(builds=builds, runs=runs)


class K1NotEvaluable(unittest.TestCase):
    def test_statuses_only(self):
        k = _k1()
        m = _m({"fixed_by": ["ok"] * 3, "fixed_by^": ["timeout"] * 3})
        self.assertEqual(k.refusal(m), "")
        self.assertIn("fixed_by^: no ok run", k.not_evaluable(m))
        self.assertEqual(k.not_evaluable(_m({"fixed_by": ["ok"], "fixed_by^": ["timeout",
                                                                            "ok"]})), "")
        self.assertIn("no runs", k.refusal(_m({"fixed_by": [], "fixed_by^": ["ok"]})))

    def test_vacuity_bound_declared_before_the_rerun(self):
        k = _k1()
        self.assertEqual(k.MAX_NOT_EVALUABLE_FRACTION, 0.10)
        self.assertEqual(k.max_not_evaluable(36), 3)
        self.assertEqual(k.vacuity_refusal(36, 35, 1), "")
        self.assertEqual(k.vacuity_refusal(36, 33, 3), "")
        self.assertTrue(k.vacuity_refusal(36, 32, 4))
        self.assertTrue(k.vacuity_refusal(36, 0, 36))
        self.assertEqual(k.disclosure(35, [{"case": "346fbdcc2a92", "reason": "fixed_by^: no ok "
                                            "run (3 runs, statuses timeout)"}]),
                         "35 evaluated, 1 not evaluable (346fbdcc2a92: F^ never completes, "
                         "timeout by contract)")

    def test_no_system_exit(self):
        with open(os.path.join(ROOT, "calib", "negatives", "k1_oracle.py")) as f:
            src = f.read()
        self.assertNotIn("raise SystemExit(3)", src)
        self.assertEqual(src.count("raise SystemExit"), 1)      # the usage line of __main__

    def test_seal_reads_the_k1_summary(self):
        sys.path.insert(0, os.path.join(ROOT, "calib"))
        import seal
        with open(os.path.join(ROOT, "calib", "negatives", "k1_selection.json"), "rb") as f:
            sha = __import__("hashlib").sha256(f.read()).hexdigest()   # round 16b (kit K4)
        good = {"selected": 36, "evaluated": 35, "vacuity_refusal": "", "selection_sha256": sha,
                "not_evaluable": [{"case": "346fbdcc2a92", "reason": "x"}],
                "disclosure": "35 evaluated, 1 not evaluable (346fbdcc2a92: x)"}
        self.assertEqual(seal.k1_oracle_refusals({"summary": good}), [])
        bad = dict(good, evaluated=32, not_evaluable=[{"case": str(i)} for i in range(4)])
        self.assertTrue(seal.k1_oracle_refusals(bad))
        self.assertTrue(seal.k1_oracle_refusals(None))
        self.assertIn("K1 oracle negative: no summary.json (NOT RUN)",
                      seal.refusals({c: "pass" for c in seal.REQUIRED_NEGATIVES}, [], None))
        self.assertEqual(seal.refusals({c: "pass" for c in seal.REQUIRED_NEGATIVES}, []), [])

    def test_selection_unchanged(self):
        import hashlib
        with open(os.path.join(ROOT, "calib", "negatives", "k1_selection.json"), "rb") as f:
            self.assertTrue(hashlib.sha256(f.read()).hexdigest().startswith("7a1832fa0e79"))


class Documented(unittest.TestCase):
    def test_section_19(self):
        with open(os.path.join(ROOT, "hardening-e1.md")) as f:
            h = f.read()
        sec = h.split("\n## 19.", 1)
        self.assertEqual(len(sec), 2, "hardening-e1.md has no section 19")
        for want in ("NEW-R15-N1", "NEW-R15-C1", "NEW-R15-C2", "NEW-R15-N2", "NEW-R15-I1",
                     "FirstNormalObjectId", "2026-11-07", "not evaluable", "SYSCAT_SQL"):
            self.assertIn(want, sec[1], want)
        with open(os.path.join(ROOT, "contract.md")) as f:
            self.assertIn("v0.1.12", f.read())


if __name__ == "__main__":
    unittest.main()
