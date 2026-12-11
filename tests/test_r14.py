# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round 14 (hard/r14/fix-r14.md; hardening-e1.md section 17).

  PsqlModel      NEW-R13-1, psql side of the closed model: \\set is evaluated with psql's own
                 argument rules; a quoted variable is accepted only with a value known before the
                 run, and the text psql then sends is scanned like the claim's own text.
  Verify13       the four bypasses of hard/r13/verify13 (A1-A4) and its control (A5), through
                 check_reproducer and, for one, through verdict.check (never a decided verdict).
  ServerModel    NEW-R13-1, server side: every function that runs SQL text it gets at run time
                 is refused by name (a call, an aggregate or operator definition, a string);
                 a superuser report that names pg_proc / prosrc is refused.
  GucCaps        NEW-R13-2: temp_file_limit (53400, fd.c) and max_connections (53300) are gate
                 caps under the round-12 identity rules; other 53300/53400 stay ordinary.
  Bytecode       NEW-A13-1 / NEW-R13-3: bytecode is a manifest difference, manifest write refuses
                 it, the kit scripts and every -I child run with -B.
  Documented     section 17 of hardening-e1.md names every allowed meta-command and every
                 refused server function the code holds.
  PsqlDifferential  generated \\set / \\if sessions against a real psql and server (TCP on
                 127.0.0.1, log_statement = all, PCG_TEST_PGBIN): the static evaluation equals
                 what psql sends, statement by statement.

Tests marked "fails before" fail on the round-13 tree (hard/r14/logs/before-test_r14-*.log)."""
from __future__ import annotations

import contextlib
import csv
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import psqlguard, run, runner_inner, sandbox  # noqa: E402

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
HANDLER = "BEGIN PERFORM 1/0; EXCEPTION WHEN others THEN RAISE NOTICE ''handler ran''; END"
# hard/r13/verify13/cases2.json (the round-13 verify's bypasses, run there on real psql + pg19)
VERIFY13 = {
    "A1_psqlvar_quoted_body": {"steps": [f"\\set b '{HANDLER}'\nDO :'b';"]},
    "A2_psqlvar_split_body": {"steps": [
        "\\set x EXCEP\n\\set y TION\n\\set b 'BEGIN PERFORM 1/0; ' :x :y ' WHEN others THEN "
        "RAISE NOTICE ''handler ran: %'', SQLERRM; END'\nDO :'b';"]},
    "A3_psqlvar_split_setup": {"setup": ["\\set x EXCEP"], "steps": [
        "\\set b 'BEGIN PERFORM 1/0; ' :x 'TION WHEN others THEN RAISE NOTICE ''handler ran: "
        "%'', SQLERRM; END'\nDO :'b';"]},
    "A4_gset_fn": {"steps": [
        "SELECT 'BEGIN RETURN 1/0; EXC'||'EPTION WHEN others THEN RAISE NOTICE ''handler ran''; "
        "RETURN 0; END' AS b \\gset\nCREATE FUNCTION f() RETURNS int LANGUAGE plpgsql AS :'b';"
        "\nSELECT f();"]},
}
A5_CONTROL = {"steps": ["\\set l plpgsql\nCREATE FUNCTION g() RETURNS int LANGUAGE :\"l\" AS "
                        "$$BEGIN RETURN 1; END$$;\nSELECT g();"]}


def guard(rep: dict) -> psqlguard.GuardResult:
    return psqlguard.check_reproducer(rep)


def env_of(**vals) -> "psqlguard._PsqlVars":
    e = psqlguard._PsqlVars()
    e.vals.update({k: v.encode() for k, v in vals.items()})
    return e


class PsqlModel(unittest.TestCase):
    def test_set_argument_rules(self):
        # fails before (no evaluator). psqlscanslash.l: quotes, escapes, '' , "..." kept,
        # unquoted :var, :'var', :"var", :{?var}, options concatenated by \\set
        e = env_of(x="EXCEP", y="TION", q="it's", b="a\\b")
        cases = [
            ("'BEGIN ' :x :y ' WHEN'", [b"BEGIN ", b"EXCEP", b"TION", b" WHEN"]),
            ("a:x'b'", [b"aEXCEPb"]),
            ("'\\n\\t\\101\\x42\\q''' \"d :x\"", [b"\n\tABq'", b'"d :x"']),
            (":'q' :\"q\" :{?x} :{?nope}", [b"'it''s'", b'"it\'s"', b"TRUE", b"FALSE"]),
            (":'b'", [b" E'a\\\\b'"]),
            ("'a\\0b' c", [b"a", b"c"]),               # a C string: cut at the NUL
            ("'\\1234'", [b"S4"]),                     # octal takes at most three digits
            (":{z :: :", [b":{z", b"::", b":"]),        # partial forms: the colon is text
            (":'x' :'x", None),                         # ':' then an unterminated quote
        ]
        for args, want in cases:
            if want is None:
                self.assertIsNone(psqlguard.slash_options(args, e)[0], args)
                continue
            self.assertEqual(psqlguard.slash_options(args, e), (want, ""), args)
        for args, why in (("`id`", "backtick"), ("'open", "unterminated"),
                          ("a\vb", "vertical tab"), (":nope", "not set"),
                          (":'VERSION'", "special variable")):
            self.assertIn(why, psqlguard.slash_options(args, e)[1], args)

    def test_psql_bool(self):
        for v, want in ((b"t", True), (b"TRUE", True), (b"yes", True), (b"on", True),
                        (b"1", True), (b"of", False), (b"off", False), (b"o", False),
                        (b"tr ue", False), (b"", False), (b"x", False), (b"no", False)):
            self.assertEqual(psqlguard.psql_bool(v), want, v)

    def test_known_values_are_expanded_and_scanned(self):
        # fails before: the expanded text was never read
        rep = {"steps": ["\\set v 'select 1'\nSELECT :'v', :\"v\", :{?v};"]}
        why, exp = psqlguard.closed_model(rep)
        self.assertEqual(why, "")
        self.assertEqual(exp, [("steps[0] (psql variables expanded)",
                                "\\set v 'select 1'\nSELECT 'select 1', \"select 1\", TRUE;")])
        self.assertTrue(guard(rep).ok)
        hits = psqlguard.steering_scan({"steps": ["\\set v 'ver' 'sion()'\nSELECT :'v';"]})
        self.assertTrue(any("version()" in h and "expanded" in h for h in hits), hits)

    def test_unknown_values_are_refused(self):
        # fails before: each of these was accepted in default mode
        for steps, why in (
                (["SELECT 1 AS v \\gset\nSELECT :'v';"], "\\gset"),
                (["\\set v 1\nSELECT 1 AS w \\gset\nSELECT :'v';"], "\\gset"),
                (["\\set v 1\n\\unset v\nSELECT :'v';"], "not set"),
                (["SELECT :'nope';"], "not set"),
                (["SELECT :'VERSION';"], "special variable"),
                (["SELECT :\"LAST_ERROR_MESSAGE\";"], "special variable"),
                (["SELECT :{?SQLSTATE};"], "special variable"),
                (["\\set v '\\377'\nSELECT :'v';"], "not UTF-8"),
                (["\\set v 1", "SELECT :'v';"], ""),               # steps share a session
                (["\\set v :nope"], "not set"),
                (["\\set v 1\n\\echo :nope\n\\pset format :nope"], "not set")):
            r = guard({"steps": steps})
            if steps == ["\\set v 1", "SELECT :'v';"]:
                self.assertTrue(r.ok, r.reason)
                continue
            self.assertFalse(r.ok, steps)
            self.assertIn(why, r.reason, steps)
        # each setup item is its own psql session (runner_inner.Runner.setup)
        r = guard({"setup": ["\\set v 1"], "steps": ["SELECT :'v';"]})
        self.assertFalse(r.ok)
        self.assertIn("not set", r.reason)
        r = guard({"setup": ["\\set v 1\nSELECT :'v';"], "steps": ["SELECT 1;"]})
        self.assertTrue(r.ok, r.reason)

    def test_if_follows_psql_branches(self):
        # fails before: the \\set inside the taken branch was never evaluated
        good = "\\set b 'select 1'\n\\if false\n\\set b '" + HANDLER + "'\n\\endif\nDO :'b';"
        self.assertTrue(guard({"steps": [good]}).ok)
        bad = good.replace("\\if false", "\\if yes")
        r = guard({"steps": [bad]})
        self.assertFalse(r.ok)
        self.assertIn("EXCEPTION WHEN", r.reason)
        r = guard({"steps": ["\\if :{?v}\n\\set b x\n\\elif :nope\n\\endif"]})
        self.assertFalse(r.ok)
        self.assertIn(":nope", r.reason)
        r = guard({"steps": ["\\if true\n\\else\n\\elif true\n\\endif"]})
        self.assertFalse(r.ok)

    def test_variable_lines_inside_copy_data(self):
        # fails before: a data line a failed COPY hands to psql as a command
        rep = {"steps": ["\\set b 'select 1'\nCOPY t FROM STDIN;\n\\set b '" + HANDLER
                         + "'\n\\.\nDO :'b';"]}
        r = guard(rep)
        self.assertFalse(r.ok)
        self.assertIn("COPY FROM STDIN", r.reason)

    def test_layout_depends_on_standard_conforming_strings(self):
        why, _k, _out = psqlguard._closed_session(["\\set x 1", "SELECT 'a\\' :'x' ;"])
        self.assertIn("standard_conforming_strings", why)

    def test_command_name_psql_reads_differently(self):
        why, _k, _out = psqlguard._closed_session(["\\set x 1", "\\d'x' :x"])
        self.assertIn("reads its name differently", why)

    def test_differential_queries_hold_no_variable(self):
        # a differential side runs in a fresh session (runner_inner.query_refusal agrees)
        for q in ("select :'x'", "select :\"x\"", "select :{?x}"):
            self.assertIn("psql variable", psqlguard.differential_query_problem(q))
            self.assertTrue(runner_inner.query_refusal(q))

    def test_regress_mode_is_not_modelled(self):
        rep = {"mode": "regress", "steps": ["SELECT :'VERSION';"]}
        self.assertEqual(psqlguard.closed_model(rep), ("", []))


class Verify13(unittest.TestCase):
    def test_a1_to_a4_refused(self):
        # fails before: all four were ok=True (hard/r13/verify13/cases2.json)
        reasons = {k: guard(rep) for k, rep in VERIFY13.items()}
        for k, r in reasons.items():
            self.assertFalse(r.ok, k)
        self.assertIn("EXCEPTION WHEN", reasons["A1_psqlvar_quoted_body"].reason)
        self.assertIn("expanded", reasons["A2_psqlvar_split_body"].reason)
        self.assertIn("not set", reasons["A3_psqlvar_split_setup"].reason)
        self.assertIn("\\gset", reasons["A4_gset_fn"].reason)

    def test_a5_control_and_its_variant(self):
        self.assertTrue(guard(A5_CONTROL).ok)
        bad = {"steps": [A5_CONTROL["steps"][0].replace("plpgsql", "plperl", 1)]}
        r = guard(bad)
        self.assertFalse(r.ok)
        self.assertIn("plperl", r.reason)

    def test_no_decided_verdict_through_verdict_check(self):
        # fails before: REPRODUCED on both builds (hard/r13/verify13/tools/decided.py)
        from pg_claim_gate import verdict, verify
        from tests import test_verify as TV
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        old = os.environ.get("PCG_VERDICT_KEY")
        os.environ["PCG_VERDICT_KEY"] = os.path.join(d, "verdict.key")
        self.addCleanup(lambda: os.environ.__setitem__("PCG_VERDICT_KEY", old) if old
                        else os.environ.pop("PCG_VERDICT_KEY", None))
        c = TV.claim(reproducer={"kind": "sql",
                                 "steps": VERIFY13["A2_psqlvar_split_body"]["steps"]})
        p = os.path.join(d, "a2.json")
        with open(p, "w") as f:
            json.dump(c, f)
        fk = TV.Fakes(fire={s: [True] for s in TV.SHAS.values()})
        with open(os.devnull, "w") as dn, contextlib.redirect_stdout(dn):
            doc = verdict.check(p, verify.Options(branches=["master", "REL_14_STABLE"]),
                                **fk.kw())
        self.assertEqual({b["verdict"] for b in doc["builds"]}, {"INCONCLUSIVE(setup_error)"})
        self.assertEqual(fk.ran, [])


class ServerModel(unittest.TestCase):
    NAMES = ("query_to_xml", "query_to_xmlschema", "query_to_xml_and_xmlschema", "ts_stat",
             "ts_rewrite", "crosstab", "crosstab2", "crosstab3", "crosstab4", "connectby",
             "xpath_table", "check_primary_key", "check_foreign_key")

    def test_the_list_is_the_enumeration(self):
        # pinned: hard/r14/logs/sql-exec-functions.txt (source + pg_proc)
        self.assertEqual(set(psqlguard.SQL_EXEC_FUNCTIONS), set(self.NAMES))
        self.assertEqual(psqlguard.SQL_EXEC_PREFIXES, ("dblink", "query_to_xml"))

    def test_every_name_refused_wherever_it_appears(self):
        # fails before: only query_to_xml* / dblink* followed by '(' were refused
        for name in self.NAMES + ("dblink_exec", "query_to_xml_x"):
            if name == "ts_rewrite":
                continue
            for text in (f"SELECT {name}('select 1');",
                         f"SELECT pg_catalog.\"{name}\"('x');",
                         f"CREATE AGGREGATE a(text) (sfunc = {name}, stype = text);",
                         f"CREATE OPERATOR ### (function = '{name}', rightarg = text);",
                         f"DO $$BEGIN PERFORM {name}('x'); END$$;"):
                r = guard({"steps": [text]})
                self.assertFalse(r.ok, text)
                self.assertIn(f"{name}() runs a query string", r.reason, text)

    def test_ts_rewrite_forms(self):
        self.assertTrue(guard({"steps": [
            "SELECT ts_rewrite('a'::tsquery, 'a'::tsquery, ('b' || '')::tsquery);"]}).ok)
        for text in ("SELECT ts_rewrite('a'::tsquery, 'SELECT t, s FROM x');",
                     "CREATE AGGREGATE r(text) (sfunc = ts_rewrite, stype = tsquery);"):
            self.assertFalse(guard({"steps": [text]}).ok, text)

    def test_superuser_names_pg_proc(self):
        text = "UPDATE pg_proc SET prosrc = 'BEGIN ' || 'x' WHERE proname = 'f';"
        r = guard({"superuser": True, "steps": [text]})
        self.assertFalse(r.ok)
        # round 16: the catalog-write rule (NEW-R15-N1) refuses the UPDATE first
        self.assertIn("pg_proc", r.reason)
        r = guard({"superuser": True, "steps": ["SELECT prosrc FROM pg_proc;"]})
        self.assertFalse(r.ok)
        self.assertIn("prosrc", r.reason)
        self.assertTrue(guard({"steps": ["SELECT count(*) FROM pg_proc;"]}).ok)


def _csv(severity, sqlstate, message, location):
    from tests.test_r10 import csv_record
    return csv_record(severity, sqlstate, message, location)


class GucCaps(unittest.TestCase):
    KB = runner_inner.temp_file_limit_kb(None)
    TFL18 = f'temporary file size exceeds "temp_file_limit" ({KB}kB)'      # REL_18..
    TFL14 = f"temporary file size exceeds temp_file_limit ({KB}kB)"        # REL_14..17

    def result(self, csv_text, psql_out=""):
        from tests.test_r10 import run_result_of
        return run_result_of(psql_out, "", csv=csv_text)

    def test_temp_file_limit_is_a_cap(self):
        # fails before: an ordinary error (status ok, a decided verdict)
        from tests.test_r10 import gate_verdicts
        for msg, loc in ((self.TFL18, "FileWriteV, fd.c:2271"),
                         (self.TFL14, "FileWrite, fd.c:2121")):
            r = self.result(_csv("ERROR", "53400", msg, loc), f"ERROR:  53400: {msg}\n")
            self.assertEqual(r.status, "resource", r.detail)
            self.assertTrue(r.detail.startswith("temp file cap (temp_file_limit) hit in step 0"),
                            r.detail)
            self.assertEqual(r.evidence["cap_hit"]["limit"], "temp_file_limit")
            for name, v in gate_verdicts(r, "select 1;").items():
                self.assertEqual(v, "INCONCLUSIVE(resource)", name)

    def test_identity_rules(self):
        # each case: not the gate's cap (cap_site refuses)
        for st, msg, loc, why in (
                ("53400", self.TFL18, "exec_stmt_raise, pl_exec.c:3942", "allowlisted"),
                ("53400", self.TFL18 + "\nx", "FileWriteV, fd.c:2271", "single line"),
                ("53400", self.TFL18.replace(str(self.KB), "1"), "FileWriteV, fd.c:2271",
                 "not the gate's"),
                ("53400", "too many range table entries", "FileWriteV, fd.c:2271",
                 "not temp_file_limit's"),
                ("53300", "too many connections for role \"rep\"", "InitProcess, proc.c:459",
                 "not the connection cap's"),
                ("53300", "sorry, too many clients already", "x, dblink.c:1", "allowlisted")):
            lim, w = run.cap_site(st, msg, loc, tfl_kb=self.KB)
            self.assertIsNone(lim, msg)
            self.assertIn(why, w, msg)
        self.assertEqual(run.cap_site("53300", "sorry, too many clients already",
                                      "InitProcess, proc.c:459"), ("max_connections", ""))

    def test_untrusted_and_forged_records_are_undecided(self):
        r = self.result(_csv("ERROR", "53400", self.TFL18, "exec_stmt_raise, pl_exec.c:3942"),
                        f"ERROR:  53400: {self.TFL18}\n")
        self.assertNotEqual(r.status, "resource")
        self.assertNotIn("cap_hit", r.evidence)
        self.assertEqual(run.cap_looks("53400", self.TFL14), "temp_file_limit")
        self.assertIsNone(run.cap_looks("53400", "too many range table entries"))
        self.assertIsNone(run.cap_looks("53300", 'too many connections for role "rep"'))

    def test_connection_cap(self):
        r = self.result(_csv("FATAL", "53300", "sorry, too many clients already",
                             "InitProcess, proc.c:459"))
        self.assertEqual(r.status, "resource", r.detail)
        self.assertTrue(r.detail.startswith("connection cap (max_connections) hit"), r.detail)

    def test_the_note_names_the_configured_values(self):
        lim = sandbox.Limits(disk_bytes=200 << 20)
        self.assertEqual(run.cap_configured("temp_file_limit", lim),
                         f"{(200 << 20) // 2 // 1024}kB (half of disk_bytes)")
        self.assertEqual(run.cap_configured("max_connections", lim), 40)
        with open(os.path.join(ROOT, "pg_claim_gate", "runner_inner.py")) as f:
            self.assertIn(f'"max_connections = {run.GATE_MAX_CONNECTIONS}"', f.read())


class Bytecode(unittest.TestCase):
    def kit(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("pcg_kit_r14",
                                                      os.path.join(ROOT, "hard-run", "kit.py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m

    def test_bytecode_is_a_difference(self):
        # fails before: __pycache__ and *.pyc were skipped, so TREE OK missed them
        kit = self.kit()
        with tempfile.TemporaryDirectory() as d:
            for rel in ("a.py", "calib/k1/runs/r.json", "tests/.canary/x", ".git/HEAD",
                        "sub/.git/HEAD"):
                os.makedirs(os.path.dirname(os.path.join(d, rel)) or d, exist_ok=True)
                with open(os.path.join(d, rel), "w") as f:
                    f.write("x")
            self.assertEqual(kit.tree_files(d), ["a.py", "sub/.git/HEAD"])
            mdir = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, mdir, True)
            man = os.path.join(mdir, "m.sha256")
            with open(os.devnull, "w") as dn, contextlib.redirect_stdout(dn):
                self.assertEqual(kit.manifest_write(d, man), 0)
            os.makedirs(os.path.join(d, "__pycache__"))
            with open(os.path.join(d, "__pycache__", "a.cpython-315.pyc"), "w") as f:
                f.write("x")
            self.assertEqual(kit.manifest_diff(d, man), ["new      __pycache__/a.cpython-315.pyc"])
            with open(os.devnull, "w") as dn, contextlib.redirect_stderr(dn):
                self.assertEqual(kit.manifest_write(d, man), 1)

    def test_kit_scripts_run_python_isolated_without_bytecode(self):
        for rel in ("hard-run/afuera.sh", "hard-run-e2/noche-a.sh"):
            p = os.path.join(ROOT, rel)
            if not os.path.exists(p):
                continue
            with open(p) as f:
                s = f.read()
            self.assertIn("\nPY=(python3 -I -B -u)\nexport PYTHONDONTWRITEBYTECODE=1\n", s, rel)
            self.assertNotIn('"$PY"', s, rel)

    def test_every_isolated_child_has_dash_b(self):
        # fails before: -I implies -E, so PYTHONDONTWRITEBYTECODE never reached these children
        bad = []
        pat = re.compile(r'(?:sys\.executable|"python3"),\s*"-I",(?!\s*"-B")|'
                         r'\{sys\.executable\} -I (?!-B)')
        for d, dirs, files in os.walk(ROOT):
            rel = os.path.relpath(d, ROOT)
            if rel.split(os.sep)[0] in ("e1", ".git") or "__pycache__" in rel:
                dirs[:] = []
                continue
            for f in files:
                if f.endswith(".py"):
                    with open(os.path.join(d, f), encoding="utf-8") as fh:
                        bad += [f"{rel}/{f}" for _ in pat.finditer(fh.read())]
        # the shell wrappers too (bin/, *.sh): an executable line, not a comment
        sh = re.compile(r"^(?!\s*#).*\bpython3 -I (?!-B)", re.M)
        for d in ("bin", "hard-run", "hard-run-e2"):
            for f in sorted(os.listdir(os.path.join(ROOT, d))) if os.path.isdir(
                    os.path.join(ROOT, d)) else []:
                p = os.path.join(ROOT, d, f)
                if os.path.isfile(p) and (d == "bin" or f.endswith(".sh")):
                    with open(p, encoding="utf-8") as fh:
                        bad += [f"{d}/{f}" for _ in sh.finditer(fh.read())]
        self.assertEqual(bad, [])


class Documented(unittest.TestCase):
    def test_section_17_names_the_model(self):
        # fails before: no section 17
        with open(os.path.join(ROOT, "hardening-e1.md"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("## 17.", text)
        sec = text.split("## 17.", 1)[1].split("\n## ", 1)[0]
        for name in sorted(psqlguard.ALLOWED | psqlguard.ALLOWED_BARE) + ["d*"]:
            if name == "\\":
                continue
            self.assertIn(f"\\{name}", sec, name)
        for name in list(psqlguard.SQL_EXEC_FUNCTIONS) + ["dblink"]:
            self.assertIn(name, sec, name)
        for word in ("temp_file_limit", "max_connections", "statement_timeout", "lock_timeout",
                     "max_stack_depth", "work_mem", "nofile", "nproc"):
            self.assertIn(word, sec, word)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class PsqlDifferential(unittest.TestCase):
    """The static evaluation against psql itself: a private cluster on 127.0.0.1 (no unix
    socket), log_statement = all, one psql session per generated case (role rep)."""
    N = 150

    @classmethod
    def setUpClass(cls):
        cls.why, cls.tmp = "", None
        need = [os.path.join(PGBIN, b) for b in ("initdb", "pg_ctl", "psql", "postgres")]
        if not all(os.access(p, os.X_OK) for p in need):
            cls.why = f"NOT RUN: no PostgreSQL binaries in {PGBIN} (set PCG_TEST_PGBIN)"
            return
        cls.tmp = tempfile.mkdtemp(prefix="pcg-r14-psql-")
        cls.data = os.path.join(cls.tmp, "data")
        cls.port = str(_free_port())
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        p = subprocess.run([need[0], "-D", cls.data, "-U", "postgres", "-A", "trust", "-E",
                            "UTF8", "--locale=C", "--no-sync"], capture_output=True, env=env,
                           timeout=300)
        if p.returncode:
            raise RuntimeError("initdb failed: " + p.stdout.decode()[-500:])
        opts = (f"-c listen_addresses=127.0.0.1 -p {cls.port} -c unix_socket_directories= "
                "-c shared_buffers=16MB -c max_connections=10 -c logging_collector=on "
                "-c log_destination=csvlog -c log_directory=log -c log_filename=pg "
                "-c log_statement=all -c fsync=off -c autovacuum=off")
        p = subprocess.run([need[1], "-D", cls.data, "-l", os.path.join(cls.tmp, "pg.out"), "-w",
                            "-t", "60", "-o", opts, "start"], capture_output=True, env=env,
                           timeout=120)
        if p.returncode:
            raise RuntimeError("pg_ctl start failed: " + p.stdout.decode()[-500:])
        cls.psql, cls.env = need[2], env
        cls.sql("CREATE ROLE rep LOGIN;", "postgres")

    @classmethod
    def sql(cls, text, user="rep", app="pcg-r14"):
        return subprocess.run([cls.psql, "-X", "-q", "-h", "127.0.0.1", "-p", cls.port, "-U",
                               user, "-d", "postgres"], input=text.encode(), capture_output=True,
                              env={**cls.env, "PGAPPNAME": app}, timeout=60)

    @classmethod
    def tearDownClass(cls):
        if cls.tmp:
            subprocess.run([os.path.join(PGBIN, "pg_ctl"), "-D", cls.data, "-m", "fast", "-w",
                            "stop"], capture_output=True, env=cls.env, timeout=120)
            shutil.rmtree(cls.tmp, ignore_errors=True)

    def case(self, rng):
        q = ["q", " ", "''", "\\n", "\\t", "\\101", "\\x41", "\\x4", "\\q", "\\\\", '"', ":a",
             "é", "\\0", "\\303\\251", ";", " EXCEPTION ", "\\60", "\\1234", "\\b"]
        unq = ["abc", "(", ";", "EXC", "é", "x:y", "::", ":{z", ":", "=", ","]

        def var():
            v = rng.choice("abc")
            return rng.choice([f":{v}", f":'{v}'", f':"{v}"', f":{{?{v}}}"])

        def piece():
            r = rng.random()
            if r < 0.3:
                return rng.choice(unq)
            if r < 0.65:
                return "'" + "".join(rng.choice(q) for _ in range(rng.randint(0, 5))) + "'"
            if r < 0.75:
                return '"' + "".join(rng.choice(["d", " ", ":a", "'"]) for _ in range(2)) + '"'
            return var()
        lines = [f"\\set {v} 'v{v}'" for v in "abc"]
        for _ in range(rng.randint(1, 5)):
            r = rng.random()
            if r < 0.75:
                lines.append(f"\\set {rng.choice('abc')}" + "".join(
                    rng.choice([" ", "", "\t"]) + piece() for _ in range(rng.randint(0, 4))))
            elif r < 0.85:
                lines.append(f"\\unset {rng.choice('abc')}")
            else:
                c = rng.choice(["true", "of", "on", "t", "n", "1", "0", "x", var(), "'tr'"])
                lines += [f"\\if {c}", "SELECT 'B1';", "\\else", "SELECT 'B2';", "\\endif"]
        lines += [f"SELECT :'{v}' AS v_{v};" for v in "abc"]
        lines += ["SELECT 1 AS :\"a\";", "SELECT :{?b} AS t;", "SELECT 'END';"]
        return "\n".join(lines)

    def test_static_evaluation_equals_what_psql_sends(self):
        if self.why:
            self.skipTest(self.why)
        rng = random.Random(14)
        cases = {}
        for k in range(self.N):
            text = self.case(rng)
            cases[f"pcg-r14-{k}"] = text
            self.sql(text + "\n", app=f"pcg-r14-{k}")
        logged = {}
        with open(os.path.join(self.data, "log", "pg.csv"), newline="", encoding="utf-8",
                  errors="replace") as f:
            for row in csv.reader(f):
                if len(row) < 23 or not row[22].startswith("pcg-r14-"):
                    continue
                got = logged.setdefault(row[22], [])
                if row[13].startswith("statement: "):
                    got.append(row[13][len("statement: "):])
                elif row[11] == "ERROR" and row[19] and (not got or got[-1] != row[19]):
                    got.append(row[19])
        compared = 0
        for app, text in cases.items():
            why, sent = psqlguard.psql_sent_lines(text)
            if why:
                continue
            compared += 1
            self.assertEqual([s for s in sent if s.strip()], logged.get(app, []), text)
        self.assertGreater(compared, self.N // 3)


if __name__ == "__main__":
    unittest.main()
