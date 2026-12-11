# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round 15 (hard/r15/fix-r15.md; hardening-e1.md section 18).

  InputLayer     NEW-R14-P1 / P2: every text that reaches psql or the server is refused, before
                 any other rule, when it holds NUL, a C0 control other than \\t \\n \\r \\f, \\v,
                 a lone \\r, a byte-order mark or a lone surrogate (psql's input.c reads it
                 otherwise than the guard does).
  Semantic       NEW-R14-S1: sqltok yields the name the server uses: U&"..." / U&'...' decoded
                 with UESCAPE (comments between the tokens allowed), surrogate pairs joined,
                 invalid escapes flagged, every identifier cut to 63 bytes; every name rule then
                 reads that name.
  WideNet        r14 server 2b / 2d / 3b: a server record that reports a resource failure, at
                 any severity, makes the run INCONCLUSIVE(possible resource effect, not
                 attributed) without blaming the gate; process and fd counts are reserved.
  Encoding       NEW-R14-P3: a non-ASCII \\set value in a reproducer that can change
                 client_encoding is refused.
  Documented     section 18 of hardening-e1.md names what the code holds.
  IdentDifferential  generated identifiers against a real server (TCP 127.0.0.1,
                 PCG_TEST_PGBIN): sqltok's value equals the name the server stores, or both
                 refuse.

Tests marked "fails before" fail on the round-14 tree (hard/r15/logs/before-test_r15-*.log)."""
from __future__ import annotations

import contextlib
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import psqlguard, run, runner_inner, sqltok  # noqa: E402

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
HANDLER = ("DO $h$BEGIN PERFORM 1/0; EXCEPTION WHEN others THEN RAISE NOTICE 'handler ran: %', "
           "SQLERRM; END$h$;")
# hard/r14/verify14-psql/cases (a.json nul_comment, b.json nul_var / nul_setup, e.json)
NUL_COMMENT = {"steps": ["SELECT 1 AS a; \x00/*\n" + HANDLER + "\nSELECT 2 AS b\x00*/\n;"]}
NUL_VAR = {"steps": ["\\set b 'safe'\nSELECT 1 AS a; \x00/*\n\\set b 'BEGIN PERFORM 1/0; "
                     "EXCEPTION WHEN others THEN RAISE NOTICE ''handler ran: %'', SQLERRM; "
                     "END'\nSELECT 2 AS b\x00*/\n;\nDO :'b';"]}
NUL_SETUP = {"setup": ["CREATE TABLE t(a int); \x00/*\n" + HANDLER + "\nSELECT 2 AS b\x00*/\n;"],
             "steps": ["SELECT count(*) FROM t;"]}
EUCJP = {"steps": ["\\set b '€€'\nSET client_encoding = 'EUC_JP';\nSELECT :'b' AS v;\n"
                   "RESET client_encoding;"]}
# hard/r14/verify14/probe/cases_su.json (u2) and cases_s.json
U2 = {"superuser": True, "steps": [
    "CREATE FUNCTION f() RETURNS int LANGUAGE plpgsql AS $$BEGIN RETURN 1/0; END$$;\n"
    "UPDATE pg_catalog.U&\"pg!005fproc\" UESCAPE '!' SET U&\"pro!0073rc\" UESCAPE '!' = "
    "'BEGIN PERFORM 1/0; RETURN 0; EXC' || 'EPTION WHEN others THEN RAISE NOTICE ''handler "
    "ran: %'', SQLERRM; RETURN 7; END' WHERE proname = 'f';\nSELECT f();"]}
UNAMES = ["SELECT U&\"query!005fto_xml\" UESCAPE '!'('SELECT 1', true, true, '');",
          "SELECT * FROM U&\"crosstab!0032\" UESCAPE '!'('SELECT 1');",
          "SELECT U&\"ts!005fstat\" /* c */ UESCAPE $$!$$('SELECT 1');",
          "SELECT U&\"!0064blink_exec\" -- c\nUESCAPE E'!'('x');"]


def guard(rep: dict) -> psqlguard.GuardResult:
    return psqlguard.check_reproducer(rep)


class InputLayer(unittest.TestCase):
    def test_nul_cases_refused(self):
        # fails before: check_reproducer ok=True for all three (verify14-psql P1)
        for rep in (NUL_COMMENT, NUL_VAR, NUL_SETUP):
            g = guard(rep)
            self.assertFalse(g.ok, rep)
            self.assertIn("NUL byte", g.reason)
            self.assertIn("input layer", g.reason)

    def test_control_without_nul_is_still_judged(self):
        g = guard({"steps": [HANDLER]})
        self.assertFalse(g.ok)
        self.assertNotIn("input layer", g.reason)
        self.assertTrue(guard({"steps": ["SELECT\t1\f;\r\nSELECT 2;"]}).ok)

    def test_every_refused_character(self):
        # fails before (all but the first few were accepted)
        bad = [chr(c) for c in range(0x20) if chr(c) not in "\t\n\r\f"]
        bad += ["\r", "\ufeff", "\ud800", "\udfff"]
        for ch in bad:
            text = f"SELECT 1;{ch}SELECT 2;"
            why = runner_inner.input_layer_problem(text)
            self.assertTrue(why, repr(ch))
            g = psqlguard.check(text)
            self.assertFalse(g.ok, repr(ch))
            self.assertIn("input layer", g.reason)
            self.assertFalse(guard({"steps": [text]}).ok, repr(ch))
            self.assertTrue(runner_inner.step_refusal(text, "default"), repr(ch))
            self.assertTrue(runner_inner.step_refusal(text, "regress"), repr(ch))
        self.assertIn("vertical tab", runner_inner.input_layer_problem("SELECT\v1;"))
        for ok in ("\t", "\n", "\r\n", "\f", "é", "\u0085"):
            self.assertEqual(runner_inner.input_layer_problem(f"SELECT 1;{ok}"), "", repr(ok))

    def test_every_field_of_the_reproducer(self):
        for rep in ({"steps": ["SELECT 1;"], "settings": {"work_mem": "4MB\x00x"}},
                    {"steps": ["SELECT 1;"], "spec": "setup { SELECT 1;\x0b }"},
                    {"steps": ["SELECT 1;"], "extensions": ["pg_trgm\x1b"]},
                    {"steps": ["SELECT 1;"], "settings": {"work\x00_mem": "4MB"}}):
            g = guard(rep)
            self.assertFalse(g.ok, rep)
            self.assertIn("input layer", g.reason)

    def test_differential_query(self):
        # fails before (verify14-psql P2: the X21 wrapper)
        q = "SELECT 1 AS a \x00/*\n) r) s; " + HANDLER + " SELECT 1 FROM (SELECT (SELECT 1 \x00*/"
        self.assertIn("NUL", psqlguard.differential_query_problem(q))
        self.assertIn("NUL", runner_inner.query_refusal(q))
        self.assertIn("input layer", psqlguard.wrap_problem("SELECT 1\x0b"))

    def test_runs_before_every_other_rule(self):
        g = guard({"steps": ["\\! true\x00"]})
        self.assertIn("input layer", g.reason)

    def test_no_decided_verdict_through_verdict_check(self):
        # fails before: REPRODUCED on both builds (verify14-psql tools/decided.py)
        from pg_claim_gate import verdict, verify
        from tests import test_verify as TV
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        old = os.environ.get("PCG_VERDICT_KEY")
        os.environ["PCG_VERDICT_KEY"] = os.path.join(d, "verdict.key")
        self.addCleanup(lambda: os.environ.__setitem__("PCG_VERDICT_KEY", old) if old
                        else os.environ.pop("PCG_VERDICT_KEY", None))
        c = TV.claim(reproducer={"kind": "sql", "steps": NUL_COMMENT["steps"]})
        p = os.path.join(d, "nul.json")
        with open(p, "w") as f:
            json.dump(c, f)
        fk = TV.Fakes(fire={s: [True] for s in TV.SHAS.values()})
        with open(os.devnull, "w") as dn, contextlib.redirect_stdout(dn):
            doc = verdict.check(p, verify.Options(branches=["master", "REL_14_STABLE"]),
                                **fk.kw())
        self.assertEqual({b["verdict"] for b in doc["builds"]}, {"INCONCLUSIVE(setup_error)"})
        self.assertEqual(fk.ran, [])


class Semantic(unittest.TestCase):
    def toks(self, text):
        return [(t.kind, t.value) for t in sqltok.tokenize(text)]

    def test_uescape_identifiers(self):
        # fails before: the raw text pg!005fproc
        t = self.toks("UPDATE U&\"pg!005fproc\" /* a */ UESCAPE -- b\n'!' SET x = 1")
        self.assertIn(("qident", "pg_proc"), t)
        t = self.toks("SELECT U&\"a#0041\" UESCAPE $$#$$, U&\"\\0041\", U&\"\\D83D\\DE00\"")
        self.assertIn(("qident", "aA"), t)
        self.assertIn(("qident", "A"), t)
        self.assertIn(("qident", "\U0001F600"), t)

    def test_uescape_strings_with_a_comment_before_uescape(self):
        # fails before: the round-14 lookahead read no /* */ before UESCAPE
        t = self.toks("SELECT U&'a!0042' /* c */ UESCAPE '!'")
        self.assertIn(("string", "aB"), t)

    def test_invalid_escapes_are_server_errors(self):
        for text in ("U&\"a\\12\"", "U&\"\\D800\"", "U&\"\\0000\"", "U&\"x\" UESCAPE 'a'",
                     "U&\"x\" UESCAPE '+'", "U&'\\DE00'", "U&\"x\" UESCAPE 1"):
            self.assertTrue(sqltok.tokenize(text)[0].err, text)

    def test_truncation(self):
        # fails before: names kept whole
        self.assertEqual(sqltok.tokenize("A" * 70)[0].value, "a" * 63)
        v = sqltok.tokenize('"' + "é" * 40 + '"')[0].value
        self.assertEqual(v, "é" * 31)
        self.assertEqual(sqltok.tokenize("U&\"" + "\\00e9" * 40 + "\"")[0].value, "é" * 31)

    def test_server_s1_refused(self):
        # fails before: ok=True, REPRODUCED through verdict.check (verify14 server 1b)
        g = guard(U2)
        self.assertFalse(g.ok)
        self.assertIn("pg_proc", g.reason)
        for q in UNAMES:
            g = guard({"steps": [q]})
            self.assertFalse(g.ok, q)
            self.assertIn("runs a query string", g.reason, q)

    def test_steering_reads_semantic_names(self):
        hits = psqlguard.steering_scan({"steps": ["SELECT U&\"v!0065rsion\" UESCAPE '!'();"]})
        self.assertTrue(any("version" in h for h in hits), hits)

    # Round 16 (outside run 20261107T025518Z, NR3/NR4): the two isolation tests that were here
    # skipped on the E1 tree (no specparse, no isolation claims) and showed up as unknown NOT
    # RUN. They live in the E2 tree only, tests/test_r15_e2.py.

class WideNet(unittest.TestCase):
    def result(self, csv_text="", log=""):
        from tests.test_r10 import run_result_of
        return run_result_of("", log, csv=csv_text)

    def csv(self, sev, st, msg, loc):
        from tests.test_r10 import csv_record
        return csv_record(sev, st, msg, loc)

    def test_fork_failure_log_is_undecided(self):
        # fails before: ok (r14 server 2d)
        from tests.test_r10 import gate_verdicts
        r = self.result(self.csv("LOG", "00000", "could not fork worker process: Resource "
                                 "temporarily unavailable", "do_start_bgworker, postmaster.c:4100"))
        self.assertEqual(r.status, "possible_resource", r.detail)
        self.assertNotIn("cap_hit", r.evidence)
        for name, v in gate_verdicts(r, "select 1;").items():
            self.assertEqual(v, "INCONCLUSIVE(possible resource effect, not attributed)", name)

    def test_regex_out_of_memory_is_undecided(self):
        # fails before: an ordinary 2201B error (r14 server 2b)
        r = self.result(self.csv("ERROR", "2201B", "invalid regular expression: out of memory",
                                 "RE_compile_and_cache, regexp.c:221"))
        self.assertEqual(r.status, "possible_resource", r.detail)

    def test_server_log_entries_at_any_level(self):
        from tests.test_r10 import _log_line
        for line in (_log_line("LOG", "00000", "could not fork new process for connection: "
                               "Cannot allocate memory", "BackendStartup, postmaster.c:1"),
                     _log_line("WARNING", "01000", "could not open file \"x\": Too many open "
                               "files", "f, fd.c:1"),
                     _log_line("ERROR", "53000", "no unpinned buffers available")):
            self.assertEqual(self.result(log=line).status, "possible_resource", line)

    def test_not_resource(self):
        for args in (("ERROR", "53200", "out of memory", "exec_stmt_raise, pl_exec.c:3942"),
                     ("NOTICE", "53200", "out of memory", "f, mcxt.c:1"),
                     ("ERROR", "22012", "division by zero", "int4div, int.c:1"),
                     ("ERROR", "58P01", 'could not open file "x: No space left on device": '
                      "No such file or directory", "f, fd.c:1"),
                     ("ERROR", "54000", "too many range table entries", "f, parse.c:1")):
            r = self.result(self.csv(*args))
            self.assertEqual(r.status, "ok", args)

    def test_narrow_rule_still_blames_first(self):
        r = self.result(self.csv("ERROR", "53200", "out of memory",
                                 "MemoryContextAllocationFailure, mcxt.c:1"))
        self.assertEqual(r.status, "resource", r.detail)

    def test_resource_record_set(self):
        for code, msg in (("XX000", "could not create shared memory segment: x"),
                          ("00000", "no slot available for new worker process"),
                          ("XX000", "no free slots in PMChildFlags array"),
                          ("53400", "all replication slots are in use"),
                          ("XX000", "could not resize shared memory segment \"/x\" to 8 bytes: "
                                    "No space left on device")):
            self.assertTrue(run.resource_record(code, msg, "f, x.c:1"), msg)
        self.assertEqual(run.resource_record("54001", "stack depth limit exceeded", "f, x.c:1"),
                         "")

    def test_reserved_process_and_fd_settings(self):
        # fails before: accepted (r14 server 2d, 3b)
        for k, v in (("max_connections", 4), ("superuser_reserved_connections", 3),
                     ("reserved_connections", 1), ("max_worker_processes", 64),
                     ("autovacuum_max_workers", 50), ("max_wal_senders", 99),
                     ("max_files_per_process", 100000), ("io_workers", 32)):
            with self.assertRaises(runner_inner.SpecError, msg=k):
                runner_inner.validate_settings({k: v})
        for k, v in (("max_parallel_workers_per_gather", 4),
                     ("max_parallel_workers_per_gather", 0), ("max_parallel_workers", 2)):
            runner_inner.validate_settings({k: v})


class Encoding(unittest.TestCase):
    def test_non_ascii_value_with_client_encoding(self):
        # fails before: accepted (verify14-psql P9)
        g = guard(EUCJP)
        self.assertFalse(g.ok)
        self.assertIn("client_encoding", g.reason)
        hidden = {"steps": ["\\set b '€€'\nSET U&\"client!005fencoding\" UESCAPE '!' = 'EUC_JP';"
                            "\nSELECT :'b' AS v;"]}
        self.assertFalse(guard(hidden).ok)
        name = "".join(f"\\{ord(c):04x}" for c in "client_encoding")
        hidden = {"steps": [f"\\set b '€€'\nSET U&\"{name}\" = 'EUC_JP';\nSELECT :'b' AS v;"]}
        self.assertNotIn("encod", hidden["steps"][0])
        self.assertFalse(guard(hidden).ok)

    def test_controls(self):
        self.assertTrue(guard({"steps": ["\\set b '€€'\nSELECT :'b' AS v;"]}).ok)
        self.assertTrue(guard({"steps": ["\\set b 'ab'\nSET client_encoding = 'EUC_JP';\n"
                                         "SELECT :'b' AS v;\nRESET client_encoding;"]}).ok)


class Documented(unittest.TestCase):
    def test_section_18_names_the_model(self):
        with open(os.path.join(ROOT, "hardening-e1.md"), encoding="utf-8") as f:
            text = f.read()
        sec = text[text.index("## 18."):]
        for word in ("input_layer_problem", "gets_fromFile", "NAMEDATALEN", "UESCAPE",
                     "possible resource effect, not attributed", "max_files_per_process",
                     "client_encoding", "RESOURCE_TEXT_RE"):
            self.assertIn(word, sec, word)
        for name in sorted(runner_inner.RESERVED_SETTINGS - {"include", "include_dir"}):
            if name.startswith(("max_", "auto", "io_", "super", "reserved")):
                self.assertIn(name, sec, name)
        self.assertTrue(all(len(ln) <= 100 for ln in sec.splitlines()))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class IdentDifferential(unittest.TestCase):
    """Generated identifiers against the server: CREATE TEMP TABLE t (<ident> int), then the
    attname bytes; a private cluster on 127.0.0.1 (no unix socket)."""
    N = 150

    @classmethod
    def setUpClass(cls):
        cls.why, cls.tmp = "", None
        need = [os.path.join(PGBIN, b) for b in ("initdb", "pg_ctl", "psql", "postgres")]
        if not all(os.access(p, os.X_OK) for p in need):
            cls.why = f"NOT RUN: no PostgreSQL binaries in {PGBIN} (set PCG_TEST_PGBIN)"
            return
        cls.tmp = tempfile.mkdtemp(prefix="pcg-r15-ident-")
        cls.data = os.path.join(cls.tmp, "data")
        cls.port = str(_free_port())
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        p = subprocess.run([need[0], "-D", cls.data, "-U", "postgres", "-A", "trust", "-E",
                            "UTF8", "--locale=C", "--no-sync"], capture_output=True, env=env,
                           timeout=300)
        if p.returncode:
            raise RuntimeError("initdb failed: " + p.stdout.decode()[-500:])
        opts = (f"-c listen_addresses=127.0.0.1 -p {cls.port} -c unix_socket_directories= "
                "-c shared_buffers=16MB -c max_connections=10 -c fsync=off -c autovacuum=off")
        p = subprocess.run([need[1], "-D", cls.data, "-l", os.path.join(cls.tmp, "pg.out"), "-w",
                            "-t", "60", "-o", opts, "start"], capture_output=True, env=env,
                           timeout=120)
        if p.returncode:
            raise RuntimeError("pg_ctl start failed: " + p.stdout.decode()[-500:])
        cls.psql, cls.env = need[2], env

    @classmethod
    def tearDownClass(cls):
        if cls.tmp:
            subprocess.run([os.path.join(PGBIN, "pg_ctl"), "-D", cls.data, "-m", "fast", "-w",
                            "stop"], capture_output=True, env=cls.env, timeout=120)
            shutil.rmtree(cls.tmp, ignore_errors=True)

    @staticmethod
    def case(rng):
        ch = ["a", "B", "_", "é", "Ω", "\U0001F600", "1", "$", " ", "'", "\\", "!"]

        def body(esc, k):
            s = []
            for _ in range(k):
                r, c = rng.random(), rng.choice(ch)
                if r < 0.3:
                    cp = ord(rng.choice("abX_é\U0001F600"))
                    if cp > 0xFFFF:
                        v = cp - 0x10000
                        s.append(f"{esc}{0xD800 + (v >> 10):04X}{esc}{0xDC00 + (v & 0x3FF):04x}")
                    else:
                        s.append(f"{esc}+{cp:06X}" if rng.random() < 0.3 else f"{esc}{cp:04x}")
                elif r < 0.35:
                    s.append(esc + esc)
                elif r < 0.38:
                    s.append(rng.choice([f"{esc}D800", f"{esc}0000", f"{esc}12"]))
                else:
                    s.append(c)
            return "".join(s)
        k = rng.choice([1, 4, 20, 70])
        r = rng.random()
        if r < 0.2:
            return "".join(rng.choice("abXZ_é") for _ in range(k))
        if r < 0.35:
            return '"' + body("", k) + '"'
        if r < 0.6:
            return 'U&"' + body("\\", k) + '"'
        esc = rng.choice(["!", "%", "~", "a", "+", "'", "é"])
        lit = rng.choice(["''''" if esc == "'" else f"'{esc}'", f"$${esc}$$"])
        sep = rng.choice([" ", "\n", " /* c */ ", " -- c\n"])
        return 'U&"' + body(esc, k) + '"' + sep + "UESCAPE" + sep + lit

    def test_semantic_value_equals_the_server_name(self):
        if self.why:
            self.skipTest(self.why)
        rng = random.Random(15)
        cases = [self.case(rng) for _ in range(self.N)]
        script = ["SET client_min_messages = error;"]
        for i, c in enumerate(cases):
            script += ["DROP TABLE IF EXISTS t;", f"CREATE TEMP TABLE t ({c} int);",
                       f"SELECT 'R{i}:' || encode(convert_to(attname::text, 'UTF8'), 'hex') "
                       "FROM pg_attribute WHERE attrelid = 't'::regclass AND attnum = 1;",
                       "DROP TABLE IF EXISTS t;"]
        p = subprocess.run([self.psql, "-X", "-q", "-A", "-t", "-h", "127.0.0.1", "-p", self.port,
                            "-U", "postgres", "-d", "postgres"], input="\n".join(script).encode(),
                           capture_output=True, env=self.env, timeout=300)
        got = {}
        for ln in p.stdout.decode("utf-8", "replace").splitlines():
            k, _, h = ln[1:].partition(":")
            if ln.startswith("R") and k.isdigit():
                got[int(k)] = bytes.fromhex(h).decode("utf-8")
        bad, acc = [], 0
        for i, c in enumerate(cases):
            t = sqltok.tokenize(c, strict=False)[0]
            model_err = bool(t.err) or t.open or t.value == ""
            if i in got:
                acc += 1
                if model_err or t.value != got[i]:
                    bad.append((c, t.value, t.err, got[i]))
            elif not model_err:
                bad.append((c, t.value, t.err, None))
        self.assertEqual(bad[:3], [], f"{len(bad)} of {self.N} differ")
        self.assertGreater(acc, self.N // 4)


if __name__ == "__main__":
    unittest.main()
