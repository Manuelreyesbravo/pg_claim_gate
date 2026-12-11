# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round 13 (hard/r13/fix-r13.md; hardening-e1.md section 16).

  Lexer         NEW-R12-2: pg_claim_gate/sqltok.py follows scan.l / psqlscan.l (nested comments,
                quote continuation, E'' / U&'' / dollar quotes, identifiers with '$'), strict
                lexing refuses an unterminated text (P4).
  NestedBypass  every word rule that a nested comment (or a dollar-quoted name, an escaped quote in
                a meta-command argument) used to split: steering scan, oracle equivalence rules.
  Catch         NEW-R12-1: a default-mode report that can catch an error inside the server is
                refused before it runs, through verdict.check (never a decided verdict).
  OldLexers     the gate's two other lexers (psqlguard's psql line lexer, the runner's
                lex_summary): '--' ends at a carriage return, a non-ASCII digit, '1$$'.
  Labels        NEW-R12-3/4: 53200 names the address-space cap; ENOSPC names the size cap, the
                inode cap or both, from PID 1's samples (now with free inodes).
  Agreement     random texts: sqltok, psqlguard._Line and runner_inner.lex_summary agree on the
                end state (plain strings only, see the class).
  PgDifferential  random texts against a real PostgreSQL (single-user mode, PCG_TEST_PGBIN):
                sqltok predicts every column value and name, or the lexer error, byte for byte.

Tests marked "fails before" fail on the round-12 copy (hard/r13/logs/before-test_r13.log)."""
from __future__ import annotations

import contextlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import oracles, psqlguard, run, runner_inner, sandbox  # noqa: E402

try:
    from pg_claim_gate import sqltok  # noqa: E402
except ImportError:                     # the round-12 copy: no tokenizer
    sqltok = None

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
NESTED = "/* a /* b */ */"


def scan(text: str) -> list[str]:
    return psqlguard.steering_scan({"steps": [text]})


def refusal(text: str, mode: str = "default") -> str:
    g = psqlguard.check_reproducer({"steps": [text]}, mode=mode)
    return "" if g.ok else g.reason


class Lexer(unittest.TestCase):
    def setUp(self):
        if sqltok is None:
            self.fail("fails before: no pg_claim_gate/sqltok.py")

    def words(self, text, **kw):
        return sqltok.words(sqltok.tokenize(text, **kw))

    def test_nested_comments_are_one_comment(self):
        # scan.l 445-481: xcstart deepens, xcstop closes one level
        self.assertEqual(self.words(f"exception {NESTED} when"), "exception when")
        self.assertEqual(self.words("a /* x /* y /* z */ */ */ b"), "a b")
        self.assertEqual(self.words("a /* x **/ b"), "a b")             # xcstop \*+\/
        self.assertEqual(self.words("a /*/ x */ b"), "a b")             # xcstart + op_chars
        with self.assertRaises(sqltok.LexError) as cm:
            sqltok.tokenize("a /* x /* y */ b")
        self.assertEqual(cm.exception.what, "/* comment")

    def test_dash_comments_end_at_cr_or_lf(self):
        self.assertEqual(self.words("a -- x\rb"), "a b")
        self.assertEqual(self.words("a -- x\nb"), "a b")

    def test_operators_stop_at_comment_starts(self):
        # scan.l 868-931
        self.assertEqual(self.words("x+/*c*/-y"), "x + - y")
        self.assertEqual(self.words("x+--c\n-y"), "x + - y")
        self.assertEqual(self.words("a =- b"), "a = - b")
        self.assertEqual(self.words("a @- b"), "a @- b")

    def test_strings(self):
        self.assertEqual(self.words("select 'it''s'"), "select 'it's'")
        self.assertEqual(self.words("select E'\\x41\\101\\u0041\\'q'"), "select 'aaa'q'")
        self.assertEqual(self.words("select 'a\\'", std=True), "select 'a\\'")
        self.assertEqual(self.words("select 'a\\'b'", std=False), "select 'a'b'")
        # round 16 (NEW-R15-N2): a valid UESCAPE clause is consumed, as base_yylex does
        self.assertEqual(self.words("select U&'d!0061t' UESCAPE '!'"), "select 'dat'")
        self.assertEqual(self.words("select U&'\\0041'"), "select 'a'")
        # quotecontinue (scan.l 220-235): a newline (comments allowed) joins two literals
        self.assertEqual(self.words("select 'a'\n'b', 'c' -- x\n  -- y\n'd'"),
                         "select 'ab' , 'cd'")
        self.assertEqual(self.words("select 'a' 'b'"), "select 'a' 'b'")
        self.assertEqual(self.words("select 'a' /* c */\n'b'"), "select 'a' 'b'")
        # an E literal continues as E (the continued part keeps backslash escapes)
        self.assertEqual(self.words("select E'a'\n'\\x41'"), "select 'aa'")
        with self.assertRaises(sqltok.LexError):
            sqltok.tokenize("select 'a\\'b'", std=True)     # 'a\' then b'... (bit string)

    def test_dollar_quotes_and_identifiers(self):
        self.assertEqual(self.words("select $t$ $$ $x$ $t$"), "select ' $$ $x$ '")
        self.assertEqual(self.words("select $a$x$ba$a$"), "select 'x$ba'")   # scan.l 734-753
        self.assertEqual(self.words("select a$$b, $1, $"), "select a$$b , $1 , $")
        self.assertEqual(self.words('select "Ab""c", U&"\\0041"'), 'select ab"c , a')
        self.assertEqual([t.value for t in sqltok.tokenize('select "Ab"')][1], "Ab")
        self.assertEqual(self.words("select 1$$x$$"), "select 1 'x'")
        for bad, what in (("select $q$ x", "dollar-quoted string"),
                          ('select "x', "quoted identifier"), ("select 'x", "quoted string"),
                          ("select E'x\\'", "quoted string")):
            with self.assertRaises(sqltok.LexError) as cm:
                sqltok.tokenize(bad)
            self.assertEqual(cm.exception.what, what, bad)

    def test_psql_mode(self):
        toks = sqltok.tokenize("select :x, :'y', a::int \\gset\nselect 1\\;select 2", psql=True)
        kinds = [(t.kind, t.value) for t in toks]
        self.assertIn(("psqlvar", ":x"), kinds)
        self.assertIn(("psqlvar", ":'y'"), kinds)
        self.assertIn(("op", "::"), kinds)
        self.assertIn(("meta", "\\gset"), kinds)
        self.assertIn(("self", ";"), kinds)

    def test_readings_go_into_bodies(self):
        found, problems = sqltok.readings(
            "DO E'BEGIN EXECUTE $x$ SELECT 1 $x$; END';", psql=True)
        lines = [sqltok.words(t) for _l, t in found]
        self.assertTrue(any(ln.startswith("begin execute") for ln in lines), lines)
        self.assertTrue(any(ln == "select 1" for ln in lines), lines)
        self.assertEqual(problems, [])
        deep = "SELECT 1"
        for k in range(9):
            deep = f"SELECT $q{k}$ {deep} $q{k}$"
        _found, problems = sqltok.readings(deep, depth=3)
        self.assertTrue(problems)


class NestedBypass(unittest.TestCase):
    """fails before: each of these was split by a nested comment (verify-r12 NEW-R12-2) or by a
    construct the regular expressions did not read."""

    def assertFlag(self, text, label):
        hits = scan(text)
        self.assertTrue(any(h.startswith(label) for h in hits), (text, hits))

    def test_verifier_examples(self):
        self.assertFlag(f"DO $$BEGIN PERFORM 1/0; EXCEPTION {NESTED} WHEN others THEN NULL; "
                        "END$$;", "exception handler")
        self.assertFlag(f"DO $$ DECLARE r int; BEGIN GET {NESTED} DIAGNOSTICS r = ROW_COUNT; "
                        "END$$;", "GET DIAGNOSTICS")
        self.assertFlag(f"DO $$BEGIN IF SQLSTATE {NESTED} = '1' THEN NULL; END IF; END$$;",
                        "GET DIAGNOSTICS / SQLSTATE")

    def test_more_word_rules(self):
        self.assertFlag(f"SELECT pg_catalog.version {NESTED} ();", "documented system function")
        self.assertFlag(f"SELECT query_to_xml {NESTED} ('select 1', true, true, '');",
                        "dynamic SQL")
        self.assertFlag(f"SELECT quote_ident {NESTED} ('merge');", "keyword-list probe")
        self.assertFlag("CREATE FUNCTION f() RETURNS int LANGUAGE $q$plperl$q$ AS $$ 1 $$;",
                        "procedural language other")
        self.assertFlag(f"DO E'BEGIN PERFORM 1; EXCEPTION {NESTED} WHEN others THEN NULL; END';",
                        "exception handler")
        self.assertFlag("DO $$ DECLARE r int; BEGIN GET CURRENT DIAGNOSTICS r = ROW_COUNT; "
                        "END $$;", "GET DIAGNOSTICS")

    def test_slash_argument_escape(self):
        # psqlscanslash.l <xslashquote>: a backslash escapes the quote, so 'a\'' is one argument
        hits = scan("\\echo 'a\\'' :SHOW_ALL_RESULTS 'b'")
        self.assertTrue(any(":SHOW_ALL_RESULTS" in h for h in hits), hits)

    def test_spec_blocks(self):
        # the '#' comment holds '/*': read as one SQL text, the whole spec is a comment
        rep = {"spec": "# see /* note\nsetup { CREATE TABLE t(a int); }\nsession s1\n"
                       f"step a {{ SELECT pg_catalog.version {NESTED} (); }}\npermutation a\n"}
        hits = psqlguard.steering_scan(rep)
        self.assertTrue(any(h.startswith("documented system function") for h in hits), hits)

    def test_oracle_rules(self):
        for text, rx in ((f"CREATE {NESTED} FUNCTION f() RETURNS int LANGUAGE sql AS 'select 1'",
                          oracles._REPORTER_CODE_RE),
                         (f"SELECT DISTINCT {NESTED} ON (a) a FROM t", oracles._UNSPECIFIED_RE)):
            t = oracles._sql_text(text)
            self.assertTrue(rx.search(t) or rx.search(oracles._COMMENT_RE.sub(" ", t)), text)

    def test_controls_stay_unflagged(self):
        self.assertEqual(scan("SELECT 'a' /* x /* y */ */ AS b;"), [])


class Catch(unittest.TestCase):
    """NEW-R12-1: an error caught inside the server is never logged."""

    def test_handlers_are_refused_in_default_mode(self):
        # fails before (the r12 guard accepted all of these)
        for text in (f"DO $$BEGIN PERFORM 1/0; EXCEPTION {NESTED} WHEN others THEN NULL; END$$;",
                     "DO $$BEGIN PERFORM 1; EXCEPTION WHEN division_by_zero THEN NULL; END$$;",
                     "CREATE FUNCTION f() RETURNS int LANGUAGE plpgsql AS 'BEGIN RETURN 1; "
                     "EXCEPTION WHEN others THEN RETURN 0; END';",
                     "CREATE FUNCTION f() RETURNS int LANGUAGE plperl AS $$ 1 $$;",
                     "DO $$BEGIN EXECUTE format('SELECT %s', 1); END$$;",
                     "SELECT query_to_xml('select 1', true, true, '');",
                     "SELECT dblink_exec('dbname=x', 'select 1');"):
            why = refusal(text)
            self.assertIn("can catch an error inside the server", why, text)
            self.assertEqual(refusal(text, mode="regress"), "", text)   # trusted: recorded only

    def test_controls_are_accepted(self):
        for text in ("SELECT 1/0;", "DO $$BEGIN RAISE EXCEPTION 'x'; END$$;",
                     "DO $$BEGIN EXECUTE 'SELECT 1'; END$$;",
                     "CREATE FUNCTION f() RETURNS int LANGUAGE sql AS 'SELECT 1';",
                     "PREPARE p AS SELECT 1; EXECUTE p;"):
            self.assertEqual(refusal(text), "", text)

    def test_spec_handler_is_refused(self):
        rep = {"spec": "session s1\nstep a { DO $$BEGIN PERFORM 1; EXCEPTION WHEN others THEN "
                       "NULL; END$$; }\npermutation a\n", "steps": []}
        self.assertFalse(psqlguard.check_reproducer(rep).ok)

    def test_no_decided_verdict_through_verdict_check(self):
        # fails before: the same claim got REPRODUCED on every build (decided)
        from pg_claim_gate import verdict, verify
        from tests import test_verify as TV
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        old = os.environ.get("PCG_VERDICT_KEY")
        os.environ["PCG_VERDICT_KEY"] = os.path.join(d, "verdict.key")
        self.addCleanup(lambda: os.environ.__setitem__("PCG_VERDICT_KEY", old) if old
                        else os.environ.pop("PCG_VERDICT_KEY", None))
        handler = ("DO $$BEGIN PERFORM 1/0; EXCEPTION WHEN out_of_memory THEN "
                   "RAISE EXCEPTION USING ERRCODE = '22012'; END$$;")
        out = {}
        for name, step in (("handler", handler), ("control", "select 1/0;")):
            c = TV.claim(reproducer={"kind": "sql", "steps": [step]})
            p = os.path.join(d, name + ".json")
            with open(p, "w") as f:
                json.dump(c, f)
            fk = TV.Fakes(fire={s: [True] for s in TV.SHAS.values()})
            with contextlib.redirect_stdout(open(os.devnull, "w")):
                doc = verdict.check(p, verify.Options(branches=["master", "REL_14_STABLE"]),
                                    **fk.kw())
            out[name] = ([b["verdict"] for b in doc["builds"]], fk.ran)
        self.assertEqual(set(out["control"][0]), {"REPRODUCED"})
        self.assertEqual(set(out["handler"][0]), {"INCONCLUSIVE(setup_error)"}, out)
        self.assertEqual(out["handler"][1], [])          # nothing ran


class OldLexers(unittest.TestCase):
    def test_cr_ends_a_dash_comment(self):
        # fails before: psql sees '/*' open after the CR and swallows the harness lines
        text = "select 1; -- x\r/* swallow"
        self.assertFalse(psqlguard.check_reproducer({"steps": [text]}).ok)
        self.assertEqual(psqlguard._primary(text.split("\n"), True)[1], "comment")
        self.assertEqual(runner_inner.lex_summary(text)["state"], "comment")

    def test_strict_lex_refusal(self):
        # fails before (no round-13 lexing): an E'' literal continued on the next line keeps
        # its escapes (scan.l xqs), so the text ends inside it; the guard says why
        text = "select E'a'\n'\\' x"
        self.assertIn("does not lex as PostgreSQL SQL", psqlguard.lex_problem(text))
        self.assertTrue(psqlguard.round13_refusal({"steps": [text]})
                        .startswith("does not lex as PostgreSQL SQL"))
        self.assertEqual(psqlguard.lex_problem("select E'a'\n'b';"), "")

    def test_non_ascii_digit_does_not_crash(self):
        # fails before (AttributeError)
        self.assertTrue(psqlguard.check_reproducer({"steps": ["select \u0663;"]}).ok)

    def test_runner_reads_number_then_dollar_quote(self):
        # fails before: '1$$' read as one word, the dollar quote unseen
        self.assertEqual(runner_inner.lex_summary("select 1$$;")["state"], "dollar")
        self.assertEqual(runner_inner.lex_summary("select a$$b;")["state"], "neutral")


class Labels(unittest.TestCase):
    def test_as_bytes_label(self):
        # fails before ('memory cap hit', mem_bytes)
        self.assertEqual(run.CAP_HIT_SQLSTATES["53200"], "as_bytes")
        self.assertEqual(run.cap_site("53200", "out of memory",
                                      "MemoryContextAllocationFailure, mcxt.c:1207"),
                         ("as_bytes", ""))

    def test_disk_label_from_pid1_facts(self):
        cap = 64 << 20
        full_b = {"min_free": 0, "hwm": cap, "samples": 3, "errors": 0}
        full_i = {"min_free": cap // 2, "min_ffree": 0, "files": 131072}
        both = dict(full_b, min_ffree=3, files=131072)
        self.assertEqual(run.disk_cap_label(None, cap), "work dir cap (bytes or inodes)")
        self.assertEqual(run.disk_cap_label({"min_free": cap // 2, "min_ffree": 9000,
                                             "files": 131072}, cap),
                         "work dir cap (bytes or inodes)")
        self.assertEqual(run.disk_cap_label(full_b, cap), "work dir size cap (disk_bytes)")
        self.assertEqual(run.disk_cap_label(full_i, cap), "work dir inode cap (nr_inodes)")
        self.assertEqual(run.disk_cap_label(both, cap), "work dir cap (bytes or inodes)")
        self.assertFalse(sandbox.inodes_full({"min_ffree": "0", "files": 131072}))
        self.assertFalse(sandbox.inodes_full({"min_ffree": 0, "files": 0}))

    def test_meter_samples_inodes(self):
        from unittest import mock
        seq = [mock.Mock(f_blocks=100, f_bfree=90, f_bavail=90, f_frsize=4096, f_files=1000,
                         f_ffree=f) for f in (900, 0, 500)]
        m = sandbox.TmpfsMeter("/nowhere", 100 * 4096)
        with mock.patch.object(sandbox.os, "statvfs", side_effect=seq):
            for _ in seq:
                m.sample()
        rep = m.report()
        self.assertEqual((rep["min_ffree"], rep["files"]), (0, 1000))
        kept = sandbox.pid1_disk_report({"disk_hwm": rep})
        self.assertEqual((kept["min_ffree"], kept["files"]), (0, 1000))
        self.assertTrue(sandbox.inodes_full(kept))
        self.assertEqual(sandbox.WORK_NR_INODES, 1 << 17)


# ------------------------------------------------------------------ random texts
_PIECES = ["a", "b", " ", "\n", "'", "''", '"', "$", "$$", "$t$", "/*", "*/", "--", "*", "/",
           "-", "\r", "e'", "E'", "x", "1", "("]


def _rand_text(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(_PIECES) for _ in range(n))


class Agreement(unittest.TestCase):
    """sqltok (scan.l) against the gate's two older lexers on random text with no backslash and
    no ':' (psql-only syntax). Plain strings only for _Line and lex_summary: both read a quote
    continuation of an E'' literal as a new plain literal (line-based), which the guard's
    standard_conforming_strings=off reading already covers."""

    @staticmethod
    def _sqltok_state(text):
        try:
            sqltok.tokenize(text, std=True)
            return ""
        except sqltok.LexError as e:
            return {"/* comment": "comment", "quoted string": "string",
                    "dollar-quoted string": "dollar", "quoted identifier": "ident"}[e.what]

    def test_agreement(self):
        if sqltok is None:
            self.fail("fails before: no sqltok")
        rng = random.Random(20261106)
        names = {"": "", "comment": "comment", "string literal": "string",
                 "dollar quote": "dollar", "quoted identifier": "ident"}
        bad = []
        n = 0
        while n < 3000:
            text = _rand_text(rng, rng.randint(1, 18))
            if "e'" in text.lower():
                continue
            n += 1
            want = self._sqltok_state(text)
            got_line = names[psqlguard._primary(text.split("\n"), True)[1]]
            ls = runner_inner.lex_summary(text)["state"]
            got_rs = {"neutral": "", "estring": "string"}.get(ls, ls)
            if got_line != want or got_rs != want:
                bad.append((text, want, got_line, got_rs))
        self.assertEqual(bad[:5], [], f"{len(bad)} of {n} disagree")


# ------------------------------------------------------------------ real PostgreSQL
def _pg_case(rng: random.Random) -> str:
    def comment(depth=0):
        inner = "".join(rng.choice(["a", " ", "'", '"', "$", "\n", "-", "*", "/ "])
                        for _ in range(rng.randint(0, 5)))
        if depth < 3 and rng.random() < 0.5:
            inner += comment(depth + 1) + rng.choice(["", "x", "'"])
        return "/*" + inner + "*/"

    def ws():
        return rng.choice([" ", "\n", " -- c'\n", " " + comment() + " ", "\t", "\n--\n"])

    def body(chars, k=5):
        return "".join(rng.choice(chars) for _ in range(rng.randint(0, k)))

    def lit():
        r = rng.random()
        if r < 0.3:
            s = "'" + body(["a", "b", " ", "''", "/*", "--", "$", '"', "\\"]) + "'"
        elif r < 0.5:
            s = "E'" + body(["a", " ", "''", "\\'", "\\\\", "\\x41", "\\102", "\\u0043",
                             "/*", "$"]) + "'"
        elif r < 0.65:
            if rng.random() < 0.5:
                s = "U&'" + body(["a", "\\0041", "\\+000042", "''"]) + "'"
            else:
                s = "U&'" + body(["a", "!0041", "!+000042", "''"]) + "' UESCAPE '!'"
        else:
            tag = rng.choice(["$$", "$t$", "$ab$"])
            s = tag + body(["a", " ", "$", "$x$", "'", '"', "/*", "--", "$t", "\\"]) + tag
        if rng.random() < 0.2 and not s.endswith("'!'"):
            s += rng.choice(["\n", " -- c\n", "\n -- d\n "]) + "'" + body(["a", "''"]) + "'"
        return s

    items = []
    for _ in range(rng.randint(1, 3)):
        it = lit()
        r = rng.random()
        if r < 0.3:
            it += " AS " + rng.choice(["a$$b", "x1", '"x""y"', '"Q"', "Ab"])
        items.append(it)
    text = "SELECT " + ("," + ws()).join(items)
    if rng.random() < 0.15:
        text = text[:rng.randint(7, len(text))]
    return text


def _items(toks):
    """Read toks (after SELECT) as string items: ("ok", cols) | ("error",) | ("unknown",) |
    ("prefix",) when the tokens end inside an item that is still fine so far. The server
    reports the FIRST problem in token order (bison asks the lexer for one token at a time),
    so a lexer error counts only after a fine prefix."""
    items, cur = [], []
    for t in toks:
        if t.kind == sqltok.SELF and t.value == ",":
            items.append(cur)
            cur = []
        else:
            cur.append(t)
    items.append(cur)
    cols, last = [], len(items) - 1
    for n, it in enumerate(items):
        if not it:
            if n == last:
                return ("prefix",) if n else ("ok", [])
            return ("error",)                       # ', ,' or a leading ','
        if it[0].kind != sqltok.STRING:
            return ("unknown",)
        val, k = it[0].value, 1
        if k < len(it) and it[k].kind == sqltok.IDENT and it[k].value == "uescape" \
                and it[0].raw == "u":
            k += 1
            if k == len(it):
                return ("prefix",) if n == last else ("error",)
            if it[k].kind != sqltok.STRING:
                return ("error",)
            k += 1
        name = "?column?"
        if k < len(it) and it[k].kind == sqltok.IDENT and it[k].value == "as":
            k += 1
            if k == len(it):
                return ("prefix",) if n == last else ("error",)
        if k < len(it):
            if it[k].kind in (sqltok.OP, sqltok.SELF, sqltok.OTHER):
                return ("unknown",)                 # an operator may go on the expression
            if it[k].kind not in (sqltok.IDENT, sqltok.QIDENT):
                return ("error",)                   # a literal after a literal
            name = it[k].value
            k += 1
        if k < len(it):
            return ("unknown",) if it[k].kind in (sqltok.OP, sqltok.SELF, sqltok.OTHER) \
                else ("error",)
        cols.append((name, val))
    return ("ok", cols)


def _predict(text: str):
    """What the server answers to text + ';' as sqltok reads it: ("ok", [(name, value)]),
    ("lexerror", <message start>), ("error",) (a syntax error first) or ("unknown",). The ';'
    may end up inside a trailing '--' comment: the statement then simply has none."""
    toks = sqltok.tokenize(text + ";", std=True, strict=False)
    if not toks or toks[0].value != "select":
        return ("unknown",)
    problems = [(t.pos, t.err) for t in toks if t.err]
    try:
        sqltok.tokenize(text + ";", std=True)
    except sqltok.LexError as e:
        problems.append((e.pos, "unterminated " + e.what))
    if problems:
        pos, msg = min(problems)
        got = _items([t for t in toks[1:] if t.pos < pos])
        return ("lexerror", msg) if got[0] in ("prefix", "ok") else got
    body = toks[1:-1] if toks[-1].value == ";" else toks[1:]
    got = _items(body)
    return ("error",) if got[0] == "prefix" else got


_COL = re.compile(r'^\t +\d+: (.*) = "(.*)"\t\(typeid = ')


class PgDifferential(unittest.TestCase):
    """sqltok against the real lexer: PostgreSQL in single-user mode (no socket, no server),
    a scratch cluster made by initdb in a temporary directory. Each case is a SELECT of string
    literals (plain, E, U& with or without UESCAPE, dollar-quoted, quote continuations) with
    nested comments and '--' comments between them, sometimes cut short. sqltok predicts the
    column names and values, or the lexer error ('unterminated ...'), or another error."""
    N = 1000

    @classmethod
    def setUpClass(cls):
        cls.why = ""
        pg, initdb = os.path.join(PGBIN, "postgres"), os.path.join(PGBIN, "initdb")
        if sqltok is None:
            return
        if not (os.access(pg, os.X_OK) and os.access(initdb, os.X_OK)):
            cls.why = f"NOT RUN: no PostgreSQL binaries in {PGBIN} (set PCG_TEST_PGBIN)"
            return
        cls.tmp = tempfile.mkdtemp(prefix="pcg-r13-pg-")
        data = os.path.join(cls.tmp, "data")
        r = subprocess.run([initdb, "-D", data, "--no-sync", "-A", "trust", "-E", "UTF8",
                            "--locale=C", "-U", "pcg"], capture_output=True, text=True,
                           timeout=300)
        if r.returncode != 0:
            cls.why = f"NOT RUN: initdb failed here: {r.stderr[-300:]}"
            return
        rng = random.Random(13)
        cls.cases = [_pg_case(rng) for _ in range(cls.N)]
        script = "".join(f"{c};\n\nSELECT 'pcgmark{k}' AS pcgmark;\n\n"
                         for k, c in enumerate(cls.cases))
        p = subprocess.run([pg, "--single", "-j", "-D", data, "postgres"], input=script,
                           capture_output=True, text=True, timeout=300)
        cls.out, cls.err = p.stdout, p.stderr
        ver = subprocess.run([pg, "--version"], capture_output=True, text=True).stdout.strip()
        cls.version = ver

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "tmp", None):
            shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_sqltok_predicts_the_server(self):
        if sqltok is None:
            self.fail("fails before: no sqltok")
        if self.why:
            self.skipTest(self.why)
        # stdout: per case, the result block before its marker (or nothing: an error)
        blocks, cur = [], []
        for ln in self.out.splitlines():
            m = _COL.match(ln)
            if m and m.group(1) == "pcgmark":
                blocks.append(cur)
                cur = []
            elif m:
                cur.append((m.group(1), m.group(2)))
        errs = [ln.split("ERROR:  ", 1)[1] for ln in self.err.splitlines() if "ERROR:  " in ln]
        self.assertEqual(len(blocks), self.N, self.err[-500:])
        bad, ei, seen = [], 0, {"ok": 0, "lexerror": 0, "error": 0, "unknown": 0}
        for k, (case, got) in enumerate(zip(self.cases, blocks)):
            want = _predict(case)
            seen[want[0]] += 1
            if want[0] == "ok":
                if got != want[1]:
                    bad.append((case, want, got))
                if not got and want[1]:
                    ei += 1                         # the server's error for this case
                continue
            if got:
                bad.append((case, want, got))
                continue
            if want[0] == "unknown":
                ei += 0 if got else 1
                continue
            msg = errs[ei] if ei < len(errs) else ""
            ei += 1
            if want[0] == "lexerror" and not msg.startswith(want[1]):
                bad.append((case, want, msg))
            elif want[0] == "error" and msg.startswith("unterminated"):
                bad.append((case, want, msg))
        self.assertEqual(bad[:3], [], f"{len(bad)} of {self.N} differ ({self.version}; {seen})")
        self.assertEqual(ei, len(errs), "every server error belongs to a predicted error")
        self.assertGreater(seen["ok"], 100)
        self.assertGreater(seen["lexerror"], 10)


if __name__ == "__main__":
    unittest.main()
