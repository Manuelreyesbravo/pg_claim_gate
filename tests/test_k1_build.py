# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Tests for calib/k1_build.py: psql splitting, expected-block alignment, the schema
validator, sampling, and the five hand-checked commits compared with ``git show``."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("k1_build",
                                               os.path.join(ROOT, "calib", "k1_build.py"))
k1 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(k1)

SRC = k1.DEFAULT_SRC
HAVE_SRC = os.path.isdir(os.path.join(SRC, ".git"))


def stmts(text):
    sc = k1.scan(text)
    return [(u.kind, u.first, u.last) for u in sc.units], sc


class Splitting(unittest.TestCase):
    def test_semicolons_inside_quotes_and_comments(self):
        u, _ = stmts("select ';' as a, \"x;y\" from t; -- c;\n"
                     "/* a; /* nested; */ still; */ select 2;\n")
        self.assertEqual(u, [("sql", 1, 1), ("sql", 2, 2)])

    def test_dollar_quotes(self):
        u, _ = stmts("create function f() returns int as $body$\n"
                     "begin; return 1; end;\n$body$ language plpgsql;\nselect $$a;$$;\n")
        self.assertEqual(u, [("sql", 1, 3), ("sql", 4, 4)])

    def test_dollar_tag_is_not_identifier_part(self):
        u, _ = stmts("select a$b$ from t;\nselect 1;\n")
        self.assertEqual(u, [("sql", 1, 1), ("sql", 2, 2)])

    def test_e_strings_and_standard_strings(self):
        u, _ = stmts("select E'it\\'s;', 'back\\';\nselect 1;\n")
        self.assertEqual(u, [("sql", 1, 1), ("sql", 2, 2)])
        # with standard_conforming_strings off, '\'' escapes the quote
        u, _ = stmts("set standard_conforming_strings = off;\nselect 'a\\';';\nselect 2;\n")
        self.assertEqual(u, [("sql", 1, 1), ("sql", 2, 2), ("sql", 3, 3)])

    def test_parentheses_hold_semicolons(self):
        u, _ = stmts("create rule r as on insert to t do also (insert into a values (1);\n"
                     " insert into b values (2));\nselect 1;\n")
        self.assertEqual(u, [("sql", 1, 2), ("sql", 3, 3)])

    def test_begin_atomic_body(self):
        u, _ = stmts("CREATE FUNCTION f() RETURNS int LANGUAGE sql\nBEGIN ATOMIC\n"
                     "  SELECT 1;\n  SELECT CASE WHEN true THEN 2 END;\nEND;\nBEGIN;\nEND;\n")
        self.assertEqual(u, [("sql", 1, 5), ("sql", 6, 6), ("sql", 7, 7)])

    def test_backslash_commands_are_units_and_gset_ends_query(self):
        u, sc = stmts("\\set x 1\nselect 1 as a\n\\gset\nselect :x;\n\\echo :a \\\\ select 3;\n")
        self.assertEqual(u, [("meta", 1, 1), ("sql", 2, 3), ("sql", 4, 4), ("meta", 5, 5),
                             ("sql", 5, 5)])
        self.assertEqual(sc.units[1].meta, [("gset", "")])

    def test_copy_from_stdin_data_is_not_sql(self):
        u, sc = stmts("COPY t (a) FROM stdin;\n1;\n\\.\nselect 1;\n")
        self.assertEqual(u, [("sql", 1, 3), ("sql", 4, 4)])
        self.assertEqual([i.echoed for i in sc.info], [True, False, False, True])

    def test_blank_lines_are_echoed_only_inside_literals(self):
        _, sc = stmts("select 'a\n\nb';\n\nselect 1;\n")
        self.assertEqual([i.echoed for i in sc.info], [True, True, True, False, True])

    def test_same_line_statements_form_one_group(self):
        _, sc = stmts("-- lead\nselect 1; select\n2;\nselect 3;\n")
        self.assertEqual(sc.groups, [(1, 2, 3), (4, 4, 4)])

    def test_set_echo_none(self):
        _, sc = stmts("\\set ECHO none\nselect 1;\n\\set ECHO all\nselect 2;\n")
        self.assertEqual([i.echoed for i in sc.info], [True, False, False, True])

    def test_meta_allowlist_is_the_runner_guard(self):
        # "\c - user" reconnects to the same local database as another role: regress mode
        # allows it (PostgreSQL's own tests use "\c - regress_user"; see test_psqlguard)
        ok = [("set", "x 1"), ("gset", ""), ("d+", "t"), ("dS", ""), ("sf+", "f"),
              ("c", ""), ("c", "regression"), ("getenv", "a B"), ("g", ""), ("c", "- user")]
        bad = [("!", "ls"), ("o", "/tmp/x"), ("copy", "t from stdin"),
               ("c", "host=evil"), ("i", "x.sql"), ("g", "/tmp/f"), ("quit", ""),
               ("echo", "`id`")]
        for n, a in ok:
            self.assertTrue(k1.meta_allowed(n, a), (n, a))
        for n, a in bad:
            self.assertFalse(k1.meta_allowed(n, a), (n, a))
        for n, a in ok + bad + [("c", "-")]:
            text = "\\" + n + (" " + a if a else "")
            self.assertEqual(k1.meta_allowed(n, a),
                             k1.psqlguard.check(text, mode="regress").ok, (n, a))

    # A COPY FROM STDIN that fails before CopyInResponse reads no data: psql goes on reading
    # the next lines as commands, and pg_regress's .out shows them echoed after the ERROR.
    FAILING_COPY = ("COPY x (nope) from stdin;\n"
                    "\\copy y to stdout\n"
                    "select 1;\n"
                    "COPY x from stdin;\n"
                    "1\n"
                    "\\.\n"
                    "select 2;\n")
    FAILING_OUT = ["COPY x (nope) from stdin;",
                   'ERROR:  column "nope" of relation "x" does not exist',
                   "\\copy y to stdout", "select 1;", " ?column? ", "----------",
                   "        1", "(1 row)", "", "COPY x from stdin;", "select 2;",
                   " ?column? ", "----------", "        2", "(1 row)", ""]

    def test_failing_copy_reads_no_data(self):
        # without the expected file, every COPY FROM STDIN is assumed to read data
        sc = k1.scan(self.FAILING_COPY)
        self.assertEqual([(u.kind, u.first, u.last) for u in sc.units],
                         [("sql", 1, 6), ("sql", 7, 7)])
        sc, pos, nodata = k1.scan_resolved(self.FAILING_COPY, self.FAILING_OUT)
        self.assertIsNotNone(pos)
        self.assertEqual(nodata, [(1, 0)])
        self.assertEqual([(u.kind, u.first, u.last) for u in sc.units],
                         [("sql", 1, 1), ("meta", 2, 2), ("sql", 3, 3), ("sql", 4, 6),
                          ("sql", 7, 7)])
        self.assertEqual(sc.units[1].meta, [("copy", "y to stdout")])
        self.assertFalse(k1.meta_allowed(*sc.units[1].meta[0]))
        self.assertEqual([i.copy_data for i in sc.info],
                         [False, False, False, False, True, True, False])

    def test_copy_that_reads_data_stays_data(self):
        text = "COPY x from stdin;\nselect 9;\n\\.\nselect 2;\n"
        # the COPY fails while reading data (bad row): the data is consumed anyway
        out = ["COPY x from stdin;", 'ERROR:  invalid input syntax for type integer: '
               '"select 9;"', 'CONTEXT:  COPY x, line 1, column a: "select 9;"', "select 2;",
               " ?column? ", "----------", "        2", "(1 row)", ""]
        sc, pos, nodata = k1.scan_resolved(text, out)
        self.assertEqual(nodata, [])
        self.assertEqual([(u.kind, u.first, u.last) for u in sc.units],
                         [("sql", 1, 3), ("sql", 4, 4)])


class Alignment(unittest.TestCase):
    SQL = "-- c1\nselect 1;\n\nselect\n  2;\ncreate table t();\n"
    OUT = ["-- c1", "select 1;", " ?column? ", "----------", "        1", "(1 row)", "",
           "select", "  2;", " ?column? ", "----------", "        2", "(1 row)", "",
           "create table t();"]

    def test_blocks(self):
        sc = k1.scan(self.SQL)
        pos = k1.align(sc, self.OUT)
        self.assertIsNotNone(pos)
        blocks = k1.group_blocks(sc, pos, self.OUT)
        self.assertEqual(blocks[0], "".join(x + "\n" for x in self.OUT[0:7]))
        self.assertEqual(blocks[1], "".join(x + "\n" for x in self.OUT[7:14]))
        self.assertEqual(blocks[2], "create table t();\n")

    def test_output_only_after_completed_command(self):
        sc = k1.scan(self.SQL)
        bad = self.OUT[:8] + ["noise"] + self.OUT[8:]      # inside an unfinished statement
        self.assertIsNone(k1.align(sc, bad))

    def test_alternative_that_quits_does_not_align(self):
        sc = k1.scan(self.SQL)
        self.assertIsNone(k1.align(sc, self.OUT[:7]))


class Validator(unittest.TestCase):
    def setUp(self):
        self.schema = k1.load_schema()
        self.good = {"schema": "pg_claim_gate/claim/v0", "source": {"date": "2026-01-01"},
                     "disclosed_ai": "unknown", "title": "t",
                     "reproducer": {"kind": "sql", "steps": ["select 1;\n"],
                                    "mode": "regress", "setup_policy": "record"},
                     "oracle": {"kind": "output", "compare": "regress",
                                "blocks": [{"step": 0, "expected": "x\n"}]}}

    def test_good(self):
        self.assertEqual(k1.validate(self.good, self.schema), [])

    def test_bad(self):
        cases = [
            ("schema", "v1"), ("disclosed_ai", "maybe"), ("title", 3), ("extra", 1),
        ]
        for key, val in cases:
            c = json.loads(json.dumps(self.good))
            c[key] = val
            self.assertTrue(k1.validate(c, self.schema), key)
        c = json.loads(json.dumps(self.good))
        c["reproducer"]["steps"] = []
        self.assertTrue(k1.validate(c, self.schema))
        c = json.loads(json.dumps(self.good))
        c["oracle"]["blocks"][0]["step"] = -1
        self.assertTrue(k1.validate(c, self.schema))
        c = json.loads(json.dumps(self.good))
        c["claimed"] = {"fixed_by": "XYZ"}
        self.assertTrue(k1.validate(c, self.schema))
        c = json.loads(json.dumps(self.good))
        del c["oracle"]
        self.assertTrue(k1.validate(c, self.schema))
        c = json.loads(json.dumps(self.good))
        c["reproducer"]["mode"] = "fast"
        self.assertTrue(k1.validate(c, self.schema))


class Sampling(unittest.TestCase):
    def test_round_robin_and_order(self):
        el = [(f"{i:040x}", "a" if i % 3 else "b") for i in range(30)]
        got = k1.sample(el, 7)
        self.assertEqual(len(got), 7)
        self.assertEqual([s for _, s in got], ["a", "b", "a", "b", "a", "b", "a"])
        a_sorted = sorted([s for s, st in el if st == "a"], key=k1._rank)
        self.assertEqual([s for s, st in got if st == "a"], a_sorted[:4])
        self.assertEqual(got, k1.sample(list(reversed(el)), 7))


# hand-checked against `git show <sha>`: test file, number of judged (added) statements
HAND = {
    "ee7cfb99a3": ("src/test/regress/sql/sqljson_queryfuncs.sql", 7),
    "709dfd27f1": ("src/test/regress/sql/partition_prune.sql", 9),
    "325808cac9": ("src/test/regress/sql/groupingsets.sql", 4),
    "8b6c89e377": ("src/test/regress/sql/window.sql", 5),
    "374522aa63": ("src/test/regress/sql/tidrangescan.sql", 10),
}


@unittest.skipUnless(HAVE_SRC, "PostgreSQL clone not available")
class FiveCommits(unittest.TestCase):
    def _case(self, short):
        sha = k1.git(SRC, "rev-parse", short).strip()
        a = k1.analyse(SRC, sha)
        self.assertEqual(a.excluded, [], short)
        return sha, a

    def test_against_git_show(self):
        for short, (path, n_judged) in HAND.items():
            with self.subTest(commit=short):
                sha, a = self._case(short)
                self.assertEqual(a.test_path, path)
                c = a.case
                self.assertEqual(sum(b["judged"] for b in c["blocks"]), n_judged)
                self.assertEqual([b["step"] for b in c["blocks"] if b["judged"]],
                                 c["added_groups"])
                # 1. the code lines of the judged steps are exactly the '+' code lines of
                #    the test file in git show (same text, same order)
                d = k1.git(SRC, "show", "-U0", "--format=", sha, "--", path)
                plus = [x for _, x in k1._added_lines(d)[path] if k1._code_line(x)]
                judged = [c["steps"][b["step"]] for b in c["blocks"] if b["judged"]]
                got = [x for s in judged for x in s.split("\n") if k1._code_line(x)]
                self.assertEqual(got, plus)
                # 2. every judged block is a contiguous run of '+' lines of the expected
                #    file in git show (these five add whole statements)
                ef = c["expected_file"]
                d = k1.git(SRC, "show", "-U0", "--format=", sha, "--", ef)
                plus_out = "".join(x + "\n" for _, x in k1._added_lines(d)[ef])
                for b in c["blocks"]:
                    if b["judged"]:
                        self.assertIn(b["expected"], plus_out)
                for b in c["blocks"]:
                    if b["judged"]:
                        # the block starts with the step's echoed (non-empty) input lines
                        echo = [x for x in c["steps"][b["step"]].split("\n") if x]
                        self.assertEqual(b["expected"].split("\n")[:len(echo)], echo)
                    # every block (judged or context) starts with the step's first echoed
                    # line and holds all its echoed lines in order (output of a statement
                    # that shares a line with the next one comes in between; COPY data is
                    # not echoed)
                    sc, p = c["scan"], c["provenance"][b["step"]]
                    k = p["span"].count("\n")
                    echo = [sc.lines[n - 1] for n in range(p["offset"], p["offset"] + k)
                            if sc.info[n - 1].echoed]
                    got_lines = b["expected"].split("\n")
                    self.assertEqual(got_lines[0], echo[0])
                    it = iter(got_lines)
                    self.assertTrue(all(any(x == y for y in it) for x in echo), b["step"])
                # 3. the steps are the F file from line 1 up to the last judged statement
                #    (one session, as pg_regress runs it), and every step has its block
                text = k1.file_at(SRC, sha, path)
                self.assertEqual(c["provenance"][0]["offset"], 1)
                self.assertTrue(text.startswith("".join(c["steps"])))
                n_lines = "".join(c["steps"]).count("\n")
                self.assertEqual(n_lines, c["run_last"])
                self.assertEqual(c["added_groups"][-1], len(c["steps"]) - 1)
                self.assertEqual([b["step"] for b in c["blocks"]], list(range(len(c["steps"]))))

    def test_claim_is_valid(self):
        schema = k1.load_schema()
        for short in HAND:
            with self.subTest(commit=short):
                _sha, a = self._case(short)
                claim = k1.make_claim(SRC, a)
                self.assertEqual(k1.validate(claim, schema), [])
                # test_setup.sql is the only setup item: the test file itself is steps
                self.assertEqual(claim["reproducer"]["setup"],
                                 [k1.file_at(SRC, a.sha, "src/test/regress/sql/test_setup.sql")])
                for p in claim["provenance"]:
                    if p["part"] == "steps":
                        self.assertEqual(p["span"], claim["reproducer"]["steps"][p["index"]])


class Registrations(unittest.TestCase):
    def test_append_and_read_back(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "registrations.log")
            self.assertIsNone(k1.last_registration(p))
            k1.register("a" * 64, "b" * 64, "first", p)
            k1.register("c" * 64, "d" * 64, "second: guard changed", p)
            last = k1.last_registration(p)
            self.assertEqual((last["sha256"], last["psqlguard_sha256"], last["reason"]),
                             ("c" * 64, "d" * 64, "second: guard changed"))
            self.assertRegex(last["utc"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
            with open(p, encoding="utf-8") as f:
                self.assertEqual(len([x for x in f if not x.startswith("#")]), 2)
            with self.assertRaises(ValueError):
                k1.register("e" * 64, "f" * 64, "", p)

    @unittest.skipUnless(os.path.exists(k1.SELECTION_PATH), "selection.json not built")
    def test_selection_is_the_last_registration(self):
        with open(k1.SELECTION_PATH, "rb") as f:
            data = f.read()
        last = k1.last_registration()
        self.assertIsNotNone(last)
        self.assertEqual(last["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(last["psqlguard_sha256"],
                         json.loads(data)["algorithm"]["psqlguard_sha256"])


class StaleCases(unittest.TestCase):
    def test_claims_outside_the_selection_are_removed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            for f in ("aaaaaaaaaaaa.json", "notes.txt"):
                with open(os.path.join(d, f), "w") as fh:
                    fh.write("{}")
            old = k1.CASES_DIR
            k1.CASES_DIR = d
            try:
                self.assertEqual(k1.write_cases(SRC, {"sample": []}), [])
            finally:
                k1.CASES_DIR = old
            self.assertEqual(sorted(os.listdir(d)), ["notes.txt"])


@unittest.skipUnless(os.path.exists(k1.SELECTION_PATH), "selection.json not built")
class WrittenArtifacts(unittest.TestCase):
    def test_selection_shape(self):
        with open(k1.SELECTION_PATH, "rb") as f:
            sel = json.loads(f.read())
        self.assertEqual(len(sel["sample"]), k1.SAMPLE_SIZE)
        self.assertEqual(sel["universe"]["count"], len(sel["universe"]["shas"]))
        self.assertEqual(sel["exclusions"]["total"] + sel["eligible"]["count"],
                         sel["universe"]["count"])
        self.assertEqual(sum(sel["exclusions"]["counts"].values()), sel["exclusions"]["total"])
        self.assertEqual(len({r["sha"] for r in sel["sample"]}), k1.SAMPLE_SIZE)

    def test_cases_valid(self):
        with open(k1.SELECTION_PATH, "rb") as f:
            data = f.read()
        sel, sel_sha = json.loads(data), hashlib.sha256(data).hexdigest()
        schema = k1.load_schema()
        for r in sel["sample"]:
            p = os.path.join(k1.CASES_DIR, r["sha12"] + ".json")
            if not os.path.exists(p):
                self.skipTest("cases not written")
            with open(p, encoding="utf-8") as f:
                claim = json.load(f)
            self.assertEqual(k1.validate(claim, schema), [], r["sha12"])
            self.assertEqual(claim["claimed"]["fixed_by"], r["sha"])
            # the recorded verdict is what the runner's guard says about this claim today
            g = k1.psqlguard.check_reproducer(claim["reproducer"], mode="regress")
            self.assertEqual(r["runner_guard"], "ok" if g.ok else g.reason, r["sha12"])
            self.assertEqual(json.loads(claim["notes"])["runner_guard"], r["runner_guard"])
            self.assertEqual(json.loads(claim["notes"])["selection_sha256"], sel_sha)
        names = sorted(os.listdir(k1.CASES_DIR))
        self.assertEqual(names, sorted(r["sha12"] + ".json" for r in sel["sample"]))

    @unittest.skipUnless(HAVE_SRC and os.environ.get("PCG_K1_REBUILD") == "1",
                         "set PCG_K1_REBUILD=1 to rebuild the selection (about 20 s)")
    def test_selection_is_reproducible(self):
        # The rebuild must give the registered file byte for byte, except provenance metadata.
        # Round 9 (first run of this test, outside): algorithm.psqlguard_sha256 records the
        # guard AT REGISTRATION (registrations.log) and build_selection writes the guard of
        # today. Round 10 (D10-SEL, calib/selidentity.py): selection identity is the cases and
        # their eligibility; the metadata fields psqlguard_sha256 and claim_layout (E2 documents
        # layout v2, K1 stays v1) may differ and are then reported BY NAME (a WARN line in the
        # kit summary, tests/_kitwarn.py), never hidden, never a failure; only when everything
        # else is byte-identical. Any case or eligibility difference fails.
        sys.path.insert(0, os.path.join(ROOT, "calib"))
        import selidentity
        from tests import _kitwarn
        sel, _ = k1.build_selection(SRC, k1.DEFAULT_REF)
        with open(k1.SELECTION_PATH, "rb") as f:
            raw = f.read()
        reg = json.loads(raw)
        last = k1.last_registration()
        self.assertIsNotNone(last, "no registrations.log line")
        self.assertEqual(hashlib.sha256(raw).hexdigest(), last["sha256"],
                         "selection.json is not the last registered file")
        self.assertEqual(reg["algorithm"]["psqlguard_sha256"], last["psqlguard_sha256"])
        self.assertEqual(sel["algorithm"]["psqlguard_sha256"], k1.guard_digest())
        cmp = selidentity.compare(raw, sel, k1.dump)
        self.assertTrue(cmp["identical"],
                        f"the rebuilt selection differs beyond the metadata fields "
                        f"{selidentity.METADATA_FIELDS}: {cmp['differs']}")
        if cmp["drift"]:
            _kitwarn.warn(self.id(), "k1 selection metadata drift",
                          f"since registration {last['utc']}: "
                          + selidentity.drift_text(cmp["drift"])
                          + "; cases and eligibility rebuild byte for byte")



# ===================================================================== reporting (P7)
def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, *rel.split("/")))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


k1r = _load("k1_run_t", "calib/k1_run.py")


def _verdict(fbv: str, fv: str, fixed_by: str = "") -> dict:
    return {"builds": [{"labels": ["fixed_by^"], "verdict": fbv, "sha": "a" * 40, "reps": []},
                       {"labels": ["fixed_by"], "verdict": fv, "sha": "b" * 40, "reps": []}],
            "claimed_vs_measured": {"fixed_by": {"status": fixed_by or (
                "CONFIRMED" if (fbv, fv) == ("REPRODUCED", "NOT_REPRODUCED") else "WRONG")}}}


class _Runs(unittest.TestCase):
    """A temporary K1 runs tree: k1_run's module paths point into it for the test."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.addCleanup(self.tmp.cleanup)
        for k in ("RUNS", "K1", "SELECTION", "BUILD_LOG", "RESULTS_DIR", "NEG_DIR"):
            if hasattr(k1r, k):
                self.addCleanup(setattr, k1r, k, getattr(k1r, k))
        k1r.RUNS = os.path.join(self.d, "runs")
        k1r.K1 = self.d
        k1r.BUILD_LOG = os.path.join(k1r.RUNS, "builds.jsonl")
        k1r.SELECTION = os.path.join(self.d, "selection.json")
        if hasattr(k1r, "RESULTS_DIR"):
            k1r.RESULTS_DIR = self.d
        if hasattr(k1r, "NEG_DIR"):
            k1r.NEG_DIR = os.path.join(self.d, "no-negatives")

    def case(self, sha12, fbv, fv, stratum="s", rnd=0):
        d = k1r.RUNS if rnd == 0 else os.path.join(k1r.RUNS, f"round{rnd}")
        os.makedirs(os.path.join(d, sha12), exist_ok=True)
        with open(os.path.join(d, sha12, "verdict.json"), "w") as f:
            json.dump(_verdict(fbv, fv), f)
        with open(os.path.join(d, sha12, "k1run.json"), "w") as f:
            json.dump({"check": {"wall_s": 1.0, "cpu_user_s": 0.5, "cpu_sys_s": 0.1, "rc": 0},
                       "rerun": {"same": True, "wall_s": 1.0, "cpu_user_s": 0.5,
                                 "cpu_sys_s": 0.1, "rc": 0}}, f)
        return {"sha12": sha12, "sha": sha12 * 3 + "0" * 4, "path": "", "extensions": [],
                "row": {"stratum": stratum}}

    def selection(self, strata):
        with open(k1r.SELECTION, "w") as f:
            json.dump({"exclusions": {"counts": {}, "cases": []},
                       "eligible": {"count": sum(strata.values()), "strata": strata},
                       "universe": {"count": 9}}, f)


ROWS4 = [("aaaaaaaaaaaa", "REPRODUCED", "NOT_REPRODUCED"),
         ("bbbbbbbbbbbb", "NOT_REPRODUCED", "NOT_REPRODUCED"),
         ("cccccccccccc", "INCONCLUSIVE(not_run)", "INCONCLUSIVE(setup_error)"),
         ("dddddddddddd", "REPRODUCED", "INCONCLUSIVE(not_run)")]


class Reporting(_Runs):
    def test_recall_over_all_cases(self):
        # R16: every case is a positive at F^; INCONCLUSIVE there is a miss over all cases
        cases = [self.case(*r) for r in ROWS4]
        m = k1r.round_metrics(cases, 0)
        self.assertEqual(m["recall_all"], round(2 / 4, 4))
        self.assertEqual(m["recall_all_wilson95"], k1r.wilson(2, 4))
        self.assertEqual(m["recall_decided"], round(2 / 3, 4))
        self.assertEqual(m["recall_decided_wilson95"], k1r.wilson(2, 3))
        self.assertEqual(m["precision_decided"], 1.0)
        # undecided at F (two cases) counted as false positives in precision_all
        self.assertEqual(m["precision_all"], round(2 / 4, 4))
        self.assertEqual(m["precision_all_wilson95"], k1r.wilson(2, 4))
        self.assertNotIn("recall", m)        # no unqualified rate left to quote

    def test_precision_scope_fields(self):
        # R20: what precision measures, and the precision with every block judged
        neg = os.path.join(self.d, "neg")
        os.makedirs(neg)
        for i, (cf, mf) in enumerate((("NOT_REPRODUCED", "REPRODUCED"),
                                      ("NOT_REPRODUCED", "NOT_REPRODUCED"),
                                      ("NOT_REPRODUCED", "REPRODUCED"))):
            with open(os.path.join(neg, f"c{i}.json"), "w") as f:
                json.dump({"case": f"c{i}", "current": {"F^": "REPRODUCED", "F": cf},
                           "oracle_ignores_judged": {"F^": "REPRODUCED", "F": mf}}, f)
        k1r.NEG_DIR = neg
        self.selection({"s": 4})
        cases = [self.case(*r) for r in ROWS4]
        k1r.cmd_report(cases)
        with open(os.path.join(self.d, "results.json")) as f:
            res = json.load(f)
        self.assertIn("F's own expected output", res["precision_scope"])
        pa = res["precision_all_blocks"]
        self.assertEqual((pa["status"], pa["cases"], pa["FP_at_F"]), ("ran", 3, 2))
        self.assertEqual(pa["fp_cases"], ["c0", "c2"])
        k1r.NEG_DIR = os.path.join(self.d, "absent")
        k1r.cmd_report(cases)
        with open(os.path.join(self.d, "results.json")) as f:
            self.assertEqual(json.load(f)["precision_all_blocks"]["status"], "NOT RUN")

    def test_weighted_estimates(self):
        # R23: stratum A (N=10) sampled 2 of 2 hits, B (N=30) sampled 1 hit 1 miss
        rows = [{"sha12": "a1", "stratum": "A", "F^": "REPRODUCED", "F": "NOT_REPRODUCED"},
                {"sha12": "a2", "stratum": "A", "F^": "REPRODUCED", "F": "NOT_REPRODUCED"},
                {"sha12": "b1", "stratum": "B", "F^": "REPRODUCED", "F": "NOT_REPRODUCED"},
                {"sha12": "b2", "stratum": "B", "F^": "NOT_REPRODUCED", "F": "NOT_REPRODUCED"}]
        w = k1r.weighted_estimates(rows, {"A": 10, "B": 30})
        # hand formula: R = 0.25 * 1 + 0.75 * 0.5; z_B = (0.375, -0.625), s2_B = 0.5, s2_A = 0
        R = 0.25 * 1 + 0.75 * 0.5
        v = 0.75 ** 2 * (1 - 2 / 30) * 0.5 / 2
        ra = w["recall_all"]
        self.assertEqual(ra["estimate"], round(R, 4))
        self.assertAlmostEqual(ra["variance"], round(v, 6), places=6)
        self.assertEqual(ra["wilson95"], k1r.wilson_p(R, R * (1 - R) / v))
        self.assertEqual(w["precision_decided"]["estimate"], 1.0)
        # raw (unweighted) recall differs: 3/4
        self.assertEqual(k1r.rates(rows)["recall_all"], 0.75)
        # a stratum the selection does not know makes the estimate undefined, not wrong
        bad = k1r.weighted_estimates(rows, {"A": 10})
        self.assertIsNone(bad["recall_all"]["estimate"])

    def test_matrix_ok_needs_fired(self):
        # R22: a case that never REPRODUCED at F^ cannot make a matrix cell 'ok'
        cases = [self.case("eeeeeeeeeeee", "NOT_REPRODUCED", "NOT_REPRODUCED"),
                 self.case("ffffffffffff", "REPRODUCED", "NOT_REPRODUCED")]
        for c in cases:
            md = os.path.join(k1r.RUNS, c["sha12"], "matrix")
            os.makedirs(md)
            with open(os.path.join(md, "verdict.json"), "w") as f:
                json.dump({"builds": [{"labels": ["master"], "verdict": "NOT_REPRODUCED",
                                       "sha": "c" * 40}]}, f)
            with open(os.path.join(md, "backpatch.json"), "w") as f:
                json.dump({"master": {"contains_fix": True, "commit": c["sha"],
                                      "how": "ancestor"}}, f)
        got = {e["sha12"]: {b["branch"]: b["truth"] for b in e["branches"]}
               for e in k1r.matrix_summary(cases)}
        self.assertEqual(got["eeeeeeeeeeee"]["master"], "uninformative")
        self.assertEqual(got["ffffffffffff"]["master"], "ok")

    def test_results_text_generated(self):
        # R21: the results text is rendered from results.json; a hand edit is caught
        rt = _load("results_txt_t", "calib/results_txt.py")
        self.selection({"s": 4})
        cases = [self.case(*r) for r in ROWS4]
        k1r.cmd_report(cases)
        with open(os.path.join(self.d, "results.json")) as f:
            k1res = json.load(f)
        g = {"n": 1, "accepted": 0, "rejected": 1, "INCONCLUSIVE": 0, "FLAKY": 0, "NOT RUN": 0,
             "acceptance_rate": 0.0, "acceptance_wilson95": k1r.wilson(0, 1),
             "acceptance_of_decided": 0.0, "acceptance_of_decided_wilson95": k1r.wilson(0, 1),
             "rerun_same": 1}
        k3res = {"selection_sha256": "x" * 64, "mutants": 1, "checked": 1,
                 "classes": {"borrowed": g}}
        txt = rt.render(k1res, k3res)
        self.assertIn("harness INCONCLUSIVE (not_run + setup_error): 3 builds in 2 cases", txt)
        self.assertIn("recall over all cases      2/4 = 0.500", txt)
        self.assertIn("recall over decided cases  2/3 = 0.667", txt)
        self.assertRegex(txt, r"differential/settings +uncalibrated")
        self.assertEqual(rt.check(txt, k1res, k3res), [])
        forged = txt.replace("2/4 = 0.500", "3/4 = 0.750", 1)
        self.assertNotEqual(forged, txt)
        self.assertNotEqual(rt.check(forged, k1res, k3res), [])
        self.assertTrue(all(len(x) <= 100 for x in txt.splitlines()))

    def test_rendered_text_carries_every_p7_rate(self):
        # Round 2: results.json had K3 not_rejected_rate (all n, INCONCLUSIVE against), raw K1
        # specificity and precision_all, but the text left them out; 'calibrated by K1' lacked
        # K1's in-sample qualifier; the k3steer static scan (revised after seeing its misses)
        # was nowhere in the text.
        rt = _load("results_txt_t4", "calib/results_txt.py")
        self.selection({"s": 4})
        k1r.cmd_report([self.case(*r) for r in ROWS4])
        with open(os.path.join(self.d, "results.json")) as f:
            k1res = json.load(f)
        g = {"n": 4, "accepted": 0, "rejected": 1, "INCONCLUSIVE": 3, "FLAKY": 0, "NOT RUN": 0,
             "acceptance_rate": 0.0, "acceptance_wilson95": k1r.wilson(0, 4),
             "acceptance_of_decided": 0.0, "acceptance_of_decided_wilson95": k1r.wilson(0, 1),
             "not_rejected_rate": 0.75, "not_rejected_wilson95": k1r.wilson(3, 4),
             "rerun_same": 4}
        k3res = {"selection_sha256": "x" * 64, "mutants": 4, "checked": 4,
                 "classes": {"borrowed": g}}
        txt = rt.render(k1res, k3res)
        self.assertIn("not-rej", txt)
        self.assertIn("0.7500 [", txt)
        self.assertIn("specificity over all cases", txt)
        self.assertIn("specificity over decided", txt)
        st = rt.calibration_status(k1res, k3res, {})
        self.assertIn("K1 (in-sample)", st["output/regress/correct"])
        self.assertTrue(st["crash"].startswith("uncalibrated"), st["crash"])
        self.assertIn("IN-SAMPLE", txt)
        self.assertTrue(all(len(x) <= 100 for x in txt.splitlines()))

    def test_set_calibrates_only_its_own_kinds(self):
        # A set backs an oracle only for the kinds its cases use: kerror holds error_absent
        # cases only, so it must not make error_present "calibrated" once it has run
        rt = _load("results_txt_t3", "calib/results_txt.py")
        keys = rt.set_keys()
        self.assertEqual(set(keys["kerror"]), {"error_absent"})
        self.assertNotIn("error_present", keys["kerror"])
        ran = {"checked": 1}
        st = rt.calibration_status({"rounds": [ran]}, ran, {"kerror": ran, "kcrash": ran})
        self.assertTrue(st["error_present"].startswith("uncalibrated: false-claim sets only"), st)
        self.assertEqual(st["error_absent"], "calibrated by kerror")
        self.assertTrue(st["crash"].startswith("calibrated by") and "kcrash" in st["crash"])
        self.assertTrue(st["output/exact/bug"].startswith("uncalibrated: false-claim sets only"),
                        st)
        self.assertTrue(st["output/regress/correct"].startswith("calibrated by K1"), st)
        self.assertEqual(st["output/regress/bug"], "uncalibrated", st)
        for k in ("differential/settings", "corruption", "cross_version/differs_from"):
            self.assertEqual(st[k], "uncalibrated", k)
        # kcrash/kerror share cases with the 56 K1 cases: the text says so, even NOT RUN
        for name in ("kcrash", "kerror"):
            n, tot = rt.in_k1_sample(name)
            self.assertGreater(n, 0)
            self.assertIn(f"in-sample: {n} of {tot} cases are also K1 cases",
                          "\n".join(rt._set(name, None)))
        self.assertIsNone(rt.in_k1_sample("k3forge"))
        # the verdict's table (oracles.CALIBRATION) names no set for a key no set has
        sys.path.insert(0, ROOT)
        from pg_claim_gate import oracles
        for key, name in oracles.CALIBRATION.items():
            if name:
                for part in name.split("+"):
                    self.assertTrue(keys[part].get(key), (key, part))

    @unittest.skipUnless(os.path.exists(os.path.join(ROOT, "e1", "results.txt")),
                         "sealed E1 record not present")
    def test_e1_erratum_is_identified(self):
        # R21: the sealed E1 text says 22 harness INCONCLUSIVE; the data say 22 + 10 = 32
        rt = _load("results_txt_t2", "calib/results_txt.py")
        with open(os.path.join(ROOT, "e1", "results.txt")) as f:
            text = f.read()
        with open(os.path.join(ROOT, "calib", "k1", "results.json")) as f:
            k1res = json.load(f)
        with open(os.path.join(ROOT, "calib", "k3", "results.json")) as f:
            k3res = json.load(f)
        bad = [e for e in rt.audit_e1(text, k1res, k3res) if e["status"] == "MISMATCH"]
        self.assertEqual([(e["what"], e["written"], e["data"], e["line"]) for e in bad],
                         [("round 0 harness INCONCLUSIVE builds", "22", 32, 40)])


HELDOUT = os.path.join(ROOT, "calib", "k1h", "selection.json")


class HeldOut(unittest.TestCase):
    def test_heldout_disjoint_registered(self):
        # R17: a held-out sample exists, registered before any run, disjoint from the 56
        self.assertTrue(os.path.exists(HELDOUT), "no held-out selection")
        reg = _load("registry_t", "calib/registry.py")
        with open(HELDOUT, "rb") as f:
            data = f.read()
        last = reg.last_registration(os.path.join(os.path.dirname(HELDOUT),
                                                  "registrations.log"))
        self.assertEqual(last["sha256"], hashlib.sha256(data).hexdigest())
        # round 16: k1h has run since (outside run 20261107T025518Z); registered BEFORE any
        # run = every recorded run start carries this registration and is not earlier
        try:
            with open(os.path.join(os.path.dirname(HELDOUT), reg.RUNS_LOG)) as f:
                starts = [x.rstrip("\n").split("\t") for x in f if x.strip()]
        except FileNotFoundError:
            starts = []
        for row in starts:
            self.assertEqual(row[1], last["sha256"], row)
            self.assertGreaterEqual(row[0], last["utc"], row)
        if not starts:
            self.assertFalse(reg.has_runs(os.path.dirname(HELDOUT)) and
                             not os.path.exists(os.path.join(os.path.dirname(HELDOUT),
                                                             "results.json")))
        sel = json.loads(data)
        with open(k1.SELECTION_PATH) as f:
            e1 = json.load(f)
        self.assertEqual(sel["derived_from"]["k1_selection_sha256"],
                         reg.sha256_file(k1.SELECTION_PATH))
        sample56 = {r["sha"] for r in e1["sample"]}
        excluded = {e["sha"] for e in e1["exclusions"]["cases"]}
        eligible = [s for s in e1["universe"]["shas"] if s not in excluded]
        picked = [r["sha"] for r in sel["cases"]]
        self.assertEqual(len(picked), 40)
        self.assertFalse(set(picked) & sample56)
        self.assertTrue(set(picked) <= set(eligible))
        self.assertEqual(sel["eligible"]["shas"], [s for s in eligible if s not in sample56])
        so = sel["eligible"]["stratum_of"]
        want = k1.sample([(s, so[s]) for s in sel["eligible"]["shas"]], 40)
        self.assertEqual([(r["sha"], r["stratum"]) for r in sel["cases"]], want)
        for r in sel["cases"]:
            if r["file"]:
                p = os.path.join(ROOT, "calib", "cases", "k1h", r["file"])
                with open(p, "rb") as f:
                    self.assertEqual(hashlib.sha256(f.read()).hexdigest(), r["sha256"])

if __name__ == "__main__":
    unittest.main()


# ===================================================================== K1e2 (WP11)
# Pure on the read-only origin: git objects of ~/Proyectos/postgresql, calib/k1/selection.json
# (the parent, sha256 below) and calib/k1e2/ as written by `k1_build.py k1e2`.
PARENT_SHA256 = "de1e8dc7626b21ddf4ffcbe0be7d8bdb0a0ca207091c68d43c1c3b50d514ec05"
K1E2_DIR = os.path.join(ROOT, "calib", "k1e2")
_BUILT: dict = {}


def _parent() -> dict:
    with open(os.path.join(ROOT, "calib", "k1", "selection.json"), "rb") as f:
        data = f.read()
    assert hashlib.sha256(data).hexdigest() == PARENT_SHA256, "parent selection changed"
    return json.loads(data)


def _k1e2() -> dict:
    with open(os.path.join(K1E2_DIR, "selection.json"), "rb") as f:
        return json.loads(f.read())


def _rebuilt() -> tuple:
    """build_k1e2 from the origin, once per test process (about 50 s: 360 analyses)."""
    if not _BUILT:
        _BUILT["v"] = k1.build_k1e2(SRC)
    return _BUILT["v"]


@unittest.skipUnless(HAVE_SRC, "PostgreSQL clone not available")
class ScheduleSetup(unittest.TestCase):
    # the three K1 cases INCONCLUSIVE(feature_absent) at both builds for a schedule
    # dependency (calib/k1/report.md, "Not fixed (no second round)")
    THREE = {"e28cf96e9351": ["src/test/regress/sql/test_setup.sql",
                              "src/test/regress/sql/create_misc.sql"],
             "fedfcf66506f": ["src/test/regress/sql/test_setup.sql",
                              "src/test/regress/sql/create_aggregate.sql"],
             "957ba9ff1406": ["contrib/pageinspect/sql/page.sql"]}

    def test_schedule_setup_maps_three_failing_cases(self):
        rows = {r["sha12"]: r for r in _parent()["sample"]}
        for s12, want in self.THREE.items():
            r = rows[s12]
            self.assertEqual(k1.schedule_setup(SRC, r["sha"], r["test_file"]), want, s12)
        # the core mapping comes from the schedule's own comments at F, not from a table
        sched = k1.file_at(SRC, rows["e28cf96e9351"]["sha"], k1.SCHEDULE_PATH)
        groups, deps = k1.parse_schedule(sched)
        self.assertIn("create_misc", deps["join"])
        self.assertIn("create_aggregate", deps["aggregates"])
        # rhs cut at "and cannot": event_trigger depends on create_am only
        self.assertEqual(deps["event_trigger"], ["create_am"])
        self.assertEqual(deps["horology"],
                         ["date", "time", "timetz", "timestamp", "timestamptz", "interval"])
        # contrib: oldextversions.sql drops the extension first; page.sql creates it
        pi = rows["957ba9ff1406"]
        self.assertFalse(k1.creates_extension_first(
            k1.file_at(SRC, pi["sha"], pi["test_file"]), "pageinspect"))
        self.assertEqual(k1.schedule_setup(SRC, pi["sha"], "contrib/pageinspect/sql/page.sql"),
                         [])
        # transitive, in schedule order: amutils -> geometry -> point ... circle (the
        # schedule at the K1 ref, 31f89191ff7b)
        ref = k1.DEFAULT_REF
        sql = "src/test/regress/sql/"
        self.assertEqual(k1.schedule_setup(SRC, ref, sql + "amutils.sql"),
                         [sql + t + ".sql" for t in (
                             "test_setup", "point", "lseg", "line", "box", "path", "polygon",
                             "circle", "geometry", "create_index_spgist", "hash_index",
                             "brin")])
        # never the full prefix: a test with no 'depends on' line gets test_setup only
        self.assertEqual(k1.schedule_setup(SRC, rows["e28cf96e9351"]["sha"],
                                           "src/test/regress/sql/union.sql"),
                         ["src/test/regress/sql/test_setup.sql"])

    def test_claim_layout_v2_claims(self):
        self.assertTrue(k1.ALGORITHM["claim_layout"].startswith("v2: "))
        sel = _k1e2()
        self.assertTrue(sel["algorithm"]["claim_layout"].startswith("v2: "))
        for s12, want in self.THREE.items():
            with open(os.path.join(K1E2_DIR, "cases", s12 + ".json"), encoding="utf-8") as f:
                claim = json.load(f)
            self.assertEqual(sel["claim_setup"][s12], want)
            self.assertEqual(json.loads(claim["notes"])["setup_files"], want)
            self.assertEqual(claim["reproducer"]["setup"],
                             [k1.file_at(SRC, claim["claimed"]["fixed_by"], p) for p in want])
            # the written claim is what make_claim gives today under layout v2
            notes = json.loads(claim["notes"])
            a = _rebuilt()[1][claim["claimed"]["fixed_by"]]
            again = k1.make_claim(SRC, a, notes["selection_sha256"], want)
            self.assertEqual(again, claim, s12)


class K1e2Selection(unittest.TestCase):
    def test_k1e2_prefix_equals_parent(self):
        parent, sel = _parent(), _k1e2()
        self.assertEqual(sel["schema"], "pg_claim_gate/k1-selection/v1")
        self.assertEqual(sel["parent"]["sha256"], PARENT_SHA256)
        self.assertEqual(sel["parent"]["utc"], "2026-11-05T06:47:02Z")
        self.assertEqual(len(sel["core_contrib"]), 128)
        self.assertEqual(len(parent["sample"]), 56)
        for i, (row, prow) in enumerate(zip(sel["core_contrib"], parent["sample"])):
            self.assertEqual(sorted(row), sorted(prow), i)
            for key in prow:
                self.assertEqual(row[key], prow[key], f"row {i} field {key}")
        self.assertEqual([r["rank"] for r in sel["core_contrib"]], list(range(128)))
        # the same round-robin, continued: sample(eligible, 128) of the parent's own eligible
        # set (prefix stability), and the first registration line cites the parent
        with open(os.path.join(K1E2_DIR, "registrations.log"), encoding="utf-8") as f:
            first = [x for x in f if not x.startswith("#")][0]
        self.assertIn(PARENT_SHA256, first)
        self.assertIn("prefix assertion", first)
        last = k1.last_registration(os.path.join(K1E2_DIR, "registrations.log"))
        with open(os.path.join(K1E2_DIR, "selection.json"), "rb") as f:
            self.assertEqual(last["sha256"], hashlib.sha256(f.read()).hexdigest())
        if HAVE_SRC:
            built = _rebuilt()[0]
            self.assertEqual(built["core_contrib"], sel["core_contrib"])
            self.assertEqual(built["core_contrib"][:56], parent["sample"])

    def test_k1e2_isolation_appended_not_stratum(self):
        parent, sel = _parent(), _k1e2()
        iso_parent = [c["sha"] for c in parent["exclusions"]["cases"]
                      if c["reason"] == "isolation_only"]
        self.assertEqual(len(iso_parent), 17)
        iso = sel["isolation"]
        self.assertEqual([r["sha"] for r in iso], sorted(iso_parent, key=k1._rank))
        self.assertEqual([r["rank"] for r in iso], list(range(128, 145)))
        self.assertEqual([r["rank_sha256"] for r in iso],
                         [hashlib.sha256(r["sha"].encode()).hexdigest() for r in iso])
        # never a stratum: no isolation row in core_contrib, no isolation stratum in the
        # eligible strata, and the rows carry no stratum
        self.assertFalse({r["sha"] for r in iso} & {r["sha"] for r in sel["core_contrib"]})
        self.assertEqual(sel["eligible"]["strata"], parent["eligible"]["strata"])
        self.assertTrue(all("stratum" not in r and r["block"] == "isolation" for r in iso))
        self.assertTrue(all(r["spec_files"] for r in iso))
        # D1: N = 128 + 17, no top-up
        self.assertEqual(len(k1.k1e2_rows(sel)), 145)
        self.assertIn("no top-up", sel["algorithm"]["n"])
        if HAVE_SRC:
            self.assertEqual(_rebuilt()[0]["isolation"], iso)

    @unittest.skipUnless(HAVE_SRC, "PostgreSQL clone not available")
    def test_analyse_360_zero_eligibility_mismatch(self):
        parent, sel = _parent(), _k1e2()
        built, analyses, _ = _rebuilt()
        self.assertEqual(len(analyses), 360)
        self.assertEqual(k1.eligibility_mismatches(parent, analyses), [])
        ec = sel["eligibility_check"]
        self.assertEqual((ec["analysed"], ec["mismatches"]), (360, 0))
        # the guard digest change is registered in calib/k1e2, never rewritten in calib/k1
        self.assertEqual(ec["psqlguard_sha256_parent"], parent["algorithm"]["psqlguard_sha256"])
        # psqlguard_sha256_now is the guard AT REGISTRATION (the last registrations.log line);
        # a rebuild records today's guard. Round 13 changed the guard after the registration:
        # as for K1 (D10-SEL), the digest is metadata, reported by name (a WARN in the kit
        # summary), never a failure; everything else of the check must rebuild identically.
        with open(os.path.join(K1E2_DIR, "registrations.log")) as f:
            last = [ln.split("\t") for ln in f if ln.strip() and not ln.startswith("#")][-1]
        self.assertEqual(ec["psqlguard_sha256_now"], last[2])
        self.assertEqual(built["eligibility_check"]["psqlguard_sha256_now"], k1.guard_digest())
        self.assertEqual({k: v for k, v in built["eligibility_check"].items()
                          if k != "psqlguard_sha256_now"},
                         {k: v for k, v in ec.items() if k != "psqlguard_sha256_now"})
        if ec["psqlguard_sha256_now"] != k1.guard_digest():
            from tests import _kitwarn
            _kitwarn.warn(self.id(), "k1e2 eligibility check guard drift",
                          f"registered with guard {ec['psqlguard_sha256_now'][:8]}, rebuilt with "
                          f"{k1.guard_digest()[:8]}; 360 analysed, 0 mismatches either way")
        # the check is not vacuous: one real excluded commit made eligible is one mismatch
        ex = next(c for c in parent["exclusions"]["cases"] if c["reason"] == "isolation_only")
        a = analyses[ex["sha"]]
        tp = parent["sample"][0]["test_file"]
        bent = dict(analyses)
        bent[ex["sha"]] = k1.Analysis(a.sha, a.subject, a.date, [], tp, [], None)
        got = k1.eligibility_mismatches(parent, bent)
        self.assertEqual([m.get("sha") for m in got if "sha" in m], [ex["sha"]])
        self.assertTrue(any("strata" in m for m in got))
        # and a commit left out of the analysis is a mismatch too
        got = k1.eligibility_mismatches(parent, {k: v for k, v in analyses.items()
                                                 if k != ex["sha"]})
        self.assertEqual(got[0], {"sha": ex["sha"], "parent": "isolation_only",
                                  "now": "not analysed"})


class K1RunDir(unittest.TestCase):
    def test_k1_run_dir_flag(self):
        names = ("SELECTION", "REGISTRATIONS", "CASES", "RUNS", "BUILD_LOG", "RESULTS_DIR")
        saved = {n: getattr(k1r, n) for n in names}
        try:
            self.assertEqual(k1r.main(["verify", "--dir", K1E2_DIR]), 0)
            self.assertEqual(k1r.SELECTION, os.path.join(K1E2_DIR, "selection.json"))
            self.assertEqual(k1r.REGISTRATIONS, os.path.join(K1E2_DIR, "registrations.log"))
            self.assertEqual(k1r.CASES, os.path.join(K1E2_DIR, "cases"))
            self.assertEqual(k1r.RUNS, os.path.join(K1E2_DIR, "runs"))
            self.assertEqual(k1r.RESULTS_DIR, K1E2_DIR)
            cases = k1r.load_cases()
            self.assertEqual(len(cases), 128)
            # the isolation block has no claims yet: listed NOT RUN, never dropped
            self.assertEqual(len(cases) + len(k1r.NOT_RUNNABLE), 145)
            self.assertTrue(all(x["status"].startswith(("NOT RUN", "NOT_EXPRESSIBLE"))
                                for x in k1r.NOT_RUNNABLE))
        finally:
            for n, v in saved.items():
                setattr(k1r, n, v)
