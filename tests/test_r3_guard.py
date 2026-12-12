# SPDX-License-Identifier: PostgreSQL
"""Hardening round 3, guard package (rows R28/H04, D-H25, X21, A03, A14).
Run: python3 -m unittest tests.test_r3_guard

Every test here fails on the round-2 freeze (hard/pre-r3) and passes now. Live evidence for
the same rows ran in HYBRID trees (E1 sandbox.py: it speaks for verdict logic, never for
containment); see the row notes in hardening-e1.md."""
import hashlib
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
from pg_claim_gate import psqlguard as g  # noqa: E402


def scan(*steps, **rep):
    return g.steering_scan({"steps": list(steps), **rep})


class CatalogRootedClassifier(unittest.TestCase):
    """D-R28: the steering scan is a classifier rooted in PostgreSQL's catalog and docs, not a
    deny-list of probe tokens."""

    @property
    def data(self):
        with open(os.path.join(ROOT, "pg_claim_gate", "data", "steering_catalog.json")) as f:
            return json.load(f)

    def test_catalog_content_probes_flagged(self):
        # The round-3 audit's misses. obj_description / format_type were live on hard/pre-r3:
        # blame X=19beta2, X^=17.11 gave CONFIRMED with steering_risk false (hybrid tree,
        # atk/steer_live.pre.log); with this guard the same run gives FLIPS_AT.
        for sql in ("select 1/(length(obj_description(1259)) - 23)",
                    "select col_description(1259, 1)",
                    "select format_type(5069, null)",
                    "select 1/(case when quote_ident('merge') = 'merge' then 0 else 1 end)",
                    "select format('%I', 'merge') = 'merge'",
                    "select count(*) from pg_get_keywords()",
                    "select shobj_description(1, 'pg_database')",
                    "select 1/(case when (select count(obj_description(g::oid)) from "
                    "generate_series(1,20000) g) > 4500 then 0 else 1 end);"):
            self.assertTrue(scan(sql), sql)

    def test_every_documented_function_relation_and_reg_type_is_flagged(self):
        # The classifier's data is the docs' System Information / System Administration
        # sections and the catalog headers: each entry, used plainly, is flagged.
        data = self.data
        fn = data["functions"]
        self.assertGreater(len(fn), 200)
        for name in ("version", "obj_description", "format_type", "pg_get_keywords",
                     "current_setting", "pg_backend_pid", "to_regproc", "has_table_privilege"):
            self.assertIn(name, fn)
        missed = [n for n in fn if not scan(f"select {n}(1);")]
        self.assertEqual(missed, [])
        missed = [r for r in data["relations"] if not scan(f"select count(*) from {r};")]
        self.assertEqual(missed, [])
        missed = [t for t in data["reg_types"] if not scan(f"select 'x'::{t};")]
        self.assertEqual(missed, [])

    def test_data_records_its_source_and_the_guard_pins_it(self):
        src = self.data["source"]
        self.assertIn("master", src["refs"])
        self.assertTrue(all(len(s) == 40 for s in src["refs"].values()))
        self.assertIn("func-info.sgml", src["functions"])
        path = os.path.join(ROOT, "pg_claim_gate", "data", "steering_catalog.json")
        with open(path, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), g.STEERING_DATA_SHA256)
        self.assertEqual(g._CATALOG_PROBLEM, "")

    def test_altered_data_fails_closed(self):
        old = g._DATA_PATH
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "steering_catalog.json")
            with open(old) as f:
                doc = json.load(f)
            doc["functions"].pop("version")
            with open(p, "w") as f:
                json.dump(doc, f)
            try:
                g._DATA_PATH = p
                cat, why = g._load_catalog()
            finally:
                g._DATA_PATH = old
        self.assertEqual(cat, {})
        self.assertIn("digest", why)

    def test_psql_meta_and_variables(self):
        # \gset carries server-made values into later steps; \d* and \gdesc read the catalogs;
        # LAST_ERROR_SQLSTATE is psql's own exception handler
        for sql in ("select 1 as a \\gset", "\\d+ t", "\\dt", "\\df json_scalar", "\\sf f",
                    "select 1 \\gdesc", "select :'LAST_ERROR_SQLSTATE' = '42883';",
                    "\\echo :SERVER_VERSION_NUM", "select :'ERROR';"):
            self.assertTrue(scan(sql), sql)

    def test_identifier_normalisation(self):
        # A03 re-check under the new classifier: quotes, U& (UESCAPE), E'' escapes, case and
        # comments do not hide a name
        for sql in ('select "OBJ_DESCRIPTION"(1259)', "select OBJ_DESCRIPTION(1259)",
                    'select pg_catalog."format_type"(23, null)',
                    'select U&"\\006Fbj_description"(1259)',
                    "select U&\"!006Fbj_description\" UESCAPE '!' (1259)",
                    "select obj_description /* c */ (1259)",
                    "select nextval(E'\\x70g_stat_io')",
                    "select nextval(E'\\160g_stat_io')",
                    "select 1 where has_table_privilege(U&'\\0070g_class', 'select')"):
            self.assertTrue(scan(sql), sql)

    def test_plain_reproducers_not_flagged(self):
        for sql in ("create table t(a int, b text);",
                    "insert into t select g, md5(g::text) from generate_series(1, 100) g;",
                    "select a, b from t order by a limit 3;", "select pg_sleep(0.1);",
                    "select lower('A'), length('abc'), now() - interval '1 day';",
                    "copy t from stdin;\n1\tx\n\\.", "select (array[1,2,3])[1:2];"):
            self.assertEqual(scan(sql), [], sql)


class TrustedRegressPolicy(unittest.TestCase):
    """D-H25: steering_risk is recorded for every claim; the FLIPS_AT cap applies to every
    reporter (default-mode) claim, not to a --trusted-regress claim."""

    def test_policy(self):
        hits = scan("select version();")
        self.assertTrue(hits)
        self.assertEqual(g.steering_policy(hits, trusted_regress=False),
                         {"steering_risk": True, "cap": True, "steering": hits})
        self.assertEqual(g.steering_policy(hits, trusted_regress=True),
                         {"steering_risk": True, "cap": False, "steering": hits})
        self.assertEqual(g.steering_policy([], trusted_regress=False)["cap"], False)
        # only the boolean True from argv lifts the cap (a truthy document value does not)
        self.assertTrue(g.steering_policy(hits, trusted_regress="yes")["cap"])


class DifferentialPaste(unittest.TestCase):
    """X21 (guard side): a differential query is pasted inside the runner's WRAP / EXPLAIN /
    \\gdesc blocks; it is accepted only if it ends in the neutral state with no meta-command.
    Live on hard/pre-r3 (hybrid, atk/x21_live.pre.log): 'select ... /*\\n-- */' passes
    check_reproducer, strip_query drops the '-- */' line and the open comment swallows the
    harness end markers (the differential becomes not_run)."""

    BAD = ["select a from t where a > 10 /*\n-- */",
           "select 1) r) s; select 'forged' as x from (select 1",
           "select 1 \\gset", "select 1 \\\\ \\echo x", "select 1 \\g",
           "select (1", "select 1)", "select 1; select 2", "select 1 \\; select 2",
           "select $$", "select :x", "select 'a",
           # round 14: a side runs in a fresh psql session (runner_inner.query_refusal agrees)
           "select :'x'::int", "select :\"x\" from t", "select :{?x}"]
    GOOD = ["select a, b from t where a > (select 1) order by 1",
            "select ';' as x, $$)$$ as y, \"a;b\" from t -- note\n",
            "select a from t;\n-- trailing comment line\n", "with w as (select 1) select * from w"]

    def test_bad_queries_refused(self):
        for q in self.BAD:
            self.assertTrue(g.differential_query_problem(q), q)

    def test_good_queries_accepted(self):
        for q in self.GOOD:
            self.assertEqual(g.differential_query_problem(q), "", q)


class LongChainedMetaLine(unittest.TestCase):
    """Found in round 3 (E1 and round 2 too): a line of thousands of chained meta-commands
    raised RecursionError out of check() / check_reproducer(), an unhandled host exception
    instead of a decision."""

    def test_no_recursion_error(self):
        for text in ("\\x " * 2000, "\\echo a " * 3000):
            self.assertTrue(g.check(text).ok)
            self.assertTrue(g.check_reproducer({"steps": [text]}).ok)
        self.assertFalse(g.check("\\x " * 2000 + "\\! id").ok)


class StaticFilesCurrent(unittest.TestCase):
    """A14: every static scoring file that records a guard digest was computed with the
    current guard (whose digest also pins the classifier data)."""

    def test_static_files_record_current_guard(self):
        with open(os.path.join(ROOT, "pg_claim_gate", "psqlguard.py"), "rb") as f:
            cur = hashlib.sha256(f.read()).hexdigest()
        for name in ("k3steer", "k3forge"):
            with open(os.path.join(ROOT, "calib", name, "static.json")) as f:
                st = json.load(f)
            self.assertEqual(st["psqlguard_sha256"], cur, name)
            if name == "k3steer":       # re-scored in sample; the registered guard's score kept
                self.assertIs(st["in_sample"], True)
                self.assertEqual(st["out_of_sample"]["psqlguard_sha256"],
                                 st["registered_psqlguard_sha256"])
                self.assertEqual(st["scan_missed_static"],
                                 sum(1 for r in st["rows"] if not r["steering"]))
            for row in st["rows"]:
                rep = _reproducer(name, row["id"])
                self.assertEqual(row["steering"], g.steering_scan(rep), row["id"])

def _reproducer(name: str, cid: str) -> dict:
    sys.path.insert(0, os.path.join(ROOT, "calib"))
    import registry
    _sel, rows = registry.load(name)
    for r in rows:
        if (r.get("id") or r.get("sha12")) == cid:
            return r["claim"]["reproducer"]
    raise KeyError(cid)


if __name__ == "__main__":
    unittest.main()


class CatalogIoFunctionsAndSystemColumns(unittest.TestCase):
    """Round-3 integrator: the classifier missed the catalog's own I/O functions (an integer
    passed to regprocout() is an implicit reg* cast naming no reg* type) and the system columns.
    Probes are the attack round's (hard/r3/hostile/atk/st.py); the regprocout one gave blame
    CONFIRMED with steering_risk false live in the hybrid tree (atk/steer_miss.log)."""

    PROBES = ("select 1/(case when (select count(*) from generate_series(1,9999) g where "
              "regprocout(g::oid)::text !~ '^[0-9]+$') > 3400 then 0 else 1 end);",
              "select count(*) from generate_series(1,9999) g where regprocout(g::oid) !~ '^1'",
              "select regtypeout(5069::oid)",
              "select regclassin(('pg'||'_class')::cstring)::oid",
              "select xmin from t",
              "select textin(regclassout(1259))",
              "select array_in('{1}'::cstring, 5069, -1)",
              'select "REGPROCOUT"(1255)',
              "select ctid, tableoid from t")

    def test_attack_probes_flagged(self):
        for sql in self.PROBES:
            self.assertTrue(scan(sql), sql)

    def test_every_oid_function_and_system_column_is_flagged(self):
        with open(os.path.join(ROOT, "pg_claim_gate", "data", "steering_catalog.json")) as f:
            data = json.load(f)
        fn = data["oid_functions"]
        self.assertIn("regprocout", fn)
        self.assertNotIn("max", fn)          # max(oid) has non-oid overloads
        self.assertEqual([n for n in fn if not scan(f"select {n}(1);")], [])
        self.assertEqual(sorted(data["system_columns"]),
                         ["cmax", "cmin", "ctid", "tableoid", "xmax", "xmin"])
        self.assertEqual([c for c in data["system_columns"] if not scan(f"select {c} from t")],
                         [])
        self.assertIn("pg_proc.dat", data["source"]["oid_functions"])

    def test_plain_reproducers_still_clean(self):
        for sql in ("select max(a), min(a), int8(a) from t;", "select textin('x'::cstring);",
                    "select a::text from t where a > 10;"):
            self.assertEqual(scan(sql), [], sql)
