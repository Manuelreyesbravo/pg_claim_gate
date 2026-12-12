# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round r18d: the steps session's anchor is an empty query, and a step that re-sends psql's
previous query has no anchor of its own (e2-status.md section 35).

Before r18d the anchor was SELECT 'pcg-a-<token>-<label>'; a query of the reporter's session.
Night 20261120T050843Z and the re-run of 2026-11-20 (hard/r18c/report/diag-context-*.txt)
measured what it did: after BEGIN it was the transaction's first query, so SET TRANSACTION
failed with 25001 (triggers.sql, k1e2v3 ranks 34, 71, 89, context blocks); pg_stat_statements
listed it as "SELECT $1" (rank 110); and a step that is a bare \\gexec ran its output, 42601 at
"pcg", which made k1e2v3 ranks 30 and 116 INCONCLUSIVE(feature_absent) at both F^ and F. The
empty query was measured on 14.24 through 20devel (hard/r18c/anchor-test): logged by
log_statement=all, no snapshot, not in pg_stat_statements, no error in an aborted transaction.

Unit classes fail on freeze-e2u (the old anchor; no anchor_groups; _corroborate_errors takes no
groups). The live class needs the sandbox and an install (PCG_TEST_PGBIN), as every live test.
"""
from __future__ import annotations

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from pg_claim_gate import run, runner_inner  # noqa: E402
from tests import _live  # noqa: E402

PGBIN = _live.PGBIN
TOK = "4f42ecd43265bd11"
PID = 4242


def rec(severity: str, message: str, sqlstate: str = "00000", pid: int = PID) -> dict:
    return {"severity": severity, "sqlstate": sqlstate, "message": message, "pid": pid,
            "location": "exec_simple_query, postgres.c:1087"}


def anchor_rec(label: str, pid: int = PID) -> dict:
    return rec("LOG", "statement: " + runner_inner.anchor_query(TOK, label), pid=pid)


class AnchorForm(unittest.TestCase):

    def test_anchor_is_an_empty_query_that_carries_the_token(self):
        # fails before: SELECT 'pcg-a-<token>-s3';  (round r18e sends it with \\g, test_r18e)
        self.assertEqual(runner_inner.anchor_query(TOK, "s3"), f"/* pcg-a-{TOK}-s3 */")

    def test_label_reads_this_runs_anchor_only(self):
        lab = runner_inner.anchor_label
        self.assertEqual(lab(anchor_rec("s3"), TOK), "s3")
        self.assertEqual(lab(anchor_rec("xvb.2"), TOK), "xvb.2")
        # the pre-r18d form is not an anchor any more
        self.assertIsNone(lab(rec("LOG", f"statement: SELECT 'pcg-a-{TOK}-s3';"), TOK))
        # another token, another severity, text after the comment, an empty token
        self.assertIsNone(lab(rec("LOG", "statement: /* pcg-a-0000000000000000-s3 */;"), TOK))
        self.assertIsNone(lab(dict(anchor_rec("s3"), severity="ERROR"), TOK))
        self.assertIsNone(lab(rec("LOG", f"statement: /* pcg-a-{TOK}-s3 */; select 1;"), TOK))
        self.assertIsNone(lab(anchor_rec("s3"), ""))

    def test_the_verify_log_scrub_still_sees_the_token(self):
        # observation_sha256 replaces the per-run token of every anchor (verify._ANCHOR_RE)
        from pg_claim_gate import verify
        self.assertIsNotNone(verify._ANCHOR_RE.search(runner_inner.anchor_text(TOK, "s0")))


class PreviousQuery(unittest.TestCase):

    def test_meta_commands_that_resend_the_previous_query(self):
        f = runner_inner.reuses_previous_query
        for t in ("\\gexec\n", "\\g\n", "\\gx\n", "\\gset p_\n", "\\gdesc\n",
                  "\\crosstabview\n", "\\watch 1\n", "\\p\n", "\\w out.sql\n",
                  "  -- note\n\\gexec\n", "/* a /* nested */ b */ \\g\n", "\n\n\\gexec"):
            self.assertTrue(f(t), repr(t))
        for t in ("select 1;", "select 'x' \\gexec\n", "\\echo hi\n", "\\getenv x HOME\n",
                  "\\if :x\n", "\\set a 1\n", "-- \\gexec\nselect 1;", "/* \\g */ select 1;",
                  "", "\\bind 1\n"):
            self.assertFalse(f(t), repr(t))

    def test_groups_of_a_real_claim(self):
        # k1e2v3 c1408956e393 (rank 30): steps 676, 680 and 682 are a bare \gexec
        with open(os.path.join(ROOT, "calib/k1e2v3/cases/c1408956e393.json")) as fh:
            steps = json.load(fh)["reproducer"]["steps"]
        g = runner_inner.anchor_groups(steps)
        self.assertEqual(len(g), len(steps))
        joined = [i for i, x in enumerate(g) if x != i]
        self.assertEqual(joined, [676, 680, 682])
        self.assertEqual([g[i] for i in joined], [675, 679, 681])

    def test_step_zero_always_has_its_anchor(self):
        self.assertEqual(runner_inner.anchor_groups(["\\gexec\n", "\\g\n", "select 1;"]),
                         [0, 0, 2])

    def test_steps_script_sends_no_anchor_before_a_bare_gexec(self):
        r = runner_inner.Runner.__new__(runner_inner.Runner)
        r.s = {"steps": ["select 'select 42';", "\\gexec\n", "select 2;"]}
        r.mode, r.token, r.nonce = "default", TOK, "n" * 16
        script = r.steps_script()
        self.assertIn(runner_inner.anchor_text(TOK, "s0"), script)
        self.assertNotIn(runner_inner.anchor_text(TOK, "s1"), script)
        self.assertIn(runner_inner.anchor_text(TOK, "s2"), script)
        # the \gexec follows step 0's query with only client-side lines in between
        between = script.split("select 'select 42';", 1)[1].split("\\gexec", 1)[0]
        self.assertTrue(all(ln.startswith("\\echo") or not ln.strip()
                            for ln in between.splitlines()), between)


class GroupWindows(unittest.TestCase):

    def steps(self):
        return [run.StepResult(0, "select 'select 1/0';", "",
                               [{"severity": "ERROR", "sqlstate": "22012",
                                 "message": "division by zero"}], False),
                run.StepResult(1, "\\gexec", "",
                               [{"severity": "ERROR", "sqlstate": "22012",
                                 "message": "division by zero"}], False),
                run.StepResult(2, "select 2;", "2", [], False)]

    def records(self):
        return [anchor_rec("s0"), rec("LOG", "statement: select 'select 1/0';"),
                rec("ERROR", "division by zero", "22012"),
                rec("LOG", "statement: select 1/0"), rec("ERROR", "division by zero", "22012"),
                anchor_rec("s2"), rec("LOG", "statement: select 2;")]

    def test_a_joined_step_is_corroborated_in_the_window_it_shares(self):
        # fails before: _corroborate_errors takes no groups
        used: set = set()
        steps = self.steps()
        dropped, corr = run._corroborate_errors(steps, self.records(), TOK, [PID],
                                                used_out=used, groups=[0, 0, 2])
        self.assertEqual(dropped, [])
        self.assertEqual(corr, {"anchored": [0, 1, 2], "unanchored": []})
        self.assertEqual(len(used), 2)
        self.assertEqual(run.unattributed_records(self.records(), steps, TOK, [PID], used,
                                                  [0, 0, 2]), [])

    def test_without_groups_the_same_records_leave_both_steps_unanchored(self):
        # what the grouping fixes: the window of step 0 has no closing s1 anchor
        steps = self.steps()
        _d, corr = run._corroborate_errors(steps, self.records(), TOK, [PID])
        self.assertEqual(corr["unanchored"], [0, 1])

    def test_a_lost_connection_in_a_joined_step_excuses_its_shared_window(self):
        steps = self.steps()
        steps[1].lost_connection = True
        steps[1].errors = []
        recs = self.records()
        used: set = set()
        run._corroborate_errors(steps, recs, TOK, [PID], used_out=used, groups=[0, 0, 2])
        self.assertEqual(run.unattributed_records(recs, steps, TOK, [PID], used, [0, 0, 2]), [])


def live_claim(steps, oracle):
    return {"reproducer": {"kind": "sql", "setup": [], "steps": list(steps)}, "oracle": oracle}


@unittest.skipUnless(_live.live_ok(PGBIN), _live.live_why(PGBIN))
class LiveAnchor(unittest.TestCase):
    """The reporter's session sees no anchor (needs the sandbox and an install)."""

    def go(self, c):
        return run.run_claim(c, run.LocalInstall(PGBIN))

    def test_set_transaction_after_begin(self):
        # fails before: 25001 "SET TRANSACTION ISOLATION LEVEL must be called before any query"
        r = self.go(live_claim(["BEGIN;", "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE;",
                                "SELECT current_setting('transaction_isolation');", "COMMIT;"],
                               {"kind": "error_absent", "sqlstate": "25001", "step": 1}))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.steps[1].errors, [], r.steps[1].output)
        self.assertEqual(r.steps[2].output.strip(), "serializable")

    def test_an_aborted_transaction_leaves_no_unattributed_record(self):
        # fails before: each anchor inside the aborted transaction raised a 25P02 of its own,
        # a record no step took (UNATTRIBUTED in default mode)
        c = live_claim(["BEGIN;", "SELECT 1/0;", "SELECT 1;", "ROLLBACK;"],
                       {"kind": "error_present", "sqlstate": "22012", "step": 1})
        r = self.go(c)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertNotIn("unattributed_records", r.evidence)
        self.assertEqual([e["sqlstate"] for e in r.steps[2].errors], ["25P02"])

    def test_a_bare_gexec_runs_the_reporters_query(self):
        # fails before: \gexec re-sent the anchor and ran 'pcg-a-...' (42601 at "pcg"), as on
        # k1e2v3 ranks 30 and 116. A bare meta-command step exists only in regress mode (default
        # mode refuses a step that ends with one), with --trusted-regress for \gexec.
        c = {"reproducer": {"kind": "sql", "mode": "regress", "setup": [],
                            "setup_policy": "record",
                            "steps": ["SELECT 'SELECT 41 + 1 AS x' AS q;\n", "\\gexec\n",
                                      "SELECT 7 AS seven;\n"]},
             "oracle": {"kind": "output", "match": "correct", "compare": "regress",
                        "blocks": [{"step": 1, "judged": True,
                                    "expected": "\\gexec\nSELECT 41 + 1 AS x\n x  \n----\n"
                                                " 42\n(1 row)\n\n"}]}}
        r = run.run_claim(c, run.LocalInstall(PGBIN), trusted_regress=True)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.steps[1].errors, [], r.steps[1].output)
        self.assertIn(" 42\n(1 row)", r.steps[1].output)
        self.assertNotIn("unattributed_records", r.evidence)


if __name__ == "__main__":
    unittest.main()
