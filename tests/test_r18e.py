# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round r18e: the anchor is sent with \\g, and a step inside a psql pipeline has no anchor of
its own (e2-status.md section 36).

The r18d anchor "/* pcg-a-<token>-<label> */;" met a psql lexer defect that the CVE-2026-6464
fix (3045a25ba81, back-patched to 14) brought in: at each ";" psql counts COPY ... FROM STDIN
from init_idents[], which a statement without identifiers leaves as the previous statement set
it. After a COPY FROM STDIN step the empty anchor counted as a COPY, the server answered an
empty query, and psql read the script up to the next "\\." as COPY data. Night
20261120T155216Z: k1e2v3 rank 34 ran 51 of 581 steps (COPY at step 50) and rank 54 ran 179 of
1150 (COPY at step 178), both INCONCLUSIVE(not_run); hard/r18d/rank34 reproduces it on the
HYBRID tree. 14.25, 15.20, 19.0 and master's psql skip that way (hard/r18d/copy-test); the
psql of ~/pg19/bin (19beta2) predates the fix, so the live class pins an install that has it.

Unit classes fail on freeze-e2v (anchor_query absent; the anchor ends with ";"; pipeline
steps get anchors). The live classes need the sandbox and an install, as every live test.
"""
from __future__ import annotations

import glob
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from pg_claim_gate import builds, run, runner_inner, verify  # noqa: E402
from tests import _live  # noqa: E402

PGBIN = _live.PGBIN
TOK = "4f42ecd43265bd11"
# k1e2v3 rank 34's F^ (999ce9bcd808^): a cassert master install whose psql carries 3045a25ba81
CVE_PSQL_SHA = "94670ba6d560b0738992b9bb7d0313d7d90af1d1"


def cve_psql_bindir() -> str | None:
    """The bin directory of the cached install of CVE_PSQL_SHA (never builds)."""
    hits = [d for d in sorted(glob.glob(os.path.join(builds._p("inst"), CVE_PSQL_SHA[:12] + "-*")))
            if os.path.isfile(os.path.join(d, "bin", "postgres"))
            and os.path.isfile(os.path.join(d, "bin", "psql"))]
    return os.path.join(hits[0], "bin") if hits else None


class AnchorForm(unittest.TestCase):

    def test_anchor_is_sent_with_backslash_g(self):
        # fails before: "/* pcg-a-<token>-s3 */;" (round r18d)
        self.assertEqual(runner_inner.anchor_query(TOK, "s3"), f"/* pcg-a-{TOK}-s3 */")
        self.assertEqual(runner_inner.anchor_text(TOK, "s3"), f"/* pcg-a-{TOK}-s3 */\\g")
        self.assertNotIn(";", runner_inner.anchor_text(TOK, "s3"))

    def test_label_reads_the_logged_form_only(self):
        lab = runner_inner.anchor_label
        msg = "statement: " + runner_inner.anchor_query(TOK, "s3")
        self.assertEqual(lab({"severity": "LOG", "message": msg}, TOK), "s3")
        # the r18d form, a trailing \g, text after the comment: not this run's anchors
        for m in (msg + ";", msg + "\\g", msg + " select 1", msg + " "):
            self.assertIsNone(lab({"severity": "LOG", "message": m}, TOK), m)

    def test_the_verify_log_scrub_still_sees_the_token(self):
        self.assertIsNotNone(verify._ANCHOR_RE.search(runner_inner.anchor_query(TOK, "s0")))

    def test_steps_script_ends_no_anchor_with_a_semicolon(self):
        r = runner_inner.Runner.__new__(runner_inner.Runner)
        r.s = {"steps": ["CREATE TABLE t (a int);\n", "COPY t FROM stdin;\n1\n\\.\n",
                         "SELECT count(*) FROM t;\n"]}
        r.mode, r.token, r.nonce = "regress", TOK, "n" * 16
        lines = r.steps_script().splitlines()
        anchors = [ln for ln in lines if "pcg-a-" in ln]
        self.assertEqual(anchors, [runner_inner.anchor_text(TOK, f"s{i}") for i in range(3)])


class Pipeline(unittest.TestCase):

    def test_steps_inside_a_pipeline_share_the_opening_window(self):
        # fails before: [0, 0, 2, 2, 2, 5] (step 2 got an anchor, refused by \g in a pipeline)
        steps = ["select 1;", "\\startpipeline\n", "select 2 \\bind \\sendpipeline\n",
                 "\\syncpipeline\n", "\\endpipeline\n", "select 3;"]
        self.assertEqual(runner_inner.anchor_groups(steps), [0, 0, 0, 0, 0, 5])

    def test_a_pipeline_closed_in_its_own_step(self):
        # a step that starts with \\startpipeline already had no anchor (round r18d: it is a
        # PSQL_CMD_SEND command); the step after the pipeline gets its own again
        steps = ["select 1;", "\\startpipeline\nselect 2 \\bind \\sendpipeline\n\\endpipeline\n",
                 "select 3;"]
        self.assertEqual(runner_inner.anchor_groups(steps), [0, 0, 2])

    def test_a_step_that_opens_a_pipeline_after_sql_keeps_its_anchor(self):
        steps = ["select 1;", "select 2;\n\\startpipeline\n", "select 3 \\bind \\sendpipeline\n",
                 "\\endpipeline\n", "select 4;"]
        self.assertEqual(runner_inner.anchor_groups(steps), [0, 1, 1, 1, 4])


def copy_claim():
    steps = ["CREATE TABLE t (a int);\n", "COPY t FROM stdin;\n1\n\\.\n",
             "SELECT count(*) AS n FROM t;\n", "SELECT 'after' AS step3;\n"]
    return {"reproducer": {"kind": "sql", "mode": "regress", "setup": [],
                           "setup_policy": "record", "steps": steps},
            "oracle": {"kind": "output", "match": "correct", "compare": "regress",
                       "blocks": [{"step": 2, "judged": True,
                                   "expected": "SELECT count(*) AS n FROM t;\n n \n---\n 1\n"
                                               "(1 row)\n\n"}]}}


class _CopyLive:
    bindir = ""

    def test_steps_after_copy_from_stdin_run(self):
        r = run.run_claim(copy_claim(), run.LocalInstall(self.bindir), trusted_regress=True)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual([s.executed for s in r.steps], [True] * 4,
                         [(s.index, s.output[:80]) for s in r.steps])
        self.assertIn(" 1\n(1 row)", r.steps[2].output)
        self.assertIn(" after\n(1 row)", r.steps[3].output)
        self.assertNotIn("unattributed_records", r.evidence)


@unittest.skipUnless(_live.live_ok(PGBIN), _live.live_why(PGBIN))
class LiveCopy(_CopyLive, unittest.TestCase):
    """The test install's psql (no 3045a25ba81 when it is 19beta2): passes before and after."""
    bindir = PGBIN


_CVE_BIN = cve_psql_bindir()


@unittest.skipUnless(_CVE_BIN and _live.live_ok(_CVE_BIN),
                     _live.live_why(_CVE_BIN or f"<no cached install of {CVE_PSQL_SHA[:12]}>"))
class LiveCopyCvePsql(_CopyLive, unittest.TestCase):
    """A psql with 3045a25ba81. Fails before: only steps 0 and 1 run (steps 2 and 3 are read
    as COPY data up to the end of the script)."""
    bindir = _CVE_BIN or ""


if __name__ == "__main__":
    unittest.main()
