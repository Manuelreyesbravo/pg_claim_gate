# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round 15 tests that need the E2 tree (isolation specs and isolation claims). Moved here from
tests/test_r15.py in round 16 (hard/r16/fix-r16.md): on the E1 tree they could only skip, and
the E1 outside kit counted the skips as unknown NOT RUN (NR3, NR4 of run 20261107T025518Z)."""
from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import run, specparse  # noqa: E402


class SemanticE2(unittest.TestCase):
    def test_isolation_spec_names(self):
        sp = specparse.parse('setup { SELECT U&"injection!005fpoints_attach" UESCAPE \'!\''
                             '(\'x\', \'wait\'); }\nsession s1\nstep s1a { SELECT 1; }\n')
        g = specparse.check(sp, mode="default")
        self.assertFalse(g.ok)
        self.assertIn("refused in default mode", g.reason)
        sp = specparse.parse('session s1\nstep s1a { SELECT 1;\x0b }\n')
        self.assertIn("input layer", specparse.check(sp, mode="default").reason)

    def test_isolation_claim_server_rules(self):
        spec = ("session s1\nstep s1a { UPDATE U&\"pg!005fproc\" UESCAPE '!' SET prosrc = "
                "'x' WHERE false; }\n")
        claim = {"reproducer": {"kind": "isolation", "superuser": True, "spec": spec},
                 "oracle": {"kind": "output"}}
        with self.assertRaises(run.SpecError) as cm:
            run.isolation_spec_of(claim)
        self.assertIn("pg_proc", str(cm.exception))
        claim["reproducer"]["spec"] = "session s1\nstep s1a { SELECT 1;\r }\n"
        with self.assertRaises(run.SpecError) as cm:
            run.isolation_spec_of(claim)
        self.assertIn("input layer", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
