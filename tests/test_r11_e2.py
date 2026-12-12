# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round 11, E2 only (hard/r11/fix-r11-e2.md, item 1): isolationtester rc 96.

Round 10 (R9-V1) routed every locked-down child of the E1 runner through LockdownRefused ->
infra_error. E2's isolationtester child was left out: an exec_lockdown refusal (rc 96, the
program never ran) fell to 'setup_error ... isolationtester exited 96 (postmaster alive)'.
Now Runner.run_isolation raises LockdownRefused for rc 96 (not past the own-clock deadline),
and Runner.run records infra_error. isolationtester's own exits are 0 and 1
(src/test/isolation/isolationtester.c, specscanner.l), so 96 is never a report outcome.

The tests refuse the child with a patched exec_lockdown before any program runs (as
tests/test_r10.py LockdownRc96); no sandbox, cluster or isolationtester is needed. The first
two fail on freeze-e2d; the rest are controls that pass before and after."""
from __future__ import annotations

import contextlib
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from pg_claim_gate import runner_inner  # noqa: E402


def _refuse(*_a, **_k):
    runner_inner._lockdown_refuse("landlock_restrict_self", 1)


class IsoLockdownRc96(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pcg-r11e2-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.prefix = os.path.join(self.tmp, "inst")
        iso = os.path.join(self.prefix, "lib", "postgresql", "pgxs", "src", "test", "isolation")
        os.makedirs(iso)
        os.makedirs(os.path.join(self.prefix, "bin"))
        self.iso = os.path.join(iso, "isolationtester")
        with open(self.iso, "w") as f:
            f.write("never executed\n")

    def runner(self):
        spec = {"nonce": "0123456789abcdef", "bindir": os.path.join(self.prefix, "bin"),
                "mode": "regress", "kind": "isolation", "spec": "SPEC TEXT",
                "isolationtester": self.iso, "timeout_s": 10, "iso_test": "t",
                "trusted_regress": True, "setup": [], "steps": [], "settings": {},
                "extensions": [], "differential": None, "corruption": False, "env": {}}
        rd = os.path.join(self.tmp, "run")
        os.makedirs(rd, exist_ok=True)
        r = runner_inner.Runner(spec, rd)
        r.res["server_version"] = "20devel"
        return r

    def _quiet(self, r):
        # round 16c: log_sentinel is part of the log machinery stubbed here (hardening 21.2)
        for name in ("settle_log", "note_pm_exit", "session_facts", "log_sentinel"):
            setattr(r, name, lambda *a, **k: None)
        r.log_size = r.csv_size = lambda: 0
        r.log_intact = lambda: True
        r.pm_alive = lambda: True
        return r

    def test_refused_isolationtester_is_infra_error_through_run(self):
        r = self._quiet(self.runner())
        stages = {"initdb": lambda s: True, "start": lambda s: True,
                  "create_db": lambda s: True, "probe_settings": lambda s: None,
                  "hba_lockdown": lambda s: True, "setup": lambda s: True,
                  "hba_restore": lambda s: None}
        with contextlib.ExitStack() as st:
            for k, v in stages.items():
                st.enter_context(mock.patch.object(runner_inner.Runner, k, v))
            st.enter_context(mock.patch.object(runner_inner, "exec_lockdown", _refuse))
            res = r.run()
        self.assertEqual(res["status"], "infra_error", res["detail"])
        self.assertIn("isolationtester failed (rc 96, exec_lockdown refused", res["detail"])
        self.assertIn("landlock_restrict_self errno 1", res["detail"])
        self.assertEqual(res.get("iso_exit"), 96)     # recorded before the refusal is raised

    def test_rc_96_raises_lockdown_refused(self):
        r = self._quiet(self.runner())
        r.iso_run = lambda *a: (runner_inner.LOCKDOWN_MSG + b"open /x errno 2\n", 96, False)
        with self.assertRaises(runner_inner.LockdownRefused) as cm:
            r.run_isolation()
        self.assertIn("rc 96, exec_lockdown refused: the program never ran", str(cm.exception))
        self.assertIn("open /x errno 2", str(cm.exception))

    def test_control_other_exits_classified_as_before(self):
        r = self._quiet(self.runner())
        r.iso_run = lambda *a: (b"", 1, False)
        r.run_isolation()
        self.assertEqual(r.res["status"], "setup_error", r.res["detail"])
        r = self._quiet(self.runner())
        r.iso_run = lambda *a: (b"", 96, True)     # past the own clock: timeout, not refused
        r.run_isolation()
        self.assertEqual(r.res["status"], "timeout", r.res["detail"])
        r = self._quiet(self.runner())
        r.iso_run = lambda *a: (b"", -9, False)
        r.run_isolation()
        self.assertEqual(r.res["status"], "infra_error", r.res["detail"])


if __name__ == "__main__":
    unittest.main()
