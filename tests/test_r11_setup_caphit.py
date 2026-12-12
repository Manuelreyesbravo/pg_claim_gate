# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round 11 (hard/r11/setup-caphit.patch, from the E2 agent): a cap hit in the setup phase.

Under setup_policy 'record' a setup error does not stop the run, so a setup item that hit the
run's own disk or memory cap let the steps run on what was left, and the run could end
decided. Runner.setup now records where the setup window starts in both logs (it ends where
the steps window starts), and run.setup_cap_hit scans it as cap_hit (D11-CAP) scans the
steps: a setup-window server record with a C, non-PL location -> 'resource'; a setup psql
error naming a cap that no server record backs -> 'uncorroborated_cap'; one a PL record
backs (the report's own RAISE) -> nothing. Every test fails before the patch except the
controls marked as such. No sandbox and no PostgreSQL install are needed."""
from __future__ import annotations

import csv
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from pg_claim_gate import run, runner_inner, sandbox  # noqa: E402

DISK_MSG = 'could not extend file "base/5/16384" with FileFallocate(): No space left on device'
ROW = " ?column? \n----------\n        1\n(1 row)\n\n"
PFX = "2026-11-06 14:37:26.588 -03 [30] "


def _csv_line(n: int, **over) -> str:
    """Line n (1-based) of the real csvlog capture tests/fixtures/csvlog-master.csv with some
    columns replaced (values only; the csvlog format is the server's)."""
    with open(os.path.join(ROOT, "tests", "fixtures", "csvlog-master.csv"), newline="") as f:
        row = list(csv.reader(f))[n - 1]
    cols = {"sqlstate": 12, "message": 13, "location": 21}
    for k, v in over.items():
        row[cols[k]] = v
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerow(row)
    return out.getvalue()


C_REC = _csv_line(9, sqlstate="53100", message=DISK_MSG, location="mdzeroextend, md.c:626")
PL_REC = _csv_line(8, sqlstate="53100", message=DISK_MSG)        # exec_stmt_raise, pl_exec.c


def log_entry(sqlstate: str, msg: str, location: str = "mdzeroextend, md.c:626") -> str:
    out = f"{PFX}ERROR:  {sqlstate}: {msg}\n{PFX}HINT:  Check free disk space.\n"
    return out + (f"{PFX}LOCATION:  {location}\n" if location else "")


def parsed(setup_out: list[str], *, setup_log: str = "", setup_csv: str = "",
           steps_log: str = "", status: str = "ok", window: bool = True) -> "run.RunResult":
    """run._parse over a run directory as Runner leaves it after a record-policy setup: the
    setup items' parsed psql errors (with their item index) and both logs, the setup window
    first, then the steps window."""
    errs = []
    for k, out in enumerate(setup_out):
        for e in runner_inner.parse_errors(out):
            e["item"] = k
            errs.append(e)
    d = tempfile.mkdtemp(prefix="pcg-r11s-", dir="/dev/shm")
    try:
        log_b = (setup_log + steps_log).encode()
        csv_b = setup_csv.encode()
        res = {"status": status, "detail": "" if status == "ok" else "setup[0] failed",
               "setup_errors": errs,
               "steps": [{"index": 0, "text": "select 1;", "output": ROW, "errors": [],
                          "lost_connection": False, "executed": True, "sqlstate": ""}],
               "variants": {}, "plan_guard": {"ran": False}, "corruption": {"ran": False},
               "server_version": "19beta2",
               "log_offsets": [len(setup_log.encode()), len(log_b)],
               "csv_offsets": [len(csv_b), len(csv_b)]}
        if window:
            res.update(setup_log_start=0, setup_csv_start=0)
        for rel, data in (("result.json", json.dumps(res).encode()), ("steps.out", ROW.encode()),
                          (f"{runner_inner.LOG_DIR}/{runner_inner.LOG_FILE}", log_b),
                          (f"{runner_inner.LOG_DIR}/{runner_inner.CSV_FILE}", csv_b)):
            os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
            with open(os.path.join(d, rel), "wb") as f:
                f.write(data)
        sb = sandbox.SandboxResult(0, "ok", f"@@pcg-result {os.path.join(d, 'result.json')}\n",
                                   False, 1.0, "test")
        return run._parse(sb, d, {"mode": "default", "flavor": "cassert"})
    finally:
        shutil.rmtree(d, ignore_errors=True)


PSQL_DISK = f"ERROR:  53100: {DISK_MSG}\nHINT:  Check free disk space.\n"


class SetupCapHit(unittest.TestCase):
    def test_csvlog_record_of_the_setup_window_is_resource(self):
        r = parsed(["CREATE TABLE\n", PSQL_DISK], setup_csv=C_REC)
        self.assertEqual(r.status, "resource", r.detail)
        self.assertTrue(r.detail.startswith(
            "work dir cap (bytes or inodes) hit: ENOSPC in setup[1]"), r.detail)
        self.assertEqual(r.evidence["cap_hit"]["source"], "setup csvlog")
        self.assertEqual(r.evidence["cap_hit"]["location"], "mdzeroextend, md.c:626")

    def test_server_log_entry_of_the_setup_window_is_resource(self):
        # round 16b (NEW-R16-L2): only the csvlog record names the cap; the stderr entry alone
        # is uncorroborated
        from tests.test_r10 import csv_record
        r = parsed([PSQL_DISK], setup_log=log_entry("53100", DISK_MSG))
        self.assertEqual(r.status, run.UNCORROBORATED_CAP, r.detail)
        r = parsed([PSQL_DISK], setup_log=log_entry("53100", DISK_MSG),
                   setup_csv=csv_record("ERROR", "53100", DISK_MSG, "mdzeroextend, md.c:626"))
        self.assertEqual(r.status, "resource", r.detail)
        self.assertTrue(r.detail.startswith(
            "work dir cap (bytes or inodes) hit: ENOSPC in setup[0]"), r.detail)
        r = parsed(["ERROR:  53200: out of memory\n"],
                   setup_csv=csv_record("ERROR", "53200", "out of memory",
                                        "MemoryContextAllocationFailure, mcxt.c:1207"))
        self.assertTrue(r.detail.startswith(
            "address-space cap (as_bytes, RLIMIT_AS) hit: out of memory in setup[0]"), r.detail)

    def test_setup_text_without_a_record_is_uncorroborated(self):
        for window in (True, False):              # False: a result.json from before round 11
            r = parsed([PSQL_DISK], window=window)
            self.assertEqual(r.status, run.UNCORROBORATED_CAP, r.detail)
            self.assertTrue(r.detail.startswith("uncorroborated cap text in setup[0]"), r.detail)
            self.assertNotIn("cap_hit", r.evidence)
            self.assertEqual(r.evidence["uncorroborated_cap"]["source"], "setup psql error")

    def test_pl_raise_in_setup_is_never_a_cap_hit(self):
        # RAISE ... USING ERRCODE '53100' is never a cap hit. Round 12 (F3): the setup has no
        # anchors, so no record identity excuses the text either: undecided, no blame
        r = parsed([PSQL_DISK], setup_csv=PL_REC)
        self.assertEqual(r.status, run.UNCORROBORATED_CAP, r.detail)
        self.assertNotIn("cap_hit", r.evidence)

    def test_fatal_policy_and_clean_setup_are_left_alone(self):
        # control (passes before too)
        self.assertEqual(parsed([PSQL_DISK], setup_csv=C_REC, status="setup_error").status,
                         "setup_error")
        self.assertEqual(parsed(["CREATE TABLE\n"]).status, "ok")

    def test_setup_record_outside_the_window_is_not_read(self):
        # control (passes before too): the setup window ends where the steps window starts;
        # a cap record of the steps window is the steps' (cap_hit), never a setup item's
        r = parsed(["CREATE TABLE\n"], steps_log=log_entry("53100", DISK_MSG))
        # round 16b (NEW-R16-L2): a stderr entry is uncorroborated; still the steps', never a
        # setup item's
        self.assertEqual(r.status, run.UNCORROBORATED_CAP, r.detail)
        self.assertFalse(r.evidence["uncorroborated_cap"]["where"].startswith("setup"),
                         r.detail)

    def test_runner_records_the_setup_window_start(self):
        from tests.test_r3_runner import make_runner
        r = make_runner(self, setup=["select 1;"])
        with mock.patch.object(runner_inner.Runner, "psql", lambda *a, **k: ("", 0, False)), \
                mock.patch.object(runner_inner.Runner, "pm_alive", lambda s: True):
            r.log_size, r.csv_size = (lambda: 123), (lambda: 45)
            self.assertTrue(r.setup())
        self.assertEqual((r.res["setup_log_start"], r.res["setup_csv_start"]), (123, 45))


if __name__ == "__main__":
    unittest.main()
