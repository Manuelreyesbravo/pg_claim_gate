# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round 10 (hard/r10/fix-r10.md): every test here FAILS (or errors) on the round-9 copy
(hard/r10/r9-before) and passes after, except the R9-V4 test, which covers round-9 code and
is shown by a mutant instead.

  CapHit           D10-ENOSPC / D10-OOM: a server error of the steps that says the run's own
                   cap was hit makes the run 'resource': INCONCLUSIVE(resource) for every
                   oracle. Fed with the bytes Manu's outside run captured (R9-D fixture).
                   Round 11 (D11-CAP, tests/test_r11.py): only a server record with a C
                   location counts, so these inputs now carry the location the runner's
                   verbose log (or csvlog) records; text alone is test_r11's subject.
  TempFileLimit    temp_file_limit strictly below disk_bytes, derived, reaching run.json.
  LockdownRc96     R9-V1 / R9-V4: rc 96 from a locked-down child is infra_error at once.
  K1Negative       D10-NEG: trusted_regress from k1_run, refusal without runs, KNOWN_WEAK.
  SelectionIdentity D10-SEL: cases and eligibility are the identity; metadata drift is named.
  KitWarnings      R9-V5: a named WARN line in the kit summary.
No sandbox and no PostgreSQL install are needed: the runner's children are refused by a
patched exec_lockdown before any program runs."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from pg_claim_gate import oracles, run, runner_inner, sandbox, verify  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures", "r9", "outside-20261106T172218Z")
DISK_FILL_ID = "tests.test_sandbox.NegativeControls.test_disk_fill_is_stopped"


# ------------------------------------------------------------------ the captured output
def disk_fill_output() -> str:
    """r.output[-1000:] of test_disk_fill_is_stopped in Manu's outside run (the assertion
    message of its unit record, byte for byte: sandbox output = psql output, '@@psql_rc=',
    '@@server_log', the server log)."""
    with open(os.path.join(FIX, "tests", "suite.test_sandbox.json"), encoding="utf-8") as f:
        rec = next(t for t in json.load(f)["tests"] if t["id"] == DISK_FILL_ID)
    head = "\n- ok\n+ resource\n : "
    return rec["detail"].split(head, 1)[1]


def _write(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def run_result_of(psql_out: str, server_log: str, *, csv: str = "",
                  text: str = "select 1;") -> "run.RunResult":
    """run._parse over a run directory holding what the runner would have written for one
    step: its psql output (errors by runner_inner.parse_errors), the server-log slice and the
    csvlog slice of the steps window."""
    d = tempfile.mkdtemp(prefix="pcg-r10-", dir="/dev/shm")
    try:
        log_b, csv_b = server_log.encode(), csv.encode()
        res = {"status": "ok", "detail": "", "setup_errors": [],
               "steps": [{"index": 0, "text": text, "output": psql_out,
                          "errors": runner_inner.parse_errors(psql_out),
                          "lost_connection": False, "executed": True, "sqlstate": ""}],
               "variants": {}, "plan_guard": {"ran": False}, "corruption": {"ran": False},
               "server_version": "19beta2", "log_offsets": [0, len(log_b)],
               "csv_offsets": [0, len(csv_b)]}
        _write(os.path.join(d, "result.json"), json.dumps(res).encode())
        _write(os.path.join(d, runner_inner.LOG_DIR, runner_inner.LOG_FILE), log_b)
        _write(os.path.join(d, runner_inner.LOG_DIR, runner_inner.CSV_FILE), csv_b)
        _write(os.path.join(d, "steps.out"), psql_out.encode())
        sb = sandbox.SandboxResult(0, "ok", f"@@pcg-result {os.path.join(d, 'result.json')}\n",
                                   False, 1.0, "test")
        return run._parse(sb, d, {"mode": "default", "flavor": "cassert"})
    finally:
        shutil.rmtree(d, ignore_errors=True)


def split_sandbox_output(out: str) -> tuple[str, str, str]:
    """(psql output, server log, statement) of a test_sandbox run_sql output."""
    psql, rest = out.split("\n@@psql_rc=", 1)
    log = rest.split("@@server_log\n", 1)[1] if "@@server_log\n" in rest else ""
    stmt = next((ln.split("STATEMENT:  ", 1)[1] for ln in log.splitlines()
                 if "STATEMENT:  " in ln), "select 1;")
    return psql, log, stmt


ORACLES = {
    "output": {"kind": "output", "compare": "exact", "match": "bug", "step": 0,
               "expected": "SELECT 2000000"},
    "error_present": {"kind": "error_present", "sqlstate": "53100"},
    "error_present_message": {"kind": "error_present",
                              "message_regex": "No space left on device"},
    "error_absent": {"kind": "error_absent"},
    "differential": {"kind": "differential", "q1": 0, "q2": 0},
    "crash": {"kind": "crash"},
}


def gate_verdicts(r, stmt: str) -> dict:
    """{oracle: per-build verdict} of one RunResult judged as N=1 repetition."""
    out = {}
    for name, orc in ORACLES.items():
        claim = {"reproducer": {"kind": "sql", "steps": [stmt]}, "oracle": dict(orc)}
        out[name] = verify.build_verdict([oracles.evaluate(claim, r)])[0]
    return out


def gate_verdicts_of_sandbox_output(out: str) -> dict:
    """Used by test_sandbox's rolled-back disk-fill control on its own live output."""
    psql, log, stmt = split_sandbox_output(out)
    # round 16b (NEW-R16-L2): the server writes the entry to the csvlog too, the only log that
    # may name the gate's cap; the sandbox output carries the stderr log, so the record is
    # rebuilt from its ERROR entry
    ents = [e for e in run.server_log_entries(log) if e["severity"] == "ERROR"]
    return gate_verdicts(run_result_of(psql, log, csv=capture_csv(log) if ents else "",
                                       text=stmt), stmt)


def _log_line(severity: str, sqlstate: str, message: str, location: str = "") -> str:
    # the outside server-log line shape (log_line_prefix '%m [%p] '); with
    # log_error_verbosity=verbose (the runner's) the SQLSTATE follows the severity and a
    # LOCATION line closes the entry
    head = "2026-11-06 14:37:26.588 -03 [30] "
    return f"{head}{severity}:  {sqlstate}: {message}\n" + (
        f"{head}LOCATION:  {location}\n" if location else "")


# the C locations of the errors below (round 11: a cap hit needs a non-PL location)
MD_LOC = "mdzeroextend, md.c:626"          # psql's LOCATION line in the outside capture
OOM_LOC = "MemoryContextAllocationFailure, mcxt.c:1207"   # src/backend/utils/mmgr/mcxt.c


def verbose_capture() -> tuple[str, str, str]:
    """The outside capture with the server-log entry the runner's verbose log writes: the
    capture's own psql LOCATION line put into its ERROR entry, before STATEMENT."""
    psql, log, stmt = split_sandbox_output(disk_fill_output())
    loc = next(ln.split("LOCATION:  ", 1)[1] for ln in psql.splitlines()
               if ln.startswith("LOCATION:  "))
    head = "2026-11-06 14:37:26.588 -03 [30] "
    i = log.index(head + "STATEMENT:  ")
    log = log[:i] + f"{head}LOCATION:  {loc}\n" + log[i:]
    # round 12 (D12-CAPFACT): the verbose log also prints the SQLSTATE after the severity
    # (elog.c, PGERROR_VERBOSE); mdzeroextend's FileFallocate failure is
    # errcode_for_file_access and ENOSPC maps to ERRCODE_DISK_FULL, 53100 (elog.c)
    old = head + "ERROR:  could not extend"
    assert log.count(old) == 1
    return psql, log.replace(old, head + "ERROR:  53100: could not extend"), stmt


def capture_csv(log: str) -> str:
    """Round 16b: the csvlog record of the capture's ERROR entry (the server writes both logs;
    only the csvlog record may name the gate's cap, NEW-R16-L2)."""
    e = next(x for x in run.server_log_entries(log) if x["severity"] == "ERROR")
    return csv_record("ERROR", e["sqlstate"], e["message"], e["location"])


def csv_record(severity: str, sqlstate: str, message: str, location: str,
               pid: int = 30) -> str:
    """One csvlog row in runner_inner.CSV_COLUMNS order (the runner's parser)."""
    import csv as _csv
    row = dict.fromkeys(runner_inner.CSV_COLUMNS, "")
    row.update(log_time="2026-11-06 14:37:26.588 -03", pid=str(pid), severity=severity,
               sqlstate=sqlstate, message=message, location=location,
               backend_type="client backend")
    buf = io.StringIO()
    _csv.writer(buf, lineterminator="\n").writerow([row[c] for c in runner_inner.CSV_COLUMNS])
    return buf.getvalue()


# ------------------------------------------------------------------ D10-ENOSPC / D10-OOM
class CapHit(unittest.TestCase):
    def test_outside_enospc_capture_is_resource_for_every_oracle(self):
        out = disk_fill_output()
        self.assertIn("No space left on device", out)
        psql, log, stmt = verbose_capture()
        # round 16b (NEW-R16-L2): the stderr entry alone no longer names the cap
        r = run_result_of(psql, log, text=stmt)
        self.assertEqual(r.status, run.UNCORROBORATED_CAP, r.detail)
        r = run_result_of(psql, log, csv=capture_csv(log), text=stmt)
        self.assertEqual(r.status, "resource", r.detail)
        self.assertTrue(r.detail.startswith(
            "work dir cap (bytes or inodes) hit: ENOSPC in step 0"), r.detail)
        for name, v in gate_verdicts(r, stmt).items():
            self.assertEqual(v, "INCONCLUSIVE(resource)", name)

    def test_disk_full_sqlstate_in_a_corroborated_or_dropped_step_error(self):
        # the same capture as psql prints it with VERBOSITY=verbose (the runner's): the
        # message of the outside server log line, SQLSTATE 53100 in front
        msg = ('could not extend file "base/5/16384" with FileFallocate(): '
               "No space left on device")
        r = run_result_of(f"ERROR:  53100: {msg}\nHINT:  Check free disk space.\n", "",
                          csv=csv_record("ERROR", "53100", msg, MD_LOC))
        self.assertEqual(r.status, "resource", r.detail)
        self.assertTrue(r.detail.startswith(
            "work dir cap (bytes or inodes) hit: ENOSPC in step 0"), r.detail)
        self.assertEqual(r.evidence["cap_hit"]["limit"], "disk_bytes")

    def test_quota_and_efbig_messages_are_not_a_disk_cap(self):
        # round 12 (D12-CAPFACT): XX000 is not 53100 (elog.c maps neither EDQUOT nor EFBIG):
        # undecided, but the work dir's cap is not blamed
        for msg in ('could not write to file "base/5/1": Disk quota exceeded',
                    'could not extend file "base/5/1": File too large'):
            r = run_result_of("", _log_line("ERROR", "XX000", msg, MD_LOC))
            self.assertEqual(r.status, "uncorroborated_cap", msg)
            self.assertNotIn("cap hit", r.detail)

    def test_out_of_memory_53200_is_mem_cap(self):
        # errmsg("out of memory"), ERRCODE_OUT_OF_MEMORY (src/backend/utils/mmgr/mcxt.c)
        r = run_result_of("ERROR:  53200: out of memory\n", "",
                          csv=csv_record("ERROR", "53200", "out of memory", OOM_LOC))
        self.assertEqual(r.status, "resource", r.detail)
        self.assertTrue(r.detail.startswith(
            "address-space cap (as_bytes, RLIMIT_AS) hit: out of memory in step 0"), r.detail)
        for name, v in gate_verdicts(r, "select 1;").items():
            self.assertEqual(v, "INCONCLUSIVE(resource)", name)

    def test_53300_and_53400_are_not_covered(self):
        # round 14 (NEW-R13-2, D14-GUCCAP): the gate's own temp_file_limit and max_connections
        # are caps now. Without a C location the text alone makes the run undecided and names
        # no cap; other 53300 / 53400 errors stay ordinary (test_r14 has the allowlisted sites)
        for line in (_log_line("FATAL", "53300", "sorry, too many clients already"),
                     _log_line("ERROR", "53400",
                               "temporary file size exceeds temp_file_limit (102400kB)")):
            r = run_result_of("", line)
            self.assertEqual(r.status, "uncorroborated_cap", line)
            self.assertNotIn("cap_hit", r.evidence)
        # round 15 (wide net, hardening 18.3): any other class-53 record makes the run
        # undecided (possible resource effect, not attributed); it still blames no cap
        for line in (_log_line("FATAL", "53300", 'too many connections for role "rep"'),
                     _log_line("ERROR", "53400", "too many range table entries")):
            r = run_result_of("", line)
            self.assertEqual(r.status, "possible_resource", line)
            self.assertNotIn("cap_hit", r.evidence)

    def test_ok_run_without_a_cap_error_stays_ok(self):
        r = run_result_of(" ?column? \n----------\n        1\n(1 row)\n\n", "")
        self.assertEqual(r.status, "ok")

    def test_the_note_names_disk_bytes(self):
        psql, log, stmt = verbose_capture()
        r = run_result_of(psql, log, csv=capture_csv(log), text=stmt)   # round 16b
        lim = sandbox.Limits(disk_bytes=200 << 20)
        sb = sandbox.SandboxResult(0, "ok", "", False, 1.0, "test")
        note = run.cap_limit(r, sb, lim)
        self.assertEqual(note["name"], "disk_bytes")
        self.assertEqual(note["configured"], 200 << 20)
        self.assertIn("step 0", note["observed"]["reported_by"])
        # a limit the sandbox itself recorded wins
        sb.limit = {"name": "disk_bytes", "configured": 1, "observed": {"tmpfs": 1}}
        self.assertIs(run.cap_limit(r, sb, lim), sb.limit)


# ------------------------------------------------------------------ temp_file_limit
def _claim(steps):
    return {"reproducer": {"kind": "sql", "steps": list(steps)},
            "oracle": {"kind": "error_absent"}}


class TempFileLimit(unittest.TestCase):
    def test_strictly_below_disk_bytes(self):
        for disk in (200 << 20, 1 << 30, 10 << 30, 4096):
            kb = runner_inner.temp_file_limit_kb(disk)
            self.assertLess(kb * 1024, disk)
            self.assertEqual(kb, disk // 2 // 1024 or 1)
        self.assertEqual(runner_inner.temp_file_limit_kb(None), (1 << 30) // 2 // 1024)

    def test_run_json_carries_disk_bytes_and_postgresql_conf_uses_it(self):
        seen = {}

        def fake_run(argv, **kw):
            with open(argv[-1]) as f:
                seen.update(json.load(f))
            return sandbox.SandboxResult(None, "setup_error", "fake", False, 0.0, "fake")
        with mock.patch.object(run.sandbox, "run", fake_run):
            run.run_claim(_claim(["select 1;"]), run.LocalInstall("/nonexistent/bin"),
                          limits=sandbox.Limits(disk_bytes=200 << 20))
        self.assertEqual(seen.get("disk_bytes"), 200 << 20)
        from tests.test_r3_runner import make_runner
        r = make_runner(self, disk_bytes=200 << 20)
        ok = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(runner_inner.subprocess, "run", return_value=ok):
            self.assertTrue(r.initdb())
        with open(os.path.join(r.data, "postgresql.conf")) as f:
            conf = f.read()
        self.assertIn("temp_file_limit = '102400kB'", conf)
        self.assertNotIn("temp_file_limit = '1GB'", conf)


# ------------------------------------------------------------------ R9-V1 / R9-V4
def _refuse(*_a, **_k):
    runner_inner._lockdown_refuse("landlock_restrict_self", 1)


class _FakePM:
    pid = 4242
    returncode = None

    def poll(self):
        return None

    def send_signal(self, _sig):
        pass

    def wait(self, timeout=None):
        return 0


def _stages(**over):
    """Runner methods replaced so run() reaches the stage under test with nothing started."""
    base = {"initdb": lambda s: True, "start": lambda s: True, "create_db": lambda s: True,
            "probe_settings": lambda s: None, "hba_restore": lambda s: None,
            # round 16: the system-catalog digest (a harness psql) is a stage of its own
            "syscat_before": lambda s: True, "syscat_after": lambda s: None}
    base.update(over)
    return [mock.patch.object(runner_inner.Runner, k, v) for k, v in base.items()]


class LockdownRc96(unittest.TestCase):
    def setUp(self):
        from tests.test_r3_runner import make_runner
        self.make_runner = make_runner

    def _run(self, r, patches):
        with contextlib.ExitStack() as st:
            for p in patches:
                st.enter_context(p)
            st.enter_context(mock.patch.object(runner_inner, "exec_lockdown", _refuse))
            return r.run()

    def test_refused_setup_psql_is_infra_error_and_steps_never_run(self):
        r = self.make_runner(self, setup=["select 1;"])
        called = []
        res = self._run(r, _stages(
            hba_lockdown=lambda s: True, pm_alive=lambda s: True,
            run_steps=lambda s: called.append("steps")))
        self.assertEqual(res["status"], "infra_error", res["detail"])
        self.assertIn("rc 96, exec_lockdown refused", res["detail"])
        self.assertIn("landlock_restrict_self errno 1", res["detail"])
        self.assertEqual(called, [])

    def test_refused_psql_is_never_proof_of_the_hba_lockdown(self):
        r = self.make_runner(self)
        os.makedirs(r.data, exist_ok=True)
        with open(os.path.join(r.data, "pg_hba.conf"), "w") as f:
            f.write("local all all trust\n")
        r.pm = _FakePM()
        called = []
        res = self._run(r, _stages(setup=lambda s: called.append("setup") or True,
                                   run_steps=lambda s: called.append("steps")))
        self.assertEqual(res["status"], "infra_error", res["detail"])
        self.assertIn("pg_hba check", res["detail"])
        self.assertIn("exec_lockdown refused", res["detail"])
        self.assertFalse(res["hba_lockdown"])
        self.assertEqual(called, [])

    def test_refused_postmaster_is_infra_error_even_with_claim_settings(self):
        # before: "server did not start" with status setup_error (the claim's settings blamed)
        r = self.make_runner(self, settings={"work_mem": "64kB"})
        with mock.patch.object(runner_inner, "exec_lockdown", _refuse):
            self.assertFalse(r.start())
        self.assertEqual(r.res["status"], "infra_error", r.res["detail"])
        self.assertIn("postgres failed (rc 96, exec_lockdown refused", r.res["detail"])

    def test_pg_isready_96_fails_fast(self):
        # R9-V4: the postmaster runs (a fake), pg_isready is refused: infra_error at once,
        # not 60 s of polling and "server did not start"
        r = self.make_runner(self)
        real = subprocess.Popen

        def popen(argv, *a, **k):
            if os.path.basename(argv[0]) == "postgres":
                return _FakePM()
            return real(argv, *a, **k)
        t0 = time.monotonic()
        with mock.patch.object(runner_inner.subprocess, "Popen", popen), \
                mock.patch.object(runner_inner, "exec_lockdown", _refuse):
            self.assertFalse(r.start())
        self.assertLess(time.monotonic() - t0, 10)
        self.assertEqual(r.res["status"], "infra_error", r.res["detail"])
        self.assertIn("pg_isready failed (rc 96, exec_lockdown refused", r.res["detail"])


# ------------------------------------------------------------------ D10-NEG
def _neg():
    sys.path.insert(0, os.path.join(ROOT, "calib", "negatives"))
    import k1_oracle
    return k1_oracle


def _measured(labels_runs: dict, cls: str = ""):
    m = verify.Measured()
    for i, (lab, runs) in enumerate(labels_runs.items()):
        sha = f"{i:040x}"
        m.builds.append({"labels": [lab], "sha": sha, "verdict": "REPRODUCED" if runs else
                         "INCONCLUSIVE(setup_error)", "reason": "" if runs else "setup_error",
                         "build_error_class": cls, "build_error": "x" if cls else "",
                         "install": object() if runs else None})
        if runs:
            m.runs[sha] = [types.SimpleNamespace(status="ok") for _ in range(runs)]
    return m


class K1Negative(unittest.TestCase):
    def setUp(self):
        self.k = _neg()
        self.out = tempfile.mkdtemp(prefix="pcg-r10-neg-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, self.out, True)
        self.patches = [mock.patch.object(self.k, "OUT", self.out),
                        mock.patch.object(self.k.variant, "make_variant", lambda *a, **k: None),
                        mock.patch.object(self.k, "_load_oracles", lambda n: oracles)]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def test_measures_with_the_k1_run_trusted_regress_constant(self):
        seen = []

        def measure(claim, opts, **kw):
            seen.append(opts)
            raise KeyboardInterrupt          # stop after the first case
        sys.path.insert(0, os.path.join(ROOT, "calib"))
        import k1_run
        with mock.patch.object(self.k.verify, "measure", measure), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                self.k.run()
        self.assertIs(k1_run.TRUSTED_REGRESS, True)
        self.assertIs(seen[0].trusted_regress, k1_run.TRUSTED_REGRESS)

    def _refused(self, m):
        with mock.patch.object(self.k.verify, "measure", lambda c, o, **kw: m), \
                contextlib.redirect_stdout(io.StringIO()) as buf:
            # round 16: K1Refused (a RuntimeError), never SystemExit (outside run F5)
            with self.assertRaises(self.k.K1Refused):
                self.k.run()
        self.assertIn("REFUSED", buf.getvalue())
        rows = [f for f in os.listdir(self.out) if f.endswith(".json")]
        self.assertEqual(len(rows), 1, rows)            # stopped at the first case
        with open(os.path.join(self.out, rows[0])) as f:
            return json.load(f)

    def test_refuses_claim_refused_target(self):
        row = self._refused(_measured({"fixed_by": 0, "fixed_by^": 0}, "claim_refused"))
        self.assertIn("claim_refused", row["refused"])
        self.assertEqual(row["build_error_class"], {"fixed_by": "claim_refused",
                                                    "fixed_by^": "claim_refused"})
        self.assertEqual(row["reason"]["fixed_by"], "setup_error")

    def test_refuses_unresolved_target(self):
        row = self._refused(_measured({"fixed_by": 3, "fixed_by^": 0}, "unresolved"))
        self.assertIn("unresolved", row["refused"])

    def test_refuses_target_without_runs(self):
        row = self._refused(_measured({"fixed_by": 3, "fixed_by^": 0}))
        self.assertIn("no runs", row["refused"])

    def test_known_weak_is_predeclared_and_never_pass(self):
        kw = self.k.KNOWN_WEAK
        # round r18b (e2-status.md section 33): oracle_ignores_judged is KNOWN_WEAK too
        self.assertEqual(set(kw), {"oracle_no_rstrip", "oracle_ignores_judged"})
        self.assertEqual(kw["oracle_no_rstrip"]["last_measured"], "0/36")
        self.assertIn("neg/tcn.log", kw["oracle_no_rstrip"]["source"])
        self.assertTrue(kw["oracle_no_rstrip"]["reason"])
        for n in (0, 5, 36):
            self.assertEqual(self.k.mutant_status("oracle_no_rstrip", n), "KNOWN_WEAK")
            self.assertEqual(self.k.mutant_status("oracle_ignores_judged", n), "KNOWN_WEAK")
        # the >= MIN_CHANGED rule itself, for a mutant that is not KNOWN_WEAK
        self.assertEqual(self.k.mutant_status("oracle_not_declared", 4), "FAIL")
        self.assertEqual(self.k.mutant_status("oracle_not_declared", 5), "PASS")

    def test_summary_prints_known_weak_never_pass(self):
        same = {"F^": "REPRODUCED", "F": "NOT_REPRODUCED", "fixed_by": "CONFIRMED",
                "details": {}}
        moved = dict(same, F="REPRODUCED", fixed_by="WRONG")

        def judge(claim, m, mod):
            return moved if mod == "ignores" else same
        mods = {"oracle_ignores_judged": "ignores", "oracle_no_rstrip": "rstrip"}
        with mock.patch.object(self.k.verify, "measure",
                               lambda c, o, **kw: _measured({"fixed_by^": 3, "fixed_by": 3})), \
                mock.patch.object(self.k, "_load_oracles", lambda n: mods[n]), \
                mock.patch.object(self.k, "judge", judge), \
                mock.patch.dict(self.k.KNOWN_WEAK), \
                contextlib.redirect_stdout(io.StringIO()) as buf:
            # round r18b: the PASS path needs a mutant under the rule; ignores_judged is
            # KNOWN_WEAK in the code (test_known_weak_is_predeclared_and_never_pass)
            del self.k.KNOWN_WEAK["oracle_ignores_judged"]
            s = self.k.run()
        self.assertEqual(s["status"], {"oracle_ignores_judged": "PASS",
                                       "oracle_no_rstrip": "KNOWN_WEAK"})
        self.assertTrue(s["trusted_regress"])
        self.assertEqual(s["runs"], 6 * s["cases"])
        lines = [ln for ln in buf.getvalue().splitlines()
                 if re.match(r"^\S+\s+oracle_no_rstrip: \d+/\d+ cases changed", ln)]
        self.assertTrue(lines and all(ln.startswith("KNOWN_WEAK") for ln in lines), lines)


# ------------------------------------------------------------------ D10-SEL
def _k1_build():
    spec = importlib.util.spec_from_file_location("k1_build_r10",
                                                  os.path.join(ROOT, "calib", "k1_build.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SelectionIdentity(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, os.path.join(ROOT, "calib"))
        import selidentity
        self.si = selidentity
        self.k1 = _k1_build()
        with open(self.k1.SELECTION_PATH, "rb") as f:
            self.raw = f.read()
        self.reg = json.loads(self.raw)
        self.assertEqual(self.k1.dump(self.reg), self.raw)     # dump is the canonical form

    def _cmp(self, edit):
        sel = json.loads(self.raw)
        edit(sel)
        return self.si.compare(self.raw, sel, self.k1.dump)

    def test_same_selection_is_identical_without_drift(self):
        c = self._cmp(lambda s: None)
        self.assertEqual((c["identical"], c["drift"], c["differs"]), (True, {}, []))

    def test_metadata_drift_is_named_not_a_failure(self):
        def edit(s):
            s["algorithm"]["psqlguard_sha256"] = "6c924b4e" + "0" * 56
            s["algorithm"]["claim_layout"] = "v2: schedule_setup"
        c = self._cmp(edit)
        self.assertTrue(c["identical"], c)
        self.assertEqual(sorted(c["drift"]), ["claim_layout", "psqlguard_sha256"])
        t = self.si.drift_text(c["drift"])
        self.assertIn("algorithm.claim_layout", t)
        self.assertIn("algorithm.psqlguard_sha256", t)

    def test_any_case_or_eligibility_difference_fails(self):
        def sample(s):
            s["sample"][0]["rank"] += 1

        def elig(s):
            s["eligible"]["count_r10"] = 1            # one more eligibility entry

        def other_alg(s):
            s["algorithm"]["sample"] += " "
        for edit, name in ((sample, "sample"), (elig, "eligible"),
                           (other_alg, "algorithm.sample")):
            c = self._cmp(lambda s: (edit(s), s["algorithm"].__setitem__(
                "claim_layout", "v2")))
            self.assertFalse(c["identical"], name)
            self.assertIn(name, c["differs"])


# ------------------------------------------------------------------ R9-V5
def _kit():
    spec = importlib.util.spec_from_file_location("kit_r10",
                                                  os.path.join(ROOT, "hard-run", "kit.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class KitWarnings(unittest.TestCase):
    def setUp(self):
        self.kit = _kit()
        self.d = tempfile.mkdtemp(prefix="pcg-r10-kit-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_unit_record_carries_named_warnings(self):
        from tests import _kitwarn
        saved = list(_kitwarn.WARNINGS)
        self.addCleanup(lambda: _kitwarn.WARNINGS.__init__(saved))
        _kitwarn.WARNINGS[:] = []
        with contextlib.redirect_stderr(io.StringIO()):
            _kitwarn.warn("tests.x.T.t", "k1 selection metadata drift",
                          "algorithm.psqlguard_sha256 registered 19631191 rebuilt 6c924b4e")
        out = os.path.join(self.d, "u.json")
        cwd = os.getcwd()
        os.chdir(ROOT)
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.kit.unit(out, [])
        finally:
            os.chdir(cwd)
        with open(out) as f:
            rec = json.load(f)
        self.assertEqual([w["name"] for w in rec["warnings"]], ["k1 selection metadata drift"])

    def test_summary_shows_a_named_warn_line_and_known_weak(self):
        st = os.path.join(self.d, "stamp")
        os.makedirs(os.path.join(st, "tests"))
        with open(os.path.join(st, "tests", "suite.test_k1_build.json"), "w") as f:
            json.dump({"tests": [{"id": "tests.test_k1_build.K.test_selection_is_reproducible",
                                  "outcome": "pass", "detail": "", "wall_s": 1}],
                       "warnings": [{"id": "tests.test_k1_build.K.test_selection_is_reproducible",
                                     "name": "k1 selection metadata drift",
                                     "text": "algorithm.psqlguard_sha256 registered 19631191 "
                                             "rebuilt 6c924b4e"},
                                    {"id": "tests.test_capability_negatives."
                                           "K1OracleNegative.test_each_mutant_changes_k1_"
                                           "numbers_on_at_least_5_cases",
                                     "name": "KNOWN_WEAK k1 negative oracle_no_rstrip",
                                     "text": "0/36 cases changed this run"}]}, f)
        with contextlib.redirect_stdout(io.StringIO()):
            self.kit.summary(st)
        with open(os.path.join(st, "summary.txt")) as f:
            txt = f.read()
        self.assertRegex(txt, r"(?m)^WARN     k1_selection_metadata_drift  algorithm\."
                              r"psqlguard_sha256 registered 19631191")
        self.assertRegex(txt, r"(?m)^KNOWN_WEAK k1_negative_oracle_no_rstrip  0/36")
        self.assertNotRegex(txt, r"(?m)^PASS\s+\S*no_rstrip")
        self.assertRegex(txt, r"(?m)^TOTAL\s+PASS \d+\s+FAIL \d+\s+NOT RUN \d+\s*$")
        self.assertIn("WARNINGS 2", txt)


if __name__ == "__main__":
    unittest.main()
