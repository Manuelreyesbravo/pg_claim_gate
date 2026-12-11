# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round 12 (hard/r12/fix-r12.md, D12-CAPFACT): who blames the gate's cap rests on facts the
reporter cannot write. Every test marked "fails before" FAILS (or errors) on hard/r11/e1/tree
and passes after; the rest are controls or kill a mutant (hard/r12/tools/mutants.py).

  CapSites       the allowlist (run.CAP_SITES) and cap_site's rules: single line, SQLSTATE
                 53100/53200, a C location that parses, an allowlisted ereport site.
  RealForges     real pg19 log bytes of the round-11 verifiers (tests/fixtures/r12/README.md):
                 newline identifier (F1), lock table full (F2), postgres_fdw / dblink relays
                 (NEW-V11-1), log_line_prefix (F3b): INCONCLUSIVE(uncorroborated cap text).
  Superuser      a superuser run's server records never name the gate's cap.
  ExcuseIdentity F3: a PL record excuses a text only by record identity, never by text.
  SetupWindow    F7 (setup-caphit.patch) under the same rule: facts / allowlist only.
  Pid1Facts      (a) PID 1's tmpfs high-water mark: a sample at the full threshold is a fact.
The kit items (F4, F5) are hard-run/test_kit.py SealR12. No sandbox, no PostgreSQL install."""
from __future__ import annotations

import csv
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from pg_claim_gate import oracles, run, runner_inner, sandbox, verify  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures")
R12 = os.path.join(FIX, "r12")
UNC = "INCONCLUSIVE(uncorroborated cap text)"
RES = "INCONCLUSIVE(resource)"
ENOSPC = 'could not extend file "base/5/16384" with FileFallocate(): No space left on device'
MD_LOC = "mdzeroextend, md.c:626"          # the outside capture's own psql LOCATION line
OOM_LOC = "MemoryContextAllocationFailure, mcxt.c:1207"
PL_LOC = "exec_stmt_raise, pl_exec.c:3942"   # csvlog-master.csv line 8 (a real RAISE)
BLAME = ("cap hit", "work dir", "disk_bytes", "ENOSPC in", "memory cap", "address-space cap",
         "as_bytes")
# the real runner csvlog of tests/fixtures/runner/fake_error (anchors of token TOK, pid 44;
# recaptured 2026-11-20 with the round-r18d runner, tests/fixtures/runner/README)
TOK = "355c9dcd5b92fce8"
PID = 44


def real_line(path: str, n: int, **over) -> str:
    """Line n (1-based) of a real csvlog capture with some columns replaced by name (values
    only; the format is the server's)."""
    with open(os.path.join(FIX, path), newline="") as f:
        row = list(csv.reader(f))[n - 1]
    for k, v in over.items():
        row[runner_inner.CSV_COLUMNS.index(k)] = str(v)
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerow(row)
    return out.getvalue()


def anchor(label: str, pid: int = PID) -> str:
    # fake_error/server.csv row 41: "statement: /* pcg-a-<token>-s0 */;"
    return real_line("runner/fake_error/server.csv", 41, pid=pid,
                     message=f"statement: {runner_inner.anchor_query(TOK, label)}")


def c_record(sqlstate: str, message: str, location: str, pid: int = PID) -> str:
    # fake_error/server.csv row 44: a C-level ERROR record of the reporter's backend
    return real_line("runner/fake_error/server.csv", 44, pid=pid, sqlstate=sqlstate,
                     message=message, location=location)


def pl_record(sqlstate: str, message: str, pid: int = PID) -> str:
    # csvlog-master.csv line 8: a real RAISE (exec_stmt_raise, pl_exec.c)
    return real_line("csvlog-master.csv", 8, pid=pid, sqlstate=sqlstate, message=message)


def fixture(name: str) -> str:
    with open(os.path.join(R12, name), encoding="utf-8") as f:
        return f.read()


def parsed(steps: list[str] = ("",), *, log: str = "", csvtext: str = "",
           variants: dict | None = None, pids: tuple = (PID,), superuser: bool = False,
           trusted_regress: bool = False, setup_out: list[str] = (), setup_csv: str = "",
           setup_log: str = "") -> "run.RunResult":
    """run._parse over a run directory holding what the runner writes: the setup window
    (record policy) then the steps window of both logs, one psql output per step."""
    errs = []
    for k, out in enumerate(setup_out):
        for e in runner_inner.parse_errors(out):
            e["item"] = k
            errs.append(e)
    d = tempfile.mkdtemp(prefix="pcg-r12-", dir="/dev/shm")
    try:
        lb, cb = (setup_log + log).encode(), (setup_csv + csvtext).encode()
        la, ca = len(setup_log.encode()), len(setup_csv.encode())
        res = {"status": "ok", "detail": "", "setup_errors": errs,
               "steps": [{"index": i, "text": "select 1;", "output": out,
                          "errors": runner_inner.parse_errors(out), "lost_connection": False,
                          "executed": True, "sqlstate": ""} for i, out in enumerate(steps)],
               "variants": variants or {}, "plan_guard": {"ran": False},
               "corruption": {"ran": False}, "server_version": "19beta2",
               "log_offsets": [la, len(lb)], "csv_offsets": [ca, len(cb)],
               "setup_log_start": 0, "setup_csv_start": 0, "anchor_token": TOK,
               "report_backend_pids": list(pids), "superuser": superuser,
               "superuser_effective": superuser, "trusted_regress": trusted_regress}
        for p, b in (("result.json", json.dumps(res).encode()),
                     (f"{runner_inner.LOG_DIR}/{runner_inner.LOG_FILE}", lb),
                     (f"{runner_inner.LOG_DIR}/{runner_inner.CSV_FILE}", cb),
                     ("steps.out", "".join(steps).encode())):
            os.makedirs(os.path.dirname(os.path.join(d, p)), exist_ok=True)
            with open(os.path.join(d, p), "wb") as f:
                f.write(b)
        sb = sandbox.SandboxResult(0, "ok", f"@@pcg-result {os.path.join(d, 'result.json')}\n",
                                   False, 1.0, "test")
        return run._parse(sb, d, {"mode": "regress" if trusted_regress else "default",
                                  "flavor": "cassert", "trusted_regress": trusted_regress})
    finally:
        shutil.rmtree(d, ignore_errors=True)


ORACLES = {
    "output": {"kind": "output", "compare": "exact", "match": "bug", "step": 0, "expected": "1"},
    "error_present": {"kind": "error_present", "sqlstate": "53100"},
    "error_absent": {"kind": "error_absent"},
    "crash": {"kind": "crash"},
    "differential": {"kind": "differential", "q1": "select 1", "q2": "select 1"},
}


def verdicts(r) -> dict:
    out = {}
    for name, orc in ORACLES.items():
        claim = {"reproducer": {"kind": "sql", "steps": ["select 1;"]}, "oracle": dict(orc)}
        out[name] = verify.build_verdict([oracles.evaluate(claim, r)])[0]
    return out


class _Asserts(unittest.TestCase):
    def assert_unc(self, r, refused: str = ""):
        self.assertEqual(r.status, "uncorroborated_cap", r.detail)
        for w in BLAME:
            self.assertNotIn(w, r.detail)
        self.assertNotIn("cap_hit", r.evidence)
        lim = sandbox.Limits(disk_bytes=200 << 20)
        self.assertIsNone(run.cap_limit(r, sandbox.SandboxResult(0, "ok", "", False, 1.0, "t"),
                                        lim))
        if refused:
            self.assertIn(refused, r.evidence["uncorroborated_cap"]["refused"])
        for name, v in verdicts(r).items():
            self.assertEqual(v, UNC, name)

    def assert_res(self, r, start: str):
        self.assertEqual(r.status, "resource", r.detail)
        self.assertTrue(r.detail.startswith(start), r.detail)
        lim = sandbox.Limits(disk_bytes=200 << 20)
        note = run.cap_limit(r, sandbox.SandboxResult(0, "ok", "", False, 1.0, "t"), lim)
        self.assertIsNotNone(note)
        for name, v in verdicts(r).items():
            self.assertEqual(v, RES, name)


# ------------------------------------------------------------------ the allowlist
# (file, function) per SQLSTATE, as hardening-e1.md section 15 cites them from the PG source
DOC_SITES = {
    "53100": {"md.c": {"mdextend", "mdzeroextend", "mdwritev", "mdwrite"},
              "buffile.c": {"BufFileDumpBuffer"},
              "xlog.c": {"XLogWrite", "XLogFileInitInternal", "XLogFileInit"},
              "slru.c": {"SlruReportIOError"}, "copydir.c": {"copy_file"},
              "relmapper.c": {"write_relmap_file"},
              "dbcommands.c": {"CreateDirAndVersionFile"}},
    "53200": {"mcxt.c": {"MemoryContextAllocationFailure", "MemoryContextAlloc",
                         "MemoryContextAllocZero", "MemoryContextAllocZeroAligned",
                         "MemoryContextAllocExtended", "MemoryContextAllocHuge", "palloc",
                         "palloc0", "palloc_extended", "repalloc", "repalloc_huge",
                         "repalloc_extended"},
              "aset.c": {"AllocSetContextCreateInternal"},
              "generation.c": {"GenerationContextCreate"}, "slab.c": {"SlabContextCreate"},
              "bump.c": {"BumpContextCreate"}},
    # round 14 (NEW-R13-2, D14-GUCCAP; hardening-e1.md section 17, the GUC caps)
    "53400": {"fd.c": {"FileWrite", "FileWriteV"}},
    "53300": {"proc.c": {"InitProcess"}, "procarray.c": {"ProcArrayAdd"},
              "sinvaladt.c": {"SharedInvalBackendInit"},
              "postmaster.c": {"ProcessStartupPacket"},
              "backend_startup.c": {"BackendInitialize"}, "postinit.c": {"InitPostgres"}},
}


class CapSites(unittest.TestCase):
    def test_allowlist_is_exactly_the_documented_sites(self):
        # fails before (no CAP_SITES). Kills any widening of the allowlist (allowlist bypass)
        got = {s: {} for s in run.CAP_SITES}
        for s, sites in run.CAP_SITES.items():
            for fil, fn in sites:
                got[s].setdefault(fil, set()).add(fn)
        self.assertEqual(got, DOC_SITES)
        self.assertFalse({f for v in DOC_SITES.values() for f in v} & run.CAP_NEVER_FILES)

    def test_allowlisted_sites_name_their_cap(self):
        # fails before (no cap_site)
        for loc in (MD_LOC, "mdextend, md.c:532", "mdwritev, md.c:1140",
                    "BufFileDumpBuffer, buffile.c:549", "XLogFileInitInternal, xlog.c:3408",
                    "XLogWrite, xlog.c:2531"):
            self.assertEqual(run.cap_site("53100", ENOSPC, loc), ("disk_bytes", ""), loc)
        self.assertEqual(run.cap_site("53200", "out of memory", OOM_LOC), ("as_bytes", ""))

    def test_refused_sites_and_shapes(self):
        # fails before (no cap_site); each line kills one mutant of cap_site
        cases = [
            ("53200", "out of shared memory", "LockAcquireExtended, lock.c:1086", "allowlisted"),
            ("53200", "out of shared memory", "CreatePredicateLock, predicate.c:2406",
             "allowlisted"),
            ("53200", "out of memory", "dsa_allocate_extended, dsa.c:718", "allowlisted"),
            ("53100", ENOSPC, "pgfdw_report_internal, connection.c:1153", "allowlisted"),
            ("53100", ENOSPC, "dblink_res_error, dblink.c:2845", "allowlisted"),
            ("53100", ENOSPC, "exec_stmt_raise, pl_exec.c:3942", "allowlisted"),
            ("53100", ENOSPC, "mdx, md.c:1LOG:  hi", "does not parse"),
            ("53100", ENOSPC, "mdextend, md.c:1LOG:  hi", "does not parse"),
            ("53100", ENOSPC, " mdextend, md.c:12", "does not parse"),
            ("53100", ENOSPC, "mdextend, md.c", "does not parse"),
            ("53100", ENOSPC, "", "does not parse"),
            ("53100", ENOSPC + "\nz", MD_LOC, "single line"),
            ("XX000", 'could not write to file "base/5/1": Disk quota exceeded', MD_LOC,
             "not 53100/53200"),
            ("53200", "out of shared memory", OOM_LOC, "not 'out of memory'"),
        ]
        for st, msg, loc, why in cases:
            lim, got = run.cap_site(st, msg, loc)
            self.assertIsNone(lim, (st, msg, loc))
            self.assertIn(why, got, (st, loc))
        self.assertIsNone(run.cap_site("53100", ENOSPC, MD_LOC, multiline=True)[0])


# ------------------------------------------------------------------ real pg19 forges
class RealForges(_Asserts):
    def test_f1_newline_identifier_is_uncorroborated(self):
        # fails before (r11: resource "work dir cap hit"). verify-r11-e1 F1, real server log
        log = fixture("f1-identifier.log")
        self.assertIn("\tz\" at character 88", log)
        self.assert_unc(parsed(log=log), "not 53100/53200")

    def test_f2_lock_table_full_is_uncorroborated(self):
        # fails before (r11: resource "memory cap hit"). verify-r11-e1 F2: lock.c 53200
        self.assert_unc(parsed(log=fixture("f2-lock.log")), "LockAcquireExtended, lock.c")

    def test_relays_are_uncorroborated(self):
        # fails before (r11: resource). NEW-V11-1: a remote RAISE relayed at a C site
        for name, site in (("relay-fdw", "pgfdw_report_internal, connection.c"),
                           ("relay-dblink", "dblink_res_error, dblink.c")):
            for kw in ({"csvtext": fixture(name + ".csv")}, {"log": fixture(name + ".log")}):
                with self.subTest(name=name, src=list(kw)):
                    self.assert_unc(parsed(**kw), site)

    def test_the_remote_raise_alone_is_the_reports_own_error(self):
        # control: the remote backend's own RAISE record (pl_exec.c) is never a cap
        for kw in ({"csvtext": fixture("relay-pl.csv")}, {"log": fixture("relay-pl.log")}):
            self.assertEqual(parsed(**kw).status, "ok")

    def test_f3b_prefix_forge_is_uncorroborated(self):
        # fails before (r11: resource, location "mdx, md.c:1LOG:  hi"). The real window
        log = fixture("f3b-prefix.log")
        self.assertIn("LOCATION:  mdx, md.c:1LOG:  hi", log)
        self.assert_unc(parsed(log=log))
        # the same forge with reporter-chosen values: a RAISE message '53100: ...' (terse
        # logs no SQLSTATE of its own) and application_name ending 'mdextend, md.c:1'
        log = (log.replace("ERROR:  could not x", "ERROR:  53100: could not x")
               .replace("LOCATION:  mdx, md.c:1LOG", "LOCATION:  mdextend, md.c:1LOG"))
        self.assert_unc(parsed(log=log), "does not parse")

    def test_allowlisted_record_is_a_cap_hit(self):
        # control (resource before and after): a csvlog record / verbose entry at md.c
        rec = c_record("53100", ENOSPC, MD_LOC)
        self.assert_res(parsed([f"ERROR:  53100: {ENOSPC}\n"], csvtext=rec),
                        "work dir cap (bytes or inodes) hit: ENOSPC in step 0")
        log = (f"2026-11-06 14:37:26.588 -03 [30] ERROR:  53100: {ENOSPC}\n"
               f"2026-11-06 14:37:26.588 -03 [30] LOCATION:  {MD_LOC}\n")
        # round 16b (NEW-R16-L2): the verbose stderr entry alone no longer names the cap
        self.assertEqual(parsed(log=log).status, run.UNCORROBORATED_CAP)
        self.assert_res(parsed(log=log, csvtext=rec),
                        "work dir cap (bytes or inodes) hit: ENOSPC in")
        self.assert_res(parsed(csvtext=c_record("53200", "out of memory", OOM_LOC)),
                        "address-space cap (as_bytes, RLIMIT_AS) hit: out of memory in")

    def test_multiline_entry_at_an_allowlisted_site_is_refused(self):
        # fails before (r11: resource). A message that goes on in a tab line is not single-line
        log = (f"2026-11-06 14:37:26.588 -03 [30] ERROR:  53100: {ENOSPC}\n\tz\n"
               f"2026-11-06 14:37:26.588 -03 [30] LOCATION:  {MD_LOC}\n")
        self.assert_unc(parsed(log=log), "single line")
        self.assert_unc(parsed(csvtext=c_record("53100", ENOSPC + "\nz", MD_LOC)),
                        "single line")

    def test_quota_and_efbig_are_not_cap_hits(self):
        # fails before (r10/r11: resource). elog.c errcode_for_file_access has no EDQUOT /
        # EFBIG case: they are XX000, never the work dir's ENOSPC (53100)
        for msg in ('could not write to file "base/5/1": Disk quota exceeded',
                    'could not extend file "base/5/1": File too large'):
            log = (f"2026-11-06 14:37:26.588 -03 [30] ERROR:  XX000: {msg}\n"
                   f"2026-11-06 14:37:26.588 -03 [30] LOCATION:  {MD_LOC}\n")
            self.assert_unc(parsed(log=log), "not 53100/53200")


class Superuser(_Asserts):
    def test_superuser_server_record_names_no_cap(self):
        # fails before (r11: resource). A superuser can write the server's log files
        r = parsed([f"ERROR:  53100: {ENOSPC}\n"], csvtext=c_record("53100", ENOSPC, MD_LOC),
                   superuser=True)
        self.assert_unc(r, "superuser")

    def test_trusted_regress_keeps_the_server_record(self):
        # control: regress mode runs PostgreSQL's own tests (trusted_regress)
        r = parsed([f"ERROR:  53100: {ENOSPC}\n"], csvtext=c_record("53100", ENOSPC, MD_LOC),
                   superuser=True, trusted_regress=True)
        self.assertEqual(r.status, "resource", r.detail)


# ------------------------------------------------------------------ F3
SIDE_RAW = f"ERROR:  53100: {ENOSPC}\n"


def side(error2: str | None = "ERR:53100") -> dict:
    return {"ran": True, "value": None, "error": "ERR:53100", "raw": SIDE_RAW, "value2": None,
            "error2": error2, "nondeterministic": False}


SIDE_OK = {"ran": True, "value": "3", "error": None, "raw": "3\n", "value2": "3",
           "error2": None, "nondeterministic": False}


class ExcuseIdentity(_Asserts):
    def test_lost_real_record_is_not_excused_by_an_earlier_raise(self):
        # fails before (r11: ok, decided). Step 0 RAISEs the ENOSPC text (its PL record backs
        # its own psql error); step 1's real ENOSPC lost its record
        steps = [f"ERROR:  53100: {ENOSPC}\nLOCATION:  {PL_LOC}\n", f"ERROR:  53100: {ENOSPC}\n"]
        csvtext = anchor("s0") + pl_record("53100", ENOSPC) + anchor("s1")
        r = parsed(steps, csvtext=csvtext)
        self.assertTrue(r.steps[0].errors[0]["reporter_made"])
        self.assertEqual(len(r.evidence["uncorroborated_errors"]), 1)
        self.assert_unc(r)
        # control: with step 1's own (PL) record the run is the report's own errors
        r = parsed(steps, csvtext=csvtext + pl_record("53100", ENOSPC))
        self.assertEqual(r.status, "ok", r.detail)

    def test_side_raise_in_its_own_window_is_the_reports_error(self):
        # control (ok before too): both repetitions RAISE, each record in its own window
        csvtext = (anchor("s0") + anchor("vq1", 37) + pl_record("53100", ENOSPC, 37)
                   + anchor("vq1.2", 37) + pl_record("53100", ENOSPC, 37))
        r = parsed(["1\n"], csvtext=csvtext, variants={"q1": side(), "q2": SIDE_OK},
                   pids=(PID, 37))
        self.assertEqual(r.status, "ok", r.detail)

    def test_side_text_with_a_record_of_another_window_is_uncorroborated(self):
        # fails before (r11: ok by text). The PL record is step 0's, not the side's
        csvtext = (anchor("s0") + pl_record("53100", ENOSPC) + anchor("vq1", 37)
                   + anchor("vq1.2", 37))
        r = parsed(["1\n"], csvtext=csvtext, variants={"q1": side(None), "q2": SIDE_OK},
                   pids=(PID, 37))
        self.assert_unc(r)

    def test_one_record_never_excuses_two_texts(self):
        # fails before (r11: ok). The second repetition's ENOSPC lost its record
        csvtext = anchor("s0") + anchor("vq1", 37) + pl_record("53100", ENOSPC, 37)
        r = parsed(["1\n"], csvtext=csvtext, variants={"q1": side(), "q2": SIDE_OK},
                   pids=(PID, 37))
        self.assert_unc(r)

    def test_one_record_never_excuses_two_texts_of_one_block(self):
        # fails before (r11: ok). The side's block shows the error text twice (one printed by
        # the report as a value); its one PL record excuses one of them only
        two = dict(side(None), raw=SIDE_RAW + SIDE_RAW)
        csvtext = anchor("s0") + anchor("vq1", 37) + pl_record("53100", ENOSPC, 37)
        r = parsed(["1\n"], csvtext=csvtext, variants={"q1": two, "q2": SIDE_OK},
                   pids=(PID, 37))
        self.assert_unc(r)
        # control: one text, one record
        r = parsed(["1\n"], csvtext=csvtext, variants={"q1": side(None), "q2": SIDE_OK},
                   pids=(PID, 37))
        self.assertEqual(r.status, "ok", r.detail)

    def test_record_of_a_foreign_backend_never_excuses(self):
        # fails before (r11: ok). The PL record sits in the side's window but its pid is
        # not one of the reporter's sessions
        csvtext = (anchor("s0") + anchor("vq1", 37) + pl_record("53100", ENOSPC, 99)
                   + anchor("vq1.2", 37) + pl_record("53100", ENOSPC, 99))
        r = parsed(["1\n"], csvtext=csvtext, variants={"q1": side(), "q2": SIDE_OK},
                   pids=(PID, 37))
        self.assert_unc(r)


# ------------------------------------------------------------------ F7
PSQL_DISK = f"ERROR:  53100: {ENOSPC}\nHINT:  Check free disk space.\n"


class SetupWindow(_Asserts):
    def test_allowlisted_setup_record_is_a_cap_hit(self):
        # fails before (r11 E1: no setup scan, ok)
        r = parsed(["1\n"], setup_out=["CREATE TABLE\n", PSQL_DISK],
                   setup_csv=c_record("53100", ENOSPC, MD_LOC))
        self.assert_res(r, "work dir cap (bytes or inodes) hit: ENOSPC in setup[1]")
        self.assertEqual(r.evidence["cap_hit"]["source"], "setup csvlog")

    def test_setup_raise_is_never_excused(self):
        # fails before (r11: ok). The setup has no anchors: no record identity, no excuse
        r = parsed(["1\n"], setup_out=[PSQL_DISK], setup_csv=pl_record("53100", ENOSPC))
        self.assert_unc(r)

    def test_setup_lock_table_full_is_uncorroborated(self):
        # fails before (r11: ok, the setup was not scanned)
        r = parsed(["1\n"], setup_out=["ERROR:  53200: out of shared memory\n"],
                   setup_log=fixture("f2-lock.log"))
        self.assert_unc(r, "lock.c")

    def test_a_steps_cap_hit_wins_over_setup_text(self):
        # control on r11 E1 (no setup scan); kills setup-first (setup-caphit.patch's order)
        r = parsed([PSQL_DISK], csvtext=anchor("s0") + c_record("53100", ENOSPC, MD_LOC),
                   setup_out=[PSQL_DISK])
        self.assert_res(r, "work dir cap (bytes or inodes) hit: ENOSPC in step 0")


# ------------------------------------------------------------------ (a) PID 1 facts
def _vfs(used: int, free: int, frsize: int = 4096):
    total = used + free
    return mock.Mock(f_blocks=total, f_bfree=free, f_bavail=free, f_frsize=frsize)


class Pid1Facts(unittest.TestCase):
    CAP = 64 << 20

    def test_meter_keeps_the_high_water_mark(self):
        # fails before (no TmpfsMeter)
        pages = self.CAP // 4096
        seq = [_vfs(10, pages - 10), _vfs(pages - 2, 2), _vfs(10, pages - 10)]
        m = sandbox.TmpfsMeter("/nowhere", self.CAP)
        with mock.patch.object(sandbox.os, "statvfs", side_effect=seq):
            for _ in seq:
                m.sample()
        rep = m.report()
        self.assertEqual((rep["hwm"], rep["min_free"], rep["samples"]),
                         ((pages - 2) * 4096, 2 * 4096, 3))
        self.assertTrue(sandbox.hwm_full(rep, self.CAP))
        fact = sandbox.pid1_disk_fact({"exit": 0, "disk_full": False, "disk_hwm": rep}, self.CAP)
        self.assertIsNotNone(fact)
        self.assertEqual(fact[1]["observed"]["reported_by"], "PID 1 (high-water sample)")
        self.assertEqual(fact[1]["observed"]["tmpfs_hwm"], (pages - 2) * 4096)

    def test_no_fact_without_a_full_sample(self):
        # fails before (no pid1_disk_fact); the end-of-run disk_full stays a fact
        rep = {"hwm": 1 << 20, "min_free": 32 << 20, "samples": 9, "errors": 0}
        self.assertIsNone(sandbox.pid1_disk_fact({"exit": 0, "disk_full": False,
                                                  "disk_hwm": rep}, self.CAP))
        f = sandbox.pid1_disk_fact({"exit": 0, "disk_full": True}, self.CAP)
        self.assertEqual(f[1]["observed"]["reported_by"], "PID 1 (ENOSPC)")
        for bad in ("0", True, -1, None, 1.5):
            rep = {"hwm": 1, "min_free": bad}
            self.assertIsNone(sandbox.pid1_disk_fact({"exit": 0, "disk_hwm": rep}, self.CAP),
                              bad)
        self.assertIsNone(sandbox.pid1_disk_fact("x", self.CAP))

    def test_pid1_samples_every_tick_until_the_target_exits(self):
        # fails before (no _wait_target): a real child, sampled while it runs
        d = tempfile.mkdtemp(prefix="pcg-r12m-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, d, True)
        m = sandbox.TmpfsMeter(d, self.CAP)
        pid = os.fork()
        if pid == 0:
            time.sleep(0.3)
            os._exit(3)
        self.assertEqual(sandbox._wait_target(pid, m, 0.02), 3)
        self.assertGreaterEqual(m.samples, 5)
        self.assertEqual(m.errors, 0)

    def test_run_claim_reports_the_pid1_fact(self):
        # fails before (no pid1_disk_fact): a sandbox result carrying PID 1's high-water fact
        # is resource with sandbox.limit filled, INCONCLUSIVE(resource) for every oracle
        lim = sandbox.Limits(disk_bytes=self.CAP)
        rep = {"hwm": self.CAP - 4096, "min_free": 4096, "samples": 40, "errors": 0}
        note, limit = sandbox.pid1_disk_fact({"exit": 0, "disk_hwm": rep}, self.CAP)

        def fake_run(argv, workdir, **kw):
            res = {"status": "ok", "detail": "", "setup_errors": [],
                   "steps": [{"index": 0, "text": "select 1;", "output": "1\n", "errors": [],
                              "lost_connection": False, "executed": True, "sqlstate": ""}],
                   "variants": {}, "plan_guard": {"ran": False}, "corruption": {"ran": False},
                   "server_version": "19beta2", "log_offsets": [0, 0], "csv_offsets": [0, 0]}
            with open(os.path.join(workdir, "result.json"), "w") as f:
                json.dump(res, f)
            out = f"@@pcg-result {os.path.join(workdir, 'result.json')}\n"
            return sandbox.SandboxResult(0, "resource", out, False, 1.0, "test", notes=[note],
                                         limit=dict(limit, phase="run"),
                                         disk_hwm={"pid1_hwm": rep["hwm"]})

        claim = {"reproducer": {"kind": "sql", "steps": ["select 1;"]},
                 "oracle": {"kind": "error_absent"}}
        inst = run.LocalInstall(bindir="/nonexistent/bin")
        with mock.patch.object(sandbox, "run", fake_run):
            r = run.run_claim(claim, inst, limits=lim)
        self.assertEqual(r.status, "resource", r.detail)
        self.assertIn("at a PID 1 sample", r.detail)
        self.assertEqual(r.sandbox["limit"]["observed"]["reported_by"],
                         "PID 1 (high-water sample)")
        self.assertEqual(r.sandbox["disk_hwm"], {"pid1_hwm": rep["hwm"]})
        self.assertEqual(verify.build_verdict([oracles.evaluate(claim, r)])[0], RES)


if __name__ == "__main__":
    unittest.main()
