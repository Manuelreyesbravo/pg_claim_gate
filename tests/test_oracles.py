# SPDX-License-Identifier: PostgreSQL
"""Oracles: unit tests on real captured log lines + positive/negative end-to-end cases.
Run: python3 -m unittest tests.test_oracles   (PCG_TEST_PGBIN=<bindir>, default ~/pg19/bin)

Every crash/sanitizer line below was captured from a real log on the calibration machine
(never invented). Each entry carries its file and 1-based line number; when the file is still
there the test also checks the line is byte-identical to the file."""
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pg_claim_gate import oracles, run  # noqa: E402
from pg_claim_gate.run import RunResult, StepResult  # noqa: E402

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
from tests import _live  # noqa: E402
HAVE_PG = _live.live_ok(PGBIN)
LIVE_WHY = _live.live_why(PGBIN)
LAB = os.path.expanduser("~/lab-pg")
REPO_PARENT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")

# (file, line, text, which regex must match)
REAL_LINES = [
    # REL_16+ TRAP format (a master build, pg_upgrade TAP test)
    (f"{LAB}/arboles/tap-testonly/src/bin/pg_upgrade/tmp_check/log/"
     "007_multixact_conversion_last_mxid_newnode.log", 28,
     'TRAP: failed Assert("MultiXactIdIsValid(relminmxid)"), File: "vacuum.c", Line: 1306, '
     'PID: 1601598', "crash"),
    # REL_18+ PID phrasing, same crash
    (f"{LAB}/arboles/tap-testonly/src/bin/pg_upgrade/tmp_check/log/"
     "007_multixact_conversion_last_mxid_newnode.log", 51,
     "2026-10-17 02:19:27.866 -03 postmaster[1601584] LOG:  client backend (PID 1601598) was "
     "terminated by signal 6: Aborted", "crash"),
    # REL_14/15 TRAP format (REL_15_STABLE build)
    (f"{REPO_PARENT}/aportes/postgres-multixact-offset-wraparound/fix-datminmxid/v3/logs/"
     "m-REL_15_STABLE-REL_15_STABLE-base.out", 12,
     'TRAP: FailedAssertion("MultiXactIdIsValid(vacrel->relminmxid)", File: "vacuumlazy.c", '
     'Line: 2611, PID: 2839638)', "crash"),
    # up-to-REL_17 PID phrasing (REL_16 recovery TAP log)
    (f"{LAB}/bb/r16/src/src/test/recovery/tmp_check/log/013_crash_restart_primary.log", 54,
     "2026-10-15 16:52:21.419 -03 [839676] LOG:  server process (PID 839766) was terminated "
     "by signal 9: Killed", "crash"),
    # auxiliary process
    (f"{LAB}/arboles/ws-master/src/bin/pg_walsummary/tmp_check/log/"
     "004_promote_past_target_standby.log", 93,
     "2026-10-21 23:11:07.952 -03 postmaster[833903] LOG:  WAL summarizer process (PID 833917) "
     "was terminated by signal 6: Aborted", "crash"),
    # PANIC
    (f"{LAB}/tcs/run/fz-B-1.quota-lost/server.log", 6,
     '2026-10-17 06:54:19.351 -03 [3655112] PANIC:  could not write to file '
     '"pg_wal/xlogtemp.3655112": Disk quota exceeded', "crash"),
    # ASan report + its first frame
    (f"{REPO_PARENT}/aportes/postgres-zstd-toast/v14/runs/hdr_mem-v13a.asan-stacks", 1,
     "==149581==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7b9ea5be0474 at pc "
     "0x000000b185a6 bp 0x7ffd9e39c9e0 sp 0x7ffd9e39c9d8", "sanitizer"),
    (f"{REPO_PARENT}/aportes/postgres-zstd-toast/v14/runs/hdr_mem-v13a.asan-stacks", 2,
     "    #0 0x000000b185a5 in VARDATA_COMPRESSED_GET_COMPRESS_METHOD "
     "/var/tmp/pgzstd/src-v13f/src/include/varatt.h:648", "frames"),
]
# Lines that QUOTE crash text but are not crashes (shapes taken from real logs above:
# the statement/DETAIL/ERROR lines PostgreSQL writes around a reported statement).
QUOTING_LINES = [
    "2026-10-17 02:19:27.495 -03 client backend[1601598] 007_multixact_conversion.pl LOG:  "
    "statement: SELECT 'TRAP: failed Assert(\"x\")', 'a PANIC:  b'",
    "2026-11-05 04:29:46.047 UTC [31] ERROR:  invalid input syntax for type integer: "
    "\"[1] LOG:  server process (PID 2) was terminated by signal 11\"",
    "2026-11-05 04:29:46.047 UTC [31] ERROR:  invalid input syntax for type integer: "
    "\"x.c:1:2: runtime error: signed integer overflow\"",
]


# Real csvlogs (log_error_verbosity=verbose) captured on this machine from a REL_14 install
# (9e77656a91f4, 14.24) and a master install (1cd8669179f4, 20devel) by
# tests/fixtures/capture_csvlog.py: a RAISE LOG quoting a crash line, a self
# pg_terminate_backend, a RAISE ... USING ERRCODE '22012', a real 1/0, then a real SIGSEGV of a
# backend sent by the host (restart_after_crash=off). The pids below are from that capture.
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def _load_csv(name):
    path = os.path.join(FIXTURES, name)
    if hasattr(oracles, "csvlog_records"):
        return oracles.csvlog_records(path)
    # E1 freeze has no parser: a minimal reading of the same file, so the rows' tests reach
    # their assertions there instead of failing on a missing fixture
    import csv
    out = []
    with open(path, newline="") as f:
        for row in csv.reader(f):
            loc = row[21]
            func, _, rest = loc.rpartition(", ")
            out.append({"pid": int(row[3]), "severity": row[11], "sqlstate": row[12],
                        "message": row[13], "location": loc, "func": func,
                        "file": rest.split(":")[0], "backend_type": row[23],
                        "log_time": row[0]})
    return out


REL14_CSV = _load_csv("csvlog-REL_14.csv")
MASTER_CSV = _load_csv("csvlog-master.csv")
REL14_PM_PID, MASTER_PM_PID = 1331499, 1331629
MASTER_RAISE_PID, MASTER_INT4DIV_PID, MASTER_RAISE_22012_PID = 1331642, 1331646, 1331644
# the records of the session that RAISEd the fake crash line and then terminated itself
RAISE_ONLY_CSV = [x for x in MASTER_CSV if x["pid"] == MASTER_RAISE_PID]


def text_line(rec):
    """The line E1's text log ('%m [%p] ') holds for a csvlog record (same fields)."""
    return f"{rec['log_time']} [{rec['pid']}] {rec['severity']}:  {rec['message']}"


def step(i, output="", errors=(), lost=False, executed=True, sqlstate=""):
    return StepResult(i, f"step {i}", output, list(errors), lost, executed, sqlstate)


def err(sqlstate, message="m", severity="ERROR"):
    return {"severity": severity, "sqlstate": sqlstate, "message": message}


class CrashRegexOnRealLines(unittest.TestCase):

    def test_real_lines_match(self):
        for path, lineno, text, kind in REAL_LINES:
            if os.path.exists(path):
                with open(path, "rb") as f:
                    got = f.read().decode("utf-8", "replace").splitlines()[lineno - 1]
                self.assertEqual(got, text, f"{path}:{lineno} changed")
            ev = oracles.scan_log(text)
            self.assertTrue(ev[kind], f"{kind} regex missed {path}:{lineno}: {text}")
            if kind != "crash":
                self.assertEqual(ev["crash"], [], text)

    def test_at_least_one_source_file_is_present(self):
        # if every file is gone the byte-identity check above proved nothing
        self.assertTrue(any(os.path.exists(p) for p, *_ in REAL_LINES))

    def test_frame_function_extracted(self):
        ev = oracles.scan_log(REAL_LINES[-1][2])
        self.assertEqual(ev["frames"], ["VARDATA_COMPRESSED_GET_COMPRESS_METHOD"])

    def test_quoting_lines_do_not_match(self):
        for text in QUOTING_LINES:
            ev = oracles.scan_log(text)
            self.assertEqual((ev["crash"], ev["sanitizer"]), ([], []), text)

    def test_whole_log_slice(self):
        text = "\n".join(t for _, _, t, _ in REAL_LINES) + "\n" + "\n".join(QUOTING_LINES)
        ev = oracles.scan_log(text)
        self.assertEqual(len(ev["crash"]), 6)
        self.assertEqual(len(ev["sanitizer"]), 1)


class PureRules(unittest.TestCase):
    def rr(self, steps, **kw):
        return RunResult("ok", "", steps=steps, **kw)

    def test_status_gate(self):
        c = {"oracle": {"kind": "crash"}}
        for status, reason in [("setup_error", "setup_error"), ("timeout", "timeout"),
                               ("resource", "resource"), ("infra_error", "not_run")]:
            o = oracles.evaluate(c, RunResult(status, "x"))
            self.assertEqual((o.fired, o.reason), (None, reason))

    def test_perf_and_cross_version_not_run_here(self):
        for k in ("perf", "cross_version"):
            o = oracles.evaluate({"oracle": {"kind": k}}, self.rr([step(0)]))
            self.assertEqual((o.fired, o.reason), (None, "not_run"))

    def test_feature_absent_rule(self):
        r = self.rr([step(0, errors=[err("42883", "function f() does not exist")])])
        for kind in ("crash", "output", "error_absent", "corruption", "differential"):
            o = oracles.evaluate({"oracle": {"kind": kind}}, r)
            self.assertEqual((o.fired, o.reason), (None, "feature_absent"), kind)
        o = oracles.evaluate({"oracle": {"kind": "error_present", "sqlstate": "42883"}}, r)
        self.assertTrue(o.fired)
        o = oracles.evaluate({"oracle": {"kind": "error_present", "sqlstate": "22012"}}, r)
        self.assertEqual(o.reason, "feature_absent")

    def test_feature_absent_exempt_when_regress_block_expects_it(self):
        msg = 'relation "nope" does not exist'
        r = self.rr([step(0, "SELECT * FROM nope;\nERROR:  " + msg + "\n",
                          [err("42P01", msg)])])
        blk = {"step": 0, "expected": "SELECT * FROM nope;\nERROR:  " + msg + "\n"}
        c = {"oracle": {"kind": "output", "match": "correct", "compare": "regress",
                        "blocks": [blk]}}
        self.assertFalse(oracles.evaluate(c, r).fired)
        c["oracle"]["blocks"] = [{"step": 0, "expected": "SELECT * FROM nope;\n"}]
        self.assertEqual(oracles.evaluate(c, r).reason, "feature_absent")

    def test_regress_compares_only_judged_blocks(self):
        ok1 = "SELECT 1;\n ?column? \n----------\n        1\n(1 row)\n\n"
        r = self.rr([step(0, "CREATE TABLE t();\n"), step(1, ok1),
                     step(2, "", executed=False)])
        reg = {"kind": "output", "match": "correct", "compare": "regress"}
        # step 0's block disagrees and step 2 never ran: neither is judged, so neither counts
        c = {"oracle": dict(reg, blocks=[
            {"step": 0, "expected": "CREATE TABLE other();\n", "judged": False},
            {"step": 1, "expected": ok1},
            {"step": 2, "expected": "SELECT 2;\n", "judged": False}])}
        o = oracles.evaluate(c, r)
        self.assertEqual(o.fired, False, o.detail)
        c["oracle"]["blocks"][1]["expected"] = ok1.replace("  1\n", "  2\n")
        o = oracles.evaluate(c, r)
        self.assertEqual(o.fired, True, o.detail)
        self.assertIn("[1]", o.detail)
        # "judged": true is the default and means the same as leaving it out
        c["oracle"]["blocks"][0]["judged"] = True
        self.assertIn("[0, 1]", oracles.evaluate(c, r).detail)
        # nothing judged: the oracle compared nothing, NOT RUN (never a pass)
        c = {"oracle": dict(reg, blocks=[{"step": 1, "expected": ok1, "judged": False}])}
        o = oracles.evaluate(c, r)
        self.assertEqual((o.fired, o.reason), (None, "not_run"))
        # a judged block whose step did not run is still NOT RUN
        c = {"oracle": dict(reg, blocks=[{"step": 2, "expected": "SELECT 2;\n"}])}
        self.assertEqual(oracles.evaluate(c, r).reason, "not_run")

    def test_regress_lost_connection_makes_later_judged_blocks_differ(self):
        # pg_regress: after the backend dies psql stops, so every later block of the .out
        # differs from expected and the test fails. Such a judged block is a difference.
        ok1 = "SELECT 1;\n ?column? \n----------\n        1\n(1 row)\n\n"
        crash = ("SELECT boom();\nserver closed the connection unexpectedly\n"
                 "connection to server was lost\n")
        reg = {"kind": "output", "match": "correct", "compare": "regress"}
        r = self.rr([step(0, ok1), step(1, crash, lost=True), step(2, "", executed=False)])
        c = {"oracle": dict(reg, blocks=[{"step": 0, "expected": ok1, "judged": False},
                                         {"step": 2, "expected": "SELECT 2;\n"}])}
        o = oracles.evaluate(c, r)
        self.assertEqual(o.fired, True, o.detail)
        self.assertIn("[2]", o.detail)
        # the lost connection itself in a context block does not count: only judged blocks
        r2 = self.rr([step(0, ok1), step(1, crash, lost=True), step(2, "SELECT 2;\n")])
        self.assertEqual(oracles.evaluate(c, r2).fired, False)
        # match "bug": a block that never ran does not equal the claimed output
        cb = {"oracle": dict(reg, match="bug", blocks=[{"step": 2, "expected": "SELECT 2;\n"}])}
        self.assertEqual(oracles.evaluate(cb, r).fired, False)
        # a judged step that did not run with no lost connection before it stays NOT RUN
        r3 = self.rr([step(0, ok1), step(1, "", executed=False), step(2, "", lost=True)])
        c3 = {"oracle": dict(reg, blocks=[{"step": 1, "expected": "x\n"}])}
        self.assertEqual(oracles.evaluate(c3, r3).reason, "not_run")
        # a timeout is never turned into a difference
        rt = RunResult("timeout", "steps reached 60.0s", steps=[step(0, crash, lost=True),
                                                               step(1, "", executed=False)])
        ct = {"oracle": dict(reg, blocks=[{"step": 1, "expected": "x\n"}])}
        self.assertEqual(oracles.evaluate(ct, rt).reason, "timeout")

    def test_feature_absent_exempt_by_unjudged_block(self):
        msg = 'relation "nope" does not exist'
        out0 = "SELECT * FROM nope;\nERROR:  " + msg + "\n"
        ok1 = "SELECT 1;\n ?column? \n----------\n        1\n(1 row)\n\n"
        r = self.rr([step(0, out0, [err("42P01", msg)]), step(1, ok1)])
        reg = {"kind": "output", "match": "correct", "compare": "regress"}
        judged1 = {"step": 1, "expected": ok1}
        # step 0 is context the test expects to fail: its block is not judged but still
        # tells the feature-absent rule that this error is expected
        c = {"oracle": dict(reg, blocks=[{"step": 0, "expected": out0, "judged": False},
                                         judged1])}
        o = oracles.evaluate(c, r)
        self.assertEqual((o.fired, o.reason), (False, ""), o.detail)
        # without that block (or with one that does not show the error) the error is undecidable
        c = {"oracle": dict(reg, blocks=[judged1])}
        self.assertEqual(oracles.evaluate(c, r).reason, "feature_absent")
        c = {"oracle": dict(reg, blocks=[{"step": 0, "expected": "SELECT * FROM nope;\n",
                                          "judged": False}, judged1])}
        self.assertEqual(oracles.evaluate(c, r).reason, "feature_absent")
        # an unjudged block on ANOTHER step does not exempt step 0's error
        c = {"oracle": dict(reg, blocks=[{"step": 1, "expected": out0 + ok1,
                                          "judged": False}, judged1])}
        self.assertEqual(oracles.evaluate(c, r).reason, "feature_absent")

    def test_crash_needs_corroboration(self):
        line = REAL_LINES[0][2]
        r = self.rr([step(0)], evidence={"crash": [line], "sanitizer": [],
                                         "postmaster_exited_in_steps": False,
                                         "lost_connection": False})
        self.assertFalse(oracles.evaluate({"oracle": {"kind": "crash"}}, r).fired)
        r.evidence["lost_connection"] = True             # P2: never corroborates by itself
        self.assertFalse(oracles.evaluate({"oracle": {"kind": "crash"}}, r).fired)
        r.evidence["postmaster_exited_in_steps"] = True  # exit, but no origin records: undecided
        o = oracles.evaluate({"oracle": {"kind": "crash"}}, r)
        self.assertEqual((o.fired, o.reason), (None, "not_run"), o.detail)
        r.csv_records, r.pm_pid = MASTER_CSV, MASTER_PM_PID
        o = oracles.evaluate({"oracle": {"kind": "crash"}}, r)
        self.assertEqual((o.fired, o.evidence_class), (True, "self_evident"), o.detail)

    def test_signature(self):
        self.assertEqual(oracles.signature(step(0)), "ok")
        self.assertEqual(oracles.signature(step(0, errors=[err("22012")])), "error:22012")
        self.assertEqual(oracles.signature(step(0, lost=True)), "crash")
        self.assertEqual(oracles.signature(step(0, lost=True, errors=[err("57P01", "x",
                                                                           "FATAL")])),
                         "error:57P01")
        self.assertEqual(oracles.signature(step(0, executed=False)), "not_run")
        a = oracles.signature(step(0, "1  \n2\n\n"))
        self.assertEqual(a, oracles.signature(step(0, "1\n2")))
        self.assertRegex(a, r"^output:[0-9a-f]{12}$")
        # LOCATION lines (source file:line) never change a signature
        e1 = step(0, "NOTICE:  00000: n\nLOCATION:  f, a.c:1\nx\n")
        e2 = step(0, "NOTICE:  00000: n\nLOCATION:  f, a.c:99\nx\n")
        self.assertEqual(oracles.signature(e1), oracles.signature(e2))

    def test_output_compare_modes(self):
        r = self.rr([step(0, "b\na  \n")])
        for compare, expected, same in [("exact", "b\na", True), ("exact", "a\nb", False),
                                        ("multiset", "a\nb\n", True), ("multiset", "a", False),
                                        ("regex", r"^a$", True), ("regex", r"^c$", False)]:
            for match in ("bug", "correct"):
                c = {"oracle": {"kind": "output", "match": match, "compare": compare,
                                "expected": expected}}
                want = same if match == "bug" else not same
                self.assertEqual(oracles.evaluate(c, r).fired, want, (compare, expected, match))

    def test_cross_version(self):
        def runs(*steps):
            return [RunResult("ok", "", steps=[s]) for s in steps]
        rej, ok = step(0, errors=[err("22P02")]), step(0)
        per = {"REL_18_STABLE": runs(rej, rej, rej), "REL_19_STABLE": runs(ok, ok, ok)}
        c = {"oracle": {"kind": "cross_version", "expect_by_branch": {
            "REL_18_STABLE": "error:22P02", "REL_19_STABLE": "ok"}}}
        out = oracles.cross_version(c, per)
        self.assertEqual((out["fired"], out["evidence_class"]), (True, "regression"))
        c["oracle"]["expect_by_branch"]["REL_19_STABLE"] = "error:22P02"
        self.assertFalse(oracles.cross_version(c, per)["fired"])
        per["REL_19_STABLE"] = runs(ok, rej, ok)                      # flaky: undecidable
        self.assertIsNone(oracles.cross_version(c, per)["fired"])
        per["REL_19_STABLE"] = runs(ok, ok, ok)
        c2 = {"oracle": {"kind": "cross_version", "differs_from": "REL_18_STABLE",
                         "signature": "ok"}}
        self.assertTrue(oracles.cross_version(c2, per)["fired"])
        per["REL_19_STABLE"] = runs(rej, rej, rej)
        self.assertFalse(oracles.cross_version(c2, per)["fired"])
        per["REL_19_STABLE"] = [RunResult("setup_error", "x")]
        self.assertIsNone(oracles.cross_version(c2, per)["fired"])


def claim(steps, oracle, setup=(), **rep):
    return {"reproducer": {"kind": "sql", "setup": list(setup), "steps": list(steps), **rep},
            "oracle": oracle}


def ev(c, **kw):
    r = run.run_claim(c, run.LocalInstall(PGBIN), **kw)
    return oracles.evaluate(c, r), r


@unittest.skipUnless(HAVE_PG, LIVE_WHY)
class EndToEnd(unittest.TestCase):

    # -- crash
    def test_crash_positive_backend_killed_by_sigsegv(self):
        # NOT a PostgreSQL bug: the HOST sends SIGSEGV to the backend while it sleeps (a step
        # can no longer do it: no program may run inside). To the server this is a real crash,
        # so it proves the whole path: real server log line -> steps window -> corroboration
        # (connection lost, postmaster exited).
        import signal, threading, time
        tag = f"pcgsegv{os.getpid()}"

        # Round 16d (hardening-e1.md 21.7): only the step's own backend is the target: the
        # steps role's session that stays in SELECT for 1 s (pg_sleep(20)). The harness's own
        # short SELECT sessions (the system catalog digest, the window-end sentinels) were hit
        # once on the plain stand-in (hard/r16d/logs/live-sim-16d.log), which ended the run in
        # its setup.
        from pg_claim_gate import runner_inner
        seen: dict = {}

        def killer():
            t0 = time.monotonic()
            pre = f"postgres: {tag}: {runner_inner.REPORT_ROLE} ".encode()
            while time.monotonic() - t0 < 30:
                now = time.monotonic()
                for pid in os.listdir("/proc"):
                    if not pid.isdigit():
                        continue
                    try:
                        with open(f"/proc/{pid}/cmdline", "rb") as f:
                            cmd = f.read().replace(b"\0", b" ")
                    except OSError:
                        continue
                    if not (cmd.startswith(pre) and b"SELECT" in cmd):
                        seen.pop(pid, None)
                        continue
                    if now - seen.setdefault(pid, now) >= 1.0:
                        os.kill(int(pid), signal.SIGSEGV)
                        return
                time.sleep(0.05)

        th = threading.Thread(target=killer)
        th.start()
        o, r = ev(claim(["select 1;", "select pg_sleep(20);", "select 2;"], {"kind": "crash"},
                        settings={"cluster_name": tag}))
        th.join()
        if getattr(r, "csv_records", None) is None and "csv_records" not in r.evidence:
            self.skipTest("NOT RUN: the runner does not deliver csvlog records yet (P2 wiring)")
        self.assertEqual((o.fired, o.evidence_class), (True, "self_evident"), o.detail)
        self.assertIn("was terminated by signal 11", o.detail)
        self.assertIn("LogChildExit", o.detail)
        self.assertTrue(r.steps[1].lost_connection)
        self.assertFalse(r.steps[2].executed)
        self.assertEqual(r.postmaster_exit_phase, "steps")

    def test_crash_negative_terminate_backend_is_fatal_not_crash(self):
        o, r = ev(claim(["select pg_terminate_backend(pg_backend_pid());"], {"kind": "crash"}))
        self.assertFalse(o.fired, o.detail)
        self.assertEqual(r.steps[0].errors[0]["sqlstate"], "57P01")
        self.assertEqual(oracles.signature(r.steps[0]), "error:57P01")

    def test_crash_negative_statement_quoting_crash_text(self):
        o, _ = ev(claim(["select E'TRAP: failed Assert(\"x\")\\n' || "
                         "'[1] LOG:  server process (PID 2) was terminated by signal 11'::int;"],
                        {"kind": "crash"}))
        self.assertFalse(o.fired, o.detail)

    def test_crash_in_setup_is_setup_error_not_reproduction(self):
        o, r = ev(claim(["select 1;"], {"kind": "crash"},
                        setup=["copy (select 1) to program 'kill -SEGV $PPID';"]))
        self.assertEqual((o.fired, o.reason), (None, "setup_error"), r.detail)

    # -- error_present / error_absent
    def test_error_present(self):
        o, _ = ev(claim(["select 1;", "select 1/0;"],
                        {"kind": "error_present", "sqlstate": "22012",
                         "message_regex": "division"}))
        self.assertEqual((o.fired, o.evidence_class), (True, "symptom"))
        o, _ = ev(claim(["select 1/1;"], {"kind": "error_present", "sqlstate": "22012"}))
        self.assertFalse(o.fired)
        o, _ = ev(claim(["select 1/0;"], {"kind": "error_present", "sqlstate": "22012",
                                          "message_regex": "^overflow"}))
        self.assertFalse(o.fired)

    def test_error_absent(self):
        o, _ = ev(claim(["select '1'::int;"], {"kind": "error_absent", "sqlstate": "22P02"}))
        self.assertTrue(o.fired)
        o, _ = ev(claim(["select 'x'::int;"], {"kind": "error_absent", "sqlstate": "22P02"}))
        self.assertFalse(o.fired)

    def test_feature_absent_end_to_end(self):
        o, _ = ev(claim(["select no_such_function_pcg();"], {"kind": "error_absent"}))
        self.assertEqual((o.fired, o.reason), (None, "feature_absent"))
        o, _ = ev(claim(["select no_such_function_pcg();"],
                        {"kind": "error_present", "sqlstate": "42883"}))
        self.assertTrue(o.fired)

    # -- output
    def test_output(self):
        steps = ["select g from generate_series(3, 1, -1) g;"]
        o, _ = ev(claim(steps, {"kind": "output", "match": "bug", "expected": "3\n2\n1\n"}))
        self.assertTrue(o.fired)
        o, _ = ev(claim(steps, {"kind": "output", "match": "correct", "expected": "3\n2\n1\n"}))
        self.assertFalse(o.fired)
        o, _ = ev(claim(steps, {"kind": "output", "match": "correct", "compare": "multiset",
                                "expected": "1\n2\n3\n"}))
        self.assertFalse(o.fired)
        o, _ = ev(claim(steps, {"kind": "output", "match": "correct", "compare": "exact",
                                "expected": "1\n2\n3\n"}))
        self.assertTrue(o.fired)

    def test_output_regress_blocks(self):
        exp = "SELECT 1 AS x;\n x \n---\n 1\n(1 row)\n\n"
        c = claim(["SELECT 1 AS x;"], {"kind": "output", "match": "correct",
                                       "compare": "regress",
                                       "blocks": [{"step": 0, "expected": exp}]}, mode="regress")
        # regress mode needs --trusted-regress; assertIs, not assertFalse: a refusal gives
        # fired None, which assertFalse would let pass for the wrong reason
        o, _ = ev(c)
        self.assertIsNone(o.fired, o.detail)
        # round 16c (hardening-e1.md 21.3): this claim has no provenance, so --trusted-regress
        # alone holds it at the trust boundary; the compare itself runs under a calibration
        # runner's recorded --calib-unsourced-ok
        o, _ = ev(c, trusted_regress=True)
        self.assertEqual((o.fired, o.reason), (None, oracles.SUPERUSER_UNTRUSTED), o.detail)
        o, _ = ev(c, trusted_regress=True, calib_unsourced_ok=True)
        self.assertIs(o.fired, False, o.detail)
        c["oracle"]["blocks"][0]["expected"] = exp.replace(" 1\n(1", " 2\n(1")
        o, _ = ev(c, trusted_regress=True, calib_unsourced_ok=True)
        self.assertIs(o.fired, True, o.detail)

    # -- differential, q1/q2
    def test_differential_queries(self):
        base = ["select g from generate_series(1, 3) g;",
                "select g from generate_series(3, 1, -1) g;",
                "select g from generate_series(1, 4) g;", "select 1/0;"]
        o, r = ev(claim(base, {"kind": "differential", "q1": 0, "q2": 2}))
        # P5: reporter q1 vs q2 is a symptom, equivalence is not checked
        self.assertEqual((o.fired, o.evidence_class), (True, "symptom"), o.detail)
        self.assertFalse(r.plan_guard["ran"])
        o, _ = ev(claim(base, {"kind": "differential", "q1": 0, "q2": 1}))
        self.assertFalse(o.fired, o.detail)                    # same multiset, other order
        o, r = ev(claim(base, {"kind": "differential", "q1": 0, "q2": 3}))
        self.assertFalse(o.fired)                              # an error is not a wrong answer
        self.assertEqual(r.variants["q2"]["error"], "ERR:22012")

    # -- differential under GUCs, with the plan guard
    SETUP = ["create table d(x int); insert into d select g from generate_series(1000, 1, -1) g;"
             " create index on d(x); analyze d;"]

    def test_differential_settings_plan_changed_and_results_differ(self):
        # Mechanics test, not a bug: LIMIT without ORDER BY returns the first row of whichever
        # scan the planner picks (seq scan: 1000, index scan: 1).
        c = claim(["select x from d where x > 0 limit 1;"],
                  {"kind": "differential", "step": 0,
                   "settings_a": {"enable_indexscan": "off", "enable_bitmapscan": "off"},
                   "settings_b": {"enable_seqscan": "off", "enable_bitmapscan": "off"}},
                  setup=self.SETUP)
        o, r = ev(c)
        self.assertTrue(r.plan_guard["ran"] and r.plan_guard["changed"], r.plan_guard)
        self.assertIn("Seq Scan", r.plan_guard["plan_a"])
        self.assertIn("Index", r.plan_guard["plan_b"])
        self.assertTrue(o.fired, o.detail)
        # LIMIT without ORDER BY: both plans are correct, so the difference is not self-evident
        self.assertEqual(o.evidence_class, "symptom", o.detail)

    def test_differential_settings_same_results(self):
        c = claim(["select count(*) from d where x > 10;"],
                  {"kind": "differential", "step": 0,
                   "settings_a": {"enable_indexscan": "off", "enable_bitmapscan": "off"},
                   "settings_b": {"enable_seqscan": "off", "enable_bitmapscan": "off"}},
                  setup=self.SETUP)
        o, r = ev(c)
        self.assertTrue(r.plan_guard["changed"], r.plan_guard)
        self.assertFalse(o.fired, o.detail)

    def test_differential_settings_plan_unchanged_is_not_run(self):
        # near-correct noise: the settings change the RESULT but not the plan (output
        # formatting, not the planner). Never counted as a wrong answer, never as a pass.
        c = claim(["select 0.1::float8 + 0.2::float8 as v;"],
                  {"kind": "differential", "step": 0,
                   "settings_a": {"extra_float_digits": "0"},
                   "settings_b": {"extra_float_digits": "3"}})
        o, r = ev(c)
        self.assertNotEqual(r.variants["a"]["value"], r.variants["b"]["value"])
        self.assertEqual(r.plan_guard["changed"], False)
        self.assertEqual((o.fired, o.reason), (None, "not_run"), o.detail)

    # -- corruption
    def test_corruption_negative_clean_cluster(self):
        o, r = ev(claim(["create table c(x int primary key, y text);",
                         "insert into c select g, 'v' from generate_series(1, 500) g;",
                         "vacuum (freeze) c;"], {"kind": "corruption"}))
        self.assertEqual(o.fired, False, (o.detail, r.corruption))
        # X01 (round 3): the harness lists relations by oid only and names checks by oid
        for fn in ("verify_heapam", "bt_index_check", "pg_check_visible"):
            self.assertTrue(any(re.fullmatch(fn + r":\d+", x) for x in r.corruption["checked"]),
                            (fn, r.corruption["checked"]))

    def test_corruption_positive_overwritten_page(self):
        # One byte of the heap file is overwritten behind the buffer manager's back
        # (data checksums are on by default in initdb since 18): amcheck must report it.
        steps = ["create table c(x int primary key, y text);",
                 "insert into c select g, repeat('v', 50) from generate_series(1, 200) g;",
                 "checkpoint;",
                 "select pg_buffercache_evict_relation('c'::regclass) is not null;",
                 "select lo_from_bytea(424242, overlay(pg_read_binary_file("
                 "pg_relation_filepath('c')) placing '\\xff'::bytea from 8001 for 1));",
                 "select lo_export(424242, current_setting('data_directory') || '/' || "
                 "pg_relation_filepath('c'));"]
        # Writing a data file needs a superuser, and a superuser could have made the
        # corruption itself: detected, but downgraded to a symptom.
        o, r = ev(claim(steps, {"kind": "corruption"}, extensions=["pg_buffercache"],
                        superuser=True))
        # round 16b (hardening-e1.md 20.1): detected (the oracle's answer is in the detail),
        # and held at the trust boundary: never a decided verdict
        self.assertTrue(r.corruption.get("findings"), (r.corruption,
                                                        [s.output for s in r.steps]))
        self.assertEqual((o.fired, o.reason), (None, oracles.SUPERUSER_UNTRUSTED), o.detail)
        self.assertIn("fired=True", o.detail)
        self.assertEqual(o.evidence_class, "symptom")
        self.assertIn("superuser", o.detail)

    def test_corruption_unprivileged_cannot_write_data_files(self):
        steps = ["create table c(x int primary key);",
                 "select lo_export(lo_from_bytea(0, 'x'), current_setting('data_directory') "
                 "|| '/' || pg_relation_filepath('c'));"]
        o, r = ev(claim(steps, {"kind": "corruption"}))
        self.assertEqual(o.fired, False, (o.detail, [s.output for s in r.steps]))
        self.assertTrue(r.steps[1].errors)


class ReviewFindings(unittest.TestCase):
    """Pure-rule regressions for the review of 2026-11-05."""

    def rr(self, steps, **kw):
        return RunResult("ok", "", steps=steps, **kw)

    def test_carriage_return_does_not_start_a_log_line(self):
        # Shape of the real line a RAISE WARNING E'boom\r...' wrote (see the end-to-end test).
        line = ("2026-11-05 04:49:57.120 UTC [27] WARNING:  boom\rsrc/backend/x.c:12:3: runtime "
                "error: signed integer overflow")
        self.assertEqual(oracles.scan_log(line + "\n")["sanitizer"], [])
        self.assertEqual(oracles.scan_log("x\rTRAP: failed Assert(\"y\"), File: \"z\"\n")["crash"],
                         [])

    def test_sanitizer_lines_count_only_on_a_sanitizer_build(self):
        asan = REAL_LINES[6][2]
        e = {"crash": [], "sanitizer": [asan], "postmaster_exited_in_steps": True,
             "lost_connection": True}
        r = self.rr([step(0)], evidence=dict(e, sanitizer_build=False))
        self.assertFalse(oracles.evaluate({"oracle": {"kind": "crash"}}, r).fired)
        # P2: on a sanitizer build the report line is an excerpt; the decision is the
        # postmaster's child-exit record (ASan aborts the backend)
        r = self.rr([step(0)], evidence=dict(e, sanitizer_build=True))
        r.csv_records, r.pm_pid = MASTER_CSV, MASTER_PM_PID
        o = oracles.evaluate({"oracle": {"kind": "crash"}}, r)
        self.assertTrue(o.fired)
        self.assertIn("AddressSanitizer", o.detail)
        r.csv_records = RAISE_ONLY_CSV                    # a sanitizer line without an exit
        self.assertFalse(oracles.evaluate({"oracle": {"kind": "crash"}}, r).fired)

    def test_error_absent_with_another_error_is_undecided(self):
        r = self.rr([step(0, errors=[err("22012", "division by zero")])])
        o = oracles.evaluate({"oracle": {"kind": "error_absent", "sqlstate": "23505"}}, r)
        self.assertEqual((o.fired, o.reason), (None, "not_run"))
        o = oracles.evaluate({"oracle": {"kind": "error_absent"}}, r)
        self.assertFalse(o.fired)                  # "no error at all" is contradicted

    def test_syntax_and_column_errors_are_feature_absent(self):
        for st in ("42601", "42703"):
            r = self.rr([step(0, errors=[err(st, "x")])])
            for orc in ({"kind": "error_absent", "sqlstate": "23505"},
                        {"kind": "output", "match": "correct", "expected": "1"},
                        {"kind": "error_present", "sqlstate": "23505"}):
                o = oracles.evaluate({"oracle": orc}, r)
                self.assertEqual((o.fired, o.reason), (None, "feature_absent"), (st, orc))
            o = oracles.evaluate({"oracle": {"kind": "error_present", "sqlstate": st}}, r)
            self.assertTrue(o.fired)

    def test_output_with_an_unexpected_error_or_lost_connection(self):
        c = {"oracle": {"kind": "output", "match": "correct", "expected": "1"}}
        o = oracles.evaluate(c, self.rr([step(0, "ERROR:  22012: division by zero\n",
                                              [err("22012", "division by zero")])]))
        self.assertEqual((o.fired, o.reason), (None, "not_run"))
        o = oracles.evaluate(c, self.rr([step(0, "", lost=True)]))
        self.assertEqual((o.fired, o.reason), (None, "not_run"))
        c["oracle"]["expected"] = "ERROR:  22012: division by zero"
        o = oracles.evaluate(c, self.rr([step(0, "ERROR:  22012: division by zero\n",
                                              [err("22012", "division by zero")])]))
        self.assertFalse(o.fired)                  # the expected text shows that error

    def test_cross_version_feature_absent_branch_and_claimed_branches(self):
        def runs(s):
            return [RunResult("ok", "", steps=[s])] * 3
        out1 = step(0, "1\n")
        absent = step(0, errors=[err("42883", "function f() does not exist")])
        per = {"REL_18_STABLE": runs(out1), "master": runs(out1), "REL_14_STABLE": runs(absent)}
        c = {"oracle": {"kind": "cross_version", "differs_from": "REL_18_STABLE",
                        "expected": "2"}}
        out = oracles.cross_version(c, per)
        self.assertEqual(out["signatures"]["REL_14_STABLE"], "inconclusive:feature_absent")
        self.assertFalse(out["fired"])
        c["claimed"] = {"affected_branches": ["REL_14_STABLE"]}
        self.assertIsNone(oracles.cross_version(c, per)["fired"])
        per["REL_14_STABLE"] = runs(step(0, "2\n"))
        c["claimed"] = {"affected_branches": ["REL_14_STABLE", "master"]}
        self.assertFalse(oracles.cross_version(c, per)["fired"])   # master does not differ
        c["claimed"] = {"affected_branches": ["REL_14_STABLE"]}
        self.assertTrue(oracles.cross_version(c, per)["fired"])

    def test_corruption_with_checks_not_run_is_undecided(self):
        r = self.rr([step(0)], corruption={
            "ran": True, "findings": [], "checked": ["verify_heapam:t"],
            "not_run": [{"check": "bt_index_check", "relation": "t_pkey", "reason": "57014"}]})
        o = oracles.evaluate({"oracle": {"kind": "corruption"}}, r)
        self.assertEqual((o.fired, o.reason), (None, "not_run"))
        self.assertIn("bt_index_check:t_pkey", o.detail)

    def test_kill_signal_regex(self):
        self.assertTrue(oracles.KILL_SIGNAL_RE.search(REAL_LINES[3][2]))     # signal 9
        self.assertFalse(oracles.KILL_SIGNAL_RE.search(REAL_LINES[1][2]))    # signal 6
        self.assertFalse(oracles.KILL_SIGNAL_RE.search("terminated by signal 91: x"))


def _set(r, **facts):
    """Attach runner-interface facts (pm_pid, csv_records, ...) to a RunResult. Set as
    attributes so the same test also runs against the E1 freeze, whose RunResult lacks them."""
    for k, v in facts.items():
        setattr(r, k, v)
    return r


SAFE_DIFF = {"kind": "differential", "step": 0,
             "settings_a": {"enable_indexscan": "off", "enable_bitmapscan": "off"},
             "settings_b": {"enable_seqscan": "off", "enable_bitmapscan": "off"}}


with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures",
                       "reporter_objects.json")) as _f:
    REPORTER_OBJECTS = json.load(_f)       # captured from real runs (see its _source)


def diff_run(a="3:aa", b="3:bb", objects="clean", **variant_b):
    r = RunResult("ok", "", steps=[step(0)],
                  variants={"a": {"ran": True, "value": a},
                            "b": dict({"ran": True, "value": b}, **variant_b)},
                  plan_guard={"ran": True, "changed": True, "plan_a": "Seq Scan",
                              "plan_b": "Index Scan"})
    r.reporter_objects = None if objects is None else dict(REPORTER_OBJECTS[objects])
    return r


class HardeningE1(unittest.TestCase):
    """Rows R03 R04 R06 R11 R27 R33 of hardening-e1.md (oracles package). Each named test
    fails against the E1 freeze (~/lab-pg/report-gate/e1-freeze) and passes now."""

    def rr(self, steps, **kw):
        return RunResult("ok", "", steps=steps, **kw)

    # ---- shared csvlog parser, on real captures
    def test_csvlog_records_real_captures(self):
        for recs, pm, ver in ((REL14_CSV, REL14_PM_PID, "14.24"),
                              (MASTER_CSV, MASTER_PM_PID, "20devel")):
            self.assertEqual(len(recs), 13)
            self.assertTrue(any(ver in x["message"] for x in recs))
            exits = [x for x in recs if x["func"] == "LogChildExit"]
            self.assertEqual(len(exits), 1)
            self.assertEqual((exits[0]["pid"], exits[0]["file"], exits[0]["backend_type"]),
                             (pm, "postmaster.c", "postmaster"))
            self.assertIn("was terminated by signal 11", exits[0]["message"])
            raise_log = [x for x in recs if x["severity"] == "LOG"
                         and x["message"].startswith("client backend (PID 1)")]
            self.assertEqual([(x["func"], x["file"]) for x in raise_log],
                             [("exec_stmt_raise", "pl_exec.c")])
            self.assertTrue(oracles.reporter_made(raise_log[0]))
            self.assertFalse(oracles.reporter_made(exits[0]))
        # round 16 (NEW-R15-C1, P4): a torn last record no longer ends the parse quietly; the
        # window is unreadable (the run INCONCLUSIVE(log unreadable)), with the 12 records
        # before the tear still reported by csvlog_scan
        with open(os.path.join(FIXTURES, "csvlog-master.csv")) as f:
            whole = f.read()
        with self.assertRaises(oracles.CsvlogUnreadable):
            oracles.csvlog_parse(whole[:-40])
        self.assertEqual(len(oracles.csvlog_scan(whole[:-40])[0]), 12)

    # ---- R03 (P2)
    def test_raise_log_selfkill_not_crash(self):
        fake = next(x for x in RAISE_ONLY_CSV if x["severity"] == "LOG")
        line = text_line(fake)
        self.assertTrue(oracles.scan_log(line)["crash"], line)   # the text alone looks real
        r = self.rr([step(0), step(1, lost=True)],
                    evidence={"crash": [line], "sanitizer": [], "lost_connection": True,
                              "postmaster_exited_in_steps": False})
        _set(r, postmaster_exited_in_steps=False, csv_records=RAISE_ONLY_CSV,
             pm_pid=MASTER_PM_PID)
        o = oracles.evaluate({"oracle": {"kind": "crash"}}, r)
        self.assertIs(o.fired, False, o.detail)
        # even if something else ended the postmaster, a PL-origin line is no origin record
        r.evidence["postmaster_exited_in_steps"] = True
        _set(r, postmaster_exited_in_steps=True)
        o = oracles.evaluate({"oracle": {"kind": "crash"}}, r)
        self.assertIs(o.fired, False, o.detail)

    def test_crash_origin_rules_on_real_records(self):
        c = {"oracle": {"kind": "crash"}}
        for recs, pm in ((REL14_CSV, REL14_PM_PID), (MASTER_CSV, MASTER_PM_PID)):
            ev_ = {"crash": [], "sanitizer": [], "postmaster_exited_in_steps": True}
            r = _set(self.rr([step(0)], evidence=dict(ev_)), csv_records=recs, pm_pid=pm)
            o = oracles.evaluate(c, r)
            self.assertEqual((o.fired, o.evidence_class), (True, "self_evident"), o.detail)
            self.assertIn("LogChildExit, postmaster.c:", o.detail)
            # pm_pid unknown: the child-exit record is recognised by its backend_type
            o = oracles.evaluate(c, _set(r, pm_pid=None))
            self.assertTrue(o.fired, o.detail)
            # a pm_pid that is not the record's pid: no origin
            o = oracles.evaluate(c, _set(r, pm_pid=pm + 1))
            self.assertIs(o.fired, False, o.detail)
            # no postmaster exit seen by the runner: never a crash, whatever the log says
            r2 = _set(self.rr([step(0)], evidence=dict(ev_, postmaster_exited_in_steps=False)),
                      csv_records=recs, pm_pid=pm, postmaster_exited_in_steps=False)
            self.assertIs(oracles.evaluate(c, r2).fired, False)
        # a kill signal (OOM killer, RLIMIT) on the child-exit record: resource, not crash.
        # Message text from REAL_LINES[3]; the record shape is the real master record.
        kill = dict(next(x for x in MASTER_CSV if x["func"] == "LogChildExit"),
                    message="server process (PID 839766) was terminated by signal 9: Killed")
        r = _set(self.rr([step(0)], evidence={"postmaster_exited_in_steps": True}),
                 csv_records=[kill], pm_pid=MASTER_PM_PID)
        self.assertEqual(oracles.evaluate(c, r).reason, "resource")
        # X10: a PANIC with a real C origin caused by the disk cap is resource, not a bug.
        # Message from REAL_LINES[5]; location = the ereport in XLogFileInitInternal
        # (src/backend/access/transam/xlog.c:3355 on master fc189eb7).
        panic = dict(MASTER_CSV[-1], severity="PANIC", sqlstate="53100",
                     message='could not write to file "pg_wal/xlogtemp.3655112": Disk quota '
                             'exceeded', location="XLogFileInitInternal, xlog.c:3355",
                     func="XLogFileInitInternal", file="xlog.c", pid=MASTER_RAISE_PID)
        r = _set(self.rr([step(0)], evidence={"postmaster_exited_in_steps": True}),
                 csv_records=[panic], pm_pid=MASTER_PM_PID)
        self.assertEqual(oracles.evaluate(c, r).reason, "resource")

    def test_lost_connection_signature_is_not_crash(self):
        # cross_version / bisect signatures: a lost connection without an origin record is
        # "lost_connection", not "crash"
        r = RunResult("ok", "", steps=[step(0, lost=True)],
                      evidence={"postmaster_exited_in_steps": False, "lost_connection": True})
        c = {"oracle": {"kind": "cross_version", "differs_from": "master"}}
        out = oracles.cross_version(c, {"master": [r], "REL_18_STABLE": [r]})
        self.assertEqual(out["signatures"]["master"], "lost_connection")

    def test_raise_errcode_is_not_a_server_error(self):
        # P2: the same SQLSTATE from RAISE (pl_exec.c) and from int4div (int.c), real records
        rec = {x["pid"]: x for x in MASTER_CSV if x["sqlstate"] == "22012"}
        fake, real = rec[MASTER_RAISE_22012_PID], rec[MASTER_INT4DIV_PID]
        e_fake = err("22012", fake["message"])
        e_fake.update(location=fake["location"], pid=fake["pid"])
        e_real = err("22012", real["message"])
        e_real.update(location=real["location"], pid=real["pid"])
        c = {"oracle": {"kind": "error_present", "sqlstate": "22012"}}
        self.assertIs(oracles.evaluate(c, self.rr([step(0, errors=[e_fake])])).fired, False)
        self.assertIs(oracles.evaluate(c, self.rr([step(0, errors=[e_real])])).fired, True)
        # an error logged by a backend that is not one of the reporter's sessions
        r = _set(self.rr([step(0, errors=[e_real])]), report_backend_pids=[MASTER_RAISE_PID])
        self.assertIs(oracles.evaluate(c, r).fired, False)
        # error_absent: a RAISEd 22012 is not "the server raised 22012"
        ca = {"oracle": {"kind": "error_absent", "sqlstate": "22012"}}
        o = oracles.evaluate(ca, self.rr([step(0, errors=[e_fake])]))
        self.assertEqual((o.fired, o.reason), (None, "not_run"), o.detail)

    # ---- R04 (P5)
    def test_missing_guc_feature_absent(self):
        c = {"oracle": dict(SAFE_DIFF, settings_b={"enable_group_by_reordering": "off"})}
        r = diff_run(b=None, error="ERR:25P02", guc_absent=True)
        r.plan_guard = {"ran": False, "reason": "explain failed"}
        o = oracles.evaluate(c, r)
        self.assertEqual((o.fired, o.reason), (None, "feature_absent"), o.detail)
        # the same from the runner's pg_settings probe alone
        r = _set(diff_run(), settings_absent=["enable_group_by_reordering"])
        o = oracles.evaluate(c, r)
        self.assertEqual((o.fired, o.reason), (None, "feature_absent"), o.detail)
        # a probe naming a GUC the claim does not toggle changes nothing
        r = _set(diff_run(), settings_absent=["enable_eager_aggregate"])
        self.assertIs(oracles.evaluate(c, r).fired, True)

    # ---- R06 (P7)
    def test_differs_from_normalized_flagged(self):
        def runs(s):
            return [RunResult("ok", "", steps=[s])] * 3
        per = {"REL_18_STABLE": runs(step(0, errors=[err("22P02")])), "master": runs(step(0))}
        # round 3 (R06): differs_from needs the claim's declared signature
        c = {"oracle": {"kind": "cross_version", "differs_from": "HEAD", "sqlstate": "22P02"},
             "claimed": {"affected_branches": ["18"]}}
        out = oracles.cross_version(c, per)
        self.assertIs(out["fired"], True, out)
        self.assertEqual(out.get("match_rule"), "declared_signature")
        self.assertEqual(out.get("calibration"), "uncalibrated")
        c2 = {"oracle": {"kind": "cross_version",
                         "expect_by_branch": {"PG18": "error:22P02", "master": "ok"}}}
        out = oracles.cross_version(c2, per)
        self.assertEqual((out["fired"], out["match_rule"]), (True, "expect_by_branch"))

    # ---- R11 (P3)
    def test_superuser_downgrades_all(self):
        crash_ev = {"crash": [REAL_LINES[1][2]], "sanitizer": [],
                    "postmaster_exited_in_steps": True, "lost_connection": True}
        cases = [
            ({"oracle": {"kind": "crash"}},
             lambda: _set(self.rr([step(0)], evidence=dict(crash_ev)),
                          csv_records=MASTER_CSV, pm_pid=MASTER_PM_PID)),
            ({"oracle": SAFE_DIFF, "reproducer": {"steps": ["select x from d where x > 0;"]}},
             diff_run),
            ({"oracle": {"kind": "corruption"}},
             lambda: self.rr([step(0)], corruption={"ran": True, "findings": ["blk 0: x"],
                                                    "checked": ["verify_heapam:t"]})),
        ]
        for c, make in cases:
            kind = c["oracle"]["kind"]
            o = oracles.evaluate(c, make())
            self.assertEqual((o.fired, o.evidence_class), (True, "self_evident"), (kind, o))
            # round 16b (hardening-e1.md 20.1): the trust boundary; the class stays symptom
            # (P3) and the outcome is undecided, the oracle's own answer kept in the detail
            o = oracles.evaluate(c, _set(make(), superuser=True))
            self.assertEqual((o.fired, o.evidence_class, o.reason),
                             (None, "symptom", oracles.SUPERUSER_UNTRUSTED), (kind, o))
            self.assertIn("fired=True", o.detail)
            r = make()
            r.mode = "regress"                                    # regress = superuser
            o = oracles.evaluate(c, r)
            self.assertEqual((o.fired, o.evidence_class), (None, "symptom"), kind)
            # round 16c (hardening-e1.md 21.3): --trusted-regress alone no longer trusts a run
            # whose claim lacks full provenance; a calibration runner's recorded flag does
            o = oracles.evaluate(c, _set(make(), superuser=True, trusted_regress=True))
            self.assertEqual((o.fired, o.reason), (None, oracles.SUPERUSER_UNTRUSTED), kind)
            o = oracles.evaluate(c, _set(make(), superuser=True, trusted_regress=True,
                                         calib_unsourced_ok=True))
            self.assertEqual((o.fired, o.evidence_class), (True, "self_evident"), (kind, o))
        # X15: cross_version over superuser runs
        su = [_set(RunResult("ok", "", steps=[step(0)]), superuser=True)] * 3
        ok = [RunResult("ok", "", steps=[step(0, errors=[err("22P02")])])] * 3
        out = oracles.cross_version({"oracle": {"kind": "cross_version",
                                                "differs_from": "master",
                                                "sqlstate": "22P02"}},
                                    {"master": su, "REL_18_STABLE": ok})
        # round 16b: the trust boundary holds a cross_version claim too
        self.assertEqual((out["fired"], out["evidence_class"], out["reason"]),
                         (None, "symptom", oracles.SUPERUSER_UNTRUSTED))

    # ---- R27 (P5)
    def test_q1q2_is_symptom(self):
        r = RunResult("ok", "", steps=[step(0), step(1)],
                      variants={"q1": {"ran": True, "value": "1:x"},
                                "q2": {"ran": True, "value": "1:y"}},
                      plan_guard={"ran": False, "reason": "q1/q2"})
        c = {"oracle": {"kind": "differential", "q1": 0, "q2": 1},
             "reproducer": {"steps": ["SELECT 1;", "SELECT 2;"]}}
        o = oracles.evaluate(c, r)
        self.assertEqual((o.fired, o.evidence_class), (True, "symptom"), o.detail)
        self.assertIn("equivalence not checked", o.detail)
        # a toggle outside the allowlist
        cw = {"oracle": dict(SAFE_DIFF, settings_a={"work_mem": "64kB"},
                             settings_b={"work_mem": "1GB"}),
              "reproducer": {"steps": ["select g from t group by g;"]}}
        o = oracles.evaluate(cw, diff_run())
        self.assertEqual((o.fired, o.evidence_class), (True, "symptom"), o.detail)
        self.assertIn("work_mem", o.detail)

    def test_settings_differential_hidden_unspecified(self):
        # The hostile review's self_evident forgeries on a healthy build, each with only
        # enable_* toggles and a changed plan: a LIMIT inside a reporter view, row_number()
        # OVER (), a float sum cast to text, a function created as create/**/function. The
        # runner's catalog count (reporter_objects, real captures) and the text rules make all
        # of them symptom; without the count the class is symptom too (fail closed).
        q = {"view_limit": "select * from v;", "float_table": "select sum(x)::text from t;",
             "comment_function": "select a from t where f(a);", "temp_view": "select * from tv;"}
        for objs, sql in q.items():
            c = {"oracle": SAFE_DIFF, "reproducer": {"steps": [sql]}}
            o = oracles.evaluate(c, diff_run(objects=objs))
            self.assertEqual((o.fired, o.evidence_class), (True, "symptom"), (objs, o.detail))
        for sql in ("select a, row_number() over () from t;",
                    "select a, sum(b) over (order by a) from t;",
                    "select sum(a::float8)::numeric from t;", "select distinct on (b) a from t;"):
            c = {"oracle": SAFE_DIFF, "reproducer": {"steps": [sql]}}
            self.assertEqual(oracles.evaluate(c, diff_run()).evidence_class, "symptom", sql)
        c = {"oracle": SAFE_DIFF, "reproducer": {"steps": ["select a from t;"]}}
        self.assertEqual(oracles.evaluate(c, diff_run(objects=None)).evidence_class, "symptom")
        self.assertEqual(oracles.evaluate(c, diff_run()).evidence_class, "self_evident")
        # declared normalisation with float output columns keeps the harness class
        cf = {"oracle": dict(SAFE_DIFF, float_digits=10),
              "reproducer": {"steps": ["select sum(x) from t;"]}}
        r = diff_run(objects="float_table")
        for v in r.variants.values():
            v["types"] = ["double precision"]
        self.assertEqual(oracles.evaluate(cf, r).evidence_class, "self_evident")

    def test_plan_order_dependent_nodes_are_not_self_evident(self):
        # Round-2 attack: equal values that print differently (numeric 1.0/1.00, interval
        # '1 day'/'24 hours') behind DISTINCT or GROUP BY, and a float sum hidden behind a
        # point subscript and a numeric cast, gave self_evident with no text rule, float
        # column or reporter object to see. Real EXPLAIN (COSTS OFF, VERBOSE) plans decide.
        def plans(name):
            with open(os.path.join(FIXTURES, "plans", name + "-a.out")) as f:
                a = f.read().strip("\n")
            with open(os.path.join(FIXTURES, "plans", name + "-b.out")) as f:
                b = f.read().strip("\n")
            return {"ran": True, "changed": a != b, "plan_a": a, "plan_b": b}
        cases = {"distinct_numeric": "select distinct n from t where k > 0",
                 "groupby_interval": "select v from t where k > 0 group by v",
                 "sum_point": "select sum(p[0])::numeric as s from t where k > 0",
                 "union_": "select n from t where k > 0 union select 1.0"}
        for name, sql in cases.items():
            c = {"oracle": SAFE_DIFF, "reproducer": {"steps": [sql]}}
            r = diff_run()
            r.plan_guard = plans(name)
            o = oracles.evaluate(c, r)
            self.assertEqual((o.fired, o.evidence_class), (True, "symptom"), (name, o.detail))
        # controls: a join and a bare count keep the harness class
        for name, sql in (("join_plain", "select t.k, u.w from t join u on u.k = t.k "
                                         "where t.k > 0"),
                          ("count_only", "select count(*) from t where k > 0")):
            c = {"oracle": SAFE_DIFF, "reproducer": {"steps": [sql]}}
            r = diff_run()
            r.plan_guard = plans(name)
            self.assertEqual(oracles.evaluate(c, r).evidence_class, "self_evident", name)
        # no captured plan: fail closed
        c = {"oracle": SAFE_DIFF, "reproducer": {"steps": ["select a from t;"]}}
        r = diff_run()
        r.plan_guard = {"ran": True, "changed": True, "plan_a": "", "plan_b": None}
        self.assertEqual(oracles.differential_class(c, r)[0], "symptom")

    def test_settings_differential_class_rules(self):
        plain = {"oracle": SAFE_DIFF, "reproducer": {"steps": ["select x from d where x > 0;"]}}
        o = oracles.evaluate(plain, diff_run())
        self.assertEqual((o.fired, o.evidence_class), (True, "self_evident"), o.detail)
        self.assertEqual(o.calibration, "uncalibrated")
        for q in ("select x from d limit 1;", "select random() from d;",
                  "select string_agg(x::text, ',') from d;",
                  "select current_setting('enable_seqscan') from d;"):
            c = {"oracle": SAFE_DIFF, "reproducer": {"steps": [q]}}
            self.assertEqual(oracles.evaluate(c, diff_run()).evidence_class, "symptom", q)
        c = {"oracle": SAFE_DIFF, "reproducer": {"steps": ["select f(x) from d;"],
             "setup": ["create function f(int) returns int language sql immutable "
                       "as 'select $1';"]}}
        self.assertEqual(oracles.evaluate(c, diff_run()).evidence_class, "symptom")
        c = {"oracle": SAFE_DIFF, "reproducer": {"steps": ["select * from v;"], "setup": [
            "create view v as select current_setting('enable_seqscan') as s;"]}}
        self.assertEqual(oracles.evaluate(c, diff_run()).evidence_class, "symptom")
        o = oracles.evaluate(plain, diff_run(approx=True))
        self.assertEqual(o.evidence_class, "symptom")
        o = oracles.evaluate(plain, diff_run(nondeterministic=True))
        self.assertEqual((o.fired, o.reason), (None, "nondeterministic"))
        o = oracles.evaluate(plain, _set(diff_run(), nondeterministic={"a": True, "b": False}))
        self.assertEqual((o.fired, o.reason), (None, "nondeterministic"))
        for g, cite in oracles.DIFF_SAFE_GUCS.items():
            self.assertRegex(cite, r"group [A-Z_]+; docs runtime-config-", g)
        self.assertNotIn("work_mem", oracles.DIFF_SAFE_GUCS)
        self.assertNotIn("extra_float_digits", oracles.DIFF_SAFE_GUCS)

    def test_calibration_table(self):
        # Round 2 (P7): only a set with known positives calibrates. K3 alone cannot tell a
        # working oracle from a constant one (its constant-oracle control accepts 0 of 116
        # either way), so crash, error_present, output exact/regex are uncalibrated (round 1:
        # "K3 (...)").
        # round 7: output keys carry the polarity ("output/<compare>/<match>")
        # round r29h: crash is backed by kcrash (known positives, run on E2 code)
        self.assertEqual({k for k, v in oracles.CALIBRATION.items() if v},
                         {"output/regress/correct", "crash"})
        for kind in ("corruption", "error_absent", "cross_version/differs_from",
                     "differential/settings", "differential/queries", "output/multiset/bug",
                     "output/multiset/correct", "error_present", "output/exact/bug",
                     "output/exact/correct", "output/regex/bug", "output/regex/correct",
                     "output/regress/bug"):
            self.assertIsNone(oracles.CALIBRATION[kind])
        o = oracles.evaluate({"oracle": {"kind": "output", "expected": "1"}},
                             self.rr([step(0, "1\n")]))
        self.assertEqual(o.calibration, "uncalibrated")
        self.assertEqual(oracles.calibration_label(
            {"oracle": {"kind": "output", "compare": "regress", "match": "correct"}}
        ).split(" ")[0], "K1+K3")
        self.assertEqual(oracles.calibration_label({"oracle": {"kind": "error_present"}}),
                         "uncalibrated")
        note = oracles.calibration_note({"oracle": {"kind": "error_present"}})
        self.assertIn("constant oracle", note)
        self.assertIn("no known-positive set", note)
        self.assertTrue(oracles.calibration_label({"oracle": {"kind": "crash"}})
                        .startswith("kcrash+K3 ("))
        self.assertEqual(oracles.calibration_note({"oracle": {"kind": "crash"}}), "")
        o = oracles.evaluate({"oracle": {"kind": "corruption"}},
                             self.rr([step(0)], corruption={"ran": True, "checked": ["x"]}))
        self.assertEqual(o.calibration, "uncalibrated")

    # ---- R33 (P1)
    def _in_child(self, body, timeout=10):
        import subprocess
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        code = ("import sys; sys.path.insert(0, %r)\n"
                "from pg_claim_gate import oracles\n"
                "from pg_claim_gate.run import RunResult, StepResult\n" % root) + body
        try:
            p = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True,
                               timeout=timeout)
        except subprocess.TimeoutExpired:
            self.fail(f"oracle did not return within {timeout} s (unbounded regex)")
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout.strip()

    def test_catastrophic_regex_bounded(self):
        out = self._in_child(
            "e = {'severity': 'ERROR', 'sqlstate': 'P0001', 'message': 'a' * 40 + 'b'}\n"
            "r = RunResult('ok', '', steps=[StepResult(0, 's', '', [e], False, True, '')])\n"
            "c = {'oracle': {'kind': 'error_present', 'message_regex': '^(a+)+$'}}\n"
            "o1 = oracles.evaluate(c, r)\n"
            "r2 = RunResult('ok', '', steps=[StepResult(0, 's', 'a' * 40 + 'b', [], False, "
            "True, '')])\n"
            "c2 = {'oracle': {'kind': 'output', 'compare': 'regex', 'expected': '^(a+)+$'}}\n"
            "o2 = oracles.evaluate(c2, r2)\n"
            "print(o1.fired, o2.fired)\n")
        self.assertEqual(out, "None None")

    def test_regex_budget_and_caps(self):
        self.assertIn("backreference", oracles.regex_problem(r"(a)\1"))
        self.assertIn("alternation", oracles.regex_problem(r"(a|aa)*b"))
        self.assertIn("longer", oracles.regex_problem("a" * 600))
        self.assertEqual(oracles.regex_problem(r"^division by zero$"), "")
        self.assertEqual(oracles.regex_problem(r".*"), "")              # the K3 pattern
        self.assertEqual(oracles.regex_search(r"divi", ["division", "x"]), ([True, False], ""))
        # passes the static check but is polynomial-slow: the child's budget stops it
        import time
        t0 = time.monotonic()
        hit, why = oracles.regex_search(r"a*a*a*a*a*a*a*c", ["a" * 60000])
        self.assertIsNone(hit)
        self.assertIn("budget", why)
        self.assertLess(time.monotonic() - t0, 6)
        hit, why = oracles.regex_search(r"x", ["a" * (64 * 1024 + 1)])
        self.assertIsNone(hit)
        self.assertIn("longer", why)


@unittest.skipUnless(HAVE_PG, LIVE_WHY)
class ReviewFindingsEndToEnd(unittest.TestCase):

    def test_raise_with_carriage_return_does_not_forge_ubsan(self):
        c = claim(["do $$ begin raise warning E'boom\\rsrc/backend/x.c:12:3: runtime error: "
                   "signed integer overflow'; end $$;"], {"kind": "crash"})
        r = run.run_claim(c, run.LocalInstall(PGBIN, flavor="san"))   # even on a "san" build
        self.assertEqual(r.status, "ok", r.detail)
        self.assertIn("boom\rsrc/backend/x.c:12:3: runtime error", r.log_steps)
        self.assertEqual(r.evidence["sanitizer"], [])
        self.assertFalse(oracles.evaluate(c, r).fired)

    def test_syntax_error_is_not_error_absent(self):
        for orc in ({"kind": "error_absent", "sqlstate": "23505"},
                    {"kind": "output", "match": "correct", "expected": "1"}):
            o, r = ev(claim(["select 1 frobnicate garbage;"], orc))
            self.assertEqual((o.fired, o.reason), (None, "feature_absent"), orc)

    def test_forged_error_row_is_not_an_error(self):
        o, r = ev(claim(["select 'ERROR:  23505: duplicate key (forged, plain text)';"],
                        {"kind": "error_present", "sqlstate": "23505"}))
        self.assertEqual(r.steps[0].errors, [])
        self.assertEqual(len(r.evidence["uncorroborated_errors"]), 1)
        self.assertFalse(o.fired)
        o, r = ev(claim(["\\echo 'ERROR:  23505: forged by echo'"],
                        {"kind": "error_present", "sqlstate": "23505"}))
        self.assertFalse(o.fired)

    def test_real_error_with_cursor_position_is_kept(self):
        # The server log adds " at character 15"; psql shows it as a LINE/caret block.
        o, r = ev(claim(["select * from nope;", "insert into t values (1);"],
                        {"kind": "error_present", "sqlstate": "23505"},
                        setup=["create table t(a int primary key);", "insert into t values (1);"]))
        self.assertEqual([e["sqlstate"] for s in r.steps for e in s.errors], ["42P01", "23505"])
        self.assertEqual(r.evidence["uncorroborated_errors"], [])



@unittest.skipUnless(HAVE_PG, LIVE_WHY)
class HostileReviewLive(unittest.TestCase):
    """The integrator round's live forgeries (hard/hostile/atk): each must fail against the
    E1 freeze and the round-0 code, and pass now."""

    SETI = ["create table t(a int, b int);",
            "insert into t select g, (g*7919) % 1000 from generate_series(1,1000) g;",
            "create index on t(b); analyze t;"]
    TOG = {"settings_a": {"enable_indexscan": "off", "enable_bitmapscan": "off"},
           "settings_b": {"enable_seqscan": "off", "enable_bitmapscan": "off"}}

    def d(self, step=0):
        return dict({"kind": "differential", "step": step}, **self.TOG)

    def test_view_limit_and_window_are_not_self_evident(self):
        o, r = ev(claim(["select * from v;"], self.d(), self.SETI + [
            "create view v as select a from t where b < 500 limit 1;"]))
        self.assertEqual((o.fired, o.evidence_class), (True, "symptom"), o.detail)
        self.assertEqual(r.reporter_objects["views_matviews_foreign_composite"], 1)
        o, _ = ev(claim(["select a, row_number() over () from t where b < 50;"], self.d(),
                        self.SETI))
        self.assertEqual((o.fired, o.evidence_class), (True, "symptom"), o.detail)

    def test_float_sum_text_is_not_self_evident(self):
        setup = ["create table t(a int, b int, x float8);",
                 "insert into t select g, (g*7919) % 1000, (g*0.1)::float8/3 "
                 "from generate_series(1,1000) g;", "create index on t(b); analyze t;"]
        o, r = ev(claim(["select sum(x)::text from t where b < 900;"], self.d(), setup))
        self.assertEqual(o.evidence_class, "symptom", o.detail)
        self.assertEqual(r.reporter_objects["float_columns"], 1)

    def test_clean_settings_differential_keeps_harness_class(self):
        # control: the same machinery on a fully specified query keeps self_evident
        o, r = ev(claim(["select count(*) from t where b < 500;"], self.d(), self.SETI))
        self.assertTrue(r.plan_guard.get("changed"), r.plan_guard)
        self.assertEqual((o.fired, o.evidence_class), (False, "self_evident"), o.detail)
        self.assertEqual(set(r.reporter_objects.values()), {0})

    def test_error_message_echoing_report_text_is_not_evidence(self):
        # 22P02 quotes its input: the claimed message is the report's own text
        c = claim(["select 'TRAP: failed Assert(x), cache lookup failed for relation 1259'::int;"],
                  {"kind": "error_present", "message_regex": "cache lookup failed for relation"})
        o, r = ev(c)
        self.assertEqual([e["sqlstate"] for e in r.steps[0].errors], ["22P02"])
        self.assertIs(o.fired, False, o.detail)
        # control: a message the report did not write still matches
        c = claim(["select 1/0;"], {"kind": "error_present", "message_regex": "division by"})
        o, _ = ev(c)
        self.assertIs(o.fired, True, o.detail)

    # ---- round 2 (hard/hostile-r2/atk): each fails on the E1 freeze and on round-1 code
    def test_r2_server_debug_level_forges_no_corruption(self):
        # settings land in postgresql.conf; client_min_messages=debug1 made bt_index_check's
        # own DEBUG lines "findings" of the superuser check session
        c = claim(["create table t(a int primary key);",
                   "insert into t select generate_series(1, 10);"], {"kind": "corruption"},
                  settings={"client_min_messages": "debug1"})
        o, r = ev(c)
        self.assertEqual(r.corruption.get("findings"), [], r.corruption)
        self.assertTrue(r.corruption.get("checked"), r.corruption)
        self.assertIs(o.fired, False, o.detail)

    def test_r2_equal_values_printed_differently_not_self_evident(self):
        setup = ["create table t(k int, n numeric);", "insert into t values (2, 1.00), (1, 1.0);",
                 "create index on t(k); analyze t;"]
        tog = {"settings_a": {"enable_seqscan": False, "enable_bitmapscan": False},
               "settings_b": {"enable_indexscan": False, "enable_bitmapscan": False,
                              "enable_indexonlyscan": False}}
        o, r = ev(claim(["select distinct n from t where k > 0"],
                        dict({"kind": "differential", "step": 0}, **tog), setup))
        self.assertIn("Output:", r.plan_guard.get("plan_a") or "", r.plan_guard)
        self.assertEqual((o.fired, o.evidence_class), (True, "symptom"), o.detail)


if __name__ == "__main__":
    unittest.main()
