# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""Round 16b (hard/r16b/fix-r16b.md; hardening-e1.md section 20).

  TrustBoundary   20.1: a report that ran as superuser without --trusted-regress decides
                  nothing: evaluate() and cross_version() give INCONCLUSIVE(superuser report:
                  server evidence not trustworthy); trusted regress and unprivileged runs keep
                  their verdicts.
  LogAppendOnly   20.1 (verify-r16 kit K2): the server's log files are append-only from the
                  report's view (Runner.log_mark: inode, size, prefix hash); truncation or a
                  rewrite is INCONCLUSIVE(log tampered).
  LineModel       20.2 (NEW-R16-L1/L2): one line splitter ("\\n" only) for psql output and the
                  stderr log; a message holding \\r, \\v, \\f, \\x1c-\\x1e, U+0085, U+2028 or
                  U+2029 is one unit; only csvlog records name the gate's cap.
  Unattributed    20.2: every ERROR/FATAL/PANIC record of a reporter backend in the steps window
                  is taken by a step, or the default-mode run is INCONCLUSIVE(unattributed server
                  error).
  CsvlogWidth     20.2 (NEW-R16-L3): a csvlog row has exactly the server's column count
                  (write_csvlog: 23 / 24 / 26 by branch).
  RunDirFiles     20.3 (verify-r16 kit K1): the nonce probe's file list is the runner's own.
  SealK1          20.3 (verify-r16 kit K4): the seal check compares the K1 summary with the
                  registered selection (36 cases, 7a1832fa0e79).
  DirectRunner    real pg19 (~/pg19, or PCG_TEST_PGBIN) through runner_inner.py directly, with
                  the runner's own Landlock and seccomp lockdown and no outer sandbox (what the
                  jail allows): L1 for every separator, the forged stderr cap lines, the log
                  truncation, the nonce probe's run directory.
  Documented      section 20 of hardening-e1.md.

Tests marked "fails before" fail on the round-16 tree (hard/r16b/logs/before-test_r16b-*.log)."""
from __future__ import annotations

import ast
import csv
import hashlib
import io
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import oracles, run, runner_inner, sandbox, verify  # noqa: E402
from pg_claim_gate.run import RunResult, StepResult  # noqa: E402

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))
PG_SRC = os.environ.get("PCG_PG_ORIGIN", os.path.expanduser("~/Proyectos/postgresql"))
SEPARATORS = {"cr": 13, "vt": 11, "ff": 12, "fs": 28, "gs": 29, "rs": 30, "nel": 133,
              "ls": 8232, "ps": 8233}
PFX = "2026-11-07 15:00:00.000 -03 [4242] "


def _set(r, **kw):
    for k, v in kw.items():
        setattr(r, k, v)
    return r


def csv_row(severity="ERROR", sqlstate="22P02", message="m", location="f, x.c:1", pid=4242,
            ncols=26) -> str:
    row = dict.fromkeys(runner_inner.CSV_COLUMNS, "")
    row.update(log_time="2026-11-07 15:00:00.000 -03", pid=str(pid), severity=severity,
               sqlstate=sqlstate, message=message, location=location,
               backend_type="client backend", user_name="pcg_reporter")
    vals = [row[k] for k in runner_inner.CSV_COLUMNS][:ncols]
    vals += [""] * (ncols - len(vals))
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerow(vals)
    return buf.getvalue()


def anchor_row(token, label, pid=4242) -> str:
    return csv_row("LOG", "00000", f"statement: {runner_inner.anchor_query(token, label)}", "",
                   pid)


def parsed(steps_out: list[str], csvtext: str = "", *, token="t" * 16, pids=(4242,),
           mode="default", superuser=False, lost=(), extra=None) -> RunResult:
    """run._parse over a run directory shaped as the runner leaves it."""
    d = tempfile.mkdtemp(prefix="pcg-r16b-", dir="/dev/shm")
    try:
        cb = csvtext.encode()
        res = {"status": "ok", "detail": "", "setup_errors": [],
               "steps": [{"index": i, "text": "select 1;", "output": o,
                          "errors": runner_inner.parse_errors(o), "lost_connection": i in lost,
                          "executed": True, "sqlstate": ""} for i, o in enumerate(steps_out)],
               "variants": {}, "plan_guard": {"ran": False}, "corruption": {"ran": False},
               "server_version": "19beta2", "log_offsets": [0, 0],
               "csv_offsets": [0, len(cb)], "anchor_token": token,
               "report_backend_pids": list(pids), "superuser": superuser}
        res.update(extra or {})
        for name, data in (("result.json", json.dumps(res).encode()),
                           (f"{runner_inner.LOG_DIR}/{runner_inner.LOG_FILE}", b""),
                           (f"{runner_inner.LOG_DIR}/{runner_inner.CSV_FILE}", cb),
                           ("steps.out", "".join(steps_out).encode())):
            p = os.path.join(d, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
        sb = sandbox.SandboxResult(0, "ok", f"@@pcg-result {os.path.join(d, 'result.json')}\n",
                                   False, 1.0, "test")
        return run._parse(sb, d, {"mode": mode, "flavor": "cassert"})
    finally:
        shutil.rmtree(d, ignore_errors=True)


def ok_run(**kw) -> RunResult:
    return _set(RunResult("ok", "", steps=[StepResult(0, "select 1;", "1\n", [], False)]), **kw)


OUT42 = {"oracle": {"kind": "output", "match": "bug", "expected": "1", "compare": "exact",
                    "step": 0}}


# ------------------------------------------------------------------ 20.1 trust boundary
class TrustBoundary(unittest.TestCase):
    def test_superuser_report_is_undecided(self):
        # fails before: (True, '')
        for kw in ({"superuser": True}, {"superuser_effective": True}, {"mode": "regress"}):
            o = oracles.evaluate(OUT42, ok_run(**kw))
            self.assertEqual((o.fired, o.reason), (None, oracles.SUPERUSER_UNTRUSTED), kw)
            self.assertIn("fired=True", o.detail)
            self.assertEqual(verify.build_verdict([o] * 3)[0],
                             f"INCONCLUSIVE({oracles.SUPERUSER_UNTRUSTED})")

    def test_not_fired_is_undecided_too(self):
        # fails before: NOT_REPRODUCED was decided for a superuser run
        o = oracles.evaluate(dict(OUT42, oracle=dict(OUT42["oracle"], expected="2")),
                             ok_run(superuser=True))
        self.assertEqual((o.fired, o.reason), (None, oracles.SUPERUSER_UNTRUSTED))

    def test_trusted_regress_and_unprivileged_unchanged(self):
        # control
        self.assertIs(oracles.evaluate(OUT42, ok_run()).fired, True)
        # round 16c (hardening-e1.md 21.3): OUT42 has no provenance, so --trusted-regress alone
        # is held; with a calibration runner's recorded --calib-unsourced-ok it decides
        o = oracles.evaluate(OUT42, ok_run(superuser=True, mode="regress", trusted_regress=True))
        self.assertEqual(o.reason, oracles.SUPERUSER_UNTRUSTED)
        o = oracles.evaluate(OUT42, ok_run(superuser=True, mode="regress", trusted_regress=True,
                                           calib_unsourced_ok=True))
        self.assertIs(o.fired, True)

    def test_other_undecided_reasons_are_kept(self):
        # control: a run that did not decide keeps its own reason
        r = _set(RunResult("timeout", "steps reached 60s"), superuser=True)
        self.assertEqual(oracles.evaluate(OUT42, r).reason, "timeout")

    def test_cross_version_is_undecided(self):
        # fails before: fired True (symptom)
        c = {"oracle": {"kind": "cross_version", "differs_from": "master", "sqlstate": "22P02"}}
        err = {"severity": "ERROR", "sqlstate": "22P02", "message": "x"}
        ok = [RunResult("ok", "", steps=[StepResult(0, "q", "", [err], False)])] * 3
        su = [ok_run(superuser=True)] * 3
        out = oracles.cross_version(c, {"master": su, "REL_18_STABLE": ok})
        self.assertEqual((out["fired"], out["reason"]), (None, oracles.SUPERUSER_UNTRUSTED))
        self.assertEqual(oracles.cross_version(c, {"master": [ok_run()] * 3,
                                                   "REL_18_STABLE": ok})["fired"], True)

    def test_cross_version_builds_name_the_reason(self):
        # fails before: REPRODUCED on the branch build
        c = {"oracle": {"kind": "cross_version", "differs_from": "master", "sqlstate": "22P02"}}
        err = {"severity": "ERROR", "sqlstate": "22P02", "message": "x"}
        m = verify.Measured()
        m.builds = [{"labels": [b], "sha": b, "install": object(), "reps": []}
                    for b in ("master", "REL_18_STABLE")]
        m.runs = {"master": [ok_run(superuser=True)] * 3,
                  "REL_18_STABLE": [_set(RunResult("ok", "", steps=[StepResult(
                      0, "q", "", [err], False)]), superuser=True)] * 3}
        verify.apply_cross_version(c, m)
        self.assertEqual({e["verdict"] for e in m.builds},
                         {f"INCONCLUSIVE({oracles.SUPERUSER_UNTRUSTED})"})


# ------------------------------------------------------------------ 20.1 log append-only
class LogAppendOnly(unittest.TestCase):
    def runner(self):
        d = tempfile.mkdtemp(prefix="pcg-r16b-", dir="/dev/shm")
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "log"))
        for n in ("server.log", "server.csv"):
            with open(os.path.join(d, "log", n), "w") as f:
                f.write("a" * 100)
        r = runner_inner.Runner.__new__(runner_inner.Runner)
        r.res, r.log_marks = {"status": "ok", "detail": ""}, {}
        r.log, r.csv = os.path.join(d, "log", "server.log"), os.path.join(d, "log", "server.csv")
        r.log_ino, r.csv_ino = os.stat(r.log).st_ino, os.stat(r.csv).st_ino
        self.assertTrue(r.log_mark("start"))
        return r

    def test_append_is_fine(self):
        # control
        r = self.runner()
        with open(r.csv, "a") as f:
            f.write("b" * 50)
        self.assertTrue(r.log_mark("later"))
        self.assertEqual(r.res["status"], "ok")

    def test_truncation_and_rewrite_are_tampering(self):
        # fails before (no log_mark): verify-r16 kit K2's lo_export O_TRUNC keeps the inode
        for how in ("shrink", "rewrite", "regrow"):
            r = self.runner()
            with open(r.csv, "r+b") as f:       # O_TRUNC-like: same inode
                if how == "shrink":
                    f.truncate(10)
                elif how == "rewrite":
                    f.write(b"x")
                else:
                    f.truncate(0)
                    f.write(b"z" * 300)
            self.assertFalse(r.log_mark("steps end"), how)
            self.assertEqual(r.res["status"], "log_tampered", how)
            self.assertIn("log/server.csv", r.res["detail"])
            if how == "shrink":
                self.assertIn("shrank from at least 100 to 10 bytes", r.res["detail"])

    def test_replaced_file_is_tampering(self):
        r = self.runner()
        os.unlink(r.log)
        with open(r.log, "w") as f:
            f.write("a" * 100)
        self.assertFalse(r.log_mark("x"))

    def test_parse_reads_the_runner_fact_and_a_backwards_window(self):
        # fails before: a window that ends before it starts read as empty, status ok
        r = parsed(["1\n"], extra={"log_tampered": ["steps end: log/server.csv: shrank"]})
        self.assertEqual(r.status, run.LOG_TAMPERED)
        o = oracles.evaluate(OUT42, r)
        self.assertEqual((o.fired, o.reason), (None, "log tampered"))
        r = parsed(["1\n"], extra={"csv_offsets": [500, 10]})
        self.assertEqual(r.status, run.LOG_TAMPERED, r.detail)
        r = parsed(["1\n"], extra={"setup_csv_start": 50, "csv_offsets": [0, 0]})
        self.assertEqual(r.status, run.LOG_TAMPERED, r.detail)

    def test_runner_marks_every_phase(self):
        src = open(runner_inner.__file__).read()
        for where in ("server start", "setup start", "steps start", "steps end", "run end"):
            self.assertIn(f'log_mark("{where}")', src)


# ------------------------------------------------------------------ 20.2 line model
class LineModel(unittest.TestCase):
    def test_one_splitter(self):
        for name, cp in SEPARATORS.items():
            t = f"a{chr(cp)}b\nc"
            self.assertEqual(runner_inner.text_lines(t), [f"a{chr(cp)}b", "c"], name)
            self.assertEqual(oracles.text_lines(t), runner_inner.text_lines(t))
            self.assertTrue(runner_inner.has_other_break(t) and oracles.has_other_break(t))
        self.assertEqual(oracles.OTHER_LINE_BREAKS, runner_inner.OTHER_LINE_BREAKS)
        self.assertEqual(set(runner_inner.OTHER_LINE_BREAKS),
                         {c for c in map(chr, range(0x3000)) if c != "\n"
                          and len(f"a{c}b".splitlines()) == 2})

    def test_no_splitlines_on_server_or_psql_text(self):
        for mod in ("runner_inner", "run"):
            tree = ast.parse(open(os.path.join(ROOT, "pg_claim_gate", mod + ".py")).read())
            calls = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Attribute)
                     and n.attr == "splitlines"]
            self.assertEqual(calls, [], mod)

    def test_message_with_a_break_keeps_its_error(self):
        # fails before (NEW-R16-L1): the psql error was cut at the break and dropped as
        # uncorroborated, so error_present decided NOT_REPRODUCED
        tok = "t" * 16
        for name, cp in SEPARATORS.items():
            msg = f'invalid input syntax for type integer: "x{chr(cp)}"'
            out = f"ERROR:  22P02: {msg}\nLOCATION:  pg_strtoint32_safe, numutils.c:614\n"
            csvt = anchor_row(tok, "s0") + csv_row(message=msg,
                                                   location="pg_strtoint32_safe, numutils.c:614")
            r = parsed([out], csvt, token=tok)
            self.assertEqual(r.status, "ok", (name, r.detail))
            self.assertEqual([e["sqlstate"] for e in r.steps[0].errors], ["22P02"], name)
            o = oracles.evaluate({"oracle": {"kind": "error_present", "sqlstate": "22P02",
                                             "step": 0}}, r)
            self.assertIs(o.fired, True, name)

    def test_forged_stderr_cap_lines_name_no_cap(self):
        # fails before (NEW-R16-L2): status resource, the gate's own cap blamed
        for name, cp in SEPARATORS.items():
            b = chr(cp)
            msg = (f'invalid input syntax for type integer: "x{b}{PFX}ERROR:  53200: out of '
                   f'memory{b}{PFX}LOCATION:  palloc, mcxt.c:1300{b}"')
            log = f"{PFX}ERROR:  22P02: {msg}\n{PFX}LOCATION:  pg_strtoint32_safe, x.c:1\n"
            self.assertEqual([e["sqlstate"] for e in run.server_log_entries(log)], [], name)
            h = run.cap_hit([StepResult(0, "q", "", [], False)], [], [], log)
            self.assertIsNone(h, name)

    def test_scan_log_skips_lines_with_other_breaks(self):
        # the crash and sanitizer readers take a line with another break as no evidence
        for name, cp in SEPARATORS.items():
            t = f'TRAP: failed Assert("x{chr(cp)}"), File: "a.c", Line: 1\n'
            self.assertEqual(oracles.scan_log(t)["crash"], [], name)
        self.assertTrue(oracles.scan_log('TRAP: failed Assert("x"), File: "a.c"\n')["crash"])

    def test_only_csvlog_names_a_cap(self):
        enospc = 'could not extend file "base/5/16384": No space left on device'
        loc = "mdzeroextend, md.c:626"
        log = f"{PFX}ERROR:  53100: {enospc}\n{PFX}LOCATION:  {loc}\n"
        h = run.cap_hit([StepResult(0, "q", "", [], False)], [], [], log)
        self.assertEqual(h["origin"], "uncorroborated")
        rec = runner_inner.csvlog_parse(csv_row("ERROR", "53100", enospc, loc))
        h = run.cap_hit([StepResult(0, "q", "", [], False)], [], rec, log)
        self.assertEqual((h["origin"], h["source"]), ("server", "csvlog"))


# ------------------------------------------------------------------ 20.2 unattributed
class Unattributed(unittest.TestCase):
    TOK = "t" * 16

    def test_record_no_step_took_is_inconclusive(self):
        # fails before: the run read ok and the error was gone
        csvt = anchor_row(self.TOK, "s0") + csv_row(message="hidden")
        r = parsed(["1\n"], csvt, token=self.TOK)
        self.assertEqual(r.status, run.UNATTRIBUTED, r.detail)
        self.assertIn("step 0", r.detail)
        o = oracles.evaluate({"oracle": {"kind": "error_absent", "step": 0}}, r)
        self.assertEqual((o.fired, o.reason), (None, "unattributed server error"))

    def test_record_before_the_first_anchor_counts(self):
        r = parsed(["1\n"], csv_row(message="hidden") + anchor_row(self.TOK, "s0"),
                   token=self.TOK)
        self.assertEqual(r.status, run.UNATTRIBUTED, r.detail)

    def test_attributed_records_are_fine(self):
        # control: a step's own error, another pid's error, a differential side's error, an
        # error of a step whose connection was lost, a LOG record
        csvt = (anchor_row(self.TOK, "s0") + csv_row(message="m") +
                csv_row(message="other", pid=99) + csv_row("LOG", "00000", "x") +
                anchor_row(self.TOK, "s1") + csv_row("FATAL", "57P01", "gone") +
                anchor_row(self.TOK, "dq") + csv_row(message="side"))
        r = parsed(["ERROR:  22P02: m\n", ""], csvt, token=self.TOK, lost=(1,))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertNotIn("unattributed_records", r.evidence)

    def test_regress_mode_only_records(self):
        csvt = anchor_row(self.TOK, "s0") + csv_row(message="hidden")
        r = parsed(["1\n"], csvt, token=self.TOK, mode="regress")
        self.assertEqual(r.status, "ok")
        self.assertEqual(len(r.evidence["unattributed_records"]), 1)


# ------------------------------------------------------------------ 20.2 csvlog width
class CsvlogWidth(unittest.TestCase):
    def test_counts_by_branch(self):
        self.assertEqual([runner_inner.csv_field_count(v) for v in
                          ("12.20", "13.22", "14.0", "19beta2", "x", "")],
                         [23, 24, 26, 26, None, None])

    def test_exact_width(self):
        # fails before (NEW-R16-L3): a 49-field row (a torn tail glued to the next record)
        # parsed, and the second record was gone
        glued = csv_row().rstrip("\n") + "," + csv_row(message="next")
        for scan in (runner_inner.csvlog_scan, oracles.csvlog_scan):
            recs, problem = scan(glued, None, 26)
            self.assertTrue(problem, scan)
            recs, problem = scan(glued)
            self.assertTrue(problem, scan)
            recs, problem = scan(csv_row() + csv_row(ncols=24))
            self.assertTrue(problem, scan)
            for n in (23, 24, 26):
                recs, problem = scan(csv_row(ncols=n) * 2, None, n)
                self.assertEqual((len(recs), problem), (2, ""), (scan, n))
            recs, problem = scan(csv_row(ncols=24), None, 26)
            self.assertIn("this server writes 26", problem)

    def test_parse_uses_the_server_version(self):
        r = parsed(["1\n"], csv_row("LOG", "00000", "x", ncols=24))
        self.assertEqual(r.status, run.LOG_UNREADABLE, r.detail)

    @unittest.skipUnless(os.path.isdir(os.path.join(PG_SRC, ".git")), "no PostgreSQL clone")
    def test_counts_match_write_csvlog(self):
        for tag, want in (("REL_12_0", 23), ("REL_13_0", 24), ("REL_14_0", 26),
                          ("REL_15_0", 26), ("REL_19_BETA2", 26)):
            n = None
            for f in ("src/backend/utils/error/csvlog.c", "src/backend/utils/error/elog.c"):
                p = subprocess.run(["git", "-C", PG_SRC, "show", f"{tag}:{f}"],
                                   capture_output=True, text=True)
                if p.returncode == 0 and "\nwrite_csvlog(" in p.stdout:
                    body = p.stdout.split("\nwrite_csvlog(", 1)[1].split("\n}\n", 1)[0]
                    n = body.count("appendStringInfoChar(&buf, ',')") + 1
                    break
            if n is None:
                self.skipTest(f"{tag} not in the clone")
            self.assertEqual(n, want, tag)
            self.assertEqual(runner_inner.csv_field_count(tag[4:6]), want, tag)


# ------------------------------------------------------------------ 20.3 kit
class RunDirFiles(unittest.TestCase):
    def test_tags_are_the_runners_own(self):
        # fails before: no list; the nonce probe named 8 files
        tree = ast.parse(open(runner_inner.__file__).read())
        lit, pre = set(), set()
        for n in ast.walk(tree):
            if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)):
                continue
            pos = {"psql": 2, "admin": 1, "syscat": 0}.get(n.func.attr)
            if pos is None or len(n.args) <= pos:
                continue
            a = n.args[pos]
            if isinstance(a, ast.Constant):
                lit.add(a.value)
            elif isinstance(a, ast.JoinedStr):
                pre.add(a.values[0].value)
        self.assertEqual(lit, set(runner_inner.SESSION_TAGS))
        self.assertEqual(pre, set(runner_inner.SESSION_TAG_PREFIXES))

    def test_probe_names_every_file(self):
        # round 16c (verify-r16b kit K1b): the probe judges the listing it gets; the runner's
        # list is a reference and holds the probe's known files and the sandbox's spec file
        from tests import test_lockdown
        names = set(runner_inner.run_dir_files({}))
        self.assertLessEqual(set(test_lockdown.KNOWN_FILES), names)
        for n in ("drs.out", "syscat-before.out", "version.out", "createdb.out", "schema.out",
                  "logstmt.out", "harness-schema.out", "postmaster.out", "log/server.csv",
                  ".sandbox-spec.json", "end-setup.out"):
            self.assertIn(n, names)
        self.assertIn("setup-1.out", runner_inner.run_dir_files({"setup": ["a", "b"]}))


class SealK1(unittest.TestCase):
    def test_counts_and_sha_from_the_registered_selection(self):
        # fails before (verify-r16 kit K4): selected 10 passed the bound
        sys.path.insert(0, os.path.join(ROOT, "calib"))
        import seal
        with open(seal.K1_SELECTION, "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        good = {"selected": 36, "evaluated": 35, "vacuity_refusal": "",
                "not_evaluable": [{"case": "346fbdcc2a92"}], "selection_sha256": sha,
                "disclosure": "35 evaluated, 1 not evaluable"}
        self.assertEqual(seal.k1_oracle_refusals(good), [])
        small = dict(good, selected=10, evaluated=9)
        self.assertTrue(any("registered selection has 36" in x
                            for x in seal.k1_oracle_refusals(small)))
        other = dict(good, selection_sha256="0" * 64)
        self.assertTrue(any("not the registered 7a1832fa0e79" in x
                            for x in seal.k1_oracle_refusals(other)))
        nosha = {k: v for k, v in good.items() if k != "selection_sha256"}
        self.assertTrue(seal.k1_oracle_refusals(nosha))


# ------------------------------------------------------------------ real pg19, no sandbox
def _direct_ok() -> str:
    if not os.path.isfile(os.path.join(PGBIN, "postgres")):
        return f"NOT RUN: no PostgreSQL at {PGBIN}"
    if not os.access("/dev/shm", os.W_OK):
        return "NOT RUN: /dev/shm not writable"
    return ""


def claim(steps, oracle, superuser=False):
    return {"schema": "pg_claim_gate/claim/v0",
            "source": {"date": "2026-11-07", "kind": "native"}, "disclosed_ai": "unknown",
            "title": "r16b", "reproducer": {"kind": "sql", "steps": steps,
                                            "superuser": superuser}, "oracle": oracle}


def direct(c, *, listing=False):
    """(RunResult, run-dir listing) of one claim through runner_inner.py on a private cluster
    (the runner's own lockdown, no outer sandbox); the runner stops its server."""
    spec = run.build_spec(c, run.LocalInstall(PGBIN), secrets.token_hex(8))
    d = tempfile.mkdtemp(prefix="pcg-r16b-", dir="/dev/shm")
    try:
        shutil.copyfile(run.RUNNER, os.path.join(d, "runner_inner.py"))
        spec["disk_bytes"] = 1 << 30
        with open(os.path.join(d, "run.json"), "w") as f:
            json.dump(spec, f)
        p = subprocess.run([sys.executable, "-I", "-B", os.path.join(d, "runner_inner.py"),
                            os.path.join(d, "run.json")], capture_output=True, text=True,
                           timeout=300, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        sb = sandbox.SandboxResult(0, "ok", p.stdout, False, 1.0, "none")
        return run._parse(sb, d, spec), spec
    finally:
        shutil.rmtree(d, ignore_errors=True)


@unittest.skipUnless(not _direct_ok(), _direct_ok() or "x")
class DirectRunner(unittest.TestCase):
    def test_l1_every_separator_keeps_the_error(self):
        # fails before (NEW-R16-L1, verify-r16-logs d2-d4): error dropped, NOT_REPRODUCED
        steps = [f"SELECT ('x' || chr({cp}))::int;" for cp in SEPARATORS.values()]
        steps.append("SELECT ('x')::int;")
        c = claim(steps, {"kind": "error_present", "sqlstate": "22P02", "step": 0})
        r, _ = direct(c)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual([[e["sqlstate"] for e in s.errors] for s in r.steps],
                         [["22P02"]] * len(steps))
        self.assertEqual(r.evidence["uncorroborated_errors"], [])
        for k in range(len(steps)):
            o = oracles.evaluate(dict(c, oracle=dict(c["oracle"], step=k)), r)
            self.assertIs(o.fired, True, k)

    def test_l2_forged_stderr_cap_lines(self):
        # fails before (NEW-R16-L2, f1..f4): status resource, "cap hit"
        for cp in (13, 11, 133, 8232):
            b = f" || chr({cp}) || "
            q = ("SELECT ('x'" + b + f"'{PFX}ERROR:  53200: out of memory'" + b +
                 f"'{PFX}LOCATION:  palloc, mcxt.c:1300'" + b + "'')::int;")
            r, _ = direct(claim([q], {"kind": "error_present", "sqlstate": "22P02", "step": 0}))
            # the gate's cap is never blamed; the wide net may still stop a decision (the
            # statement's own LOG echo names "out of memory": possible_resource, undecided)
            self.assertIn(r.status, ("ok", run.POSSIBLE_RESOURCE), (cp, r.detail))
            self.assertNotIn("cap hit", r.detail)
            self.assertNotIn("cap_hit", r.evidence)
            self.assertNotIn("uncorroborated_cap", r.evidence)
            self.assertEqual([e["sqlstate"] for e in r.steps[0].errors], ["22P02"],
                             (cp, r.status, r.detail, r.evidence.get("uncorroborated_errors")))

    def test_k2_truncated_csvlog_is_log_tampered(self):
        # fails before (verify-r16 kit K2): status ok, the 22012 dropped, decided not fired
        tr = ("select lo_from_bytea(4242005, convert_to('x' || chr(10), 'UTF8')) is not null;\n"
              "select lo_export(4242005, '../log/server.csv');")
        c = claim(["select 1/0;", tr, "select 1;"],
                  {"kind": "error_present", "sqlstate": "22012", "step": 0}, superuser=True)
        r, _ = direct(c)
        self.assertEqual(r.status, run.LOG_TAMPERED, r.detail)
        self.assertIn("log/server.csv", r.detail)
        o = oracles.evaluate(c, r)
        self.assertEqual((o.fired, o.reason), (None, "log tampered"))
        # control: the same report without the export keeps its error and is still undecided
        r, _ = direct(claim(["select 1/0;", "select 1;"], c["oracle"], superuser=True))
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual([e["sqlstate"] for e in r.steps[0].errors], ["22012"])
        self.assertEqual(oracles.evaluate(c, r).reason, oracles.SUPERUSER_UNTRUSTED)

    def test_k1_nonce_probe_sees_only_listed_files(self):
        # fails before (verify-r16 kit K1): six regular files were not in NONCE_FILES
        # round 16c (verify-r16b kit K1b): the same probe as tests/test_lockdown.py, which
        # judges every file it lists (no static list)
        from tests import test_lockdown
        c = test_lockdown.claim(test_lockdown.nonce_probe_steps(),
                                {"kind": "output", "match": "bug", "expected": "x",
                                 "compare": "exact", "step": 0})
        r, spec = direct(c)
        self.assertEqual(r.status, "ok", r.detail)
        problems, verdict = test_lockdown.judge_nonce_probe(
            r.steps[0].output, r.steps[-1].output,
            [(s.output, [e["message"] for e in s.errors]) for s in r.steps[1:-1]])
        self.assertEqual(problems, [], verdict)
        self.assertIn("syscat-before.out", verdict)
        self.assertIn("end-setup.out", verdict)


class Documented(unittest.TestCase):
    def test_section_20(self):
        with open(os.path.join(ROOT, "hardening-e1.md")) as f:
            h = f.read()
        sec = h.split("\n## 20.", 1)
        self.assertEqual(len(sec), 2, "hardening-e1.md has no section 20")
        body = sec[1]
        for s in (oracles.SUPERUSER_UNTRUSTED, "log tampered", "unattributed server error",
                  "text_lines", "write_csvlog", "run_dir_files", "2026-11-07",
                  "MAX_NOT_EVALUABLE_FRACTION", "k3forge"):
            self.assertIn(s, body, s)
        with open(os.path.join(ROOT, "contract.md")) as f:
            self.assertIn("superuser", f.read().split("v0.1.13", 1)[-1])


if __name__ == "__main__":
    unittest.main()
