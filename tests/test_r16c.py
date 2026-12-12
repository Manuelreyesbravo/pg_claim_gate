# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Round 16c (hardening-e1.md section 21).

  NonceProbe     21.1 (verify-r16b kit K1b): the nonce probe judges the listing it gets. A run
                 directory built the way a sandboxed run builds it (run.py's files, sandbox.run's
                 .sandbox-spec.json, PID 1's _copy_in, the runner's own writers) passes the
                 probe's judge; a nonce, an unprobed file or an error naming no file fails it.
  LogSentinel    21.2 (verify-r16b errors E1): the setup and steps windows end with a sentinel
                 record in both log files; none within LOG_END_WAIT_S, or the collector's
                 "could not write to log file", is INCONCLUSIVE(log incomplete).
  TrustF2        21.3 (verify-r16b trust F2): --trusted-regress trusts a superuser run only when
                 the harness chose the SQL (full provenance, or a calibration runner's recorded
                 --calib-unsourced-ok); partial provenance is INCONCLUSIVE(superuser report).
  Documented     sections 20.1 and 21 of hardening-e1.md, the contract, the r8 leak.
  DirectRunner   real pg19 (~/pg19, or PCG_TEST_PGBIN) through runner_inner.py directly (the
                 runner's own Landlock and seccomp lockdown, no outer sandbox): the sentinels,
                 a sentinel the report suppressed, a step that truncates log/server.log.

Tests marked "fails before" fail on the round-16b tree (hard/r16c/logs/before-test_r16c-*.log)."""
from __future__ import annotations

import inspect
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from pg_claim_gate import oracles, run, runner_inner, sandbox, verify  # noqa: E402
from pg_claim_gate.run import RunResult, StepResult  # noqa: E402
from tests import test_lockdown, test_r16b  # noqa: E402

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))


class _Stop(Exception):
    pass


class _FakePopen:
    """Stands in for psql in Runner.psql: the runner's own writer keeps <tag>.out."""
    returncode = 0

    def __init__(self, *a, **k):
        pass

    def communicate(self, data=None, timeout=None):
        return b"ok\n", None

    def kill(self):
        pass


class _AlivePM:
    pid = 4242

    def poll(self):
        return None

    def wait(self, timeout=None):
        return 0


def _shm() -> str:
    return tempfile.mkdtemp(prefix="pcg-r16c-", dir="/dev/shm")


def py_listing(d: str) -> str:
    """What LISTING_SQL prints for the run directory d (C collation = byte order)."""
    ents = []
    for f in os.listdir(d):
        p = os.path.join(d, f)
        ents.append((f, os.path.isdir(p) and not os.path.islink(p)))
        if ents[-1][1]:
            ents += [(f"{f}/{g}", os.path.isdir(os.path.join(p, g))) for g in os.listdir(p)]
    return ",".join(f"{n}:{str(isdir).lower()}" for n, isdir in sorted(ents))


def py_probes(d: str, n: int | None = None) -> list:
    """What the probe steps print for d: pg_read_file's open, the nonce regex, the error text."""
    n = n or test_lockdown.PROBE_MAX
    files = sorted(x.split(":")[0] for x in py_listing(d).split(",") if x.endswith(":false"))
    out = []
    for k in range(n):
        if k >= len(files):
            out.append(("", []))
            continue
        p = files[k]
        try:
            fd = os.open(os.path.join(d, p), os.O_RDONLY | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as f:
                text = f.read().decode("utf-8", "replace")
        except OSError as e:
            out.append(("", [f'could not open file "../{p}" for reading: {e.strerror}']))
            continue
        held = re.search(test_lockdown.NONCE_RE, text) is not None
        out.append((f"{p}={str(held).lower()}", []))
    return out


def sandboxed_run_dir(host: str, inside: str, nonce: str) -> dict:
    """Build inside/ as a sandboxed run's directory looks while its steps run: run.py's part
    (results/, runner_inner.py, run.json), sandbox.run's part (.sandbox-spec.json; the target
    never starts), PID 1's _copy_in onto the work tmpfs, then the runner's part (main() unlinks
    run.json; Runner makes log/, sock/, build/; Runner.psql keeps one <tag>.out per harness
    session before the steps; the server's files)."""
    spec = {"nonce": nonce, "bindir": "/nonexistent/bin", "mode": "default", "steps": [],
            "flavor": "cassert"}
    os.makedirs(os.path.join(host, "results"))
    shutil.copyfile(run.RUNNER, os.path.join(host, "runner_inner.py"))
    with open(os.path.join(host, "run.json"), "w") as f:
        json.dump(spec, f)
    argv = [sys.executable, "-I", "-B", os.path.join(host, "runner_inner.py"),
            os.path.join(host, "run.json")]
    with mock.patch.object(sandbox, "spool_dir", return_value=host), \
            mock.patch.object(sandbox.subprocess, "Popen", side_effect=_Stop):
        try:
            sandbox.run(argv, workdir=host, limits=sandbox.Limits(wall_s=5), backend="local")
        except _Stop:
            pass
    fd = os.open(host, os.O_RDONLY | os.O_DIRECTORY)
    try:
        sandbox._copy_in(fd, inside, cap=1 << 30)
    finally:
        os.close(fd)
    os.unlink(os.path.join(inside, "run.json"))      # runner_inner.main, before Runner()
    rn = runner_inner.Runner(spec, inside)
    with mock.patch.object(runner_inner.subprocess, "Popen", _FakePopen):
        for tag in ("drs", "syscat-before", "version", "createdb", "schema", "logstmt",
                    "harness-schema", "harness-ext", "harness-grant", "settings-probe",
                    "extensions", "end-setup"):
            rn.psql([], "select 1;\n", tag, 5)
    for name, data in (("postmaster.out", b"LOG:  redirecting log output\n"),
                       ("log/server.log", b"LOG:  statement: select 1;\n"),
                       ("log/server.csv", b'2026-11-07,"x"\n'),
                       ("data/PG_VERSION", b"19\n"), ("sock/.s.PGSQL.5432.lock", b"4242\n")):
        os.makedirs(os.path.dirname(os.path.join(inside, name)), exist_ok=True)
        with open(os.path.join(inside, name), "wb") as f:
            f.write(data)
    return spec


class NonceProbe(unittest.TestCase):
    def setUp(self):
        self.host, self.inside = _shm(), _shm()
        self.addCleanup(shutil.rmtree, self.host, True)
        self.addCleanup(shutil.rmtree, self.inside, True)
        self.nonce = secrets.token_hex(8)
        sandboxed_run_dir(self.host, self.inside, self.nonce)

    def judge(self):
        lst = py_listing(self.inside)
        return test_lockdown.judge_nonce_probe(lst, lst, py_probes(self.inside))

    def test_sandboxed_run_dir_is_judged_whole(self):
        # fails before (verify-r16b kit K1b): the probe compared the listing with a static list
        # that lacked .sandbox-spec.json, which _copy_in copies in with the rest
        self.assertIn(".sandbox-spec.json:false", py_listing(self.inside))
        problems, verdict = self.judge()
        self.assertEqual(problems, [], verdict)
        for n in (".sandbox-spec.json", "runner_inner.py", "drs.out", "end-setup.out",
                  "log/server.csv", "data/PG_VERSION"):
            self.assertEqual(verdict.get(n), "read, no nonce", n)
        self.assertNotIn("run.json", verdict)               # unlinked by the runner

    def test_spec_file_carries_no_secret(self):
        # the decision of round 16c: .sandbox-spec.json stays in the work directory
        with open(os.path.join(self.inside, ".sandbox-spec.json")) as f:
            text = f.read()
        self.assertNotIn(self.nonce, text)
        # round r17k: + export_skip (names of work-dir entries left out of the export, e.g.
        # "data"; no secret: the nonce check above still covers the whole file)
        self.assertLessEqual(set(json.loads(text)), {
            "argv", "workdir", "ro", "rw", "unix", "limits", "noexec", "env", "cwd", "hide",
            "bins", "bin_dirs", "bin_trees", "mode", "status_fd", "export_fd", "export_skip"})

    def test_judge_fails_on_a_nonce_anywhere(self):
        with open(os.path.join(self.inside, ".planted"), "w") as f:
            f.write(f"x @@pcg-{self.nonce}-sb 0\n")
        problems, verdict = self.judge()
        self.assertEqual(verdict[".planted"], "NONCE")
        self.assertTrue(any(".planted: a step read the marker nonce" in p for p in problems))

    def test_judge_fails_on_an_unprobed_or_unnamed_file(self):
        lst = py_listing(self.inside)
        probes = py_probes(self.inside)
        problems, _ = test_lockdown.judge_nonce_probe(lst, lst, probes[1:])
        self.assertTrue(any("listed but not probed" in p for p in problems), problems)
        # a dotfile is a file like any other
        drop = [(o, e) for o, e in probes if not o.startswith(".sandbox-spec.json=")]
        problems, _ = test_lockdown.judge_nonce_probe(lst, lst, drop)
        self.assertIn(".sandbox-spec.json: listed but not probed", problems)
        bad = [("", ["permission denied for function pg_read_file"])] + probes[1:]
        problems, _ = test_lockdown.judge_nonce_probe(lst, lst, bad)
        self.assertTrue(any("names no single file" in p for p in problems), problems)
        problems, _ = test_lockdown.judge_nonce_probe("", "", probes)
        self.assertTrue(any("listing is empty" in p for p in problems), problems)
        short = ",".join(x for x in lst.split(",") if not x.startswith("log/server.csv:"))
        problems, _ = test_lockdown.judge_nonce_probe(short, short, probes)
        self.assertIn("the listing lacks the runner's own files ['log/server.csv']", problems)
        problems, _ = test_lockdown.judge_nonce_probe(lst, lst, probes, max_probes=3)
        self.assertTrue(any("more than the 3 probe steps" in p for p in problems), problems)

    def test_unreadable_file_is_fine(self):
        lst = py_listing(self.inside)
        probes = [(o, e) if not o.startswith("drs.out=") else
                  ("", ['could not open file "../drs.out" for reading: Permission denied'])
                  for o, e in py_probes(self.inside)]
        problems, verdict = test_lockdown.judge_nonce_probe(lst, lst, probes)
        self.assertEqual(problems, [])
        self.assertEqual(verdict["drs.out"], "unreadable")

    def test_probe_steps(self):
        steps = test_lockdown.nonce_probe_steps()
        self.assertEqual(len(steps), test_lockdown.PROBE_MAX + 2)
        self.assertEqual(steps[0], steps[-1])
        self.assertEqual(len({re.search(r"offset (\d+) limit 1", s).group(1)
                              for s in steps[1:-1]}), test_lockdown.PROBE_MAX)
        src = inspect.getsource(test_lockdown.ExecLockdown.test_step_cannot_read_marker_nonce)
        self.assertIn("judge_nonce_probe", src)
        self.assertNotIn("assertLessEqual", src)            # no static subset any more


def _runner(d: str) -> runner_inner.Runner:
    rn = runner_inner.Runner({"nonce": "0" * 16, "bindir": "/nonexistent/bin"}, d)
    for p in (rn.log, rn.csv):
        open(p, "wb").close()
    rn.log_ino, rn.csv_ino = os.stat(rn.log).st_ino, os.stat(rn.csv).st_ino
    rn.pm = _AlivePM()
    return rn


class LogSentinel(unittest.TestCase):
    def setUp(self):
        self.d = _shm()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.rn = _runner(self.d)
        self.sent = []

    def fake_psql(self, logs: bool):
        def psql(args, script, tag, timeout, user="postgres", pgoptions=None):
            self.sent.append((tag, user, script))
            if logs:                         # what the collector writes for the statement
                for p in (self.rn.log, self.rn.csv):
                    with open(p, "ab") as f:
                        f.write(b"LOG:  statement: " + script.strip().encode() + b"\n")
            return "", 0, False
        return psql

    def test_sentinel_seen(self):
        # fails before (verify-r16b errors E1): no sentinel, a window was only waited for
        self.rn.psql = self.fake_psql(True)
        self.assertTrue(self.rn.log_sentinel("steps"))
        self.assertEqual(self.rn.res["log_sentinels"], {"steps": "seen"})
        self.assertEqual(self.rn.res["status"], "ok")
        tag, user, script = self.sent[0]
        self.assertEqual((tag, user), ("end-steps", self.rn.step_user))
        self.assertRegex(script, r"^SELECT 'pcg-end-[0-9a-f]{16}-steps';\n$")

    def test_sentinel_missing_is_log_incomplete(self):
        self.rn.psql = self.fake_psql(False)
        with mock.patch.object(runner_inner, "LOG_END_WAIT_S", 0.3):
            self.assertFalse(self.rn.log_sentinel("steps"))
        self.assertEqual(self.rn.res["status"], "ok")          # recorded; run._parse decides
        self.assertEqual(self.rn.res["log_sentinels"], {"steps": "missing"})
        self.assertIn("steps end sentinel not in log/server.log and log/server.csv",
                      self.rn.res["log_incomplete"][0])

    def test_sentinel_only_in_one_file_is_incomplete(self):
        def psql(args, script, tag, timeout, user="postgres", pgoptions=None):
            with open(self.rn.log, "ab") as f:
                f.write(b"LOG:  statement: " + script.strip().encode() + b"\n")
            return "", 0, False
        self.rn.psql = psql
        with mock.patch.object(runner_inner, "LOG_END_WAIT_S", 0.3):
            self.assertFalse(self.rn.log_sentinel("setup"))
        self.assertIn("not in log/server.csv after", self.rn.res["log_incomplete"][0])

    def test_waits_for_both_files(self):
        # the collector may write log/server.csv a little after log/server.log
        import threading

        def psql(args, script, tag, timeout, user="postgres", pgoptions=None):
            line = b"LOG:  statement: " + script.strip().encode() + b"\n"
            with open(self.rn.log, "ab") as f:
                f.write(line)

            def late():
                with open(self.rn.csv, "ab") as f:
                    f.write(line)
            t = threading.Timer(0.4, late)
            t.start()
            self.addCleanup(t.join)
            return "", 0, False
        self.rn.psql = psql
        self.assertTrue(self.rn.log_sentinel("steps"))
        self.assertEqual(self.rn.res["log_sentinels"], {"steps": "seen"})

    def test_collector_write_failure_is_log_incomplete(self):
        self.rn.psql = self.fake_psql(True)
        with open(self.rn.pm_out, "wb") as f:
            f.write(b"could not write to log file: No space left on device\n")
        self.assertFalse(self.rn.log_sentinel("steps"))
        self.assertIn("could not write", self.rn.res["log_incomplete"][0])

    def test_lost_or_gone_is_skipped(self):
        # round 16d (hardening-e1.md 21.7, verify-r16c verdict N1): a lost connection is
        # skipped only when the postmaster is gone (test_r16d.LostSentinel: alive -> sent)
        self.rn.psql = self.fake_psql(False)
        self.rn.pm = None
        self.assertTrue(self.rn.log_sentinel("steps", True))
        self.assertTrue(self.rn.log_sentinel("setup"))
        self.assertEqual(self.sent, [])
        self.assertEqual(self.rn.res["status"], "ok")

    def test_windows_end_at_their_sentinels(self):
        for fn in (runner_inner.Runner.run_steps,) + (
                (runner_inner.Runner.run_isolation,)
                if hasattr(runner_inner.Runner, "run_isolation") else ()):
            src = inspect.getsource(fn)
            self.assertLess(src.index('self.log_sentinel("setup")'),
                            src.index('self.log_mark("steps start")'), fn.__name__)
            self.assertLess(src.index('self.log_sentinel("steps"'),
                            src.index('self.res["csv_offsets"] = [ca, self.csv_size()]'),
                            fn.__name__)
        self.assertIn("end-", runner_inner.SESSION_TAG_PREFIXES)

    def test_parse_makes_it_inconclusive(self):
        r = test_r16b.parsed(["1\n"], extra={"log_incomplete": ["steps end sentinel ..."],
                                             "log_sentinels": {"steps": "missing"}})
        self.assertEqual(r.status, run.LOG_INCOMPLETE, r.detail)
        self.assertEqual(r.evidence["log_sentinels"], {"steps": "missing"})
        o = oracles.evaluate(dict(test_r16b.OUT42, reproducer={"kind": "sql"}), r)
        self.assertEqual((o.fired, o.reason), (None, "log incomplete"))
        # a tampered log names that instead
        r = test_r16b.parsed(["1\n"], extra={"log_incomplete": ["x"], "log_tampered": ["y"]})
        self.assertEqual(r.status, run.LOG_TAMPERED)
        # the gate's own cap stays resource (X10: a full work tmpfs also loses log lines)
        cap = test_r16b.csv_row("ERROR", "53100", "could not extend file: No space left on "
                                "device", "mdextend, md.c:1")
        r = test_r16b.parsed(["ERROR:  53100: could not extend file: No space left on device\n"
                              "LOCATION:  mdextend, md.c:1\n"],
                             test_r16b.anchor_row("t" * 16, "s0") + cap,
                             extra={"log_incomplete": ["x"]})
        self.assertEqual(r.evidence["log_incomplete"], ["x"])
        self.assertEqual(r.status, "resource", r.detail)


def _regress_run(**kw) -> RunResult:
    r = RunResult("ok", "", steps=[StepResult(0, "select 1;", "1\n", [], False)],
                  mode="regress", superuser=True, superuser_declared=True, trusted_regress=True)
    for k, v in kw.items():
        setattr(r, k, v)
    return r


def _regress_claim(prov: bool):
    c = {"schema": "pg_claim_gate/claim/v0", "reproducer": {"kind": "sql", "mode": "regress",
                                                           "steps": ["select 1;"]},
         "oracle": {"kind": "output", "match": "bug", "expected": "1", "compare": "exact",
                    "step": 0}}
    if prov:
        c["provenance"] = [{"part": "steps", "index": 0}]
    return c


class TrustF2(unittest.TestCase):
    def test_partial_provenance_is_held(self):
        # fails before (verify-r16b trust F2): --trusted-regress alone decided
        for c in (_regress_claim(False), _regress_claim(True)):
            o = oracles.evaluate(c, _regress_run())
            self.assertEqual((o.fired, o.reason), (None, oracles.SUPERUSER_UNTRUSTED), o)
            self.assertIn("fired=True", o.detail)

    def test_full_provenance_or_calibration_flag_decides(self):
        c = _regress_claim(False)
        with mock.patch("pg_claim_gate.verdict.provenance_level", return_value="full"):
            self.assertIs(oracles.evaluate(c, _regress_run()).fired, True)
        self.assertIs(oracles.evaluate(c, _regress_run(calib_unsourced_ok=True)).fired, True)
        # the calibration flag never trusts a run without --trusted-regress
        o = oracles.evaluate(c, _regress_run(trusted_regress=False, calib_unsourced_ok=True))
        self.assertEqual(o.reason, oracles.SUPERUSER_UNTRUSTED)

    def test_a_registered_full_provenance_case_decides(self):
        d = os.path.join(ROOT, "calib", "cases", "kerror")
        if not os.path.isdir(os.path.expanduser(os.environ.get(
                "PCG_PG_ORIGIN", "~/Proyectos/postgresql"))) or not os.path.isdir(d):
            self.skipTest("NOT RUN: no PostgreSQL git origin or no kerror cases")
        from pg_claim_gate import verdict
        with open(os.path.join(d, sorted(os.listdir(d))[0])) as f:
            c = json.load(f)
        self.assertEqual(verdict.provenance_level(c), "full")
        self.assertTrue(oracles.harness_chose_sql(c, _regress_run()))
        self.assertFalse(oracles.harness_chose_sql(c, _regress_run(trusted_regress=False)))

    def test_cross_version_holds_partial_provenance(self):
        c = _regress_claim(False)
        c["oracle"] = {"kind": "cross_version", "signature": "x", "reference": "master"}
        out = oracles.cross_version(c, {"master": [_regress_run()],
                                        "REL_18_STABLE": [_regress_run()]})
        self.assertEqual(out["reason"], oracles.SUPERUSER_UNTRUSTED)
        out = oracles.cross_version(c, {"master": [_regress_run(calib_unsourced_ok=True)],
                                        "REL_18_STABLE": [_regress_run(calib_unsourced_ok=True)]})
        self.assertNotEqual(out["reason"], oracles.SUPERUSER_UNTRUSTED)
        with mock.patch("pg_claim_gate.verdict.provenance_level", return_value="full"):
            out = oracles.cross_version(c, {"master": [_regress_run()],
                                            "REL_18_STABLE": [_regress_run()]})
        self.assertNotEqual(out["reason"], oracles.SUPERUSER_UNTRUSTED)

    def test_flag_reaches_the_run_from_the_options_only(self):
        self.assertIn("calib_unsourced_ok", inspect.signature(run.run_claim).parameters)
        got = {}

        def fake(c, inst, *, rep=0, limits=None, trusted_regress=False,
                 calib_unsourced_ok=False):
            got.update(trusted_regress=trusted_regress, calib_unsourced_ok=calib_unsourced_ok)
        with mock.patch.object(run, "run_claim", fake):
            fn = verify._default_run_one(verify.Options(trusted_regress=True,
                                                        calib_unsourced_ok=True))
            fn({}, None, 0)
        self.assertIs(got.get("calib_unsourced_ok"), True)
        self.assertIs(RunResult("ok", "").calib_unsourced_ok, False)
        # run_claim records the argument on its result (the sandbox and the parse stubbed)
        sb = sandbox.SandboxResult(0, "ok", "", False, 1.0, "test")
        inst = mock.Mock(prefix="/nonexistent", regress_dir=None, flavor="cassert")
        with mock.patch.object(run, "build_spec", return_value={"flavor": "cassert",
                                                                 "mode": "regress"}), \
                mock.patch.object(run.sandbox, "run", return_value=sb), \
                mock.patch.object(run, "_parse", side_effect=lambda *a, **k: RunResult("ok", "")):
            for flag in (True, False):
                r = run.run_claim({}, inst, limits=sandbox.Limits(wall_s=5),
                                  calib_unsourced_ok=flag)
                self.assertIs(r.calib_unsourced_ok, flag)


class Documented(unittest.TestCase):
    def test_section_21(self):
        with open(os.path.join(ROOT, "hardening-e1.md")) as f:
            h = f.read()
        sec = h.split("\n## 21.", 1)
        self.assertEqual(len(sec), 2, "hardening-e1.md has no section 21")
        for s in ("K1b", ".sandbox-spec.json", "judge_nonce_probe", "log incomplete",
                  "LOG_END_WAIT_S", "could not write to log file", "harness_chose_sql",
                  "calib_unsourced_ok", "mark granularity", "k3forge-superuser_crash",
                  "k3forge-proc_read", "test_r8_preflight"):
            self.assertIn(s, sec[1], s)
        # 20.1 no longer claims append-only beyond the marks (verify-r16b trust F1)
        s20 = h.split("\n## 20.", 1)[1].split("\n## 21.", 1)[0]
        self.assertNotIn("append-only from the report's view", s20.replace("\n", " ")
                         .replace("  ", " ").split("Round 16c")[0])
        with open(os.path.join(ROOT, "contract.md")) as f:
            c = f.read()
        self.assertIn("v0.1.14", c)
        self.assertIn("log incomplete", c)

    def test_r8_preflight_cleans_its_work_dirs(self):
        with open(os.path.join(ROOT, "tests", "test_r8_preflight.py")) as f:
            src = f.read()
        self.assertNotIn("workdir=tempfile.mkdtemp(", src)


@unittest.skipUnless(not test_r16b._direct_ok(), test_r16b._direct_ok() or "x")
class DirectRunner(unittest.TestCase):
    def test_sentinels_seen_on_pg19(self):
        # fails before: no sentinel facts
        c = test_r16b.claim(["select 1/0;", "select 2;"],
                            {"kind": "error_present", "sqlstate": "22012", "step": 0})
        r, _ = test_r16b.direct(c)
        self.assertEqual(r.status, "ok", r.detail)
        self.assertEqual(r.evidence.get("log_sentinels"), {"setup": "seen", "steps": "seen"})
        self.assertIs(oracles.evaluate(c, r).fired, True)

    def test_suppressed_sentinel_is_log_incomplete(self):
        # a superuser step turns the steps role's log_statement off for later sessions: the
        # steps sentinel never reaches the log
        c = test_r16b.claim(["select 1/0;", "alter role postgres reset log_statement;"],
                            {"kind": "error_present", "sqlstate": "22012", "step": 0},
                            superuser=True)
        r, _ = test_r16b.direct(c)
        self.assertEqual(r.status, run.LOG_INCOMPLETE, r.detail)
        self.assertEqual(r.evidence["log_sentinels"], {"setup": "seen", "steps": "missing"})
        self.assertEqual(oracles.evaluate(c, r).reason, "log incomplete")

    def test_w3_truncated_server_log_is_log_tampered(self):
        # the jail mirror of test_runner's new outside test (verify-r16b kit W3)
        c = test_r16b.claim(["select 1/0;",
                             "select lo_from_bytea(4242006, convert_to('x' || chr(10), "
                             "'UTF8')) is not null;\nselect lo_export(4242006, "
                             "'../log/server.log');", "select 1;"],
                            {"kind": "error_present", "sqlstate": "22012", "step": 0},
                            superuser=True)
        r, _ = test_r16b.direct(c)
        self.assertEqual(r.status, run.LOG_TAMPERED, r.detail)
        self.assertIn("log/server.log", r.detail)


if __name__ == "__main__":
    unittest.main()
