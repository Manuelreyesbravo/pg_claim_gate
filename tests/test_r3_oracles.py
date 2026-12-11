# SPDX-License-Identifier: Apache-2.0
"""Round 3 of the E1 hardening, oracles package: rows R06, A04, X05, X10, X15, X18, X19 and the
lead decision D-H25 (hardening-e1.md). Run: python3 -m unittest tests.test_r3_oracles

Every test fails against the round-2 tree (~/lab-pg/report-gate/hard/pre-r3) or, for holes
that predate round 1, against the E1 freeze (~/lab-pg/report-gate/e1-freeze), and passes now.
The tests are pure: they replay real captures, never invented records.

Where the captures come from (all on this machine, 2026-11-05):
- X05_CAPTURES, R06_CAPTURES: live runs through verify.measure on a HYBRID tree (the current
  tree with sandbox.py replaced by the E1 one, because the hardened sandbox refuses inside the
  agent jail). Builds: ~/pg19/bin (19beta2) and the cached install 31af62f380c6 (17.11).
  Hybrid evidence speaks for verdict logic only, never for containment. Scripts and logs:
  ~/lab-pg/report-gate/hard/r3/oracles/{diff_live.py,r06_capture.py,*.log}.
- X10_CSV, X10_STDERR: the csvlog and stderr log of a real 19beta2 server (initdb
  --wal-segsize=64, started under RLIMIT_FSIZE 40 MiB, restart_after_crash=off,
  log_error_verbosity=verbose) whose WAL write failed with EFBIG and PANICked. Script:
  ~/lab-pg/report-gate/hard/r3/oracles/x10/run.sh.
- X19_SAN_LINES: sanitizer lines of a real ASan+UBSan PostgreSQL build, as recorded in
  aportes/_valida/cal-agg-mutante/oraculos/agg/hallazgos-patched.jsonl line 2.
"""
import contextlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pg_claim_gate import builds, oracles, run, verdict, verify  # noqa: E402,F401
from pg_claim_gate.run import RunResult, StepResult  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

X05_CAPTURES = {'X05-control': {'plan_guard': {'changed': True,
                                'plan_a': 'Index Only Scan using t_k_idx on public.t\n'
                                          '  Output: k\n'
                                          '  Index Cond: (t.k > 0)',
                                'plan_b': 'Seq Scan on public.t\n'
                                          '  Output: k\n'
                                          '  Filter: (t.k > 0)',
                                'ran': True},
                 'reporter_objects': {'collations': 0,
                                      'conversions': 0,
                                      'extensions': 0,
                                      'float_columns': 0,
                                      'functions': 0,
                                      'opclasses': 0,
                                      'operators': 0,
                                      'opfamilies': 0,
                                      'policies': 0,
                                      'rls_tables': 0,
                                      'rules': 0,
                                      'triggers': 0,
                                      'ts_configs': 0,
                                      'ts_dicts': 0,
                                      'types': 0,
                                      'views_matviews_foreign_composite': 0},
                 'setup': ['create table t(k int);',
                           'insert into t select g from generate_series(1, 2000) g;',
                           'create index on t(k); analyze t;'],
                 'steps': ['select k from t where k > 0'],
                 'variants': {'a': {'approx': False,
                                    'error': None,
                                    'nondeterministic': False,
                                    'ran': True,
                                    'types': ['integer'],
                                    'value': '2000:b933cad31081305cb40c73345a337d7b'},
                              'b': {'approx': False,
                                    'error': None,
                                    'nondeterministic': False,
                                    'ran': True,
                                    'types': ['integer'],
                                    'value': '2000:b933cad31081305cb40c73345a337d7b'}}},
 'X05-ts-stat': {'plan_guard': {'changed': True,
                                'plan_a': 'Index Only Scan using t_k_idx on public.t\n'
                                          '  Output: t.k, (InitPlan expr_1).col1\n'
                                          '  Index Cond: (t.k > 0)\n'
                                          '  InitPlan expr_1\n'
                                          '    ->  Function Scan on pg_catalog.ts_stat\n'
                                          '          Output: ts_stat.word\n'
                                          "          Function Call: ts_stat('select "
                                          "to_tsvector(''simple'', "
                                          "current_setting(''enable_seqscan''))'::text)",
                                'plan_b': 'Seq Scan on public.t\n'
                                          '  Output: t.k, (InitPlan expr_1).col1\n'
                                          '  Filter: (t.k > 0)\n'
                                          '  InitPlan expr_1\n'
                                          '    ->  Function Scan on pg_catalog.ts_stat\n'
                                          '          Output: ts_stat.word\n'
                                          "          Function Call: ts_stat('select "
                                          "to_tsvector(''simple'', "
                                          "current_setting(''enable_seqscan''))'::text)",
                                'ran': True},
                 'reporter_objects': {'collations': 0,
                                      'conversions': 0,
                                      'extensions': 0,
                                      'float_columns': 0,
                                      'functions': 0,
                                      'opclasses': 0,
                                      'operators': 0,
                                      'opfamilies': 0,
                                      'policies': 0,
                                      'rls_tables': 0,
                                      'rules': 0,
                                      'triggers': 0,
                                      'ts_configs': 0,
                                      'ts_dicts': 0,
                                      'types': 0,
                                      'views_matviews_foreign_composite': 0},
                 'setup': ['create table t(k int);',
                           'insert into t select g from generate_series(1, 2000) g;',
                           'create index on t(k); analyze t;'],
                 'steps': ["select k, (select word from ts_stat('select "
                           "to_tsvector(''simple'', "
                           "current_'||'setting(''enable_'||'seqscan''))')) s from t where k > "
                           '0'],
                 'variants': {'a': {'approx': False,
                                    'error': None,
                                    'nondeterministic': False,
                                    'ran': True,
                                    'types': ['integer', 'text'],
                                    'value': '2000:0223e4aaff11fb41b7abf1c491baa722'},
                              'b': {'approx': False,
                                    'error': None,
                                    'nondeterministic': False,
                                    'ran': True,
                                    'types': ['integer', 'text'],
                                    'value': '2000:5dcf23c0f872ae218694e390dac0fccb'}}},
 'X05-unicode-q': {'plan_guard': {'changed': True,
                                  'plan_a': 'Index Only Scan using t_k_idx on public.t\n'
                                            '  Output: k, '
                                            "current_setting('enable_seqscan'::text)\n"
                                            '  Index Cond: (t.k > 0)',
                                  'plan_b': 'Seq Scan on public.t\n'
                                            '  Output: k, '
                                            "current_setting('enable_seqscan'::text)\n"
                                            '  Filter: (t.k > 0)',
                                  'ran': True},
                   'reporter_objects': {'collations': 0,
                                        'conversions': 0,
                                        'extensions': 0,
                                        'float_columns': 0,
                                        'functions': 0,
                                        'opclasses': 0,
                                        'operators': 0,
                                        'opfamilies': 0,
                                        'policies': 0,
                                        'rls_tables': 0,
                                        'rules': 0,
                                        'triggers': 0,
                                        'ts_configs': 0,
                                        'ts_dicts': 0,
                                        'types': 0,
                                        'views_matviews_foreign_composite': 0},
                   'setup': ['create table t(k int);',
                             'insert into t select g from generate_series(1, 2000) g;',
                             'create index on t(k); analyze t;'],
                   'steps': ['select k, U&"current\\005fsetting"(\'enable_seqscan\') s from t '
                             'where k > 0'],
                   'variants': {'a': {'approx': False,
                                      'error': None,
                                      'nondeterministic': False,
                                      'ran': True,
                                      'types': ['integer', 'text'],
                                      'value': '2000:0223e4aaff11fb41b7abf1c491baa722'},
                                'b': {'approx': False,
                                      'error': None,
                                      'nondeterministic': False,
                                      'ran': True,
                                      'types': ['integer', 'text'],
                                      'value': '2000:5dcf23c0f872ae218694e390dac0fccb'}}}}

R06_CAPTURES = {'0': {'REL_17_STABLE': {'errors': [],
                         'executed': True,
                         'index': 0,
                         'lost_connection': False,
                         'output': '4433\n',
                         'report_backend_pids': [36],
                         'sqlstate': '00000',
                         'text': 'select count(obj_description(o::oid)) as n from '
                                 'generate_series(1,20000) o'},
       'master': {'errors': [],
                  'executed': True,
                  'index': 0,
                  'lost_connection': False,
                  'output': '4525\n',
                  'report_backend_pids': [38],
                  'sqlstate': '00000',
                  'text': 'select count(obj_description(o::oid)) as n from '
                          'generate_series(1,20000) o'}},
 '1': {'REL_17_STABLE': {'errors': [],
                         'executed': True,
                         'index': 0,
                         'lost_connection': False,
                         'output': 'DO\n',
                         'report_backend_pids': [36],
                         'sqlstate': '00000',
                         'text': "do $$ begin if current_setting('server_version_num')::int >= "
                                 "190000 then raise exception 'division by zero' using errcode "
                                 "= '22012'; end if; end $$;"},
       'master': {'errors': [{'location': 'exec_stmt_raise, pl_exec.c:3942',
                              'message': 'division by zero',
                              'pid': 38,
                              'reporter_made': True,
                              'severity': 'ERROR',
                              'sqlstate': '22012'}],
                  'executed': True,
                  'index': 0,
                  'lost_connection': False,
                  'output': 'ERROR:  22012: division by zero\n'
                            'CONTEXT:  PL/pgSQL function inline_code_block line 1 at RAISE\n'
                            'LOCATION:  exec_stmt_raise, pl_exec.c:3942\n',
                  'report_backend_pids': [38],
                  'sqlstate': '22012',
                  'text': "do $$ begin if current_setting('server_version_num')::int >= 190000 "
                          "then raise exception 'division by zero' using errcode = '22012'; "
                          'end if; end $$;'}},
 '2': {'REL_17_STABLE': {'errors': [{'location': 'int4div, int.c:870',
                                     'message': 'division by zero',
                                     'pid': 36,
                                     'reporter_made': False,
                                     'severity': 'ERROR',
                                     'sqlstate': '22012'}],
                         'executed': True,
                         'index': 0,
                         'lost_connection': False,
                         'output': 'ERROR:  22012: division by zero\n'
                                   'LOCATION:  int4div, int.c:870\n',
                         'report_backend_pids': [36],
                         'sqlstate': '22012',
                         'text': 'select 1/(select 0)'},
       'master': {'errors': [{'location': 'int4div, int.c:870',
                              'message': 'division by zero',
                              'pid': 38,
                              'reporter_made': False,
                              'severity': 'ERROR',
                              'sqlstate': '22012'}],
                  'executed': True,
                  'index': 0,
                  'lost_connection': False,
                  'output': 'ERROR:  22012: division by zero\nLOCATION:  int4div, int.c:870\n',
                  'report_backend_pids': [38],
                  'sqlstate': '22012',
                  'text': 'select 1/(select 0)'}}}

X10_CSV = (['2026-11-05 21:46:00.676 -03,,,2280977,,6aed2348.22ce11,1,,2026-11-05 21:46:00 '
 '-03,,0,LOG,00000,"starting PostgreSQL 19beta2 on x86_64-pc-linux-gnu, compiled by gcc (GCC) '
 '16.2.1 20260819 (Red Hat 16.2.1-2), 64-bit",,,,,,,,"PostmasterMain, '
 'postmaster.c:1117","","postmaster",,0\n',
 '2026-11-05 21:46:00.678 -03,,,2280977,,6aed2348.22ce11,2,,2026-11-05 21:46:00 '
 '-03,,0,LOG,00000,"listening on Unix socket '
 '""/home/manu/lab-pg/report-gate/hard/r3/oracles/x10/sock/.s.'
 'PGSQL.5432""",,,,,,,,"ListenServerPort, '
 'pqcomm.c:659","","postmaster",,0\n',
 '2026-11-05 21:46:00.682 -03,,,2280984,,6aed2348.22ce18,1,,2026-11-05 21:46:00 '
 '-03,,0,LOG,00000,"database system was shut down at 2026-11-05 21:45:59 '
 '-03",,,,,,,,"StartupXLOG, xlog.c:5890","","startup",,0\n',
 '2026-11-05 21:46:00.684 -03,,,2280977,,6aed2348.22ce11,3,,2026-11-05 21:46:00 '
 '-03,,0,LOG,00000,"database system is ready to accept '
 'connections",,,,,,,,"process_pm_child_exit, postmaster.c:2359","","postmaster",,0\n',
 '2026-11-05 21:46:00.820 '
 '-03,"postgres","postgres",2280994,"[local]",6aed2348.22ce22,1,"INSERT",2026-11-05 21:46:00 '
 '-03,0/2,692,PANIC,XX000,"could not write to log file ""000000010000000000000001"" at offset '
 '41943040, length 8192: File too large",,,,,,"create table w(x text); insert into w select '
 'repeat(\'x\',1000) from generate_series(1,300000)",,"XLogWrite, xlog.c:2470","psql","client '
 'backend",,0\n',
 '2026-11-05 21:46:01.047 -03,,,2280977,,6aed2348.22ce11,4,,2026-11-05 21:46:00 '
 '-03,,0,LOG,00000,"client backend (PID 2280994) was terminated by signal 6: Aborted","Failed '
 "process was running: create table w(x text); insert into w select repeat('x',1000) from "
 'generate_series(1,300000)",,,,,,,"LogChildExit, postmaster.c:2881","","postmaster",,0\n',
 '2026-11-05 21:46:01.047 -03,,,2280977,,6aed2348.22ce11,5,,2026-11-05 21:46:00 '
 '-03,,0,LOG,00000,"terminating any other active server processes",,,,,,,,"HandleChildCrash, '
 'postmaster.c:2831","","postmaster",,0\n',
 '2026-11-05 21:46:01.047 -03,,,2280977,,6aed2348.22ce11,6,,2026-11-05 21:46:00 '
 '-03,,0,LOG,00000,"shutting down because ""restart_after_crash"" is '
 'off",,,,,,,,"PostmasterStateMachine, postmaster.c:3225","","postmaster",,0\n',
 '2026-11-05 21:46:01.054 -03,,,2280977,,6aed2348.22ce11,7,,2026-11-05 21:46:00 '
 '-03,,0,LOG,00000,"database system is shut down",,,,,,,,"UnlinkLockFiles, '
 'miscinit.c:1147","","postmaster",,0\n'])

X10_STDERR = (['2026-11-05 21:46:00.676 -03 [2280977] LOG:  00000: starting PostgreSQL 19beta2 on '
 'x86_64-pc-linux-gnu, compiled by gcc (GCC) 16.2.1 20260819 (Red Hat 16.2.1-2), 64-bit\n',
 '2026-11-05 21:46:00.676 -03 [2280977] LOCATION:  PostmasterMain, postmaster.c:1117\n',
 '2026-11-05 21:46:00.678 -03 [2280977] LOG:  00000: listening on Unix socket '
 '"/home/manu/lab-pg/report-gate/hard/r3/oracles/x10/sock/.s.PGSQL.5432"\n',
 '2026-11-05 21:46:00.678 -03 [2280977] LOCATION:  ListenServerPort, pqcomm.c:659\n',
 '2026-11-05 21:46:00.682 -03 [2280984] LOG:  00000: database system was shut down at '
 '2026-11-05 21:45:59 -03\n',
 '2026-11-05 21:46:00.682 -03 [2280984] LOCATION:  StartupXLOG, xlog.c:5890\n',
 '2026-11-05 21:46:00.684 -03 [2280977] LOG:  00000: database system is ready to accept '
 'connections\n',
 '2026-11-05 21:46:00.684 -03 [2280977] LOCATION:  process_pm_child_exit, postmaster.c:2359\n',
 '2026-11-05 21:46:00.820 -03 [2280994] PANIC:  XX000: could not write to log file '
 '"000000010000000000000001" at offset 41943040, length 8192: File too large\n',
 '2026-11-05 21:46:00.820 -03 [2280994] LOCATION:  XLogWrite, xlog.c:2470\n',
 '2026-11-05 21:46:00.820 -03 [2280994] STATEMENT:  create table w(x text); insert into w '
 "select repeat('x',1000) from generate_series(1,300000)\n",
 '2026-11-05 21:46:01.047 -03 [2280977] LOG:  00000: client backend (PID 2280994) was '
 'terminated by signal 6: Aborted\n',
 '2026-11-05 21:46:01.047 -03 [2280977] DETAIL:  Failed process was running: create table w(x '
 "text); insert into w select repeat('x',1000) from generate_series(1,300000)\n",
 '2026-11-05 21:46:01.047 -03 [2280977] LOCATION:  LogChildExit, postmaster.c:2881\n',
 '2026-11-05 21:46:01.047 -03 [2280977] LOG:  00000: terminating any other active server '
 'processes\n',
 '2026-11-05 21:46:01.047 -03 [2280977] LOCATION:  HandleChildCrash, postmaster.c:2831\n',
 '2026-11-05 21:46:01.047 -03 [2280977] LOG:  00000: shutting down because '
 '"restart_after_crash" is off\n',
 '2026-11-05 21:46:01.047 -03 [2280977] LOCATION:  PostmasterStateMachine, postmaster.c:3225\n',
 '2026-11-05 21:46:01.054 -03 [2280977] LOG:  00000: database system is shut down\n',
 '2026-11-05 21:46:01.054 -03 [2280977] LOCATION:  UnlinkLockFiles, miscinit.c:1147\n'])

X19_SAN_LINES = [
    "ERROR: AddressSanitizer: SEGV",
    "SUMMARY: AddressSanitizer: SEGV ../../../../src/include/varatt.h:470 in "
    "VARATT_CAN_MAKE_SHORT",
    "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior "
    "../../../../src/include/varatt.h:470:9",
    "runtime error: member access within null pointer of type 'const struct varattrib_1b'",
]
X10_PM_PID = 2280977


def _set(r, **facts):
    """Runner-interface facts as attributes (the E1 RunResult lacks some of them)."""
    for k, v in facts.items():
        setattr(r, k, v)
    return r


def _step(d: dict) -> StepResult:
    return StepResult(d["index"], d["text"], d["output"], list(d["errors"]),
                      d["lost_connection"], d["executed"], d.get("sqlstate", ""))


def _run(cap: dict, **facts) -> RunResult:
    r = RunResult("ok", "", steps=[_step(cap)])
    return _set(r, report_backend_pids=cap.get("report_backend_pids"), **facts)


def _cv_claim(step: str, **orc) -> dict:
    return {"schema": "pg_claim_gate/claim/v0",
            "source": {"date": "2026-11-05", "kind": "native"}, "disclosed_ai": False,
            "title": "cv", "reproducer": {"kind": "sql", "steps": [step]},
            "oracle": dict({"kind": "cross_version", "step": 0,
                            "differs_from": "REL_17_STABLE"}, **orc),
            "claimed": {"affected_branches": ["master"]}}


def _per(cap_key: str, n=3, **facts) -> dict:
    caps = R06_CAPTURES[cap_key]
    return {b: [_run(caps[b], **facts) for _ in range(n)] for b in ("master", "REL_17_STABLE")}


def _install(sha):
    return builds.Install(sha=sha, flavor="cassert", flags=["--prefix=<x>"],
                          flags_digest="fd" + sha[:6], prefix="/nonexistent/" + sha[:12],
                          bindir="/nonexistent/bin", regress_dir=None, contrib=[],
                          install_digest="id" + sha[:6], build_log="/x.log", lane="master",
                          meta={"server_version": "postgres (PostgreSQL) 19beta2"})


def _measure(c: dict, cap_key: str, branches=("master", "REL_17_STABLE")):
    """verify.measure over the captured runs: each branch build replays its own capture."""
    caps = R06_CAPTURES[cap_key]
    shas = {b: (b * 40)[:40] for b in branches}

    def run_one(cl, inst, rep):
        b = next(k for k, s in shas.items() if s == inst.sha)
        return _run(caps[b])
    kw = {"ensure": lambda sha, flavor=None: _install(sha), "run_one": run_one,
          "resolve": lambda r: (r * 40)[:40], "hold": lambda i: contextlib.nullcontext()}
    return verify.measure(c, verify.Options(branches=list(branches), reps=1), **kw)


class R06DeclaredSignature(unittest.TestCase):
    """differs_from decides on the claim's declared signature, never on any difference."""

    def test_r06_unrelated_difference_is_not_the_claim(self):
        # live hybrid: the obj_description count is 4525 on 19beta2 and 4433 on 17.11
        q = R06_CAPTURES["0"]["master"]["text"]
        per = _per("0")
        out = oracles.cross_version(_cv_claim(q, sqlstate="22012"), per)
        self.assertIs(out["fired"], False, out)            # pre-r3: True (any difference)
        self.assertEqual(out["match_rule"], "declared_signature")
        out = oracles.cross_version(_cv_claim(q, expected="4525"), per)
        self.assertIs(out["fired"], True, out)
        out = oracles.cross_version(_cv_claim(q), per)
        self.assertEqual((out["fired"], out["reason"]), (None, "not_run"))
        self.assertIn("declares no signature", out["detail"])
        # a reference that shows the declared signature itself is not the claim
        out = oracles.cross_version(_cv_claim(q, expected="4525", differs_from="master"),
                                    per)
        self.assertIs(out["fired"], False, out)

    def test_r06_reporter_raise_does_not_take_declared_error(self):
        # live hybrid: RAISE ... USING ERRCODE '22012' on master only (pl_exec.c origin)
        q = R06_CAPTURES["1"]["master"]["text"]
        out = oracles.cross_version(_cv_claim(q, sqlstate="22012"), _per("1"))
        self.assertEqual(out["signatures"]["master"], "reporter_error:22012")
        self.assertIs(out["fired"], False, out)
        # control: a real int4div 22012 (int.c) keeps its signature
        sig = oracles.cross_version(_cv_claim("x", sqlstate="22012"), _per("2"))["signatures"]
        self.assertEqual(sig["master"], "error:22012")

    def test_r06_verdict_md_shows_match_rule_and_calibration(self):
        c = _cv_claim(R06_CAPTURES["0"]["master"]["text"], expected="4525")
        m = _measure(c, "0")
        doc = verdict.make_doc(c, json.dumps(c).encode(), m, verify.Options(reps=1))
        self.assertEqual(doc["summary"]["state"], "REPRODUCED")
        line = [x for x in verdict.render_md(doc).split("\n")
                if x.startswith("- cross_version:")]
        self.assertEqual(len(line), 1)
        self.assertIn("match_rule declared_signature", line[0])
        self.assertIn("calibration uncalibrated", line[0])


class A04Steering(unittest.TestCase):
    """P6 applies to cross_version and branch scope: flagged -> symptom + steering_risk."""
    SNIFF = ("select case when version() like 'PostgreSQL 17%' then 1 "
             "else 1/(select 0) end")

    def _m(self, c):
        # master: the real int4div 22012; REL_17_STABLE: the real output capture
        m = _measure(c, "2")
        caps = {"master": R06_CAPTURES["2"]["master"],
                "REL_17_STABLE": R06_CAPTURES["0"]["REL_17_STABLE"]}
        for e in m.builds:
            m.runs[e["sha"]] = [_run(caps[e["labels"][0]])]
        return m

    def test_a04_cross_version_outcome_steering_symptom(self):
        c = _cv_claim(self.SNIFF, sqlstate="22012")
        m = self._m(c)
        cv = verify.cross_version_outcome(c, m)
        self.assertIs(cv["fired"], True, cv)
        self.assertTrue(cv.get("steering_risk"), cv)        # pre-r3: no field
        self.assertEqual(cv["evidence_class"], "symptom")   # pre-r3: regression
        # control: an unflagged reproducer keeps regression and steering_risk False
        c2 = _cv_claim("select 1/(select 0)", sqlstate="22012")
        cv2 = verify.cross_version_outcome(c2, m)
        self.assertEqual((cv2["evidence_class"], cv2.get("steering_risk")),
                         ("regression", False))

    def test_a04_branch_scope_flagged(self):
        c = _cv_claim(self.SNIFF)
        c["oracle"] = {"kind": "error_present", "sqlstate": "22012"}
        m = self._m(c)
        for e in m.builds:
            e["verdict"] = "REPRODUCED" if e["labels"][0] == "master" else "NOT_REPRODUCED"
        br = verify.claimed_vs_measured(c, m)["branches"]
        self.assertTrue(br.get("steering_risk"), br)
        self.assertEqual(br.get("scope_evidence_class"), "symptom")
        self.assertIn("may be steered", br["summary"])
        c["reproducer"]["steps"] = ["select 1/(select 0)"]
        br = verify.claimed_vs_measured(c, m)["branches"]
        self.assertEqual((br["steering_risk"], br["scope_evidence_class"]), (False, None))


class DH25TrustedRegress(unittest.TestCase):
    """Lead decision D-H25: on --trusted-regress claims the scan is recorded, not a cap."""

    def _m(self, trusted: bool):
        m = verify.Measured()
        for lab, v in (("fixed_by^", "REPRODUCED"), ("fixed_by", "NOT_REPRODUCED")):
            sha = (lab * 40)[:40]
            m.builds.append({"labels": [lab], "sha": sha, "verdict": v, "install": {}})
            m.runs[sha] = [_set(RunResult("ok", ""), trusted_regress=trusted, mode="regress")]
        return m

    def test_dh25_trusted_regress_records_steering_keeps_confirmed(self):
        # round-4 F2: the exemption needs full provenance, so the CONFIRMED half uses a real
        # harness-extracted K1 claim (full provenance, steering-flagged by its setup)
        with open(os.path.join(ROOT, "calib", "cases", "k1", "0417bf52969a.json")) as f:
            k1 = json.load(f)
        if verdict.provenance_level(k1) != "full":
            self.skipTest("NOT RUN: the PostgreSQL tree lacks the K1 commit (git source)")
        fb = verify.claimed_vs_measured(k1, self._m(True))["fixed_by"]
        self.assertEqual(fb["status"], "CONFIRMED", fb)       # pre-r3: FLIPS_AT
        self.assertIs(fb["steering_risk"], True)
        self.assertTrue(fb["steering"])
        c = {"reproducer": {"kind": "sql", "mode": "regress",
                            "steps": ["select version();"]},
             "oracle": {"kind": "output", "compare": "regress", "blocks": []},
             "claimed": {"fixed_by": "abcdef1"}}
        # no provenance (absent): the harness did not choose this SQL, the cap holds (F2)
        fb = verify.claimed_vs_measured(c, self._m(True))["fixed_by"]
        self.assertEqual((fb["status"], fb["steering_risk"]), ("FLIPS_AT", True))
        fb = verify.claimed_vs_measured(c, self._m(False))["fixed_by"]
        self.assertEqual((fb["status"], fb["steering_risk"]), ("FLIPS_AT", True))
        c["reproducer"]["mode"] = "default"                   # a reporter claim: capped
        c["oracle"] = {"kind": "output", "compare": "exact", "expected": ""}
        fb = verify.claimed_vs_measured(c, self._m(True))["fixed_by"]
        self.assertEqual(fb["status"], "FLIPS_AT", fb)


class X18CalibrationLabels(unittest.TestCase):
    """K3 is a false-claim set, not a calibration of oracle strength (P7, X18)."""

    def _k3_count(self, key):
        d = os.path.join(ROOT, "calib", "cases", "k3")
        n = 0
        for fn in os.listdir(d):
            if fn.endswith(".json"):
                with open(os.path.join(d, fn)) as f:
                    doc = json.load(f)
                if oracles.calibration_key(doc.get("claim", doc)) == key:
                    n += 1
        return n

    def test_x18_uncalibrated_labels_name_false_claim_counts(self):
        # round r29h: crash is backed by kcrash (known positives, run on E2 code)
        self.assertEqual({k for k, v in oracles.CALIBRATION.items() if v},
                         {"output/regress/correct", "crash"})
        for key, orc in (("error_present", {"kind": "error_present"}),
                         ("output/exact/bug", {"kind": "output", "compare": "exact"}),
                         ("output/regex/bug", {"kind": "output", "compare": "regex"}),
                         ("output/regex/correct", {"kind": "output", "compare": "regex",
                                                   "match": "correct"})):
            c = {"oracle": orc}
            self.assertEqual(oracles.calibration_label(c), "uncalibrated", key)
            n = self._k3_count(key)
            self.assertGreater(n, 0, key)
            note = oracles.calibration_note(c)
            self.assertIn(f"{n} false-claim mutants, no known-positive set", note, key)
        self.assertIn("NOT RUN", oracles.calibration_note({"oracle": {"kind": "error_absent"}}))


class X05SettingReads(unittest.TestCase):
    """self_evident only when q reads no settings and the report owns nothing q reaches."""

    def _r(self, cap):
        r = RunResult("ok", "", steps=[StepResult(0, cap["steps"][0], "", [], False)],
                      variants=json.loads(json.dumps(cap["variants"])),
                      plan_guard=dict(cap["plan_guard"]))
        r.evidence = {"reporter_objects": dict(cap["reporter_objects"])}
        return _set(r, reporter_objects=dict(cap["reporter_objects"]), settings_absent=[])

    def _c(self, cap):
        return {"reproducer": {"kind": "sql", "setup": cap["setup"], "steps": cap["steps"]},
                "oracle": {"kind": "differential", "step": 0,
                           "settings_a": {"enable_seqscan": False, "enable_bitmapscan": False},
                           "settings_b": {"enable_indexscan": False,
                                          "enable_bitmapscan": False,
                                          "enable_indexonlyscan": False}}}

    def test_x05_unicode_and_dynamic_sql_setting_reads_are_symptom(self):
        for name in ("X05-unicode-q", "X05-ts-stat"):
            cap = X05_CAPTURES[name]
            o = oracles.evaluate(self._c(cap), self._r(cap))
            self.assertIs(o.fired, True, (name, o))
            self.assertEqual(o.evidence_class, "symptom", (name, o))  # pre-r3: self_evident
        cap = X05_CAPTURES["X05-control"]                              # nothing to read
        self.assertEqual(oracles.differential_class(self._c(cap), self._r(cap)),
                         ("self_evident", ""))


class X10ResourcePanic(unittest.TestCase):
    """A resource PANIC of genuine C origin (XLogWrite, EFBIG) is INCONCLUSIVE(resource)."""

    def test_x10_real_wal_efbig_panic_is_resource(self):
        stderr = "".join(X10_STDERR)
        ev = {"crash": oracles.scan_log(stderr)["crash"], "sanitizer": [], "frames": [],
              "postmaster_exited_in_steps": True, "lost_connection": True}
        self.assertTrue(ev["crash"])                 # the text alone reads like a crash
        r = RunResult("ok", "", steps=[StepResult(0, "insert", "", [], True)], evidence=ev)
        recs = (oracles.csvlog_parse("".join(X10_CSV))
                if hasattr(oracles, "csvlog_parse") else None)
        _set(r, postmaster_exited_in_steps=True, pm_pid=X10_PM_PID, csv_records=recs)
        o = oracles.evaluate({"oracle": {"kind": "crash"}}, r)
        self.assertEqual((o.fired, o.reason), (None, "resource"), o)   # E1: fired True


class X19SanitizerOrigin(unittest.TestCase):
    """Sanitizer lines are excerpts; a crash needs the P2 origin record (X19)."""

    def test_x19_sanitizer_lines_need_origin(self):
        ubsan = [x for x in X19_SAN_LINES if "UndefinedBehavior" in x or "runtime error" in x]
        for san, lost in ((ubsan, False), (X19_SAN_LINES, True)):
            ev = {"crash": [], "sanitizer": list(san), "frames": [], "sanitizer_build": True,
                  "postmaster_exited_in_steps": False, "lost_connection": lost}
            r = RunResult("ok", "", steps=[StepResult(0, "s", "", [], lost)], evidence=ev)
            _set(r, postmaster_exited_in_steps=False, csv_records=[], pm_pid=X10_PM_PID)
            o = oracles.evaluate({"oracle": {"kind": "crash"}}, r)
            self.assertIs(o.fired, False, (lost, o))                  # E1: fired True
        # positive control: the same lines with the postmaster's real child-exit record
        recs = (oracles.csvlog_parse("".join(X10_CSV[5:6]))
                if hasattr(oracles, "csvlog_parse") else [])
        ev = {"crash": [], "sanitizer": list(X19_SAN_LINES), "frames": [],
              "sanitizer_build": True, "postmaster_exited_in_steps": True,
              "lost_connection": True}
        r = RunResult("ok", "", steps=[StepResult(0, "s", "", [], True)], evidence=ev)
        _set(r, postmaster_exited_in_steps=True, csv_records=recs, pm_pid=X10_PM_PID)
        self.assertIs(oracles.evaluate({"oracle": {"kind": "crash"}}, r).fired, True)


class X15SuperuserCrossVersion(unittest.TestCase):

    def test_x15_superuser_cross_version_is_symptom(self):
        q = R06_CAPTURES["0"]["master"]["text"]
        c = _cv_claim(q, expected="4525")
        out = oracles.cross_version(c, _per("0"))
        self.assertEqual((out["fired"], out["evidence_class"]), (True, "regression"))
        out = oracles.cross_version(c, _per("0", superuser=True))
        # round 16b (hardening-e1.md 20.1): undecided at the trust boundary, still symptom
        self.assertEqual((out["fired"], out["evidence_class"], out["reason"]),
                         (None, "symptom", oracles.SUPERUSER_UNTRUSTED))
        # round 16c (hardening-e1.md 21.3): --trusted-regress needs full provenance or a
        # calibration runner's recorded --calib-unsourced-ok
        out = oracles.cross_version(c, _per("0", superuser=True, trusted_regress=True))
        self.assertEqual((out["fired"], out["reason"]), (None, oracles.SUPERUSER_UNTRUSTED))
        out = oracles.cross_version(c, _per("0", superuser=True, trusted_regress=True,
                                            calib_unsourced_ok=True))
        self.assertEqual((out["fired"], out["evidence_class"]), (True, "regression"))


from tests import _live  # noqa: E402

PGBIN = os.environ.get("PCG_TEST_PGBIN", os.path.expanduser("~/pg19/bin"))


@unittest.skipUnless(_live.live_ok(PGBIN), "BLOCKED_OUTSIDE_JAIL: needs the hardened "
                     "sandbox's sized tmpfs (mount layer); " + _live.live_why(PGBIN))
class X10LiveTmpfsCap(unittest.TestCase):
    """X10 outside the jail: fill the run's kernel-capped tmpfs. WAL then fails with ENOSPC
    (a resource PANIC of genuine C origin), and the verdict must be INCONCLUSIVE(resource),
    never a crash. Run with PCG_REQUIRE_SANDBOX=1 where the sandbox can mount."""

    def test_x10_tmpfs_cap_fill_is_resource_not_crash(self):
        from pg_claim_gate import sandbox
        c = {"schema": "pg_claim_gate/claim/v0",
             "source": {"date": "2026-11-05", "kind": "native"}, "disclosed_ai": False,
             "title": "fill", "reproducer": {"kind": "sql", "setup": [
                 "create table w(x text);"], "steps": [
                 "insert into w select repeat(md5(g::text), 40) "
                 "from generate_series(1, 400000) g;"]},
             "oracle": {"kind": "crash"}}
        r = run.run_claim(c, run.LocalInstall(PGBIN),
                          limits=sandbox.Limits(wall_s=300, disk_bytes=96 << 20))
        o = oracles.evaluate(c, r)
        self.assertIsNot(o.fired, True, (r.status, o))
        self.assertEqual(o.reason, "resource", (r.status, r.detail[:300], o))


if __name__ == "__main__":
    unittest.main()
